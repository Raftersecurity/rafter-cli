import { execFileSync } from "child_process";
import fs from "fs";
import {
  EXIT_GENERAL_ERROR,
  EXIT_SCAN_NOT_FOUND,
  EXIT_QUOTA_EXHAUSTED,
  EXIT_INSUFFICIENT_SCOPE,
} from "../../utils/api.js";
import { detectRepo, inferRemote, parseRemote, remoteBranchSha } from "../../utils/git.js";

/**
 * Scanning a change instead of a branch: a pull request, the difference
 * between two branches, a list of commits, or a commit range (sable-aytn).
 * What such a scan found is in target-report.ts.
 * Mirror of python/rafter_cli/commands/commit_target.py.
 */

/** Request field for a two-branch comparison. */
export const DIFF_FIELD = "diff";

export interface TargetOpts {
  repo?: string;
  branch?: string;
  provider?: string;
  repoUrl?: string;
  quiet?: boolean;
  pr?: string;
  base?: string;
  head?: string;
  commit?: string[];
  range?: string;
}

export interface ResolvedTarget {
  repo: string;
  /** The one request field that names the target. */
  target: Record<string, unknown>;
}

/** Input the CLI rejects before the API is called; exits 2. */
export class TargetError extends Error {}

export const FULL_SHA = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i;
const SHORT_SHA = /^[0-9a-f]{4,64}$/i;
const GITHUB_URL = String.raw`https?:\/\/(?:[^/]*@)?(?:www\.)?github\.com\/`;
const REPO = new RegExp(String.raw`^(?:${GITHUB_URL}|git@github\.com:)?([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?\/*$`, "i");
const PR_URL = new RegExp(String.raw`^${GITHUB_URL}([^/]+\/[^/]+)\/pull\/([0-9]+)(?:[/?#].*)?$`, "i");
const ONLY_GITHUB = "--pr, --base/--head, --commit and --range work with GitHub repositories only";
// What `git check-ref-format` never allows in a branch name. `*`, `?` and `[`
// would also act as patterns in `git ls-remote`.
const NOT_A_REF = /[\x00-\x20\x7f~^:?*[\\]|\.\.|@\{/;

export const SHORT = 12;
const HEADS = "refs/heads/";

function tryGit(args: string[]): string | undefined {
  try {
    return execFileSync("git", args, { stdio: ["ignore", "pipe", "ignore"] }).toString().trim();
  } catch {
    return undefined;
  }
}

/** True when any flag that names a target was given. */
export function hasTarget(opts: TargetOpts): boolean {
  return [opts.pr, opts.base, opts.head, opts.commit, opts.range].some((v) => v !== undefined);
}

/** `owner/repo` from that form or a GitHub URL, or undefined when it is neither. */
function repoSlug(repo: string): string | undefined {
  const [, owner, name] = repo.match(REPO) ?? [];
  return !owner || [owner, name].some((part) => part === "." || part === "..") ? undefined : `${owner}/${name}`;
}

const sameRepo = (a: string, b: string) => (repoSlug(a) ?? a).toLowerCase() === (repoSlug(b) ?? b).toLowerCase();

/** Input to quote in an error, without any credentials in a URL. */
const shown = (value: string) => value.replace(/\/\/[^/]*@/, "//***@");

/** The repository a remote names, or undefined when it is not on github.com. */
function githubRemote(url: string): string | undefined {
  if (inferRemote(url).provider !== "github") return undefined;
  try {
    return parseRemote(url);
  } catch {
    return undefined;
  }
}

/**
 * True when the current directory is a checkout of `repo`. Only then do local
 * branches and commits say anything about the repository being scanned.
 */
function isCheckoutOf(repo: string): boolean {
  if (tryGit(["rev-parse", "--is-inside-work-tree"]) !== "true") return false;
  const origin = githubRemote(tryGit(["remote", "get-url", "origin"]) ?? "");
  return origin !== undefined && sameRepo(origin, repo);
}

const isRef = (ref: string) => tryGit(["rev-parse", "--verify", "--quiet", ref]) !== undefined;

/** Reject a name git would read as a tag while the caller may mean the branch. */
function checkAmbiguous(rev: string): void {
  const name = rev.split(/[~^:]|@\{/)[0];
  if (!name || name.startsWith("refs/") || !isRef(`refs/tags/${name}`)) return;
  if (["heads", "remotes", "remotes/origin"].some((kind) => isRef(`refs/${kind}/${name}`))) {
    throw new TargetError(`"${name}" is both a branch and a tag. Pass the full SHA, or refs/heads/${name} for the branch.`);
  }
}

/** Reject what git would read as an option, and the placeholder SHA of a new branch. */
function checkRev(flag: string, rev: string): void {
  if (!rev) throw new TargetError(`${flag} is empty.`);
  if (rev.startsWith("-")) throw new TargetError(`"${rev}" is not a commit or branch name.`);
  if (/^(?:0{40}|0{64})$/.test(rev)) {
    throw new TargetError(
      `"${rev}" is not a commit. GitHub sends it as the "before" commit of a push that creates a branch. ` +
        "Use --base <branch> to scan what the new branch changes."
    );
  }
}

/**
 * A commit, as the SHA to send. In a checkout of the repository a commit that
 * is on no remote branch is refused, since the server fetches from the remote.
 * A shallow clone cannot show that, so there a full SHA goes through and the
 * server checks it.
 */
function resolveCommit(rev: string, repo: string, local: boolean): string {
  const full = FULL_SHA.test(rev);
  if (!local) {
    if (full) return rev.toLowerCase();
    throw new TargetError(`"${rev}" is not a full commit SHA. Outside a checkout of ${repo}, pass full 40-character SHAs.`);
  }
  if (!full) checkAmbiguous(rev);
  const shallow = tryGit(["rev-parse", "--is-shallow-repository"]) === "true";
  const sha = tryGit(["rev-parse", "--verify", "--quiet", `${rev}^{commit}`]);
  if (!sha) {
    if (full) return rev.toLowerCase();
    throw new TargetError(
      shallow
        ? `Cannot resolve "${rev}" in this shallow clone. Run \`git fetch --unshallow\`, or pass the full SHA.`
        : `Cannot resolve "${rev}" to a commit in this checkout.`
    );
  }
  if (tryGit(["for-each-ref", "--count=1", "--contains", sha, "refs/remotes"])) return sha;
  if (shallow) {
    if (full) return sha;
    throw new TargetError(
      `Cannot tell whether commit ${sha.slice(0, SHORT)} is on the remote from this shallow clone. ` +
        "Run `git fetch --unshallow`, or pass the full SHA."
    );
  }
  throw new TargetError(
    `Commit ${sha.slice(0, SHORT)} is not on any remote branch you have fetched. ` +
      "Rafter scans the remote repository: push it first (or `git fetch` if it is already pushed)."
  );
}

/** One side of --base/--head, as the server takes it: a branch, a refs/heads/ or refs/tags/ name, or a full SHA. */
function resolveEndpoint(flag: string, value: string, repo: string, local: boolean, quiet: boolean): string {
  checkRev(flag, value);
  const isBranchRef = value.startsWith(HEADS);
  let name = isBranchRef ? value.slice(HEADS.length) : value;
  if (!name || NOT_A_REF.test(name)) throw new TargetError(`"${value}" is not a commit or branch name.`);
  if (name === "HEAD" || name === "@") throw new TargetError(`${flag} takes a branch name or a full SHA, not "${name}".`);
  if (!isBranchRef && FULL_SHA.test(name)) return resolveCommit(name, repo, local);
  if (!local || name.startsWith("refs/tags/")) return value;

  if (!isBranchRef) {
    checkAmbiguous(name);
    if (name.startsWith("origin/") && isRef(`refs/remotes/${name}`)) name = name.slice("origin/".length);
  }
  const remote = remoteBranchSha(name);
  const localSha = tryGit(["rev-parse", "--verify", "--quiet", HEADS + name]);
  if (!remote) {
    const known = isBranchRef || localSha || isRef(`refs/remotes/origin/${name}`);
    if (!known && SHORT_SHA.test(name) && isRef(`${name}^{commit}`)) return resolveCommit(name, repo, local);
    if (remote === null) {
      throw new TargetError(
        `Branch "${name}" does not exist on the remote (origin). Rafter scans the remote ` +
          `repository: push the branch first, or pass ${flag} with one that exists.` +
          (isRef(`refs/tags/${name}`) ? ` For the tag, pass refs/tags/${name}.` : "")
      );
    }
    return isBranchRef ? value : name;
  }
  if (flag === "--head" && localSha && localSha !== remote && !quiet) {
    console.error(`Note: local ${name} differs from origin/${name}; the scan covers the pushed commit ${remote.slice(0, 7)}.`);
  }
  return isBranchRef ? value : name;
}

/** The event that started this GitHub Actions run, or undefined when it cannot be read. */
function actionsEvent(): any {
  try {
    return JSON.parse(fs.readFileSync(process.env.GITHUB_EVENT_PATH ?? "", "utf-8"));
  } catch {
    return undefined;
  }
}

const isPrNumber = (n: unknown) => Number.isInteger(n) && (n as number) >= 1 && (n as number) < 2 ** 31;

/** The pull request a GitHub Actions run is for. */
function pullRequestFromActions(): number {
  if (process.env.GITHUB_ACTIONS !== "true") {
    throw new TargetError("--pr auto works only inside GitHub Actions. Pass the pull request number or URL.");
  }
  const number = actionsEvent()?.pull_request?.number;
  if (isPrNumber(number)) return number;
  const ref = Number((process.env.GITHUB_REF ?? "").match(/^refs\/pull\/([0-9]+)\//)?.[1]);
  if (isPrNumber(ref)) return ref;
  throw new TargetError("--pr auto found no pull request in this GitHub Actions run. Use it on pull_request events, or pass the number.");
}

/** The number --pr names, and the repository when it is a URL. */
function parsePr(pr: string): { number: number; repo?: string } {
  if (pr === "auto") return { number: pullRequestFromActions() };
  const url = pr.match(PR_URL);
  if (/^https?:\/\//i.test(pr) && !new RegExp(`^${GITHUB_URL}`, "i").test(pr)) {
    throw new TargetError(`--pr works with GitHub pull requests only, not "${shown(pr)}".`);
  }
  const digits = url ? url[2] : pr;
  const number = /^0*[1-9][0-9]{0,9}$/.test(digits) ? Number(digits) : 0;
  const repo = url ? repoSlug(url[1]) : undefined;
  if (!isPrNumber(number) || (url && !repo)) {
    throw new TargetError(`--pr takes a pull request number, a github.com pull request URL or "auto", not "${shown(pr)}".`);
  }
  return { number, repo };
}

/** The repository to scan as owner/repo: the one named, else the environment's or the checkout's. */
function targetRepo(opts: TargetOpts, prRepo?: string): string {
  const server = process.env.GITHUB_SERVER_URL;
  if (server && !/^https:\/\/github\.com\/*$/i.test(server)) {
    throw new TargetError(`${ONLY_GITHUB}, and this workflow runs on another server.`);
  }
  const named = prRepo || opts.repo;
  const origin = named ? undefined : tryGit(["remote", "get-url", "origin"]);
  if (origin && !githubRemote(origin)) {
    const provider = inferRemote(origin).provider;
    throw new TargetError(`${ONLY_GITHUB}, not ${provider === "github" ? "this checkout's origin" : provider}. Pass --repo <owner/repo>.`);
  }
  let repo: string;
  try {
    repo = detectRepo({ repo: named, quiet: opts.quiet, repoOnly: true }).repo!;
  } catch {
    throw new TargetError("Could not tell which GitHub repository to scan from this directory. Pass --repo <owner/repo>.");
  }
  const url = opts.repoUrl || (repo.includes("://") ? repo : "");
  const provider = opts.provider || (url ? inferRemote(url).provider : "github");
  if (provider !== "github") throw new TargetError(`${ONLY_GITHUB}, not ${provider}.`);
  const slug = repoSlug(repo);
  if (!slug) throw new TargetError("The repository must be owner/repo or a github.com URL.");
  return slug;
}

/** The head branch of the workflow's pull request, which must be in the repository being scanned. */
function workflowHead(repo: string): string | undefined {
  const branch = process.env.GITHUB_HEAD_REF;
  if (!branch) return undefined;
  const from = actionsEvent()?.pull_request?.head?.repo?.full_name;
  if (typeof from === "string" && from) {
    if (!sameRepo(from, repo)) {
      throw new TargetError(`The pull request's branch "${branch}" is in ${clean(from)}, not ${repo}. Use --pr auto.`);
    }
  } else if ((process.env.GITHUB_EVENT_NAME ?? "").startsWith("pull_request")) {
    throw new TargetError(`Cannot tell which repository the pull request's branch "${branch}" is in. Use --pr auto.`);
  }
  return HEADS + branch;
}

/** Turn the flags into the repository and the one request field that names the target. */
export function resolveTarget(opts: TargetOpts): ResolvedTarget {
  const kinds = [
    opts.pr !== undefined && "--pr",
    (opts.base !== undefined || opts.head !== undefined) && "--base/--head",
    opts.commit !== undefined && "--commit",
    opts.range !== undefined && "--range",
    opts.branch !== undefined && "--branch",
  ].filter(Boolean);
  if (kinds.length !== 1) {
    throw new TargetError(`Pass only one of --pr, --base/--head, --commit, --range or --branch (got ${kinds.join(", ")}).`);
  }

  const pr = opts.pr === undefined ? undefined : parsePr(opts.pr);
  if (pr?.repo && opts.repo && !sameRepo(pr.repo, opts.repo)) {
    throw new TargetError(`--pr names ${pr.repo}, but --repo names ${repoSlug(opts.repo) ?? "another repository"}.`);
  }
  const repo = targetRepo(opts, pr?.repo);

  // The workflow's pull request and branches belong to the workflow's repository.
  const workflowRepo = process.env.GITHUB_REPOSITORY;
  const inWorkflow = !workflowRepo || sameRepo(workflowRepo, repo);
  if (opts.pr === "auto" && !inWorkflow) {
    throw new TargetError(`--pr auto reads a pull request of ${workflowRepo}, but --repo names ${repo}.`);
  }
  if (pr) return { repo, target: { pull_request: pr.number } };

  const local = isCheckoutOf(repo);

  if (opts.commit !== undefined) {
    const shas = opts.commit.map((rev) => {
      checkRev("--commit", rev);
      return resolveCommit(rev, repo, local);
    });
    return { repo, target: { commits: [...new Set(shas)] } };
  }

  if (opts.range !== undefined) {
    if (opts.range.includes("...")) {
      throw new TargetError(
        `--range takes <base>..<head>, not "${opts.range}". To scan what one branch changes relative to another, use --base and --head.`
      );
    }
    const parts = opts.range.split("..");
    if (parts.length !== 2 || !parts[0] || !parts[1]) {
      throw new TargetError(`--range takes <base>..<head>, not "${opts.range}".`);
    }
    const [base, head] = parts.map((rev) => {
      checkRev("--range", rev);
      return local || FULL_SHA.test(rev) ? resolveCommit(rev, repo, local) : rev;
    });
    return { repo, target: { range: { base, head } } };
  }

  // A branch known from the workflow or from HEAD is looked up as refs/heads/,
  // where a tag of the same name does not matter, and sent by its plain name.
  const baseRef = inWorkflow ? process.env.GITHUB_BASE_REF : undefined;
  const base = opts.base ?? (baseRef ? HEADS + baseRef : undefined);
  if (base === undefined) {
    throw new TargetError("--base is required: it names the branch or commit to compare with.");
  }
  let head = opts.head ?? (inWorkflow ? workflowHead(repo) : undefined);
  if (head === undefined && local) {
    const current = tryGit(["symbolic-ref", "--quiet", "HEAD"]);
    if (current?.startsWith(HEADS)) head = current;
  }
  if (head === undefined) {
    throw new TargetError(
      local
        ? "Could not determine the current branch (detached HEAD). Pass --head explicitly."
        : `Pass --head explicitly: this directory is not a checkout of ${repo}.`
    );
  }
  const plain = (ref: string) => (ref.startsWith(HEADS) ? ref.slice(HEADS.length) : ref);
  const quiet = opts.quiet === true;
  const diff = {
    base: resolveEndpoint("--base", base, repo, local, quiet),
    head: resolveEndpoint("--head", head, repo, local, quiet),
  };
  if (opts.base === undefined) diff.base = plain(diff.base);
  if (opts.head === undefined) diff.head = plain(diff.head);
  if (plain(diff.base) === plain(diff.head)) {
    throw new TargetError(`--base and --head are both "${plain(diff.head)}", so there is nothing to compare.`);
  }
  return { repo, target: { [DIFF_FIELD]: diff } };
}

// ── Submitting ─────────────────────────────────────────────────────────

/** Refusals the caller can fix by asking for something else. */
export const INPUT_CODES = new Set([
  "TOO_MANY_COMMITS",
  "PR_NOT_FOUND",
  "COMMIT_NOT_FOUND",
  "NOTHING_TO_SCAN",
  "ORG_REQUIRED",
  "INVALID_TARGET",
  "INVALID_REF",
  "PROVIDER_UNSUPPORTED",
  "GITHUB_TOKEN_REQUIRED",
  "GITHUB_ACCESS_FAILED",
  "REPO_NOT_FOUND",
  "INVALID_SCAN_MODE",
  "CREDENTIAL_IN_REF",
  "NO_COMMON_HISTORY",
]);

// Control, invisible, line-separator, text-direction and tag characters, and lone surrogates.
const UNPRINTABLE =
  /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\u{e0000}-\u{e007f}]|\p{Cs}/gu;

/** Server text that keeps its lines, safe to print to a terminal. */
export function printable(text: string): string {
  return text.replace(UNPRINTABLE, (c) => (c === "\n" || c === "\t" ? c : ""));
}

/** A whole number, or undefined for anything else. */
export function whole(value: unknown): number | undefined {
  return Number.isSafeInteger(value) ? (value as number) : undefined;
}

/** Server text on one line, safe to print to a terminal. Empty for anything but text and whole numbers. */
export function clean(value: unknown): string {
  if (whole(value) !== undefined) return String(value);
  if (typeof value !== "string") return "";
  return value.replace(/[\t\r\n]+/g, " ").replace(UNPRINTABLE, "").trim();
}

/** The server's own explanation, from whichever field carries it. */
function serverWords(data: any): string {
  const raw = [data?.error, data?.error?.message, data?.message, data].map(clean).find(Boolean) ?? "";
  const chars = [...raw];
  return chars.length > 500 ? `${chars.slice(0, 500).join("")}...` : raw;
}

export function refusal(code: string, data: any): string {
  let message = `Scan refused (${code}): ${serverWords(data) || "no reason given"}`;
  if (code === "NOTHING_TO_SCAN") message += "\nNo scan ran, so this is not a clean result.";
  if (code === "GITHUB_TOKEN_REQUIRED") {
    message += "\nPass --github-token (or set RAFTER_GITHUB_TOKEN) with read access to the repository.";
  }
  return message;
}

export interface SubmitFailure {
  message: string;
  exitCode: number;
}

/** Why a submitted scan did not start, from the HTTP status and body. */
export function describeSubmitFailure(status: number, data: any, isTarget: boolean): SubmitFailure {
  const words = serverWords(data);
  const code = clean(data?.code) || clean(data?.error_code);
  if (isTarget && (code === "TARGET_SCANS_UNAVAILABLE" || (status === 400 && words === "Missing required fields."))) {
    return {
      message: "This server does not support pull request and commit scans yet. Nothing was scanned.",
      exitCode: EXIT_GENERAL_ERROR,
    };
  }
  if (INPUT_CODES.has(code)) return { message: refusal(code, data), exitCode: EXIT_SCAN_NOT_FOUND };
  if (status === 403) {
    if (data?.scan_mode || code === "QUOTA_EXCEEDED") {
      return { message: `${words || "Scan limit reached."}\nUpgrade your plan or wait for your quota to reset.`, exitCode: EXIT_QUOTA_EXHAUSTED };
    }
    if (words.includes("scope")) {
      return {
        message:
          "This API key only has read access.\n" +
          'To trigger scans, create a key with "Read & Scan" scope at https://rfrr.co/account',
        exitCode: EXIT_INSUFFICIENT_SCOPE,
      };
    }
    return { message: `Forbidden (403): ${words || "access denied"}`, exitCode: EXIT_INSUFFICIENT_SCOPE };
  }
  const empty = !data || (typeof data === "object" && Object.keys(data).length === 0);
  if (status === 429 && (empty || data.scan_mode || code === "QUOTA_EXCEEDED")) {
    return { message: "Quota exhausted", exitCode: EXIT_QUOTA_EXHAUSTED };
  }
  const label = code ? `HTTP ${status}, ${code}` : `HTTP ${status}`;
  return { message: `Scan not started (${label})${words ? `: ${words}` : ""}`, exitCode: EXIT_GENERAL_ERROR };
}

/**
 * Why a 2xx reply to a target request is not the scan that was asked for, or
 * undefined when it is. A server that ignores the target scans a branch, and
 * its reply has no `kind`.
 */
export function targetIgnored(data: any): string | undefined {
  const id = clean(data?.scan_id);
  if (!id) return "The server's reply has no scan id, so there is no result to wait for.";
  if (!["", "branch"].includes(clean(data.kind))) return undefined;
  return (
    `The server started scan ${id}, but not as a pull request or commit scan. ` +
    "It may not support them yet. That scan does not describe this change."
  );
}
