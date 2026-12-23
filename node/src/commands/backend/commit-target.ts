import { execFileSync } from "child_process";
import fs from "fs";
import {
  EXIT_SUCCESS,
  EXIT_GENERAL_ERROR,
  EXIT_SCAN_NOT_FOUND,
  EXIT_QUOTA_EXHAUSTED,
  EXIT_INSUFFICIENT_SCOPE,
  EXIT_INCOMPLETE,
  writePayload,
} from "../../utils/api.js";
import { detectRepo, inferRemote, parseRemote, remoteBranchSha } from "../../utils/git.js";

/**
 * Scanning a change instead of a branch: a pull request, the difference
 * between two branches, a list of commits, or a commit range (sable-aytn).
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

/** Decides the exit code of a finished target scan. */
export interface TargetGate {
  failOn: string;
  allowPartial: boolean;
}

export interface ResolvedTarget {
  repo: string;
  /** The one request field that names the target. */
  target: Record<string, unknown>;
}

/** Input the CLI rejects before the API is called; exits 2. */
export class TargetError extends Error {}

const FULL_SHA = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i;
const SHORT_SHA = /^[0-9a-f]{4,64}$/i;
const PR_URL = /^https?:\/\/(?:www\.)?github\.com\/([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)\/pull\/([0-9]+)(?:[/?#].*)?$/i;
// What `git check-ref-format` never allows in a branch name. `*`, `?` and `[`
// would also act as patterns in `git ls-remote`.
const NOT_A_REF = /[\x00-\x20\x7f~^:?*[\\]|\.\.|@\{/;

const SHORT = 12;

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

/** `owner/repo` for comparison; --repo also takes a github.com URL. */
function repoKey(repo: string): string {
  return repo.replace(/^https?:\/\/(?:www\.)?github\.com\//i, "").replace(/\/+$/, "").replace(/\.git$/i, "").toLowerCase();
}

/**
 * True when the current directory is a checkout of `repo`. Only then do local
 * branches and commits say anything about the repository being scanned.
 */
function isCheckoutOf(repo: string): boolean {
  if (tryGit(["rev-parse", "--is-inside-work-tree"]) !== "true") return false;
  const url = tryGit(["remote", "get-url", "origin"]);
  if (!url || inferRemote(url).provider !== "github") return false;
  try {
    return repoKey(parseRemote(url)) === repoKey(repo);
  } catch {
    return false;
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
  if (tryGit(["branch", "-r", "--contains", sha])) return sha;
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

/** One side of --base/--head: a branch name as typed, or a full SHA. */
function resolveEndpoint(flag: string, value: string, repo: string, local: boolean, quiet: boolean, hint = ""): string {
  checkRev(flag, value);
  if (NOT_A_REF.test(value)) throw new TargetError(`"${value}" is not a commit or branch name.`);
  if (FULL_SHA.test(value)) return resolveCommit(value, repo, local);
  if (!local) return value;

  let name = value;
  if (name.startsWith("origin/") && tryGit(["rev-parse", "--verify", "--quiet", `refs/remotes/${name}`])) {
    name = name.slice("origin/".length);
  }
  const remote = remoteBranchSha(name);
  const localSha = tryGit(["rev-parse", "--verify", "--quiet", `refs/heads/${name}`]);
  if (!remote) {
    const isBranch = localSha || tryGit(["rev-parse", "--verify", "--quiet", `refs/remotes/origin/${name}`]);
    if (!isBranch && SHORT_SHA.test(name) && tryGit(["rev-parse", "--verify", "--quiet", `${name}^{commit}`])) {
      return resolveCommit(name, repo, local);
    }
    if (remote === null) {
      throw new TargetError(
        `Branch "${name}" does not exist on the remote (origin). Rafter scans the remote ` +
          `repository: push the branch first, or pass ${flag} with one that exists.${hint}`
      );
    }
    return name;
  }
  if (flag === "--head" && localSha && localSha !== remote && !quiet) {
    console.error(`Note: local ${name} differs from origin/${name}; the scan covers the pushed commit ${remote.slice(0, 7)}.`);
  }
  return name;
}

/** The pull request a GitHub Actions run is for. */
function pullRequestFromActions(): number {
  if (process.env.GITHUB_ACTIONS !== "true") {
    throw new TargetError("--pr auto works only inside GitHub Actions. Pass the pull request number or URL.");
  }
  try {
    const n = JSON.parse(fs.readFileSync(process.env.GITHUB_EVENT_PATH ?? "", "utf-8"))?.pull_request?.number;
    if (Number.isInteger(n) && n > 0) return n;
  } catch {
    // No readable event file; the ref below may still name the pull request.
  }
  const ref = (process.env.GITHUB_REF ?? "").match(/^refs\/pull\/([0-9]+)\//);
  if (ref) return Number(ref[1]);
  throw new TargetError("--pr auto found no pull request in this GitHub Actions run. Use it on pull_request events, or pass the number.");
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

  let number: number | undefined;
  let prRepo: string | undefined;
  if (opts.pr === "auto") {
    number = pullRequestFromActions();
  } else if (opts.pr !== undefined) {
    const url = opts.pr.match(PR_URL);
    if (!url && /^https?:\/\//i.test(opts.pr) && !/^https?:\/\/(?:www\.)?github\.com\//i.test(opts.pr)) {
      throw new TargetError(`--pr works with GitHub pull requests only, not "${opts.pr}".`);
    }
    const digits = url ? url[2] : opts.pr;
    number = /^[0-9]+$/.test(digits) ? Number(digits) : 0;
    if (number < 1 || number > 2 ** 31 - 1) {
      throw new TargetError(`--pr takes a pull request number, a github.com pull request URL or "auto", not "${opts.pr}".`);
    }
    prRepo = url?.[1];
    if (prRepo && opts.repo && repoKey(prRepo) !== repoKey(opts.repo)) {
      throw new TargetError(`--pr names ${prRepo}, but --repo names ${opts.repo}.`);
    }
  }

  let repo: string;
  let detectedUrl: string | undefined;
  try {
    const detected = detectRepo({ repo: prRepo ?? opts.repo, quiet: opts.quiet, repoOnly: true });
    repo = detected.repo!;
    detectedUrl = detected.repo_url;
  } catch {
    throw new TargetError("Could not tell which GitHub repository to scan from this directory. Pass --repo <owner/repo>.");
  }
  const url = opts.repoUrl ?? (repo.includes("://") ? repo : detectedUrl);
  const provider = opts.provider ?? (url ? inferRemote(url).provider : "github");
  if (provider !== "github") {
    throw new TargetError(`--pr, --base/--head, --commit and --range work with GitHub repositories only, not ${provider}.`);
  }

  // The workflow's pull request and branches belong to the workflow's repository.
  const workflowRepo = process.env.GITHUB_REPOSITORY;
  const inWorkflow = !workflowRepo || repoKey(workflowRepo) === repoKey(repo);

  if (opts.pr === "auto" && !inWorkflow) {
    throw new TargetError(`--pr auto reads a pull request of ${workflowRepo}, but --repo names ${repo}.`);
  }
  if (number !== undefined) return { repo, target: { pull_request: number } };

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

  const envHead = inWorkflow ? process.env.GITHUB_HEAD_REF || undefined : undefined;
  const envBase = inWorkflow ? process.env.GITHUB_BASE_REF || undefined : undefined;
  const base = opts.base ?? envBase;
  if (base === undefined) {
    throw new TargetError("--base is required: it names the branch or commit to compare with.");
  }
  const head = opts.head ?? envHead ?? (local ? tryGit(["symbolic-ref", "--quiet", "--short", "HEAD"]) : undefined);
  if (head === undefined) {
    throw new TargetError(
      local
        ? "Could not determine the current branch (detached HEAD). Pass --head explicitly."
        : `Pass --head explicitly: this directory is not a checkout of ${repo}.`
    );
  }
  const quiet = opts.quiet === true;
  const fork = opts.head === undefined && envHead ? " For a pull request from a fork, use --pr." : "";
  const diff = {
    base: resolveEndpoint("--base", base, repo, local, quiet),
    head: resolveEndpoint("--head", head, repo, local, quiet, fork),
  };
  if (diff.base === diff.head) {
    throw new TargetError(`--base and --head are both "${diff.head}", so there is nothing to compare.`);
  }
  return { repo, target: { [DIFF_FIELD]: diff } };
}

// ── Submitting ─────────────────────────────────────────────────────────

/** Refusals the caller can fix by asking for something else. */
const INPUT_CODES = new Set([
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
]);

// Control, line-separator and text-direction characters, and lone surrogates.
const UNPRINTABLE = /[\u0000-\u001f\u007f-\u009f\u200e\u200f\u2028-\u202e\u2066-\u2069]|\p{Cs}/gu;

/** Server text that keeps its lines, safe to print to a terminal. */
export function printable(text: string): string {
  return text.replace(UNPRINTABLE, (c) => (c === "\n" || c === "\t" ? c : ""));
}

/** Server text on one line, safe to print to a terminal. Empty for anything but text and whole numbers. */
export function clean(value: unknown): string {
  if (Number.isInteger(value)) return String(value);
  if (typeof value !== "string") return "";
  return value.replace(/[\t\r\n]+/g, " ").replace(UNPRINTABLE, "").trim();
}

/** The server's own explanation, from whichever field carries it. */
function serverWords(data: any): string {
  const raw = [data?.error, data?.error?.message, data?.message, data].map(clean).find(Boolean) ?? "";
  const chars = [...raw];
  return chars.length > 500 ? `${chars.slice(0, 500).join("")}...` : raw;
}

function refusal(code: string, data: any): string {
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
  if (status === 429 && (!words || data?.scan_mode || /quota|scan limit/i.test(`${code} ${words}`))) {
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
  if (isTargetScan(data)) return undefined;
  return (
    `The server started scan ${id}, but not as a pull request or commit scan. ` +
    "It may not support them yet. That scan does not describe this change."
  );
}

// ── Results ────────────────────────────────────────────────────────────

/** True for the payload of a pull request, diff, commits or range scan. */
export function isTargetScan(data: any): boolean {
  const kind = clean(data?.kind);
  return (kind !== "" && kind !== "branch") || Array.isArray(data?.comparisons);
}

const IN_PROGRESS = ["queued", "pending", "processing"];

const THRESHOLD = new Map([["note", 1], ["low", 1], ["warning", 2], ["medium", 2], ["error", 3], ["high", 3], ["critical", 4]]);

/** True for a level --fail-on takes. */
export function isFailOn(level: string): boolean {
  return level === "never" || THRESHOLD.has(level);
}

// `error` without a more precise label may be a critical finding.
const FINDING_RANK = new Map([...THRESHOLD, ["error", 4], ["moderate", 2]] as [string, number][]);

function severityRank(f: any): number {
  for (const s of [f?.severity_label, f?.severity]) {
    const rank = FINDING_RANK.get(clean(s).toLowerCase());
    if (rank !== undefined) return rank;
  }
  return Infinity;
}

const list = (v: unknown): any[] => (Array.isArray(v) ? v : []);

/** How many findings a result reports, or undefined when it does not say. */
function count(data: any, field: string): number | undefined {
  const n = data?.comparison_summary?.[field];
  if (Number.isInteger(n)) return n;
  return Array.isArray(data?.[field]) ? data[field].length : undefined;
}

/**
 * A later commit in a range can remove what an earlier one added. A secret is
 * still in the history, so it counts; other findings are gone.
 */
function countsTowardGate(f: any): boolean {
  const category = clean(f?.category).toLowerCase();
  return !clean(f?.resolved_in) || category === "" || category === "secret";
}

function isIncomplete(data: any): boolean {
  return (
    data?.status !== "completed" ||
    data?.partial === true ||
    data?.warning_code === "SCAN_PARTIAL" ||
    list(data?.units).some((u) => u?.status !== "completed" || u?.partial === true) ||
    list(data?.comparisons).some((c) => c?.comparison !== undefined && c?.comparison !== "compared")
  );
}

/**
 * True when a failed scan compared nothing in full, so it says nothing about
 * the change. --allow-partial accepts gaps, not that.
 */
function comparedNothing(data: any): boolean {
  if (data?.status !== "failed") return false;
  if (Array.isArray(data?.comparisons)) return !data.comparisons.some((c: any) => c?.comparison === "compared");
  return !list(data?.units).some((u) => u?.role !== "base" && u?.status === "completed" && u?.partial !== true);
}

const cell = (v: unknown) => clean(v).replace(/\|/g, "\\|");
const short = (v: unknown) => clean(v).slice(0, SHORT);

function endpoint(v: any): string {
  const ref = clean(typeof v === "string" ? v : v?.ref);
  const sha = short(v?.sha);
  if (!ref || FULL_SHA.test(ref)) return sha || short(ref);
  return sha ? `${ref} (${sha})` : ref;
}

function describeTarget(data: any): string {
  const base = endpoint(data?.base);
  const head = endpoint(data?.head);
  const ends = base && head ? `${base}${data?.kind === "range" ? ".." : "..."}${head}` : "";
  const pr = clean(data?.pr_number);
  if (pr) return `pull request #${pr}${ends ? `, ${ends}` : ""}`;
  return ends || clean(data?.label) || clean(data?.kind) || "commits";
}

function findingLine(f: any, note = ""): string {
  const line = clean(f?.line_start);
  const file = clean(f?.file_path);
  const parts = [
    `**${clean(f?.severity_label) || clean(f?.severity) || "unknown severity"}**`,
    clean(f?.rule_id),
    file && (line ? `${file}:${line}` : file),
  ].filter(Boolean);
  const title = clean(f?.title);
  return `- ${parts.join(" ")}${title ? `: ${title}` : ""}${note}`;
}

/** Says which merge commits were left out, or "" when none were. */
export function skippedMerges(data: any): string {
  const shas = list(data?.skipped_merges).map(short);
  if (!shas.length) return "";
  return (
    `${shas.length} merge commit(s) were not scanned on their own: ${shas.join(", ")}. ` +
    "Use --base and --head to cover changes made in a merge."
  );
}

/** Markdown for a target scan, for when the server sends none. */
export function renderTargetScan(data: any): string {
  const out = [`# Rafter scan: ${describeTarget(data)}`, ""];
  if (IN_PROGRESS.includes(data?.status)) {
    out.push(`Status: ${data.status}. There are no results yet.`, "");
    return out.join("\n");
  }

  const incomplete = isIncomplete(data);
  const said = (field: string) => count(data, field) ?? "unknown";
  out.push(
    `${said("introduced")} introduced, ${said("resolved")} resolved, ${count(data, "suppressed") ?? 0} suppressed by .rafter.yml` +
      `${incomplete ? " (INCOMPLETE)" : ""}.`,
    "",
    "This covers only the change. It is not a scan of the whole repository.",
    ""
  );
  const moved = count(data, "moved") ?? 0;
  if (moved > 0) out.push(`${moved} finding(s) moved to another place, which is neither introduced nor resolved.`, "");
  const merges = skippedMerges(data);
  if (merges) out.push(merges, "");
  if (incomplete) {
    out.push("**Not all of the change was scanned completely. Findings may be missing, so do not treat this result as clean.**", "");
  }

  const units = list(data?.units);
  if (units.length) {
    out.push("| Commit | Role | Status |", "|---|---|---|");
    for (const u of units) {
      const status = u?.status === "completed" && u?.partial === true ? "PARTIAL" : (cell(u?.status) || "unknown").toUpperCase();
      out.push(`| ${short(u?.sha)} | ${cell(u?.role)} | ${status} |`);
    }
    out.push("");
  }

  const byCommit = new Map<string, any[]>();
  for (const f of list(data?.introduced)) {
    const sha = short(f?.introduced_in);
    byCommit.set(sha, [...(byCommit.get(sha) ?? []), f]);
  }
  for (const [sha, findings] of byCommit) {
    out.push(sha ? `## Introduced in ${sha}` : "## Introduced", "");
    for (const f of findings) {
      const later = short(f?.resolved_in);
      out.push(findingLine(f, later ? ` (resolved later in ${later})` : ""));
    }
    out.push("");
  }
  const resolved = list(data?.resolved);
  if (resolved.length) {
    out.push("## Resolved", "");
    for (const f of resolved) {
      const sha = short(f?.resolved_in);
      out.push(findingLine(f, sha ? ` (in ${sha})` : ""));
    }
    out.push("");
  }
  const suppressed = list(data?.suppressed);
  if (suppressed.length) {
    out.push("## Suppressed by .rafter.yml", "");
    for (const f of suppressed) {
      const sha = short(f?.suppressed_in);
      out.push(findingLine(f, sha ? ` (in ${sha})` : ""));
    }
    out.push("");
  }
  return out.join("\n");
}

function printTargetFailure(data: any): void {
  const code = clean(data?.error_code) || clean(data?.code);
  const words = clean(data?.error);
  console.error(`Scan failed${code ? ` (${code})` : ""}${words ? `: ${words}` : ""}`);
  if (data?.retryable === true) console.error("This failure is retryable: start a new scan with `rafter run`.");
}

/**
 * Print a target scan and return its exit code. Without --fail-on: 1 when the
 * scan failed, else 0. With it: 1 when the change introduced a finding at or
 * above the level, EXIT_INCOMPLETE when the result cannot rule that out.
 */
export function reportTargetScan(data: any, fmt: string, quiet?: boolean, gate?: TargetGate): number {
  const failed = data?.status === "failed";
  const empty = failed && !Array.isArray(data?.units) && !Array.isArray(data?.introduced);
  if (!empty && fmt === "md") {
    const md = typeof data?.markdown === "string" && data.markdown
      ? printable(data.markdown)
      : renderTargetScan(data);
    process.stdout.write(md.endsWith("\n") ? md : `${md}\n`);
  } else if (fmt !== "md") {
    writePayload(data, fmt, quiet);
  }
  if (IN_PROGRESS.includes(data?.status)) return EXIT_SUCCESS;

  const suppressed = count(data, "suppressed") ?? 0;
  if (suppressed > 0) console.error(`${suppressed} finding(s) in this change are suppressed by .rafter.yml.`);
  const merges = skippedMerges(data);
  if (merges) console.error(merges);

  if (empty) {
    const code = clean(data?.error_code) || clean(data?.code);
    if (INPUT_CODES.has(code)) {
      console.error(refusal(code, data));
      return EXIT_SCAN_NOT_FOUND;
    }
    printTargetFailure(data);
    return EXIT_GENERAL_ERROR;
  }

  const incomplete = isIncomplete(data);
  if (failed) printTargetFailure(data);
  if (incomplete) {
    const missing = list(data?.missing_scanners).map(clean).filter(Boolean);
    console.error(
      "Warning: Not all of the change was scanned completely, so findings may be missing." +
        (missing.length ? ` Scanners that did not finish: ${missing.join(", ")}.` : "") +
        " Do not treat this result as clean."
    );
  }
  if (!gate || gate.failOn === "never") return failed ? EXIT_GENERAL_ERROR : EXIT_SUCCESS;

  const introduced = list(data?.introduced);
  const failing = introduced.filter((f) => countsTowardGate(f) && severityRank(f) >= THRESHOLD.get(gate.failOn)!).length;
  if (failing > 0) {
    console.error(`${failing} introduced finding(s) at or above --fail-on ${gate.failOn}.`);
    return EXIT_GENERAL_ERROR;
  }
  if (!Array.isArray(data?.introduced) || (count(data, "introduced") ?? 0) > introduced.length) {
    console.error("The result does not list every introduced finding, so --fail-on cannot be checked (exit 6).");
    return EXIT_INCOMPLETE;
  }
  if (comparedNothing(data)) {
    console.error("Nothing in this change was compared completely, so --fail-on cannot be checked (exit 6).");
    return EXIT_INCOMPLETE;
  }
  if (incomplete && !gate.allowPartial) {
    console.error("An incomplete scan cannot pass --fail-on (exit 6). Pass --allow-partial to accept it.");
    return EXIT_INCOMPLETE;
  }
  return EXIT_SUCCESS;
}
