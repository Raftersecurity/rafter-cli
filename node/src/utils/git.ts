import { execFileSync, execSync } from "child_process";
import { readFileSync } from "fs";

export function git(cmd: string): string {
  return execSync(`git ${cmd}`, { stdio: ["ignore", "pipe", "ignore"] })
    .toString()
    .trim();
}

/**
 * Look up `branch` on the `origin` remote.
 *
 * Returns the remote commit SHA, `null` when the remote answered and has no
 * such branch, or `undefined` when it could not be asked (offline, auth
 * failure, timeout). Callers treat `undefined` as unknown and carry on.
 */
export function remoteBranchSha(branch: string, cwd?: string): string | null | undefined {
  try {
    const out = execFileSync(
      "git",
      ["ls-remote", "--exit-code", "--heads", "origin", `refs/heads/${branch}`],
      {
        cwd,
        stdio: ["ignore", "pipe", "ignore"],
        timeout: 15_000,
        env: { ...process.env, GIT_TERMINAL_PROMPT: "0" },
      }
    ).toString();
    return out.split(/\s+/)[0] || undefined;
  } catch (e: any) {
    // --exit-code: status 2 means the remote has no matching ref.
    return e?.status === 2 ? null : undefined;
  }
}

/**
 * Return the current branch name.
 *
 * Throws on a detached HEAD (or when there is no HEAD at all, e.g. an
 * empty repo) instead of falling back to a commit SHA or a hardcoded
 * default branch. Neither is a real branch: a SHA is guaranteed to 404 as
 * a "branch" on the backend, and a hardcoded default is a guess that is
 * often wrong and, even when right, doesn't reflect what is actually
 * checked out.
 */
export function safeBranch(gitFn: (c: string) => string): string {
  try {
    return gitFn("symbolic-ref --quiet --short HEAD");
  } catch {
    throw new Error(
      "Could not determine the current branch (detached HEAD or no commits yet). " +
        "Please pass --branch explicitly."
    );
  }
}

export type Provider = "github" | "gitlab" | "gitea" | "bitbucket";

const SCHEME_RE = /^(https?|ssh):\/\//i;

/**
 * Split a git remote URL into its host + owner/repo slug, handling
 * `https://[user[:token]@]host[:port]/owner/repo(.git)` (and http, ssh),
 * and the scp-like `[user@]host:owner/repo(.git)`. Returns null when the
 * URL can't be parsed into host + slug.
 *
 * Uses the URL parser (not a blanket ":" -> "/" substitution) so a colon
 * inside userinfo — `https://user:token@host/...`, a real shape for
 * CI-embedded credentials — is never mistaken for the scp host:path
 * separator. Getting this wrong is a security bug, not just a parsing
 * one: the naive substitution let `https://github.com:x@evil.com/a/b`
 * read as host `github.com` (an allowed host) with the real host,
 * evil.com, silently discarded.
 */
function splitRemote(url: string): { host: string; slug: string } | null {
  let rest: string;
  if (SCHEME_RE.test(url)) {
    let parsed: URL;
    try {
      parsed = new URL(url);
    } catch {
      return null;
    }
    if (!parsed.hostname) return null;
    rest = `${parsed.hostname}${parsed.pathname}`;
  } else if (url.includes(":")) {
    // scp-like: "[user@]host:owner/repo(.git)". The user (if any) is
    // whatever precedes the LAST "@" before this colon.
    const colonIdx = url.indexOf(":");
    const head = url.slice(0, colonIdx);
    const path = url.slice(colonIdx + 1);
    const atIdx = head.lastIndexOf("@");
    const host = atIdx === -1 ? head : head.slice(atIdx + 1);
    if (!host || host.includes("/")) return null;
    rest = `${host}/${path}`;
  } else {
    // No scheme, no ":" -- e.g. a bare filesystem path. Treated opaquely:
    // the leading segment stands in for "host" below, so it is rejected
    // unless it happens to equal a real host (it never will for a real
    // filesystem path).
    rest = url;
  }

  if (rest.endsWith(".git")) rest = rest.slice(0, -4);
  const parts = rest.split("/").filter((p) => p.length > 0);
  if (parts.length < 3) return null; // need host + owner + repo
  const host = parts[0];
  // GitLab projects nest under subgroups, so the whole path names the project.
  const slug = parts.slice(knownProviderForHost(host) === "gitlab" ? 1 : -2).join("/");
  return { host, slug };
}

/**
 * Map a git remote host to a provider we actually recognize. Unlike
 * providerForHost, returns null for a host we don't recognize instead of
 * defaulting to "github" — used where guessing is not safe.
 */
function knownProviderForHost(host: string): Provider | null {
  host = host.toLowerCase();
  if (host === "github.com") return "github";
  if (host === "gitlab.com" || host.endsWith(".gitlab.com")) return "gitlab";
  if (host === "bitbucket.org") return "bitbucket";
  if (host === "codeberg.org" || host === "gitea.com" || host.endsWith(".gitea.io")) return "gitea";
  return null;
}

/** A remote URL fit to print: CI checkouts carry their token in it. */
function withoutCredential(url: string): string {
  return url.replace(/^([a-z][a-z0-9+.-]*:\/\/)?[^/]*@/i, "$1");
}

/**
 * Parse a git remote URL into "owner/repo" format.
 *
 * Throws when the remote's host isn't one we recognize. Blindly slicing
 * the last two path segments of an arbitrary URL (the old behavior)
 * manufactures a wrong slug for anything that isn't GitHub/GitLab/
 * Bitbucket/Gitea shaped — e.g. an Azure DevOps remote
 * (`.../org/proj/_git/repo`) becomes `_git/repo`, and a bare filesystem
 * remote becomes `<parent-dir>/<repo>`. The backend turns that slug into
 * an invalid clone URL and 404s, burning a paid scan.
 */
export function parseRemote(url: string): string {
  const parts = splitRemote(url);
  if (!parts) {
    throw new Error(
      `Could not determine owner/repo from git remote "${withoutCredential(url)}". ` +
        "Please pass --repo and --branch explicitly."
    );
  }
  if (!knownProviderForHost(parts.host)) {
    throw new Error(
      `Unsupported git remote host "${parts.host}" (from "${withoutCredential(url)}"). ` +
        "Remote scans reach github.com, gitlab.com, bitbucket.org, gitea.com and codeberg.org only. " +
        "For a self-hosted server, `rafter secrets .` scans the files locally. " +
        "If this remote is an alias for one of those hosts, pass --repo and --branch."
    );
  }
  return parts.slug; // owner/repo
}

/**
 * Map a git remote host to a provider. `github` is the backward-compatible
 * default for any host we don't recognize — a GitHub user's request is
 * unaffected, and unknown self-hosted hosts fall back to the legacy behavior.
 * (Only used for the additive provider/repoUrl fields; parseRemote uses the
 * stricter knownProviderForHost and rejects what this would silently default.)
 */
export function providerForHost(host: string): Provider {
  return knownProviderForHost(host) ?? "github";
}

/**
 * Infer the provider and a canonical `https://<host>/<owner>/<repo>` clone URL
 * from a git remote (either scp-like `git@` or `https://` form). Falls back to
 * `{ provider: "github", repoUrl: undefined }` when the URL can't be parsed.
 */
export function inferRemote(url: string): { provider: Provider; repoUrl?: string } {
  const parts = splitRemote(url);
  if (!parts) return { provider: "github" };
  return {
    provider: providerForHost(parts.host),
    repoUrl: `https://${parts.host}/${parts.slug}`,
  };
}

interface CiCheckout {
  repo?: string;
  branch?: string;
  provider?: Provider;
  repo_url?: string;
}

const LOCAL_SCAN_HINT = "Use `rafter secrets .` to scan the checked-out files on the runner.";

/** A CI checkout on a host the Rafter backend cannot clone from. */
function hostedCheckout(host: string, repo: string): CiCheckout {
  const provider = knownProviderForHost(host);
  if (!provider) {
    throw new Error(
      `Rafter's remote scan cannot reach repositories on "${host}". It clones from github.com, ` +
        `gitlab.com, bitbucket.org, gitea.com and codeberg.org only. ${LOCAL_SCAN_HINT}`
    );
  }
  if (provider === "github") return { repo };
  return { repo, provider, repo_url: `https://${host}/${repo}` };
}

function forkError(kind: string): Error {
  return new Error(
    `This ${kind} comes from a fork. Rafter's remote scan reads branches of the base repository ` +
      `and cannot see the fork's code. ${LOCAL_SCAN_HINT}`
  );
}

/** Repository names are case-insensitive on every host we scan. */
const sameRepo = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();

/** Is this pull request from a fork, and is `target` the repository it was opened against? */
function isForkPullRequest(env: NodeJS.ProcessEnv, target: string): boolean {
  if (!env.GITHUB_EVENT_PATH) return false;
  try {
    const event = JSON.parse(readFileSync(env.GITHUB_EVENT_PATH, "utf-8"));
    const head = event?.pull_request?.head?.repo?.full_name;
    const base = event?.pull_request?.base?.repo?.full_name ?? env.GITHUB_REPOSITORY;
    return typeof head === "string" && !sameRepo(head, base) && sameRepo(target, base);
  } catch {
    return false;
  }
}

/**
 * What the CI provider says is being built. CI checkouts are usually detached,
 * and a pull request's ref name is a merge ref that no branch carries, so the
 * provider's variables are read before git is asked.
 *
 * `repo` is the repository named with --repo. The job's host and fork status
 * describe the job's own repository, so they never stop a scan of another one.
 */
function ciCheckout(env: NodeJS.ProcessEnv, needBranch: boolean, repo?: string): CiCheckout {
  if (env.GITHUB_REPOSITORY) {
    if (needBranch && env.GITHUB_HEAD_REF && isForkPullRequest(env, repo || env.GITHUB_REPOSITORY)) {
      throw forkError("pull request");
    }
    const branch = branchFromEnv(env);
    if (repo) return { repo, branch };
    let host = "github.com";
    try {
      if (env.GITHUB_SERVER_URL) host = new URL(env.GITHUB_SERVER_URL).hostname;
    } catch { /* keep github.com */ }
    return { ...hostedCheckout(host, env.GITHUB_REPOSITORY), branch };
  }
  // No provider sets CI_REPOSITORY itself, so it names a repository like --repo.
  const named = repo || env.CI_REPOSITORY;
  const isOther = (jobRepo: string) => !!named && (!!repo || !sameRepo(named, jobRepo));
  if (env.GITLAB_CI && env.CI_PROJECT_PATH) {
    const project = env.CI_MERGE_REQUEST_SOURCE_PROJECT_PATH || env.CI_PROJECT_PATH;
    const branch = env.CI_MERGE_REQUEST_SOURCE_BRANCH_NAME || env.CI_COMMIT_BRANCH || env.CI_COMMIT_TAG;
    if (isOther(project)) return { repo: named, branch };
    return { ...hostedCheckout(env.CI_SERVER_HOST || "gitlab.com", project), branch };
  }
  if (env.BITBUCKET_REPO_FULL_NAME) {
    const branch = env.BITBUCKET_BRANCH || env.BITBUCKET_TAG;
    if (isOther(env.BITBUCKET_REPO_FULL_NAME)) return { repo: named, branch };
    return { ...hostedCheckout("bitbucket.org", env.BITBUCKET_REPO_FULL_NAME), branch };
  }
  if (env.CIRCLECI) {
    // CircleCI sets CIRCLE_PR_NUMBER only for a fork's pull request.
    const jobRepo = `${env.CIRCLE_PROJECT_USERNAME}/${env.CIRCLE_PROJECT_REPONAME}`;
    if (needBranch && env.CIRCLE_PR_NUMBER && (!named || sameRepo(named, jobRepo))) {
      throw forkError("pull request");
    }
    return { repo: named, branch: env.CIRCLE_BRANCH || env.CIRCLE_TAG };
  }
  return {
    repo: named,
    branch: env.GITHUB_REF_NAME || env.CI_COMMIT_BRANCH || env.CI_BRANCH,
  };
}

/** The branch or tag a CI provider names, if any. */
export function branchFromEnv(env: NodeJS.ProcessEnv = process.env): string | undefined {
  return (
    env.GITHUB_HEAD_REF || env.GITHUB_REF_NAME || env.CI_MERGE_REQUEST_SOURCE_BRANCH_NAME ||
    env.CI_COMMIT_BRANCH || env.CI_COMMIT_TAG || env.BITBUCKET_BRANCH || env.BITBUCKET_TAG ||
    env.CIRCLE_BRANCH || env.CIRCLE_TAG || env.CI_BRANCH
  );
}

export interface DetectedRepo {
  repo?: string;
  branch?: string;
  provider?: Provider;
  repo_url?: string;
  /** Both repo and branch came from the local checkout (origin + HEAD). */
  local_branch?: boolean;
}

const AUTO_DETECT_FAILURE =
  "Could not auto-detect Git repository. Please pass --repo and --branch explicitly.";

export function detectRepo(opts: { repo?: string; branch?: string; quiet?: boolean }): DetectedRepo {
  // Both explicit — return them as-is. No provider/repo_url is inferred here;
  // the caller's --provider/--repo-url flags fill that in when needed.
  if (opts.repo && opts.branch) return { repo: opts.repo, branch: opts.branch };
  const ci = ciCheckout(process.env, !opts.branch, opts.repo);
  let repoSlug = opts.repo || ci.repo;
  let branch = opts.branch || ci.branch;
  // The CI host describes the CI repository, not one named with --repo.
  let provider: Provider | undefined = opts.repo ? undefined : ci.provider;
  let repoUrl: string | undefined = opts.repo ? undefined : ci.repo_url;

  if (repoSlug && branch) {
    return { repo: repoSlug, branch, provider, repo_url: repoUrl };
  }

  let insideRepo: boolean;
  try {
    insideRepo = git("rev-parse --is-inside-work-tree") === "true";
  } catch {
    insideRepo = false;
  }
  if (!insideRepo) {
    throw new Error(AUTO_DETECT_FAILURE);
  }

  // Read the remote once when we need to detect the slug, and reuse it to
  // infer the provider + canonical clone URL. When repo/branch come from
  // env (CI), we never touch git here — behavior is byte-identical.
  // A rejection from parseRemote (unrecognized host) is deliberately NOT
  // swallowed into the generic message below — it names the offending
  // remote, which is the actionable part.
  const repoFromOrigin = !repoSlug;
  if (!repoSlug) {
    let remoteUrl: string;
    try {
      remoteUrl = git("remote get-url origin");
    } catch {
      throw new Error(AUTO_DETECT_FAILURE);
    }
    repoSlug = parseRemote(remoteUrl);
    const inferred = inferRemote(remoteUrl);
    provider = inferred.provider;
    repoUrl = inferred.repoUrl;
  }

  const localBranch = repoFromOrigin && !branch;
  if (!branch) {
    branch = safeBranch(git);
  }

  if ((!opts.repo || !opts.branch) && !opts.quiet) {
    console.error(`Repo auto-detected: ${repoSlug} @ ${branch} (note: scanning remote)`);
  }
  return { repo: repoSlug, branch, provider, repo_url: repoUrl, local_branch: localBranch };
}
