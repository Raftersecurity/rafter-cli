import { execFileSync } from "child_process";

/**
 * Scanning a pull request, one commit, a list of commits, or a commit range
 * (sable-aytn). The server contract is securable-bolt #180: POST
 * /api/static/scan takes exactly one of `commit`, `pull_request`, `commits`
 * or `range`, and rejects short SHAs.
 */
export type CommitTarget =
  | { commit: string }
  | { pull_request: number }
  | { commits: string[] }
  | { range: { base: string; head: string } };

export interface CommitTargetOpts {
  pr?: string;
  commit?: string;
  commits?: string;
  range?: string;
}

/** A target the CLI can reject before the API is called; exits 2. */
export class TargetError extends Error {}

const FULL_SHA = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;
const PR_URL = /^https?:\/\/github\.com\/([^/]+\/[^/]+)\/pull\/(\d+)\/?$/;

type Git = (args: string[]) => string;

const runGit: Git = (args) =>
  execFileSync("git", args, { stdio: ["ignore", "pipe", "ignore"] }).toString().trim();

function tryGit(g: Git, args: string[]): string | undefined {
  try {
    return g(args);
  } catch {
    return undefined;
  }
}

/** True when any of the commit-scan flags was given. */
export function hasCommitTarget(opts: CommitTargetOpts): boolean {
  return [opts.pr, opts.commit, opts.commits, opts.range].some((v) => v !== undefined);
}

/**
 * Turn the flags into the request field. Inside a checkout, every SHA is
 * expanded locally and must be reachable from a remote-tracking branch: the
 * worker fetches by SHA from the remote, so an unpushed commit would fail
 * there after quota was reserved. Outside a checkout, commits must already be
 * full SHAs; range endpoints are sent as given for the server to resolve.
 *
 * Returns the target and, for a PR given as a URL, the repo it names.
 */
export function resolveCommitTarget(
  opts: CommitTargetOpts,
  g: Git = runGit,
): { target: CommitTarget; repo?: string } {
  const given = (["pr", "commit", "commits", "range"] as const).filter((k) => opts[k] !== undefined);
  if (given.length !== 1) {
    throw new TargetError(`Pass only one of --pr, --commit, --commits, --range (got ${given.map((k) => `--${k}`).join(", ")}).`);
  }

  if (opts.pr !== undefined) {
    const url = opts.pr.match(PR_URL);
    const n = Number(url ? url[2] : opts.pr);
    if (!Number.isInteger(n) || n < 1 || n > 2 ** 31 - 1 || !(url || /^\d+$/.test(opts.pr))) {
      throw new TargetError(`--pr takes a pull request number or a github.com pull request URL, not "${opts.pr}".`);
    }
    return { target: { pull_request: n }, repo: url ? url[1] : undefined };
  }

  const inCheckout = tryGit(g, ["rev-parse", "--is-inside-work-tree"]) === "true";
  const shallow = inCheckout && tryGit(g, ["rev-parse", "--is-shallow-repository"]) === "true";

  const expand = (rev: string): string => {
    if (!rev) throw new TargetError("Empty commit in the target.");
    // A rev is handed to git as an argument; one starting with "-" would be read as an option.
    if (rev.startsWith("-")) throw new TargetError(`"${rev}" is not a commit.`);
    if (!inCheckout) {
      if (FULL_SHA.test(rev)) return rev;
      throw new TargetError(`"${rev}" is not a full commit SHA. Outside a git checkout, pass full 40-character SHAs.`);
    }
    const sha = tryGit(g, ["rev-parse", "--verify", "--quiet", `${rev}^{commit}`]);
    if (!sha) {
      throw new TargetError(
        shallow
          ? `Cannot resolve "${rev}" in this shallow clone. Run \`git fetch --unshallow\`, or pass the full SHA.`
          : `Cannot resolve "${rev}" to a commit in this checkout.`,
      );
    }
    const onRemote = tryGit(g, ["branch", "-r", "--contains", sha]);
    if (!onRemote) {
      throw new TargetError(
        `Commit ${sha.slice(0, 12)} is not on any remote branch you have fetched. ` +
          "Rafter scans the remote repository: push it first (or `git fetch` if it is already pushed).",
      );
    }
    return sha;
  };

  if (opts.commit !== undefined) return { target: { commit: expand(opts.commit.trim()) } };
  if (opts.commits !== undefined) {
    const list = opts.commits.split(",").map((s) => s.trim()).filter(Boolean);
    if (list.length === 0) throw new TargetError("--commits needs at least one commit.");
    return { target: { commits: list.map(expand) } };
  }

  const parts = opts.range!.split("..");
  if (parts.length !== 2 || opts.range!.includes("...") || !parts[0] || !parts[1]) {
    throw new TargetError(`--range takes <base>..<head>, not "${opts.range}".`);
  }
  if (!inCheckout) return { target: { range: { base: parts[0], head: parts[1] } } };
  return { target: { range: { base: expand(parts[0]), head: expand(parts[1]) } } };
}

const RANK: Record<string, number> = { note: 1, warning: 2, error: 3 };

export interface CommitScanVerdict {
  /** Introduced findings at or above the threshold. */
  failing: number;
  /** The result does not cover every unit completely. */
  incomplete: boolean;
}

/** What a finished commit scan means for CI. `failOn` is error | warning | note | never. */
export function commitScanVerdict(data: any, failOn: string): CommitScanVerdict {
  const min = failOn === "never" ? Infinity : RANK[failOn] ?? RANK.error;
  const introduced: any[] = Array.isArray(data?.introduced) ? data.introduced : [];
  const failing = introduced.filter((f) => (RANK[f?.severity] ?? RANK.error) >= min).length;
  const units: any[] = Array.isArray(data?.units) ? data.units : [];
  const incomplete =
    data?.status === "failed" ||
    data?.partial === true ||
    data?.warning_code === "SCAN_PARTIAL" ||
    units.some((u) => u?.status !== "completed" || u?.partial === true);
  return { failing, incomplete };
}

/** Markdown for a commit scan: per-commit status, then what each commit introduced. */
export function renderCommitScanMd(data: any): string {
  const units: any[] = Array.isArray(data?.units) ? data.units : [];
  const introduced: any[] = Array.isArray(data?.introduced) ? data.introduced : [];
  const resolved: any[] = Array.isArray(data?.resolved) ? data.resolved : [];
  const out: string[] = [];
  out.push(`# Rafter ${data?.kind ?? "commit"} scan${data?.pr_number ? ` — PR #${data.pr_number}` : ""}`, "");
  out.push(`${introduced.length} introduced, ${resolved.length} resolved.`, "");
  if (units.length) {
    out.push("| Commit | Role | Status |", "|---|---|---|");
    for (const u of units) {
      const status = u?.status === "completed" && u?.partial ? "PARTIAL" : String(u?.status ?? "unknown").toUpperCase();
      out.push(`| ${String(u?.sha ?? "").slice(0, 12)} | ${u?.role ?? ""} | ${status} |`);
    }
    out.push("");
  }
  const byCommit = new Map<string, any[]>();
  for (const f of introduced) {
    const k = String(f?.introduced_in ?? "unknown");
    if (!byCommit.has(k)) byCommit.set(k, []);
    byCommit.get(k)!.push(f);
  }
  for (const [sha, list] of byCommit) {
    out.push(`## Introduced in ${sha.slice(0, 12)}`, "");
    for (const f of list) {
      const loc = f?.file_path ? `${f.file_path}${f.line_start ? `:${f.line_start}` : ""}` : "";
      out.push(`- **${f?.severity ?? "error"}** ${f?.rule_id ?? ""} ${loc} — ${f?.title ?? ""}`.trimEnd());
    }
    out.push("");
  }
  return out.join("\n");
}
