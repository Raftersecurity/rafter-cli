/**
 * What a commit range carries: the lines each of its commits adds. A key added
 * in one commit and removed in the next is in neither end of the range, but it
 * is pushed all the same.
 *
 * Twin of python/rafter_cli/scanners/git_range_scan.py.
 */
import { execFileSync } from "child_process";
import path from "path";
import { AddedDiffLine, gitDiffMaxBuffer, parseUnifiedDiffAddedLines } from "../utils/git-diff.js";
import { createFindings, LOG_CONFIG, LOG_PATCH, readAddedLines } from "./git-history-scan.js";
import { RegexScanner, ScanResult } from "./regex-scanner.js";

/** Replace refs change what git shows here, not what a push sends. */
const NO_REPLACE = "--no-replace-objects";

export interface Range {
  /** Arguments for `git log` that select the range's commits; empty when there are none to walk. */
  revs: string[];
  /** Also scan `git diff <this>`, for a form that is not a list of commits. */
  diff?: string;
}

/** A range git cannot read. `status` is git's own exit code for that. */
export class BadRange extends Error {
  status = 128;
}

/**
 * Read `a..b`, `a...b` (the same commits: those in b and not in a), or a single
 * revision, which stands for its commits up to HEAD and the uncommitted changes.
 * `excludes` are revisions, or ref prefixes such as refs/remotes/origin, whose
 * commits are left out.
 */
export function parseRange(cwd: string | undefined, range: string, excludes: string[] = []): Range {
  const resolve = (rev: string, type: "commit" | "tree"): string | null => {
    try {
      return execFileSync("git", [NO_REPLACE, "rev-parse", "--verify", "-q", "--end-of-options", `${rev}^{${type}}`], {
        cwd, encoding: "utf-8", stdio: ["ignore", "pipe", "ignore"],
      }).trim();
    } catch {
      return null;
    }
  };
  const commit = (rev: string): string => {
    const sha = resolve(rev, "commit");
    if (!sha) throw new BadRange(`not a commit: ${rev}`);
    return sha;
  };
  const skip = excludes.length
    ? ["--not", ...excludes.map((e) => (e.startsWith("refs/") ? `--glob=${e}` : commit(e)))]
    : [];

  const parts = /^(.*?)\.\.\.?(.*)$/.exec(range);
  if (!parts) {
    // rev^! and rev^- are git's own ways to write a set of commits.
    if (/\^(?:!|-\d*)$/.test(range)) return { revs: [range, ...skip] };
    return { revs: [`${commit(range)}..${commit("HEAD")}`, ...skip], diff: range };
  }
  const [from, to] = [parts[1] || "HEAD", parts[2] || "HEAD"];
  const end = resolve(to, "commit");
  const start = resolve(from, "commit");
  // Two trees have no commits between them.
  if (!end) {
    if (!resolve(to, "tree") || !resolve(from, "tree")) throw new BadRange(`bad range: ${range}`);
    return { revs: [], diff: range };
  }
  // The empty tree, the start of a range that includes a first commit.
  if (!start && !resolve(from, "tree")) throw new BadRange(`bad range: ${range}`);
  return { revs: [start ? `${start}..${end}` : end, ...skip] };
}

export interface RangeScan {
  /** Findings at absolute paths under the repo root. */
  files: ScanResult[];
  commits: number;
  addedLines: number;
}

/** Scan `range` with the patterns engine. Each finding names the first commit that added it. */
export async function scanGitRange(
  repoRoot: string,
  cwd: string | undefined,
  range: Range,
  customPatterns?: Array<{ name: string; regex: string; severity: string }>,
): Promise<RangeScan> {
  const files = createFindings(new RegexScanner(customPatterns));
  let commits = 0;
  let addedLines = 0;
  const addFile = (added: AddedDiffLine) => {
    addedLines++;
    files.add(path.join(repoRoot, added.file), added.line, added.text, added.commit);
  };
  const git = (args: string[]) => execFileSync("git", args, {
    cwd, encoding: "utf-8", maxBuffer: gitDiffMaxBuffer(), stdio: ["ignore", "pipe", "ignore"],
  });

  if (range.revs.length) {
    await readAddedLines(repoRoot, [NO_REPLACE, ...LOG_CONFIG, ...LOG_PATCH, "--reverse", ...range.revs, "--"], addFile);
    commits = Number(git([NO_REPLACE, "rev-list", "--count", ...range.revs, "--"]).trim());
  }
  if (range.diff) {
    const patch = git(["-c", "core.fsmonitor=false", "-c", "diff.relative=false", "diff", "-U0", "--no-color", "--no-ext-diff",
      "--no-textconv", "--text", range.diff, "--"]);
    parseUnifiedDiffAddedLines(patch).forEach(addFile);
  }
  return { files: files.results(), commits, addedLines };
}
