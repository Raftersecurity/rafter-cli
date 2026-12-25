/**
 * What a commit range carries: the lines each of its commits adds, the commit
 * messages, and the message of an annotated tag at its end. A key added in one
 * commit and removed in the next is in none of the range's ends, but it is
 * pushed all the same.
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
  /** The revision at the end, whose tag messages count. */
  tip?: string;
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
  return { revs: [start ? `${start}..${end}` : end, ...skip], tip: to };
}

function messageLines(label: string, message: string, commit?: string): AddedDiffLine[] {
  return message.replace(/\n+$/, "").split("\n").map((text, i) => ({ file: label, line: i + 1, text, commit }));
}

export const commitLabel = (sha: string): string => `commit ${sha.slice(0, 12)} message`;

/** `git <these>` prints the messages of `revs`, for `commitMessageLines`. */
export const messageArgs = (revs: string[]): string[] => [
  NO_REPLACE, "-c", "log.showSignature=false", "log", "-z", "--reverse", "--no-color", "--format=%H%n%B", ...revs,
];

export function commitMessageLines(output: string): { commits: number; lines: AddedDiffLine[] } {
  const records = output.split("\0").filter(Boolean);
  const lines = records.flatMap((record) => {
    const end = record.indexOf("\n");
    const sha = record.slice(0, end);
    return messageLines(commitLabel(sha), record.slice(end + 1), sha);
  });
  return { commits: records.length, lines };
}

/** The message of `rev` when it is an annotated tag, and of each tag it tags. */
export function tagMessageLines(cwd: string | undefined, rev: string, gitOpts: string[] = []): AddedDiffLine[] {
  const git = (args: string[]) => execFileSync("git", [...gitOpts, NO_REPLACE, ...args], {
    cwd, encoding: "utf-8", maxBuffer: gitDiffMaxBuffer(), stdio: ["ignore", "pipe", "ignore"],
  });
  const lines: AddedDiffLine[] = [];
  let object = git(["rev-parse", "--verify", "--end-of-options", rev]).trim();
  while (git(["cat-file", "-t", object]).trim() === "tag") {
    const content = git(["cat-file", "tag", object]);
    const end = content.indexOf("\n\n");
    const header = content.slice(0, end);
    const name = /^tag (.*)$/m.exec(header)?.[1] ?? object.slice(0, 12);
    if (end !== -1) lines.push(...messageLines(`tag ${name} message`, content.slice(end + 2)));
    object = /^object ([0-9a-f]+)$/m.exec(header)![1];
  }
  return lines;
}

export interface RangeScan {
  /** Findings in files, at absolute paths under the repo root. */
  files: ScanResult[];
  /** Findings in commit and tag messages. */
  messages: ScanResult[];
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
  const scanner = new RegexScanner(customPatterns);
  const files = createFindings(scanner);
  const messages = createFindings(scanner);
  let commits = 0;
  let addedLines = 0;
  const addFile = (added: AddedDiffLine) => {
    addedLines++;
    files.add(path.join(repoRoot, added.file), added.line, added.text, added.commit);
  };
  const addMessage = (line: AddedDiffLine) => messages.add(line.file, line.line, line.text, line.commit);
  const git = (args: string[]) => execFileSync("git", args, {
    cwd, encoding: "utf-8", maxBuffer: gitDiffMaxBuffer(), stdio: ["ignore", "pipe", "ignore"],
  });

  if (range.revs.length) {
    await readAddedLines(repoRoot, [NO_REPLACE, ...LOG_CONFIG, ...LOG_PATCH, "--reverse", ...range.revs, "--"], addFile);
    const found = commitMessageLines(git(messageArgs([...range.revs, "--"])));
    commits = found.commits;
    found.lines.forEach(addMessage);
  }
  if (range.tip) tagMessageLines(cwd, range.tip).forEach(addMessage);
  if (range.diff) {
    const patch = git(["-c", "core.fsmonitor=false", "-c", "diff.relative=false", "diff", "-U0", "--no-color", "--no-ext-diff",
      "--no-textconv", "--text", range.diff, "--"]);
    parseUnifiedDiffAddedLines(patch).forEach(addFile);
  }
  return {
    files: files.results(),
    messages: messages.results().map((r) => ({ ...r, notAFile: true })),
    commits,
    addedLines,
  };
}
