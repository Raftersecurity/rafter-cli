/**
 * What a commit range carries: the lines each of its commits adds, the commit
 * messages, and the message of an annotated tag at its end. A key added in one
 * commit and removed in the next is in none of the range's ends, but it is
 * pushed all the same.
 *
 * Twin of python/rafter_cli/scanners/git_range_scan.py.
 */
import { execFileSync } from "child_process";
import fs from "fs";
import path from "path";
import { AddedDiffLine, gitDiffMaxBuffer, parseUnifiedDiffAddedLines, DIFF_PREFIXES } from "../utils/git-diff.js";
import { TimeBudget } from "../utils/time-budget.js";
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
  /** The two ends of an a..b range, as commits or trees. */
  ends?: [string, string];
  /** `a...b`, which compares from the merge base. */
  threeDot?: boolean;
  /** Commits of the range not scanned, being on a remote's default branch already. */
  onDefault?: { commits: number; refs: string[] };
}

/**
 * `<remote>/HEAD` where set, else `<remote>/main` and `<remote>/master`. For the
 * remote whose branch `from` names, else for every remote: in a fork, what the
 * fork's main has is still new to upstream.
 */
function defaultBranches(git: (args: string[]) => string | null, from: string): string[] {
  const remotes = (git(["remote"]) ?? "").split("\n").filter(Boolean);
  const start = git(["rev-parse", "--symbolic-full-name", "--verify", "-q", from]) ?? "";
  const named = remotes.filter((remote) => start.startsWith(`refs/remotes/${remote}/`));
  return (named.length ? named : remotes).flatMap((remote) => {
    const under = `refs/remotes/${remote}/`;
    const exists = (ref: string) => git(["rev-parse", "--verify", "-q", `${ref}^{commit}`]) !== null;
    const head = git(["symbolic-ref", "-q", `${under}HEAD`]);
    return head && exists(head) ? [head] : [`${under}main`, `${under}master`].filter(exists);
  });
}

/**
 * Leave out of `found` what a default branch already has: merging it into a
 * branch, or rebasing onto it, is not adding its history. A default branch that
 * has the end too is kept in, or a push to it would scan nothing.
 */
function withoutDefaultBranches(cwd: string | undefined, found: Range, from: string, end: string): Range {
  const git = (args: string[]) => {
    try {
      return execFileSync("git", [NO_REPLACE, ...args], { cwd, encoding: "utf-8", stdio: ["ignore", "pipe", "ignore"] }).trim();
    } catch {
      return null;
    }
  };
  const count = (revs: string[]) => Number(git(["rev-list", "--count", ...revs, "--"]));
  const before = count(found.revs);
  const revs = [...found.revs];
  const refs: string[] = [];
  let left = before;
  for (const ref of defaultBranches(git, from)) {
    if (git(["merge-base", "--is-ancestor", end, ref]) !== null) continue;
    const now = count([...revs, `^${ref}`]);
    if (now === left) continue;
    revs.push(`^${ref}`);
    refs.push(ref.replace(/^refs\/remotes\//, ""));
    left = now;
  }
  return refs.length ? { ...found, revs, onDefault: { commits: before - left, refs } } : found;
}

/** What GitHub gives as the start of a push of a new branch or tag. */
const ZEROS = /^(?:0{40}|0{64})$/;

/** A range whose ends cannot be compared in this clone. */
export class CutOffRange extends Error {}

/** A range that starts at all zeros. */
export class NewRefRange extends Error {}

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
  if (!start && !resolve(from, "tree")) {
    if (ZEROS.test(from)) throw new NewRefRange(range);
    throw new BadRange(`bad range: ${range}`);
  }
  const found: Range = {
    revs: [start ? `${start}..${end}` : end, ...skip], tip: to, ends: [start ?? resolve(from, "tree")!, end], threeDot: range.includes("..."),
  };
  // A caller that says what to leave out, as the pre-push hook does, knows what
  // its remote has; another remote's default branch says nothing about that.
  return excludes.length ? found : withoutDefaultBranches(cwd, found, from, end);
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
export function tagMessageLines(
  cwd: string | undefined, rev: string, gitOpts: string[] = [], budget = new TimeBudget(),
): AddedDiffLine[] {
  const git = (args: string[]) => budget.child(() => execFileSync("git", [...gitOpts, NO_REPLACE, ...args], {
    cwd, encoding: "utf-8", maxBuffer: gitDiffMaxBuffer(), stdio: ["ignore", "pipe", "ignore"], timeout: budget.childTimeout,
  }));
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
  /** Set in a shallow clone when the result cannot be exact. */
  cutOff?: { notScanned: string[]; comparedEnds: boolean };
  onDefault?: Range["onDefault"];
}

/** The commits whose parents a shallow clone does not have. */
function shallowBoundary(cwd: string | undefined, git: (args: string[]) => string): Set<string> {
  const file = path.resolve(cwd ?? process.cwd(), git(["rev-parse", "--git-path", "shallow"]).trim());
  return new Set(fs.existsSync(file) ? fs.readFileSync(file, "utf-8").split("\n").filter(Boolean) : []);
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
  // git shows a commit at a shallow boundary as adding every file it holds.
  const notScanned = new Set<string>();
  const addFile = (added: AddedDiffLine) => {
    if (added.commit && notScanned.has(added.commit)) return;
    addedLines++;
    files.add(path.join(repoRoot, added.file), added.line, added.text, added.commit);
  };
  const addMessage = (line: AddedDiffLine) => messages.add(line.file, line.line, line.text, line.commit);
  const git = (args: string[]) => execFileSync("git", args, {
    cwd, encoding: "utf-8", maxBuffer: gitDiffMaxBuffer(), stdio: ["ignore", "pipe", "ignore"],
  });

  let parentless: string[] = [];
  let shallow = false;
  if (range.revs.length) {
    const boundary = shallowBoundary(cwd, git);
    shallow = boundary.size > 0;
    if (shallow) {
      const list = (args: string[]) => git([NO_REPLACE, "rev-list", ...args, "--"]).split("\n").filter(Boolean);
      parentless = list(["--max-parents=0", ...range.revs]);
      // A root commit in the range while the history of its start is cut off: git
      // cannot tell which commits are new, so none of their changes can be trusted.
      const isCommit = range.ends && git([NO_REPLACE, "cat-file", "-t", range.ends[0]]).trim() === "commit";
      const lost = isCommit && parentless.some((sha) => !boundary.has(sha)) &&
        list(["--max-parents=0", range.ends![0]]).some((sha) => boundary.has(sha));
      for (const sha of lost ? list(range.revs) : parentless.filter((c) => boundary.has(c))) notScanned.add(sha);
    }
    await readAddedLines(repoRoot, [NO_REPLACE, ...LOG_CONFIG, ...LOG_PATCH, "--reverse", ...range.revs, "--"], addFile);
    const found = commitMessageLines(git(messageArgs([...range.revs, "--"])));
    commits = found.commits;
    found.lines.forEach(addMessage);
  }
  if (range.tip) tagMessageLines(cwd, range.tip).forEach(addMessage);
  // Whenever commits are left out, what differs between the two ends is scanned
  // too, so that nothing the end still holds goes unread.
  let diffs = range.diff ? [range.diff] : null;
  if (!diffs && (notScanned.size || range.onDefault) && range.ends) {
    let [start] = range.ends;
    if (range.threeDot && git([NO_REPLACE, "cat-file", "-t", start]).trim() === "commit") {
      try {
        start = git([NO_REPLACE, "merge-base", start, range.ends[1]]).trim();
      } catch {
        // With nothing shallow about it, comparing the two ends reads more, not less.
        if (notScanned.size) throw new CutOffRange("the two sides have no common commit in this clone, so they cannot be compared");
      }
    }
    diffs = [start, range.ends[1]];
  }
  if (diffs) {
    const patch = git(["-c", "core.fsmonitor=false", "-c", "core.quotePath=false", "-c", "diff.relative=false", "diff", "-U0", "--no-color", "--no-ext-diff",
      "--no-textconv", "--text", ...DIFF_PREFIXES, ...diffs, "--"]);
    const known = new Set(files.results().flatMap((r) => r.matches.map((m) => `${r.file}\0${m.match}`)));
    for (const added of parseUnifiedDiffAddedLines(patch)) {
      addedLines++;
      files.add(path.join(repoRoot, added.file), added.line, added.text, undefined, known);
    }
  }
  const found = files.results();
  const inMessages = messages.results().map((r) => ({ ...r, notAFile: true }));
  // Where history is cut off, git can also count old commits as part of the range.
  const inexact = shallow && (parentless.length > 0 || found.length > 0 || inMessages.length > 0);
  return {
    files: found,
    messages: inMessages,
    commits,
    addedLines,
    onDefault: range.onDefault,
    ...(inexact ? { cutOff: { notScanned: [...notScanned], comparedEnds: !!diffs } } : {}),
  };
}
