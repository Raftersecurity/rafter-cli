import { execFileSync, spawn } from "child_process";
import path from "path";
import { AddedDiffLine, createAddedLineParser, gitDiffMaxBuffer, DIFF_PREFIXES } from "../utils/git-diff.js";
import { TimeBudget, TimeUp } from "../utils/time-budget.js";
import { readableText } from "./git-diff-scan.js";
import { RegexScanner, ScanResult } from "./regex-scanner.js";

/**
 * The repository root containing `dirPath`. Throws when `dirPath` is not
 * inside a git work tree, so `--history` never reports a clean scan of a
 * history it could not read.
 */
export function gitRepoRoot(dirPath: string): string {
  try {
    return execFileSync("git", ["rev-parse", "--show-toplevel"], {
      cwd: dirPath, encoding: "utf-8", stdio: ["ignore", "pipe", "ignore"],
    }).trim();
  } catch {
    throw new Error(`--history: not a git repository: ${dirPath}`);
  }
}

/**
 * git options for reading the lines commits add. No repository setting may leave
 * a line out (`log.showRoot`, `diff.relative`) or change it (drivers).
 */
export const LOG_CONFIG = [
  "-c", "core.quotePath=false", "-c", "core.fsmonitor=false", "-c", "log.showRoot=true", "-c", "diff.relative=false",
];
/** `--cc` shows what a merge added by itself, such as a conflict resolution. */
export const LOG_PATCH = [
  "log", "-p", "-U0", "--cc", "--no-color", "--no-ext-diff", "--no-textconv", "--no-show-signature", "--text", ...DIFF_PREFIXES,
  "--format=commit %H",
];

/**
 * The lines of a binary file a merge wrote, which its combined diff does not
 * show: those no parent's copy holds.
 */
export function mergedBinaryLines(
  repoRoot: string, commit: string, file: string, gitOpts: string[] = [], budget = new TimeBudget(),
): AddedDiffLine[] {
  const git = (args: string[]) => budget.child(() => execFileSync("git", [...gitOpts, "--no-replace-objects", ...args], {
    cwd: repoRoot, maxBuffer: gitDiffMaxBuffer(), stdio: ["ignore", "pipe", "ignore"], timeout: budget.childTimeout,
  })).toString("utf-8");
  const content = git(["cat-file", "blob", `${commit}:${file}`]).split("\n");
  const held = new Set<string>();
  for (const parent of git(["rev-parse", `${commit}^@`]).split("\n").filter(Boolean)) {
    try {
      for (const line of git(["cat-file", "blob", `${parent}:${file}`]).split("\n")) held.add(line);
    } catch (error) {
      if (error instanceof TimeUp) throw error;
      // This parent has no such file.
    }
  }
  return content.map((text, i) => ({ file, line: i + 1, text, commit })).filter((l) => !held.has(l.text));
}

/**
 * Run `git <args>`, a patch log, and hand each added line to `onAdded`. Streamed
 * line by line, so memory holds one line whatever the size of the history.
 */
export async function readAddedLines(
  repoRoot: string,
  args: string[],
  onAdded: (added: AddedDiffLine) => void,
): Promise<void> {
  const binaries: Array<[string, string]> = [];
  const feed = createAddedLineParser((commit, file) => binaries.push([commit, file]));
  const onLine = (rawLine: string): void => {
    const added = feed(rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine);
    if (added) onAdded(added);
  };

  await new Promise<void>((resolve, reject) => {
    const child = spawn("git", args, { cwd: repoRoot, stdio: ["ignore", "pipe", "pipe"] });
    let pending = "";
    let stderr = "";
    child.stdout.setEncoding("utf-8");
    child.stdout.on("data", (chunk: string) => {
      const lines = (pending + chunk).split("\n");
      pending = lines.pop()!;
      for (const l of lines) onLine(l);
    });
    child.stderr.on("data", (d) => { stderr += d; });
    child.on("error", (e) => reject(new Error(`git log failed: ${e.message}`)));
    child.on("close", (code) => {
      if (pending) onLine(pending);
      // An empty repository has no history to read; git says so with exit 128.
      if (code === 0 || /does not have any commits/.test(stderr)) resolve();
      else reject(new Error(`git log failed (exit ${code}): ${stderr.trim()}`));
    });
  });

  for (const [commit, file] of binaries) {
    for (const added of mergedBinaryLines(repoRoot, commit, file)) onAdded(added);
  }
}

/** Findings by file, one for each place and secret. */
export function createFindings(scanner: RegexScanner) {
  const byFile = new Map<string, Map<string, ScanResult["matches"][number]>>();
  return {
    /** `known` holds `file\0secret` for what is reported already, at whatever line. */
    add(file: string, line: number, text: string, commit?: string, known?: Set<string>): void {
      for (const m of scanner.scanLine(readableText(text), line)) {
        if (known?.has(`${file}\0${m.match}`)) continue;
        let found = byFile.get(file);
        if (!found) byFile.set(file, (found = new Map()));
        // The same secret re-added at the same place in a later commit is one finding.
        const key = `${m.line} ${m.column} ${m.match}`;
        if (!found.has(key)) found.set(key, commit ? { ...m, commit } : m);
      }
    },
    results: (): ScanResult[] => [...byFile.entries()].map(([file, found]) => ({ file, matches: [...found.values()] })),
  };
}

/**
 * Scan every line ever added in the repository's history with the patterns
 * engine (sable-28lv). Reads the same commits as `betterleaks git`
 * (`git log -p -U0 --full-history --all`).
 *
 * Files are reported as absolute paths under the repo root and lines as the
 * line number in the commit that added them, the same shape betterleaks
 * history results take after `absolutize`, so the union merges the two.
 */
export async function scanGitHistory(
  dirPath: string,
  customPatterns?: Array<{ name: string; regex: string; severity: string }>,
): Promise<ScanResult[]> {
  const repoRoot = gitRepoRoot(dirPath);
  const findings = createFindings(new RegexScanner(customPatterns));
  try {
    await readAddedLines(repoRoot, [...LOG_CONFIG, ...LOG_PATCH, "--full-history", "--all"], (added) => {
      findings.add(path.join(repoRoot, added.file), added.line, added.text);
    });
  } catch (e) {
    throw new Error(`--history: ${(e as Error).message}`);
  }
  return findings.results();
}
