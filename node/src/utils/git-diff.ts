/**
 * Parse unified git diff output and extract added/modified lines (+ side only).
 * Dependency-free — expects `git diff -U0 --no-color` output (zero context lines).
 */

import { TimeBudget } from "./time-budget.js";

export interface AddedDiffLine {
  /** Repo-relative path (forward slashes). */
  file: string;
  /** 1-based line number in the post-change file. */
  line: number;
  /** Line content without the leading '+'. */
  text: string;
  /** The commit that added it, when the patch is a log with "commit <sha>" lines. */
  commit?: string;
}

/**
 * `maxBuffer` for reading a `git diff` with execSync/execFileSync. Node's
 * default (1 MiB) throws ENOBUFS on ordinary large diffs (lockfiles, generated
 * or vendored files), which crashed the scan or made it skip silently (#274).
 * 256 MiB is far above any real diff. RAFTER_GIT_DIFF_MAX_BUFFER (bytes)
 * overrides it for constrained hosts or to exercise the error path in tests.
 */
export function gitDiffMaxBuffer(): number {
  const raw = Number(process.env.RAFTER_GIT_DIFF_MAX_BUFFER);
  return Number.isInteger(raw) && raw > 0 ? raw : 256 * 1024 * 1024;
}

/**
 * The path prefixes the parser expects, whatever `diff.noprefix`,
 * `diff.mnemonicPrefix` or `diff.srcPrefix` say: without them a directory named
 * `a` or `b` is read as a prefix.
 */
export const DIFF_PREFIXES = ["--src-prefix=a/", "--dst-prefix=b/"];

const ESCAPES: Record<string, string> = { a: "\x07", b: "\b", t: "\t", n: "\n", v: "\v", f: "\f", r: "\r" };

/** A path as git quotes one that holds a quote, a backslash or a control character. */
export function unquotePath(p: string): string {
  if (!(p.length > 1 && p.startsWith('"') && p.endsWith('"'))) return p;
  const parts = [...p.slice(1, -1).matchAll(/\\([0-7]{3})|\\(.)|([^\\]+)/g)].map(([, octal, char, plain]) =>
    octal ? Buffer.from([parseInt(octal, 8)]) : Buffer.from(plain ?? ESCAPES[char] ?? char));
  return Buffer.concat(parts).toString("utf-8");
}

const HUNK_HEADER_RE = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/;
const NO_NEWLINE_RE = /^\\ No newline at end of file$/;
/** A merge's combined diff: one more "@" than it has parents. */
const COMBINED_HUNK_RE = /^(@{3,}) (?:-\d+(?:,\d+)? )+\+(\d+)(?:,\d+)? @{3,}/;
const COMMIT_RE = /^commit ([0-9a-f]{40,64})$/;

/**
 * Strip the `b/` prefix git adds to paths in `+++ b/path` headers.
 */
export function normalizeDiffPath(raw: string): string {
  const quoted = raw.trim();
  // In a quoted name a backslash is a character of the name, not a separator.
  let p = quoted.startsWith('"') ? unquotePath(quoted) : quoted.replace(/\\/g, "/");
  if (p.startsWith("b/")) p = p.slice(2);
  else if (p.startsWith("a/")) p = p.slice(2);
  return p;
}

/**
 * Extract added lines from a unified diff patch. Context lines (leading space)
 * and deletions (leading '-') are ignored. Modifications appear as `-` then `+`;
 * only the `+` side is returned.
 */
export function parseUnifiedDiffAddedLines(
  patch: string,
  budget = new TimeBudget(),
  onMergedBinary?: (commit: string, file: string) => void,
): AddedDiffLine[] {
  const feed = createAddedLineParser(onMergedBinary);
  const results: AddedDiffLine[] = [];
  let n = 0;
  for (const rawLine of patch.split(/\r?\n/)) {
    if (n++ % 4096 === 0) budget.check();
    const added = feed(rawLine);
    if (added) results.push(added);
  }
  return results;
}

/**
 * The same parser, one line at a time, for diffs too large to hold in memory
 * (`git log -p` over a whole history). Returns the added line, or null.
 * Lines must arrive without their trailing newline.
 *
 * In a merge's combined diff (`--cc`) a line counts as added when no parent has
 * it. git shows a binary file there as "differ" even with `--text`, so
 * `onMergedBinary` gets its name.
 */
export function createAddedLineParser(
  onMergedBinary?: (commit: string, file: string) => void,
): (rawLine: string) => AddedDiffLine | null {
  let currentFile: string | null = null;
  let newLine = 0;
  let commit: string | undefined;
  let parents = 1;
  let combinedPath: string | null = null;

  return (rawLine: string): AddedDiffLine | null => {
    if (NO_NEWLINE_RE.test(rawLine)) return null;

    const header = COMMIT_RE.exec(rawLine);
    const combined = /^diff --(?:cc|combined) (.*)$/.exec(rawLine);
    if (header || combined || rawLine.startsWith("diff --git ")) {
      if (header) commit = header[1];
      combinedPath = combined ? unquotePath(combined[1]) : null;
      parents = 1;
      currentFile = null;
      newLine = 0;
      return null;
    }

    if (combinedPath !== null && newLine <= 0) {
      if (rawLine.startsWith("deleted file mode ")) combinedPath = null;
      else if (rawLine === "Binary files differ") onMergedBinary?.(commit ?? "", combinedPath);
    }

    if (rawLine.startsWith("Binary files ") && rawLine.endsWith(" differ")) {
      currentFile = null;
      newLine = 0;
      return null;
    }

    // `+++ `/`--- ` are file headers ONLY in the file-header region (before the
    // first `@@`, where newLine is still 0). Inside a hunk body (newLine > 0) a
    // line like `++ x` serializes as `+++ x` and is ADDED CONTENT, not a header
    // — guarding on newLine keeps it from corrupting currentFile.
    if (newLine <= 0 && rawLine.startsWith("+++ ")) {
      const pathPart = rawLine.slice(4).trim();
      if (pathPart === "/dev/null") {
        currentFile = null;
      } else {
        currentFile = normalizeDiffPath(pathPart);
      }
      newLine = 0;
      return null;
    }

    if (newLine <= 0 && rawLine.startsWith("--- ")) {
      return null;
    }

    const hunk = HUNK_HEADER_RE.exec(rawLine);
    if (hunk) {
      newLine = parseInt(hunk[1], 10);
      return null;
    }

    const mergeHunk = COMBINED_HUNK_RE.exec(rawLine);
    if (mergeHunk) {
      parents = mergeHunk[1].length - 1;
      newLine = parseInt(mergeHunk[2], 10);
      return null;
    }

    if (!currentFile || newLine <= 0) return null;

    if (parents > 1) {
      // One column per parent. A "-" marks a line the result does not have.
      const columns = rawLine.slice(0, parents);
      if (columns.includes("-")) return null;
      const at = newLine++;
      return columns === "+".repeat(parents) ? { file: currentFile, line: at, text: rawLine.slice(parents), commit } : null;
    }

    // Any '+' line here is added content (real headers were consumed above
    // while newLine <= 0). Do NOT exclude '+++...': an added line whose content
    // starts with '++' would otherwise be dropped, missing a secret.
    if (rawLine.startsWith("+")) {
      return { file: currentFile, line: newLine++, text: rawLine.slice(1), commit };
    }

    if (rawLine.startsWith(" ")) {
      newLine++;
    }
    return null;
  };
}
