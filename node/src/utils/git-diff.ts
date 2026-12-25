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

const HUNK_HEADER_RE = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/;
const NO_NEWLINE_RE = /^\\ No newline at end of file$/;

/**
 * Strip the `b/` prefix git adds to paths in `+++ b/path` headers.
 */
export function normalizeDiffPath(raw: string): string {
  let p = raw.trim().replace(/\\/g, "/");
  if (p.startsWith("b/")) p = p.slice(2);
  else if (p.startsWith("a/")) p = p.slice(2);
  return p;
}

/**
 * Extract added lines from a unified diff patch. Context lines (leading space)
 * and deletions (leading '-') are ignored. Modifications appear as `-` then `+`;
 * only the `+` side is returned.
 */
export function parseUnifiedDiffAddedLines(patch: string, budget = new TimeBudget()): AddedDiffLine[] {
  const feed = createAddedLineParser();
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
 */
export function createAddedLineParser(): (rawLine: string) => AddedDiffLine | null {
  let currentFile: string | null = null;
  let newLine = 0;

  return (rawLine: string): AddedDiffLine | null => {
    if (NO_NEWLINE_RE.test(rawLine)) return null;

    if (rawLine.startsWith("diff --git ")) {
      currentFile = null;
      newLine = 0;
      return null;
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

    if (!currentFile || newLine <= 0) return null;

    // Any '+' line here is added content (real headers were consumed above
    // while newLine <= 0). Do NOT exclude '+++...': an added line whose content
    // starts with '++' would otherwise be dropped, missing a secret.
    if (rawLine.startsWith("+")) {
      return { file: currentFile, line: newLine++, text: rawLine.slice(1) };
    }

    if (rawLine.startsWith(" ")) {
      newLine++;
    }
    return null;
  };
}
