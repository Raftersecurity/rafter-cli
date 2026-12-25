import { TimeBudget, TimeUp } from "../utils/time-budget.js";
import path from "path";
import { AddedDiffLine } from "../utils/git-diff.js";
import { RegexScanner, ScanResult } from "./regex-scanner.js";

/**
 * Scan only added/modified lines from a parsed git diff (+ side).
 * Uses the patterns engine — git line scope is incompatible with betterleaks'
 * whole-file `dir` scan (same as the PreToolUse staged hook).
 */
const CONTROL = /[\x00-\x08\x0e-\x1f\x7f]/;
/** UTF-16 or UTF-32. */
const WIDE_TEXT = /(?:[\x20-\x7e]\0{1,3}){8}/;

/**
 * A line as text, or the readable stretches of a line of a binary file, one per
 * line. One NUL byte makes git call a file binary, and a key beside it is still a
 * key (sable-bjwl). Compressed data, as in images and archives, holds next to no
 * readable stretches, so it costs little and matches nothing.
 */
export function readableText(text: string): string {
  if (!CONTROL.test(text)) return text;
  const stretches: string[] = text.match(/[\t\x20-\x7e]{8,}/g) ?? [];
  if (WIDE_TEXT.test(text)) stretches.push(...(text.replace(/\0/g, "").match(/[\t\x20-\x7e]{8,}/g) ?? []));
  return stretches.join("\n");
}

const PART = 65_536;
/** Longer than any token a pattern can match, so none is lost between two parts. */
const OVERLAP = 8_192;

/** Scan a very long line in parts, so the budget is checked between them. */
function scanParts(scanner: RegexScanner, text: string, line: number, budget?: TimeBudget): ScanResult["matches"] {
  if (!budget || text.length <= PART) return scanner.scanLine(text, line, budget);
  const found = new Map<string, ScanResult["matches"][number]>();
  for (let start = 0; start < text.length; start += PART - OVERLAP) {
    for (const m of scanner.scanLine(text.slice(start, start + PART), line, budget)) found.set(`${m.pattern.name}\0${m.match}`, m);
  }
  return [...found.values()];
}

export function scanAddedDiffLines(
  addedLines: AddedDiffLine[],
  repoRoot: string,
  customPatterns?: Array<{ name: string; regex: string; severity: string }>,
  budget?: TimeBudget,
): ScanResult[] {
  if (addedLines.length === 0) return [];

  const scanner = new RegexScanner(customPatterns);
  const byFile = new Map<string, ScanResult["matches"]>();

  const results = () => [...byFile.entries()].map(([file, matches]) => ({ file, matches }));

  try {
    for (const { file, line, text } of addedLines) {
      const matches = scanParts(scanner, readableText(text), line, budget);
      if (matches.length === 0) continue;
      const absPath = path.resolve(repoRoot, file);
      const existing = byFile.get(absPath) ?? [];
      existing.push(...matches);
      byFile.set(absPath, existing);
    }
  } catch (error) {
    if (error instanceof TimeUp) error.partial = results();
    throw error;
  }

  return results();
}
