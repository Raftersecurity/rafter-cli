import {
  EXIT_SUCCESS,
  EXIT_GENERAL_ERROR,
  EXIT_SCAN_NOT_FOUND,
  EXIT_INCOMPLETE,
  writePayload,
} from "../../utils/api.js";
import { clean, FULL_SHA, INPUT_CODES, printable, refusal, SHORT, whole } from "./commit-target.js";

/**
 * Printing what a pull request, diff, commits or range scan found, and turning
 * it into an exit code (sable-aytn).
 * Mirror of python/rafter_cli/commands/target_report.py.
 */

/** Decides the exit code of a finished target scan. */
export interface TargetGate {
  failOn: string;
  allowPartial: boolean;
}

/** True for the payload of a pull request, diff, commits or range scan. */
export function isTargetScan(data: any): boolean {
  // SARIF has no field of its own for it.
  const kind = clean(data?.kind) || clean(data?.runs?.[0]?.properties?.kind);
  if (kind) return kind !== "branch";
  return [data?.comparisons, data?.introduced, data?.units].some(Array.isArray);
}

const IN_PROGRESS = ["queued", "pending", "processing"];

const THRESHOLD = new Map([["note", 1], ["low", 1], ["warning", 2], ["medium", 2], ["error", 3], ["high", 3], ["critical", 4]]);

/** True for a level --fail-on takes. */
export function isFailOn(level: string): boolean {
  return level === "never" || THRESHOLD.has(level);
}

/** True for a format whose result decides the exit code. */
export const isJudgedFormat = (fmt: string) => fmt === "json" || fmt === "md";

// `error` without a more precise label may be a critical finding.
const FINDING_RANK = new Map([...THRESHOLD, ["error", 4], ["moderate", 2], ["info", 1], ["informational", 1]] as [string, number][]);

/** A severity this version does not know outranks every threshold. */
function severityRank(f: any): number {
  const label = f?.severity_label;
  const level = label === undefined || label === null || label === "" ? f?.severity : label;
  return FINDING_RANK.get(clean(level).toLowerCase()) ?? Infinity;
}

/** The other side's checks did not all finish, so this may be an old finding. */
const isUnconfirmed = (f: any) => f?.unconfirmed === true;

/**
 * A later commit can remove what an earlier one added. Code and dependency
 * findings are then gone, but a secret is still in the history.
 */
function countsTowardGate(f: any, data: any): boolean {
  if (isUnconfirmed(f)) return false;
  const gone = clean(f?.resolved_in) && ["range", "commits"].includes(data?.kind) && ["code", "dependency"].includes(f?.category);
  return !gone;
}

const list = (v: unknown): any[] => (Array.isArray(v) ? v : []);
const absent = (v: unknown) => v === undefined || v === null;

/** How many findings a result reports, or undefined when it does not say. */
function count(data: any, field: string): number | undefined {
  const said = whole(data?.comparison_summary?.[field]);
  const listed = Array.isArray(data?.[field]) ? data[field].length : undefined;
  return said === undefined && listed === undefined ? undefined : Math.max(said ?? 0, listed ?? 0);
}

/**
 * True when the introduced findings are missing or cut off. The summary counts
 * one package upgrade once while the list names each of its vulnerabilities, so
 * a longer list is complete.
 */
function introducedUnclear(data: any): boolean {
  if (!Array.isArray(data?.introduced)) return true;
  const listed = data.introduced.length;
  const said = data.comparison_summary?.introduced;
  const counted = whole(said);
  return (
    (said !== undefined && (counted === undefined || counted > listed || (counted === 0 && listed > 0))) ||
    (Array.isArray(data.vulnerabilities) && data.vulnerabilities.length !== data.introduced.length)
  );
}

const unconfirmedIn = (data: any, field: string) => list(data?.[field]).filter(isUnconfirmed).length;
const unconfirmedCount = (data: any) => unconfirmedIn(data, "introduced") + unconfirmedIn(data, "resolved");

const isPartial = (v: any) => v?.partial !== undefined && v.partial !== false;
const headUnits = (data: any) => list(data?.units).filter((u) => u?.role !== "base");

/** True for any missing_scanners but an absent or empty one. */
const lacksScanners = (v: any) => (Array.isArray(v?.missing_scanners) ? v.missing_scanners.length > 0 : !absent(v?.missing_scanners));

/** The scanners that did not finish, for the scan or for any of its commits. */
function missingScanners(data: any): string[] {
  const names = [data, ...list(data?.units)].flatMap((v) => list(v?.missing_scanners)).map(clean);
  return [...new Set(names)].filter(Boolean);
}

function isIncomplete(data: any): boolean {
  return (
    data?.status !== "completed" ||
    isPartial(data) ||
    data.warning_code === "SCAN_PARTIAL" ||
    lacksScanners(data) ||
    !headUnits(data).some((u) => u?.status === "completed") ||
    data.units.some((u: any) => u?.status !== "completed" || isPartial(u) || lacksScanners(u)) ||
    !list(data.comparisons).length ||
    data.comparisons.some((c: any) => c?.comparison !== "compared") ||
    introducedUnclear(data) ||
    unconfirmedCount(data) > 0
  );
}

/** True when nothing was compared, not even in part, so the scan says nothing about the change. */
function comparedNothing(data: any): boolean {
  return (
    !headUnits(data).some((u) => u?.status === "completed") ||
    !list(data?.comparisons).some((c) => ["compared", "partial"].includes(c?.comparison))
  );
}

const INCOMPLETE_NOTICE =
  "**Not all of the change was scanned completely. Findings may be missing, so do not treat this result as clean.**";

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

/** Findings the change moved to a file scans leave out: still there, no longer seen. */
const movedOutOfSight = (data: any) => list(data?.moved).filter((f) => f?.no_longer_reported === true);

function movedNotice(data: any): string {
  const n = movedOutOfSight(data).length;
  return n ? `${n} finding(s) in this change moved to where scans do not report them, such as a tests folder. That does not fix them.` : "";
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
  const said = (field: string) => {
    const unconfirmed = unconfirmedIn(data, field);
    return `${count(data, field) ?? "unknown"} ${field}${unconfirmed ? ` (${unconfirmed} unconfirmed)` : ""}`;
  };
  out.push(
    `${said("introduced")}, ${said("resolved")}, ${count(data, "suppressed") ?? 0} suppressed by .rafter.yml or a code comment` +
      `${incomplete ? " (INCOMPLETE)" : ""}.`,
    "",
    "This covers only the change. It is not a scan of the whole repository.",
    ""
  );
  const moved = count(data, "moved") ?? 0;
  if (moved > 0) out.push(`${moved} finding(s) moved to another place, which is neither introduced nor resolved.`, "");
  const unseen = movedNotice(data);
  if (unseen) out.push(unseen, "");
  const merges = skippedMerges(data);
  if (merges) out.push(merges, "");
  if (incomplete) {
    out.push(INCOMPLETE_NOTICE, "");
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
      out.push(findingLine(f, later ? ` (resolved later in ${later})` : "") + (isUnconfirmed(f) ? " (unconfirmed: may be an older finding)" : ""));
    }
    out.push("");
  }
  const resolved = list(data?.resolved);
  if (resolved.length) {
    out.push("## Resolved", "");
    for (const f of resolved) {
      const sha = short(f?.resolved_in);
      out.push(findingLine(f, sha ? ` (in ${sha})` : "") + (isUnconfirmed(f) ? " (unconfirmed)" : ""));
    }
    out.push("");
  }
  const suppressed = list(data?.suppressed);
  if (suppressed.length) {
    out.push("## Suppressed by .rafter.yml or a code comment", "");
    for (const f of suppressed) {
      const sha = short(f?.suppressed_in);
      out.push(findingLine(f, sha ? ` (in ${sha})` : ""));
    }
    out.push("");
  }
  const outOfSight = movedOutOfSight(data);
  if (outOfSight.length) {
    out.push("## Moved to where scans do not report them", "");
    for (const f of outOfSight) {
      const from = clean(f?.moved_from);
      const sha = short(f?.moved_in);
      out.push(findingLine(f, (from ? ` (was in ${from})` : "") + (sha ? ` (in ${sha})` : "")));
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
 * Print a target scan and return its exit code: 1 when the change introduced a
 * finding at or above --fail-on, else EXIT_INCOMPLETE when the result is
 * incomplete, else 0. --allow-partial accepts gaps, but not a scan that
 * compared nothing.
 */
export function reportTargetScan(data: any, fmt: string, quiet?: boolean, gate?: TargetGate): number {
  const failed = data?.status === "failed";
  const inProgress = IN_PROGRESS.includes(data?.status);
  const incomplete = isIncomplete(data);
  const empty = failed && !list(data.units).length && !list(data.introduced).length;
  if (fmt !== "md") {
    writePayload(data, fmt, quiet);
  } else if (!empty) {
    let md = typeof data?.markdown === "string" ? printable(data.markdown) : "";
    if (inProgress || !md.trim()) md = renderTargetScan(data);
    else if (incomplete) md = `${INCOMPLETE_NOTICE}\n\n${md}`;
    process.stdout.write(md.endsWith("\n") ? md : `${md}\n`);
  }
  if (inProgress && !gate) return EXIT_SUCCESS;
  // Only `rafter get` comes here with another format, such as SARIF, which
  // cannot say how complete the scan is.
  if (!failed && !isJudgedFormat(fmt)) {
    console.error("The exit code does not judge this result: use --format json or md for that.");
    return EXIT_SUCCESS;
  }

  const suppressed = count(data, "suppressed") ?? 0;
  if (suppressed > 0) console.error(`${suppressed} finding(s) in this change are suppressed by .rafter.yml or a code comment.`);
  const unseen = movedNotice(data);
  if (unseen) console.error(unseen);
  const merges = skippedMerges(data);
  if (merges) console.error(merges);
  const unconfirmed = unconfirmedCount(data);
  if (unconfirmed > 0) {
    console.error(`${unconfirmed} finding(s) are unconfirmed: not every check finished on both sides, so older findings may look introduced or resolved.`);
  }

  if (empty) {
    const code = clean(data?.error_code) || clean(data?.code);
    if (INPUT_CODES.has(code)) {
      console.error(refusal(code, data));
      return EXIT_SCAN_NOT_FOUND;
    }
    printTargetFailure(data);
    return EXIT_GENERAL_ERROR;
  }

  if (failed) printTargetFailure(data);
  if (incomplete) {
    const missing = missingScanners(data);
    console.error(
      "Warning: Not all of the change was scanned completely, so findings may be missing." +
        (missing.length ? ` Scanners that did not finish: ${missing.join(", ")}.` : "") +
        " Do not treat this result as clean."
    );
  }

  const threshold = THRESHOLD.get(gate?.failOn ?? "never");
  if (threshold !== undefined) {
    const failing = list(data?.introduced).filter((f) => countsTowardGate(f, data) && severityRank(f) >= threshold).length;
    if (failing > 0) {
      console.error(`${failing} introduced finding(s) at or above --fail-on ${gate!.failOn}.`);
      return EXIT_GENERAL_ERROR;
    }
    if (introducedUnclear(data)) {
      console.error("The result does not list every introduced finding, so --fail-on cannot be checked (exit 6).");
      return EXIT_INCOMPLETE;
    }
  }
  if (!incomplete) return EXIT_SUCCESS;
  if (comparedNothing(data)) {
    console.error("Nothing in this change was compared (exit 6).");
    return EXIT_INCOMPLETE;
  }
  if (gate?.allowPartial) return EXIT_SUCCESS;
  const accept = gate ? "Pass --allow-partial to accept it." : "To accept it, scan again with --allow-partial.";
  console.error(`An incomplete scan is not a clean result (exit 6). ${accept}`);
  return EXIT_INCOMPLETE;
}
