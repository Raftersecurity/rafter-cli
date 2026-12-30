/**
 * Limits on remote scans: `scan.cooldown`, `scan.monthly_cap` and
 * `scan.require_approval`. All are off by default, and then nothing here reads
 * or writes a file.
 *
 * What was started is kept in `~/.rafter/remote-scans.json`, which both CLIs
 * share. A scan is entered there before its request goes out, under a lock, so
 * that of several scans started at once only as many pass as the limits allow.
 *
 * This is a guard rail for agents, not a lock: whoever can write the config or
 * call the API can get past it. Mirrors python/rafter_cli/core/scan_limits.py.
 */
import fs from "fs";
import path from "path";
import { randomUUID } from "crypto";
import { acquireLock, AuditLogger } from "./audit-logger.js";
import { getConfigPath, getRafterDir } from "./config-defaults.js";
import { ConfigManager } from "./config-manager.js";
import { findPolicyFile, loadPolicy } from "./policy-loader.js";
import { parseCooldown, parseMonthlyCap, ScanLimitSettings, tightenScanLimits } from "./scan-limit-values.js";
import { escapeUnsafe, warnOnce } from "./warn-once.js";
import { RegexScanner } from "../scanners/regex-scanner.js";
import { apiClient, apiUrl } from "../utils/api.js";
import { writeUserFile } from "../utils/user-file.js";

export type LimitName = "cooldown" | "monthly_cap" | "require_approval";
export type ScanKind = "code" | "site";

export interface ScanLimits {
  cooldown: { text: string; seconds: number } | null;
  monthlyCap: number | null;
  requireApproval: boolean;
}

export interface ScanRequest {
  kind: ScanKind;
  /** What the cooldown is counted for: see `repoTarget` and `siteTarget`. */
  target: string;
  /** The name to show. */
  name: string;
  branch?: string;
  /** The commit the scan would cover, when known. Asked for only when a limit is set. */
  commit?: () => string | undefined;
  mode?: string;
  /** For the audit log. */
  command: string;
}

interface StartedScan {
  id: string;
  kind: ScanKind;
  target: string;
  branch: string | null;
  commit: string | null;
  mode: string | null;
  started_at: string;
  /** What `rafter get` or `rafter sites get` takes; null until the server gave it. */
  scan_id: string | null;
  /** When the server took the scan. Without it, nobody knows whether it did. */
  answered_at?: string;
  failed?: boolean;
  override?: { limits: LimitName[]; reason: string };
}

const STATE_FILE = "remote-scans.json";
const STATE_SHOWN = `~/.rafter/${STATE_FILE}`;
/** Longer than the longest cooldown. */
const KEEP_MS = 400 * 86_400_000;
/**
 * How long a request without an answer counts: long enough for one that is on
 * its way, and no longer, because the scan may never have started.
 */
const IN_FLIGHT_MS = 10 * 60_000;
const USAGE_TIMEOUT_MS = 10_000;
const MAX_REASON_LENGTH = 500;

// ── settings ────────────────────────────────────────────────────────

/** A limit in the text of a settings file, except where `require_approval` is a list, as in `command_policy`. */
const NAMES_LIMIT = /cooldown|monthly_?cap|require_?approval(?!["']?\s*:\s*(?:\[|-\s))/i;

/** Could a limit be set? Where none is named, the settings are not even loaded, which could print warnings. */
function limitIsNamed(): boolean {
  return [getConfigPath, findPolicyFile].some((find) => {
    try {
      const file = find();
      return file !== null && NAMES_LIMIT.test(fs.readFileSync(file, "utf-8"));
    } catch (e: any) {
      return e.code !== "ENOENT";
    }
  });
}

/** The limits in effect: the user's config, tightened by the project's policy. */
export function loadScanLimits(): ScanLimits {
  const settings: ScanLimitSettings = {};
  if (!limitIsNamed()) return { cooldown: null, monthlyCap: null, requireApproval: false };
  // One source that cannot be read must not switch off the other's limits.
  for (const source of [() => new ConfigManager().load().agent?.scan, () => loadPolicy()?.scan]) {
    try {
      tightenScanLimits(settings, source() ?? {});
    } catch { /* the reader says why */ }
  }
  const seconds = parseCooldown(settings.cooldown);
  return {
    cooldown: seconds ? { text: String(settings.cooldown), seconds } : null,
    monthlyCap: parseMonthlyCap(settings.monthlyCap) ?? null,
    requireApproval: settings.requireApproval === true,
  };
}

export function anyLimit(limits: ScanLimits): boolean {
  return limits.cooldown !== null || limits.monthlyCap !== null || limits.requireApproval;
}

// ── what is scanned ─────────────────────────────────────────────────

/** scheme, user and port are all optional: `git@github.com:o/r`, `https://github.com/o/r`, `github.com/o/r`. */
const GITHUB_PREFIX = /^(?:(?:[a-z][a-z0-9+.-]*:\/\/)?(?:[^/@\s]*@)?(?:www\.)?github\.com(?::[0-9]+\/|[:/])|\/+)/i;
const ANY_HOST = /^[a-z][a-z0-9+.-]*:\/\/[^/]+\//i;

/** One name for all the ways to write a repository that the API takes as the same one. */
export function repoTarget(repo: string, provider?: string): string {
  const host = (provider || "github").toLowerCase();
  let s = repo.trim();
  for (let before = ""; before !== s;) {
    before = s;
    s = s.replace(host === "github" ? GITHUB_PREFIX : ANY_HOST, "");
  }
  let parts = s.split(/[?#]/)[0].split("/").filter(Boolean);
  if (host === "github") parts = parts.slice(0, 2);
  if (parts.length > 0) parts.push(parts.pop()!.split("@")[0].replace(/\.git$/i, ""));
  return `${host}:${parts.join("/")}`.toLowerCase();
}

export function siteTarget(projectIdOrUrl: string): string {
  const s = projectIdOrUrl.trim().toLowerCase();
  // A project id has no dot; a URL may come without its scheme.
  if (!s.includes(".") && !s.includes("://")) return `site:${s}`;
  const host = s.replace(/^[a-z][a-z0-9+.-]*:\/\//, "").split(/[/?#]/)[0].split("@").pop()!;
  return `site:${host.replace(/:[0-9]*$/, "").replace(/^www\./, "").replace(/\.$/, "")}`;
}

/** The project id in an answer of the Sites API, which is what `rafter sites get` takes. */
function siteClaimId(data: any): string | undefined {
  return [data?.site?.id, data?.run?.project_id].find((id) => typeof id === "string");
}

// ── the record of started scans ─────────────────────────────────────

/** The one problem that a new record, beside a copy of the old one, puts right. */
const BAD_JSON = "not valid JSON";

const statePath = () => path.join(getRafterDir(), STATE_FILE);

/** An id that is safe to show inside a command. */
const SCAN_ID = /^[A-Za-z0-9_-]{1,128}$/;

const isStartedScan = (s: any): s is StartedScan =>
  !!s && typeof s === "object" && [s.id, s.kind, s.target, s.started_at].every((v) => typeof v === "string")
  && [s.started_at, s.answered_at ?? s.started_at].every((t) => typeof t === "string" && /^\d{4}-\d\d-\d\dT/.test(t) && !Number.isNaN(Date.parse(t)));

/** Read the record, let `change` work on it, and write it back when that changed it. */
function withState<T>(change: (scans: StartedScan[], readable: boolean) => T): T {
  let release = () => {};
  let scans: StartedScan[] = [];
  let problem: string | null = null;
  let before = "";
  let file = "";
  try {
    file = statePath();
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    release = acquireLock(file, 200);
  } catch (e: any) {
    problem = e.code ?? e.message;
  }
  try {
    if (!problem) {
      try {
        before = fs.readFileSync(file, "utf-8");
        const parsed = JSON.parse(before);
        if (!Array.isArray(parsed?.scans)) throw new SyntaxError();
        scans = parsed.scans.filter(isStartedScan);
        for (const s of scans) if (typeof s.scan_id !== "string" || !SCAN_ID.test(s.scan_id)) s.scan_id = null;
      } catch (e: any) {
        if (e.code !== "ENOENT") problem = e.code ?? BAD_JSON;
      }
    }
    if (problem) {
      warnOnce(`Warning: ${STATE_SHOWN} cannot be used (${problem}): scans started on this machine are not counted, and they hold back nothing.`);
    }

    const now = Date.now();
    const kept = scans.filter((s) => now - Date.parse(s.started_at) < KEEP_MS);
    // The clock was ahead when these were written. Counting from now on, they
    // hold a scan back for one cooldown, not until that clock's time.
    for (const s of kept) {
      if (Date.parse(s.started_at) > now) s.started_at = new Date(now).toISOString();
      if (s.answered_at !== undefined && Date.parse(s.answered_at) > now) s.answered_at = s.started_at;
    }

    const result = change(kept, problem === null);
    const after = JSON.stringify({ version: 1, scans: kept }, null, 2) + "\n";
    if ((!problem || problem === BAD_JSON) && after !== before && (before !== "" || kept.length > 0)) {
      try {
        writeUserFile(file, after, { copy: problem === BAD_JSON, mode: 0o600 });
      } catch (e: any) {
        if (kept.length > 0) warnOnce(`Warning: ${STATE_SHOWN} cannot be written (${e.code ?? e.message}): this scan is not counted for later limits.`);
      }
    }
    return result;
  } finally {
    release();
  }
}

/** The server said that this scan failed: it starts no cooldown and is not counted. */
export function markScanFailed(scanId: string): void {
  try {
    if (!fs.existsSync(statePath())) return;
    withState((scans) => {
      for (const s of scans) if (s.scan_id === scanId) s.failed = true;
    });
  } catch { /* the scan's own result matters more */ }
}

const monthStart = (now: number) => { const d = new Date(now); return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), 1); };
const nextMonth = (now: number) => { const d = new Date(now); return Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 1); };

/** What `rafter usage` adds when a limit is set. */
export function limitsReport(limits: ScanLimits): Record<string, unknown> {
  const overrides = withState((scans) =>
    scans.filter((s) => s.override && Date.parse(s.started_at) >= monthStart(Date.now())).length);
  return {
    cooldown: limits.cooldown?.text ?? null,
    monthly_cap: limits.monthlyCap,
    require_approval: limits.requireApproval,
    overrides_this_month: overrides,
  };
}

// ── the decision ────────────────────────────────────────────────────

interface AccountUsage { used: number; resetsAt: number; askedAt: number; }

/** Scans the account used in its billing period, or null when the API does not say. */
async function accountUsage(key: string): Promise<AccountUsage | null> {
  const askedAt = Date.now();
  try {
    const { data } = await apiClient.get(apiUrl("static/usage"), { headers: { "x-api-key": key }, timeout: USAGE_TIMEOUT_MS });
    const [fast, plus] = [data.quota.fast.used, data.quota.plus.used];
    const reset = data.quota.quota_reset_date;
    // Without a zone it is UTC.
    const resetsAt = Date.parse(/T.*(?:Z|[+-]\d\d:?\d\d)$/i.test(reset) ? reset : `${reset}Z`);
    if ([fast, plus].every((n) => Number.isInteger(n) && n >= 0) && resetsAt > askedAt) return { used: fast + plus, resetsAt, askedAt };
  } catch { /* counted on this machine instead */ }
  return null;
}

/** Why a scan was not started, for a person (`text`), an agent (`message`) and a program (`json`). */
export interface LimitStop {
  limits: LimitName[];
  text: string;
  message: string;
  json: Record<string, unknown>;
}

const shownTime = (ms: number) => `${new Date(ms).toISOString().slice(0, 16).replace("T", " ")} UTC`;

function decide(limits: ScanLimits, req: ScanRequest, scans: StartedScan[], readable: boolean, account: AccountUsage | null, approved: boolean, how: string, commit?: string): LimitStop | null {
  const now = Date.now();
  const name = escapeUnsafe(req.name);
  const started = (s: StartedScan) => Date.parse(s.started_at);
  const answered = (s: StartedScan) => s.scan_id !== null || s.answered_at !== undefined;
  const counted = scans.filter((s) => s.kind === req.kind && !s.failed && (answered(s) || now - started(s) < IN_FLIGHT_MS));
  // A site is named by its URL or by its project id, which its scans are read with.
  const ids = new Set(scans.filter((s) => s.target === req.target && s.scan_id !== null).map((s) => s.scan_id));
  const ofTarget = counted
    .filter((s) => s.target === req.target || (s.kind === "site" && s.scan_id !== null && (ids.has(s.scan_id) || siteTarget(s.scan_id) === req.target)))
    .sort((a, b) => started(b) - started(a));
  const reached: LimitName[] = [];
  const lines: string[] = [];
  const free: number[] = [];
  let never = false;
  let cap: Record<string, unknown> | null = null;

  if (limits.cooldown && ofTarget.length > 0) {
    const wait = limits.cooldown.seconds * 1000;
    const next = started(ofTarget[0]) + (answered(ofTarget[0]) ? wait : Math.min(wait, IN_FLIGHT_MS));
    if (now < next) {
      reached.push("cooldown");
      free.push(next);
      lines.push(`scan.cooldown is ${limits.cooldown.text}, and a scan of ${name} was started ${shownTime(started(ofTarget[0]))}. The next one is allowed from ${shownTime(next)}.`);
    }
  }
  if (limits.monthlyCap !== null) {
    const resetsAt = account?.resetsAt ?? nextMonth(now);
    const used = account
      // Scans the account may not have counted yet when it was asked.
      ? account.used + counted.filter((s) => !answered(s) || Date.parse(s.answered_at ?? s.started_at) >= account.askedAt).length
      : counted.filter((s) => started(s) >= monthStart(now)).length;
    cap = { limit: limits.monthlyCap, used, counted: account ? "account" : "this_machine", resets_at: new Date(resetsAt).toISOString() };
    if (used >= limits.monthlyCap && (account || readable || limits.monthlyCap === 0)) {
      reached.push("monthly_cap");
      if (limits.monthlyCap === 0) never = true;
      else free.push(resetsAt);
      const where = account ? "in this billing period, by your Rafter account's count"
        : `this month, counted on this machine${req.kind === "code" ? " because your account's usage could not be read" : ""}`;
      lines.push(limits.monthlyCap === 0 ? "scan.monthly_cap is 0: no remote scan starts without a person's permission."
        : `scan.monthly_cap is ${limits.monthlyCap}, and ${used} ${req.kind === "site" ? "site scan" : "scan"}${used === 1 ? " was" : "s were"} used ${where}. The count starts again ${shownTime(resetsAt)}.`);
    }
  }
  if (limits.requireApproval && !approved) {
    reached.push("require_approval");
    lines.push("scan.require_approval is on: every remote scan needs a person's yes.");
  }
  if (reached.length === 0) return null;

  const same = commit ? ofTarget.find((s) => s.commit === commit) : undefined;
  const last = same ?? ofTarget[0];
  const get = last?.scan_id ? `rafter ${req.kind === "site" ? "sites " : ""}get ${last.scan_id}` : null;
  const read = last && !answered(last) ? "No answer came back, so it may not have started; see https://rafter.so/dashboard" : get ? `Read its result with: ${get}` : "Its id is not known here; look for it at https://rafter.so/dashboard";
  const said = [
    ...(same ? [`This commit (${same.commit!.slice(0, 7)}) was already scanned, ${shownTime(started(same))}. ${read}`] : []),
    `Scan not started. ${lines.join("\n")}`,
    ...(last && !same ? [`The last scan of ${name} was started ${shownTime(started(last))}. ${read}`] : []),
  ].join("\n");
  const message = `${said}\nScanning anyway takes a person's permission for this one scan. Only if a person has given it to you, ${how}`;
  return {
    limits: reached,
    text: said,
    message,
    json: {
      error: "scan_limit_reached",
      limits: reached,
      message,
      target: req.name,
      branch: req.branch ?? null,
      commit: commit ?? null,
      same_commit_scanned: same !== undefined,
      last_scan: last ? { id: last.scan_id, started_at: last.started_at, branch: last.branch, commit: last.commit, get } : null,
      next_allowed_at: never || free.length === 0 ? null : new Date(Math.max(...free)).toISOString(),
      cooldown: limits.cooldown?.text ?? null,
      monthly_cap: cap,
      require_approval: limits.requireApproval,
    },
  };
}

/** A scan that may be started and is entered in the record. */
export class ScanClaim {
  constructor(private readonly id: string) {}

  private change(fn: (scans: StartedScan[], i: number) => void): void {
    withState((scans) => {
      const i = scans.findIndex((s) => s.id === this.id);
      if (i !== -1) fn(scans, i);
    });
  }

  /** The server took it; `scanId` is what reads its result, when the answer says so. */
  started(scanId?: string): void {
    this.change((scans, i) => {
      scans[i].answered_at = new Date().toISOString();
      if (scanId && SCAN_ID.test(scanId)) scans[i].scan_id = scanId;
    });
  }

  /** The Sites API answered with `data`; a page of some proxy is no answer. */
  siteAnswered(data: unknown): void {
    if (data !== null && typeof data === "object") this.started(siteClaimId(data));
    else this.requestFailed(undefined);
  }

  /** The request failed. It counts for a while when the connection broke: the scan may be running. */
  requestFailed(error: unknown): void {
    const code = (error as { code?: string; response?: unknown })?.code ?? "";
    if ((error as any)?.response === undefined && ["ECONNRESET", "ECONNABORTED", "EPIPE"].includes(code)) return;
    this.change((scans, i) => { scans.splice(i, 1); });
  }
}

export interface ClaimOptions {
  /** Who allowed the scan and why. Passes every limit. */
  override?: string;
  /** A person already said yes to this scan at a terminal. */
  approved?: boolean;
  /** How an agent passes the override, as the end of a sentence that starts "Only if a person has given it to you,". */
  how: string;
}

export const CLI_OVERRIDE_HOW = 'run the same command again with --override-limit "<who allowed it and why>".';
export const EMPTY_OVERRIDE = "--override-limit needs a text that says who allowed this scan and why.";

/**
 * Ask the limits for one scan. A claim, null when no limit is set, or why not.
 * Whoever gets a claim must report `started` or `requestFailed`.
 */
export async function claimScan(req: ScanRequest, key: string, opts: ClaimOptions): Promise<ScanClaim | LimitStop | null> {
  const limits = loadScanLimits();
  if (!anyLimit(limits)) return null;
  const commit = req.commit?.();
  const account = limits.monthlyCap !== null && req.kind === "code" ? await accountUsage(key) : null;

  const reason = opts.override === undefined ? undefined
    : [...escapeUnsafe(new RegexScanner().redact(opts.override.trim()))].slice(0, MAX_REASON_LENGTH).join("");
  const id = randomUUID();
  const stop = withState((scans, readable) => {
    const stop = decide(limits, req, scans, readable, account, opts.approved === true, opts.how, commit);
    if (stop && reason === undefined) return stop;
    scans.push({
      id, kind: req.kind, target: req.target, branch: req.branch ?? null, commit: commit ?? null, mode: req.mode ?? null,
      started_at: new Date().toISOString(), scan_id: null,
      ...(stop ? { override: { limits: stop.limits, reason: reason! } } : {}),
    });
    return stop;
  });
  if (stop && reason === undefined) return stop;
  const claim = new ScanClaim(id);
  if (stop) {
    const why = logOverride(req, stop, reason!);
    if (why) {
      claim.requestFailed(undefined);
      return withText(stop, `Scan not started. The override could not be written to the audit log (${why}), and a scan past a limit is always logged.`);
    }
  }
  return claim;
}

const withText = (stop: LimitStop, text: string): LimitStop => ({ ...stop, text, message: text, json: { ...stop.json, message: text } });

/** Why the override could not be logged, or null. The log comes first: a scan past a limit never starts unrecorded. */
function logOverride(req: ScanRequest, stop: LimitStop, reason: string): string | null {
  const names = stop.limits.map((l) => `scan.${l}`).join(", ");
  try {
    new AuditLogger().logRequired({
      eventType: "policy_override",
      action: { command: req.command, riskLevel: "high" },
      securityCheck: { passed: false, reason: `Remote scan limit overridden: ${names}`, details: { limits: stop.limits, target: req.name } },
      resolution: { actionTaken: "overridden", overrideReason: reason },
    });
  } catch (e: any) {
    return e.code ?? e.message;
  }
  console.error(`Warning: scan limit overridden (${names}) for ${escapeUnsafe(req.name)}. Reason given: ${reason}. This is in the audit log: rafter agent audit --event policy_override`);
  return null;
}

export const isStop = (r: ScanClaim | LimitStop | null): r is LimitStop => r !== null && !(r instanceof ScanClaim);
