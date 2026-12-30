import fs from "fs";
import path from "path";
import crypto from "crypto";
import { execSync } from "child_process";
import yaml from "js-yaml";
import { camelAliases, unknownKeyWarnings } from "./policy-keys.js";
import { COOLDOWN_EXPECTED, limitAsWritten, MONTHLY_CAP_EXPECTED, parseCooldown, parseMonthlyCap } from "./scan-limit-values.js";
import { readingFile, warnOnce } from "./warn-once.js";

export interface PolicyCustomPattern {
  name: string;
  regex: string;
  severity: "low" | "medium" | "high" | "critical";
}

export interface PolicyDocEntry {
  id: string;
  path?: string;
  url?: string;
  description?: string;
  tags?: string[];
  cache?: {
    ttlSeconds: number;
  };
}

export interface PolicyIgnoreRule {
  /** Glob patterns matching files where findings should be suppressed. Required. */
  paths: string[];
  /** Pattern names to suppress (case-insensitive). Omitted = suppress all rules. */
  rules?: string[];
  /** Human-readable rationale, surfaced in the JSON `_suppressed` output. */
  reason?: string;
}

export interface PolicyFile {
  version?: string;
  riskLevel?: string;
  commandPolicy?: {
    mode?: string;
    blockedPatterns?: string[];
    requireApproval?: string[];
    allowedPatterns?: string[];
  };
  scan?: {
    excludePaths?: string[];
    customPatterns?: PolicyCustomPattern[];
    autoUpdateBetterleaks?: boolean;
    plusRequiresApproval?: boolean;
    cooldown?: string | false;
    monthlyCap?: number | "off" | false;
    requireApproval?: boolean;
  };
  ignore?: PolicyIgnoreRule[];
  audit?: {
    retentionDays?: number;
    logLevel?: string;
    logPath?: string;
  };
  docs?: PolicyDocEntry[];
}

/**
 * Policy file candidates, in precedence order.
 *
 * sable-c1c — the cloud scanner (rafter-backend) reads `.rafter/config.yml`
 * (subdir + `config.yml`), while the CLI canonical is `.rafter.yml`. To
 * unbreak customers writing either shape, the CLI now reads both
 * indefinitely. Precedence: canonical dotfile first; backend file is the
 * fallback. If both are present, the dotfile wins (canonical).
 *
 * Schema compatibility is handled separately in `mapPolicy` — top-level
 * `exclude_paths` / `custom_patterns` (backend flat shape) is accepted
 * alongside `scan.exclude_paths` / `scan.custom_patterns` (CLI nested).
 */
const POLICY_FILE_CANDIDATES: string[] = [
  ".rafter.yml",
  ".rafter.yaml",
  path.join(".rafter", "config.yml"),
  path.join(".rafter", "config.yaml"),
];

/**
 * Find a policy file by walking from cwd up to git root.
 *
 * For each directory, check candidates in precedence order; the first hit
 * wins. The walk only ascends — siblings are not considered.
 */
export function findPolicyFile(startDir: string = process.cwd()): string | null {
  let dir = startDir;
  // Bound the walk by the git root of the START dir, not of the process cwd
  // (sable-lu0j) — otherwise discovering a policy for a scan target in another
  // tree stops at the wrong root.
  const root = getGitRoot(startDir) || path.parse(dir).root;

  while (true) {
    for (const filename of POLICY_FILE_CANDIDATES) {
      const candidate = path.join(dir, filename);
      if (fs.existsSync(candidate)) {
        return candidate;
      }
    }
    const parent = path.dirname(dir);
    if (parent === dir || dir === root) {
      break;
    }
    dir = parent;
  }

  return null;
}

let unknownKeysReported = true;

/**
 * For the agent hooks: nobody edits the policy there, and Windsurf shows the
 * agent stderr as the reason for a block.
 */
export function leaveOutUnknownKeys(): void {
  unknownKeysReported = false;
}

/**
 * Load and parse the policy file, returning null if not found
 */
export function loadPolicy(baseDir?: string): PolicyFile | null {
  // Discover the policy from the scan target, not the process cwd (sable-lu0j):
  // an ambient `.rafter.yml` in cwd must not govern a scan of a different tree.
  const policyPath = findPolicyFile(baseDir ?? process.cwd());
  if (!policyPath) return null;

  let content = "";
  try {
    content = fs.readFileSync(policyPath, "utf-8");
    readingFile(policyPath, content);
    const loaded = yaml.load(content) as Record<string, any>;
    if (!isPlainObject(loaded)) return null;
    if (unknownKeysReported) unknownKeyWarnings(loaded).forEach(warnOnce);
    const parsed = normalizeKeySpelling(loaded);
    if (isPlainObject(parsed.scan)) {
      try {
        parsed.scan = { ...parsed.scan, ...limitsAsWritten(content) };
      } catch { /* a tag that only the full parser knows: its value stands */ }
    }
    return validatePolicy(mapPolicy(parsed), parsed);
  } catch (e: any) {
    warnOnce(`Warning: Failed to parse policy file ${policyPath}: ${e.message}`);
    // A key given twice stops this parser and not Python's. That must not switch off a scan limit.
    try {
      const scan = limitsAsWritten(content);
      if (Object.keys(scan).length > 0) return validatePolicy(mapPolicy({ scan }), { scan });
    } catch { /* not YAML at all */ }
    return null;
  }
}

/** The scan limits as the text of the file gives them; of a key given twice, the last. */
function limitsAsWritten(content: string): Record<string, unknown> {
  const loaded = yaml.load(content, { schema: yaml.FAILSAFE_SCHEMA, json: true });
  const scan = isPlainObject(loaded) ? normalizeKeySpelling(loaded).scan : undefined;
  if (!isPlainObject(scan)) return {};
  return Object.fromEntries(["cooldown", "monthly_cap", "require_approval"]
    .filter((key) => Object.prototype.hasOwnProperty.call(scan, key))
    .map((key) => [key, limitAsWritten(key, scan[key])]));
}

const isPlainObject = (v: unknown): v is Record<string, any> =>
  !!v && typeof v === "object" && !Array.isArray(v);

/** Copy `d` with known camelCase keys renamed to snake_case; snake_case wins. */
function snakeKeys(d: Record<string, any>, aliases: Record<string, string>): Record<string, any> {
  const has = (o: object, k: string) => Object.prototype.hasOwnProperty.call(o, k);
  // fromEntries defines own properties, so a "__proto__" key stays a plain key.
  const out = Object.fromEntries(Object.entries(d).filter(([k]) => !has(aliases, k)));
  for (const [camel, snake] of Object.entries(aliases)) {
    if (has(d, camel) && !has(d, snake)) out[snake] = d[camel];
  }
  return out;
}

/**
 * Rewrite camelCase policy keys to the snake_case `mapPolicy` reads. The hosted
 * scanner accepts both spellings too, with snake_case winning (sable-req5).
 */
function normalizeKeySpelling(loaded: Record<string, any>): Record<string, any> {
  const raw = snakeKeys(loaded, camelAliases(""));
  for (const section of ["command_policy", "scan", "audit"]) {
    if (isPlainObject(raw[section])) raw[section] = snakeKeys(raw[section], camelAliases(section));
  }
  if (Array.isArray(raw.docs)) {
    raw.docs = raw.docs.map((e: any) =>
      isPlainObject(e) && isPlainObject(e.cache)
        ? { ...e, cache: snakeKeys(e.cache, camelAliases("docs[].cache")) }
        : e,
    );
  }
  return raw;
}

/**
 * Map snake_case YAML keys to camelCase PolicyFile
 */
function mapPolicy(raw: Record<string, any>): PolicyFile {
  const policy: PolicyFile = {};

  if (raw.version) policy.version = String(raw.version);
  if (raw.risk_level) policy.riskLevel = raw.risk_level;

  if (raw.command_policy && typeof raw.command_policy === "object") {
    policy.commandPolicy = {};
    if (raw.command_policy.mode) policy.commandPolicy.mode = raw.command_policy.mode;
    if (Array.isArray(raw.command_policy.blocked_patterns)) {
      policy.commandPolicy.blockedPatterns = raw.command_policy.blocked_patterns;
    }
    if (Array.isArray(raw.command_policy.require_approval)) {
      policy.commandPolicy.requireApproval = raw.command_policy.require_approval;
    }
    if (Array.isArray(raw.command_policy.allowed_patterns)) {
      policy.commandPolicy.allowedPatterns = raw.command_policy.allowed_patterns;
    }
  }

  if (raw.scan && typeof raw.scan === "object") {
    policy.scan = {};
    if (Array.isArray(raw.scan.exclude_paths)) {
      policy.scan.excludePaths = raw.scan.exclude_paths;
    }
    if (Array.isArray(raw.scan.custom_patterns)) {
      policy.scan.customPatterns = raw.scan.custom_patterns.map((p: any) => ({
        name: p.name,
        regex: p.regex,
        severity: p.severity || "high",
      }));
    }
    if (typeof raw.scan.auto_update_betterleaks === "boolean") {
      policy.scan.autoUpdateBetterleaks = raw.scan.auto_update_betterleaks;
    }
    if (typeof raw.scan.plus_requires_approval === "boolean") {
      policy.scan.plusRequiresApproval = raw.scan.plus_requires_approval;
    }
    if (parseCooldown(raw.scan.cooldown) !== undefined) policy.scan.cooldown = raw.scan.cooldown;
    if (parseMonthlyCap(raw.scan.monthly_cap) !== undefined) policy.scan.monthlyCap = raw.scan.monthly_cap;
    if (typeof raw.scan.require_approval === "boolean") policy.scan.requireApproval = raw.scan.require_approval;
  }

  // sable-c1c — backend flat-shape compat. rafter-backend reads
  // exclude_paths / custom_patterns at the top level (no `scan:` nesting),
  // so customers writing the backend shape get the same behavior locally.
  // Nested form takes precedence if both are present in the same file.
  if (!policy.scan?.excludePaths && Array.isArray(raw.exclude_paths)) {
    policy.scan = policy.scan || {};
    policy.scan.excludePaths = raw.exclude_paths;
  }
  if (!policy.scan?.customPatterns && Array.isArray(raw.custom_patterns)) {
    policy.scan = policy.scan || {};
    policy.scan.customPatterns = raw.custom_patterns.map((p: any) => ({
      name: p.name,
      regex: p.regex,
      severity: p.severity || "high",
    }));
  }

  if (Array.isArray(raw.ignore)) {
    const rules: PolicyIgnoreRule[] = [];
    for (const entry of raw.ignore) {
      if (!entry || typeof entry !== "object") {
        warnOnce(`Warning: skipping malformed ignore entry — must be an object with paths.`);
        continue;
      }
      const paths = entry.paths;
      if (!Array.isArray(paths) || paths.length === 0) {
        warnOnce(`Warning: skipping ignore entry — "paths" must be a non-empty array of strings.`);
        continue;
      }
      // Dropping a non-list `rules` would widen the entry to every pattern.
      if ("rules" in entry && !Array.isArray(entry.rules)) {
        warnOnce(`Warning: skipping ignore entry — "rules" must be an array of strings.`);
        continue;
      }
      const rule: PolicyIgnoreRule = { paths: paths.map((p: any) => String(p)) };
      if (Array.isArray(entry.rules)) {
        rule.rules = entry.rules.map((r: any) => String(r));
      }
      if (typeof entry.reason === "string" && entry.reason) {
        rule.reason = entry.reason;
      }
      rules.push(rule);
    }
    if (rules.length > 0) {
      policy.ignore = rules;
    }
  }

  if (raw.audit && typeof raw.audit === "object") {
    policy.audit = {};
    if (raw.audit.retention_days != null) {
      policy.audit.retentionDays = Number(raw.audit.retention_days);
    }
    if (raw.audit.log_level) policy.audit.logLevel = raw.audit.log_level;
    if (raw.audit.log_path) policy.audit.logPath = String(raw.audit.log_path);
  }

  if (Array.isArray(raw.docs)) {
    policy.docs = [];
    const seenIds = new Set<string>();
    for (const entry of raw.docs) {
      if (!entry || typeof entry !== "object") {
        warnOnce(`Warning: skipping malformed docs entry — must be an object.`);
        continue;
      }
      const hasPath = typeof entry.path === "string" && entry.path.length > 0;
      const hasUrl = typeof entry.url === "string" && entry.url.length > 0;
      if (hasPath === hasUrl) {
        warnOnce(`Warning: skipping docs entry — must have exactly one of "path" or "url".`);
        continue;
      }
      const id = typeof entry.id === "string" && entry.id.length > 0
        ? entry.id
        : deriveDocId(hasPath ? entry.path : entry.url, hasPath ? "path" : "url");
      if (seenIds.has(id)) {
        warnOnce(`Warning: skipping docs entry with duplicate id "${id}".`);
        continue;
      }
      seenIds.add(id);

      const doc: PolicyDocEntry = { id };
      if (hasPath) doc.path = entry.path;
      if (hasUrl) doc.url = entry.url;
      if (typeof entry.description === "string") doc.description = entry.description;
      if (Array.isArray(entry.tags) && entry.tags.every((t: any) => typeof t === "string")) {
        doc.tags = entry.tags;
      } else if (entry.tags !== undefined) {
        warnOnce(`Warning: docs entry "${id}" — tags must be a list of strings, ignoring.`);
      }
      if (entry.cache && typeof entry.cache === "object") {
        const ttl = entry.cache.ttl_seconds;
        if (!hasUrl) {
          warnOnce(`Warning: docs entry "${id}" — cache is only valid with url, ignoring.`);
        } else if (typeof ttl === "number" && ttl > 0 && Number.isFinite(ttl)) {
          doc.cache = { ttlSeconds: Math.floor(ttl) };
        } else {
          warnOnce(`Warning: docs entry "${id}" — cache.ttl_seconds must be a positive number, ignoring.`);
        }
      }
      policy.docs.push(doc);
    }
  }

  return policy;
}

function deriveDocId(source: string, kind: "path" | "url"): string {
  if (kind === "path") {
    const base = path.basename(source);
    const withoutExt = base.replace(/\.[^./]+$/, "");
    return withoutExt || base;
  }
  return crypto.createHash("sha256").update(source).digest("hex").slice(0, 8);
}

const VALID_RISK_LEVELS = new Set(["minimal", "moderate", "aggressive"]);
const VALID_COMMAND_MODES = new Set(["allow-all", "approve-dangerous", "deny-list"]);
const VALID_LOG_LEVELS = new Set(["debug", "info", "warn", "error"]);

/**
 * Validate a mapped policy, warn on stderr for invalid fields, strip them out.
 * `raw` is the parsed YAML with snake_case keys.
 */
function validatePolicy(policy: PolicyFile, raw: Record<string, any>): PolicyFile {
  if (policy.version !== undefined && typeof policy.version !== "string") {
    warnOnce(`Warning: "version" must be a string — ignoring.`);
    delete policy.version;
  }

  if (policy.riskLevel !== undefined && !VALID_RISK_LEVELS.has(policy.riskLevel)) {
    warnOnce(`Warning: "risk_level" must be one of: minimal, moderate, aggressive — ignoring.`);
    delete policy.riskLevel;
  }

  if (policy.commandPolicy) {
    if (policy.commandPolicy.mode !== undefined && !VALID_COMMAND_MODES.has(policy.commandPolicy.mode)) {
      warnOnce(`Warning: "command_policy.mode" must be one of: allow-all, approve-dangerous, deny-list — ignoring.`);
      delete policy.commandPolicy.mode;
    }
    if (policy.commandPolicy.blockedPatterns !== undefined) {
      if (!Array.isArray(policy.commandPolicy.blockedPatterns) || !policy.commandPolicy.blockedPatterns.every((v: any) => typeof v === "string")) {
        warnOnce(`Warning: "command_policy.blocked_patterns" must be an array of strings — ignoring.`);
        delete policy.commandPolicy.blockedPatterns;
      }
    }
    if (policy.commandPolicy.requireApproval !== undefined) {
      if (!Array.isArray(policy.commandPolicy.requireApproval) || !policy.commandPolicy.requireApproval.every((v: any) => typeof v === "string")) {
        warnOnce(`Warning: "command_policy.require_approval" must be an array of strings — ignoring.`);
        delete policy.commandPolicy.requireApproval;
      }
    }
    if (policy.commandPolicy.allowedPatterns !== undefined) {
      if (!Array.isArray(policy.commandPolicy.allowedPatterns) || !policy.commandPolicy.allowedPatterns.every((v: any) => typeof v === "string")) {
        warnOnce(`Warning: "command_policy.allowed_patterns" must be an array of strings — ignoring.`);
        delete policy.commandPolicy.allowedPatterns;
      }
    }
  }

  if (policy.scan) {
    if (policy.scan.excludePaths !== undefined) {
      if (!Array.isArray(policy.scan.excludePaths) || !policy.scan.excludePaths.every((v: any) => typeof v === "string")) {
        warnOnce(`Warning: "scan.exclude_paths" must be an array of strings — ignoring.`);
        delete policy.scan.excludePaths;
      }
    }
    if (policy.scan.customPatterns !== undefined) {
      if (!Array.isArray(policy.scan.customPatterns)) {
        warnOnce(`Warning: "scan.custom_patterns" must be an array — ignoring.`);
        delete policy.scan.customPatterns;
      } else {
        const valid: PolicyCustomPattern[] = [];
        for (const v of policy.scan.customPatterns) {
          if (!v || typeof v !== "object" || typeof v.name !== "string" || !v.name || typeof v.regex !== "string" || !v.regex || typeof v.severity !== "string") {
            warnOnce(`Warning: skipping malformed custom_patterns entry — must have name, regex, severity.`);
            continue;
          }
          try {
            new RegExp(v.regex);
          } catch {
            warnOnce(`Warning: skipping custom pattern "${v.name}" — invalid regex.`);
            continue;
          }
          valid.push(v);
        }
        if (valid.length > 0) {
          policy.scan.customPatterns = valid;
        } else {
          delete policy.scan.customPatterns;
        }
      }
    }
    // sable-o4k — only a boolean reaches policy.scan (mapping guards the type),
    // so warn directly off the raw value when it's present but malformed.
    if (raw.scan && typeof raw.scan === "object" &&
        raw.scan.auto_update_betterleaks !== undefined &&
        typeof raw.scan.auto_update_betterleaks !== "boolean") {
      warnOnce(`Warning: "scan.auto_update_betterleaks" must be a boolean — ignoring.`);
    }
    // sable-9ddf — only a boolean reaches policy.scan (mapping guards the type).
    if (raw.scan && typeof raw.scan === "object" &&
        raw.scan.plus_requires_approval !== undefined &&
        typeof raw.scan.plus_requires_approval !== "boolean") {
      warnOnce(`Warning: "scan.plus_requires_approval" must be a boolean — ignoring.`);
    }
    if (isPlainObject(raw.scan)) {
      const { cooldown, monthly_cap: cap, require_approval: approval } = raw.scan;
      if (cooldown !== undefined && parseCooldown(cooldown) === undefined) {
        warnOnce(`Warning: "scan.cooldown" must be ${COOLDOWN_EXPECTED} — ignoring.`);
      }
      if (cap !== undefined && parseMonthlyCap(cap) === undefined) {
        warnOnce(`Warning: "scan.monthly_cap" must be ${MONTHLY_CAP_EXPECTED} — ignoring.`);
      }
      if (approval !== undefined && typeof approval !== "boolean") {
        warnOnce(`Warning: "scan.require_approval" must be a boolean — ignoring.`);
      }
    }
  }

  if (policy.ignore !== undefined) {
    if (!Array.isArray(policy.ignore)) {
      warnOnce(`Warning: "ignore" must be an array — ignoring.`);
      delete policy.ignore;
    } else {
      const valid: PolicyIgnoreRule[] = [];
      for (const entry of policy.ignore) {
        if (!entry || typeof entry !== "object") {
          warnOnce(`Warning: skipping malformed ignore entry — must be an object with paths.`);
          continue;
        }
        if (!Array.isArray(entry.paths) || entry.paths.length === 0 || !entry.paths.every((p) => typeof p === "string" && p)) {
          warnOnce(`Warning: skipping ignore entry — "paths" must be a non-empty array of strings.`);
          continue;
        }
        if (entry.rules !== undefined && (!Array.isArray(entry.rules) || !entry.rules.every((r) => typeof r === "string"))) {
          warnOnce(`Warning: skipping ignore entry — "rules" must be an array of strings.`);
          continue;
        }
        if (entry.reason !== undefined && typeof entry.reason !== "string") {
          warnOnce(`Warning: ignore entry "reason" must be a string — dropping reason.`);
          delete entry.reason;
        }
        valid.push(entry);
      }
      if (valid.length > 0) {
        policy.ignore = valid;
      } else {
        delete policy.ignore;
      }
    }
  }

  if (policy.audit) {
    if (policy.audit.retentionDays !== undefined && (typeof policy.audit.retentionDays !== "number" || isNaN(policy.audit.retentionDays))) {
      warnOnce(`Warning: "audit.retention_days" must be a number — ignoring.`);
      delete policy.audit.retentionDays;
    }
    if (policy.audit.logLevel !== undefined && !VALID_LOG_LEVELS.has(policy.audit.logLevel)) {
      warnOnce(`Warning: "audit.log_level" must be one of: debug, info, warn, error — ignoring.`);
      delete policy.audit.logLevel;
    }
    if (policy.audit.logPath !== undefined && typeof policy.audit.logPath !== "string") {
      warnOnce(`Warning: "audit.log_path" must be a string — ignoring.`);
      delete policy.audit.logPath;
    }
  }

  return policy;
}

function getGitRoot(cwd?: string): string | null {
  try {
    return execSync("git rev-parse --show-toplevel", {
      encoding: "utf-8",
      cwd: cwd && fs.existsSync(cwd) && fs.statSync(cwd).isDirectory() ? cwd : undefined,
      stdio: ["pipe", "pipe", "ignore"],
    }).trim();
  } catch {
    return null;
  }
}
