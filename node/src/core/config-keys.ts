import { warnOnce } from "./warn-once.js";

/**
 * The keys `rafter agent config set` accepts, with the type each one takes.
 * A key nothing reads, or a value the loader discards, must fail at `set`: a
 * success message there left users with a safety setting that was never on.
 *
 * `*` matches one segment. Same table as python/rafter_cli/core/config_keys.py,
 * checked by python/tests/test_config_keys.py.
 */
export const CONFIG_KEYS: Record<string, string> = {
  "backend.apiKey": "string",
  "backend.endpoint": "string",
  "agent.riskLevel": "minimal|moderate|aggressive",
  "agent.environments.*.enabled": "boolean",
  "agent.environments.*.skillPath": "string",
  "agent.environments.*.skillsDir": "string",
  "agent.environments.*.mcpPath": "string",
  "agent.environments.*.configPath": "string",
  "agent.skills.autoUpdate": "boolean",
  "agent.skills.installOnInit": "boolean",
  "agent.skills.backupBeforeUpdate": "boolean",
  "agent.commandPolicy.mode": "allow-all|approve-dangerous|deny-list",
  "agent.commandPolicy.blockedPatterns": "string[]",
  "agent.commandPolicy.requireApproval": "string[]",
  "agent.commandPolicy.allowedPatterns": "string[]",
  "agent.commandPolicy.allowProjectOverride": "boolean",
  "agent.outputFiltering.redactSecrets": "boolean",
  "agent.outputFiltering.blockPatterns": "boolean",
  "agent.usage.enabled": "boolean",
  "agent.audit.logAllActions": "boolean",
  "agent.audit.retentionDays": "number",
  "agent.audit.logLevel": "debug|info|warn|error",
  "agent.audit.logPath": "string",
  "agent.notifications.webhook": "string",
  "agent.notifications.minRiskLevel": "high|critical",
  "agent.hooks.enabled": "boolean",
  "agent.hooks.secretScan": "boolean",
  "agent.hooks.commandPolicy": "boolean",
  "agent.scan.excludePaths": "string[]",
  "agent.scan.customPatterns": "object[]",
  "agent.scan.ignore": "object[]",
  "agent.scan.autoUpdateBetterleaks": "boolean",
  "agent.scan.plusRequiresApproval": "boolean",
};

const ENTRIES = Object.entries(CONFIG_KEYS).map(([key, type]) => ({ segments: key.split("."), type }));

const toCamel = (s: string) => s.replace(/_([a-z0-9])/g, (_, c) => c.toUpperCase());

/** Component IDs under `agent.components` are data, not field names. */
function isComponentPath(segments: string[]): boolean {
  return segments[0] === "agent" && segments[1] === "components";
}

/**
 * The stored spelling of a user-typed key: camelCase, and under `agent.` for
 * the `scan.*` form that `.rafter.yml` and the docs use.
 */
export function canonicalConfigKey(key: string): string {
  const segments = key.split(".");
  if (segments[0] === "scan") segments.unshift("agent");
  return (isComponentPath(segments) ? segments : segments.map(toCamel)).join(".");
}

function matches(pattern: string[], segments: string[]): boolean {
  return segments.every((s, i) => pattern[i] === "*" || pattern[i] === s);
}

const isObject = (v: unknown): v is Record<string, any> => v !== null && typeof v === "object" && !Array.isArray(v);
const isStrings = (v: unknown) => Array.isArray(v) && v.every((x) => typeof x === "string");

function typeError(key: string, type: string, value: unknown): string | null {
  const isObjects = (v: unknown) => Array.isArray(v) && v.every(isObject);
  switch (type) {
    case "string": return typeof value === "string" ? null : `${key} must be a string`;
    case "boolean": return typeof value === "boolean" ? null : `${key} must be true or false`;
    case "number": return Number.isFinite(value) ? null : `${key} must be a number`;
    case "string[]": return isStrings(value) ? null : `${key} must be a JSON array of strings`;
    case "object[]": return isObjects(value) ? null : `${key} must be a JSON array of objects`;
    default: return typeof value === "string" && type.split("|").includes(value)
      ? null : `${key} must be one of: ${type.split("|").join(", ")}`;
  }
}

/** Why `value` cannot be stored at canonical `key`, or null when it can. */
export function configSetError(key: string, value: unknown): string | null {
  const segments = key.split(".");
  if (isComponentPath(segments)) return null;
  const leaf = ENTRIES.find((e) => e.segments.length === segments.length && matches(e.segments, segments));
  if (leaf) return typeError(key, leaf.type, value);

  const isSection = ENTRIES.some((e) => e.segments.length > segments.length && matches(e.segments, segments));
  if (!isSection) {
    const nested = `agent.${key}`.split(".");
    const known = ENTRIES.some((e) => e.segments.length >= nested.length && matches(e.segments, nested));
    return `Unknown config key: ${key}` + (known ? ` (did you mean agent.${key}?)` : "");
  }
  if (!isObject(value)) {
    return `${key} is a section: set one of its keys, or pass a JSON object`;
  }
  for (const [k, v] of Object.entries(value)) {
    const error = configSetError(`${key}.${k}`, v);
    if (error) return error;
  }
  return null;
}

/** Is `key` stored as free text? Then `config set` keeps the argument as typed. */
export function isStringConfigKey(key: string): boolean {
  const segments = key.split(".");
  return ENTRIES.some((e) => e.type === "string" && e.segments.length === segments.length && matches(e.segments, segments));
}

/** Rename an object value's field names to the stored spelling. */
export function canonicalConfigValue(key: string, value: unknown): unknown {
  if (!isObject(value)) return value;
  if (isComponentPath(key.split("."))) return value;
  return Object.fromEntries(Object.entries(value).map(([k, v]) => {
    const name = toCamel(k);
    return [name, canonicalConfigValue(`${key}.${name}`, v)];
  }));
}

const EXPECTED: Record<string, string> = {
  "string": "a string",
  "boolean": "a boolean",
  "number": "a number",
  "string[]": "an array of strings",
  "object[]": "an array",
};

/** Entries of `agent.scan.customPatterns` that can be scanned for. */
function validCustomPatterns(entries: unknown[]): unknown[] {
  return entries.filter((p) => {
    if (!isObject(p) || typeof p.name !== "string" || !p.name || typeof p.regex !== "string" || !p.regex) {
      warnOnce("Warning: skipping malformed scan.customPatterns entry — must have name and regex.");
      return false;
    }
    try {
      new RegExp(p.regex);
    } catch {
      warnOnce(`Warning: skipping custom pattern "${p.name}" — invalid regex.`);
      return false;
    }
    if (!["low", "medium", "high", "critical"].includes(p.severity)) {
      if (p.severity != null) {
        warnOnce(`Warning: custom pattern "${p.name}" — severity must be one of: low, medium, high, critical — using "high".`);
      }
      p.severity = "high";
    }
    return true;
  });
}

/**
 * Entries of `agent.scan.ignore` that hide what they say they hide. One with
 * unusable `rules` is dropped: without them it would hide every finding.
 */
function validIgnoreRules(entries: unknown[]): unknown[] {
  return entries.filter((r) => {
    const ok = isObject(r) && isStrings(r.paths) && r.paths.length > 0 && r.paths.every(Boolean)
      && (r.rules == null || isStrings(r.rules));
    if (!ok) {
      warnOnce('Warning: skipping malformed scan.ignore entry — "paths" must be a non-empty array of strings, and "rules" an array of strings.');
      return false;
    }
    if (typeof r.reason !== "string") delete r.reason;
    if (r.rules == null) delete r.rules;
    return true;
  });
}

const LIST_ENTRIES: Record<string, (entries: unknown[]) => unknown[]> = {
  "agent.scan.customPatterns": validCustomPatterns,
  "agent.scan.ignore": validIgnoreRules,
};

/**
 * Remove from a config read from disk every section and value of the wrong
 * type, so the caller fills in the default. A hand-written file must never
 * crash the hook or switch a protection off by accident. null means "not set":
 * the Python CLI writes it for that.
 */
export function dropInvalidConfigValues(node: Record<string, any>, segments: string[] = []): void {
  for (const [name, value] of Object.entries(node)) {
    const path = [...segments, name];
    const key = path.join(".");
    const leaf = ENTRIES.find((e) => e.segments.length === path.length && matches(e.segments, path));
    const isSection = isComponentPath(path) || ENTRIES.some((e) => e.segments.length > path.length && matches(e.segments, path));
    if (!leaf && !isSection) continue;

    const expected = leaf ? EXPECTED[leaf.type] ?? `one of: ${leaf.type.split("|").join(", ")}` : "an object";
    const ok = !leaf ? isObject(value) : leaf.type === "object[]" ? Array.isArray(value) : !typeError(key, leaf.type, value);
    if (!ok) {
      if (value !== null) warnOnce(`Warning: config "${key}" must be ${expected} — using default.`);
      delete node[name];
    } else if (LIST_ENTRIES[key]) {
      node[name] = LIST_ENTRIES[key](value);
    } else if (!leaf && !(isComponentPath(path) && path.length > 2)) {
      dropInvalidConfigValues(value, path);
    }
  }
}
