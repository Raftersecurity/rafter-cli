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
const toSnake = (s: string) => s.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase();

/** The two spellings a key may have in the file: this CLI writes camelCase, Python snake_case. */
const spellings = (name: string) => [...new Set([name, toSnake(name)])];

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

/** Keys of the file that `config set` does not offer. */
const FILE_ENTRIES = [...ENTRIES, { segments: ["version"], type: "string" }, { segments: ["initialized"], type: "string" }];

/** Values that have always worked in the file, beyond the ones `config set` offers. */
const FILE_CHOICES: Record<string, string> = { "agent.notifications.minRiskLevel": "low|medium|high|critical" };

/** Switches of a protection, with the value that keeps it on. */
const PROTECTED_VALUE: Record<string, boolean> = {
  "agent.hooks.enabled": true,
  "agent.hooks.secretScan": true,
  "agent.hooks.commandPolicy": true,
  "agent.commandPolicy.allowProjectOverride": false,
  "agent.outputFiltering.redactSecrets": true,
  "agent.outputFiltering.blockPatterns": true,
  "agent.audit.logAllActions": true,
  "agent.scan.plusRequiresApproval": true,
};

/** Lists where every usable spelling counts: older Python releases wrote a second section on `config set`. */
const JOINED_LISTS = new Set(["agent.commandPolicy.blockedPatterns", "agent.commandPolicy.requireApproval"]);

const has = (o: object, k: string) => Object.prototype.hasOwnProperty.call(o, k);

/** The table's name for a key of the section at `path`, or null when it has none. Exact letter case only. */
function knownName(path: string[], key: string): string | null {
  const name = toCamel(key);
  const child = [...path, name];
  return isComponentPath(child) || FILE_ENTRIES.some((e) => e.segments.length >= child.length && matches(e.segments, child))
    ? name : null;
}

/** The entries of `agent.components` that are objects. The IDs are data and stay as they are. */
function validComponents(components: Record<string, any>): Record<string, any> {
  return Object.fromEntries(Object.entries(components).flatMap(([id, v]) => {
    if (!isObject(v) && v !== null) warnOnce(`Warning: config "agent.components.${id}" must be an object — using default.`);
    return isObject(v) ? [[id, Object.fromEntries(Object.entries(v).map(([k, x]) => [toCamel(k), x]))]] : [];
  }));
}

/** The value of one known key, from what the file holds under its spellings. */
function readValue(path: string[], found: unknown[]): unknown {
  const key = path.join(".");
  const type = FILE_CHOICES[key] ?? FILE_ENTRIES.find((e) => e.segments.length === path.length && matches(e.segments, path))?.type;
  const usable = (v: unknown) => !type ? isObject(v) : type === "object[]" ? Array.isArray(v) : !typeError(key, type, v);

  const values = found.filter(usable);
  if (found.some((v) => v !== null && !usable(v))) {
    const expected = type ? EXPECTED[type] ?? `one of: ${type.split("|").join(", ")}` : "an object";
    warnOnce(`Warning: config "${key}" must be ${expected} — using ${values.length ? "its other spelling" : "default"}.`);
  }
  if (values.length === 0) return undefined;
  if (key === "agent.components") return validComponents(values[0] as Record<string, any>);
  if (!type) return readConfigFile(values as Record<string, any>[], path);
  if (LIST_ENTRIES[key]) return LIST_ENTRIES[key](values[0] as unknown[]);
  if (JOINED_LISTS.has(key)) return [...new Set((values as string[][]).flat())];
  // An allowlist is a grant, so only what every spelling allows counts.
  if (key === "agent.commandPolicy.allowedPatterns") {
    return (values as string[][]).reduce((kept, list) => kept.filter((p) => list.includes(p)));
  }
  return has(PROTECTED_VALUE, key) && values.includes(PROTECTED_VALUE[key]) ? PROTECTED_VALUE[key] : values[0];
}

/**
 * The usable content of the config file: known keys in camelCase, the rest as
 * it is. What is missing, null (Python writes it for "not set") or of the wrong
 * type is left out, so the caller fills in the default: a hand-written file must
 * never crash the hook or switch a protection off by accident.
 *
 * `sections` has more than one member when the file spells a section both ways.
 * Only known sections are entered, so nesting elsewhere costs nothing.
 */
export function readConfigFile(sections: Record<string, any>[], path: string[] = []): Record<string, any> {
  const out: Record<string, any> = {};
  const names = new Set<string>();
  for (const section of sections) {
    for (const [key, value] of Object.entries(section)) {
      const name = knownName(path, key);
      if (name) names.add(name);
      else if (!has(out, key)) Object.defineProperty(out, key, { value, enumerable: true, writable: true, configurable: true });
    }
  }
  for (const name of names) {
    const found = sections.flatMap((s) => spellings(name).filter((k) => has(s, k)).map((k) => s[k]));
    const value = readValue([...path, name], found);
    if (value !== undefined) out[name] = value;
  }
  return out;
}

/** Is the Plus gate on under `scan` at the top level, where releases through 0.13.0 wrote it? */
export function hasTopLevelPlusApproval(raw: Record<string, any>): boolean {
  return isObject(raw.scan) && spellings("plusRequiresApproval").some((k) => raw.scan[k] === true);
}

/**
 * Set one value in the parsed config file and leave everything else in it as it
 * was, also what this version cannot use. An existing spelling is kept.
 */
export function setInConfigFile(raw: Record<string, any>, path: string[], value: unknown): void {
  const names = (i: number) => {
    const known = isComponentPath(path) && i > 1 ? null : knownName(path.slice(0, i), path[i]);
    return known ? spellings(known) : [path[i]];
  };
  let sections = [raw];
  path.slice(0, -1).forEach((name, i) => {
    const next = sections.flatMap((s) => names(i).filter((k) => has(s, k)).map((k) => s[k])).filter(isObject);
    if (next.length === 0) next.push(sections[0][name] = {});
    sections = next;
  });
  const last = path.length - 1;
  const stored = names(last).find((k) => has(sections[0], k)) ?? path[last];
  for (const s of sections) for (const k of names(last)) if (k !== stored || s !== sections[0]) delete s[k];
  sections[0][stored] = value;

  const key = path.join(".");
  if (isObject(raw.scan) && (key === "agent" || key === "agent.scan" || key === "agent.scan.plusRequiresApproval")) {
    for (const k of spellings("plusRequiresApproval")) delete raw.scan[k];
    if (Object.keys(raw.scan).length === 0) delete raw.scan;
  }
}
