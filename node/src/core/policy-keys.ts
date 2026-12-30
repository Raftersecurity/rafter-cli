import { escapeUnsafe } from "./warn-once.js";

/**
 * Every key the policy file may hold, per section, in snake_case. To add a
 * key, add it here: the camelCase spelling and the unknown-key warnings follow.
 * `x[]` is the shape of each entry of the list `x`; "" is the top level.
 * Same table as POLICY_KEYS in python/rafter_cli/core/policy_keys.py, checked
 * by python/tests/test_policy_key_warnings.py.
 */
export const POLICY_KEYS: Record<string, string[]> = {
  "": ["version", "risk_level", "command_policy", "scan", "ignore", "audit", "docs", "exclude_paths", "custom_patterns"],
  "command_policy": ["mode", "blocked_patterns", "require_approval", "allowed_patterns"],
  "scan": ["exclude_paths", "custom_patterns", "auto_update_betterleaks", "plus_requires_approval", "cooldown", "monthly_cap", "require_approval"],
  "scan.custom_patterns[]": ["name", "regex", "severity", "description"],
  "custom_patterns[]": ["name", "regex", "severity", "description"],
  "ignore[]": ["paths", "rules", "reason"],
  "audit": ["retention_days", "log_level", "log_path"],
  "docs[]": ["id", "path", "url", "description", "tags", "cache"],
  "docs[].cache": ["ttl_seconds"],
};

/** Where to look for a key that sits in the wrong section, in this order. */
const HOMES = ["scan", "command_policy", "audit", ""];

/** Words too general for their presence elsewhere to say what was meant. */
const GENERAL = new Set(["mode", "version"]);

/** A policy file comes with the repository, so what it can make us print is bounded. */
const MAX_WARNINGS = 20;
const MAX_KEY_LENGTH = 60;

const toCamel = (s: string) => s.replace(/_([a-z])/g, (_, c) => c.toUpperCase());

/** camelCase spelling -> snake_case key, for the multi-word keys of a section. */
export function camelAliases(section: string): Record<string, string> {
  return Object.fromEntries(POLICY_KEYS[section].filter((k) => k.includes("_")).map((k) => [toCamel(k), k]));
}

/** Accepted spelling -> snake_case key, per section. */
const KNOWN = new Map(Object.entries(POLICY_KEYS).map(([section, keys]) =>
  [section, new Map([...keys.map((k) => [k, k] as const), ...Object.entries(camelAliases(section))])] as const));

const isMapping = (v: unknown): v is Record<string, unknown> =>
  !!v && typeof v === "object" && !Array.isArray(v);

const plain = (s: string) => s.toLowerCase().replace(/[_-]/g, "");

/** Edits (insert, delete, replace, swap neighbors) that turn `a` into `b`. */
function editDistance(a: string, b: string): number {
  let before: number[] = [];
  let last = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    const row = [i];
    for (let j = 1; j <= b.length; j++) {
      row[j] = Math.min(last[j] + 1, row[j - 1] + 1, last[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        row[j] = Math.min(row[j], before[j - 2] + 1);
      }
    }
    before = last;
    last = row;
  }
  return last[b.length];
}

/** The key `key` was probably meant to be, quoted for the warning, or null. */
function suggestion(section: string, prefix: string, key: string): string | null {
  if (!/^[A-Za-z0-9_-]{2,40}$/.test(key)) return null;
  const typed = plain(key);

  const respelled = POLICY_KEYS[section].find((k) => plain(k) === typed);
  if (respelled) return `"${prefix}${respelled}"`;

  if (!section.includes("[]")) {
    for (const home of HOMES) {
      if (home === section) continue;
      const match = POLICY_KEYS[home].find((k) => plain(k) === typed && !GENERAL.has(k));
      if (match) return home ? `"${home}.${match}"` : `the top-level key "${match}"`;
    }
  }

  let best: string | null = null;
  let bestDistance = Math.min(2, Math.floor(typed.length / 3)) + 1;
  for (const k of POLICY_KEYS[section]) {
    const distance = editDistance(typed, plain(k));
    if (distance < bestDistance) [best, bestDistance] = [k, distance];
  }
  return best && `"${prefix}${best}"`;
}

function shownKey(key: string): string {
  const chars = Array.from(key.slice(0, 2 * MAX_KEY_LENGTH + 2));
  return escapeUnsafe(chars.length > MAX_KEY_LENGTH ? chars.slice(0, MAX_KEY_LENGTH).join("") + "…" : key);
}

/** One warning for each key in a parsed policy file that the CLI does not read. */
export function unknownKeyWarnings(policy: Record<string, unknown>): string[] {
  const warnings: string[] = [];

  // Returns false once the limit is reached, which ends the whole walk.
  const visit = (node: unknown, section: string, prefix: string): boolean => {
    if (!isMapping(node)) return true;
    for (const key of Object.keys(node)) {
      const name = KNOWN.get(section)!.get(key);
      if (name === undefined) {
        if (warnings.length === MAX_WARNINGS) {
          warnings.push("Warning: More unknown policy keys follow.");
          return false;
        }
        const meant = suggestion(section, prefix, key);
        warnings.push(
          `Warning: Unknown policy key "${prefix}${shownKey(key)}" — the rafter CLI ignores it.` + (meant ? ` Did you mean ${meant}?` : ""),
        );
        continue;
      }
      const child = section ? `${section}.${name}` : name;
      const value = node[key];
      if (KNOWN.has(child)) {
        if (!visit(value, child, `${prefix}${key}.`)) return false;
      } else if (KNOWN.has(`${child}[]`) && Array.isArray(value)) {
        for (let i = 0; i < value.length; i++) {
          if (!visit(value[i], `${child}[]`, `${prefix}${key}[${i}].`)) return false;
        }
      }
    }
    return true;
  };

  visit(policy, "", "");
  return warnings;
}
