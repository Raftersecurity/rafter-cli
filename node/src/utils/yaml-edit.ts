/**
 * Change a YAML file by its lines, so comments and order stay. Twin of python/rafter_cli/utils/yaml_edit.py.
 *
 * Each edit is checked by parsing it: the answer must be the data the caller
 * wants. A file no edit passes for is not rewritten by dumping it.
 */
import { isDeepStrictEqual } from "util";
import yaml from "js-yaml";

/** What dumping a file would lose: a comment or an anchor. */
const LOST_BY_DUMPING = /(^|\s)(#|&\S)/m;
const TAB_INDENT = /^ *\t/m;
type Span = [number, number];
type Data = Record<string, any>;

const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const depthOf = (line: string) => line.length - line.trimStart().length;
const isPlain = (v: unknown): v is Data => !!v && typeof v === "object" && !Array.isArray(v);

/** [line of `key:`, line after its last content] for a top-level block. */
function block(lines: string[], key: string): Span | null {
  const head = new RegExp(`^${escape(key)}:\\s*(#.*)?$`);
  const start = lines.findIndex((l) => head.test(l.replace(/[\r\n]+$/, "")));
  if (start < 0) return null;
  let end = start + 1;
  for (let i = start + 1; i < lines.length; i++) {
    const text = lines[i].trim();
    if (!text || text.startsWith("#")) continue;
    if (!(/^[ \t]/.test(lines[i]) || text.startsWith("- ") || text === "-")) break;
    end = i + 1;
  }
  return [start, end];
}

function indentOf(lines: string[], [start, end]: Span): string | null {
  for (const line of lines.slice(start + 1, end)) {
    if (line.trim() && !line.trim().startsWith("#")) return line.slice(0, depthOf(line));
  }
  return null;
}

/** `lines` less one entry of the block: `child:` and what is under it, or the list item `child`. */
function withoutChild(lines: string[], span: Span, child: string): string[] {
  const indent = indentOf(lines, span);
  if (indent === null) return lines;
  const entry = new RegExp(`^(-\\s+)?['"]?${escape(child)}['"]?(:|\\s*(#.*)?$)`);
  const out = lines.slice(0, span[0] + 1);
  let skipping = false;
  for (const line of lines.slice(span[0] + 1, span[1])) {
    const text = line.trim();
    if (skipping && (!text || depthOf(line) > indent.length)) {
      if (text.startsWith("#")) out.push(line);
      continue;
    }
    skipping = depthOf(line) === indent.length && entry.test(text);
    if (!skipping) out.push(line);
  }
  // The block is empty, so its key goes too, unless it says something.
  if (out.length === span[0] + 1 && !out[out.length - 1].includes("#")) out.pop();
  return [...out, ...lines.slice(span[1])];
}

const dump = (value: unknown) => yaml.dump(value).replace(/\n$/, "").split("\n");

/** Texts that might hold `after`, one changed top-level key at a time. */
function candidates(text: string, before: Data, after: Data): string[] {
  const newline = text.includes("\r\n") ? "\r\n" : "\n";
  const changed = [...new Set([...Object.keys(before), ...Object.keys(after)])].filter(
    (k) => !isDeepStrictEqual(before[k], after[k]),
  );
  if (changed.length !== 1) return [];
  const key = changed[0];
  const lines: string[] = text.match(/[^\n]*\n|[^\n]+$/g) ?? [];
  if (lines.length && !lines[lines.length - 1].endsWith("\n")) lines[lines.length - 1] += newline;
  let span = block(lines, key);
  const old = before[key];
  const next = after[key];
  const out: string[] = [];

  let added: unknown = null;
  if (Array.isArray(next) && (old === undefined || old === null || (Array.isArray(old) && isDeepStrictEqual(next.slice(0, old.length), old)))) {
    added = next.slice((old ?? []).length);
  } else if (isPlain(next) && (old === undefined || old === null || isPlain(old))) {
    added = Object.fromEntries(Object.entries(next).filter(([k, v]) => !isDeepStrictEqual((old ?? {})[k], v)));
  }
  const some = Array.isArray(added) ? added.length > 0 : isPlain(added) && Object.keys(added).length > 0;

  if (some) {
    if (!(key in before)) {
      out.push(lines.join("") + dump({ [key]: added }).join(newline) + newline);
    } else if (span) {
      const indent = indentOf(lines, span) ?? (Array.isArray(added) ? "" : "  ");
      let base = lines;
      if (isPlain(added)) {
        for (const child of Object.keys(added)) base = withoutChild(base, block(base, key) ?? span, child);
        const found = block(base, key);
        if (!found) return [base.join("") + dump({ [key]: next }).join(newline) + newline];
        span = found;
      }
      const inserted = dump(added).map((l) => `${indent}${l}${newline}`);
      out.push([...base.slice(0, span[1]), ...inserted, ...base.slice(span[1])].join(""));
    }
  }
  if (span) {
    let gone: string[] = [];
    if (Array.isArray(old) && (next === undefined || Array.isArray(next))) {
      gone = old.filter((x) => !(next ?? []).includes(x)).map(String);
    } else if (isPlain(old) && (next === undefined || isPlain(next))) {
      gone = Object.keys(old).filter((k) => !(k in (next ?? {})));
    }
    let base = lines;
    for (const child of gone) {
      const found = block(base, key);
      if (found) base = withoutChild(base, found, child);
    }
    if (gone.length) out.push(base.join(""));
  }
  return out;
}

/**
 * `text` changed to hold `after`; null when its lines cannot be edited to.
 *
 * `mayDump` is for a file rafter also creates: it may be written anew when there
 * is no comment or anchor in it.
 */
export function editYaml(text: string, after: Data, opts: { mayDump?: boolean } = {}): string | null {
  const bom = text.startsWith("\uFEFF") ? "\uFEFF" : "";
  const body = text.slice(bom.length);
  let before: any;
  try {
    before = yaml.load(body) ?? {};
  } catch {
    return null;
  }
  if (isDeepStrictEqual(before, after)) return text;
  if (!body.trim()) return bom + yaml.dump(after);
  if (!TAB_INDENT.test(body)) {
    for (const candidate of candidates(body, before, after)) {
      try {
        // A key kept for its comment stays, with nothing under it.
        const got = Object.entries((yaml.load(candidate) ?? {}) as Data).filter(
          ([k, v]) => !(v === null && k in before && !(k in after)),
        );
        if (isDeepStrictEqual(Object.fromEntries(got), after)) return bom + candidate;
      } catch {
        // not YAML: try the next
      }
    }
  }
  return opts.mayDump && !LOST_BY_DUMPING.test(body) ? bom + yaml.dump(after) : null;
}

/** What to change by hand to get from `before` to `after`. */
export function byHand(before: Data, after: Data): string {
  const add: Data = {};
  const remove: string[] = [];
  for (const key of new Set([...Object.keys(before), ...Object.keys(after)])) {
    let old = before[key];
    const next = after[key];
    if (isDeepStrictEqual(old, next)) continue;
    if (isPlain(next)) {
      old = isPlain(old) ? old : {};
      const changed = Object.fromEntries(Object.entries(next).filter(([k, v]) => !isDeepStrictEqual(old[k], v)));
      remove.push(...Object.keys(old).filter((k) => !(k in next)).map((k) => `${key}: ${k}`));
      if (Object.keys(changed).length) add[key] = changed;
    } else if (Array.isArray(next)) {
      old = Array.isArray(old) ? old : old ? [old] : [];
      const changed = next.filter((v) => !old.includes(v));
      remove.push(...old.filter((v: unknown) => !next.includes(v)).map((v: unknown) => `${key}: ${v}`));
      if (changed.length) add[key] = changed;
    } else if (next === undefined) {
      remove.push(key);
    } else {
      add[key] = next;
    }
  }
  const parts: string[] = [];
  if (Object.keys(add).length) parts.push(`Add these lines by hand:\n${yaml.dump(add).replace(/\n$/, "")}`);
  if (remove.length) parts.push(`Remove these by hand: ${remove.join(", ")}`);
  return parts.join("\n");
}
