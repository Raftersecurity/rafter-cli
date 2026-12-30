/** Read files that people and other tools write. Twin of python/rafter_cli/utils/config_file.py. */
import { isUtf8 } from "buffer";
import fs from "fs";
import { isDeepStrictEqual } from "util";
import yaml from "js-yaml";
import { LeftAlone, writeUserFile } from "./user-file.js";
import { byHand, editYaml } from "./yaml-edit.js";

/** The program in front of `hook` is rafter, its module or package, or the Node CLI's entry script. */
const RAFTER_HOOK = /(?:^|[\s/\\"'])(?:rafter(?:\.exe|\.cmd)?|rafter_cli|@rafter-security\/cli(?:@[\w.^~-]+)?|dist[/\\]index\.js)["']?\s+hook\s+(pretool|posttool|session-start)(?![\w-])/g;

/** Is `command` one rafter wrote for `hook <sub>`? `lefthook pretool` is not. */
export function isRafterHook(command: unknown, sub: string): boolean {
  return Array.from(String(command ?? "").matchAll(RAFTER_HOOK)).some((m) => m[1] === sub);
}

/**
 * `entries` less rafter's own hooks. An entry is a hook, or a group of them; a
 * group goes only when this emptied it.
 */
export function withoutRafterHooks(entries: unknown, ...subs: string[]): any[] {
  const ours = (hook: any) => subs.some((sub) => isRafterHook(hook?.command, sub));
  return (Array.isArray(entries) ? entries : []).flatMap((entry) => {
    if (!Array.isArray(entry?.hooks)) return ours(entry) ? [] : [entry];
    const others = entry.hooks.filter((h: unknown) => !ours(h));
    if (others.length === entry.hooks.length) return [entry];
    return others.length ? [{ ...entry, hooks: others }] : [];
  });
}

/** The events rafter adds hooks to; each holds a list of objects. */
const HOOK_EVENTS = [
  "PreToolUse", "PostToolUse", "SessionStart", "BeforeTool", "AfterTool",
  "preToolUse", "postToolUse", "beforeShellExecution",
];

/** Some Windows tools start UTF-8 with a byte order mark, which JSON.parse refuses. */
export function stripBom(text: string): string {
  return text.replace(/^\uFEFF/, "");
}

/** The file holds something that cannot be merged into, so it must be left alone. */
export class UnusableConfig extends LeftAlone {
  constructor(file: string, why: string) {
    super(`Left ${file} unchanged: ${why}. Fix the file and run this again.`);
    this.name = "UnusableConfig";
  }
}

const isPlain = (v: unknown): v is Record<string, any> => !!v && typeof v === "object" && !Array.isArray(v);

/** A string, or (captured) a number, so digits inside a string are passed over. */
const JSON_TOKEN = /"[^"\\]*(?:\\.[^"\\]*)*"|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/g;

/** The first number in the JSON `text` that writing it back would change. */
function changedNumber(text: string): string | undefined {
  for (const [, token] of text.matchAll(JSON_TOKEN)) {
    if (token === undefined) continue;
    const value = Number(token);
    if (!Number.isFinite(value) || (/^-?\d+$/.test(token) && BigInt(token) !== BigInt(value))) return token;
  }
  return undefined;
}

/**
 * An absent part is filled in; one of an unexpected type is refused. In YAML a
 * key with nothing under it is an empty block to add to.
 */
function checkShape(file: string, data: Record<string, any>, serverList: boolean, kind: "JSON" | "YAML"): void {
  const refuse = (name: string) => new UnusableConfig(file, `"${name}" is not a shape rafter can add to`);
  const part = (holder: Record<string, any>, key: string, fits: (v: unknown) => boolean, name: string): any => {
    const value = holder[key];
    if (kind === "YAML" && value === null) return undefined;
    if (key in holder && !fits(value)) throw refuse(name);
    return value;
  };
  const objects = (items: unknown[] | undefined, name: string) => {
    if ((items ?? []).some((i) => !isPlain(i))) throw refuse(name);
  };

  part(data, "mcp", isPlain, "mcp");
  part(data, "mcp_servers", isPlain, "mcp_servers");
  const servers = part(data, "mcpServers", (v) => isPlain(v) || (serverList && Array.isArray(v)), "mcpServers");
  if (Array.isArray(servers)) objects(servers, "mcpServers");
  const hooks = part(data, "hooks", isPlain, "hooks");
  if (!hooks) return;
  for (const event of HOOK_EVENTS) {
    const entries = part(hooks, event, Array.isArray, `hooks.${event}`);
    objects(entries, `hooks.${event}`);
    for (const entry of entries ?? []) {
      const inner = part(entry, "hooks", Array.isArray, `hooks.${event}[].hooks`);
      objects(inner, `hooks.${event}[].hooks`);
    }
  }
}

/**
 * The text of `file`, byte order mark and line endings included. Strict: a byte
 * that is not UTF-8 would be lost when the file is written back.
 */
export function readConfigText(file: string): string {
  const data = fs.readFileSync(file);
  if (!isUtf8(data)) throw new UnusableConfig(file, "it is not UTF-8");
  return data.toString("utf-8");
}

/**
 * The mapping in `file`; empty when the file is missing or blank.
 *
 * Throws rather than answering empty when there is content it cannot read, or a
 * part rafter changes has a shape it does not know: the caller writes the
 * answer back. `serverList` allows Continue's list of MCP servers.
 */
export function loadConfig(file: string, kind: "JSON" | "YAML" = "JSON", opts: { serverList?: boolean } = {}): Record<string, any> {
  if (!fs.existsSync(file)) return {};
  const text = stripBom(readConfigText(file));
  if (!text.trim()) return {};
  let data: unknown;
  try {
    data = kind === "JSON" ? JSON.parse(text) : yaml.load(text);
  } catch (e) {
    const reason = String((e as Error).message).replace(/\s+/g, " ");
    throw new UnusableConfig(file, `it is not valid ${kind} (${reason})`);
  }
  const changed = kind === "JSON" ? changedNumber(text) : undefined;
  if (changed) throw new UnusableConfig(file, `it holds a number rafter cannot write back unchanged (${changed})`);
  if (data === null || data === undefined) return {};
  if (!isPlain(data)) throw new UnusableConfig(file, `its ${kind} is not a mapping of keys to values`);
  checkShape(file, data, opts.serverList ?? false, kind);
  return data;
}

const AIDER_READ_ENTRY = "RAFTER.md";
const AIDER_LEGACY_KEY = "mcp-server-command";
/** The top-level line an older install added, with its comment. Aider has no MCP. */
const AIDER_LEGACY_LINES =
  /^(?:#[ \t]*Rafter security MCP server[ \t]*\r?\n(?:[ \t]*\r?\n)*)?mcp-server-command:[ \t]*rafter[ \t]+mcp[ \t]+serve[ \t]*\r?(?:\n|$)/gm;

/** Put RAFTER.md under `read:` in `.aider.conf.yml`, and take out the lines an older install added. */
export function addAiderRead(file: string): void {
  let raw = fs.existsSync(file) ? readConfigText(file) : "";
  const parse = (text: string): Record<string, any> => {
    let loaded: unknown;
    try {
      loaded = text.trim() ? yaml.load(text) : null;
    } catch (e) {
      const why = String((e as Error).message).replace(/\s+/g, " ");
      throw new UnusableConfig(file, `it is not valid YAML (${why}); it needs ${AIDER_READ_ENTRY} under read:`);
    }
    if (loaded === null || loaded === undefined) return {};
    if (!isPlain(loaded)) throw new UnusableConfig(file, "its YAML is not a mapping of keys to values");
    return loaded;
  };

  // The file as it is comes first: taking lines out could hide what is wrong with it.
  const parsed = parse(raw);
  if (![undefined, null].includes(parsed.read) && typeof parsed.read !== "string" && !Array.isArray(parsed.read)) {
    throw new UnusableConfig(file, '"read" is not what rafter expects there');
  }

  if (parsed[AIDER_LEGACY_KEY] === "rafter mcp serve") {
    const bom = raw.startsWith("\uFEFF") ? "\uFEFF" : "";
    const stripped = bom + raw.slice(bom.length).replace(AIDER_LEGACY_LINES, "");
    if (stripped !== raw) {
      delete parsed[AIDER_LEGACY_KEY];
      if (!isDeepStrictEqual(parse(stripped), parsed)) {
        throw new UnusableConfig(file, "taking out the old rafter lines would change other settings");
      }
      raw = stripped;
    }
  }

  const reads: string[] = Array.isArray(parsed.read)
    ? parsed.read.map(String)
    : typeof parsed.read === "string" ? [parsed.read] : [];
  if (!reads.includes(AIDER_READ_ENTRY)) reads.push(AIDER_READ_ENTRY);
  parsed.read = reads;
  // The text with the old lines taken out is what gets edited.
  writeYaml(file, parsed, raw);
}

/**
 * Change a YAML file someone keeps by hand to hold `data`, line by line. `old`
 * is its text when the caller has already taken something out of it.
 */
export function writeYaml(file: string, data: Record<string, any>, old?: string): boolean {
  const text = old ?? (fs.existsSync(file) ? readConfigText(file) : "");
  const next = editYaml(text, data);
  if (next === null) {
    const before = (yaml.load(stripBom(text)) ?? {}) as Record<string, any>;
    throw new LeftAlone(`Left ${file} unchanged: rafter cannot change it without rewriting it. ${byHand(before, data)}`);
  }
  return writeUserFile(file, next);
}

/** Write `data` as JSON, keeping the file's byte order mark and line endings. */
export function writeJson(file: string, data: unknown): boolean {
  const old = fs.existsSync(file) ? fs.readFileSync(file) : Buffer.alloc(0);
  let text = JSON.stringify(data, null, 2);
  if (old.includes("\r\n")) text = text.replace(/\n/g, "\r\n");
  if (old.subarray(0, 3).equals(Buffer.from([0xef, 0xbb, 0xbf]))) text = `\uFEFF${text}`;
  return writeUserFile(file, text);
}
