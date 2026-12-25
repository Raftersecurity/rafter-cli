/** Read files that people and other tools write. Twin of python/rafter_cli/utils/config_file.py. */
import { isUtf8 } from "buffer";
import fs from "fs";
import yaml from "js-yaml";
import { LeftAlone, writeUserFile } from "./user-file.js";
import { editYaml } from "./yaml-edit.js";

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

/** An absent or null part is filled in; any other unexpected one is refused. */
function checkShape(file: string, data: Record<string, any>, serverList: boolean): void {
  const refuse = (name: string) => new UnusableConfig(file, `"${name}" is not what rafter expects there`);
  const part = (holder: Record<string, any>, key: string, fits: (v: unknown) => boolean, name: string): any => {
    if (key in holder && holder[key] === null) delete holder[key];
    const value = holder[key];
    if (value !== undefined && !fits(value)) throw refuse(name);
    return value;
  };
  const objects = (items: unknown[] | undefined, name: string) => {
    if ((items ?? []).some((i) => !isPlain(i))) throw new UnusableConfig(file, `"${name}" holds an entry that is not an object`);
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
  if (data === null || data === undefined) return {};
  if (!isPlain(data)) throw new UnusableConfig(file, `its ${kind} is not a mapping of keys to values`);
  checkShape(file, data, opts.serverList ?? false);
  return data;
}

/** Write `data` to a YAML file someone keeps by hand, keeping its comments. */
export function writeYaml(file: string, data: Record<string, any>): boolean {
  const old = fs.existsSync(file) ? readConfigText(file) : "";
  const text = editYaml(old, data);
  if (text === null) throw new UnusableConfig(file, "it has comments that rewriting it would drop; make this change by hand");
  return writeUserFile(file, text);
}
