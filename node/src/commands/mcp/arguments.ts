/** The part of a tool's inputSchema that checkArguments reads. */
export interface ToolSchema {
  properties?: Record<string, { type?: string }>;
  required?: readonly string[];
}

export class InvalidArguments extends Error {
  constructor(tool: string, problem: string) {
    super(`Invalid arguments for "${tool}": ${problem}`);
  }
}

/**
 * A tool call's arguments as the types in the tool's inputSchema, or an
 * InvalidArguments error that names the argument. Keep in step with
 * python/rafter_cli/commands/mcp_arguments.py; both read
 * fixtures/mcp-argument-cases.json in their tests.
 *
 * Lenient where the meaning is clear, because clients differ: "5", 5.0 and
 * " 5 " are the integer 5, "yes" and 1 are true, '["a"]' is a list, 5 is the
 * text "5". An optional argument that is null counts as left out, and so does
 * an empty one, except a list, and the text "null". An argument the tool does
 * not have is ignored.
 */
export function checkArguments(tool: string, schema: ToolSchema, args: Record<string, unknown> = {}): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [name, { type }] of Object.entries(schema.properties ?? {})) {
    const required = schema.required?.includes(name) ?? false;
    let value = Object.prototype.hasOwnProperty.call(args, name) ? args[name] : undefined;
    if (value === "null" && !required && name !== "rules") value = null;
    if (value === undefined || value === null) {
      if (required) throw new InvalidArguments(tool, `missing required field "${name}"`);
      continue;
    }
    if (value === "" && name !== "rules") {
      // An empty command is a command that does nothing.
      if (tool === "evaluate_command") out[name] = value;
      else if (required) throw new InvalidArguments(tool, `"${name}" must not be empty`);
      continue;
    }
    const read = type === undefined || !(type in READERS) ? value : value === "" ? [] : READERS[type](value);
    if (read === undefined) throw new InvalidArguments(tool, `"${name}" must be ${EXPECTED[type!]}`);
    // An empty list of rules would hide everything under the path.
    if (name === "rules" && (read as string[]).every((rule) => !rule.trim())) {
      throw new InvalidArguments(tool, '"rules" must name a rule. Leave it out to cover every rule');
    }
    out[name] = read;
  }
  return out;
}

const EXPECTED: Record<string, string> = {
  string: "a string", integer: "an integer", number: "an integer", boolean: "true or false", array: "a list of strings",
};
const NUMBER = /^[+-]?\d+(?:_\d+)*(?:\.\d*)?(?:e[+-]?\d{1,3})?$/i;
const TRUE = ["true", "t", "yes", "y", "on", "1"];
const FALSE = ["false", "f", "no", "n", "off", "0"];

function readText(value: unknown): string | undefined {
  if (typeof value === "string") return value;
  return typeof value === "number" ? String(value) : undefined;
}

function readInteger(value: unknown): number | undefined {
  let number = value;
  if (typeof value === "boolean") number = Number(value);
  if (typeof value === "string" && NUMBER.test(value.trim())) number = Number(value.trim().replace(/_/g, ""));
  if (typeof number !== "number" || Number.isNaN(number)) return undefined;
  return Math.trunc(Math.max(-Number.MAX_SAFE_INTEGER, Math.min(Number.MAX_SAFE_INTEGER, number))) + 0;
}

function readBoolean(value: unknown): boolean | undefined {
  const text = String(value).trim().toLowerCase();
  if (typeof value === "object") return undefined;
  return TRUE.includes(text) ? true : FALSE.includes(text) ? false : undefined;
}

function readList(value: unknown): string[] | undefined {
  let items = value;
  if (typeof value === "string") {
    try { items = JSON.parse(value); } catch { return undefined; }
  }
  if (!Array.isArray(items)) return undefined;
  const texts = items.map(readText);
  return texts.includes(undefined) ? undefined : (texts as string[]);
}

const READERS: Record<string, (value: unknown) => unknown> = {
  string: readText, integer: readInteger, number: readInteger, boolean: readBoolean, array: readList,
};

const ISO =
  /^(\d{4})(?:-?(\d{2})-?(\d{2})|-?W(\d{2})(?:-?([1-7]))?)(?:[^\d+-](\d{2})(?::?(\d{2})(?::?(\d{2})(?:[.,](\d+))?)?)?(Z|[+-]\d{2}(?::?\d{2})?)?)?$/i;

// The zone names and offsets that Date reads.
const ZONE = /\b(?:GMT|UTC?|[ECMP][SD]T)(?![a-z])|\d\s*Z\b|(?:\s|:\d\d(?:\.\d+)?)[+-]\d/i;

/**
 * The time a `since` argument names, or null: ISO 8601 in its extended, basic
 * and week forms, milliseconds since 1970, and what Date reads, such as RFC 2822.
 * Without a zone it is UTC.
 */
export function parseTimestamp(text: string): Date | null {
  text = text.trim();
  if (/^\d{11,15}$/.test(text)) return new Date(Number(text));
  const m = ISO.exec(text);
  if (!m) {
    // Date reads a lone number as a month or a year of its own choice.
    if (/^[+-]?[\d.]+$/.test(text) && !/^\d{4}$/.test(text)) return null;
    // Date takes a time without a zone as local, and an added UTC overrides a given one.
    const date = new Date(ZONE.test(text) ? text : `${text} UTC`);
    return Number.isNaN(date.getTime()) ? null : date;
  }
  const [, year, month, day, week, weekday = "1", hour, minute = "00", second = "00", fraction = "", offset = ""] = m;
  let date: Date;
  if (week) {
    // Week 1 is the week with January 4 in it.
    const jan4 = new Date(`${year}-01-04T00:00:00Z`);
    const days = (Number(week) - 1) * 7 + Number(weekday) - (jan4.getUTCDay() || 7);
    date = new Date(jan4.getTime() + days * 86_400_000);
    const thursday = new Date(date.getTime() + (4 - Number(weekday)) * 86_400_000);
    if (week === "00" || thursday.getUTCFullYear() !== Number(year)) return null;
  } else {
    date = new Date(`${year}-${month}-${day}T00:00:00Z`);
    // Date rolls February 30 over to March.
    if (Number.isNaN(date.getTime()) || date.getUTCDate() !== Number(day)) return null;
  }
  if (hour === undefined) return date;
  const zone = /^[+-]/.test(offset) ? `${offset.slice(0, 3)}:${offset.slice(3).replace(":", "") || "00"}` : "Z";
  const time = new Date(`${date.toISOString().slice(0, 10)}T${hour}:${minute}:${second}.${fraction.slice(0, 3).padEnd(3, "0")}${zone}`);
  return Number.isNaN(time.getTime()) ? null : time;
}
