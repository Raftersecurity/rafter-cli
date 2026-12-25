/** Read files that people and other tools write. Twin of python/rafter_cli/utils/config_file.py. */
import fs from "fs";
import yaml from "js-yaml";

/** Some Windows tools start UTF-8 with a byte order mark, which JSON.parse refuses. */
export function stripBom(text: string): string {
  return text.replace(/^\uFEFF/, "");
}

/** The file holds something that cannot be merged into, so it must be left alone. */
export class UnusableConfig extends Error {
  constructor(file: string, why: string) {
    super(`Left ${file} unchanged: ${why}. Fix the file and run this again.`);
    this.name = "UnusableConfig";
  }
}

/**
 * The mapping in `file`; empty when the file is missing or blank.
 *
 * Throws rather than answering empty when there is content it cannot read: the
 * caller writes the answer back, which would replace the file.
 */
export function loadConfig(file: string, kind: "JSON" | "YAML" = "JSON"): Record<string, any> {
  if (!fs.existsSync(file)) return {};
  const text = stripBom(fs.readFileSync(file, "utf-8"));
  if (!text.trim()) return {};
  let data: unknown;
  try {
    data = kind === "JSON" ? JSON.parse(text) : yaml.load(text);
  } catch (e) {
    const reason = String((e as Error).message).replace(/\s+/g, " ");
    throw new UnusableConfig(file, `it is not valid ${kind} (${reason})`);
  }
  if (data === null || data === undefined) return {};
  if (typeof data !== "object" || Array.isArray(data)) {
    throw new UnusableConfig(file, `its ${kind} is not a mapping of keys to values`);
  }
  return data as Record<string, any>;
}
