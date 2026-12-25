import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { spawnSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";
import { fileURLToPath } from "url";
import { getDefaultConfig } from "../src/core/config-defaults.js";
import { CONFIG_KEYS } from "../src/core/config-keys.js";
import { ConfigManager } from "../src/core/config-manager.js";

/** Hand-written `~/.rafter/config.json` files. The Python suite runs the same fixture. */
const HERE = path.dirname(fileURLToPath(import.meta.url));
const CLI = path.resolve(HERE, "../dist/index.js");
const CASES: { name: string; config: unknown; values: Record<string, unknown>; warnings: string[] }[] = JSON.parse(
  fs.readFileSync(path.resolve(HERE, "../../fixtures/partial-global-config.json"), "utf-8"),
);
const at = (config: any, key: string) => key.split(".").reduce((node, k) => node?.[k], config);

let home: string;
let file: string;
beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), "rafter-partial-config-"));
  file = path.join(home, ".rafter", "config.json");
  fs.mkdirSync(path.dirname(file));
});
afterEach(() => {
  vi.restoreAllMocks();
  fs.rmSync(home, { recursive: true, force: true });
});

describe("partial global config (sable-3mik)", () => {
  it.each(CASES)("$name", ({ config, values, warnings }) => {
    fs.writeFileSync(file, JSON.stringify(config));
    const stderr = vi.spyOn(console, "error").mockImplementation(() => {});
    const loaded = new ConfigManager(file).load();
    for (const key of Object.keys(CONFIG_KEYS).filter((k) => !k.includes("*"))) {
      expect(at(loaded, key), key).toEqual(key in values ? values[key] : at(getDefaultConfig(), key));
    }
    expect(stderr.mock.calls.map(([line]) => line)).toEqual(warnings);
    expect(JSON.parse(fs.readFileSync(file, "utf-8"))).toEqual(config);
  });

  it.each([
    { agent: { commandPolicy: { mode: "approve-dangerous" } } },
    { agent: { commandPolicy: [], audit: null, hooks: false } },
  ])("the hook decides and logs as with no config: %j", (config) => {
    fs.writeFileSync(file, JSON.stringify(config));
    const hook = (command: string) => spawnSync("node", [CLI, "hook", "pretool"], {
      encoding: "utf-8", cwd: home, env: { ...process.env, HOME: home, RAFTER_DISABLE_AUTO_UPDATE: "1" },
      input: JSON.stringify({ tool_name: "Bash", tool_input: { command } }),
    }).stdout;
    expect(hook("ls")).not.toContain("deny");
    expect(hook("git push --force")).toMatch(/"permissionDecision":\s*"(ask|deny)"/);
    expect(fs.readFileSync(path.join(home, ".rafter", "audit.jsonl"), "utf-8")).toContain("git push --force");
  });
});
