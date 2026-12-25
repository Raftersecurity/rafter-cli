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

  const blocked = '"commandPolicy":{"blockedPatterns":["mycmd"]}';
  const cli = (args: string[], input?: string) => spawnSync("node", [CLI, ...args], {
    encoding: "utf-8", cwd: home, env: { ...process.env, HOME: home, RAFTER_DISABLE_AUTO_UPDATE: "1" }, input,
  });

  it.each([
    ["a byte that is not UTF-8", Buffer.from(`{"agent":{${blocked},"note":"caf\xe9"}}`, "latin1")],
    ["a byte order mark", Buffer.from(`\ufeff{"agent":{${blocked}}}`)],
    ["deep nesting", Buffer.from(`{"agent":{${blocked},"zz":${"[".repeat(20000)}${"]".repeat(20000)}}}`)],
    ["a number out of range", Buffer.from(`{"agent":{${blocked},"audit":{"retentionDays":1e999}}}`)],
  ])("%s costs none of the rest", (_, content) => {
    fs.writeFileSync(file, content);
    vi.spyOn(console, "error").mockImplementation(() => {});
    const { agent } = new ConfigManager(file).load();
    expect(agent!.commandPolicy.blockedPatterns).toEqual(["mycmd"]);
    expect(agent!.audit.retentionDays).toBe(30);
  });

  it.each([
    ["is not valid UTF-8", Buffer.from(`{"agent":{${blocked},"note":"caf\xe9"}}`, "latin1")],
    ["is not valid JSON", Buffer.from(`{"agent":{${blocked},}}`)],
    ["is not a JSON object", Buffer.from("[]")],
  ])("config set refuses a file that %s", (why, content) => {
    fs.writeFileSync(file, content);
    const r = cli(["agent", "config", "set", "agent.riskLevel", "minimal"]);
    expect(r.status).toBe(2);
    expect(r.stderr).toContain(why);
    expect(fs.readFileSync(file).equals(content)).toBe(true);
  });

  it("config set changes one value and leaves the rest of the file alone", () => {
    const config = {
      version: "0.9",
      scan: { plus_requires_approval: true, other: 1 },
      agent: {
        risk_level: "minimal", riskLevel: "aggressive", audit: { logLevel: "loud" }, newThing: { some_key: 1 },
        components: { "my_comp.x": { enabled: false }, "cursor.mcp": true },
      },
    };
    fs.writeFileSync(file, JSON.stringify(config));
    const r = cli(["agent", "config", "set", "agent.riskLevel", "moderate"]);
    expect(r.stderr).toContain('"agent.audit.logLevel" must be');
    cli(["agent", "config", "set", "scan.plus_requires_approval", "false"]);
    new ConfigManager(file).record(["agent", "components", "a.b"], { enabled: true });
    expect(new ConfigManager(file).get("agent.components")).toEqual({ "my_comp.x": { enabled: false }, "a.b": { enabled: true } });
    expect(JSON.parse(fs.readFileSync(file, "utf-8"))).toEqual({
      version: "0.9",
      scan: { other: 1 },
      agent: {
        ...config.agent, risk_level: undefined, riskLevel: "moderate", scan: { plusRequiresApproval: false },
        components: { ...config.agent.components, "a.b": { enabled: true } },
      },
    });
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
