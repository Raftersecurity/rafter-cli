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
const isPlain = (v: unknown) => !!v && typeof v === "object" && !Array.isArray(v);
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
      const usual = at(getDefaultConfig(), key);
      const want = key in values ? values[key] : usual;
      expect(at(loaded, key), key).toEqual(Array.isArray(want) ? want.flatMap((v) => (v === "@default" ? usual : [v])) : want);
    }
    if (isPlain(config)) expect(loaded.initialized).toBe("");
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

  it("a new command policy section gets the lists the released Node CLI needs", () => {
    for (const [key, value] of [["mode", "deny-list"], ["blockedPatterns", '["b"]']]) {
      fs.writeFileSync(file, JSON.stringify({ agent: { command_policy: null }, backend: {} }));
      expect(cli(["agent", "config", "set", `agent.commandPolicy.${key}`, value]).status).toBe(0);
      const policy = JSON.parse(fs.readFileSync(file, "utf-8")).agent.command_policy;
      const usual = getDefaultConfig().agent!.commandPolicy;
      expect(policy.requireApproval).toEqual(usual.requireApproval);
      expect(policy.blockedPatterns).toEqual(key === "mode" ? usual.blockedPatterns : ["b"]);
    }
    cli(["agent", "config", "set", "agent.commandPolicy", '{"mode":"deny-list"}']);
    expect(Object.keys(JSON.parse(fs.readFileSync(file, "utf-8")).agent.command_policy).sort()).toEqual(["blockedPatterns", "mode", "requireApproval"]);
  });

  it("config set takes effect in a file with two sections", () => {
    fs.writeFileSync(file, '{"agent":{"commandPolicy":{"mode":"approve-dangerous"},"command_policy":{"blocked_patterns":["b"]}}}');
    cli(["agent", "config", "set", "agent.commandPolicy.mode", "allow-all"]);
    cli(["agent", "config", "set", "agent.commandPolicy.allowProjectOverride", "true"]);
    const policy = new ConfigManager(file).load().agent!.commandPolicy;
    expect([policy.mode, policy.allowProjectOverride]).toEqual(["allow-all", true]);
  });

  it.each(["", " \n"])("a file holding only %j is written in full", (content) => {
    fs.writeFileSync(file, content);
    const r = cli(["agent", "config", "set", "agent.riskLevel", "minimal"]);
    expect([r.status, r.stderr]).toEqual([0, ""]);
    const { agent } = JSON.parse(fs.readFileSync(file, "utf-8"));
    expect([agent.riskLevel, agent.audit.logAllActions]).toEqual(["minimal", true]);
  });

  it("agent init and disable say when the config cannot record what they did", () => {
    fs.mkdirSync(path.join(home, ".claude"));
    fs.writeFileSync(file, "{");
    const init = cli(["agent", "init", "--with-claude-code"]);
    expect(init.status).toBe(0);
    expect(init.stdout + init.stderr).toContain(`WITH WARNINGS — not everything could be recorded in ${file}`);
    expect(init.stdout).not.toContain("initialized!");
    const disable = cli(["agent", "disable", "claude-code.hooks"]);
    expect(disable.status).toBe(1);
    expect(disable.stderr).toContain("could not be recorded as disabled");
    expect(fs.readFileSync(file, "utf-8")).toBe("{");
  });

  it.each([
    ['{"agent":["mine"],"mine":true}\n', "agent"],
    ['{"agent":{"components":"mine"}}\n', "agent.components"],
    ['{"agent":"mine"}\n', "agent"],
  ])("a section of the wrong type is not replaced (%s)", (text, key) => {
    fs.mkdirSync(path.join(home, ".claude"));
    fs.writeFileSync(file, text);
    const named = `Left ${file} unchanged: "${key}" is not an object`;
    const set = cli(["agent", "config", "set", key === "agent" ? "agent.riskLevel" : "agent.components.a.b", "minimal"]);
    expect([set.status, set.stderr.includes(named)], set.stderr).toEqual([2, true]);
    // init records nothing under agent.components.
    if (key === "agent") {
      const init = cli(["agent", "init", "--with-claude-code", "--risk-level", "aggressive"]);
      expect([init.status, init.stderr.includes(named)], init.stdout + init.stderr).toEqual([1, true]);
    }
    expect(fs.readFileSync(file, "utf-8")).toBe(text);
  });

  it("the hook denies when the config cannot be read for an unexpected reason", () => {
    fs.writeFileSync(file, '{"marker":1}');
    const broken = 'const p=JSON.parse;JSON.parse=(t,...a)=>{if(String(t).startsWith(\'{"marker"\'))throw new RangeError("odd");return p(t,...a)}';
    const r = spawnSync("node", ["--import", `data:text/javascript,${encodeURIComponent(broken)}`, CLI, "hook", "pretool"], {
      encoding: "utf-8", cwd: home, env: { ...process.env, HOME: home, RAFTER_DISABLE_AUTO_UPDATE: "1" },
      input: JSON.stringify({ tool_name: "Bash", tool_input: { command: "ls" } }),
    });
    expect(r.stdout).toContain('"deny"');
    expect(r.stdout).toContain("RangeError: odd");
  });

  it("a project policy cannot loosen a partial config", () => {
    fs.writeFileSync(file, '{"agent":{"commandPolicy":{"blockedPatterns":["b"]}}}');
    fs.writeFileSync(path.join(home, ".rafter.yml"), "command_policy: {mode: allow-all, allowed_patterns: [x], blocked_patterns: []}\n");
    vi.spyOn(console, "error").mockImplementation(() => {});
    const policy = new ConfigManager(file).loadWithPolicy(home).agent!.commandPolicy;
    expect([policy.mode, policy.allowedPatterns, policy.blockedPatterns]).toEqual(["approve-dangerous", [], ["b"]]);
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
