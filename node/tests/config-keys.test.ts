import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { spawnSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";
import { fileURLToPath } from "url";

/**
 * `agent config set/get`: a setting that reports success must take effect.
 * The Plus cases run the built CLI against a closed port: exit 5 is the
 * approval gate, anything else means the paid scan would have been submitted.
 */
const CLI = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../dist/index.js");

let home: string;
let repo: string;
let config: string;

beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), "rafter-config-keys-"));
  repo = path.join(home, "repo");
  fs.mkdirSync(repo);
  config = path.join(home, ".rafter", "config.json");
});
afterEach(() => fs.rmSync(home, { recursive: true, force: true }));

function cli(...args: string[]) {
  return spawnSync("node", [CLI, ...args], {
    encoding: "utf-8",
    cwd: repo,
    stdio: ["ignore", "pipe", "pipe"],
    env: {
      ...process.env,
      HOME: home,
      RAFTER_API_KEY: "fake",
      https_proxy: "http://127.0.0.1:1",
      HTTPS_PROXY: "http://127.0.0.1:1",
    },
  });
}

const plusScan = () => cli("run", "--mode", "plus", "--repo", "o/r", "--branch", "main").status;

describe("global plus_requires_approval (sable-gju8)", () => {
  it.each([
    "scan.plus_requires_approval",
    "scan.plusRequiresApproval",
    "agent.scan.plus_requires_approval",
    "agent.scan.plusRequiresApproval",
  ])("%s stops an unattended Plus scan", (key) => {
    expect(plusScan()).not.toBe(5);
    expect(cli("agent", "config", "set", key, "true").status).toBe(0);
    expect(cli("agent", "config", "get", key).stdout.trim()).toBe("true");
    expect(plusScan()).toBe(5);
    expect(cli("agent", "config", "set", key, "false").status).toBe(0);
    expect(plusScan()).not.toBe(5);
  });

  it.each([
    ["alone", { scan: { plus_requires_approval: true } }],
    ["beside a config the Python CLI wrote", {
      scan: { plus_requires_approval: true },
      agent: { scan: { plus_requires_approval: false } },
    }],
  ])("a top-level key already in the config, %s, is honored until turned off", (_, cfg) => {
    fs.mkdirSync(path.dirname(config));
    fs.writeFileSync(config, JSON.stringify(cfg));
    expect(plusScan()).toBe(5);
    cli("agent", "config", "set", "agent.scan.plusRequiresApproval", "false");
    expect(plusScan()).not.toBe(5);
  });
});

describe("config set validation (sable-57es)", () => {
  it.each([
    ["custom.nested.key", "hello", "Unknown config key"],
    ["hooks.enabled", "false", "did you mean agent.hooks.enabled"],
    ["agent.scan.plusRequiresApproval", "yes", "must be true or false"],
    ["agent.riskLevel", "low", "must be one of"],
    ["agent.scan", "true", "is a section"],
    ["agent.scan", '{"nope": 1}', "Unknown config key"],
  ])("refuses %s %s and writes nothing", (key, value, message) => {
    const r = cli("agent", "config", "set", key, value);
    expect(r.status).toBe(2);
    expect(r.stderr).toContain(message);
    expect(fs.existsSync(config)).toBe(false);
  });

  it("stores the same value for either spelling, and for a whole section", () => {
    expect(cli("agent", "config", "set", "agent.command_policy.mode", "deny-list").status).toBe(0);
    expect(cli("agent", "config", "get", "agent.commandPolicy.mode").stdout.trim()).toBe("deny-list");
    expect(cli("agent", "config", "set", "agent.scan", '{"plus_requires_approval": true}').status).toBe(0);
    expect(plusScan()).toBe(5);
  });

  it("keeps a numeric string a string", () => {
    expect(cli("agent", "config", "set", "backend.apiKey", "12345").status).toBe(0);
    expect(JSON.parse(fs.readFileSync(config, "utf-8")).backend.apiKey).toBe("12345");
  });
});
