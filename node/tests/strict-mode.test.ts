import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { spawnSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";
import { CommandInterceptor } from "../src/core/command-interceptor.js";
import { findDynamicProgram } from "../src/core/strict-mode.js";

/**
 * Strict command mode (commandPolicy.strict): a program that is not written out
 * needs approval. Both batteries are shared with python/tests/test_strict_mode.py.
 */
const CLI = path.resolve(__dirname, "../dist/index.js");
const readBattery = (name: string) =>
  JSON.parse(fs.readFileSync(path.resolve(__dirname, "../../fixtures/battery", name), "utf8"));
const commands: Array<{ label: string; cmd: string; held: boolean; word?: string | null }> =
  readBattery("strict-mode-battery.json");
const policies: Array<{
  label: string; policy: Record<string, unknown>; project: string | null;
  cmd: string; want: string; rule?: string; warns?: string;
}> = readBattery("strict-mode-policy-battery.json");

let dir: string;

beforeEach(() => {
  dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "rafter-strict-")));
  // Stops the policy walk here.
  spawnSync("git", ["init", "-q"], { cwd: dir });
});

afterEach(() => {
  vi.restoreAllMocks();
  fs.rmSync(dir, { recursive: true, force: true });
});

function writeConfig(policy: Record<string, unknown>) {
  fs.mkdirSync(path.join(dir, ".rafter"), { recursive: true });
  const defaults = { mode: "approve-dangerous", blockedPatterns: [], requireApproval: ["rm -rf"] };
  fs.writeFileSync(
    path.join(dir, ".rafter", "config.json"),
    JSON.stringify({ version: "1.0.0", agent: { commandPolicy: { ...defaults, ...policy }, audit: { logAllActions: true } } }),
  );
}

function rafter(args: string[], input = "") {
  return spawnSync("node", [CLI, ...args], {
    cwd: dir, encoding: "utf-8", timeout: 30_000, input, env: { ...process.env, HOME: dir, RUN: "touch" },
  });
}

describe("strict mode: which programs are not written out", () => {
  it.each(commands.filter((c) => c.held))("holds: $label", ({ cmd, word }) => {
    expect(findDynamicProgram(cmd)).toEqual({ word });
  });

  it.each(commands.filter((c) => !c.held))("passes: $label", ({ cmd }) => {
    expect(findDynamicProgram(cmd)).toBeNull();
  });

  it("reads a very long command in linear time", () => {
    // CPU time: wall time fails on a loaded machine.
    const start = process.cpuUsage();
    expect(findDynamicProgram(`echo ${"\"$(ls)\" '(' ".repeat(10_000)}`)).toBeNull();
    expect(findDynamicProgram(`su ${"a ".repeat(60_000)}`)).toBeNull();
    expect(findDynamicProgram("((".repeat(60_000))).toEqual({ word: null });
    expect(process.cpuUsage(start).user / 1000).toBeLessThan(5_000);
  });
});

describe("strict mode: from the config files to the verdict", () => {
  let home: string | undefined;
  let cwd: string;

  beforeEach(() => {
    home = process.env.HOME;
    cwd = process.cwd();
    process.env.HOME = dir;
    process.chdir(dir);
  });

  afterEach(() => {
    process.chdir(cwd);
    process.env.HOME = home;
  });

  it.each(policies)("$label", ({ policy, project, cmd, want, rule, warns }) => {
    writeConfig(policy);
    if (project) fs.writeFileSync(path.join(dir, ".rafter.yml"), project);
    const warn = vi.spyOn(console, "error").mockImplementation(() => {});

    const got = new CommandInterceptor().evaluate(cmd);
    expect(got.allowed ? "allowed" : got.requiresApproval ? "approval" : "blocked").toBe(want);
    if (rule) {
      expect(got.matchedPattern).toBe(rule);
      expect(got.riskLevel).toBe("high");
    }
    const warnings = warn.mock.calls.flat().join("\n");
    if (warns) expect(warnings).toContain(warns);
    else expect(warnings).toBe("");
  });
});

describe("strict mode: through the CLI", () => {
  it("cuts a long word between characters", () => {
    writeConfig({ strict: true });
    const command = `$(echo ${"\u{1F600}".repeat(60)}) a`;
    const out = rafter(["hook", "pretool"], JSON.stringify({ tool_name: "Bash", tool_input: { command } })).stdout;
    expect(JSON.parse(out).hookSpecificOutput.permissionDecisionReason).toContain(`depends on $(echo ${"\u{1F600}".repeat(53)}..., which`);
  });

  it("the pretool hook denies with the word and what to do", () => {
    writeConfig({ strict: true });
    const key = "ghp_" + "a1B2c3D4e5".repeat(4).slice(0, 36);
    const cmd = `$(echo ${key}) --version`;
    const call = (command: string) => JSON.parse(
      rafter(["hook", "pretool"], JSON.stringify({ tool_name: "Bash", tool_input: { command } })).stdout || "{}",
    ).hookSpecificOutput;

    const held = call("$CC -o x x.c");
    expect(held.permissionDecision).toBe("deny");
    expect(held.permissionDecisionReason).toContain("Rafter: approval required");
    expect(held.permissionDecisionReason).toContain("Reason: Strict mode: what runs depends on $CC,");
    expect(held.permissionDecisionReason).toContain("Write the program out literally, or have the user approve");
    expect(call("gcc -o x x.c")?.permissionDecision ?? "none").not.toBe("deny");

    call(cmd);
    const log = fs.readFileSync(path.join(dir, ".rafter", "audit.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
    const entry = log.find((e) => e.securityCheck.reason?.includes("$(echo"));
    expect(entry.action.riskLevel).toBe("high");
    expect(JSON.stringify(entry)).not.toContain(key);
  });

  it("agent exec runs a literal program and refuses a dynamic one without a terminal", () => {
    writeConfig({ strict: true });
    const held = rafter(["agent", "exec", "$RUN marker"], "yes\n");
    expect(held.status).toBe(1);
    expect(held.stdout).toContain("Reason: Strict mode: what runs depends on $RUN,");
    expect(fs.existsSync(path.join(dir, "marker"))).toBe(false);
    expect(rafter(["agent", "exec", "--dry-run", "$RUN marker"]).status).toBe(2);

    expect(rafter(["agent", "exec", "touch marker"]).status).toBe(0);
    expect(fs.existsSync(path.join(dir, "marker"))).toBe(true);
  });

  it("agent exec runs the dynamic program when strict mode is off", () => {
    writeConfig({});
    expect(rafter(["agent", "exec", "$RUN marker"]).status).toBe(0);
    expect(fs.existsSync(path.join(dir, "marker"))).toBe(true);
  });

  it("config set, agent status and policy export know the setting", () => {
    writeConfig({});
    expect(JSON.parse(rafter(["agent", "status", "--json"]).stdout).hook_control.command_policy_strict).toBe(false);
    expect(rafter(["agent", "status"]).stdout).not.toContain("Strict mode");
    expect(rafter(["policy", "export", "--format", "codex"]).stdout).not.toContain("strict");

    expect(rafter(["agent", "config", "set", "agent.commandPolicy.strict", "true"]).status).toBe(0);
    expect(rafter(["agent", "config", "get", "agent.commandPolicy.strict"]).stdout.trim()).toBe("true");
    expect(JSON.parse(rafter(["agent", "status", "--json"]).stdout).hook_control.command_policy_strict).toBe(true);
    expect(rafter(["agent", "status"]).stdout).toContain("Strict mode:  on");
    expect(rafter(["policy", "export", "--format", "codex"]).stdout).toContain("# commandPolicy.strict is on");
  }, 120_000);
});
