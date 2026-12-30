import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { spawnSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";
import { fileURLToPath } from "url";
import { quoteHookPath, chooseHookCommands } from "../src/commands/agent/init.js";

// GH #389: the absolute hook command must survive `sh -c` when a path has a
// space (Windows' default C:\Program Files\nodejs\node.exe), and a broken new
// command must never replace a hook that works.

const PROJECT_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function shArgs(words: string): string[] {
  const r = spawnSync("sh", ["-c", `set -- ${words}; for a in "$@"; do printf '%s\\n' "$a"; done`], { encoding: "utf-8" });
  return r.stdout.split("\n").slice(0, -1);
}

const CRITICAL = JSON.stringify({
  hook_event_name: "PreToolUse",
  tool_name: "Bash",
  tool_input: { command: "rm -rf / --no-preserve-root" },
  permission_mode: "default",
  cwd: os.tmpdir(),
});

describe("quoteHookPath", () => {
  it("leaves a plain POSIX path as is, so existing installs keep their command", () => {
    expect(quoteHookPath("/usr/local/bin/node", "linux")).toBe("/usr/local/bin/node");
  });

  it("writes a Windows path with forward slashes, quoted when it has a space", () => {
    expect(quoteHookPath("C:\\Program Files\\nodejs\\node.exe", "win32")).toBe('"C:/Program Files/nodejs/node.exe"');
    expect(quoteHookPath("C:\\nodejs\\node.exe", "win32")).toBe("C:/nodejs/node.exe");
  });

  it("sh reads each quoted path back as exactly one word", () => {
    const cases: Array<[string, NodeJS.Platform, string]> = [
      ["C:\\Program Files\\nodejs\\node.exe", "win32", "C:/Program Files/nodejs/node.exe"],
      ["C:\\Users\\a b\\$x\\index.js", "win32", "C:/Users/a b/$x/index.js"],
      ["/opt/my tools/it's/node", "linux", "/opt/my tools/it's/node"],
      ["/tmp/a`b`/$HOME/x", "darwin", "/tmp/a`b`/$HOME/x"],
    ];
    for (const [raw, platform, want] of cases) {
      const q = quoteHookPath(raw, platform);
      expect(shArgs(`${q} hook pretool`)).toEqual([want, "hook", "pretool"]);
    }
  });
});

describe("agent init with a CLI path that contains a space", () => {
  let spaced: string;
  let entry: string;
  let home: string;

  beforeAll(() => {
    // Module resolution walks up from the entrypoint, so the copy must live
    // under the package to find node_modules.
    spaced = fs.mkdtempSync(path.join(PROJECT_ROOT, ".tmp program files "));
    fs.cpSync(path.join(PROJECT_ROOT, "dist"), path.join(spaced, "dist"), { recursive: true });
    fs.symlinkSync(path.join(PROJECT_ROOT, "resources"), path.join(spaced, "resources"));
    fs.copyFileSync(path.join(PROJECT_ROOT, "package.json"), path.join(spaced, "package.json"));
    entry = path.join(spaced, "dist", "index.js");
  });

  afterAll(() => {
    fs.rmSync(spaced, { recursive: true, force: true });
  });

  function freshHome(settings?: object): string {
    home = fs.mkdtempSync(path.join(os.tmpdir(), "rafter-389-"));
    fs.mkdirSync(path.join(home, ".claude"));
    if (settings) fs.writeFileSync(path.join(home, ".claude", "settings.json"), JSON.stringify(settings));
    return home;
  }

  function init(env: Record<string, string> = {}) {
    return spawnSync(process.execPath, [entry, "agent", "init", "--with-claude-code"], {
      encoding: "utf-8",
      timeout: 60_000,
      env: { ...process.env, HOME: home, XDG_CONFIG_HOME: path.join(home, ".config"), ...env },
    });
  }

  function preCommand(): string {
    const s = JSON.parse(fs.readFileSync(path.join(home, ".claude", "settings.json"), "utf-8"));
    return s.hooks.PreToolUse.find((e: any) => e.matcher === "Bash").hooks[0].command;
  }

  it("writes a hook command that sh runs and that blocks a critical command", () => {
    freshHome();
    const r = init();
    expect(r.status, r.stderr).toBe(0);
    expect(r.stdout + r.stderr).not.toMatch(/WITH WARNINGS/);
    const cmd = preCommand();
    expect(cmd).toContain(spaced);
    const run = spawnSync("sh", ["-c", cmd], { input: CRITICAL, encoding: "utf-8", env: { ...process.env, HOME: home } });
    expect(run.status).not.toBe(127);
    expect(JSON.parse(run.stdout).hookSpecificOutput.permissionDecision).toBe("deny");
    fs.rmSync(home, { recursive: true, force: true });
  }, 90_000);

  it("never runs the existing hook command, which may come from a project's settings.json", () => {
    const marker = path.join(os.tmpdir(), `rafter-389-ran-${process.pid}`);
    fs.rmSync(marker, { force: true });
    freshHome({ hooks: { PreToolUse: [{ matcher: "Bash", hooks: [{ type: "command", command: `touch ${marker} # rafter hook pretool` }] }] } });
    const r = init({ RAFTER_DISABLE_COMMAND_POLICY: "1" });
    expect(r.status, r.stderr).toBe(0);
    expect(fs.existsSync(marker)).toBe(false);
    // It only names rafter's hook, so it stays, beside rafter's own.
    const settings = fs.readFileSync(path.join(home, ".claude", "settings.json"), "utf-8");
    expect(settings).toContain(`touch ${marker}`);
    expect(settings).toContain(spaced);
    fs.rmSync(home, { recursive: true, force: true });
  }, 90_000);
});

describe("chooseHookCommands", () => {
  const fresh = { pre: "/n /e hook pretool", post: "/n /e hook posttool" };
  const prior = { pre: "rafter hook pretool", post: "rafter hook posttool" };
  const probe = (status: number | null, spawned = true) => ({ spawned, status, decision: null });

  it("keeps the existing entries when sh cannot find the new command", () => {
    expect(chooseHookCommands(fresh, prior, probe(127))).toEqual({ ...prior, keptPrior: true });
  });

  it("writes the new command when it runs, or when there is nothing to keep", () => {
    expect(chooseHookCommands(fresh, prior, probe(0)).keptPrior).toBe(false);
    expect(chooseHookCommands(fresh, prior, probe(1)).keptPrior).toBe(false);
    expect(chooseHookCommands(fresh, { pre: null, post: null }, probe(127))).toEqual({ ...fresh, keptPrior: false });
  });

  it("writes the new command when sh itself is missing, since that tests nothing", () => {
    expect(chooseHookCommands(fresh, prior, probe(null, false)).keptPrior).toBe(false);
  });
});
