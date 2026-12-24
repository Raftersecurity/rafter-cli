import { describe, it, expect } from "vitest";
import { spawnSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";

/**
 * sable-g73z: the pretool hook denied approval-tier commands outright (`rm -rf
 * dist`, a force push), which in Claude Code meant the person could not say
 * yes. In Claude Code it now answers "ask", which Claude Code turns into its
 * permission prompt, and into a deny in a `-p` run with no one to answer.
 * Other platforms, and hard blocks, keep deny. Shared with
 * python/tests/test_hook_ask_approval.py.
 */
const CLI = path.resolve(__dirname, "../dist/index.js");
const battery: Array<{ label: string; cmd: string; format: string; permission_mode: string | null; project_dir: boolean; want: string }> =
  JSON.parse(fs.readFileSync(path.resolve(__dirname, "../../fixtures/battery/sable-g73z-ask-battery.json"), "utf8"));

describe("sable-g73z: approval-tier commands ask in Claude Code, deny elsewhere", () => {
  it.each(battery)("$label", ({ cmd, format, permission_mode, project_dir, want }) => {
    const home = fs.mkdtempSync(path.join(os.tmpdir(), "rafter-ask-"));
    try {
      const env: Record<string, string | undefined> = { ...process.env, HOME: home };
      delete env.CLAUDE_PROJECT_DIR;
      if (project_dir) env.CLAUDE_PROJECT_DIR = home;
      const payload: Record<string, any> = { tool_name: "Bash", tool_input: { command: cmd } };
      if (permission_mode) payload.permission_mode = permission_mode;
      const r = spawnSync("node", [CLI, "hook", "pretool", "--format", format], {
        cwd: home, encoding: "utf-8", timeout: 30_000, input: JSON.stringify(payload), env,
      });
      const out = JSON.parse(r.stdout || "{}");
      const got = format === "cursor" ? out.permission : out.hookSpecificOutput?.permissionDecision ?? "none";
      expect(got).toBe(format === "cursor" && want === "none" ? "allow" : want);
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
    }
  });
});
