import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { spawnSync, execSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";

/**
 * sable-5nv3: the pretool hook scanned staged files only when the command
 * STARTED with `git commit`/`git push`, so `cd . && git commit`, `git -C .
 * push` and `FOO=1 git push` committed a staged secret unscanned. Driven
 * through the built CLI in a repo with a staged secret; twins that merely
 * mention git must still be allowed. Shared with
 * python/tests/test_hook_git_commit_position.py.
 */
const CLI = path.resolve(__dirname, "../dist/index.js");
const battery: Array<{ cmd: string; scanned: boolean }> = JSON.parse(
  fs.readFileSync(path.resolve(__dirname, "../../fixtures/battery/sable-5nv3-git-commit-push-battery.json"), "utf8"),
);

describe("sable-5nv3: git commit/push is scanned wherever it appears in the command", () => {
  let repo: string;
  beforeAll(() => {
    repo = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "rafter-5nv3-")));
    execSync("git init -q && git config user.email t@t && git config user.name t", { cwd: repo });
    fs.writeFileSync(path.join(repo, "cfg.ts"), `const t = "ghp_${"a1B2c3D4e5".repeat(3)}abcdef";\n`);
    execSync("git add cfg.ts", { cwd: repo });
  });
  afterAll(() => fs.rmSync(repo, { recursive: true, force: true }));

  it.each(battery)("$cmd", ({ cmd, scanned }) => {
    const r = spawnSync("node", [CLI, "hook", "pretool"], {
      cwd: repo, encoding: "utf-8", timeout: 30_000,
      input: JSON.stringify({ tool_name: "Bash", tool_input: { command: cmd } }),
      env: { ...process.env, HOME: repo },
    });
    const decision = JSON.parse(r.stdout || "{}").hookSpecificOutput?.permissionDecision ?? "allow";
    expect(decision).toBe(scanned ? "deny" : "allow");
  });
});
