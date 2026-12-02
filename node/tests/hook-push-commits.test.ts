import { describe, it, expect } from "vitest";
import { execSync, spawnSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";

// sable-5nv3: git push scans the commits it sends, not only staged files. The
// hook scanned the staged diff on `git push`, which is not what a push sends,
// so a secret committed earlier went out unscanned. Each case builds a repo
// with a pushed base commit on `origin`, runs its setup, then the hook. Cases
// that clone `../other` check the scan follows the command into that repo
// (sable-7xal).
// Shared with python/tests/test_hook_push_commits.py.

const CLI_ENTRY = path.join(path.resolve(__dirname, ".."), "dist", "index.js");
const BATTERY: { name: string; setup: string; cmd: string; payload_cwd?: string; denied: boolean }[] = JSON.parse(
  fs.readFileSync(path.resolve(__dirname, "..", "..", "fixtures", "battery", "sable-5nv3-push-commits-battery.json"), "utf-8"),
);
const SECRET = "ghp_" + "a1B2c3D4e5".repeat(3) + "abcdef";
const GIT_ENV = { GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@t", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@t" };

describe("hook pretool: git push scans unpushed commits", () => {
  for (const c of BATTERY) {
    it(`${c.name}: ${c.denied ? "denied" : "allowed"}`, () => {
      const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "rafter-5nv3-push-"));
      try {
        const env = { ...process.env, ...GIT_ENV, HOME: tmp, XDG_CONFIG_HOME: path.join(tmp, ".config") };
        const remote = path.join(tmp, "remote.git");
        const repo = path.join(tmp, "repo");
        execSync(`git init -q --bare -b main ${remote} && git init -q -b main ${repo}`, { cwd: tmp, env });
        execSync(`git remote add origin ${remote} && echo base > README && git add README && git commit -qm base && git push -q origin main`, { cwd: repo, env });
        execSync(c.setup.replaceAll("{SECRET}", SECRET), { cwd: repo, env });
        const r = spawnSync("node", [CLI_ENTRY, "hook", "pretool"], {
          cwd: repo, env, encoding: "utf-8", timeout: 30_000,
          input: JSON.stringify({
            tool_name: "Bash", tool_input: { command: c.cmd },
            ...(c.payload_cwd ? { cwd: path.resolve(repo, c.payload_cwd) } : {}),
          }),
        });
        const out = JSON.parse(r.stdout.trim() || "{}");
        expect(out.hookSpecificOutput?.permissionDecision ?? "allow", r.stdout + r.stderr).toBe(c.denied ? "deny" : "allow");
      } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
      }
    });
  }
});
