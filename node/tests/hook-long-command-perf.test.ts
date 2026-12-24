import { it, expect } from "vitest";
import { spawnSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";

// sable-9zw1: a 400 KB command took ~40 s in the pretool hook. The curl/wget
// rules backtracked once per `curl` (also when an older install saved them in
// ~/.rafter/config.json), and the interceptor re-sanitized the command for
// every policy pattern. Fails if any of the three comes back.
it("evaluates a 400 KB command quickly, with a config saved by an older release", () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "rafter-perf-"));
  try {
    fs.mkdirSync(path.join(home, ".rafter"));
    fs.writeFileSync(path.join(home, ".rafter", "config.json"), JSON.stringify({
      version: "1.0.0",
      agent: { commandPolicy: { mode: "approve-dangerous", blockedPatterns: [],
        requireApproval: ["rm -rf", "curl.*\\|\\s*(bash|sh|zsh|dash)\\b", "wget.*\\|\\s*(bash|sh|zsh|dash)\\b"] } },
    }));
    const input = JSON.stringify({ tool_name: "Bash", tool_input: { command: "cat x " + "curl -x ".repeat(50_000) } });
    const t0 = Date.now();
    const r = spawnSync("node", [path.resolve(__dirname, "../dist/index.js"), "hook", "pretool"], {
      input, encoding: "utf-8", timeout: 60_000, env: { ...process.env, HOME: home, CLAUDE_PROJECT_DIR: "" },
    });
    expect(r.status).toBe(0);
    expect(Date.now() - t0).toBeLessThan(10_000);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
}, 70_000);
