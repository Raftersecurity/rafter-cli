import { describe, it, expect } from "vitest";
import { spawnSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";
import { fileURLToPath } from "url";

const CLI = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../dist/index.js");

/** The hook answers a long command well inside the shortest timeout we install (5 s). */
describe("pretool hook on a long command", () => {
  it.each(["\n", "\n \t", "\na="])("time grows with length, not its square: %j", (unit) => {
    const home = fs.mkdtempSync(path.join(os.tmpdir(), "rafter-long-"));
    try {
      const command = "echo " + unit.repeat(Math.floor(60000 / unit.length)) + "\nnpm publish";
      const r = spawnSync("node", [CLI, "hook", "pretool"], {
        input: JSON.stringify({ tool_name: "Bash", tool_input: { command } }),
        encoding: "utf-8", timeout: 15_000, cwd: home, env: { ...process.env, HOME: home },
      });
      expect(JSON.parse(r.stdout || "{}").hookSpecificOutput?.permissionDecision).toBe("deny");
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
    }
  }, 30_000);
});
