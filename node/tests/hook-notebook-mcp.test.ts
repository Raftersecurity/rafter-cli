import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { spawnSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";

// sable-5nv3: NotebookEdit and MCP tool inputs are scanned for secrets. The
// hook scanned only Bash and Write/Edit/MultiEdit, so a secret written into a
// notebook cell, or sent out through an MCP tool, passed unscanned.
// Shared with python/tests/test_hook_notebook_mcp.py.

const CLI_ENTRY = path.join(path.resolve(__dirname, ".."), "dist", "index.js");
const BATTERY: { tool_name: string; tool_input: object; denied: boolean }[] = JSON.parse(
  fs.readFileSync(path.resolve(__dirname, "..", "..", "fixtures", "battery", "sable-5nv3-notebook-mcp-battery.json"), "utf-8"),
);
const SECRET = "ghp_" + "a1B2c3D4e5".repeat(3) + "abcdef";

let home: string;
beforeAll(() => { home = fs.mkdtempSync(path.join(os.tmpdir(), "rafter-5nv3-mcp-")); });
afterAll(() => { fs.rmSync(home, { recursive: true, force: true }); });

describe("hook pretool scans NotebookEdit and MCP inputs", () => {
  for (const c of BATTERY) {
    it(`${c.tool_name} is ${c.denied ? "denied" : "allowed"}`, () => {
      const payload = JSON.stringify({ tool_name: c.tool_name, tool_input: c.tool_input }).replaceAll("{SECRET}", SECRET);
      const r = spawnSync("node", [CLI_ENTRY, "hook", "pretool"], {
        cwd: home, input: payload, encoding: "utf-8", timeout: 30_000,
        env: { ...process.env, HOME: home, XDG_CONFIG_HOME: path.join(home, ".config") },
      });
      const out = JSON.parse(r.stdout.trim() || "{}");
      expect(out.hookSpecificOutput?.permissionDecision ?? "allow", r.stdout + r.stderr).toBe(c.denied ? "deny" : "allow");
    });
  }
});
