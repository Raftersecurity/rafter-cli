import { describe, it, expect } from "vitest";
import { spawnSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";
import { matchedHighReason } from "../src/core/risk-rules.js";

// A high-risk command that matched no policy pattern used to be denied with
// "Rule: policy match" (#405). The denial names the built-in check instead.
// Shared expectations with python/tests/test_approval_reason.py.

const CLI = path.resolve(__dirname, "..", "dist", "index.js");

const CASES: Array<[string, string]> = [
  ["bash -c $'echo\\x20hi'; ls", "builtin: $'...' string that decodes to several words (obfuscation)"],
  ["echo hi${IFS}there", "builtin: $IFS used to split words (obfuscation)"],
  ["{rm,-rf,x}", "builtin: brace list as the command name (obfuscation)"],
  ["cat x.sh | bash", "builtin: shell reads its program from a pipe, file or stdin"],
];

function pretool(command: string): string {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "rafter-reason-"));
  try {
    const r = spawnSync("node", [CLI, "hook", "pretool"], {
      input: JSON.stringify({ tool_name: "Bash", tool_input: { command } }),
      encoding: "utf-8",
      timeout: 30_000,
      env: { ...process.env, HOME: home, XDG_CONFIG_HOME: path.join(home, ".config") },
    });
    return JSON.parse(r.stdout).hookSpecificOutput.permissionDecisionReason;
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
}

describe("a high-risk denial names its reason (#405)", () => {
  it.each(CASES)("%s", (command, reason) => {
    expect(matchedHighReason(command)).toBe(reason);
    const message = pretool(command);
    expect(message).toContain(`Rule: ${reason}\n`);
    expect(message).not.toContain("policy match");
  });
});
