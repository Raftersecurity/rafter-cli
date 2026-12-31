/**
 * The hook answers in time whatever it is given, and never by allowing. Twin of
 * python/tests/test_hook_time_limit.py.
 */
import { spawnSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";
import { fileURLToPath } from "url";
import { describe, expect, it } from "vitest";
import { DEFAULT_SECRET_PATTERNS } from "../src/scanners/secret-patterns.js";
import { RegexScanner } from "../src/scanners/regex-scanner.js";
import { atMost } from "../src/utils/time-budget.js";

const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "dist", "index.js");
const hook = (command: string, env: Record<string, string>) =>
  spawnSync("node", [CLI, "hook", "pretool"], {
    input: JSON.stringify({ tool_name: "Bash", cwd: os.tmpdir(), permission_mode: "default", tool_input: { command } }),
    encoding: "utf-8", env: { ...process.env, ...env },
  });

it("stops a regular expression that is still matching", () => {
  const start = Date.now();
  expect(atMost(200, () => /^(a+)+$/.test("a".repeat(40) + "b"))).toBeUndefined();
  expect(Date.now() - start).toBeLessThan(2000);
  expect(atMost(2000, () => "done")).toBe("done");
  expect(() => atMost(2000, () => { throw new Error("own"); })).toThrow("own");
});

it("refuses or asks when a command is too long to check in time", () => {
  const command = "echo " + `a'b" $x; git `.repeat(400_000);
  const env = { RAFTER_HOOK_SCAN_BUDGET_MS: "700" };
  const start = Date.now();
  expect(hook(command, env).stdout).toMatch(/"deny".*not fully checked/);
  expect(Date.now() - start).toBeLessThan(4000);
  expect(hook(command, { ...env, CLAUDE_PROJECT_DIR: os.tmpdir() }).stdout).toMatch(/"ask".*not fully checked/);
  expect(hook("echo hi", { RAFTER_HOOK_SCAN_BUDGET_MS: "4000" }).stdout).not.toContain("deny");
});

it.each(["echo a |& cat", "echo a\r\necho b", "echo a\u00a0b", "case x in x) echo a;& y) echo b;; esac"])("reads on, or gives up, at %j", (command) => {
  expect(hook(`${command}; git status`, { RAFTER_HOOK_SCAN_BUDGET_MS: "4000" }).stdout.trim()).toBe("{}");
});

/** Strings that make a pattern start over and over without ever matching. */
const UNITS = [
  "0", "a", "A", "_", "-", "/", "=", "0-", "a.", "eyJ", "eyJa.", "ghp_", "AKIA", "sk-", "sk_live_", "xoxb-1-", "://", "a:b@",
  "postgres://", "postgres://a:", "mysql://a:b", "https://", "https://a:", "password=", "secret: ", "api_key='", "token ", "-----BEGIN ",
  "Bearer ", "AIza", "ya29.", "SG.", "key-", "npm_", "pypi-",
];
it("no match is longer than the overlap between two parts of a long line", () => {
  const value = "abcdefghij0123456789klmnop";
  for (const start of ["Bearer ", "password = '", "api_key = '"]) {
    const text = (gap: number) => start.replace(/ /g, " ".repeat(gap)) + value + "'";
    expect(new RegexScanner().scanLine(text(60), 1), start).not.toHaveLength(0);
    expect(new RegexScanner().scanLine(text(9000), 1), start).toHaveLength(0);
  }
});

describe("every pattern takes linear time", () => {
  it.each(DEFAULT_SECRET_PATTERNS.map((p) => [p.name, p] as const))("%s", (_name, pattern) => {
    const scanner = new RegexScanner();
    (scanner as any).engine = new ((scanner as any).engine.constructor)([pattern]);
    for (const unit of UNITS) {
      const text = unit.repeat(Math.ceil(60_000 / unit.length));
      const start = performance.now();
      scanner.scanLine(text, 1);
      // Quadratic takes seconds here; linear takes a few milliseconds.
      expect(performance.now() - start, JSON.stringify(unit)).toBeLessThan(400);
    }
  });
});
