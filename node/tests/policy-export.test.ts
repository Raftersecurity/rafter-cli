import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { spawnSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";
import { DEFAULT_BLOCKED_PATTERNS, DEFAULT_REQUIRE_APPROVAL } from "../src/core/risk-rules.js";

/**
 * `rafter policy export` through the built CLI. Vitest supplies a CommonJS
 * `require`, so code that calls it passes in-process and crashes only in the
 * shipped ESM build (sable-ttaa); these tests run dist/index.js for that reason.
 */

const CLI = path.resolve(__dirname, "../dist/index.js");

describe("rafter policy export", () => {
  let dir: string;
  let home: string;

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), "rafter-export-"));
    home = fs.mkdtempSync(path.join(os.tmpdir(), "rafter-export-home-"));
    spawnSync("git", ["init", "-q"], { cwd: dir });
  });
  afterEach(() => {
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(home, { recursive: true, force: true });
  });

  function rafter(args: string[]) {
    const r = spawnSync("node", [CLI, "policy", "export", ...args], {
      cwd: dir,
      encoding: "utf-8",
      env: { ...process.env, HOME: home, USERPROFILE: home },
    });
    return { stdout: r.stdout || "", stderr: r.stderr || "", code: r.status };
  }

  it("--output writes the Claude hooks to a file, creating missing directories", () => {
    const out = path.join(dir, "nested", "dir", "settings.json");
    const r = rafter(["--format", "claude", "--output", out]);
    expect(r.stderr).not.toContain("require is not defined");
    expect(r.code).toBe(0);
    const hooks = JSON.parse(fs.readFileSync(out, "utf-8")).hooks.PreToolUse;
    expect(hooks.map((h: any) => h.matcher)).toEqual(["Bash", "Write|Edit|MultiEdit|NotebookEdit", "mcp__.*"]);
    expect(hooks.every((h: any) => h.hooks[0].command === "rafter hook pretool")).toBe(true);
  });

  it("codex format lists every default blocked and approval pattern", () => {
    const r = rafter(["--format", "codex"]);
    expect(r.code).toBe(0);
    // Each section's `patterns = [...]` body, one JSON string per line.
    const section = (name: string) => {
      const body = r.stdout.split(`[rules.${name}]`)[1].split("]\n")[0].split("patterns = [\n")[1];
      return body.trim().split("\n").map((l) => JSON.parse(l.trim().replace(/,$/, "")));
    };
    expect(section("blocked")).toEqual(DEFAULT_BLOCKED_PATTERNS);
    expect(section("prompt")).toEqual(DEFAULT_REQUIRE_APPROVAL);
  });

  it("rejects an unknown format with exit 1", () => {
    expect(rafter(["--format", "nope"]).code).toBe(1);
  });
});
