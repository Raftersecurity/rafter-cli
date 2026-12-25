import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { spawnSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";
import { fileURLToPath } from "url";
import { loadPolicy } from "../src/core/policy-loader.js";

/** Unknown keys in `.rafter.yml`. The Python suite runs the same fixture. */
const HERE = path.dirname(fileURLToPath(import.meta.url));
const CLI = path.resolve(HERE, "../dist/index.js");
const CASES: { name: string; yaml: string; warnings: string[] }[] = JSON.parse(
  fs.readFileSync(path.resolve(HERE, "../../fixtures/policy-key-warnings.json"), "utf-8"),
);

let dir: string;
beforeEach(() => { dir = fs.mkdtempSync(path.join(os.tmpdir(), "rafter-policy-keys-")); });
afterEach(() => {
  vi.restoreAllMocks();
  fs.rmSync(dir, { recursive: true, force: true });
});

describe("unknown policy keys (sable-loze)", () => {
  it.each(CASES)("$name", ({ yaml, warnings }) => {
    fs.writeFileSync(path.join(dir, ".rafter.yml"), yaml);
    const stderr = vi.spyOn(console, "error").mockImplementation(() => {});
    loadPolicy(dir);
    loadPolicy(dir);
    expect(stderr.mock.calls.map(([line]) => line)).toEqual(warnings);
  });

  it("a scan warns once, on stderr only, and its result does not change", () => {
    fs.writeFileSync(path.join(dir, "a.txt"), "nothing here\n");
    const scan = (yaml: string) => {
      fs.writeFileSync(path.join(dir, ".rafter.yml"), yaml);
      return spawnSync("node", [CLI, "secrets", ".", "--engine", "patterns", "--json"], {
        encoding: "utf-8", cwd: dir, env: { ...process.env, HOME: dir, RAFTER_DISABLE_AUTO_UPDATE: "1" },
      });
    };
    const clean = scan("scan: {}\naudit: {}\n");
    const warned = scan("scan: {exclude_path: [a.txt]}\naudit: {log_path: x}\n");
    expect(clean.stderr).not.toContain("Warning");
    expect(warned.status).toBe(clean.status);
    expect(JSON.parse(warned.stdout)).toEqual(JSON.parse(clean.stdout));
    expect(warned.stderr.split('Unknown policy key "scan.exclude_path"').length - 1).toBe(1);
    expect(warned.stderr.split('ignoring "audit.log_path"').length - 1).toBe(1);
  });
});
