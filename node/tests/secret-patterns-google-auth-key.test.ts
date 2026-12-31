/**
 * Google auth keys (sable-f109). AI Studio has issued only `AQ.` keys since
 * 2026-05-28, and the pattern engine knew only `AIza`: an auth key in a chat
 * message or a trace scanned clean. Fixtures are shared with the python twin
 * (python/tests/test_secret_patterns_google_auth_key.py) and assembled at
 * runtime so the repo holds no key-shaped literal.
 */
import { describe, it, expect } from "vitest";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { RegexScanner } from "../src/scanners/regex-scanner.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const fixtures: Array<{
  label: string; prefix: string; fill: string; len: number; suffix: string; expect: string | null;
}> = JSON.parse(fs.readFileSync(path.resolve(here, "../../fixtures/battery/sable-f109-google-auth-key-fixtures.json"), "utf8"));

const build = (r: (typeof fixtures)[number]) => r.prefix + r.fill.repeat(r.len) + r.suffix;
const names = (ms: any[]) => new Set((ms ?? []).map((m) => m.pattern?.name ?? m.name ?? "?"));

describe("Google auth key rule (sable-f109)", () => {
  for (const row of fixtures) {
    it(row.label, () => {
      const found = names(new RegexScanner().scanText(build(row)));
      if (row.expect === null) {
        expect([...found], row.label).toEqual([]);
      } else {
        expect([...found], row.label).toContain(row.expect);
      }
    });
  }

  it("reports the whole key as the match", () => {
    const key = "AQ.Ab8RN6" + "aZ9_".repeat(11);
    const ms = new RegexScanner().scanText(`cred=${key} ok`);
    expect(ms.map((m: any) => m.match)).toContain(key);
  });
});
