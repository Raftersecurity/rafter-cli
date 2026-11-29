import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { assessCommandRisk } from "../src/core/risk-rules.js";

/**
 * sable-5adm: a shell token end right after the path (`rm -rf /;`, `/|cat`,
 * `/&&`, `/)`, `/>`, a backtick) is still `rm -rf /`. The critical rm rules
 * ended the path only at whitespace or end of input, so one character dropped
 * an unconditional hard block to `high`, which policy can opt out of. Twins
 * fail the table if the wider terminator starts hard-blocking other paths.
 *
 * Shared byte-for-byte with python/tests/test_risk_rules_rm_terminator.py.
 */
const here = path.dirname(fileURLToPath(import.meta.url));
const battery: Array<{ label: string; cmd: string; critical: boolean }> = JSON.parse(
  readFileSync(path.resolve(here, "../../fixtures/battery/sable-5adm-rm-terminator-battery.json"), "utf8"),
);

describe("sable-5adm: rm -rf on / or a critical dir is critical whatever ends the path", () => {
  it.each(battery)("$label", ({ cmd, critical }) => {
    expect(assessCommandRisk(cmd) === "critical").toBe(critical);
  });
});
