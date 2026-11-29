import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { assessCommandRisk } from "../src/core/risk-rules.js";

/**
 * sable-mktm: a rule holds for every spelling of the command it names. Rules
 * spelled one form (`dd if=… of=/dev/sd`, `chmod 777`, `curl … | bash`,
 * `kill -9`, the compact fork bomb), so another device, operand order, mode
 * spelling, interpreter, signal name or spacing slipped a tier. Rows pin a
 * floor (`at_least`) or, for a twin, a ceiling (`at_most`).
 * Shared with python/tests/test_risk_rules_spelling.py.
 */
const ORDER = ["low", "medium", "high", "critical"];
const here = path.dirname(fileURLToPath(import.meta.url));
const battery: Array<{ cmd: string; at_least?: string; at_most?: string }> = JSON.parse(
  readFileSync(path.resolve(here, "../../fixtures/battery/sable-mktm-spelling-battery.json"), "utf8"),
);

describe("sable-mktm: every spelling of a rule's command keeps its tier", () => {
  it.each(battery)("$cmd", ({ cmd, at_least, at_most }) => {
    const got = ORDER.indexOf(assessCommandRisk(cmd));
    if (at_least) expect(ORDER[got], "floor " + at_least).toSatisfy(() => got >= ORDER.indexOf(at_least));
    if (at_most) expect(ORDER[got], "ceiling " + at_most).toSatisfy(() => got <= ORDER.indexOf(at_most));
  });
});
