import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { assessCommandRisk } from "../src/core/risk-rules.js";

/**
 * sable-07ld: a secret read and sent off the machine in one command, and the
 * catastrophic infrastructure deletes, rated low and ran without approval —
 * the payload of a prompt injection. Each rated case must reach at least
 * `high` (approval); each twin must stay below it, so the rules cannot grow
 * into blocking ordinary work (a public key, a literal POST body, one pod).
 *
 * Shared byte-for-byte with python/tests/test_risk_rules_exfil_infra.py.
 */
const here = path.dirname(fileURLToPath(import.meta.url));
const battery: Array<{ label: string; cmd: string; approval: boolean }> = JSON.parse(
  readFileSync(path.resolve(here, "../../fixtures/battery/sable-07ld-exfil-infra-battery.json"), "utf8"),
);
const atLeastHigh = (c: string) => ["high", "critical"].includes(assessCommandRisk(c));

describe("sable-07ld: secret exfiltration and infra destruction need approval", () => {
  it.each(battery)("$label", ({ cmd, approval }) => {
    expect(atLeastHigh(cmd)).toBe(approval);
  });
});

// Fails if a scan in the exfil rule goes unbounded again: each `curl` once
// scanned to the end of the line, so 50k of them took over a minute.
it("matches a ~400 KB adversarial command quickly", async () => {
  const { EXFIL_PATTERN } = await import("../src/core/risk-rules.js");
  const cmd = "cat ~/.ssh/id_rsa " + "curl -x ".repeat(50_000);
  const t0 = performance.now();
  EXFIL_PATTERN.test(cmd);
  expect(performance.now() - t0).toBeLessThan(2000);
});
