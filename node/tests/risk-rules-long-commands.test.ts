import { describe, it, expect } from "vitest";
import { assessCommandRisk } from "../src/core/risk-rules.js";

// A long command is rated in time linear in its length. Each shape below made
// one regular-expression search quadratic. Shared shapes with
// python/tests/test_risk_rules_long_commands.py; Node's engine is faster, so
// the input is larger here to keep the old cost well above the limit.

const SIZE = 280_000;
const LIMIT_MS = 3_000;

const SHAPES: Record<string, () => string> = {
  "assignments after separators": () => "x; a=".repeat(SIZE / 5),
  "wrapper options across separators": () => "sudo -a;".repeat(SIZE / 8),
  "assignments naming a wrapper": () => "a=sudo ".repeat(SIZE / 7),
};

describe("a long command is rated in linear time", () => {
  it.each(Object.keys(SHAPES))("%s", (name) => {
    const command = SHAPES[name]();
    const start = performance.now();
    assessCommandRisk(command);
    expect(performance.now() - start).toBeLessThan(LIMIT_MS);
  });

  it("a long word after a cleared grep pattern is rated quickly", () => {
    // The obfuscation check reads the first 20,000 characters, so this shape
    // is timed at that length; the old code took about 0.8 s here.
    const command = "grep 'a$' " + "a".repeat(20_000);
    const start = performance.now();
    assessCommandRisk(command);
    expect(performance.now() - start).toBeLessThan(400);
  });
});
