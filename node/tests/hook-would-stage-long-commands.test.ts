import { describe, expect, it } from "vitest";
import { SEPARATOR_IN_VALUE, UNKNOWN_PROGRAM } from "../src/commands/hook/would-stage.js";

// The would-stage patterns search a long command in time linear in its length.
// Each shape below made one search quadratic. Shared shapes with
// python/tests/test_hook_would_stage_long_commands.py; Node's engine is faster, so
// the input is larger here to keep the old cost well above the limit.

const SIZE = 150_000;
const LIMIT_MS = 3_000;

const SHAPES: Record<string, [RegExp, () => string]> = {
  "a long option value": [SEPARATOR_IN_VALUE, () => "git -c a" + "a".repeat(SIZE)],
  "a long run of newlines after a separator": [UNKNOWN_PROGRAM, () => "x; " + "\n".repeat(SIZE)],
};

describe("one would-stage search is linear", () => {
  it.each(Object.keys(SHAPES))("%s", (name) => {
    const [pattern, command] = SHAPES[name];
    const text = command();
    const start = performance.now();
    pattern.test(text);
    expect(performance.now() - start).toBeLessThan(LIMIT_MS);
  }, 600_000);
});
