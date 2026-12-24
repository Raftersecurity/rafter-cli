import { describe, it, expect } from "vitest";
import { PassThrough } from "stream";
import { promptApproval } from "../src/commands/agent/exec.js";
import { askYesNo } from "../src/utils/prompt.js";

// Feed the prompt the way a terminal does: a typed line, or end of input.
function typed(line: string | null) {
  const input = new PassThrough();
  const output = new PassThrough();
  output.resume();
  setImmediate(() => (line === null ? input.end() : input.write(line + "\n")));
  return [input, output] as const;
}

describe("agent exec approval prompt (#397)", () => {
  it.each([
    ["yes", true],
    ["y", true],
    ["YES", true],
    ["  Yes  ", true],
    ["no", false],
    ["", false],
    ["yess", false],
  ])("answer %j approves: %s", async (line, approved) => {
    expect(await promptApproval(...typed(line))).toBe(approved);
  });

  it("end of input with no answer denies", async () => {
    expect(await promptApproval(...typed(null))).toBe(false);
  });
});

describe("askYesNo", () => {
  it.each([
    ["y", true, true],
    ["yes", false, true],
    ["n", true, false],
    ["", true, true],
    ["", false, false],
  ])("answer %j with defaultYes=%s gives %s", async (line, defaultYes, want) => {
    expect(await askYesNo("Go?", defaultYes, ...typed(line))).toBe(want);
  });

  it("end of input answers no, even when the default is yes", async () => {
    expect(await askYesNo("Go?", true, ...typed(null))).toBe(false);
  });
});
