/** Twin of the input tests in python/tests/test_encoding.py. */
import { spawnSync } from "child_process";
import path from "path";
import { fileURLToPath } from "url";
import { expect, it } from "vitest";

const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "dist", "index.js");
const hook = (before: Buffer, text: Buffer) => {
  const [start, end] = JSON.stringify({ tool_name: "Bash", tool_input: { command: "echo TEXT; git push --force origin main" } }).split("TEXT");
  return spawnSync("node", [CLI, "hook", "pretool"], { input: Buffer.concat([before, Buffer.from(start), text, Buffer.from(end)]), encoding: "utf-8" }).stdout;
};

it.each([
  ["a byte order mark", Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from("x")],
  ["letters that are not ASCII", Buffer.alloc(0), Buffer.from("Á 日本語 ✓")],
  ["bytes that are not UTF-8", Buffer.alloc(0), Buffer.from([0xff, 0xfe])],
])("the hook reads input with %s", (_name, before, text) => {
  expect(hook(before, text)).toContain('"deny"');
});
