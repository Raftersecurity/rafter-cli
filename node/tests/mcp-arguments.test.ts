/** Every MCP tool reads or refuses an argument as the Python server does. */
import { spawnSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";
import { expect, it, vi } from "vitest";
import { checkArguments, parseTimestamp } from "../src/commands/mcp/arguments.js";

const CLI = path.resolve(import.meta.dirname, "../dist/index.js");
const CASES: {
  calls: Array<{ tool: string; args: unknown; error: string | null }>;
  values: Array<{ type: string; value: unknown; read: unknown }>;
  times: Array<{ text: string; time: string | null }>;
} = JSON.parse(fs.readFileSync(path.resolve(import.meta.dirname, "../../fixtures/mcp-argument-cases.json"), "utf-8"));

it("answers every call with a result or a tool error", () => {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "rafter-mcp-args-")));
  try {
    const calls: typeof CASES.calls = JSON.parse(JSON.stringify(CASES.calls).replaceAll("{dir}", dir));
    const requests = [
      { jsonrpc: "2.0", id: "init", method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "1" } } },
      { jsonrpc: "2.0", method: "notifications/initialized" },
      ...calls.map((c, id) => ({ jsonrpc: "2.0", id, method: "tools/call", params: { name: c.tool, arguments: c.args } })),
    ];
    const env = { ...process.env, HOME: dir };
    delete env.RAFTER_API_KEY;
    const run = spawnSync("node", [CLI, "mcp", "serve"], {
      cwd: dir, env, encoding: "utf-8", maxBuffer: 64 << 20, input: requests.map((r) => JSON.stringify(r) + "\n").join(""),
    });
    const answers = new Map(run.stdout.trim().split("\n").map((l) => JSON.parse(l)).map((a) => [a.id, a]));
    const wrong = calls.flatMap((c, id) => {
      const { result, error } = answers.get(id) ?? {};
      const text = result?.content?.[0]?.text;
      const right = typeof text === "string" && (c.error === null
        ? !result.isError
        : result.isError === true && JSON.parse(text).error.includes(c.error));
      return right ? [] : [{ ...c, got: error ?? result ?? "no answer" }];
    });
    expect(wrong).toEqual([]);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

it("reads values in every form that clients send", () => {
  const read = CASES.values.map(({ type, value }) => checkArguments("t", { properties: { x: { type } } }, { x: value }).x);
  expect(read).toEqual(CASES.values.map((c) => c.read));
});

it("reads times in every form that clients send", () => {
  // A time without a zone is UTC, which only a machine in another zone can show.
  vi.stubEnv("TZ", "Asia/Kolkata");
  try {
    const read = CASES.times.map(({ text }) => ({ text, time: parseTimestamp(text)?.toISOString() ?? null }));
    expect(read).toEqual(CASES.times);
  } finally {
    vi.unstubAllEnvs();
  }
});
