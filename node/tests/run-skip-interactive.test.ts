/** Without waiting, the scan ID is the only result: it must be on stdout. */
import { afterAll, beforeAll, expect, it } from "vitest";
import { spawn } from "child_process";
import fs from "fs";
import http from "http";
import os from "os";
import path from "path";
import { fileURLToPath } from "url";

const CLI = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../dist/index.js");
let server: http.Server;
let home: string;
let status = 200;

beforeAll(async () => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), "rafter-skip-"));
  server = http.createServer((req, res) => {
    req.resume();
    res.writeHead(status, { "Content-Type": "application/json" });
    res.end(status < 300 ? '{"scan_id":"scan-1"}' : '{"error":"limit"}');
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
});
afterAll(() => {
  server.close();
  fs.rmSync(home, { recursive: true, force: true });
});

function run(...args: string[]): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    const p = spawn(process.execPath, [CLI, ...args, "--repo", "a/b", "--branch", "main", "-k", "test"], {
      cwd: home,
      env: {
        ...process.env, HOME: home, USERPROFILE: home, RAFTER_DISABLE_AUTO_UPDATE: "1",
        RAFTER_API_URL: `http://127.0.0.1:${(server.address() as any).port}/api`,
      },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "", stderr = "";
    p.stdout.on("data", (d) => (stdout += d));
    p.stderr.on("data", (d) => (stderr += d));
    p.on("close", (code) => resolve({ code, stdout, stderr }));
  });
}

it.each([
  [["run", "--format", "json"], 200, '{"scan_id":"scan-1"}\n'],
  [["run", "--format", "json", "--quiet"], 201, '{"scan_id":"scan-1"}\n'],
  [["run"], 201, "scan-1\n"],
  [["scan", "remote", "--quiet"], 200, "scan-1\n"],
])("%j answered with %i", async (args, answer, stdout) => {
  status = answer;
  const got = await run(...args, "--skip-interactive");
  expect([got.code, got.stdout]).toEqual([0, stdout]);
  expect(got.stderr.includes("Scan ID: scan-1")).toBe(!args.includes("--quiet"));
}, 60_000);

it("prints nothing on stdout when the scan was refused", async () => {
  status = 429;
  const got = await run("run", "--format", "json", "--skip-interactive");
  expect([got.code, got.stdout]).toEqual([3, ""]);
}, 60_000);
