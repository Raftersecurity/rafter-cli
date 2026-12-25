/** A response that is not a finished scan must never exit 0. */
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import http from "http";
import { handleScanStatus } from "../src/commands/backend/scan-status.js";

let server: http.Server;
let body = "";
beforeAll(async () => {
  server = http.createServer((_req, res) => {
    res.setHeader("Content-Type", body.startsWith("<") ? "text/html" : "application/json");
    res.end(body);
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
});
// Per test: the suite setup points every test at a dead port.
beforeEach(() => vi.stubEnv("RAFTER_API_URL", `http://127.0.0.1:${(server.address() as any).port}/api`));
afterAll(() => {
  vi.unstubAllEnvs();
  server.close();
});

async function run(response: string): Promise<{ code: number; stdout: string; stderr: string }> {
  body = response;
  let stdout = "";
  const out = vi.spyOn(process.stdout, "write").mockImplementation((s: any) => ((stdout += s), true));
  let stderr = "";
  const err = vi.spyOn(console, "error").mockImplementation((m) => void (stderr += m));
  // Skip the retry backoff, but not the HTTP client's own request deadline.
  const realTimeout = globalThis.setTimeout;
  vi.spyOn(globalThis, "setTimeout").mockImplementation(((fn: () => void, ms = 0) =>
    ms < 25_000 ? realTimeout(fn, 0) : realTimeout(fn, ms)) as any);
  try {
    const code = await handleScanStatus("s1", {}, "json", true);
    return { code, stdout, stderr };
  } finally {
    vi.mocked(globalThis.setTimeout).mockRestore();
    out.mockRestore();
    err.mockRestore();
  }
}

describe("handleScanStatus without a result", () => {
  it("fails on a status it does not know", async () => {
    const got = await run('{"status":"cancelled"}');
    expect(got.code).toBe(1);
    expect(got.stderr).toContain("returned no result");
  });

  it("fails on a maintenance page served as 200", async () => {
    const got = await run("<html>maintenance</html>");
    expect(got.code).toBe(1);
    expect(got.stdout).toBe("");
    expect(got.stderr).toContain("maintenance page");
  });

  it("still passes a completed scan", async () => {
    expect((await run('{"status":"completed","vulnerabilities":[]}')).code).toBe(0);
  });
});
