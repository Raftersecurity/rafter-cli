import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";

const get = vi.hoisted(() => vi.fn());
vi.mock("axios", () => {
  const interceptors = { response: { use: vi.fn() }, request: { use: vi.fn() } };
  return { default: { interceptors, create: () => ({ get, defaults: {}, interceptors }) } };
});
const spinner = vi.hoisted(() => ({ start: vi.fn(), stop: vi.fn(), succeed: vi.fn(), fail: vi.fn() }));
vi.mock("ora", () => ({ default: () => spinner }));

import { handleScanStatus } from "../src/commands/backend/scan-status.js";

const NOTICE =
  "Large repositories can take up to 30 minutes. The scan goes on if you stop waiting.\n" +
  "Get the result later with: rafter get scan-1";

describe("the notice after ten minutes of waiting", () => {
  let stderr: string[];
  let stdout: string[];

  beforeEach(() => {
    vi.useFakeTimers();
    spinner.start.mockReturnValue(spinner);
    stderr = [];
    stdout = [];
    vi.spyOn(console, "error").mockImplementation((m) => void stderr.push(String(m)));
    vi.spyOn(process.stdout, "write").mockImplementation((m) => (stdout.push(String(m)), true));
  });
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    get.mockReset();
  });

  /** Scan that completes after `minutes`, polled every ten seconds. */
  async function wait(minutes: number, quiet = false): Promise<number> {
    const end = Date.now() + minutes * 60_000;
    get.mockImplementation(async () => ({
      data: Date.now() < end ? { status: "processing" } : { status: "completed", vulnerabilities: [] },
    }));
    const done = handleScanStatus("scan-1", {}, "json", quiet);
    await vi.advanceTimersByTimeAsync(minutes * 60_000 + 10_000);
    return done;
  }

  it("is printed once, on stderr only, and the scan still completes", async () => {
    expect(await wait(29)).toBe(0);
    expect(stderr.filter((m) => m === NOTICE)).toHaveLength(1);
    expect(JSON.parse(stdout.join("")).status).toBe("completed");
  });

  it("comes at ten minutes, not before", async () => {
    get.mockResolvedValue({ data: { status: "processing" } });
    void handleScanStatus("scan-1", {}, "json");
    await vi.advanceTimersByTimeAsync(9 * 60_000 + 50_000);
    expect(stderr).not.toContain(NOTICE);
    await vi.advanceTimersByTimeAsync(10_000);
    expect(stderr).toContain(NOTICE);
  });

  it("is not printed when the scan finishes at ten minutes", async () => {
    await wait(10);
    expect(stderr).not.toContain(NOTICE);
  });

  it("is not printed with --quiet", async () => {
    expect(await wait(29, true)).toBe(0);
    expect(stderr).toEqual([]);
  });
});
