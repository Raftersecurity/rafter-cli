import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { execFileSync, spawn } from "child_process";
import fs from "fs";
import http from "http";
import os from "os";
import path from "path";
import { AddressInfo } from "net";
import { claimScan, isStop, loadScanLimits, repoTarget, ScanClaim, siteTarget } from "../src/core/scan-limits.js";
import { parseCooldown, parseMonthlyCap } from "../src/core/scan-limit-values.js";
import { passScanLimits } from "../src/commands/backend/limit-gate.js";
import { decidePretool } from "../src/commands/hook/pretool.js";
import { askYesNo } from "../src/utils/prompt.js";
import { CommandInterceptor } from "../src/core/command-interceptor.js";

vi.mock("../src/utils/prompt.js", () => ({ askYesNo: vi.fn() }));

/**
 * Limits on remote scans. The tables are shared with
 * python/tests/test_scan_limits.py; the API is a server on localhost.
 */
const CASES = JSON.parse(fs.readFileSync(path.join(__dirname, "../../fixtures/scan-limits.json"), "utf-8"));
const CLI = path.join(__dirname, "../dist/index.js");
const api = { posts: [] as string[], gets: 0, usage: null as { fast: number; plus: number } | null, answered: 0, drop: false, status: 200, delay: 0, scan: "completed", onUsage: null as (() => void) | null };
const oldCwd = process.cwd();
let server: http.Server;
let home: string;
let url: string;

const state = () => path.join(home, ".rafter", "remote-scans.json");
const scans = () => JSON.parse(fs.readFileSync(state(), "utf-8")).scans;
const configure = (scan: object) => {
  fs.mkdirSync(path.join(home, ".rafter"), { recursive: true });
  fs.writeFileSync(path.join(home, ".rafter", "config.json"), JSON.stringify({ agent: { scan } }));
};
const RUN = ["run", "--repo", "o/r", "--branch", "main", "--skip-interactive"];

function start(args: string[], env: Record<string, string> = {}): Promise<{ code: number | null; out: string; err: string }> {
  const child = spawn("node", [CLI, ...args], {
    cwd: path.join(home, "repo"),
    env: { ...process.env, HOME: home, RAFTER_API_URL: url, RAFTER_API_KEY: "test-key", RAFTER_DISABLE_AUTO_UPDATE: "1", ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let out = "", err = "";
  child.stdout.on("data", (d) => (out += d));
  child.stderr.on("data", (d) => (err += d));
  return new Promise((resolve) => child.on("close", (code) => resolve({ code, out, err })));
}

beforeAll(async () => {
  server = http.createServer((req, res) => {
    const send = (code: number, body: object) => { res.writeHead(code, { "content-type": "application/json" }); res.end(JSON.stringify(body)); };
    if (req.method === "POST") {
      api.posts.push(req.url!);
      if (api.drop) return void req.socket.destroy();
      setTimeout(() => { api.answered++; send(api.status, { scan_id: `scan-${api.posts.length}` }); }, api.delay);
    } else if (req.url!.includes("static/scan")) {
      send(200, { status: api.scan });
    } else if (!req.url!.includes("static/usage")) {
      send(404, {}); // some machines have a program that looks at every open port
    } else {
      api.gets++;
      api.onUsage?.();
      const { usage } = api;
      if (!usage) return send(500, {});
      send(200, { quota: { fast: { used: usage.fast + api.answered }, plus: { used: usage.plus }, quota_reset_date: new Date(Date.now() + 5 * 86_400_000).toISOString() } });
    }
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/api/`;
});
afterAll(() => { process.chdir(oldCwd); server.close(); });

beforeEach(() => {
  home = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "rafter-limits-")));
  fs.mkdirSync(path.join(home, "repo"));
  execFileSync("git", ["init", "-q"], { cwd: path.join(home, "repo") });
  process.chdir(path.join(home, "repo"));
  vi.stubEnv("HOME", home);
  vi.stubEnv("RAFTER_API_URL", url);
  Object.assign(api, { posts: [], gets: 0, usage: null, answered: 0, drop: false, status: 200, delay: 0, scan: "completed", onUsage: null });
  return () => vi.unstubAllEnvs();
});

describe("values and names", () => {
  it.each(CASES.cooldowns)("cooldown %j is %j", (value, want) => expect(parseCooldown(value) ?? (parseCooldown(value) === null ? null : "invalid")).toBe(want));
  it.each(CASES.monthly_caps)("monthly cap %j is %j", (value, want) => expect(parseMonthlyCap(value) ?? (parseMonthlyCap(value) === null ? null : "invalid")).toBe(want));
  it("one repository has one name, and so has one site", () => {
    expect(new Set(CASES.same_repo.map((r: string) => repoTarget(r)))).toEqual(new Set(["github:o/r"]));
    expect(CASES.other_repos.map(([r, p]: [string, string | null]) => repoTarget(r, p ?? undefined))).not.toContain("github:o/r");
    expect(new Set(CASES.same_site.map(siteTarget))).toEqual(new Set(["site:example.com"]));
  });
});

describe("the decision", () => {
  it.each(CASES.policies)("reads the policy %j", (text, want) => {
    fs.writeFileSync(path.join(home, "repo", ".rafter.yml"), text);
    const got = loadScanLimits();
    expect([got.cooldown?.text ?? null, got.monthlyCap, got.requireApproval]).toEqual(want);
  });

  it.each(CASES.scenarios.map((s: any) => [s.name, s]))("%s", async (_name, s: any) => {
    const now = Date.now();
    configure(s.user ?? {});
    if (s.project) fs.writeFileSync(path.join(home, "repo", ".rafter.yml"), JSON.stringify({ scan: s.project }));
    if (s.scans) fs.writeFileSync(state(), JSON.stringify({ version: 1, scans: s.scans.map((e: any, i: number) => ({
      id: `e${i}`, kind: "code", target: "github:o/r", scan_id: `s${i}`, commit: null, started_at: new Date(now - e.minutes * 60_000).toISOString(), ...e,
      ...("answered_in_minutes" in e ? { answered_at: new Date(now + e.answered_in_minutes * 60_000).toISOString() } : {}),
    })) }));
    const before = s.scans ? fs.readFileSync(state(), "utf-8") : null;
    api.usage = s.usage ?? null;
    if (s.answered_meanwhile) api.onUsage = () => fs.writeFileSync(state(), JSON.stringify({ version: 1, scans: scans().map((e: any) => ({ ...e, scan_id: "s0", answered_at: new Date().toISOString() })) }));

    const result = await claimScan(
      { kind: s.kind ?? "code", target: s.target ?? "github:o/r", name: "o/r", commit: () => s.commit, command: "rafter run" },
      "k", { approved: s.approved, how: "HOW" });

    if (s.stopped_by === null) {
      expect(isStop(result)).toBe(false);
      if (!s.user && !s.project) {
        expect(result).toBeNull();
        expect(fs.readFileSync(state(), "utf-8")).toBe(before);
      } else {
        expect(scans()).toHaveLength((s.scans ?? []).length + 1);
      }
      return;
    }
    if (!isStop(result)) throw new Error("not stopped");
    const json = result.json as any;
    expect(json.limits).toEqual(s.stopped_by);
    expect(json.message.endsWith("HOW")).toBe(true);
    if ("last" in s) expect(json.last_scan?.id ?? null).toBe(s.last);
    if (s.last) expect(json.last_scan.get).toBe(s.get ?? `rafter get ${s.last}`);
    expect(json.same_commit_scanned).toBe(s.same_commit ?? false);
    if (s.starts_with) expect(json.message.startsWith(s.starts_with)).toBe(true);
    if ("used" in s) expect(json.monthly_cap).toMatchObject({ used: s.used, counted: s.counted });
    if (s.free_in_minutes === null) expect(json.next_allowed_at).toBeNull();
    else if (s.free_in_minutes) expect(Math.abs((Date.parse(json.next_allowed_at) - now) / 60_000 - s.free_in_minutes)).toBeLessThan(1);
    if (s.scans) expect(scans()).toHaveLength(s.scans.length);
    else expect(fs.existsSync(state())).toBe(false);
  });
});

describe("the CLI", () => {
  it("writes and asks nothing when no limit is set", async () => {
    fs.writeFileSync(path.join(home, "repo", ".rafter.yml"), "bogus: 1\ncommand_policy:\n  require_approval: [npm publish]\n");
    expect((await start([...RUN, "--quiet"])).err).toBe("");
    api.posts = [];
    expect((await start(RUN)).code).toBe(0);
    expect(api).toMatchObject({ gets: 0, posts: ["/api/static/scan"] });
    expect(fs.existsSync(state())).toBe(false);
  });

  it("stops with exit 7, sends no scan request, and says the same in JSON", async () => {
    configure({ requireApproval: true });
    const r = await start([...RUN, "--quiet", "--yes", "--format", "json"], { RAFTER_CONFIRM: "1" });
    expect(r.code).toBe(7);
    expect(JSON.parse(r.out)).toMatchObject({ error: "scan_limit_reached", limits: ["require_approval"], message: r.err.trimEnd() });
    expect((await start(["sites", "scan", "https://example.com"])).code).toBe(7);
    expect((await start(["sites", "create", "https://example.com"])).code).toBe(7);
    expect(api.posts).toEqual([]);
  });

  it("an override needs a reason, warns, is audited and is counted", async () => {
    configure({ cooldown: "1h", monthlyCap: 1 });
    expect((await start(RUN)).code).toBe(0);
    expect((await start([...RUN, "--override-limit", " "])).code).toBe(2);
    const r = await start([...RUN, "--quiet", "--override-limit", "Ann: release check"]);
    expect(r.code).toBe(0);
    expect(r.err).toContain("Warning: scan limit overridden (scan.cooldown, scan.monthly_cap) for o/r. Reason given: Ann: release check.");
    expect(api.posts).toHaveLength(2);
    const entry = JSON.parse(fs.readFileSync(path.join(home, ".rafter", "audit.jsonl"), "utf-8"));
    expect(entry).toMatchObject({ eventType: "policy_override", resolution: { actionTaken: "overridden", overrideReason: "Ann: release check" } });
    api.usage = { fast: 0, plus: 0 };
    expect(JSON.parse((await start(["usage"])).out).scan_limits).toEqual({ cooldown: "1h", monthly_cap: 1, require_approval: false, overrides_this_month: 1 });
  });

  it("of scans started at once, only as many pass as the limit allows", async () => {
    configure({ monthlyCap: 3 });
    Object.assign(api, { usage: { fast: 1, plus: 0 }, delay: 1500 });
    const codes = await Promise.all([1, 2, 3, 4, 5].map((i) => start(["run", "--repo", `o/r${i}`, "--branch", "main", "--skip-interactive", "--quiet"]).then((r) => r.code)));
    expect(codes.sort()).toEqual([0, 0, 7, 7, 7]);
    expect(api.posts).toHaveLength(2);
  });

  it("claims made at once are all in the record", async () => {
    configure({ monthlyCap: 1000 });
    const claim = `const m = await import(${JSON.stringify(path.join(__dirname, "../dist/core/scan-limits.js"))});
      for (let i = 0; i < 15; i++) await m.claimScan({ kind: "site", target: "site:" + process.pid + "-" + i, name: "n", command: "c" }, "k", { how: "" });`;
    await Promise.all([1, 2, 3, 4, 5].map(() => new Promise((resolve) =>
      spawn("node", ["--input-type=module", "-e", claim], { cwd: path.join(home, "repo"), env: { ...process.env, HOME: home }, stdio: "ignore" }).on("close", resolve))));
    expect(scans()).toHaveLength(75);
  });

  it("a broken connection holds the next scan back for ten minutes, not for the cooldown", async () => {
    configure({ cooldown: "24h" });
    api.drop = true;
    expect((await start(RUN)).code).toBe(1);
    const r = await start([...RUN, "--format", "json"]);
    expect(r.code).toBe(7);
    expect(r.err).toContain("No answer came back, so it may not have started");
    expect(Date.parse(JSON.parse(r.out).next_allowed_at) - Date.now()).toBeLessThan(600_000);
  });

  it("the reason is kept without secrets, and cut between characters", async () => {
    configure({ requireApproval: true });
    const key = "AKIA" + "Q3EGR7XZ2MNB4TYU";
    await start([...RUN, "--override-limit", `${key} ${"a".repeat(499)}\u{1F600}`]);
    const text = fs.readFileSync(state(), "utf-8") + fs.readFileSync(path.join(home, ".rafter", "audit.jsonl"), "utf-8");
    expect(text).not.toContain(key);
    await start([...RUN, "--override-limit", `${"a".repeat(499)}\u{1F600}b`]);
    expect(scans()[1].override.reason).toBe(`${"a".repeat(499)}\u{1F600}`);
  });

  it("a request that fails, or a scan that failed, starts no cooldown", async () => {
    configure({ cooldown: "1h" });
    api.status = 500;
    expect((await start(RUN)).code).toBe(1);
    expect(scans()).toEqual([]);
    Object.assign(api, { status: 200, scan: "failed" });
    expect((await start(RUN.slice(0, -1))).code).toBe(1);
    expect(scans()).toMatchObject([{ failed: true }]);
    expect((await start(RUN)).code).toBe(0);
  });

  it("a record that cannot be read is named, holds back nothing, and is kept", async () => {
    configure({ cooldown: "1h" });
    fs.writeFileSync(state(), "junk");
    const r = await start([...RUN, "--quiet"]);
    expect(r.code).toBe(0);
    expect(r.err).toContain("Warning: ~/.rafter/remote-scans.json cannot be used (not valid JSON)");
    expect(scans()).toHaveLength(1);
    expect(execFileSync("grep", ["-rl", "junk", path.join(home, ".rafter", "backups")], { encoding: "utf-8" })).not.toBe("");
  });

  it("records the commit at the tip of the branch, for the checkout's own repository", async () => {
    configure({ cooldown: "1h" });
    const bin = path.join(home, "bin");
    fs.mkdirSync(bin);
    const git = execFileSync("sh", ["-c", "command -v git"], { encoding: "utf-8" }).trim();
    fs.writeFileSync(path.join(bin, "git"), `#!/bin/sh\n[ "$1" = ls-remote ] && { echo "abc1234def	refs/heads/main"; exit 0; }\nexec ${git} "$@"\n`, { mode: 0o755 });
    execFileSync("git", ["remote", "add", "origin", "git@github.com:o/r.git"], { cwd: path.join(home, "repo") });
    const env = { PATH: `${bin}${path.delimiter}${process.env.PATH}` };
    await start(RUN, env);
    expect(scans()[0].commit).toBe("abc1234def");
    expect((await start(RUN, env)).err).toMatch(/^This commit \(abc1234\) was already scanned, /);
    await start(["run", "--repo", "o/elsewhere", "--branch", "main", "--skip-interactive"], env);
    expect(scans()[1].commit).toBeNull();
  });

  it("asks a person at a terminal", async () => {
    configure({ requireApproval: true });
    const isTTY = process.stdin.isTTY;
    process.stdin.isTTY = true;
    vi.spyOn(console, "error").mockImplementation(() => {});
    vi.spyOn(process, "exit").mockImplementation((code) => { throw new Error(`exit ${code}`); });
    const pass = () => passScanLimits({ kind: "code", target: "github:o/r", name: "o/r", command: "rafter run" }, "k", {});
    try {
      vi.mocked(askYesNo).mockResolvedValueOnce(false);
      await expect(pass()).rejects.toThrow("exit 7");
      expect(fs.existsSync(state())).toBe(false);
      vi.mocked(askYesNo).mockResolvedValueOnce(true);
      expect(await pass()).toBeInstanceOf(ScanClaim);
      expect(scans()).toMatchObject([{ override: { limits: ["require_approval"], reason: "confirmed at a terminal" } }]);
    } finally {
      process.stdin.isTTY = isTTY;
      vi.restoreAllMocks();
    }
  });
});

it("the MCP tools answer with the limit", async () => {
  const { Client } = await import("@modelcontextprotocol/sdk/client/index.js");
  const { InMemoryTransport } = await import("@modelcontextprotocol/sdk/inMemory.js");
  const { createServer } = await import("../src/commands/mcp/server.js");
  configure({ requireApproval: true });
  vi.stubEnv("RAFTER_API_KEY", "k");
  const [ours, theirs] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "t", version: "1" });
  await Promise.all([createServer().connect(theirs), client.connect(ours)]);
  const call = async (name: string, args: Record<string, unknown>) => {
    const r: any = await client.callTool({ name, arguments: args });
    return { error: r.isError === true, ...JSON.parse(r.content[0].text), isError: r.isError === true };
  };
  for (const got of [await call("sites_create", { url: "https://example.com" }), await call("sites_scan", { projectId: "p1" })]) {
    expect(got).toMatchObject({ isError: false, error: "scan_limit_reached" });
    expect(got.message).toContain("again with override_limit set to who allowed it and why.");
  }
  expect(await call("sites_scan", { projectId: "p1", override_limit: " " })).toMatchObject({ isError: true });
  expect(api.posts).toEqual([]);
  await call("sites_scan", { projectId: "p1", override_limit: "Ann, in chat" });
  expect(api.posts).toEqual(["/api/static/sites/scan"]);
  await client.close();
});

it("an override that cannot be logged does not start the scan; one with logging switched off is logged all the same", async () => {
  fs.mkdirSync(path.join(home, ".rafter"));
  const config = (audit: object) => fs.writeFileSync(path.join(home, ".rafter", "config.json"), JSON.stringify({ agent: { audit, scan: { requireApproval: true } } }));
  const log = path.join(home, ".rafter", "audit.jsonl");
  config({ logAllActions: false });
  expect((await start([...RUN, "--override-limit", "Ann"])).code).toBe(0);
  expect(fs.readFileSync(log, "utf-8")).toContain('"overrideReason":"Ann"');
  config({ logPath: path.join(home, "repo") });
  const r = await start([...RUN, "--quiet", "--override-limit", "Ann"]);
  expect(r.code).toBe(7);
  expect(r.err).toContain("Scan not started. The override could not be written to the audit log (EISDIR)");
  expect(api.posts).toHaveLength(1);
  expect(scans()).toHaveLength(1);
});

describe("the agent hook", () => {
  const ask = (tool_name: string, tool_input: object) =>
    decidePretool(JSON.stringify({ session_id: "s", permission_mode: "default", tool_name, tool_input }), "claude");
  beforeEach(() => vi.stubEnv("CLAUDE_PROJECT_DIR", home));

  it.each(CASES.asked)("asks the person about: %s", (command) => {
    expect(ask("Bash", { command })).toMatchObject({ decision: "deny", ask: true, risk: "high" });
  });
  it.each(CASES.not_asked)("does not ask about: %s", (command) => {
    expect(ask("Bash", { command })?.decision ?? "allow").toBe("allow");
  });
  it("asks about the override of its own MCP tools only", () => {
    const got = ask("mcp__rafter__sites_scan", { projectId: "p", override_limit: "Ann" });
    expect(got).toMatchObject({ decision: "deny", ask: true });
    expect(ask("mcp__rafter__sites_scan", { projectId: "p" })?.decision).toBe("allow");
    expect(ask("mcp__other__deploy", { override_limit: "Ann" })?.decision).toBe("allow");
  });
});

it("an agent's command cannot change the limits", () => {
  const evaluate = (command: string) => new CommandInterceptor().evaluate(command).riskLevel;
  for (const key of ["scan.cooldown", "scan.monthly_cap", "scan.monthlyCap", "agent.scan.require_approval", "agent.scan.requireApproval", "scan.plus_requires_approval", "agent.scan.plusRequiresApproval", "agent.scan"]) {
    expect([key, evaluate(`rafter agent config set ${key} off`)]).toEqual([key, "critical"]);
  }
  expect(evaluate("(rafter agent config set scan.cooldown off)")).toBe("critical");
  expect(evaluate("rafter agent config set scan.exclude_paths '[]'")).not.toBe("critical");
  expect(evaluate("rafter agent config get scan.cooldown")).toBe("low");
});
