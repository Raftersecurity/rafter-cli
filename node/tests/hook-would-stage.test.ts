/**
 * The PreToolUse hook scans what the same command stages before it commits
 * (sable-k770). Every row was checked against git: `deny` is true when running the
 * command commits the key, and on the few rows marked `git_commits_it: false`,
 * where the hook does not read the command closely enough to know better.
 */
import { execFileSync, spawnSync } from "child_process";
import crypto from "crypto";
import fs from "fs";
import os from "os";
import path from "path";
import { fileURLToPath } from "url";
import { afterEach, beforeEach, expect, it } from "vitest";
import { scanAddedDiffLines } from "../src/scanners/git-diff-scan.js";
import { TimeBudget, TimeUp } from "../src/utils/time-budget.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CLI = path.join(HERE, "..", "dist", "index.js");
const ROWS: Array<{ key: string; cmd: string; deny: boolean }> = JSON.parse(
  fs.readFileSync(path.join(HERE, "..", "..", "fixtures", "battery", "hook-would-stage-battery.json"), "utf-8"),
);
const KEY = "AKIA" + "Z7Q2M4X9" + "K3L8WPRT";

let repo: string;
const git = (...args: string[]) => execFileSync("git", args, { cwd: repo, stdio: "pipe" });
const denied = (command: string, env: Record<string, string> = {}) =>
  spawnSync("node", [CLI, "hook", "pretool"], {
    input: JSON.stringify({ tool_name: "Bash", cwd: repo, permission_mode: "default", tool_input: { command } }),
    encoding: "utf-8", env: { ...process.env, ...env },
  }).stdout;

beforeEach(() => {
  repo = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "rafter-would-stage-")));
  git("init", "-q");
  git("config", "user.email", "a@b.c");
  git("config", "user.name", "x");
  fs.mkdirSync(path.join(repo, "sub"));
  fs.writeFileSync(path.join(repo, "tracked.txt"), "one\n");
  fs.writeFileSync(path.join(repo, "sub", "tracked.txt"), `committed before = ${KEY}\n`);
  fs.writeFileSync(path.join(repo, ".gitignore"), "ignored.txt\n");
  git("add", ".");
  git("commit", "-qm", "base");
});
afterEach(() => fs.rmSync(repo, { recursive: true, force: true }));

it.each(ROWS)("$key: $cmd", ({ key, cmd, deny }) => {
  fs.appendFileSync(path.join(repo, key), `k = ${KEY}\n`);
  const out = denied(cmd);
  expect(out.includes('"deny"')).toBe(deny);
  if (deny) expect(out).toContain(`${key}`);
});

it("follows an alias, and asks about a directory only the shell knows", () => {
  git("config", "alias.everything", "add -A");
  git("config", "alias.snap", "!git add -A && git commit -m");
  fs.writeFileSync(path.join(repo, "new.txt"), `k = ${KEY}\n`);
  expect(denied("git everything && git commit -m x")).toContain("new.txt");
  expect(denied("git snap x")).toContain("new.txt");
  fs.rmSync(path.join(repo, "new.txt"));
  expect(denied("git snap x")).not.toContain("deny");
  expect(denied('cd "$(cat where)" && git commit -m x')).toMatch(/"deny".*Write the directory out/);
});

it("says how to pass when it scanned more than the command may need", () => {
  fs.writeFileSync(path.join(repo, "new.txt"), `k = ${KEY}\n`);
  const how = "To pass: stage and commit in one plain command of its own";
  expect(denied("f=tracked.txt; git add $f; git commit -m x")).toContain(how);
  expect(denied("git add -A && git commit -m x")).not.toContain(how);
  expect(denied("git add tracked.txt && git commit --allow-empty -m x")).not.toContain("deny");
});

it("scans the submodules a foreach runs in", () => {
  const inner = fs.mkdtempSync(path.join(os.tmpdir(), "rafter-inner-"));
  execFileSync("git", ["init", "-q"], { cwd: inner });
  execFileSync("git", ["-c", "user.email=a@b.c", "-c", "user.name=x", "commit", "-q", "--allow-empty", "-m", "i"], { cwd: inner });
  git("-c", "protocol.file.allow=always", "submodule", "add", "-q", inner, "mod");
  git("commit", "-qm", "mod");
  const command = "git submodule foreach 'git add -A && git commit -m x'";
  expect(denied(command)).not.toContain("deny");
  fs.writeFileSync(path.join(repo, "mod", "k.txt"), `k = ${KEY}\n`);
  expect(denied(command)).toContain("k.txt");
  fs.rmSync(inner, { recursive: true, force: true });
});

it("leaves the index and the object store alone", () => {
  fs.writeFileSync(path.join(repo, "new.txt"), "hello\n");
  // Same content, new timestamp: git diff would rewrite the index for this.
  fs.utimesSync(path.join(repo, "tracked.txt"), new Date(), new Date(Date.now() + 5000));
  const state = () => execFileSync("find", [".git", "-type", "f"], { cwd: repo, encoding: "utf-8" }) +
    crypto.createHash("sha256").update(fs.readFileSync(path.join(repo, ".git", "index"))).digest("hex");
  const before = state();
  expect(denied("git add -A && git commit -am x")).not.toContain("deny");
  expect(state()).toBe(before);
});

it("does not call a binary file or an unborn branch an error", () => {
  fs.rmSync(path.join(repo, ".git"), { recursive: true });
  git("init", "-q");
  fs.writeFileSync(path.join(repo, "sub", "tracked.txt"), "clean\n");
  fs.writeFileSync(path.join(repo, "b.bin"), Buffer.from([0, 1, 2, 0, 255]));
  expect(denied("git add -A && git commit -m first")).not.toContain("deny");
});

it("never allows a commit it had no time to scan", () => {
  fs.writeFileSync(path.join(repo, "new.txt"), "hello\n");
  const command = "git add -A && git commit -m x";
  const short = { RAFTER_HOOK_SCAN_BUDGET_MS: "1" };
  expect(denied(command)).not.toContain("deny");
  expect(denied(command, short)).toMatch(/"deny".*not fully scanned/);
  expect(denied(command, { ...short, CLAUDE_PROJECT_DIR: repo })).toMatch(/"ask".*not fully scanned/);
  git("add", ".");
  expect(denied("git commit -m x", short)).toContain("not fully scanned");
  expect(denied("git push origin main", short)).toContain("not fully scanned");
  expect(denied("git status", short)).not.toContain("deny");
});

it("keeps what it found when the time runs out", () => {
  const lines = [{ file: "k.txt", line: 1, text: `k = ${KEY}` }];
  for (let i = 0; i < 2_000_000; i++) lines.push({ file: "big.txt", line: i, text: "const value = 1;" });
  const budget = new TimeBudget(Date.now() + 60);
  try {
    scanAddedDiffLines(lines, repo, undefined, budget);
    expect.unreachable();
  } catch (error) {
    expect(error).toBeInstanceOf(TimeUp);
    expect((error as TimeUp).partial).toHaveLength(1);
  }
});
