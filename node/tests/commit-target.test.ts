import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { execFileSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";
import { resolveCommitTarget, TargetError } from "../src/commands/backend/commit-target.js";

// Real git: a bare "remote", a clone with one pushed and one unpushed commit,
// and a depth-1 clone. The worker fetches by SHA from the remote, so the CLI
// must refuse what the remote cannot serve before quota is reserved.
let root: string;
let clone: string;
let shallow: string;
let pushed: string[];
let unpushed: string;

function sh(cwd: string, ...args: string[]): string {
  return execFileSync("git", args, {
    cwd,
    stdio: ["ignore", "pipe", "ignore"],
    env: { ...process.env, GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@t", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@t" },
  }).toString().trim();
}

const inDir = (dir: string) => (args: string[]) => sh(dir, ...args);

beforeAll(() => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), "rafter-commits-"));
  const bare = path.join(root, "remote.git");
  sh(root, "init", "-q", "--bare", "-b", "main", bare);
  clone = path.join(root, "clone");
  sh(root, "clone", "-q", bare, clone);
  pushed = [];
  for (const n of [1, 2, 3]) {
    fs.writeFileSync(path.join(clone, "f.txt"), `${n}\n`);
    sh(clone, "add", "f.txt");
    sh(clone, "commit", "-qm", `c${n}`);
    pushed.push(sh(clone, "rev-parse", "HEAD"));
  }
  sh(clone, "push", "-q", "origin", "main");
  fs.writeFileSync(path.join(clone, "f.txt"), "local\n");
  sh(clone, "commit", "-qam", "local only");
  unpushed = sh(clone, "rev-parse", "HEAD");
  shallow = path.join(root, "shallow");
  sh(root, "clone", "-q", "--depth", "1", `file://${bare}`, shallow);
});

afterAll(() => fs.rmSync(root, { recursive: true, force: true }));

describe("resolveCommitTarget", () => {
  it("expands a pushed short SHA and sends a range as two full SHAs", () => {
    expect(resolveCommitTarget({ commit: pushed[1].slice(0, 7) }, inDir(clone)).target).toEqual({ commit: pushed[1] });
    expect(resolveCommitTarget({ range: `${pushed[0].slice(0, 8)}..${pushed[2].slice(0, 8)}` }, inDir(clone)).target)
      .toEqual({ range: { base: pushed[0], head: pushed[2] } });
  });

  it("refuses a commit the remote does not have", () => {
    expect(() => resolveCommitTarget({ commits: `${pushed[0]},${unpushed.slice(0, 7)}` }, inDir(clone)))
      .toThrow(/not on any remote branch.*push it first/);
  });

  it("names the shallow clone when a short SHA cannot be resolved", () => {
    expect(() => resolveCommitTarget({ commit: pushed[0].slice(0, 7) }, inDir(shallow)))
      .toThrow(/shallow clone.*fetch --unshallow/);
  });

  it("outside a checkout, accepts only full SHAs", () => {
    const outside = fs.mkdtempSync(path.join(os.tmpdir(), "rafter-nogit-"));
    try {
      expect(() => resolveCommitTarget({ commit: "abc1234" }, inDir(outside))).toThrow(TargetError);
      expect(resolveCommitTarget({ commit: pushed[0] }, inDir(outside)).target).toEqual({ commit: pushed[0] });
    } finally {
      fs.rmSync(outside, { recursive: true, force: true });
    }
  });

  it("reads the repo from a PR URL and rejects two targets at once", () => {
    expect(resolveCommitTarget({ pr: "https://github.com/acme/app/pull/42" }, inDir(clone)))
      .toEqual({ target: { pull_request: 42 }, repo: "acme/app" });
    expect(() => resolveCommitTarget({ pr: "7", commit: pushed[0] }, inDir(clone))).toThrow(/only one of/);
    expect(() => resolveCommitTarget({ range: "--output=x..HEAD" }, inDir(clone))).toThrow(/is not a commit/);
  });
});
