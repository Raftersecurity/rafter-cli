/** The installed git hooks, run by real commits with a PATH that has no rafter or no node. */
import { execFileSync, spawnSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";
import { fileURLToPath } from "url";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { renderHook, shellQuote } from "../src/commands/agent/install-hook.js";

const NODE_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CLI = path.join(NODE_DIR, "dist", "index.js");
const KEY = "AKIA" + "Z7Q2M4X9" + "K3L8WPRT";
const PATHS = /^RAFTER_(RUNTIME|RUNTIME_2|ENTRY)=.*$/gm;

let root: string;
let sys: string;
let repo: string;
let hook: string;

const run = (cmd: string, args: string[], PATH: string, cwd = repo) =>
  spawnSync(cmd, args, {
    cwd, encoding: "utf-8", stdio: ["ignore", "pipe", "pipe"],
    env: { PATH, HOME: path.join(root, "home"), GIT_CONFIG_NOSYSTEM: "1" },
  });
const git = (...args: string[]) => run("git", args, sys);
/**
 * Installs as the node at `root/own/node`. The real one may be a file others can
 * change, as on GitHub's runners, and then the hooks do not run it.
 */
const installIn = (cwd: string, ...args: string[]) =>
  run(process.execPath, ["-r", path.join(root, "own", "as-own.cjs"), CLI, "agent", "install-hook", ...args], sys, cwd);
const install = (...args: string[]) => installIn(repo, ...args);

function commit(content: string, PATH = sys) {
  fs.writeFileSync(path.join(repo, "f.txt"), content);
  git("add", ".");
  const r = run("git", ["commit", "-qm", "x"], PATH);
  return { passed: r.status === 0, out: r.stdout + r.stderr };
}

/** A directory holding one executable script. */
function bin(name: string, script: string): string {
  const dir = fs.mkdtempSync(path.join(root, "bin-"));
  fs.writeFileSync(path.join(dir, name), script, { mode: 0o755 });
  return dir;
}

beforeAll(() => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), "rafter's hook "));
  fs.mkdirSync(path.join(root, "home"));
  const own = path.join(root, "own");
  fs.mkdirSync(own);
  fs.writeFileSync(path.join(own, "node"), `#!/bin/sh\nexec ${shellQuote(process.execPath)} "$@"\n`, { mode: 0o755 });
  fs.writeFileSync(path.join(own, "as-own.cjs"), `process.execPath = ${JSON.stringify(path.join(own, "node"))};\n`);
  sys = path.join(root, "sys");
  fs.mkdirSync(sys);
  for (const tool of ["git", "bash", "sh", "env", "cat", "head"]) {
    fs.symlinkSync(execFileSync("sh", ["-c", `command -v ${tool}`], { encoding: "utf-8" }).trim(), path.join(sys, tool));
  }
});
afterAll(() => fs.rmSync(root, { recursive: true, force: true }));

beforeEach(() => {
  repo = fs.mkdtempSync(path.join(root, "repo "));
  hook = path.join(repo, ".git", "hooks", "pre-commit");
  git("init", "-q", "-b", "main");
  git("config", "user.email", "a@b.c");
  git("config", "user.name", "x");
  fs.writeFileSync(path.join(repo, "a"), "a\n");
  git("add", ".");
  git("commit", "-qm", "base");
});

describe("git hooks without rafter or node on PATH", () => {
  it("scans the commit: a key is blocked, a clean file passes", () => {
    expect(install().status).toBe(0);
    expect(commit(`aws_key = ${KEY}\n`)).toMatchObject({ passed: false });
    const clean = commit("hello\n");
    expect(clean.out).toContain("No secrets detected");
    expect(clean.passed).toBe(true);
  });

  it("does not end in a plain all-clear when an exclusion hid the key", () => {
    install();
    install("--push");
    git("init", "-q", "--bare", `${repo}.git`);
    git("remote", "add", "origin", `${repo}.git`);
    git("push", "-q", "--no-verify", "origin", "main");
    fs.writeFileSync(path.join(repo, ".rafterignore"), "f.txt\n");
    const added = commit(`aws_key = ${KEY}\n`);
    expect(added.passed).toBe(true);
    expect(added.out).toContain(".rafterignore hides 1 finding(s), and the file is new in this commit");
    expect(added.out.trimEnd()).toMatch(/No secrets detected\S* \(1 hidden by exclusions\)$/m);
    const pushed = git("push", "origin", "main");
    expect(pushed.stdout + pushed.stderr).toMatch(/No secrets detected\S* \(1 hidden by exclusions\)/);
  });

  it("scans when rafter is on PATH but its node is not", () => {
    install();
    const dir = bin("rafter", "#!/usr/bin/env no-such-node\n");
    expect(commit("hello\n", `${dir}:${sys}`).out).toContain("No secrets detected");
    expect(commit(`aws_key = ${KEY}\n`, `${dir}:${sys}`).passed).toBe(false);
  });

  it("scans the pushed commits", () => {
    install("--push");
    const bare = `${repo}.git`;
    git("init", "-q", "--bare", bare);
    git("remote", "add", "origin", bare);
    git("push", "-q", "--no-verify", "origin", "main");
    commit("hello\n");
    expect(git("push", "-q", "origin", "main").status).toBe(0);
    commit(`aws_key = ${KEY}\n`);
    expect(git("push", "-q", "origin", "main").status).toBe(1);
  });

  describe("sends what is pushed, not what is checked out (sable-8mnw)", () => {
    const push = (...refs: string[]) => git("push", "-q", "origin", ...refs);
    const add = (file: string, content: string) => {
      fs.writeFileSync(path.join(repo, file), content);
      git("add", ".");
      git("commit", "-qm", file, "--no-verify");
    };
    const secret = () => add("k.txt", `aws_key = ${KEY}\n`);

    beforeEach(() => {
      install("--push");
      git("init", "-q", "--bare", `${repo}.git`);
      git("remote", "add", "origin", `${repo}.git`);
      git("push", "-q", "--no-verify", "origin", "main");
    });

    it("by URL, without what the remotes already have", () => {
      secret();
      git("push", "-q", "--no-verify", "origin", "main");
      git("checkout", "-qb", "later");
      add("l", "l\n");
      expect(git("push", "-q", `${repo}.git`, "later").status).toBe(0);
      add("k2.txt", `aws_key = ${KEY}\n`);
      expect(git("push", "-q", `${repo}.git`, "later").status).toBe(1);
    });

    it("by URL, with what only another remote has", () => {
      secret();
      git("push", "-q", "--no-verify", "origin", "main");
      git("init", "-q", "--bare", `${repo}-public.git`);
      expect(git("push", "-q", `${repo}-public.git`, "main").status).toBe(1);
    });

    it("a branch that is not checked out, alone or with others", () => {
      git("checkout", "-qb", "a");
      secret();
      git("checkout", "-qb", "b", "main");
      add("b", "b\n");
      expect(push("a").status).toBe(1);
      expect(push("b", "a").status).toBe(1);
      expect(push("a", "b").status).toBe(1);
      expect(push("b").status).toBe(0);
    });

    it("the root commit of a new branch, and tags", () => {
      secret();
      git("tag", "light");
      git("tag", "-a", "heavy", "-m", "x");
      git("reset", "-q", "--hard", "HEAD~1");
      expect(push("light").status).toBe(1);
      expect(push("heavy").status).toBe(1);
      expect(push("main").status).toBe(0);
      git("checkout", "-q", "--orphan", "own-root");
      secret();
      expect(push("own-root").status).toBe(1);
    });

    it("a detached HEAD, a deletion, and a bare repository", () => {
      git("push", "-q", "--no-verify", "origin", "main:gone");
      git("checkout", "-q", "--detach");
      secret();
      expect(push("HEAD:refs/heads/x").status).toBe(1);
      expect(push(":gone").status).toBe(0);
      git("branch", "x");
      const bare = `${repo}-bare.git`;
      git("clone", "-q", "--bare", repo, bare);
      fs.mkdirSync(path.join(bare, "hooks"), { recursive: true });
      fs.copyFileSync(path.join(path.dirname(hook), "pre-push"), path.join(bare, "hooks", "pre-push"));
      run("git", ["remote", "set-url", "origin", `${repo}.git`], sys, bare);
      expect(run("git", ["push", "-q", "origin", "x"], sys, bare).status).toBe(1);
      expect(run("git", ["push", "-q", "origin", "main:y"], sys, bare).status).toBe(0);
    });

    it("nothing twice: a key the remote has does not block a later branch", () => {
      secret();
      git("push", "-q", "--no-verify", "origin", "main");
      git("checkout", "-qb", "later");
      add("l", "l\n");
      expect(push("later").status).toBe(0);
    });
  });

  it("does not call it a secret when rafter cannot start", () => {
    install();
    fs.writeFileSync(hook, fs.readFileSync(hook, "utf-8").replace(PATHS, "RAFTER_$1=/gone"));
    const missing = commit("hello\n");
    expect(missing).toMatchObject({ passed: true });
    expect(missing.out).toContain("NOT scanned");
    const broken = commit("hello again\n", `${bin("rafter", "#!/usr/bin/env no-such-node\n")}:${sys}`);
    expect(broken).toMatchObject({ passed: false });
    expect(broken.out).toContain("could not start");
    expect(broken.out).toContain("does not mean a secret was found");
  });

  /** Point the hook at `script` as its stored rafter. */
  const store = (script: string) => {
    install();
    const file = path.join(bin("fake", script), "fake");
    fs.writeFileSync(hook, fs.readFileSync(hook, "utf-8").replace(PATHS, "RAFTER_$1=")
      .replace("RAFTER_RUNTIME=\n", () => `RAFTER_RUNTIME=${shellQuote(file)}\n`));
    return file;
  };

  it("blocks when the stored rafter is killed, before or during the scan", () => {
    store('#!/bin/sh\n[ "$1" = --version ] && kill -9 $$\nexit 1\n');
    expect(commit("hello\n")).toMatchObject({ passed: false, out: expect.stringContaining("the scan did not finish") });
    store('#!/bin/sh\n[ "$1" = --version ] && exit 0\nkill -9 $$\n');
    expect(commit("hello\n")).toMatchObject({ passed: false, out: expect.stringContaining("did not finish (exit code 137)") });
  });

  it("keeps a finding when rafter would no longer start afterwards", () => {
    const file = store('#!/bin/sh\n[ "$1" = --version ] && { [ ! -e "$0.scanned" ]; exit; }\n: > "$0.scanned"\nexit 1\n');
    expect(commit("hello\n").passed).toBe(false);
    expect(fs.existsSync(`${file}.scanned`)).toBe(true);
  });

  it("gives the real reason when the stored rafter is not used", () => {
    const file = store("#!/bin/sh\nexit 3\n");
    expect(commit("a\n")).toMatchObject({ passed: true, out: expect.stringContaining("the stored rafter could not start") });
    fs.writeFileSync(file, "#!/bin/sh\nexit 0\n");
    fs.chmodSync(file, 0o777);
    expect(commit("b\n")).toMatchObject({ passed: true, out: expect.stringContaining("others can change it") });
  });

  it("blocks with its own message when the scan does not finish or git fails", () => {
    install();
    const stub = bin("rafter", '#!/bin/sh\n[ "$1" = --version ] && exit 0\nexit 2\n');
    expect(commit("hello\n", `${stub}:${sys}`)).toMatchObject({
      passed: false, out: expect.stringContaining("did not finish (exit code 2)"),
    });
    const r = run("bash", [hook], `${bin("git", "#!/bin/sh\nexit 128\n")}:${sys}`);
    expect(r.status).toBe(1);
    expect(r.stdout).toContain("git could not list the staged files");
  });
});

describe("install-hook on an existing hook", () => {
  const shipped = `#!/bin/bash\n# Rafter Security Pre-Commit Hook\nexit 0\n`;

  it("updates one that differs only in its stored paths, and keeps a hand-edited one", () => {
    install();
    const current = fs.readFileSync(hook, "utf-8");
    fs.writeFileSync(hook, current.replace(PATHS, "RAFTER_$1='/old/path'").replace(/\n/g, "\r\n"));
    const updated = install().stdout;
    expect(updated).toContain("Updated Rafter pre-commit hook");
    const backup = /saved as (pre-commit\.backup-\d+)/.exec(updated)![1];
    expect(fs.readFileSync(path.join(path.dirname(hook), backup), "utf-8")).toContain("'/old/path'");
    expect(fs.readFileSync(hook, "utf-8")).toBe(current);
    expect(install().stdout).toContain("already installed");

    fs.writeFileSync(hook, shipped + "echo mine\n");
    expect(install().stdout).toContain("changed by hand");
    expect(fs.readFileSync(hook, "utf-8")).toContain("echo mine");
  });

  it("says so when core.hooksPath points elsewhere, and leaves that hook alone", () => {
    fs.mkdirSync(path.join(repo, ".husky", "_"), { recursive: true });
    fs.writeFileSync(path.join(repo, ".husky", "_", "pre-commit"), "husky\n");
    git("config", "core.hooksPath", ".husky/_");
    const said = /Add this line to \.husky\/pre-commit: (.*)/.exec(install("--quiet").stderr);
    expect(fs.readFileSync(path.join(repo, ".husky", "_", "pre-commit"), "utf-8")).toBe("husky\n");
    // As husky runs it: with sh -e, here without rafter or node on PATH.
    fs.writeFileSync(path.join(repo, ".husky", "pre-commit"), said![1] + "\n");
    fs.writeFileSync(path.join(repo, ".husky", "_", "pre-commit"), '#!/bin/sh\nsh -e .husky/pre-commit "$@"\n');
    fs.chmodSync(path.join(repo, ".husky", "_", "pre-commit"), 0o755);
    expect(commit(`aws_key = ${KEY}\n`).passed).toBe(false);
    expect(commit("hello\n").out).toContain("No secrets detected");
    fs.rmSync(hook);
    expect(commit("a teammate without the hook\n").passed).toBe(true);
  });

  it("installs where git looks when run in a linked worktree", () => {
    git("worktree", "add", "-q", "-b", "wt", `${repo}-wt`);
    installIn(`${repo}-wt`);
    expect(fs.existsSync(hook)).toBe(true);
  });
});

it("writes Windows paths the way Git Bash reads them", () => {
  const paths = { runtime: "C:\\Program Files\\nodejs\\node.exe", runtime2: "", entry: "C:\\Users\\O'Neil\\cli\\index.js" };
  const out = renderHook("RAFTER_RUNTIME=\nRAFTER_RUNTIME_2=\nRAFTER_ENTRY=\n", paths, "win32");
  expect(out).toBe("RAFTER_RUNTIME='C:/Program Files/nodejs/node.exe'\nRAFTER_RUNTIME_2=\nRAFTER_ENTRY='C:/Users/O'\\''Neil/cli/index.js'\n");
  expect(shellQuote("/a\\b", "linux")).toBe("'/a\\b'");
  expect(shellQuote("/a\nb", "linux")).toBe("");
});
