import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { execFileSync, spawnSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";

// A key added to a renamed file, or to a symlink turned regular file, was
// skipped by every git-diff scan: they filtered on --diff-filter=ACM, and git
// reports those files as R and T (sable-2tpo).

const CLI = path.resolve(__dirname, "../dist/index.js");
const PRE_COMMIT_HOOK = path.resolve(__dirname, "../resources/pre-commit-hook.sh");
// Assembled at runtime so this file holds no key-shaped literal.
const KEY = "AKIA" + "IOSFODNN7ABCDEFG";

function run(cmd: string, args: string[], cwd: string, input?: string) {
  const r = spawnSync(cmd, args, {
    cwd,
    input,
    encoding: "utf-8",
    timeout: 30_000,
    env: { ...process.env, HOME: cwd, RAFTER_DISABLE_AUTO_UPDATE: "1", PATH: `${path.join(cwd, ".bin")}${path.delimiter}${process.env.PATH}` },
  });
  return { code: r.status, out: (r.stdout ?? "") + (r.stderr ?? "") };
}

function repo(): { dir: string; base: string; git: (...a: string[]) => string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "rafter-2tpo-"));
  const git = (...a: string[]) => execFileSync("git", a, { cwd: dir, encoding: "utf-8" }).trim();
  git("init", "-q");
  git("config", "user.email", "t@example.com");
  git("config", "user.name", "t");
  git("config", "core.hooksPath", "/dev/null");
  fs.mkdirSync(path.join(dir, ".bin"));
  fs.writeFileSync(path.join(dir, ".bin", "rafter"), `#!/bin/sh\nexec node '${CLI}' "$@"\n`, { mode: 0o755 });
  fs.writeFileSync(path.join(dir, ".git", "info", "exclude"), ".bin/\n");
  fs.writeFileSync(path.join(dir, "old.py"), Array.from({ length: 200 }, (_, i) => `line ${i}\n`).join(""));
  fs.symlinkSync("old.py", path.join(dir, "link.py"));
  git("add", "-A");
  git("commit", "-qm", "base");
  return { dir, base: git("rev-parse", "HEAD"), git };
}

const changes = {
  "a key added to a renamed file": (dir: string, git: (...a: string[]) => string) => {
    git("mv", "old.py", "new.py");
    fs.appendFileSync(path.join(dir, "new.py"), `key = "${KEY}"\n`);
  },
  "a key in a symlink replaced by a regular file": (dir: string) => {
    fs.rmSync(path.join(dir, "link.py"));
    fs.writeFileSync(path.join(dir, "link.py"), `key = "${KEY}"\n`);
  },
};

describe.skipIf(process.platform === "win32").each(Object.entries(changes))("%s", (_name, change) => {
  let r: ReturnType<typeof repo>;
  beforeAll(() => {
    r = repo();
    change(r.dir, r.git);
    r.git("add", "-A");
  });
  afterAll(() => fs.rmSync(r.dir, { recursive: true, force: true }));

  it("fails secrets --staged", () => {
    expect(run("node", [CLI, "secrets", "--staged", "--engine", "patterns", "--quiet"], r.dir).code).toBe(1);
  });

  it("fails the installed pre-commit hook", () => {
    expect(run("bash", [PRE_COMMIT_HOOK], r.dir).code).toBe(1);
  });

  it("denies git commit in the agent pretool hook", () => {
    const input = JSON.stringify({ tool_name: "Bash", tool_input: { command: "git commit -m c" }, cwd: r.dir });
    expect(run("node", [CLI, "hook", "pretool"], r.dir, input).out).toMatch(/"permissionDecision":\s*"deny"/);
  });

  it("blocks git commit under agent exec", () => {
    run("node", [CLI, "agent", "exec", "git commit -qm c"], r.dir, "");
    expect(r.git("rev-list", "--count", "HEAD")).toBe("1");
  });

  it("fails secrets --range and --diff once committed", () => {
    r.git("commit", "-qm", "change");
    expect(run("node", [CLI, "secrets", "--range", `${r.base}..HEAD`, "--engine", "patterns", "--quiet"], r.dir).code).toBe(1);
    expect(run("node", [CLI, "secrets", "--diff", r.base, "--engine", "patterns", "--quiet"], r.dir).code).toBe(1);
  });
});

describe.skipIf(process.platform === "win32")("a pure rename", () => {
  it("does not re-report a key the file already held", () => {
    const r = repo();
    fs.appendFileSync(path.join(r.dir, "old.py"), `key = "${KEY}"\n`);
    r.git("commit", "-qam", "key");
    r.git("mv", "old.py", "new.py");
    expect(run("node", [CLI, "secrets", "--staged", "--engine", "patterns", "--quiet"], r.dir).code).toBe(0);
    fs.rmSync(r.dir, { recursive: true, force: true });
  });
});
