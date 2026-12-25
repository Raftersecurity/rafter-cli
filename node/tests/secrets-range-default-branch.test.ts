import { describe, it, expect, afterEach } from "vitest";
import { execFileSync, spawnSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";

// --range leaves out what a remote's default branch already has.
// Twin of python/tests/test_secrets_range_default_branch.py.

const CLI = path.resolve(__dirname, "../dist/index.js");
const PRE_PUSH = path.resolve(__dirname, "../resources/pre-push-hook.sh");
// Assembled at runtime so this file holds no key-shaped literal.
const KEY = "AKIA" + "IOSFODNN7ABCDEFG";
const ZEROS = "0".repeat(40);

const dirs: string[] = [];
afterEach(() => { for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true }); });

/** A clone of an origin whose main holds `base`. */
function repo() {
  const top = fs.mkdtempSync(path.join(os.tmpdir(), "rafter-default-"));
  dirs.push(top);
  const dir = path.join(top, "repo");
  const env = {
    ...process.env, HOME: top, XDG_CONFIG_HOME: path.join(top, ".config"), GIT_CONFIG_NOSYSTEM: "1", RAFTER_DISABLE_AUTO_UPDATE: "1",
    GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@t", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@t",
  };
  const git = (...a: string[]) => execFileSync("git", a, { cwd: dir, env, encoding: "utf-8", stdio: ["ignore", "pipe", "pipe"] }).trim();
  execFileSync("git", ["init", "-q", "-b", "main", dir], { env });
  const write = (file: string, content: string) => fs.writeFileSync(path.join(dir, file), content);
  const commit = (file: string, content = `${file}\n`) => { write(file, content); git("add", "-A"); git("commit", "-qm", file); return git("rev-parse", "HEAD"); };
  const addThenRemove = (file: string) => { commit(file, `k = "${KEY}"\n`); git("rm", "-q", file); git("commit", "-qm", "remove"); };
  const bare = (name: string) => {
    execFileSync("git", ["init", "-q", "--bare", "-b", "main", path.join(top, `${name}.git`)], { env });
    git("remote", "add", name, path.join(top, `${name}.git`));
  };
  const run = (args: string[]) => {
    const r = spawnSync("node", [CLI, "secrets", ...args, "--engine", "patterns"], { cwd: dir, env, encoding: "utf-8", timeout: 60_000 });
    return { code: r.status, out: r.stdout ?? "", err: r.stderr ?? "" };
  };
  const scan = (range: string, ...more: string[]) => {
    const r = run(["--range", range, "--json", ...more]);
    const json = r.out ? JSON.parse(r.out) : undefined;
    return { ...r, json, files: (json?.results ?? []).map((x: any) => path.basename(x.file)) as string[] };
  };
  commit("base");
  bare("origin");
  git("push", "-q", "origin", "main");
  return { top, dir, env, git, write, commit, addThenRemove, bare, run, scan };
}

/** A pushed feature branch, then a key that main added and removed, pushed. */
function mainHasOldKey() {
  const r = repo();
  r.git("checkout", "-qb", "feature");
  const before = r.commit("feature");
  r.git("push", "-q", "origin", "feature");
  r.git("checkout", "-q", "main");
  r.addThenRemove("old.py");
  r.git("push", "-q", "origin", "main");
  r.git("checkout", "-q", "feature");
  return { ...r, before };
}

describe.skipIf(process.platform === "win32")("secrets --range and the default branch", () => {
  it("does not report main's history after main is merged in", () => {
    const r = mainHasOldKey();
    r.git("merge", "-q", "--no-edit", "origin/main");
    for (const range of ["HEAD~1..HEAD", `${r.before}..HEAD`, "origin/feature..HEAD"]) {
      const found = r.scan(range);
      expect([found.code, found.files]).toEqual([0, []]);
      expect(found.err).toContain("2 commit(s) already on origin/main left out");
      expect(found.json._on_default_branch).toEqual({ commits: 2, refs: ["origin/main"] });
    }
    expect(r.run(["--range", "HEAD~1..HEAD"]).out).toContain("2 commit(s) on origin/main left out");
  });

  it("does not report it after a rebase onto main", () => {
    const r = mainHasOldKey();
    const old = r.git("rev-parse", "HEAD");
    r.git("rebase", "-q", "origin/main");
    expect(r.scan(`${old}..HEAD`).code).toBe(0);
  });

  it("still scans a push to main, where origin/main is already the end", () => {
    const r = repo();
    const before = r.git("rev-parse", "HEAD");
    r.git("checkout", "-qb", "feature");
    r.addThenRemove("k.py");
    r.git("checkout", "-q", "main");
    r.git("merge", "-q", "--no-ff", "--no-edit", "feature");
    r.git("push", "-q", "origin", "main");
    const found = r.scan(`${before}..HEAD`);
    expect([found.code, found.files]).toEqual([1, ["k.py"]]);
    r.git("remote", "set-head", "origin", "main");
    expect(r.scan(`${before}..HEAD`).code).toBe(1);
  });

  it("reports a key on another pushed branch", () => {
    const r = repo();
    r.git("checkout", "-qb", "other");
    r.addThenRemove("k.py");
    r.git("push", "-q", "origin", "other");
    expect(r.scan("main..HEAD").code).toBe(1);
  });

  it.each([
    ["an evil merge", false],
    ["a conflict resolution", true],
  ])("finds a key only %s holds", (_name, conflict) => {
    const r = repo();
    r.commit("f.txt", "a\n");
    r.git("push", "-q", "origin", "main");
    r.git("checkout", "-qb", "feature");
    r.commit(conflict ? "f.txt" : "feature", "feature\n");
    r.git("checkout", "-q", "main");
    r.commit(conflict ? "f.txt" : "main", "main\n");
    r.git("push", "-q", "origin", "main");
    r.git("checkout", "-q", "feature");
    try { r.git("merge", "-q", "--no-commit", "origin/main"); } catch { /* the conflict */ }
    r.write("f.txt", `k = "${KEY}"\n`);
    r.git("add", "-A");
    r.git("commit", "-qm", "merge");
    expect(r.scan("HEAD~1..HEAD").files).toEqual(["f.txt"]);
  });

  it("counts only the remote the range starts at, as for a fork", () => {
    const r = repo();
    r.bare("upstream");
    r.git("push", "-q", "upstream", "main");
    r.addThenRemove("fork.py");
    r.git("push", "-q", "origin", "main");
    r.git("checkout", "-qb", "feature");
    r.commit("feature");
    expect(r.scan("upstream/main..HEAD").files).toEqual(["fork.py"]);
    expect(r.scan("upstream/main...HEAD").files).toEqual(["fork.py"]);
    expect(r.scan("origin/main..HEAD").code).toBe(0);
  });

  it("leaves out nothing where the ref is missing, or --range-exclude is given", () => {
    const r = mainHasOldKey();
    r.git("merge", "-q", "--no-edit", "origin/main");
    expect(r.scan("HEAD~1..HEAD", "--range-exclude", "refs/rafter/none").code).toBe(1);
    r.git("update-ref", "-d", "refs/remotes/origin/main");
    expect(r.scan("HEAD~1..HEAD").code).toBe(1);
  });

  it("reports a key added and removed between two releases on main", () => {
    const r = repo();
    r.git("tag", "v1");
    r.addThenRemove("k.py");
    r.git("tag", "v2");
    r.git("push", "-q", "origin", "main", "v1", "v2");
    expect(r.scan("v1..v2").code).toBe(1);
  });

  it("still reports a key the default branch has and the end still holds, once", () => {
    const r = repo();
    r.git("checkout", "-qb", "feature");
    r.commit("feature");
    r.git("checkout", "-q", "main");
    r.commit("live.py", `k = "${KEY}"\n`);
    r.git("push", "-q", "origin", "main");
    r.git("checkout", "-q", "feature");
    r.git("merge", "-q", "--no-edit", "origin/main");
    for (const range of ["HEAD~1..HEAD", "HEAD~1...HEAD"]) {
      const found = r.scan(range);
      expect([found.code, found.files]).toEqual([1, ["live.py"]]);
      expect(found.json._on_default_branch.commits).toBe(1);
    }
    // A key a commit of the range adds is reported by the commit only.
    r.commit("own.py", `top\n\nk = "${KEY}"\n`);
    const own = r.scan("HEAD~2..HEAD").json.results.find((x: any) => x.file.endsWith("own.py"));
    expect(own.matches).toHaveLength(1);
  });

  /** A hook in place, a key on origin's main, and a commit on top of it. */
  function hooked(hook: string, keep: boolean) {
    const r = repo();
    if (keep) r.commit("live.py", `k = "${KEY}"\n`);
    else r.addThenRemove("k.py");
    r.git("push", "-q", "origin", "main");
    r.commit("more");
    const bin = path.join(r.top, "bin");
    fs.mkdirSync(bin);
    fs.writeFileSync(path.join(bin, "rafter"), `#!/bin/sh\nexec node '${CLI}' "$@"\n`, { mode: 0o755 });
    fs.copyFileSync(hook, path.join(r.dir, ".git", "hooks", "pre-push"));
    fs.chmodSync(path.join(r.dir, ".git", "hooks", "pre-push"), 0o755);
    const env = { ...r.env, PATH: `${bin}${path.delimiter}${process.env.PATH}` };
    const empty = (name: string) => {
      const dir = path.join(r.top, `${name}.git`);
      execFileSync("git", ["init", "-q", "--bare", dir], { env: r.env });
      return dir;
    };
    r.git("remote", "add", "public", empty("public"));
    const push = (to: string) => spawnSync("git", ["push", "-q", to, "main"], { cwd: r.dir, env, encoding: "utf-8", timeout: 60_000 });
    return { push, url: empty("unnamed") };
  }

  it.each([
    ["the new hook, a key added and removed", PRE_PUSH, false],
    ["0.13.2's hook, a key still present", path.resolve(__dirname, "../../fixtures/hooks/pre-push-0.13.2.sh"), true],
  ])("blocks a push to an empty remote and to a bare URL: %s", (_name, hook, keep) => {
    const { push, url } = hooked(hook, keep);
    for (const to of ["public", url]) {
      const p = push(to);
      expect(p.status, p.stdout + p.stderr).not.toBe(0);
    }
  });

  it("leaves out nothing when the default branch is unknown", () => {
    const r = mainHasOldKey();
    r.git("merge", "-q", "--no-edit", "origin/main");
    // As a CI checkout of one branch has it: no origin/HEAD, no origin/main.
    r.git("update-ref", "refs/remotes/origin/trunk", "origin/main");
    r.git("update-ref", "-d", "refs/remotes/origin/main");
    const found = r.scan("HEAD~1..HEAD");
    expect([found.code, found.files]).toEqual([1, ["old.py"]]);
    expect(found.json._on_default_branch).toBeUndefined();
  });

  it.each([["keeps", false], ["removes again", true]])(
    "finds the key of a branch merged into local main, not pushed, which %s it", (_name, removes) => {
      const r = repo();
      r.git("checkout", "-qb", "feature");
      r.commit("k.py", `k = "${KEY}"\n`);
      if (removes) { r.git("rm", "-q", "k.py"); r.git("commit", "-qm", "remove"); }
      r.git("checkout", "-q", "main");
      r.git("merge", "-q", "--no-ff", "--no-edit", "feature");
      for (const range of ["origin/main..main", "HEAD~1..HEAD"]) {
        const found = r.scan(range);
        expect([found.code, found.files]).toEqual([1, ["k.py"]]);
      }
    });

  it("says what to do for a start of all zeros", () => {
    const r = repo();
    const found = r.run(["--range", `${ZEROS}..HEAD`]);
    expect(found.code).toBe(2);
    expect(found.err).toContain("origin/<default>..HEAD");
  });
});

describe.skipIf(process.platform !== "linux")("the agent hook's reason", () => {
  const hook = (r: ReturnType<typeof repo>, command: string, extra: NodeJS.ProcessEnv = {}) => spawnSync("node", [CLI, "hook", "pretool"], {
    cwd: r.dir, env: { ...r.env, ...extra }, encoding: "utf-8", timeout: 60_000,
    input: JSON.stringify({ tool_name: "Bash", tool_input: { command }, cwd: r.dir }),
  }).stdout;

  it("is valid text for a file name that is not UTF-8", () => {
    const r = repo();
    fs.writeFileSync(Buffer.concat([Buffer.from(`${r.dir}/bad`), Buffer.from([0xff]), Buffer.from(".py")]), `k = "${KEY}"\n`);
    r.git("add", "-A");
    const reason = JSON.parse(hook(r, "git commit -m c")).hookSpecificOutput.permissionDecisionReason;
    expect(reason).toContain("bad\uFFFD.py");
  });

  it("names the unpushed commits when a push runs out of time", () => {
    const r = repo();
    r.commit("big", "x = 1\n".repeat(400_000));
    const out = hook(r, "git push", { RAFTER_HOOK_SCAN_BUDGET_MS: "1" });
    expect(out).toContain("The unpushed commits are too large to scan");
  });
});
