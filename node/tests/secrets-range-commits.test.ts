import { describe, it, expect, afterEach } from "vitest";
import { execFileSync, spawnSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";

// A range is scanned commit by commit: a key added and removed again inside it
// is still pushed (sable-218j).
// Twin of python/tests/test_secrets_range_commits.py.

const CLI = path.resolve(__dirname, "../dist/index.js");
const PRE_PUSH = path.resolve(__dirname, "../resources/pre-push-hook.sh");
// Assembled at runtime so this file holds no key-shaped literal.
const KEY = "AKIA" + "IOSFODNN7ABCDEFG";

const dirs: string[] = [];
afterEach(() => { for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true }); });

function repo() {
  const top = fs.mkdtempSync(path.join(os.tmpdir(), "rafter-range-"));
  dirs.push(top);
  const dir = path.join(top, "repo");
  const bin = path.join(top, "bin");
  fs.mkdirSync(dir);
  fs.mkdirSync(bin);
  fs.writeFileSync(path.join(bin, "rafter"), `#!/bin/sh\nexec node '${CLI}' "$@"\n`, { mode: 0o755 });
  const env = {
    ...process.env, HOME: top, XDG_CONFIG_HOME: path.join(top, ".config"), GIT_CONFIG_NOSYSTEM: "1",
    RAFTER_DISABLE_AUTO_UPDATE: "1", PATH: `${bin}${path.delimiter}${process.env.PATH}`,
    GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@t", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@t",
  };
  const git = (...a: string[]) => execFileSync("git", a, { cwd: dir, env, encoding: "utf-8", stdio: ["ignore", "pipe", "pipe"] }).trim();
  const write = (file: string, content: string) => {
    fs.mkdirSync(path.dirname(path.join(dir, file)), { recursive: true });
    fs.writeFileSync(path.join(dir, file), content);
  };
  const commit = (message: string) => { git("add", "-A"); git("commit", "-qm", message); return git("rev-parse", "HEAD"); };
  const rafter = (args: string[], input?: string) => {
    const r = spawnSync("node", [CLI, ...args], { cwd: dir, env, input, encoding: "utf-8", timeout: 60_000 });
    return { code: r.status, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
  };
  const scan = (range: string, ...more: string[]) => {
    const r = rafter(["secrets", "--range", range, "--engine", "patterns", "--json", ...more]);
    const json = r.stdout ? JSON.parse(r.stdout) : undefined;
    return { ...r, json, files: (json?.results ?? []).map((x: any) => path.basename(x.file)) as string[] };
  };
  git("init", "-q", "-b", "main");
  write("f.txt", "a\nb\n");
  const base = commit("base");
  return { top, dir, env, git, write, commit, rafter, scan, base };
}

/** A merge whose conflict resolution writes `content`, which neither side has. */
function resolved(r: ReturnType<typeof repo>, content: string) {
  r.git("checkout", "-qb", "side");
  r.write("f.txt", "a\nside\n");
  r.commit("side");
  r.git("checkout", "-q", "main");
  r.write("f.txt", "a\nmain\n");
  r.commit("main");
  expect(() => r.git("merge", "-q", "side")).toThrow();
  r.write("f.txt", content);
  return r.commit("merge");
}

describe.skipIf(process.platform === "win32")("secrets --range scans each commit", () => {
  it("finds a key added and then deleted, and names the commit", () => {
    const r = repo();
    r.write("gone.py", `k = "${KEY}"\n`);
    const added = r.commit("add");
    fs.rmSync(path.join(r.dir, "gone.py"));
    r.commit("remove");
    const found = r.scan(`${r.base}..HEAD`);
    expect(found.code).toBe(1);
    expect(found.files).toEqual(["gone.py"]);
    expect(found.json.results[0].matches[0]).toMatchObject({ line: 1, commit: added });
    const text = r.rafter(["secrets", "--range", `${r.base}..HEAD`, "--engine", "patterns"]);
    expect(text.stdout).toContain(`added by commit ${added.slice(0, 12)}`);
  });

  it("finds it in the a...b form and from a first commit", () => {
    const r = repo();
    r.write("gone.py", `k = "${KEY}"\n`);
    r.commit("add");
    fs.rmSync(path.join(r.dir, "gone.py"));
    r.commit("remove");
    r.git("config", "log.showRoot", "false");
    expect(r.scan(`${r.base}...HEAD`).code).toBe(1);
    const empty = r.git("hash-object", "-t", "tree", "--stdin");
    expect(r.scan(`${empty}..HEAD`).code).toBe(1);
  });

  it("finds a key on a side branch merged inside the range", () => {
    const r = repo();
    r.git("checkout", "-qb", "side");
    r.write("s.py", `k = "${KEY}"\n`);
    r.commit("add");
    fs.rmSync(path.join(r.dir, "s.py"));
    r.commit("remove");
    r.git("checkout", "-q", "main");
    r.write("m.txt", "m\n");
    r.commit("main");
    r.git("merge", "-q", "--no-edit", "side");
    expect(r.scan(`${r.base}..HEAD`).files).toEqual(["s.py"]);
  });

  it("finds a key only a merge's conflict resolution held", () => {
    const r = repo();
    const merge = resolved(r, `a\nmain\nk = "${KEY}"\nside\n`);
    r.write("f.txt", "a\n");
    r.commit("remove");
    const found = r.scan(`${r.base}..HEAD`);
    expect(found.code).toBe(1);
    expect(found.json.results[0].matches[0]).toMatchObject({ line: 3, commit: merge });
    expect(r.rafter(["secrets", "--history", "--engine", "patterns", "--quiet"]).code).toBe(1);
  });

  it("finds it when the resolved file is binary", () => {
    const r = repo();
    resolved(r, `a\0\nk = "${KEY}"\n`);
    r.write("f.txt", "a\n");
    r.commit("remove");
    expect(r.scan(`${r.base}..HEAD`).files).toEqual(["f.txt"]);
  });

  it("is clean for an ordinary merge and for a deleted key from before the range", () => {
    const r = repo();
    r.write("old.py", `k = "${KEY}"\n`);
    const start = r.commit("old key");
    fs.rmSync(path.join(r.dir, "old.py"));
    r.commit("remove");
    resolved(r, "a\nmain\nside\n");
    expect(r.scan(`${start}..HEAD`).code).toBe(0);
  });

  it("leaves out what --range-exclude names", () => {
    const r = repo();
    r.git("checkout", "-qb", "published");
    r.write("p.py", `k = "${KEY}"\n`);
    r.commit("add");
    fs.rmSync(path.join(r.dir, "p.py"));
    r.commit("remove");
    r.git("update-ref", "refs/remotes/origin/published", "HEAD");
    r.git("checkout", "-q", "main");
    r.write("m.txt", "m\n");
    r.commit("main");
    r.git("merge", "-q", "--no-edit", "published");
    expect(r.scan(`${r.base}..HEAD`).code).toBe(1);
    expect(r.scan(`${r.base}..HEAD`, "--range-exclude", "refs/remotes/origin").code).toBe(0);
    expect(r.scan(`${r.base}..HEAD`, "--range-exclude", "published").code).toBe(0);
    expect(r.rafter(["secrets", "--range-exclude", "published"]).code).toBe(2);
  });

  it("keeps exclusions per file, with their counts", () => {
    const r = repo();
    r.write(".rafter.yml", "scan:\n  exclude_paths: [fixtures]\n");
    r.write(".rafterignore", "ignored.py\n");
    r.write("fixtures/a.py", `k = "${KEY}"\n`);
    r.write("ignored.py", `k = "${KEY}"\n`);
    r.write("kept.py", `k = "${KEY}"\n`);
    r.commit("add");
    const found = r.scan(`${r.base}..HEAD`);
    expect(found.files).toEqual(["kept.py"]);
    expect(found.json._suppressed.map((s: any) => s.source).sort()).toEqual([".rafterignore", "scan.exclude_paths"]);
  });

  it("scans uncommitted changes too for a single revision", () => {
    const r = repo();
    r.write("f.txt", `k = "${KEY}"\n`);
    expect(r.scan("HEAD").code).toBe(1);
  });

  it("leaves --diff a net diff", () => {
    const r = repo();
    r.write("gone.py", `k = "${KEY}"\n`);
    r.commit("add");
    fs.rmSync(path.join(r.dir, "gone.py"));
    r.commit("remove");
    expect(r.rafter(["secrets", "--diff", r.base, "--engine", "patterns", "--quiet"]).code).toBe(0);
  });

  it("denies a push of a key only a merge held", () => {
    const r = repo();
    r.git("init", "-q", "--bare", path.join(r.top, "o.git"));
    r.git("remote", "add", "origin", path.join(r.top, "o.git"));
    r.git("push", "-q", "origin", "main");
    resolved(r, `a\nk = "${KEY}"\n`);
    r.write("f.txt", "a\n");
    r.commit("remove");
    const input = JSON.stringify({ tool_name: "Bash", tool_input: { command: "git push origin main" }, cwd: r.dir });
    expect(r.rafter(["hook", "pretool"], input).stdout).toMatch(/"permissionDecision":\s*"deny"/);
  });
});

describe.skipIf(process.platform === "win32")("the pre-push hook", () => {
  function pushed() {
    const r = repo();
    r.git("init", "-q", "--bare", path.join(r.top, "o.git"));
    r.git("remote", "add", "origin", path.join(r.top, "o.git"));
    r.git("push", "-q", "origin", "main");
    fs.copyFileSync(PRE_PUSH, path.join(r.dir, ".git", "hooks", "pre-push"));
    fs.chmodSync(path.join(r.dir, ".git", "hooks", "pre-push"), 0o755);
    const push = (...a: string[]) => spawnSync("git", ["push", "-q", "origin", ...a], { cwd: r.dir, env: r.env, encoding: "utf-8", timeout: 60_000 });
    return { ...r, push };
  }

  it("blocks a key added and deleted before the push", () => {
    const r = pushed();
    r.write("gone.py", `k = "${KEY}"\n`);
    r.commit("add");
    fs.rmSync(path.join(r.dir, "gone.py"));
    r.commit("remove");
    expect(r.push("main").status).not.toBe(0);
  });

  it("does not block for a key the remote has, merged into a new branch", () => {
    const r = pushed();
    r.git("checkout", "-qb", "feature");
    r.write("feature.txt", "x\n");
    r.commit("feature");
    r.git("checkout", "-q", "main");
    r.write("p.py", `k = "${KEY}"\n`);
    r.commit("add");
    fs.rmSync(path.join(r.dir, "p.py"));
    r.commit("remove");
    r.git("push", "-q", "--no-verify", "origin", "main");
    r.git("checkout", "-q", "feature");
    r.git("merge", "-q", "--no-edit", "main");
    const p = r.push("feature");
    expect(p.status, p.stdout + p.stderr).toBe(0);
  });
});
