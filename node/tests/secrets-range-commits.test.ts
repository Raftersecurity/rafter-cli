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

describe.skipIf(process.platform === "win32")("secrets in commit and tag messages (sable-q9nw)", () => {
  it("--range reports the commit, not a file, and exclude_paths cannot hide it", () => {
    const r = repo();
    r.write(".rafter.yml", "scan:\n  exclude_paths: ['*']\n");
    r.git("add", "-A");
    r.git("commit", "-qm", "deploy", "-m", `use ${KEY}`);
    const sha = r.git("rev-parse", "HEAD");
    const found = r.scan(`${r.base}..HEAD`);
    expect(found.code).toBe(1);
    expect(found.json.results).toHaveLength(1);
    expect(found.json.results[0].file).toBe(`commit ${sha.slice(0, 12)} message`);
    expect(found.json.results[0].matches[0]).toMatchObject({ line: 3, commit: sha });
    const sarif = r.rafter(["secrets", "--range", `${r.base}..HEAD`, "--engine", "patterns", "--format", "sarif"]);
    expect(JSON.parse(sarif.stdout).runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri)
      .toBe(`commit-${sha.slice(0, 12)}-message`);
  });

  it("--range reads the message of an annotated tag at its end", () => {
    const r = repo();
    r.git("tag", "-a", "v1", "-m", `use ${KEY}`);
    expect(r.scan(`${r.base}..v1`).json.results[0].file).toBe("tag v1 message");
  });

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

  it("the pre-push hook blocks a key in a commit message", () => {
    const r = pushed();
    r.write("m.txt", "m\n");
    r.commit(`use ${KEY}`);
    expect(r.push("main").status).not.toBe(0);
  });

  it("the pre-push hook blocks a key in a tag message, on a new or a published commit", () => {
    const r = pushed();
    r.git("tag", "-a", "published", "-m", `use ${KEY}`);
    expect(r.push("published").status).not.toBe(0);
    r.write("m.txt", "m\n");
    r.commit("m");
    r.git("tag", "-a", "new", "-m", `use ${KEY}`);
    expect(r.push("new").status).not.toBe(0);
    r.git("tag", "-a", "fine", "-m", "fine", "HEAD~1");
    expect(r.push("fine").status).toBe(0);
  });

  const hook = (r: ReturnType<typeof repo>, command: string) =>
    r.rafter(["hook", "pretool"], JSON.stringify({ tool_name: "Bash", tool_input: { command }, cwd: r.dir })).stdout;
  const DENIED = /"permissionDecision":\s*"deny"/;

  it.each([
    ["-m", `git commit --allow-empty -m "use ${KEY}"`],
    ["--message=", `git commit --allow-empty --message='use ${KEY}'`],
    ["a heredoc", `git commit --allow-empty -m "$(cat <<'EOF'\nsubject\n\nuse ${KEY}\nEOF\n)"`],
    ["-F -", `git commit --allow-empty -F - <<'EOF'\nuse ${KEY}\nEOF`],
    ["a file the command writes", `echo ${KEY} > /tmp/m && git commit --allow-empty -F /tmp/m`],
    ["a repository the command creates", `git init new && cd new && git commit --allow-empty -m ${KEY}`],
  ])("the agent hook denies a key in the message: %s", (_name, command) => {
    const r = repo();
    const out = hook(r, command);
    expect(out).toMatch(DENIED);
    expect(out).toContain("command text");
    expect(out).not.toContain(KEY);
  });

  it.each(["git commit --allow-empty -F msg.txt", "git commit --allow-empty -qF msg.txt", "git commit --file=msg.txt",
    "git -C sub commit --file ../msg.txt", "cd sub && git commit -F ../msg.txt"])("the agent hook reads the message file: %s", (command) => {
    const r = repo();
    fs.mkdirSync(path.join(r.dir, "sub"));
    r.write(".git/info/exclude", "msg.txt\n");
    r.write("msg.txt", `use ${KEY}\n`);
    const out = hook(r, command);
    expect(out).toMatch(DENIED);
    expect(out).toContain("message file");
  });

  it.each([`echo ${KEY}`, `git log --grep ${KEY}`, `git add f.txt && export K=${KEY}`, "git commit --allow-empty -m x && grep -F msg.txt f.txt"])(
    "the agent hook allows what commits no key: %s", (command) => {
      const r = repo();
      r.write(".git/info/exclude", "msg.txt\n");
      r.write("msg.txt", `use ${KEY}\n`);
      expect(hook(r, command)).not.toMatch(DENIED);
    });

  it("the agent hook denies a push of a message or tag that holds a key", () => {
    const r = pushed();
    r.write("m.txt", "m\n");
    r.commit("m");
    expect(hook(r, "git push origin main")).not.toMatch(DENIED);
    r.git("tag", "-a", "v1", "-m", `use ${KEY}`);
    expect(hook(r, "git push origin v1")).toContain("tag v1 message");
    r.git("commit", "-q", "--allow-empty", "-m", `use ${KEY}`);
    expect(hook(r, "git push origin main")).toContain("message:1");
  });
});

describe.skipIf(process.platform === "win32")("the agent hook's time limit holds over every git call", () => {
  /** A `git` on PATH that runs `slow` before `git <match>`. */
  function slowGit(r: ReturnType<typeof repo>, match: string, slow: string) {
    const git = execFileSync("sh", ["-c", "command -v git"], { env: r.env, encoding: "utf-8" }).trim();
    fs.writeFileSync(path.join(r.top, "bin", "git"), `#!/bin/sh\ncase " $* " in *" ${match} "*) ${slow} ;; esac\nexec '${git}' "$@"\n`, { mode: 0o755 });
  }

  function timedPush(r: ReturnType<typeof repo>, command: string) {
    const env = { ...r.env, RAFTER_HOOK_SCAN_BUDGET_MS: "2000" };
    const input = JSON.stringify({ tool_name: "Bash", tool_input: { command }, cwd: r.dir });
    const start = Date.now();
    const out = spawnSync("node", [CLI, "hook", "pretool"], { cwd: r.dir, env, input, encoding: "utf-8", timeout: 60_000 }).stdout;
    return { out, ms: Date.now() - start };
  }

  it("does not allow, or run on, over a merge that wrote many binary files", () => {
    const r = repo();
    const files = Array.from({ length: 300 }, (_, i) => `b${i}.bin`);
    const write = (text: string) => files.forEach((f) => r.write(f, `x\0${text} ${f}\n`));
    write("base");
    r.commit("binaries");
    r.git("checkout", "-qb", "side");
    write("side");
    r.commit("side");
    r.git("checkout", "-q", "main");
    write("main");
    r.commit("main");
    expect(() => r.git("merge", "-q", "side")).toThrow();
    write("merged");
    r.commit("merge");
    slowGit(r, "cat-file blob", "sleep 0.1");
    const { out, ms } = timedPush(r, "git push origin main");
    expect(out).toMatch(/"permissionDecision":\s*"deny"/);
    expect(out).toContain("not fully scanned");
    expect(ms).toBeLessThan(15_000);
  });

  it("does not wait for a slow read of a tag", () => {
    const r = repo();
    r.git("tag", "-a", "v1", "-m", "fine");
    slowGit(r, "cat-file tag", "exec sleep 30");
    const { out, ms } = timedPush(r, "git push origin v1");
    expect(out).toContain("not fully scanned");
    expect(ms).toBeLessThan(15_000);
  });

  it("checks a long command and its message file", () => {
    const r = repo();
    const filler = "x".repeat(20_000);
    const hook = (command: string) => r.rafter(["hook", "pretool"], JSON.stringify({ tool_name: "Bash", tool_input: { command }, cwd: r.dir })).stdout;
    r.write(".git/info/exclude", "msg.txt\n");
    r.write("msg.txt", `${filler}\nuse ${KEY}\n`);
    expect(hook(`git commit --allow-empty -m "${filler} é ${KEY}"`)).toContain("command text");
    expect(hook(`git commit --allow-empty -F msg.txt && echo "${filler} é"`)).toContain("message file msg.txt:2");
    expect(hook(`git commit --allow-empty -m "${filler} é"`)).not.toMatch(/"permissionDecision":\s*"deny"/);
    expect(hook(`git commit --allow-empty -m "${filler}`)).not.toContain("hook error");
  });
});

describe.skipIf(process.platform === "win32")("secrets --range in a shallow clone", () => {
  /** An origin with an old key still in the tree and one long deleted, under some history. */
  function origin() {
    const r = repo();
    r.write("present.py", `k = "${KEY}"\n`);
    r.commit("old key");
    r.write("deleted.py", `k = "${KEY}"\n`);
    r.commit("old key, to be deleted");
    fs.rmSync(path.join(r.dir, "deleted.py"));
    r.commit("delete it");
    r.git("branch", "longlived");
    for (let i = 0; i < 5; i++) { r.write(`m${i}.txt`, "m\n"); r.commit(`m${i}`); }
    r.git("config", "uploadpack.allowAnySHA1InWant", "true");
    return r;
  }
  /** A checkout as CI makes one: `depth` commits of `sha`, and `base` by itself. */
  function checkout(r: ReturnType<typeof repo>, depth: number, sha: string, base?: string) {
    const dir = fs.mkdtempSync(path.join(r.top, "clone-"));
    const git = (...a: string[]) => execFileSync("git", a, { cwd: dir, env: r.env, stdio: ["ignore", "pipe", "pipe"] });
    git("init", "-q");
    git("remote", "add", "origin", `file://${r.dir}`);
    git("fetch", "-q", `--depth=${depth}`, "origin", sha);
    git("checkout", "-q", "--detach", "FETCH_HEAD");
    if (base) git("fetch", "-q", "--depth=1", "origin", base);
    return (range: string, ...more: string[]) => {
      const p = spawnSync("node", [CLI, "secrets", "--range", range, "--engine", "patterns", ...more], { cwd: dir, env: r.env, encoding: "utf-8", timeout: 60_000 });
      const json = p.stdout.startsWith("{") ? JSON.parse(p.stdout) : undefined;
      return { code: p.status, out: p.stdout, err: p.stderr, files: (json?.results ?? []).map((x: any) => path.basename(x.file)).sort() as string[], json };
    };
  }

  it("says the clone is shallow when a ref is not there", () => {
    const r = origin();
    const scan = checkout(r, 1, r.git("rev-parse", "HEAD"));
    const found = scan(`${r.git("rev-parse", "HEAD~1")}..HEAD`, "--quiet");
    expect(found.code).toBe(2);
    expect(found.err).toContain("fetch-depth: 0");
  });

  it("does not report every file of a boundary commit as added, and says what it left out", () => {
    const r = origin();
    const before = r.git("rev-parse", "HEAD");
    r.write("new.py", "x = 1\n");
    const after = r.commit("new");
    const scan = checkout(r, 1, after, before);
    const found = scan(`${before}..HEAD`, "--json", "--quiet");
    expect([found.code, found.files]).toEqual([0, []]);
    expect(found.json._history_cut_off).toEqual([after]);
    expect(found.err).toContain("not scanned one by one, only what differs");
    expect(found.err).toContain("fetch-depth: 0");
    expect(scan(`${before}..HEAD`).out).toContain("shallow clone: history cut off");
  });

  it("still finds a key the range adds at a boundary commit", () => {
    const r = origin();
    const before = r.git("rev-parse", "HEAD");
    r.write("new.py", `k = "${KEY}"\n`);
    const scan = checkout(r, 1, r.commit("new"), before);
    const found = scan(`${before}..HEAD`, "--json");
    expect([found.code, found.files]).toEqual([1, ["new.py"]]);
  });

  it("does not report old keys when old commits count as part of the range", () => {
    const r = origin();
    const before = r.git("rev-parse", "HEAD");
    r.git("checkout", "-q", "longlived");
    r.write("side.txt", "s\n");
    r.commit("side");
    r.git("checkout", "-q", "main");
    r.git("merge", "-q", "--no-edit", "longlived");
    const scan = checkout(r, 4, r.git("rev-parse", "HEAD"));
    const found = scan(`${before}..HEAD`, "--json", "--quiet");
    expect([found.code, found.files]).toEqual([0, []]);
    expect(found.err).toContain("may count as part of it");
  });

  it("says nothing when the history it has is enough and clean", () => {
    const r = origin();
    const before = r.git("rev-parse", "HEAD");
    r.write("new.py", "x = 1\n");
    const scan = checkout(r, 3, r.commit("new"));
    const found = scan(`${before}..HEAD`, "--json", "--quiet");
    expect([found.code, found.err]).toEqual([0, ""]);
  });
});

describe.skipIf(process.platform === "win32").each(["diff.noprefix", "diff.mnemonicPrefix"])("with %s set, every patch is still read by its paths", (setting) => {
  /** A repo that excludes b/fixtures, with a key there. */
  function excluded() {
    const r = repo();
    r.git("config", setting, "true");
    r.write(".rafter.yml", "scan:\n  exclude_paths: [b/fixtures/**]\n");
    r.commit("policy");
    r.write("b/fixtures/k.txt", "clean\n");
    r.commit("fixture");
    return r;
  }
  const put = (r: ReturnType<typeof repo>) => r.write("b/fixtures/k.txt", `k = "${KEY}"\n`);
  const hook = (r: ReturnType<typeof repo>, command: string) =>
    r.rafter(["hook", "pretool"], JSON.stringify({ tool_name: "Bash", tool_input: { command }, cwd: r.dir })).stdout;
  const DENIED = /"permissionDecision":\s*"deny"/;
  const patterns = ["--engine", "patterns", "--quiet"];

  it("--staged, --diff and the staged scan of the hook", () => {
    const r = excluded();
    put(r);
    r.git("add", "-A");
    expect(r.rafter(["secrets", "--staged", ...patterns]).code).toBe(0);
    expect(r.rafter(["secrets", "--diff", "HEAD", ...patterns]).code).toBe(0);
    expect(hook(r, "git commit -m c")).not.toMatch(DENIED);
    r.write("kept.txt", `k = "${KEY}"\n`);
    r.git("add", "-A");
    for (const mode of [["--staged"], ["--diff", "HEAD"]]) {
      const out = r.rafter(["secrets", ...mode, "--engine", "patterns", "--json"]).stdout;
      expect(JSON.parse(out).results.map((x: any) => path.relative(fs.realpathSync(r.dir), x.file))).toEqual(["kept.txt"]);
    }
  });

  it("the hook's scan of what a command would stage", () => {
    const r = excluded();
    put(r);
    expect(hook(r, "git commit -am c")).not.toMatch(DENIED);
  });

  it("--range, --history and the hook's scan of unpushed commits", () => {
    const r = excluded();
    put(r);
    r.commit("key");
    expect(r.scan(`${r.base}..HEAD`).code).toBe(0);
    expect(r.rafter(["secrets", "--history", ...patterns]).code).toBe(0);
    expect(hook(r, "git push origin main")).not.toMatch(DENIED);
  });

  it("the ends compared for a shallow clone, and agent exec", () => {
    const r = excluded();
    put(r);
    r.write("fixtures/k.txt", `k = "${KEY}"\n`);
    r.git("add", "-A");
    const out = r.rafter(["agent", "exec", "git commit -qm c"], "");
    expect(out.stdout + out.stderr).toContain("2 file(s)");
  });
});

describe.skipIf(process.platform === "win32")("follow-ups", () => {
  const hook = (r: ReturnType<typeof repo>, command: string) =>
    r.rafter(["hook", "pretool"], JSON.stringify({ tool_name: "Bash", tool_input: { command }, cwd: r.dir })).stdout;

  it.each(["git push --follow-tags origin main", "git push --tags origin"])("the hook reads tag messages: %s", (command) => {
    const r = repo();
    r.write("m.txt", "m\n");
    r.commit("m");
    r.git("tag", "-a", "v1", "-m", `use ${KEY}`);
    expect(hook(r, command)).toContain("tag v1 message");
  });

  it.each(["merged.bin", 'me"rged\t.bin'])("a merge of binary files reports only what no parent holds: %s", (name) => {
    const r = repo();
    const write = (text: string) => r.write(name, `x\0\n${text}`);
    write("base\n");
    r.commit("binary");
    r.git("checkout", "-qb", "side");
    write(`k = "${KEY}"\n`);
    r.commit("side");
    r.git("checkout", "-q", "main");
    write("main\n");
    const start = r.commit("main");
    expect(() => r.git("merge", "-q", "side")).toThrow();
    write(`k = "${KEY}"\nresolved\n`);
    r.commit("merge");
    r.git("update-ref", "refs/remotes/origin/side", "side");
    const found = r.scan(`${start}..HEAD`, "--range-exclude", "refs/remotes/origin");
    expect([found.code, found.stderr.includes("could not run")]).toEqual([0, false]);
  });

  it("-F inside a quoted message is not an option", () => {
    const r = repo();
    r.write(".git/info/exclude", "msg.txt\n");
    r.write("msg.txt", `use ${KEY}\n`);
    expect(hook(r, 'git commit --allow-empty -m "see -F msg.txt" -m \'or --file=msg.txt\'')).not.toContain("message file");
    expect(hook(r, "git commit --allow-empty -qFmsg.txt")).toContain("message file msg.txt");
  });

  it("warns, and compares the ends only, when a first commit counts as part of the range", () => {
    const r = repo();
    r.write("old.py", `k = "${KEY}"\n`);
    r.commit("old key");
    fs.rmSync(path.join(r.dir, "old.py"));
    r.commit("delete it");
    r.git("branch", "longlived");
    for (let i = 0; i < 5; i++) { r.write(`m${i}.txt`, "m\n"); r.commit(`m${i}`); }
    const before = r.git("rev-parse", "HEAD");
    r.git("checkout", "-q", "longlived");
    r.write("side.txt", "s\n");
    r.commit("side");
    r.git("checkout", "-q", "main");
    r.git("merge", "-q", "--no-edit", "longlived");
    const clone = path.join(r.top, "clone");
    execFileSync("git", ["clone", "-q", "--depth", "6", `file://${r.dir}`, clone], { env: r.env, stdio: "ignore" });
    const p = spawnSync("node", [CLI, "secrets", "--range", `${before}..HEAD`, "--engine", "patterns"], { cwd: clone, env: r.env, encoding: "utf-8" });
    expect(p.status, p.stdout + p.stderr).toBe(0);
    expect(p.stderr).toContain("Shallow clone");
  });

  it("exits 2 for a...b when the shallow clone has no merge base", () => {
    const r = repo();
    r.git("checkout", "-qb", "feature");
    r.write("f2.txt", "f\n");
    r.commit("feature");
    const clone = path.join(r.top, "clone");
    execFileSync("git", ["clone", "-q", "--depth", "1", "--branch", "feature", `file://${r.dir}`, clone], { env: r.env, stdio: "ignore" });
    execFileSync("git", ["fetch", "-q", "--depth", "1", "origin", "main:refs/remotes/origin/main"], { cwd: clone, env: r.env, stdio: "ignore" });
    const p = spawnSync("node", [CLI, "secrets", "--range", "origin/main...HEAD", "--engine", "patterns"], { cwd: clone, env: r.env, encoding: "utf-8" });
    expect(p.status).toBe(2);
    expect(p.stderr).toContain("fetch-depth: 0");
  });
});

describe.skipIf(process.platform === "win32")("file names git would quote", () => {
  const excluded = ["données/a.py", 'tabbed/q"t\ta.py', 'ignoré/q"t.py'];
  const kept = 'gardé/q"t\ta.py';
  const patterns = ["--engine", "patterns", "--json"];
  const hook = (r: ReturnType<typeof repo>, command: string) =>
    r.rafter(["hook", "pretool"], JSON.stringify({ tool_name: "Bash", tool_input: { command }, cwd: r.dir })).stdout;

  function named() {
    const r = repo();
    // Each pattern ends in the extension, which a path still in git's quotes does not.
    r.write(".rafter.yml", 'scan:\n  exclude_paths: ["données/*.py", "tabbed/*.py"]\n');
    r.write(".rafterignore", "ignoré/*.py\n");
    r.commit("policy");
    for (const f of excluded) r.write(f, `k = "${KEY}"\n`);
    return r;
  }
  const names = (out: string, dir: string) => JSON.parse(out).results.map((x: any) => path.relative(fs.realpathSync(dir), x.file));

  it("--staged, --diff and the hook's staged scan exclude them and name the rest", () => {
    const r = named();
    r.git("add", "-A");
    for (const mode of [["--staged"], ["--diff", "HEAD"]]) {
      const found = r.rafter(["secrets", ...mode, ...patterns]);
      expect([found.code, JSON.parse(found.stdout).results]).toEqual([0, []]);
    }
    expect(hook(r, "git commit -m c")).not.toMatch(/"deny"/);
    r.write(kept, `k = "${KEY}"\n`);
    r.git("add", "-A");
    expect(names(r.rafter(["secrets", "--staged", ...patterns]).stdout, r.dir)).toEqual([kept]);
    expect(hook(r, "git commit -m c")).toContain("gardé/");
  });

  it("the hook's scan of what a command would stage", () => {
    const r = named();
    expect(hook(r, "git add -A && git commit -m c")).not.toMatch(/"deny"/);
  });

  it("--range and the hook's scan of unpushed commits", () => {
    const r = named();
    r.commit("keys");
    const found = r.scan(`${r.base}..HEAD`);
    expect([found.code, found.json.results]).toEqual([0, []]);
    expect(hook(r, "git push origin main")).not.toMatch(/"deny"/);
    r.write(kept, `k = "${KEY}"\n`);
    r.commit("kept");
    expect(names(r.rafter(["secrets", "--range", `${r.base}..HEAD`, ...patterns]).stdout, r.dir)).toEqual([kept]);
  });
});
