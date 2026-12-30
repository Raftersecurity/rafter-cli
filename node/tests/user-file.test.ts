/** The one writer for files that are not rafter's alone: a copy first, then a rename. */
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { spawn, spawnSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";
import yaml from "js-yaml";
import { copiesDir, backupsRoot, keepCopy, LeftAlone, removeUserFile, setQuiet, writeUserFile } from "../src/utils/user-file.js";
import { isRafterHook, loadConfig } from "../src/utils/config-file.js";
import { editYaml } from "../src/utils/yaml-edit.js";
import { writeSuppression } from "../src/core/suppression-writer.js";

const CLI = path.resolve(__dirname, "..", "dist", "index.js");
const posix = process.platform !== "win32";
// They move git's global config out of the test's home; GitHub's runners set the second.
delete process.env.GIT_CONFIG_GLOBAL;
delete process.env.XDG_CONFIG_HOME;
let tmp: string;
let home: string;
let oldHome: string | undefined;
let said: string[];

beforeEach(() => {
  tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "rafter-write-")));
  home = path.join(tmp, "home");
  fs.mkdirSync(home);
  oldHome = process.env.HOME;
  process.env.HOME = home;
  said = [];
  setQuiet(false);
  vi.spyOn(console, "error").mockImplementation((line: string) => void said.push(line));
});
afterEach(() => {
  vi.restoreAllMocks();
  process.env.HOME = oldHome;
  fs.rmSync(tmp, { recursive: true, force: true });
});

const file = (name: string, content: string) => {
  const f = path.join(tmp, name);
  fs.mkdirSync(path.dirname(f), { recursive: true });
  fs.writeFileSync(f, content);
  return f;
};
const read = (f: string) => fs.readFileSync(f, "utf-8");
const copies = (f: string) => {
  const dir = copiesDir(fs.realpathSync(f));
  return fs.existsSync(dir) ? fs.readdirSync(dir).filter((n) => n !== "original-path").sort().map((n) => path.join(dir, n)) : [];
};

describe("writeUserFile", () => {
  it("copies the old content before a change and says where", () => {
    const f = file("settings.json", "old\r\n");
    expect(writeUserFile(f, "new")).toBe(true);
    const [copy] = copies(f);
    expect([read(copy), read(f)]).toEqual(["old\r\n", "new"]);
    expect(read(path.join(path.dirname(copy), "original-path")).trim()).toBe(f);
    expect(said.join()).toContain(copy);
    if (posix) {
      expect([backupsRoot(), path.dirname(copy), copy].map((p) => fs.statSync(p).mode & 0o777)).toEqual([0o700, 0o700, 0o600]);
    }
  });

  it("copies nothing when nothing changes, and says nothing when quiet", () => {
    const f = file("f", "same");
    expect(writeUserFile(f, "same")).toBe(false);
    expect(copies(f)).toEqual([]);
    setQuiet(true);
    writeUserFile(f, "other");
    expect(said).toEqual([]);
  });

  it("keeps the last ten copies and deletes nothing else", () => {
    const f = file("f", "0");
    writeUserFile(f, "1");
    const notes = path.join(path.dirname(copies(f)[0]), "notes.txt");
    fs.writeFileSync(notes, "mine");
    for (let n = 2; n < 15; n++) writeUserFile(f, String(n));
    expect(copies(f).filter((c) => c !== notes).map(read)).toEqual(Array.from({ length: 10 }, (_, i) => String(i + 4)));
    expect(read(notes)).toBe("mine");
  });

  it("changes nothing when no copy can be kept", () => {
    file("home/.rafter/backups", "in the way");
    const f = file("f", "old");
    expect(() => writeUserFile(f, "new")).toThrow(/no copy/);
    expect(() => removeUserFile(f)).toThrow(/no copy/);
    expect(read(f)).toBe("old");
  });

  it("leaves the old file when a write fails", () => {
    const f = file("f", "old");
    vi.spyOn(fs, "fsyncSync").mockImplementation(() => {
      throw Object.assign(new Error("full"), { code: "ENOSPC" });
    });
    expect(() => writeUserFile(f, "new")).toThrow(/ENOSPC/);
    expect(read(f)).toBe("old");
    expect(fs.readdirSync(tmp).filter((n) => n.endsWith(".tmp"))).toEqual([]);
  });

  it.runIf(posix)("leaves a read-only file", () => {
    const f = file("f", "old");
    fs.chmodSync(f, 0o444);
    expect(() => writeUserFile(f, "new")).toThrow(/read-only/);
    expect(read(f)).toBe("old");
  });

  it.runIf(posix)("writes through a link and keeps the link and the mode", () => {
    const target = file("home/dotfiles/settings.json", "old");
    fs.chmodSync(target, 0o640);
    const link = path.join(home, "settings.json");
    fs.symlinkSync(target, link);
    writeUserFile(link, "new");
    expect([fs.lstatSync(link).isSymbolicLink(), read(target), fs.statSync(target).mode & 0o777]).toEqual([true, "new", 0o640]);
  });

  it.runIf(posix)("leaves a link that leads out of a project", () => {
    const outside = file("home/.bashrc", "old");
    fs.mkdirSync(path.join(tmp, "project", ".git"), { recursive: true });
    const link = path.join(tmp, "project", "AGENTS.md");
    fs.symlinkSync(outside, link);
    expect(() => writeUserFile(link, "new")).toThrow(/outside/);
    expect(read(outside)).toBe("old");
  });
});

describe("editYaml", () => {
  const hand = "# mine\nmodel: x  # why\nmcp_servers:\n  other:\n    command: o\n# end\n";
  it.each([
    [hand, { model: "x", mcp_servers: { other: { command: "o" }, rafter: { command: "rafter" } } }],
    ["# c\nread:\n  - a.md  # a\nmodel: x\n", { read: ["a.md", "RAFTER.md"], model: "x" }],
    ["# c\nread:\n  - a.md\n  - RAFTER.md\nmodel: x\n", { read: ["a.md"], model: "x" }],
    ["# c\nmodel: x\r\n", { model: "x", read: ["RAFTER.md"] }],
    ["# c\nignore:\n- paths:\n  - a\n", { ignore: [{ paths: ["a"] }, { paths: ["b"] }] }],
  ])("loses no comment (%#)", (text, after) => {
    const result = editYaml(text, after)!;
    expect(yaml.load(result), result).toEqual(after);
    const comments = (s: string) => s.split(/\r?\n/).filter((l) => l.includes("#"));
    expect(comments(result)).toEqual(comments(text));
  });

  it("keeps comments by refusing what it cannot edit", () => {
    expect(editYaml("# c\nread: [a.md]\n", { read: ["a.md", "b"] })).toBeNull();
    expect(editYaml("read: [a.md]\n", { read: ["a.md", "b"] })).toBeNull();
    expect(yaml.load(editYaml("read: [a.md]\n", { read: ["a.md", "b"] }, { mayDump: true })!)).toEqual({ read: ["a.md", "b"] });
  });

  it("is what suppress writes with, after a copy", () => {
    const old = "# why we ignore\nignore:\n  - paths: [a]  # fixtures\nscan: {}\n";
    const policy = file("p/.rafter.yml", old);
    writeSuppression({ cwd: path.join(tmp, "p"), paths: ["b"] });
    expect(read(policy)).toContain("# why we ignore");
    expect(read(policy)).toContain("# fixtures");
    expect((yaml.load(read(policy)) as any).ignore.map((r: any) => r.paths)).toEqual([["a"], ["b"]]);
    expect(read(copies(policy)[0])).toBe(old);
  });
});

describe("agent init", () => {
  const init = (...args: string[]) =>
    spawnSync(process.execPath, [CLI, "agent", "init", ...args], {
      cwd: home, encoding: "utf-8", timeout: 60_000,
      env: { ...process.env, HOME: home, USERPROFILE: home, RAFTER_DISABLE_AUTO_UPDATE: "1" },
    });

  it.each([
    [".claude/settings.json", '{"hooks": []}', "claude-code"],
    [".claude/settings.json", '{"hooks": {"PreToolUse": "x"}}', "claude-code"],
    [".cursor/mcp.json", '{"mcpServers": ["x"]}', "cursor"],
    [".gemini/settings.json", '{"mcpServers": "x"}', "gemini"],
    [".claude/CLAUDE.md", "mine\n<!-- rafter:start -->\nmore of mine\n", "claude-code"],
  ])("leaves an unknown shape (%s %s)", (name, content, flag) => {
    const f = file(`home/${name}`, content);
    const r = init(`--with-${flag}`);
    expect(read(f), r.stderr).toBe(content);
    expect(r.stdout + r.stderr).toContain("unchanged");
  });

  it.each([
    [".rafter/config.json", Buffer.from("{ mine"), ["config", "set", "agent.riskLevel", "minimal"]],
    [".rafter/baseline.json", Buffer.from("{ mine"), ["baseline", "add", "--file", "a.py", "--pattern", "x"]],
    [".claude/settings.json", Buffer.from('{"mine": "r\xe8gle"}', "latin1"), ["init", "--with-claude-code"]],
    [".aider.conf.yml", Buffer.from("# r\xe8gle\nmodel: x\n", "latin1"), ["init", "--with-aider"]],
  ])("does not write over what does not parse (%s)", (name, content, args) => {
    const f = path.join(home, name);
    fs.mkdirSync(path.dirname(f), { recursive: true });
    fs.writeFileSync(f, content);
    const r = spawnSync(process.execPath, [CLI, "agent", ...args], {
      cwd: home, encoding: "utf-8", timeout: 60_000,
      env: { ...process.env, HOME: home, USERPROFILE: home, RAFTER_DISABLE_AUTO_UPDATE: "1" },
    });
    expect(fs.readFileSync(f).equals(content), r.stdout + r.stderr).toBe(true);
    expect(r.stdout + r.stderr).toContain("unchanged");
    expect(r.stderr).not.toMatch(/at .*\.js:\d/);
  });

  it("keeps the bytes of an instruction file that is not UTF-8", () => {
    const old = Buffer.from("# r\xe8gles \xc3\xa0\n", "latin1");
    const f = path.join(home, ".claude", "CLAUDE.md");
    fs.mkdirSync(path.dirname(f), { recursive: true });
    fs.writeFileSync(f, old);
    init("--with-claude-code");
    expect(fs.readFileSync(f).subarray(0, old.length).equals(old)).toBe(true);
    expect(read(f)).toContain("rafter:start");
  });

  it("copies what it changes, once", () => {
    const old = '{"mine": 1}';
    const f = file("home/.claude/settings.json", old);
    const first = init("--with-claude-code");
    const [copy] = copies(f);
    expect(read(copy)).toBe(old);
    expect(first.stderr).toContain(copy);
    init("--with-claude-code", "--quiet");
    expect(copies(f)).toHaveLength(1);
  });
});

const run = (...args: string[]) =>
  spawnSync(process.execPath, [CLI, "agent", ...args], {
    cwd: home, encoding: "utf-8", timeout: 60_000,
    env: { ...process.env, HOME: home, USERPROFILE: home, RAFTER_DISABLE_AUTO_UPDATE: "1" },
  });

describe("the last of the review", () => {
  it("leaves YAML with two equal keys", () => {
    expect(() => loadConfig(file("c.yaml", "a: 1\na: 2\n"), "YAML")).toThrow(/duplicated/);
  });

  it.each([
    ["read:  # files aider reads\n  - RAFTER.md\nmodel: x\n", { model: "x" }],
    ["mcp_servers:  # mine\n  rafter:\n    command: rafter\n", {}],
  ])("keeps a key line that has a comment (%#)", (text, after) => {
    const result = editYaml(text, after)!;
    expect(result).toContain(text.split("\n")[0]);
    expect(result).not.toMatch(/- RAFTER|command:/);
  });

  it("refuses, not crashes, when no copy can be kept", () => {
    file("home/.rafter/backups", "in the way");
    expect(() => keepCopy(path.join(tmp, "f"), Buffer.from("x"))).toThrow(LeftAlone);
  });

  it("does not write the global hook when no copy can be kept", () => {
    file("home/.gitconfig", "[core]\n\thooksPath = /elsewhere\n");
    file("home/.rafter/backups", "in the way");
    const r = run("install-hook", "--global");
    expect([r.status, r.stderr.includes("no copy")], r.stderr).toEqual([1, true]);
    expect(r.stderr).not.toMatch(/\n\s+at /);
    expect(fs.existsSync(path.join(home, ".rafter", "git-hooks", "pre-commit"))).toBe(false);
  });

  it("exits 1 and prints the error when something else breaks", async () => {
    const boom = "data:text/javascript,setTimeout(()=>{throw new Error('boom-7')},1500)";
    const child = spawn(process.execPath, ["--import", boom, CLI, "mcp", "serve"], {
      env: { ...process.env, HOME: home, RAFTER_DISABLE_AUTO_UPDATE: "1" },
    });
    let err = "";
    child.stderr.on("data", (d) => (err += d));
    const code = await new Promise((done) => child.on("close", done));
    expect([code, err.includes("boom-7")], err).toEqual([1, true]);
  }, 30_000);

  const sudo = posix && process.getuid!() !== 0 && spawnSync("sudo", ["-n", "true"]).status === 0;
  it.runIf(sudo)("keeps the owner of the files under sudo", () => {
    const f = file("home/.claude/settings.json", '{"mine": 1}');
    file("home/.rafter/config.json", "{}");
    const env = [`HOME=${home}`, "RAFTER_DISABLE_AUTO_UPDATE=1"];
    const r = spawnSync("sudo", ["-n", "env", ...env, process.execPath, CLI, "agent", "enable", "claude-code.hooks"], {
      cwd: home, encoding: "utf-8",
    });
    // The sudo run also leaves root's usage counters here, which cleanup could not remove.
    const kept = [f, path.join(home, ".rafter", "config.json"), backupsRoot(), ...copies(f)].map((p) => [p, fs.statSync(p).uid]);
    spawnSync("sudo", ["-n", "chown", "-R", String(process.getuid!()), path.join(home, ".rafter", "usage")]);
    expect(r.status, r.stdout + r.stderr).toBe(0);
    const [copy] = copies(f);
    expect(copy).toBeDefined();
    for (const [p, uid] of kept) expect(uid, String(p)).toBe(process.getuid!());
    expect(fs.statSync(path.dirname(copy)).uid).toBe(process.getuid!());
    fs.writeFileSync(f, '{"mine": 2}');
    expect(run("enable", "claude-code.hooks").status).toBe(0);
    expect(copies(f)).toHaveLength(2);
  });
});

describe("what was in a file before rafter", () => {
  const all = (r: ReturnType<typeof run>) => r.stdout + r.stderr;
  const inHome = (name: string, content: string) => file(`home/${name}`, content);

  it("keeps the copy just made when older ones are dated later", () => {
    const f = file("f", "mine");
    const dir = copiesDir(f);
    fs.mkdirSync(dir, { recursive: true });
    for (let i = 0; i < 10; i++) fs.writeFileSync(path.join(dir, `20990101T000000.${String(i).padStart(6, "0")}Z-111111`), "later");
    writeUserFile(f, "new");
    expect(copies(f).map(read)).toContain("mine");
    expect(copies(f)).toHaveLength(10);
  });

  it("keeps the .bak that --force replaces", () => {
    const skill = inHome(".openclaw/workspace/skills/rafter-security/SKILL.md", "current\n");
    fs.writeFileSync(`${skill}.bak`, "older\n");
    const r = run("init", "--with-openclaw", "--force");
    expect(read(`${skill}.bak`), all(r)).toBe("current\n");
    expect(copies(`${skill}.bak`).map(read)).toEqual(["older\n"]);
  });

  it.each(["1e400", "-1e400", "9007199254740993", "[12345678901234567890]"])("leaves JSON holding %s", (n) => {
    const f = file("c.json", `{"mine": ${n}}\n`);
    expect(() => loadConfig(f)).toThrow(/a number rafter cannot write back/);
  });

  it("reads numbers it can write back, and digits inside strings", () => {
    const f = file("c.json", '{"a": 9007199254740992, "b": -1.5e3, "c": "9007199254740993 \\" 1e400", "d\\\\": 0.1}');
    expect(Object.keys(loadConfig(f))).toHaveLength(4);
  });

  const MINE = { type: "command", command: "custom-check" };
  const LOOKALIKE = { type: "command", command: "lefthook pretool" };
  it.each([
    [".claude/settings.json", "PreToolUse", ["init", "--with-claude-code"]],
    [".claude/settings.json", "PreToolUse", ["disable", "claude-code.hooks"]],
    [".codex/hooks.json", "PreToolUse", ["init", "--with-codex"]],
    [".codex/hooks.json", "PreToolUse", ["disable", "codex.hooks"]],
    [".gemini/settings.json", "BeforeTool", ["init", "--with-gemini"]],
    [".gemini/settings.json", "BeforeTool", ["disable", "gemini.hooks"]],
  ])("takes only its own hooks out of a group (%s %s %j)", (name, event, args) => {
    const rafter = { type: "command", command: "rafter hook pretool" };
    const groups = [{ matcher: "Bash", hooks: [rafter, MINE] }, { matcher: "X", hooks: [LOOKALIKE] }, { matcher: "Y", hooks: [] }];
    const f = inHome(name, JSON.stringify({ hooks: { [event]: groups } }));
    const r = run(...args);
    const after = JSON.parse(read(f)).hooks[event];
    expect(after.slice(0, 3), all(r)).toEqual([{ matcher: "Bash", hooks: [MINE] }, ...groups.slice(1)]);
    if (args[0] === "disable") expect(after).toHaveLength(3);
  });

  it.each([["init", "--with-cursor"], ["disable", "cursor.hooks"]])("leaves a Cursor hook that only looks like rafter's (%s)", (...args) => {
    const f = inHome(".cursor/hooks.json", JSON.stringify({ hooks: { preToolUse: [LOOKALIKE, MINE] } }));
    const r = run(...args);
    expect(JSON.parse(read(f)).hooks.preToolUse.slice(0, 2), all(r)).toEqual([LOOKALIKE, MINE]);
  });

  it("status sees the hooks that init wrote, and no others", () => {
    inHome(".claude/settings.json", JSON.stringify({ hooks: { PreToolUse: [{ hooks: [LOOKALIKE] }] } }));
    expect(run("status").stdout).toMatch(/PreToolUse:\s+not installed/);
    run("init", "--with-claude-code");
    expect(run("status").stdout).toMatch(/PreToolUse:\s+installed\n\s*PostToolUse:\s+installed/);
  });

  it("disable takes every Cursor hook that init wrote", () => {
    const f = inHome(".cursor/hooks.json", JSON.stringify({ hooks: { postToolUse: [MINE] } }));
    run("init", "--with-cursor");
    expect(Object.keys(JSON.parse(read(f)).hooks)).toHaveLength(3);
    run("disable", "cursor.hooks");
    expect(JSON.parse(read(f)).hooks).toEqual({ preToolUse: [], postToolUse: [MINE], beforeShellExecution: [] });
  });

  const HOOKS = JSON.parse(read(path.resolve(__dirname, "../../fixtures/hook-commands.json")));

  it("knows its own hook commands from the user's", () => {
    expect(HOOKS.rafters.filter((c: string) => !isRafterHook(c, "pretool"))).toEqual([]);
    expect(HOOKS.rafters.filter((c: string) => isRafterHook(c, "posttool"))).toEqual([]);
    expect(HOOKS.others.filter((c: string) => isRafterHook(c, "pretool"))).toEqual([]);
  });

  it.each([["init", "--with-claude-code"], ["disable", "claude-code.hooks"]])("keeps the user's hooks that wrap or name rafter's (%s)", (...args) => {
    const groups = [{ matcher: "Bash", hooks: HOOKS.others.map((command: string) => ({ type: "command", command })) }];
    const f = inHome(".claude/settings.json", JSON.stringify({ hooks: { PreToolUse: groups } }));
    const r = run(...args);
    expect(JSON.parse(read(f)).hooks.PreToolUse[0], all(r)).toEqual(groups[0]);
  });

  it("disable leaves the bytes of a file that holds no rafter hook", () => {
    const text = '{\n\t"hooks": {"PreToolUse": [], "PostToolUse": []},\n\t"model": "x"}';
    const f = inHome(".claude/settings.json", text);
    run("disable", "claude-code.hooks");
    expect(read(f)).toBe(text);
    expect(copies(f)).toEqual([]);
  });

  const LEGACY = "# Rafter security MCP server\nmcp-server-command: rafter mcp serve\n";

  it("takes the old Aider lines out without touching a string that looks like them", () => {
    const f = inHome(".aider.conf.yml", "note: |-\n  # Rafter security MCP server\nmcp-server-command: rafter mcp serve\nread:\n- notes.md\n");
    const r = run("init", "--with-aider");
    expect(yaml.load(read(f)), all(r)).toEqual({ note: "# Rafter security MCP server", read: ["notes.md", "RAFTER.md"] });
  });

  it.each([
    ["two equal keys", `${LEGACY}mcp-server-command: rafter mcp serve\nread:\n- notes.md\n`],
    ["the line inside a quoted string", 'note: "a\nmcp-server-command: rafter mcp serve\nb"\nmcp-server-command: rafter mcp serve\n'],
  ])("leaves an Aider file with %s", (_, text) => {
    const f = inHome(".aider.conf.yml", text);
    const r = run("init", "--with-aider");
    expect(read(f), all(r)).toBe(text);
    expect([r.status, r.stderr.includes(f) || r.stdout.includes(f)]).toEqual([1, true]);
  });

  it.each(["read: [\n", "- a\n"])("aider.read disable names a file it cannot read (%j)", (text) => {
    const f = inHome(".aider.conf.yml", text);
    const r = run("disable", "aider.read");
    expect([r.status, r.stderr.includes(`Left ${f} unchanged`), read(f)], all(r)).toEqual([1, true, text]);
  });

  it.runIf(posix)("does not remove a read-only file", () => {
    const text = '{"mcpServers":{"rafter":{"command":"rafter","args":["mcp","serve"]}}}\n';
    const f = inHome(".mcp.json", text);
    fs.chmodSync(f, 0o444);
    const r = run("disable", "claude-code.mcp");
    expect([r.status, r.stderr.includes("it is read-only"), fs.existsSync(f) && read(f)], all(r)).toEqual([1, true, text]);
  });

  it.each([".gitconfig", ".config/git/config"])("copies %s before setting core.hooksPath for the first time", (name) => {
    const old = "[user]\n\tname = Review\n";
    const f = inHome(name, old);
    const r = run("install-hook", "--global");
    expect(r.status, all(r)).toBe(0);
    expect(copies(f).map(read)).toEqual([old]);
    expect(r.stderr).toContain(copies(f)[0]);
    expect(read(f)).toContain("hooksPath");
    run("install-hook", "--global");
    expect(copies(f)).toHaveLength(1);
  });

  it.runIf(posix)("leaves a read-only git config", () => {
    const f = inHome(".gitconfig", "[user]\n\tname = Review\n");
    fs.chmodSync(f, 0o444);
    const r = run("install-hook", "--global");
    expect([r.status, r.stderr.includes("it is read-only"), read(f).includes("hooksPath")], all(r)).toEqual([1, true, false]);
  });

  it("keeps an edited global hook and says so", () => {
    expect(run("install-hook", "--global").status).toBe(0);
    const hook = path.join(home, ".rafter", "git-hooks", "pre-commit");
    const edited = `${read(hook)}# mine\n`;
    fs.writeFileSync(hook, edited);
    const r = run("install-hook", "--global");
    expect([r.status, read(hook)], all(r)).toEqual([0, edited]);
    expect(r.stdout).toContain("changed by hand");
  });
});

describe("hooks written with a full path", () => {
  it.each([
    ["claude-code", ".claude/settings.json"],
    ["codex", ".codex/hooks.json"],
    ["gemini", ".gemini/settings.json"],
    ["cursor", ".cursor/hooks.json"],
  ])("disable says it removed them (%s)", (platform, name) => {
    expect(run("enable", `${platform}.hooks`, "--force").status).toBe(0);
    const f = path.join(home, name);
    fs.writeFileSync(f, read(f).replaceAll("rafter hook", "/opt/bin/rafter hook"));
    const r = run("disable", `${platform}.hooks`);
    expect(r.stdout, r.stderr).toContain(`Disabled ${platform}.hooks`);
    expect(read(f)).not.toContain("rafter hook");
  });
});
