/** Every config `agent init` adds to, in every shape a user might have it. One run takes all nine files. */
import { describe, it, expect, beforeAll, beforeEach, afterEach } from "vitest";
import { execSync, spawnSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";

const ROOT = path.resolve(__dirname, "..");
const CLI = path.join(ROOT, "dist", "index.js");
beforeAll(() => {
  if (!fs.existsSync(CLI)) execSync("pnpm run build", { cwd: ROOT, stdio: "inherit" });
});

const YAML_FILES = [".hermes/config.yaml", ".aider.conf.yml"];
const FILES = [
  ".claude/settings.json", ".codex/hooks.json", ".gemini/settings.json", ".cursor/mcp.json",
  ".codeium/windsurf/mcp_config.json", ".continue/config.json", ".config/opencode/opencode.json",
  ...YAML_FILES,
];
const FLAGS = ["claude-code", "codex", "gemini", "cursor", "windsurf", "continue", "opencode", "hermes", "aider"].map(
  (p) => `--with-${p}`,
);
const COMPONENTS = [
  "claude-code.hooks", "codex.hooks", "gemini.mcp", "cursor.mcp", "windsurf.mcp", "continue.mcp",
  "opencode.mcp", "hermes.mcp", "aider.read",
];
const b = (s: string) => Buffer.from(s, "utf-8");
const raw = (s: string) => Buffer.from(s, "latin1");
const MARK = Buffer.from([0xef, 0xbb, 0xbf]);
const LETTERS = "日本語 é ✓";
type Shape = [string, Buffer | null, Buffer | null];

const KEPT: Shape[] = [
  ["plain", b('{"theme": "dark"}\n'), b("theme: dark\n")],
  ["comments", null, b("# keep-me\ntheme: dark  # inline-keep\n")],
  ["anchors", null, b("base: &b\n  a: 1\nother: *b\ntheme: dark\n")],
  ["byte order mark", b('\uFEFF{"theme": "dark"}\n'), b("\uFEFFtheme: dark\n")],
  ["empty", b(""), b("")],
  ["other letters", b(`{"theme": "${LETTERS}"}\n`), b(`theme: "${LETTERS}"\n`)],
  ["CRLF", b('{\r\n  "theme": "dark"\r\n}\r\n'), b("theme: dark\r\nread:\r\n  - a.md\r\n")],
  ["link", b('{"theme": "dark"}\n'), b("theme: dark\n")],
];
const LEFT: Shape[] = [
  ["comments", b('{\n  // keep-me\n  "theme": "dark"\n}\n'), null],
  ["trailing comma", b('{"theme": "dark",}\n'), null],
  ["does not parse", null, b("theme: [unclosed\n")],
  ["list", b("[1, 2]\n"), b("- a\n- b\n")],
  ["string", b('"x"\n'), b("just text\n")],
  ["not UTF-8", raw('{"theme": "d\xe9cor"}\n'), raw("theme: d\xe9cor\n")],
  ["wrong types", b('{"mcpServers": "x", "hooks": [1], "mcp": 3}\n'), b("mcp_servers: x\nread: 3\n")],
  ["null", b('{"hooks": null, "mcpServers": null, "mcp": null}\n'), null],
  ["entries", b('{"hooks": {"PreToolUse": {}}, "mcpServers": 1, "mcp": []}\n'), null],
  ["flow", null, b("# c\nmcp_servers: {}\nread: [a.md]\n")],
  ["read-only", b('{"theme": "dark"}\n'), b("theme: dark\n")],
];

let home: string;
beforeEach(() => {
  home = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "rafter-shapes-")));
});
afterEach(() => {
  fs.rmSync(home, { recursive: true, force: true });
});

function lay(shape: string, json: Buffer | null, yamlText: Buffer | null): [string, Buffer][] {
  const written: [string, Buffer][] = [];
  for (const name of FILES) {
    const content = YAML_FILES.includes(name) ? yamlText : json;
    if (content === null) continue;
    const file = path.join(home, name);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    let real = file;
    if (shape === "link") {
      real = path.join(home, "mine", name.replace(/\//g, "_"));
      fs.mkdirSync(path.dirname(real), { recursive: true });
      fs.symlinkSync(real, file);
    }
    fs.writeFileSync(real, content);
    if (shape === "read-only") fs.chmodSync(real, 0o444);
    written.push([name, content]);
  }
  return written;
}

function agent(...args: string[]) {
  const r = spawnSync(process.execPath, [CLI, "agent", ...args], {
    cwd: home, encoding: "utf-8", timeout: 60_000,
    env: { ...process.env, HOME: home, USERPROFILE: home, RAFTER_DISABLE_AUTO_UPDATE: "1" },
  });
  return { code: r.status, out: `${r.stdout}${r.stderr}` };
}

function lost(before: Buffer, after: Buffer): string[] {
  const gone = ["keep-me", "inline-keep", LETTERS, "&b", "theme", "a.md"].filter((m) => before.includes(m) && !after.includes(m));
  if (before.subarray(0, 3).equals(MARK) && !after.subarray(0, 3).equals(MARK)) gone.push("byte order mark");
  const text = after.toString("utf-8");
  if (before.includes("\r\n") && text.split("\r\n").length !== text.split("\n").length) gone.push("CRLF");
  return gone;
}

const read = (name: string) => fs.readFileSync(path.join(home, name));
const posix = process.platform !== "win32";

describe("config shapes", () => {
  it.each(KEPT)("keeps what it held: %s", (shape, json, yamlText) => {
    if (shape === "link" && !posix) return;
    const written = lay(shape, json, yamlText);
    const r = agent("init", ...FLAGS);
    expect(r.code, r.out).toBe(0);
    for (const [name, before] of written) {
      const after = read(name);
      expect(lost(before, after), `${name}: ${after}`).toEqual([]);
      expect(after.toString().toLowerCase(), name).toMatch(/rafter|hook pretool/);
      if (shape === "link") expect(fs.lstatSync(path.join(home, name)).isSymbolicLink(), name).toBe(true);
    }
    for (const verb of ["disable", "enable"]) {
      const step = agent(verb, ...COMPONENTS, ...(verb === "enable" ? ["--force"] : []));
      expect(step.code, step.out).toBe(0);
      for (const [name, before] of written) expect(lost(before, read(name)), `${verb} ${name}`).toEqual([]);
    }
  });

  it.each(LEFT)("leaves and reports: %s", (shape, json, yamlText) => {
    if (shape === "read-only" && (!posix || process.getuid!() === 0)) return;
    const written = lay(shape, json, yamlText);
    const r = agent("init", ...FLAGS);
    for (const [name, before] of written) {
      expect(read(name).equals(before), `${name}: ${r.out}`).toBe(true);
      expect(r.out, name).toContain(path.basename(name));
    }
    expect(r.code, r.out).toBe(1);
    expect(r.out).toContain("Not installed");
    expect(r.out).not.toMatch(/initialized!|TypeError|\n\s+at /);
  });
});
