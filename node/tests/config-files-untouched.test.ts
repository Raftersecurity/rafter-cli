/** Another tool's config file is added to or left alone, never replaced. */
import { describe, it, expect, beforeAll, beforeEach, afterEach } from "vitest";
import { execSync, spawnSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";
import yaml from "js-yaml";
import { writeSuppression } from "../src/core/suppression-writer.js";

const ROOT = path.resolve(__dirname, "..");
const CLI = path.join(ROOT, "dist", "index.js");

beforeAll(() => {
  if (!fs.existsSync(CLI)) execSync("pnpm run build", { cwd: ROOT, stdio: "inherit" });
});

// file -> [component id, `agent init` flag]
const JSON_FILES: Record<string, [string, string]> = {
  ".claude/settings.json": ["claude-code.hooks", "claude-code"],
  ".codex/hooks.json": ["codex.hooks", "codex"],
  ".gemini/settings.json": ["gemini.mcp", "gemini"],
  ".cursor/mcp.json": ["cursor.mcp", "cursor"],
  ".cursor/hooks.json": ["cursor.hooks", "cursor"],
  ".codeium/windsurf/mcp_config.json": ["windsurf.mcp", "windsurf"],
  ".continue/config.json": ["continue.mcp", "continue"],
  ".config/opencode/opencode.json": ["opencode.mcp", "opencode"],
  "project/.mcp.json": ["claude-code.mcp", "claude-code"],
};
const YAML_FILES: Record<string, [string, string]> = {
  ".hermes/config.yaml": ["hermes.mcp", "hermes"],
  ".aider.conf.yml": ["aider.read", "aider"],
};
const FILES = { ...JSON_FILES, ...YAML_FILES };

let home: string;
beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), "rafter-config-"));
  fs.mkdirSync(path.join(home, "project"));
});
afterEach(() => {
  fs.rmSync(home, { recursive: true, force: true });
});

function run(...args: string[]) {
  const r = spawnSync(process.execPath, [CLI, "agent", ...args], {
    cwd: path.join(home, "project"),
    encoding: "utf-8",
    timeout: 60_000,
    env: { ...process.env, HOME: home, USERPROFILE: home, RAFTER_DISABLE_AUTO_UPDATE: "1" },
  });
  return { code: r.status, out: `${r.stdout}${r.stderr}`, err: r.stderr };
}

function lay(content: (name: string) => string): Record<string, string> {
  const written: Record<string, string> = {};
  for (const name of Object.keys(FILES)) {
    const file = path.join(home, name);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    written[name] = content(name);
    fs.writeFileSync(file, written[name]);
  }
  return written;
}

function init(): string {
  const flags = [...new Set(Object.values(FILES).map(([, flag]) => `--with-${flag}`))];
  // A project install is what writes .mcp.json.
  const user = run("init", ...flags);
  const project = run("init", "--local", "--with-claude-code");
  expect([user.code, project.code], user.out + project.out).toEqual([0, 0]);
  return user.out + project.out;
}

const read = (name: string) => fs.readFileSync(path.join(home, name), "utf-8");
const BROKEN = { json: '{\n  // mine\n  "mine": "KEEPME",\n}\n', yaml: "mine: KEEPME\n  bad: [\n" };
const NOT_A_MAPPING = { json: '["KEEPME"]', yaml: "- KEEPME\n" };

describe("agent config files", () => {
  it("loses no setting to a byte order mark", () => {
    lay((name) => "\uFEFF" + (name in YAML_FILES ? "mine: KEEPME\n" : '{"mine":"KEEPME"}'));
    init();
    for (const name of Object.keys(FILES)) {
      const after = read(name).replace(/^\uFEFF/, "");
      expect((yaml.load(after) as any).mine, name).toBe("KEEPME");
      expect(after.toLowerCase(), name).toMatch(/rafter|hook pretool/);
    }
  });

  it.each([["does not parse", BROKEN], ["is not a mapping", NOT_A_MAPPING]])("init leaves a file that %s", (_, bad) => {
    const written = lay((name) => (name in YAML_FILES ? bad.yaml : bad.json));
    const out = init();
    for (const [name, content] of Object.entries(written)) {
      // Aider only reads a list: an entry appended to YAML that does not parse loses nothing.
      if (name === ".aider.conf.yml" && bad === BROKEN) expect(read(name).startsWith(content), name).toBe(true);
      else expect(read(name), name).toBe(content);
    }
    expect(out).toContain("unchanged");
  });

  it.each(["enable", "disable"])("%s leaves a file that does not parse", (verb) => {
    const written = lay((name) => (name in YAML_FILES ? BROKEN.yaml : BROKEN.json));
    for (const [name, [component]] of Object.entries(FILES)) {
      // Aider is covered above: it has its own way with YAML that does not parse.
      if (component === "aider.read") continue;
      const r = run(verb, component);
      expect(read(name), `${component}: ${r.out}`).toBe(written[name]);
      expect(r.code, `${component}: ${r.out}`).toBe(1);
      expect(r.err, component).toContain("unchanged");
    }
  });
});

describe("suppress on a policy it cannot read", () => {
  it.each([
    [Buffer.from("# r\xe8gles\nscan: {}\n", "latin1"), "not UTF-8"],
    [Buffer.from("scan: [\n"), "not valid YAML"],
    [Buffer.from("- a\n"), "not a mapping"],
  ])("says why in one line and leaves it (%#)", (content, why) => {
    const policy = path.join(home, ".rafter.yml");
    fs.writeFileSync(policy, content);
    let message = "";
    try {
      writeSuppression({ cwd: home, paths: ["a.py"] });
    } catch (e) {
      message = (e as Error).message;
    }
    expect(message).toContain(why);
    expect(message).not.toContain("\n");
    expect(fs.readFileSync(policy).equals(content)).toBe(true);
  });
});
