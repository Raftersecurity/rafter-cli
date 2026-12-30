/** What `rafter secrets` says about findings an exclusion hides (sable-z5vd, sable-pgjf). */
import { execFileSync, spawnSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";
import { fileURLToPath } from "url";
import { afterEach, beforeEach, expect, it } from "vitest";

const CLI = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../dist/index.js");
const KEY = "AKIA" + "Z7Q2M4X9" + "K3L8WPRT";
let repo: string;
const git = (...args: string[]) => execFileSync("git", args, { cwd: repo, stdio: "pipe" });
const write = (file: string, text: string) => fs.writeFileSync(path.join(repo, file), text);
const scan = (...args: string[]) =>
  spawnSync("node", [CLI, "secrets", "--engine", "patterns", ...args], { cwd: repo, encoding: "utf-8" });

beforeEach(() => {
  repo = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "rafter-hidden-")));
  git("init", "-q");
  git("config", "user.email", "a@b.c");
  git("config", "user.name", "x");
  write("base", "x\n");
  git("add", ".");
  git("commit", "-qm", "base");
  for (const f of ["a.txt", "b.txt", "c.txt"]) write(f, `k = ${KEY}\n`);
  git("add", ".");
  write(".rafter.yml", 'scan:\n  exclude_paths: ["a.txt"]\nignore:\n  - paths: ["b.txt"]\n    reason: test\n');
  write(".rafterignore", "c.txt\n");
});
afterEach(() => fs.rmSync(repo, { recursive: true, force: true }));

it("names every source, and warns about uncommitted rule files even with --quiet", () => {
  const loud = scan("--staged");
  expect(loud.status).toBe(0);
  for (const source of [".rafter.yml", ".rafterignore", "scan.exclude_paths in .rafter.yml"]) {
    expect(loud.stderr).toContain(`(1 finding(s) hidden by ${source})`);
    expect(scan("--staged", "--quiet").stderr).toContain(`${source} hides 1 finding(s), and the file is not committed`);
  }
});

it("is silent with --quiet once the rules are committed, and warns again when one changes", () => {
  git("add", ".rafter.yml", ".rafterignore");
  expect(scan("--staged", "--quiet").stderr).toContain("the file is new in this commit");
  git("commit", "-qm", "rules", "--", ".rafter.yml", ".rafterignore");
  const quiet = scan("--staged", "--quiet");
  expect(quiet.stderr).not.toContain("the file is");
  expect(quiet.stderr.match(/\(1 finding\(s\) hidden by/g)).toHaveLength(3);
  expect(quiet.stdout).toBe("");
  expect(scan("--staged").stdout).toContain("No secrets detected in staged files (3 hidden by exclusions)");
  fs.appendFileSync(path.join(repo, ".rafterignore"), "# more\n");
  expect(scan("--staged", "--quiet").stderr).toContain(".rafterignore hides 1 finding(s), and the file is changed since the last commit");
});

it("reports it in JSON", () => {
  const out = JSON.parse(scan("--staged", "--json").stdout);
  expect(out.results).toEqual([]);
  expect(out._suppressed.map((s: any) => [path.basename(s.file), s.source]).sort()).toEqual([
    ["a.txt", "scan.exclude_paths"], ["b.txt", ".rafter.yml"], ["c.txt", ".rafterignore"],
  ]);
  expect(JSON.stringify(out)).not.toContain(KEY);
  expect(out._exclude_paths).toEqual(["a.txt"]);
  expect(out._uncommitted_rules.map((r: any) => r.state)).toEqual(Array(3).fill("not committed"));
});

it("lists what a directory scan leaves out, and says nothing when nothing is hidden", () => {
  const whole = scan(".");
  expect(whole.stderr).toContain("(not scanned, because scan.exclude_paths lists them: a.txt)");
  expect(whole.stdout).toContain("No secrets detected (2 hidden by exclusions, excluded paths not scanned)");
  expect(JSON.parse(scan(".", "--json").stdout)._not_scanned).toEqual(["a.txt"]);
  // Both of these read the file.
  expect(JSON.parse(scan("a.txt", "--json").stdout)).not.toHaveProperty("_not_scanned");
  expect(JSON.parse(scan(".", "--history", "--json").stdout)).not.toHaveProperty("_not_scanned");
  const said = "scan.exclude_paths in .rafter.yml leaves out paths that were not scanned, and the file is not committed";
  expect(scan(".", "--quiet").stderr).toContain(said);
  expect(JSON.parse(scan(".", "--json").stdout)._uncommitted_rules.map((r: any) => r.source)).toContain("scan.exclude_paths");
  git("add", ".rafter.yml");
  git("commit", "-qm", "rules", "--", ".rafter.yml");
  const quiet = scan(".", "--quiet").stderr;
  expect(quiet).toContain("(not scanned, because scan.exclude_paths lists them: a.txt)");
  expect(quiet).not.toContain("leaves out paths");
  fs.rmSync(path.join(repo, ".rafter.yml"));
  fs.rmSync(path.join(repo, ".rafterignore"));
  const plain = scan("--staged");
  expect(plain.status).toBe(1);
  expect(plain.stderr).not.toMatch(/hidden|hides|not scanned/);
});

it("counts what the baseline hides, and says it is outside the repository", () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "rafter-home-"));
  fs.mkdirSync(path.join(home, ".rafter"));
  fs.rmSync(path.join(repo, ".rafter.yml"));
  fs.rmSync(path.join(repo, ".rafterignore"));
  const files = ["a.txt", "b.txt", "c.txt"];
  fs.writeFileSync(path.join(home, ".rafter", "baseline.json"), JSON.stringify({
    entries: files.map((f) => ({ file: path.join(repo, f), pattern: "AWS Access Key ID", line: 1 })),
  }));
  const run = (...args: string[]) => spawnSync("node", [CLI, "secrets", "--engine", "patterns", "--baseline", ...args], {
    cwd: repo, encoding: "utf-8", env: { ...process.env, HOME: home },
  });
  for (const args of [["."], ["--staged"]]) {
    const r = run(...args);
    expect(r.status).toBe(0);
    expect(r.stderr).toContain("(3 finding(s) hidden by baseline)");
    expect(r.stdout).toContain("(3 hidden by exclusions)");
    expect(run(...args, "--quiet").stderr).toMatch(/baseline.* hides 3 finding\(s\), and the file is outside the repository/);
  }
  const out = JSON.parse(run("--staged", "--json").stdout);
  expect(out._suppressed.map((s: any) => s.source)).toEqual(files.map(() => "baseline"));
  expect(out._uncommitted_rules).toEqual([{ source: "baseline", file: path.join(home, ".rafter", "baseline.json"), state: "outside the repository" }]);
  fs.rmSync(home, { recursive: true, force: true });
});
