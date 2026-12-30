/**
 * A key in a file git calls binary, or behind a carriage return, is found by
 * every scan of git changes (sable-bjwl, sable-726s). Twin of
 * python/tests/test_binary_file_secrets.py.
 */
import { execFileSync, spawnSync } from "child_process";
import crypto from "crypto";
import fs from "fs";
import os from "os";
import path from "path";
import { fileURLToPath } from "url";
import { afterEach, beforeEach, expect, it } from "vitest";
import { readableText } from "../src/scanners/git-diff-scan.js";

const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "dist", "index.js");
const KEY = "AKIA" + "Z7Q2M4X9" + "K3L8WPRT";
const LINE = `aws = ${KEY}\n`;

let repo: string;
const git = (...args: string[]) => execFileSync("git", args, { cwd: repo, stdio: "pipe" });
const rafter = (args: string[], input = "") => spawnSync("node", [CLI, ...args], { cwd: repo, input, encoding: "utf-8", env: { ...process.env, HOME: repo } });
const hook = (command: string) => rafter(["hook", "pretool"], JSON.stringify({ tool_name: "Bash", cwd: repo, tool_input: { command } })).stdout;

beforeEach(() => {
  repo = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "rafter-binary-")));
  git("init", "-q");
  git("config", "user.email", "a@b.c");
  git("config", "user.name", "x");
  git("commit", "-q", "--allow-empty", "-m", "base");
});
afterEach(() => fs.rmSync(repo, { recursive: true, force: true }));

const CASES: Array<[string, Buffer, string]> = [
  ["a NUL byte", Buffer.from(`\0${LINE}`), ""],
  ["UTF-16", Buffer.from(LINE, "utf16le"), ""],
  ["UTF-32", Buffer.from([...LINE].flatMap((c) => [c.charCodeAt(0), 0, 0, 0])), ""],
  ["a -diff attribute", Buffer.from(LINE), "*.dat -diff\n"],
  ["a binary attribute", Buffer.from(LINE), "*.dat binary\n"],
  ["a lone carriage return", Buffer.from(`x\r${LINE}`), ""],
];
it.each(CASES)("finds a key with %s", (_name, content, attributes) => {
  if (attributes) fs.writeFileSync(path.join(repo, ".gitattributes"), attributes);
  fs.writeFileSync(path.join(repo, "f.dat"), content);
  expect(hook("git add -A && git commit -m x")).toContain('"deny"');
  git("add", "-A");
  expect(hook("git commit -m x")).toContain('"deny"');
  expect(rafter(["secrets", "--staged", "--quiet"]).status).toBe(1);
  git("commit", "-qm", "x");
  expect(rafter(["secrets", "--diff", "HEAD~1", "--quiet"]).status).toBe(1);
  expect(rafter(["secrets", "--history", "--quiet"]).status).toBe(1);
});

it("is quiet and quick on compressed data", () => {
  fs.writeFileSync(path.join(repo, "image.png"), crypto.randomBytes(5_000_000));
  git("add", "-A");
  const start = Date.now();
  expect(rafter(["secrets", "--staged", "--quiet"]).status).toBe(0);
  expect(Date.now() - start).toBeLessThan(4000);
  expect(hook("git commit -m x")).not.toContain("deny");
});

it("reads a line as it is, and only the readable stretches of a binary one", () => {
  expect(readableText("plain text é")).toBe("plain text é");
  expect(readableText("short\0a longer stretch\x01\x02")).toBe("a longer stretch");
});

it("finds a bearer token at any distance the pattern allows, on a very long line", () => {
  const token = "abcdefghij" + "0123456789klmnop";
  fs.writeFileSync(path.join(repo, "f.txt"), `${"x ".repeat(32_730)}Authorization: Bearer${" ".repeat(60)}${token} ${"y ".repeat(5000)}\n`);
  expect(hook("git add -A && git commit -m x")).toContain("Bearer Token");
});
