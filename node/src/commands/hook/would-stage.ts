/**
 * What a shell command stages before it commits.
 *
 * The PreToolUse hook runs before the command, so `git add -A && git commit`
 * and `git commit -am x` show it an index that does not hold the change yet
 * (sable-k770). This finds the `git add` and `git commit` calls in the command
 * and reads the lines they would add, without touching the repository.
 *
 * Twin of python/rafter_cli/commands/hook_would_stage.py.
 */
import { execFileSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";
import { gitDiffMaxBuffer } from "../../utils/git-diff.js";
import { TimeBudget } from "../../utils/time-budget.js";
import { GIT_CALL, gitOptionDir, shellDirAt } from "./pretool.js";

/** Files one git call takes from the working tree. */
export interface StageStep {
  dir: string;
  gitOpts: string[];
  /** Pathspecs relative to `dir`. */
  specs: string[];
  /** Does it take untracked files? Only `git add` does. */
  untracked: boolean;
  /** `git add -f`: ignored files too. */
  force: boolean;
}

interface Word {
  /** Literal text, or null when the shell expands it to something unknown. */
  text: string | null;
  /** An unquoted `*`, `?` or `[`: the shell expands it, without crossing `/`. */
  glob: boolean;
}

const WHOLE_TREE = ":/";
const HEREDOC_WORD = /^"\$\(\s*cat\s+<<-?\s*(['"]?)(\w+)\1[\s\S]*?\n[ \t]*\2[ \t]*\n?\s*\)"/;

/** The quote character `index` sits inside, as in `bash -c "git add x"`. */
function enclosingQuote(command: string, index: number): string {
  let quote = "";
  for (let i = 0; i < index; i++) {
    const c = command[i];
    if (c === "\\" && quote !== "'") i++;
    else if (quote) { if (c === quote) quote = ""; }
    else if (c === '"' || c === "'") quote = c;
  }
  return quote;
}

/** The words after a git subcommand, up to the end of that command. */
function argumentWords(s: string, enclosing: string): Word[] {
  const words: Word[] = [];
  let i = 0;
  const end = (c: string | undefined) => c === undefined || "\n;&|)`".includes(c) || (enclosing !== "" && c === enclosing);
  while (i < s.length) {
    while (s[i] === " " || s[i] === "\t" || (s[i] === "\\" && s[i + 1] === "\n")) i += s[i] === "\\" ? 2 : 1;
    if (end(s[i])) break;
    const redirect = /^\d*(?:>>|>&|<&|>|<)&?[ \t]*[^\s;&|)]*/.exec(s.slice(i, i + 400));
    if (redirect) { i += redirect[0].length; continue; }
    if (s[i] === "#") break;
    let text = "";
    let known = true;
    let glob = false;
    while (i < s.length && !end(s[i]) && !/[ \t<>]/.test(s[i])) {
      const c = s[i];
      if (c === "\\") { text += s[i + 1] === "\n" ? "" : s[i + 1] ?? ""; i += 2; continue; }
      const heredoc = c === '"' ? HEREDOC_WORD.exec(s.slice(i)) : null;
      if (heredoc) { known = false; i += heredoc[0].length; continue; }
      if (c === "'" || c === '"') {
        let j = i + 1;
        while (j < s.length && s[j] !== c) j += c === '"' && s[j] === "\\" ? 2 : 1;
        const inner = s.slice(i + 1, j);
        if (c === '"' && /[$`]/.test(inner)) known = false;
        text += c === '"' ? inner.replace(/\\(["\\$`])/g, "$1") : inner;
        i = j + 1;
        continue;
      }
      if (c === "$" || c === "{") known = false;
      if (c === "*" || c === "?" || c === "[") glob = true;
      text += c;
      i++;
      if (c === "$" && s[i] === "(") {
        const close = s.indexOf(")", i);
        i = close === -1 ? s.length : close + 1;
      }
    }
    if (known && (text === "~" || text.startsWith("~/"))) text = os.homedir() + text.slice(1);
    words.push({ text: known ? text : null, glob });
  }
  return words;
}

/** Short and long options of `git commit` whose value is the next word. */
const COMMIT_VALUE_SHORT = "mFCct";
const COMMIT_VALUE_LONG = new Set([
  "--message", "--file", "--author", "--date", "--template", "--cleanup", "--trailer", "--fixup", "--squash",
  "--reuse-message", "--reedit-message", "--pathspec-from-file",
]);

/** The files one `git add` or `git commit` takes from the working tree, or null for none. */
function stageStep(verb: string, words: Word[]): Pick<StageStep, "specs" | "untracked" | "force"> | null {
  const add = verb !== "commit";
  const specs: string[] = [];
  let all = false;
  let update = false;
  let force = false;
  let unknown = false;
  let options = true;
  for (let i = 0; i < words.length; i++) {
    const { text, glob } = words[i];
    if (text === null) { unknown = true; continue; }
    if (options && text === "--") { options = false; continue; }
    if (options && text.startsWith("--")) {
      const name = text.split("=", 1)[0];
      if (name === "--dry-run") return null;
      if (name === "--all" || (add && name === "--no-ignore-removal")) all = true;
      else if (name === "--update") update = true;
      else if (name === "--force") force = true;
      else if (name === "--pathspec-from-file") unknown = true;
      if (!add && COMMIT_VALUE_LONG.has(name) && !text.includes("=")) i++;
      continue;
    }
    if (options && text.length > 1 && text.startsWith("-")) {
      for (let k = 1; k < text.length; k++) {
        const flag = text[k];
        if (add) {
          if (flag === "n") return null;
          if (flag === "A") all = true;
          if (flag === "u") update = true;
          if (flag === "f") force = true;
        } else {
          if (flag === "a") all = true;
          if (COMMIT_VALUE_SHORT.includes(flag)) { if (k === text.length - 1) i++; break; }
          if (flag === "S" || flag === "u") break;
        }
      }
      continue;
    }
    if (text) specs.push(glob && !text.startsWith(":") ? `:(glob)${text}` : text);
  }
  // A name the shell fills in could be any file, so take what the call could reach.
  if (unknown) specs.splice(0, specs.length, WHOLE_TREE);
  else if (specs.length === 0) {
    if (!all && !update) return null;
    specs.push(WHOLE_TREE);
  }
  return { specs, untracked: add && !update, force: add && force };
}

/** Every step that stages files for a later (or the same) `git commit` in `command`. */
export function stageSteps(command: string, cwd: string): StageStep[] {
  const steps: Array<StageStep & { index: number }> = [];
  const commits: Array<{ index: number; dir: string }> = [];
  for (const m of command.matchAll(new RegExp(`${GIT_CALL}(add|stage|commit)(?![\\w-])`, "g"))) {
    const where = gitOptionDir(m[1], shellDirAt(command.slice(0, m.index), cwd) ?? cwd) ?? { dir: cwd, gitOpts: [] };
    const from = m.index! + m[0].length;
    if (m[2] === "commit") commits.push({ index: m.index!, dir: where.dir });
    const step = stageStep(m[2], argumentWords(command.slice(from), enclosingQuote(command, from)));
    if (step) steps.push({ ...where, ...step, index: m.index! });
  }
  const root = (dir: string) => {
    try {
      return execFileSync("git", ["rev-parse", "--show-toplevel"], { cwd: dir, encoding: "utf-8", stdio: ["ignore", "pipe", "ignore"] }).trim();
    } catch { return dir; }
  };
  return steps.filter((s) => commits.some((c) => c.index >= s.index && (c.dir === s.dir || root(c.dir) === root(s.dir))));
}

/** The `git diff -U0` patch of what `step` would add to the index. */
export function stageStepPatch(step: StageStep, budget = new TimeBudget()): string {
  const git = (args: string[], cwd: string, extra: { input?: string; env?: NodeJS.ProcessEnv } = {}) =>
    budget.child(() => execFileSync("git", [...step.gitOpts, "-c", "core.fsmonitor=false", ...args], {
      cwd, encoding: "utf-8", maxBuffer: gitDiffMaxBuffer(), stdio: ["pipe", "pipe", "pipe"], timeout: budget.childTimeout, ...extra,
    }));
  let tmp: string | undefined;
  try {
    let env: NodeJS.ProcessEnv = process.env;
    if (step.untracked) {
      const found = git(["ls-files", "-o", "-z", "--full-name", ...(step.force ? [] : ["--exclude-standard"]), "--", ...step.specs], step.dir);
      // A trailing slash is a repository inside this one, which git does not add file by file.
      const files = found.split("\0").filter((f) => f && !f.endsWith("/"));
      if (files.length > 0) {
        // Listed as empty files in a copy of the index, git diff shows their
        // whole content as added. The empty object goes to a directory of our own
        // too, so the repository stays untouched.
        tmp = fs.mkdtempSync(path.join(os.tmpdir(), "rafter-index-"));
        const gitPath = (name: string) => path.resolve(step.dir, git(["rev-parse", "--git-path", name], step.dir).trim());
        const index = path.join(tmp, "index");
        const objects = path.join(tmp, "objects");
        fs.mkdirSync(objects);
        if (fs.existsSync(gitPath("index"))) fs.copyFileSync(gitPath("index"), index);
        env = {
          ...env, GIT_INDEX_FILE: index, GIT_OBJECT_DIRECTORY: objects,
          GIT_ALTERNATE_OBJECT_DIRECTORIES: [gitPath("objects"), process.env.GIT_ALTERNATE_OBJECT_DIRECTORIES].filter(Boolean).join(path.delimiter),
        };
        const empty = git(["hash-object", "-w", "--stdin"], step.dir, { input: "", env }).trim();
        const top = git(["rev-parse", "--show-toplevel"], step.dir).trim();
        git(["update-index", "-z", "--index-info"], top, { input: files.map((f) => `100644 ${empty}\t${f}\0`).join(""), env });
      }
    }
    // Without autoRefreshIndex=false, git diff rewrites the index with fresh timestamps.
    return git(["-c", "core.quotePath=false", "-c", "diff.autoRefreshIndex=false", "diff", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--text", "--diff-filter=ACMRT", "--", ...step.specs], step.dir, { env });
  } catch (error: any) {
    // git add refuses the same names, and then stages nothing.
    if (/pathspec|outside repository/i.test(String(error?.stderr ?? ""))) return "";
    throw error;
  } finally {
    if (tmp) fs.rmSync(tmp, { recursive: true, force: true });
  }
}
