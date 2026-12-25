/**
 * What a shell command may commit, for the PreToolUse hook.
 *
 * The hook runs before the command, so the index does not hold yet what the
 * command stages itself (sable-k770). One rule: a command that could commit has
 * every change to a tracked file scanned, besides what is staged, and untracked
 * files as far as something in the command could add them: none, the paths its
 * literal `git add` calls name, or all of them when a variable, an alias, xargs
 * or anything else unread could be a `git add`. The scan narrows further only
 * when the whole command is plain: literal `git add` and `git commit` calls with
 * options known here, and programs that neither write files nor run others. So a
 * spelling nobody thought of costs a scan and not a leak.
 *
 * Two gaps are accepted, and the git pre-commit hook covers both: what the
 * command writes to a file itself is not on disk yet, and a script or make
 * target that runs `git add` inside is not seen.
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

/** Changes in the working tree that a command may commit. */
export interface StageStep {
  dir: string;
  gitOpts: string[];
  /** Pathspecs relative to `dir`. */
  specs: string[];
  untracked: boolean;
  /** `git add -f`: ignored files too. */
  force: boolean;
}

export interface CommitPlan {
  steps: StageStep[];
  /** Repositories whose index to scan besides those a literal `git commit` names. */
  staged: string[];
  /** The command changes to a directory only the shell can work out. */
  unknownDir: boolean;
  /** Not a plain command, so more than its own files may be scanned. */
  wide: boolean;
}

// ── Reading a command ────────────────────────────────────────────────

interface Word {
  /** Literal text, or null when it holds a variable. */
  text: string | null;
  /** An unquoted `*`, `?` or `[`: the shell expands it, without crossing `/`. */
  glob: boolean;
}

interface Segment {
  words: Word[];
  /** The operators before and after it. */
  before: string;
  after: string;
}

const HEREDOC_MESSAGE = /^"\$\(\s*cat\s+<<-?\s*(['"])(\w+)\1[\s\S]*?\n[ \t]*\2[ \t]*\n?\s*\)"/;
const HARMLESS_REDIRECT = /^(?:\d*(?:>>?|<)[ \t]*\/dev\/null|&>>?[ \t]*\/dev\/null|\d*>&\d)(?=[\s;&|]|$)/;

/** The simple commands of `command`, or null when it is more than a list of them. */
function readPlain(command: string): Segment[] | null {
  const segments: Segment[] = [];
  let words: Word[] = [];
  let before = "";
  const heredocs: string[] = [];
  const close = (after: string) => {
    if (words.length > 0) segments.push({ words, before, after });
    words = [];
    before = after;
  };
  let i = 0;
  const s = command;
  while (i < s.length) {
    if (s[i] === " " || s[i] === "\t") { i++; continue; }
    if (s.startsWith("\\\n", i)) { i += 2; continue; }
    if (s[i] === "\n") {
      close(";");
      i++;
      while (heredocs.length > 0) {
        const end = new RegExp(`^[\\t]*${heredocs.shift()}$`, "m").exec(s.slice(i));
        if (!end) return null;
        i += end.index + end[0].length;
      }
      continue;
    }
    if (s[i] === "#") { while (i < s.length && s[i] !== "\n") i++; continue; }
    const redirect = HARMLESS_REDIRECT.exec(s.slice(i, i + 40));
    if (redirect) { i += redirect[0].length; continue; }
    const heredoc = /^<<-?\s*(['"])(\w+)\1/.exec(s.slice(i, i + 80));
    if (heredoc) { heredocs.push(heredoc[2]); i += heredoc[0].length; continue; }
    const op = /^(?:&&|\|\||;|\|)(?![;&|])/.exec(s.slice(i, i + 3));
    if (op) { close(op[0]); i += op[0].length; continue; }
    if ("&()<>`".includes(s[i])) return null;

    let text = "";
    let known = true;
    let glob = false;
    while (i < s.length && !/[\s;&|()<>`]/.test(s[i])) {
      const c = s[i];
      if (c === "\\") {
        if (s[i + 1] !== "\n") text += s[i + 1] ?? "";
        i += 2;
      } else if (c === "'") {
        const end = s.indexOf("'", i + 1);
        if (end === -1) return null;
        text += s.slice(i + 1, end);
        i = end + 1;
      } else if (c === '"') {
        const message = HEREDOC_MESSAGE.exec(s.slice(i));
        if (message) { known = false; i += message[0].length; continue; }
        let end = i + 1;
        while (end < s.length && s[end] !== '"') {
          if (s[end] === "`" || (s[end] === "$" && s[end + 1] === "(")) return null;
          if (s[end] === "$" && /[\w{]/.test(s[end + 1] ?? "")) known = false;
          end += s[end] === "\\" ? 2 : 1;
        }
        if (end >= s.length) return null;
        text += s.slice(i + 1, end).replace(/\\([\\"$`])/g, "$1");
        i = end + 1;
      } else {
        if (c === "$") {
          if ("('\"".includes(s[i + 1] ?? " ")) return null;
          known = false;
        }
        if (c === "{") known = false;
        if (c === "*" || c === "?" || c === "[") glob = true;
        text += c;
        i++;
      }
    }
    if (known && (text === "~" || text.startsWith("~/"))) text = os.homedir() + text.slice(1);
    words.push({ text: known ? text : null, glob });
  }
  if (heredocs.length > 0) return null;
  close("");
  return segments;
}

/** Programs that write no file and run no other program, whatever their arguments. */
const READ_ONLY = new Set([
  "echo", "printf", "true", "false", ":", "pwd", "ls", "cat", "head", "tail", "wc", "grep", "egrep", "fgrep",
  "sleep", "test", "[", "exit", "basename", "dirname", "cut",
]);
/** git subcommands that change neither the index nor the working tree. */
const GIT_READ_ONLY = new Set([
  "status", "log", "diff", "show", "rev-parse", "rev-list", "ls-files", "ls-tree", "ls-remote", "fetch", "push",
  "remote", "describe", "blame", "shortlog", "merge-base", "cat-file", "for-each-ref", "check-ignore", "grep",
  "reflog", "diff-tree", "diff-index", "name-rev", "version", "help", "show-ref", "count-objects", "whatchanged",
]);
/** git subcommands that can end in a commit. */
const GIT_COMMITS = new Set([
  "commit", "merge", "cherry-pick", "revert", "pull", "am", "rebase", "citool", "gui", "commit-tree", "subtree",
  "fast-import", "filter-branch", "stash",
]);
/** git subcommands that cannot commit, whatever else they change. */
const GIT_OTHER = new Set([
  "add", "stage", "apply", "archive", "bisect", "branch", "bundle", "checkout", "clean", "clone", "config", "fsck",
  "gc", "init", "maintenance", "mv", "notes", "prune", "read-tree", "repack", "reset", "restore", "rm", "sparse-checkout",
  "submodule", "switch", "symbolic-ref", "tag", "update-index", "update-ref", "worktree", "format-patch", "hash-object",
]);

const ADD_OPTIONS = new Set(["--all", "--no-ignore-removal", "--update", "--force", "--verbose", "--no-all", "--ignore-errors", "--renormalize"]);
const COMMIT_FLAGS = new Set([
  "--all", "--amend", "--no-edit", "--allow-empty", "--allow-empty-message", "--no-verify", "--verify", "--quiet", "--verbose",
  "--signoff", "--no-signoff", "--no-gpg-sign", "--gpg-sign", "--reset-author", "--only", "--include", "--no-post-rewrite",
  "--status", "--no-status", "--short", "--porcelain", "--long", "--edit",
]);
const COMMIT_VALUES = new Set([
  "--message", "--file", "--author", "--date", "--template", "--cleanup", "--trailer", "--fixup", "--squash",
  "--reuse-message", "--reedit-message",
]);

type Taken = Pick<StageStep, "specs" | "untracked" | "force">;

/** What a literal `git add` or `git commit` takes from the working tree; null when it cannot be told. */
function taken(verb: string, words: Word[]): Taken | "nothing" | null {
  const add = verb !== "commit";
  const specs: string[] = [];
  let all = false;
  let update = false;
  let force = false;
  let dryRun = false;
  let options = true;
  for (let i = 0; i < words.length; i++) {
    const { text, glob } = words[i];
    if (text === null) return null;
    if (options && text === "--") { options = false; continue; }
    if (options && text.startsWith("--")) {
      const [name, value] = [text.split("=", 1)[0], text.includes("=")];
      if (name === "--dry-run") dryRun = true;
      else if (!add && COMMIT_VALUES.has(name)) { if (!value) i++; }
      else if (!(add ? ADD_OPTIONS : COMMIT_FLAGS).has(name)) return null;
      else if (name === "--all" || name === "--no-ignore-removal") all = true;
      else if (name === "--update") update = true;
      else if (name === "--force") force = true;
      continue;
    }
    if (options && text.length > 1 && text.startsWith("-")) {
      for (let k = 1; k < text.length; k++) {
        const flag = text[k];
        if (add) {
          if (flag === "A") all = true;
          else if (flag === "u") update = true;
          else if (flag === "f") force = true;
          else if (flag === "n") dryRun = true;
          else if (flag !== "v") return null;
        } else if (flag === "a") all = true;
        else if ("mFCct".includes(flag)) { if (k === text.length - 1) i++; break; }
        else if (flag === "S" || flag === "u") break;
        else if (!"qvsneoi".includes(flag)) return null;
      }
      continue;
    }
    specs.push(glob && !text.startsWith(":") ? `:(glob)${text}` : text);
  }
  if (dryRun) return "nothing";
  if (specs.length === 0) {
    if (!all && !update) return "nothing";
    specs.push(WHOLE_TREE);
  }
  return { specs, untracked: add && !update, force: add && force };
}

const WHOLE_TREE = ":/";

/** The plan of a plain command, or null when it is not plain enough to narrow the scan. */
function plainPlan(command: string, cwd: string): CommitPlan | null {
  const segments = readPlain(command);
  if (!segments) return null;
  const steps: Array<StageStep & { at: number }> = [];
  const commits: Array<{ at: number; dir: string }> = [];
  let dir = cwd;
  for (const [at, { words, before, after }] of segments.entries()) {
    let k = 0;
    while (k < words.length && /^\w+=/.test(words[k].text ?? "")) {
      if (/^(?:GIT_\w*|PATH|HOME|IFS|BASH_ENV|ENV|LD_\w*|CDPATH)=/.test(words[k].text!)) return null;
      k++;
    }
    if (k === words.length) continue;
    const exec = words[k];
    if (exec.text === null || exec.glob) return null;
    const args = words.slice(k + 1);
    if (exec.text === "cd") {
      const to = args.length === 1 && !args[0].glob ? args[0].text : null;
      if (!to || to.startsWith("-") || before === "||" || before === "|" || after === "|") return null;
      dir = path.resolve(dir, to);
      if (!isDirectory(dir)) return null;
    } else if (exec.text === "git") {
      let j = 0;
      let here = dir;
      while (args[j]?.text?.startsWith("-")) {
        const option = args[j].text!;
        if (option === "-C" && args[j + 1]?.text && !args[j + 1].glob) { here = path.resolve(here, args[j + 1].text!); j += 2; }
        else if (option === "-c" && /^(?:user|author|committer|color|advice|core\.pager|commit\.gpgsign)\b/i.test(args[j + 1]?.text ?? "")) j += 2;
        else if (option === "--no-pager" || option === "-P") j++;
        else return null;
      }
      const verb = args[j]?.text;
      if (verb === "add" || verb === "stage" || verb === "commit") {
        const what = taken(verb, args.slice(j + 1));
        if (!what || !isDirectory(here)) return null;
        if (what !== "nothing") steps.push({ dir: here, gitOpts: [], ...what, at });
        if (verb === "commit") commits.push({ at, dir: here });
      } else if (!verb || !GIT_READ_ONLY.has(verb)) return null;
    } else if (!READ_ONLY.has(exec.text)) return null;
  }
  const before = steps.filter((s) => commits.some((c) => c.at >= s.at && (c.dir === s.dir || topLevel(c.dir) === topLevel(s.dir))));
  return { steps: before, staged: commits.map((c) => c.dir), unknownDir: false, wide: false };
}

// ── The wide scan ────────────────────────────────────────────────────

const GIT_WORD = /(?:^|[^\w./@:-])(?:[\w.~/-]+\/)?git(?![\w.:@=/-])((?:\s+-[cC]\s+\S+|\s+--?[\w-]+(?:=\S+)?)*)\s*([^\s;|&)]*)/g;

/** A program whose name only the shell knows. */
const UNKNOWN_PROGRAM = /(?:^|[\n;&|({!`]\s*|\b(?:then|do|else|sudo|env|exec|command|xargs)\s+)(?:["']?\$[\w{(]|`|eval\b)/;

/**
 * Every word of a git call. An option's value can hold spaces, as in
 * `git -c user.name="A B" commit`, so the word after the options need not be the verb.
 * Where a value holds a separator, that is every word up to the end of the command.
 */
function wordsOfCall(command: string, bare: string, call: RegExpMatchArray): string[] {
  const rest = bare.slice(call.index! + 1);
  return (SEPARATOR_IN_VALUE.test(command) ? rest : rest.split(/[\n;&|]/, 1)[0]).split(/[\s()`;&|]+/);
}
const SEPARATOR_IN_VALUE = /\s-[cC]\s+[^\s"'`$]*(?:["'][^"']*[\n;&|]|["']?[^\s"']*(?:\$\(|`))/;

/** Could anything in `command` commit? `bare` is the command without its quotes. */
function couldCommit(command: string, bare: string, cwd: string, depth = 0): boolean {
  for (const m of bare.matchAll(GIT_WORD)) {
    const [options, verb] = [m[1], m[2]];
    if (/\balias\./i.test(options)) return true;
    if (!verb) {
      if (/\b(?:xargs|parallel)\b/.test(bare)) return true;
      continue;
    }
    if (/[$`*?{<(]/.test(verb) || GIT_COMMITS.has(verb)) return true;
    if (options && wordsOfCall(command, bare, m).some((word) => GIT_COMMITS.has(word))) return true;
    if (GIT_READ_ONLY.has(verb) || GIT_OTHER.has(verb) || !/^[\w-]+$/.test(verb)) continue;
    const alias = gitAlias(verb, cwd);
    if (!alias) continue;
    const expanded = `git ${alias}`;
    if (alias.startsWith("!") || depth > 5 || couldCommit(expanded, expanded.replace(/["'\\]/g, ""), cwd, depth + 1)) return true;
  }
  // The program itself is only known to the shell: `$g commit`, eval "$x".
  return UNKNOWN_PROGRAM.test(command) &&
    /(?<![\w./-])(?:git|commit)(?![\w./-])/.test(bare);
}

function gitAlias(name: string, cwd: string): string {
  try {
    return execFileSync("git", ["config", "--get", `alias.${name}`], { cwd, encoding: "utf-8", stdio: ["ignore", "pipe", "ignore"], timeout: 2000 }).trim();
  } catch {
    return "";
  }
}

/** Every directory the command names with cd or -C, as far as it can be worked out. */
function namedDirs(command: string, cwd: string): { dirs: string[]; unknown: boolean } {
  // Variables given a literal value once in the command itself.
  const values = new Map<string, string | null>([["HOME", os.homedir()], ["PWD", cwd]]);
  for (const m of command.matchAll(/(?:^|[\n;&|({]\s*|\bexport\s+)(\w+)=("[^"\n]*"|'[^'\n]*'|[^\s;&|)]*)/g)) {
    values.set(m[1], values.has(m[1]) ? null : m[2].replace(/^(["'])(.*)\1$/, "$2"));
  }
  const literal = (word: string): string | null => {
    let w = word.replace(/^(["'])(.*)\1$/, "$2").replace(/["']/g, "");
    for (let n = 0; n < 5 && w.includes("$"); n++) {
      w = w.replace(/\$\{?(\w+)\}?/g, (all, name: string) => values.get(name) ?? all);
    }
    if (w === "~" || w.startsWith("~/")) w = os.homedir() + w.slice(1);
    return /[$`*?[\\]/.test(w) ? null : w;
  };
  const dirs = [cwd];
  let unknown = false;
  const pattern = /(?:(?:^|[\n;&|({]\s*|\b(?:then|do|else)\s+)(?:cd|pushd)|\bgit(?:\s+--?[\w-]+(?:=\S+)?)*\s+-C)[ \t]+("(?:[^"\\]|\\.)*"|'[^']*'|\$\([^)]*\)|[^\s;&|)]+)/g;
  for (const m of command.matchAll(pattern)) {
    if (m[1] === "-" || m[1] === "--") continue;
    if (/^"?\$\(\s*git rev-parse --show-toplevel\s*\)"?$/.test(m[1])) continue;
    const to = literal(m[1]);
    if (to === null) { unknown = true; continue; }
    // A relative directory may start from any one named before it.
    for (const from of path.isAbsolute(to) ? [cwd] : [...dirs]) {
      const dir = path.resolve(from, to);
      if (!dirs.includes(dir) && isDirectory(dir)) dirs.push(dir);
    }
  }
  return { dirs, unknown };
}

const isDirectory = (dir: string) => { try { return fs.statSync(dir).isDirectory(); } catch { return false; } };

function topLevel(dir: string): string | null {
  try {
    return execFileSync("git", ["rev-parse", "--show-toplevel"], { cwd: dir, encoding: "utf-8", stdio: ["ignore", "pipe", "ignore"], timeout: 2000 }).trim() || null;
  } catch {
    return null;
  }
}

/** What to scan before `command` runs, because it may commit it. */
export function commitPlan(command: string, cwd: string): CommitPlan {
  const plain = plainPlan(command, cwd);
  if (plain) return plain;
  // Commas and brackets too: run(["git", "commit"]) in a script on the command line.
  const bare = command.replace(/\\\n/g, " ").replace(/["'\\]/g, "").replace(/[,[\]]/g, " ");
  if (!couldCommit(command, bare, cwd)) return { steps: [], staged: [], unknownDir: false, wide: false };
  const { dirs, unknown } = namedDirs(command, cwd);
  const roots = [...new Set(dirs.map(topLevel).filter((d): d is string => d !== null))];
  const added = addedPaths(command, bare, cwd, dirs);
  // Ignored files too when something is added by force.
  const force = /(?<![\w-])(?:add|stage)\b[^;&|\n]*\s-(?:[A-Za-z]*f|-f)/.test(bare);
  return {
    steps: [
      ...roots.map((dir) => ({ dir, gitOpts: [], specs: [WHOLE_TREE], untracked: added === null, force: added === null && force })),
      ...(added ?? []),
    ],
    staged: roots,
    unknownDir: unknown,
    wide: true,
  };
}

const MAYBE_CD = /<<|\|\||\(\)|\b(?:if|case|for|while|until|function)\b/;
/** Verbs that put an untracked file into the index. */
const GIT_ADDS = new Set(["add", "stage", "update-index", "gui", "citool"]);

/**
 * The untracked files `command` could add: what its `git add` calls name when
 * all of them are literal, nothing when it has none, null for any of them.
 */
function addedPaths(command: string, bare: string, cwd: string, dirs: string[]): StageStep[] | null {
  const count = countAdds(command, bare, cwd);
  if (count === null || UNKNOWN_PROGRAM.test(command) && /(?<![\w./-])(?:git|add)(?![\w./-])/.test(bare)) return null;
  const steps: StageStep[] = [];
  let read = 0;
  for (const m of command.matchAll(new RegExp(`${GIT_CALL}(?:add|stage)(?![\\w-])`, "g"))) {
    const from = shellDirAt(command.slice(0, m.index), cwd);
    const where = from === null ? null : gitOptionDir(m[1], from);
    const call = readPlain(`git add ${command.slice(m.index! + m[0].length).split(/[\n;&|)]/, 1)[0]}`);
    const what = call?.length === 1 ? taken("add", call[0].words.slice(2)) : null;
    if (!where || !what || !isDirectory(where.dir)) return null;
    read++;
    if (what === "nothing") continue;
    steps.push({ ...where, ...what });
    // The directory is a guess when a cd before it may not run, or is text for a file.
    if (MAYBE_CD.test(command.slice(0, m.index))) {
      for (const dir of dirs) {
        const other = gitOptionDir(m[1], dir);
        if (other && isDirectory(other.dir) && other.dir !== where.dir) steps.push({ ...other, ...what });
      }
    }
  }
  return read >= count ? steps : null;
}

/** How many calls in `bare` could add untracked files, or null when that cannot be told. */
function countAdds(command: string, bare: string, cwd: string, depth = 0): number | null {
  let count = 0;
  for (const m of bare.matchAll(GIT_WORD)) {
    const [options, verb] = [m[1], m[2]];
    if (/\balias\./i.test(options)) return null;
    if (!verb) { if (/\b(?:xargs|parallel)\b/.test(bare)) return null; continue; }
    if (/[$`*?{<(]/.test(verb)) return null;
    if (GIT_ADDS.has(verb)) count++;
    else if (options && wordsOfCall(command, bare, m).some((word) => GIT_ADDS.has(word))) return null;
    if (GIT_READ_ONLY.has(verb) || GIT_OTHER.has(verb) || GIT_COMMITS.has(verb) || !/^[\w-]+$/.test(verb)) continue;
    const alias = gitAlias(verb, cwd);
    if (!alias) continue;
    if (alias.startsWith("!") || depth > 5) return null;
    const expanded = `git ${alias}`;
    if (countAdds(expanded, expanded.replace(/["'\\]/g, ""), cwd, depth + 1) !== 0) return null;
  }
  return count;
}

// ── Reading the changes ──────────────────────────────────────────────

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
