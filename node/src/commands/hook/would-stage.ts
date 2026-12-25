/**
 * What a shell command may commit, for the PreToolUse hook.
 *
 * The hook runs before the command, so the index does not hold yet what the
 * command stages itself (sable-k770). One rule: a command that could commit has
 * every change to a tracked file scanned, besides what is staged, and untracked
 * files as far as something in the command could add them: none, the paths its
 * literal `git add` calls name, or all of them when a variable, an alias, xargs
 * or anything else unread could be a `git add`. The scan narrows further only
 * for a plain command, and plain is small on purpose (readPlain, plainPlan): what
 * the reader does not know makes the scan wider, never narrower.
 *
 * This stops an agent that commits a key by accident. One that tries to hide a
 * key can always win against a check that reads command text; the git hook is the
 * real gate.
 *
 * The git pre-commit hook covers what is accepted here: what the command writes
 * to a file itself is not on disk yet, a script or make target that runs `git add`
 * inside is not seen, and neither is what comes from a patch or another commit.
 *
 * Twin of python/rafter_cli/commands/hook_would_stage.py.
 */
import { execFileSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";
import { gitDiffMaxBuffer, DIFF_PREFIXES } from "../../utils/git-diff.js";
import { TimeBudget } from "../../utils/time-budget.js";
import { GIT_CALL, gitOptionDir, physicalDir, shellDirAt } from "./pretool.js";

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
  /** The command could commit, so its own text may become a commit message. */
  commits: boolean;
}

// ── Reading a plain command ──────────────────────────────────────────

/** Safe characters and simple quoted strings. Not `~`, which only the shell expands. */
const WORD = /(?:[A-Za-z0-9_.\/@%+=:,-]+|'[^'\r]*'|"[^"$`\\\r]*")+/y;
/** The one way to write a message as a heredoc. */
const HEREDOC_MESSAGE = /"\$\(cat <<'(\w+)'(?=\n)/y;
const NEXT = /[ \t]*(&&|;|\n|$)[ \t\n]*|[ \t]+/y;

interface Segment {
  words: string[];
  /** The operator after it, "" at the end. */
  after: string;
}

/**
 * The commands of a list joined by `&&`, `;` or line ends, made of plain words.
 * Null for anything else, and at the first character it does not know.
 */
function readPlain(command: string): Segment[] | null {
  const s = command.trim();
  const segments: Segment[] = [];
  let words: string[] = [];
  let at = 0;
  const match = (pattern: RegExp) => {
    pattern.lastIndex = at;
    const m = pattern.exec(s);
    if (m) at = pattern.lastIndex;
    return m;
  };
  while (at < s.length) {
    const word = match(WORD);
    if (word) words.push(word[0].replace(/'([^']*)'|"([^"]*)"/g, (_all, a, b) => a ?? b));
    else {
      const heredoc = match(HEREDOC_MESSAGE);
      if (!heredoc) return null;
      // The shell ends it at the first line that is the delimiter.
      const end = `\n${heredoc[1]}\n`;
      const close = s.indexOf(end, at);
      if (close === -1 || !s.startsWith(')"', close + end.length)) return null;
      words.push(s.slice(at + 1, close));
      at = close + end.length + 2;
    }
    const next = match(NEXT);
    if (!next) return null;
    if (next[1] === undefined) continue;
    segments.push({ words, after: next[1] });
    words = [];
  }
  return words.length === 0 ? segments : null;
}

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

/** The options read, with how many words each takes after it. Any other makes a command not plain. */
const OPTIONS: Record<string, Record<string, number>> = {
  add: { "-A": 0, "--all": 0, "-u": 0, "--update": 0, "-f": 0, "--force": 0, "-v": 0, "--verbose": 0 },
  commit: {
    "-m": 1, "--message": 1, "-am": 1, "-qm": 1, "-qam": 1, "-aqm": 1, "-F": 1, "--file": 1, "--author": 1,
    "-a": 0, "--all": 0, "-q": 0, "--quiet": 0, "-s": 0, "--signoff": 0, "-v": 0, "--verbose": 0, "-n": 0, "--no-verify": 0,
    "--amend": 0, "--no-edit": 0, "--allow-empty": 0,
  },
  status: { "-s": 0, "--short": 0, "-b": 0, "--branch": 0, "-sb": 0, "--porcelain": 0 },
  diff: { "--cached": 0, "--staged": 0, "--stat": 0, "--name-only": 0, "--name-status": 0 },
  log: { "--oneline": 0, "--stat": 0, "-n": 1, "-1": 0, "-2": 0, "-3": 0, "-5": 0, "-10": 0 },
};
const WHOLE_TREE = ":/";

type Taken = Pick<StageStep, "specs" | "untracked" | "force">;

/** What a plain git call takes from the working tree, or null when an option is not known. */
function taken(verb: string, args: string[]): Taken | "nothing" | null {
  const known = OPTIONS[verb];
  if (!known) return null;
  const used = new Set<string>();
  const specs: string[] = [];
  let options = true;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (options && arg === "--") options = false;
    else if (!arg.startsWith("-")) specs.push(arg);
    else {
      const name = arg.startsWith("--") ? arg.split("=", 1)[0] : arg;
      const takes = options && Object.keys(known).includes(name) ? known[name] : undefined;
      if (takes === undefined || (arg !== name && takes === 0)) return null;
      if (takes === 1 && arg === name && ++i === args.length) return null;
      used.add(name);
    }
  }
  if (verb !== "add" && verb !== "commit") return "nothing";
  const has = (...names: string[]) => names.some((n) => used.has(n));
  const update = has("-u", "--update");
  if (specs.length === 0) {
    if (!update && !has("-A", "-a", "--all", "-am", "-qam", "-aqm")) return "nothing";
    specs.push(WHOLE_TREE);
  }
  return { specs, untracked: verb === "add" && !update, force: verb === "add" && has("-f", "--force") };
}

/** The plan of a plain command, or null when it is not plain enough to narrow the scan. */
function plainPlan(command: string, cwd: string): CommitPlan | null {
  const segments = readPlain(command);
  if (!segments || process.env.CDPATH) return null;
  let dir = cwd;
  if (segments[0]?.words[0] === "cd") {
    const { words, after } = segments.shift()!;
    if (words.length !== 2 || after !== "&&" || !/^(?:\.\.?)?\/|^\.\.?$/.test(words[1])) return null;
    dir = path.resolve(cwd, words[1]);
    if (!isDirectory(dir)) return null;
  }
  const steps: StageStep[] = [];
  let upToCommit = 0;
  for (const { words: [program, verb, ...args] } of segments) {
    const what = program === "git" && verb ? taken(verb, args) : null;
    if (!what) return null;
    if (what !== "nothing") steps.push({ dir, gitOpts: [], ...what });
    if (verb === "commit") upToCommit = steps.length;
  }
  const commits = segments.some(({ words }) => words[1] === "commit");
  return { steps: steps.slice(0, upToCommit), staged: commits ? [dir] : [], unknownDir: false, wide: false, commits };
}

// ── The wide scan ────────────────────────────────────────────────────

const GIT_WORD = /(?:^|[^\w./@:-]|\s-O)(?:[\w.~/-]+\/)?git(?![\w.:@=/-])((?:\s+-[cC]\s+\S+|\s+--?[\w-]+(?:=\S+)?)*)\s*([^\s;|&)]*)/g;

/** An alias the command sets itself: git does not know it yet. */
const ALIAS_SET = /\balias\./i;
const SUBMODULE_COMMANDS = /\bsubmodule\b.*\bforeach\b/s;
/**
 * A program whose name only the shell knows. Only horizontal space follows a separator:
 * a newline is a separator itself, so a run of newlines is not rescanned from each one.
 */
export const UNKNOWN_PROGRAM = /(?:^|[\n;&|({!`][^\S\n]*|\b(?:then|do|else|sudo|env|exec|command|xargs)\s+)(?:["']?\$[\w{(]|`|eval\b)/;

/**
 * Every word of a git call. An option's value can hold spaces, as in
 * `git -c user.name="A B" commit`, so the word after the options need not be the verb.
 * Where a value holds a separator, that is every word up to the end of the command.
 */
function wordsOfCall(command: string, bare: string, call: RegExpMatchArray): string[] {
  const rest = bare.slice(call.index! + 1);
  return (SEPARATOR_IN_VALUE.test(command) ? rest : rest.split(/[\n;&|]/, 1)[0]).split(/[\s()`;&|]+/);
}
/** Each run stops at the first character that decides the match, so no run is rescanned from each of its positions. */
export const SEPARATOR_IN_VALUE = /\s-[cC]\s+(?:[^\s"'`$]*["'][^"'\n;&|]*[\n;&|]|(?:[^\s"'`$]*["'])?(?:[^\s"'`$]|\$(?!\())*(?:\$\(|`))/;

/** Could anything in `command` commit? `bare` is the command without its quotes. */
function couldCommit(command: string, bare: string, cwd: string, depth = 0): boolean {
  if (ALIAS_SET.test(bare)) return true;
  for (const m of bare.matchAll(GIT_WORD)) {
    const [options, verb] = [m[1], m[2]];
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
    if (to === null || (process.env.CDPATH && !/^(?:\.\.?)?\/|^\.\.?$/.test(to))) { unknown = true; continue; }
    // A relative directory may start from any one named before it.
    for (const from of path.isAbsolute(to) ? [cwd] : [...dirs]) {
      const dir = m[0].includes("git") ? physicalDir(from, to) : path.resolve(from, to);
      if (!dirs.includes(dir) && isDirectory(dir)) dirs.push(dir);
    }
  }
  return { dirs, unknown };
}

/** A directory the shell can change to. */
function isDirectory(dir: string): boolean {
  try {
    fs.accessSync(dir, fs.constants.X_OK);
    return fs.statSync(dir).isDirectory();
  } catch {
    return false;
  }
}

/** The submodules of `root`, which `git submodule foreach` runs its command in. Null when git cannot say. */
function submodules(root: string): string[] | null {
  try {
    const out = execFileSync("git", ["submodule", "--quiet", "foreach", "--recursive", "pwd"], { cwd: root, encoding: "utf-8", stdio: ["ignore", "pipe", "ignore"], timeout: 2000 });
    return out.split("\n").filter(Boolean);
  } catch {
    return null;
  }
}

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
  const onlyEcho = readPlain(command)?.every(({ words }) => words[0] === "echo");
  if (onlyEcho || !couldCommit(command, bare, cwd)) return { steps: [], staged: [], unknownDir: false, wide: false, commits: false };
  const named = namedDirs(command, cwd);
  const dirs = named.dirs;
  let unknown = named.unknown;
  const roots = [...new Set(dirs.map(topLevel).filter((d): d is string => d !== null))];
  if (SUBMODULE_COMMANDS.test(bare)) {
    for (const root of [...roots]) {
      const inside = submodules(root);
      if (inside) roots.push(...inside.filter((d) => !roots.includes(d)));
      else unknown = true;
    }
  }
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
    commits: true,
  };
}

const MAYBE_CD = /<<|\|\||\(\)|\b(?:if|case|for|while|until|function|pushd|popd)\b|\bcd\b[^\n;&|]*\|/;
/** Whether a cd in `before` may not have run, or is text for a file. */
function maybeCd(before: string): boolean {
  const chained = before.search(/&&\s*cd\b/);
  return MAYBE_CD.test(before) || (chained !== -1 && /[;\n]/.test(before.slice(chained + 2).trimStart()));
}
/** Verbs that put an untracked file into the index. */
const GIT_ADDS = new Set(["add", "stage", "update-index", "gui", "citool"]);

/**
 * The untracked files `command` could add: what its `git add` calls name when
 * all of them are literal, nothing when it has none, null for any of them.
 */
function addedPaths(command: string, bare: string, cwd: string, dirs: string[]): StageStep[] | null {
  const count = countAdds(command, bare, cwd);
  // A file moved or copied first is still under its old name.
  if (count === null || /(?<![\w./-])(?:mv|cp)\s/.test(bare) || UNKNOWN_PROGRAM.test(command) && /(?<![\w./-])(?:git|add)(?![\w./-])/.test(bare)) return null;
  const steps: StageStep[] = [];
  let read = 0;
  for (const m of command.matchAll(new RegExp(`${GIT_CALL}(?:add|stage)(?![\\w-])`, "g"))) {
    const from = shellDirAt(command.slice(0, m.index), cwd);
    const where = from === null ? null : gitOptionDir(m[1], from);
    const rest = command.slice(m.index! + m[0].length).split("\n", 1)[0].replace(/[ \t]\d?>(?:&\d|[ \t]*\/dev\/null)(?=[ \t;&|)]|$)/g, "");
    const call = readPlain(`git add ${rest.split(/[;&|)]/, 1)[0]}`);
    const what = call?.length === 1 ? taken("add", call[0].words.slice(2)) : null;
    if (!where || !what || !isDirectory(where.dir)) return null;
    read++;
    if (what === "nothing") continue;
    steps.push({ ...where, ...what });
    // Then the directory is a guess.
    if (maybeCd(command.slice(0, m.index! + 1))) {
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
  if (ALIAS_SET.test(bare) || SUBMODULE_COMMANDS.test(bare)) return null;
  let count = 0;
  for (const m of bare.matchAll(GIT_WORD)) {
    const [options, verb] = [m[1], m[2]];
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
    return git(["-c", "core.quotePath=false", "-c", "diff.autoRefreshIndex=false", "diff", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--text", ...DIFF_PREFIXES, "--diff-filter=ACMRT", "--", ...step.specs], step.dir, { env });
  } catch (error: any) {
    // git add refuses the same names, and then stages nothing.
    if (/pathspec|outside repository/i.test(String(error?.stderr ?? ""))) return "";
    throw error;
  } finally {
    if (tmp) fs.rmSync(tmp, { recursive: true, force: true });
  }
}
