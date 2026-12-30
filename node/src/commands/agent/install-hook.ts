import { Command } from "commander";
import fs from "fs";
import os from "os";
import path from "path";
import { execFileSync, execSync } from "child_process";
import { fileURLToPath } from 'url';
import { fmt } from "../../utils/formatter.js";
import { isShipped } from "./install-files.js";
import { keepCopy, LeftAlone, note, setQuiet, writeUserFile } from "../../utils/user-file.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export function createInstallHookCommand(): Command {
  return new Command("install-hook")
    .description("Install git hook to scan for secrets")
    .option("--global", "Install globally for all repos (via git config)")
    .option("--push", "Install pre-push hook instead of pre-commit")
    .option("--quiet", "Suppress informational and success output (errors still go to stderr)", false)
    .action(async (opts: { global?: boolean; push?: boolean; quiet: boolean }) => {
      await installHook(opts);
    });
}

async function installHook(opts: { global?: boolean; push?: boolean; quiet: boolean }): Promise<void> {
  setQuiet(opts.quiet === true);
  const hookName = opts.push ? "pre-push" : "pre-commit";
  const templateName = opts.push ? "pre-push-hook.sh" : "pre-commit-hook.sh";

  if (opts.global) {
    await installGlobalHook(hookName, templateName, opts.quiet);
  } else {
    await installLocalHook(hookName, templateName, opts.quiet);
  }
}

function getTemplatePath(templateName: string): string {
  const templatePath = path.join(__dirname, "..", "..", "..", "resources", templateName);
  if (!fs.existsSync(templatePath)) {
    console.error(fmt.error("Hook template not found"));
    console.error(`   Expected at: ${templatePath}`);
    process.exit(1);
  }
  return templatePath;
}

/** Single-quoted for the hook's bash, with forward slashes on Windows (Git Bash reads `C:/…`). */
export function shellQuote(p: string, platform: NodeJS.Platform = process.platform): string {
  // A line of the hook cannot hold a newline; without the path, the hook uses PATH.
  if (p === "" || /[\r\n]/.test(p)) return "";
  const value = platform === "win32" ? p.replace(/\\/g, "/") : p;
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

/**
 * How the hook starts this rafter without PATH. git runs hooks from editors,
 * GUIs and cron with a short PATH, and dist/index.js starts through
 * `#!/usr/bin/env node`, so node's path is stored too. The node found on PATH is
 * kept as a second choice: Homebrew's `bin/node` survives an upgrade that
 * removes the versioned directory process.execPath points into.
 */
function storedPaths(): { runtime: string; runtime2: string; entry: string } {
  const names = process.platform === "win32" ? ["node.exe"] : ["node"];
  const onPath = (process.env.PATH ?? "").split(path.delimiter)
    .filter((dir) => path.isAbsolute(dir))
    .flatMap((dir) => names.map((name) => path.join(dir, name)))
    .find((file) => {
      try { fs.accessSync(file, fs.constants.X_OK); return fs.statSync(file).isFile(); } catch { return false; }
    }) ?? "";
  return {
    runtime: process.execPath,
    runtime2: onPath === process.execPath ? "" : onPath,
    entry: path.join(__dirname, "..", "..", "index.js"),
  };
}

/**
 * The stored paths the installed hook will refuse to run, and why. A hook runs a
 * stored file only when you or root own it and nobody else can change it
 * (trusted() in the hook templates), so it needs one usable runtime and the
 * entry. A missing file is left to the hook, which reports it when it runs.
 */
export function untrustedStoredPaths(
  paths: { runtime: string; runtime2: string; entry: string },
  platform: NodeJS.Platform = process.platform,
  uid: number | undefined = process.getuid?.(),
): { file: string; reason: string }[] {
  if (platform === "win32" || uid === undefined) return [];
  const owned = (s: fs.Stats) => s.uid === 0 || s.uid === uid;
  const why = (file: string): string | null => {
    try {
      const link = fs.lstatSync(file);
      const target = fs.statSync(file);
      if (!owned(link) || !owned(target)) return "it is not yours or root's";
      return target.mode & 0o002 ? "others can change it" : null;
    } catch {
      return null;
    }
  };
  const runtimes = [paths.runtime, paths.runtime2].filter(Boolean).map((file) => ({ file, reason: why(file) }));
  const refused = runtimes.every((r) => r.reason) ? runtimes : [];
  const entry = paths.entry ? why(paths.entry) : null;
  return [...refused, ...(entry ? [{ file: paths.entry, reason: entry }] : [])]
    .filter((r): r is { file: string; reason: string } => r.reason !== null);
}

/** Say now, not at the first unscanned commit, when the hook will not run the stored rafter. */
function warnIfRuntimeUntrusted(hookName: string, paths: { runtime: string; runtime2: string; entry: string }): void {
  for (const { file, reason } of untrustedStoredPaths(paths)) {
    console.error(fmt.warning(
      `When rafter is not on PATH, the ${hookName} hook will not run ${file}, because ${reason}, and lets the change through unscanned`,
    ));
    console.error(reason === "others can change it" ? `   Fix: chmod o-w ${shellQuote(file)}` : "   Fix: install rafter with a Node that you or root own");
  }
}

const STORED_PATH = /^(RAFTER_RUNTIME|RAFTER_RUNTIME_2|RAFTER_ENTRY)=.*$/gm;

export function renderHook(
  template: string,
  paths: { runtime: string; runtime2: string; entry: string },
  platform: NodeJS.Platform = process.platform,
): string {
  const values: Record<string, string> = {
    RAFTER_RUNTIME: paths.runtime, RAFTER_RUNTIME_2: paths.runtime2, RAFTER_ENTRY: paths.entry,
  };
  return template.replace(STORED_PATH, (_line, name: string) => `${name}=${shellQuote(values[name], platform)}`);
}

/** Is this one of our hooks with nothing changed but the stored paths? */
function isUnmodifiedHook(existing: string, template: string, templateName: string): boolean {
  const blank = existing.replace(/\r\n/g, "\n").replace(STORED_PATH, "$1=");
  return blank === template || isShipped(templateName, Buffer.from(blank, "utf-8"));
}

/** Where git looks for this repository's hooks by default; linked worktrees share the main one. */
function defaultHooksDir(): string {
  return path.resolve(execFileSync("git", ["rev-parse", "--git-common-dir"], { encoding: "utf-8" }).trim(), "hooks");
}

/** core.hooksPath (husky sets it, and `install-hook --global`) makes git ignore .git/hooks. */
function warnIfHooksPathElsewhere(hooksDir: string, hookName: string): void {
  let active: string;
  try {
    active = path.resolve(execFileSync("git", ["rev-parse", "--git-path", "hooks"], { encoding: "utf-8" }).trim());
  } catch {
    return;
  }
  const real = (p: string) => { try { return fs.realpathSync(p); } catch { return p; } };
  if (real(active) === real(hooksDir)) return;
  if (real(active) === real(path.join(os.homedir(), ".rafter", "git-hooks")) && fs.existsSync(path.join(active, hookName))) return;
  const husky = active.split(path.sep).includes(".husky");
  // Runs the hook just installed, so it works without rafter on PATH, and does
  // nothing for people who share the file but have not installed the hook.
  const command = `h="$(git rev-parse --git-common-dir)/hooks/${hookName}"; [ ! -x "$h" ] || "$h" "$@"`;
  console.error(fmt.warning(`git runs this repository's hooks from ${active} (core.hooksPath), so this hook will not run`));
  console.error(`   Add this line to ${husky ? `.husky/${hookName}` : path.join(active, hookName)}: ${command}`);
}

/**
 * Put rafter's hook at `hookPath`. False when a rafter hook was there: one
 * nobody edited is brought up to date, an edited one is kept and said.
 */
function placeHook(
  hookPath: string,
  hookName: string,
  templateName: string,
  paths: { runtime: string; runtime2: string; entry: string },
  quiet: boolean,
): boolean {
  const template = fs.readFileSync(getTemplatePath(templateName), "utf-8");
  const hookContent = renderHook(template, paths);
  const write = () => {
    writeUserFile(hookPath, hookContent);
    fs.chmodSync(hookPath, 0o755);
  };

  if (!fs.existsSync(hookPath)) {
    write();
    return true;
  }

  const existing = fs.readFileSync(hookPath, "utf-8");
  const marker = hookName === "pre-push" ? "Rafter Security Pre-Push Hook" : "Rafter Security Pre-Commit Hook";
  if (!existing.includes(marker)) {
    const backupPath = `${hookPath}.backup-${Date.now()}`;
    fs.renameSync(hookPath, backupPath);
    if (!quiet) {
      console.log(fmt.info(`Backed up existing hook to: ${path.basename(backupPath)}`));
    }
    try {
      write();
    } catch (e) {
      fs.renameSync(backupPath, hookPath);
      throw e;
    }
    return true;
  }

  const unmodified = isUnmodifiedHook(existing, template, templateName);
  if (unmodified && existing !== hookContent) {
    // The stored paths may have been set by hand, so they are not lost.
    const stored = (text: string) => (text.replace(/\r\n/g, "\n").match(STORED_PATH) ?? []).filter((l) => !l.endsWith("=")).join("\n");
    const backup = stored(existing) && stored(existing) !== stored(hookContent) ? `${hookPath}.backup-${Date.now()}` : "";
    if (backup) fs.copyFileSync(hookPath, backup);
    write();
    if (!quiet) {
      console.log(fmt.success(`Updated Rafter ${hookName} hook`));
      if (backup) console.log(`   Its stored paths changed. The previous hook is saved as ${path.basename(backup)}`);
    }
  } else if (!quiet) {
    console.log(fmt.success(`Rafter ${hookName} hook already installed`));
    if (!unmodified) {
      console.log(`   It was changed by hand, so it was not updated. For the current version, delete ${hookPath} and run this again.`);
    }
  }
  return false;
}

/**
 * Install hook for current repository
 */
async function installLocalHook(hookName: string, templateName: string, quiet: boolean): Promise<void> {
  let hooksDir: string;
  try {
    execSync("git rev-parse --git-dir", { stdio: "pipe" });
    hooksDir = defaultHooksDir();
  } catch (e) {
    console.error(fmt.error("Not in a git repository"));
    console.error("   Run this command from inside a git repository");
    process.exit(1);
  }

  const hookPath = path.join(hooksDir, hookName);

  if (!fs.existsSync(hooksDir)) {
    fs.mkdirSync(hooksDir, { recursive: true });
  }

  const paths = storedPaths();
  const placed = placeHook(hookPath, hookName, templateName, paths, quiet);
  warnIfHooksPathElsewhere(hooksDir, hookName);
  warnIfRuntimeUntrusted(hookName, paths);

  if (!placed || quiet) {
    return;
  }

  console.log(fmt.success(`Installed Rafter ${hookName} hook`));
  console.log(`  Location: ${hookPath}`);
  console.log();
  if (hookName === "pre-push") {
    console.log("The hook will:");
    console.log("  - Scan commits being pushed for secrets");
    console.log("  - Block pushes if secrets are detected");
    console.log("  - Can be bypassed with: git push --no-verify (not recommended)");
  } else {
    console.log("The hook will:");
    console.log("  - Scan staged files for secrets before each commit");
    console.log("  - Block commits if secrets are detected");
    console.log("  - Can be bypassed with: git commit --no-verify (not recommended)");
  }
  console.log();
}

/** Before writing a global git setting: copy the file, and say the old value if there is one. */
function keepGitSetting(name: string, value: string): void {
  let old: string | null = null;
  try {
    old = execFileSync("git", ["config", "--global", "--get", name], { stdio: "pipe", encoding: "utf-8" }).trim();
  } catch {
    // not set
  }
  if (old === value) return;
  // The file `git config --global` writes to.
  const named = process.env.GIT_CONFIG_GLOBAL;
  let config = named || path.join(os.homedir(), ".gitconfig");
  const xdg = path.join(process.env.XDG_CONFIG_HOME || path.join(os.homedir(), ".config"), "git", "config");
  if (!named && !fs.existsSync(config) && fs.existsSync(xdg)) config = xdg;
  if (fs.existsSync(config)) {
    if (!(fs.statSync(config).mode & 0o222)) throw new LeftAlone(`Left ${config} unchanged: it is read-only.`, "EACCES");
    const saved = keepCopy(config, fs.readFileSync(config));
    if (old === null) note(`Changing ${config}; the previous copy is ${saved}`);
  }
  if (old !== null) note(`git's global ${name} was ${old}. To go back: git config --global ${name} '${old.replace(/'/g, "'\\''")}'`);
}

/**
 * Install hook globally for all repositories
 */
async function installGlobalHook(hookName: string, templateName: string, quiet: boolean): Promise<void> {
  const homeDir = os.homedir();
  if (!homeDir) {
    console.error(fmt.error("Could not determine home directory"));
    process.exit(1);
  }

  const globalHooksDir = path.join(homeDir, ".rafter", "git-hooks");
  const hookPath = path.join(globalHooksDir, hookName);

  keepGitSetting("core.hooksPath", globalHooksDir); // first: it may refuse
  if (!fs.existsSync(globalHooksDir)) {
    fs.mkdirSync(globalHooksDir, { recursive: true });
  }

  const paths = storedPaths();
  const placed = placeHook(hookPath, hookName, templateName, paths, quiet);
  warnIfRuntimeUntrusted(hookName, paths);

  try {
    execFileSync("git", ["config", "--global", "core.hooksPath", globalHooksDir], { stdio: "pipe" });
    if (quiet) {
      return;
    }
    if (!placed) {
      console.log(`  Git config: core.hooksPath = ${globalHooksDir}`);
      return;
    }
    console.log(fmt.success(`Installed Rafter ${hookName} hook globally`));
    console.log(`  Location: ${hookPath}`);
    console.log(`  Git config: core.hooksPath = ${globalHooksDir}`);
    console.log();
    console.log("The hook will apply to ALL git repositories on this machine.");
    console.log();
    console.log("To disable globally:");
    console.log(`  git config --global --unset core.hooksPath`);
    console.log();
    console.log("To install per-repository instead:");
    console.log(`  cd <repo> && rafter agent install-hook${hookName === "pre-push" ? " --push" : ""}`);
    console.log();
  } catch (e) {
    console.error(fmt.error("Failed to configure global git hooks"));
    console.error("   You may need to manually set: git config --global core.hooksPath ~/.rafter/git-hooks");
    process.exit(1);
  }
}
