import { Command } from "commander";
import { CommandInterceptor, CommandEvaluation } from "../../core/command-interceptor.js";
import { RegexScanner, ScanResult } from "../../scanners/regex-scanner.js";
import { AuditLogger } from "../../core/audit-logger.js";
import os from "node:os";
import { modifiesRafterSecurityConfig, SCAN_LIMIT_RULE } from "../../core/risk-rules.js";
import { ConfigManager } from "../../core/config-manager.js";
import { getRafterDir } from "../../core/config-defaults.js";
import { applySuppressions, Suppression } from "../../core/custom-patterns.js";
import { resolveHookControl, HookControl } from "../../core/hook-control.js";
import { collectSuppressions, applyExcludePaths } from "../agent/scan.js";
import { shellQuote } from "../agent/exec.js";
import { runHookAutoUpdate } from "../agent/auto-update.js";
import { scanAddedDiffLines } from "../../scanners/git-diff-scan.js";
import { LOG_CONFIG, LOG_PATCH, mergedBinaryLines } from "../../scanners/git-history-scan.js";
import { commitMessageLines, messageArgs, tagMessageLines } from "../../scanners/git-range-scan.js";
import { AddedDiffLine, parseUnifiedDiffAddedLines, gitDiffMaxBuffer, DIFF_PREFIXES } from "../../utils/git-diff.js";
import { atMost, TimeBudget, TimeUp } from "../../utils/time-budget.js";
import { commitPlan, stageStepPatch } from "./would-stage.js";
import type { ScanIgnoreRule } from "../../core/config-schema.js";
import { execFileSync, ExecSyncOptionsWithStringEncoding } from "child_process";
import fs from "fs";
import path from "path";
import { countHook } from "../../core/usage-counters.js";

/**
 * Subset of `cfg.agent.scan` the hook consumes. The hook is patterns-only by
 * design (no betterleaks subprocess — it runs on every tool call and must stay
 * fast), so betterleaks version skew can never affect it. It still honors the
 * same `.rafter.yml` policy the CLI does — custom patterns, `exclude_paths`,
 * and `ignore` suppressions — so the hook and `rafter secrets` agree (sable-55u).
 */
type HookScanCfg = {
  customPatterns?: Array<{ name: string; regex: string; severity: string }>;
  excludePaths?: string[];
  ignore?: ScanIgnoreRule[];
};

/**
 * Load the policy-merged scan config + suppression list the same way scan.ts
 * does, so hook decisions match `rafter secrets`. Policy discovery and
 * `.rafterignore` loading key off `process.cwd()`; `cwd` lets tests point the
 * lookup at a temp repo without a process-wide chdir leaking across tests.
 */
function loadScanConfig(cwd: string = process.cwd()): {
  scanCfg: HookScanCfg | undefined;
  suppressions: Suppression[];
} {
  const prev = process.cwd();
  const restore = path.resolve(cwd) !== path.resolve(prev);
  if (restore) {
    try { process.chdir(cwd); } catch { /* ignore — fall back to current cwd */ }
  }
  try {
    const cfg = new ConfigManager().loadWithPolicy();
    const scanCfg = cfg.agent?.scan as HookScanCfg | undefined;
    return { scanCfg, suppressions: collectSuppressions(scanCfg?.ignore) };
  } finally {
    if (restore) {
      try { process.chdir(prev); } catch { /* ignore */ }
    }
  }
}

type HookFormat = "claude" | "cursor" | "gemini" | "windsurf";

interface HookInput {
  session_id?: string;
  tool_name: string;
  tool_input: Record<string, any>;
  /** The agent's working directory, when the platform sends one. */
  cwd?: unknown;
}

interface HookDecision {
  // "allow" = rafter has no objection; written as a no-decision (see writeDecision).
  decision: "allow" | "deny";
  reason?: string;
  /** A deny for an approval-tier command, which a person may still approve. */
  approval?: boolean;
  /** Write an approval deny as Claude Code's "ask" (see claudeCanAsk). */
  ask?: boolean;
  /** For the local usage counters only; never written to the platform. */
  tool?: "shell" | "write" | "other";
  risk?: string;
  error?: boolean;
}

const RISK_LABELS: Record<string, string> = {
  critical: "CRITICAL", high: "HIGH", medium: "MEDIUM", low: "LOW",
};

const RISK_DESCRIPTIONS: Record<string, string> = {
  critical: "irreversible system damage",
  high: "significant system changes",
  medium: "moderate risk operation",
  low: "minimal risk",
};

function formatBlockedMessage(command: string, evaluation: CommandEvaluation): string {
  const cmdDisplay = command.length > 60 ? command.slice(0, 60) + "..." : command;
  // rf-vnxs: say what actually happened. "irreversible system damage" is the
  // wrong sentence for a config write, and a wrong reason teaches the agent to
  // hunt for a way around a rule whose shape it was never told.
  if (modifiesRafterSecurityConfig(command)) {
    return (
      `\u2717 Rafter blocked: ${cmdDisplay}\n` +
      `  Rule: rafter security configuration is protected (rf-vnxs)\n` +
      `  Risk: CRITICAL\u2014this command reconfigures or removes rafter's own\n` +
      `        guardrail. The gate cannot approve its own disarming. A person\n` +
      `        must make this change outside an agent session.`
    );
  }
  const rule = evaluation.matchedPattern ?? evaluation.reason ?? "policy violation";
  const label = RISK_LABELS[evaluation.riskLevel] ?? evaluation.riskLevel.toUpperCase();
  const desc = RISK_DESCRIPTIONS[evaluation.riskLevel] ?? "";
  return `\u2717 Rafter blocked: ${cmdDisplay}\n  Rule: ${rule}\n  Risk: ${label}\u2014${desc}`;
}

export function formatApprovalMessage(command: string, evaluation: CommandEvaluation): string {
  const cmdDisplay = command.length > 60 ? command.slice(0, 60) + "..." : command;
  const rule = evaluation.matchedPattern ?? evaluation.reason ?? "policy match";
  const label = RISK_LABELS[evaluation.riskLevel] ?? evaluation.riskLevel.toUpperCase();
  const desc = RISK_DESCRIPTIONS[evaluation.riskLevel] ?? "";
  // The command is echoed into a suggested shell invocation, so it must be
  // quoted as data, not interpolated raw \u2014 a raw double-quoted echo lets a
  // command containing `"`, `$`, or a backtick break out of the quoting or
  // get shell-expanded when pasted (rf issue #231 item 5).
  return `\u26a0 Rafter: approval required\n  Command: ${cmdDisplay}\n  Rule: ${rule}\n  Risk: ${label}\u2014${desc}\n\nTo approve: a person must run \`rafter agent exec ${shellQuote(command)}\` at an\n            interactive terminal and confirm. There is no flag that\n            skips the prompt.`;
}

export function createHookPretoolCommand(): Command {
  return new Command("pretool")
    .description("PreToolUse hook handler (reads stdin, writes JSON decision to stdout)")
    // Tolerate extra flags/args the host harness appends to the hook command
    // (e.g. Claude Code adds `--hook-json <data>`). Hook input comes from stdin,
    // so anything else is unused — discard it instead of erroring out.
    .allowUnknownOption()
    .allowExcessArguments()
    .option("--format <format>", "Output format: claude (default, also Codex/Continue), cursor, gemini, windsurf", "claude")
    .action(async (opts) => {
      scanBudget = new TimeBudget(Date.now() - process.uptime() * 1000 + SCAN_BUDGET_MS);
      const format = (opts.format || "claude") as HookFormat;
      let decision: HookDecision;
      try {
        const input = await readStdin();
        // The scans keep their own time and report what they had found. This limit
        // holds for everything else, such as rating a very long command.
        const left = Math.max(500, SCAN_BUDGET_MS + 300 - process.uptime() * 1000);
        decision = atMost(left, () => decidePretool(input, format)) ?? outOfTime(input, format);
      } catch (e) {
        decision = denyOnError(e);
      }
      countHook(decision.tool, decision.error ? "error" : decision.decision, decision.risk);
      writeDecision(decision, format);
      // Once a day after an upgrade: bring installed skill and rule files up to this version.
      runHookAutoUpdate();
    });
}

/**
 * Decide one PreToolUse call from its raw stdin text. Input that is not a JSON
 * object is allowed (nothing to evaluate). Any exception thrown while
 * evaluating fails CLOSED: an unexpected error is not evidence the call is
 * safe. Conditions the loaders already handle (a malformed .rafter.yml warns
 * and falls back to defaults) never throw, so they do not reach this.
 */
function outOfTime(input: string, format: HookFormat): HookDecision {
  let ask = false;
  try { ask = claudeCanAsk(JSON.parse(input), format); } catch { /* deny */ }
  return {
    decision: "deny",
    approval: true,
    ask,
    reason: `Rafter: not fully checked. This call is too large to check in the ${SCAN_BUDGET_MS / 1000} seconds the hook has. ` +
      "Split it into smaller calls.",
  };
}

export function decidePretool(input: string, format: HookFormat): HookDecision {
  let raw: Record<string, any>;
  try {
    raw = JSON.parse(input);
  } catch {
    return { decision: "allow" };
  }
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return { decision: "allow" };
  }
  try {
    const decision = evaluateToolCall(normalizeInput(raw, format));
    if (decision.approval && claudeCanAsk(raw, format)) decision.ask = true;
    return decision;
  } catch (e) {
    return denyOnError(e);
  }
}

/**
 * Whether an approval-tier command can be put to the person as Claude Code's
 * `permissionDecision: "ask"` rather than denied (sable-g73z). Claude Code
 * shows "ask" as its own permission prompt, and in a `-p` run with no one to
 * answer it denies the call and hands Claude the reason, so headless runs stay
 * denied. Codex and Continue share this output format and may not know "ask",
 * so it needs both signals Claude Code documents for hooks: the
 * CLAUDE_PROJECT_DIR it exports and the `permission_mode` field in the input.
 */
function claudeCanAsk(raw: Record<string, any>, format: HookFormat): boolean {
  return format === "claude" && typeof raw.permission_mode === "string" && !!process.env.CLAUDE_PROJECT_DIR;
}

function denyOnError(e: unknown): HookDecision {
  const type = e instanceof Error ? e.constructor.name : typeof e;
  const msg = e instanceof Error ? e.message : String(e);
  const reason = `rafter hook error: ${type}: ${msg}; denying to be safe`;
  console.error(reason);
  return { decision: "deny", reason, error: true };
}

/**
 * Normalize platform-specific stdin JSON into a common HookInput shape.
 *
 * Claude/Codex/Continue: { tool_name, tool_input: { command } }
 * Cursor:                { hook_event_name, command, cwd }
 * Gemini:                { tool_name, tool_input: { command } }  (same as Claude)
 * Windsurf:              { agent_action_name, tool_info: { command_line, cwd } }
 */
function normalizeInput(raw: Record<string, any>, format: HookFormat): HookInput {
  if (format === "cursor") {
    // Cursor sends { command, cwd, hook_event_name, ... }
    const command = raw.command || "";
    const eventName = raw.hook_event_name || "";
    // beforeShellExecution → Bash, beforeMCPExecution → tool name from payload
    const toolName = eventName === "beforeShellExecution" ? "Bash"
      : eventName === "beforeReadFile" ? "Read"
      : eventName === "afterFileEdit" ? "Write"
      : raw.tool_name || "unknown";
    return {
      session_id: raw.conversation_id,
      tool_name: toolName,
      tool_input: eventName === "beforeShellExecution" ? { command } : (raw.tool_input || {}),
      cwd: raw.cwd,
    };
  }

  if (format === "windsurf") {
    // Windsurf sends { agent_action_name, tool_info: { command_line, cwd } }
    const toolInfo = raw.tool_info || {};
    const actionName = raw.agent_action_name || "";
    const toolName = actionName.includes("run_command") ? "Bash"
      : actionName.includes("write_code") ? "Write"
      : actionName.includes("read_code") ? "Read"
      : actionName.includes("mcp_tool_use") ? (toolInfo.mcp_tool_name || "unknown")
      : "unknown";
    return {
      session_id: raw.trajectory_id,
      tool_name: toolName,
      tool_input: toolName === "Bash" ? { command: toolInfo.command_line || "" } : toolInfo,
      cwd: toolInfo.cwd,
    };
  }

  // Claude, Codex, Continue, Gemini — all use { tool_name, tool_input }
  return {
    session_id: raw.session_id,
    tool_name: raw.tool_name || "",
    tool_input: raw.tool_input || {},
    cwd: raw.cwd,
  };
}

function evaluateToolCall(payload: HookInput): HookDecision {
  const { tool_name, tool_input, cwd } = payload;

  // Honor the (trusted-source-only) hook off-switch before doing any work.
  // Master switch off → allow everything; otherwise the two concerns are gated
  // independently inside evaluateBash (command policy + git-commit secret scan).
  const tool = SHELL_TOOLS.has(tool_name) ? "shell" : WRITE_TOOLS.has(tool_name) ? "write" : "other";
  const control = resolveHookControl();
  if (!control.hookEnabled) return { decision: "allow", tool };

  if (tool === "shell") {
    return { ...evaluateBash(tool_input?.command || "", control, agentCwd(cwd)), tool };
  }

  if (tool === "write") {
    if (!control.secretScanEnabled) return { decision: "allow", tool };
    return { ...evaluateWrite(normalizeWriteInput(tool_name, tool_input || {})), tool };
  }

  if (tool_name.startsWith(MCP_TOOL_PREFIX)) {
    if (control.commandPolicyEnabled && overridesLimitOverMcp(tool_name, tool_input)) return { ...askForScan(tool_name), tool };
    if (!control.secretScanEnabled) return { decision: "allow", tool };
    return { ...evaluateMcp(tool_name, tool_input || {}), tool };
  }

  return { decision: "allow", tool };
}

/**
 * Shell and file-write tools under each platform's own name, so the same
 * policy applies whatever the tool is called.
 *   Shell: Bash (Claude Code, Codex, Continue), Shell (Cursor preToolUse),
 *          run_shell_command (Gemini CLI).
 *   Write: Write/Edit (Claude Code, Continue, Cursor), MultiEdit (Claude Code,
 *          Continue), write_file/replace (Gemini CLI), apply_patch (Codex).
 */
const SHELL_TOOLS = new Set(["Bash", "Shell", "run_shell_command"]);
const WRITE_TOOLS = new Set(["Write", "Edit", "MultiEdit", "NotebookEdit", "write_file", "replace", "apply_patch"]);

/**
 * Claude Code names MCP tools `mcp__<server>__<tool>` in hook input. Their
 * inputs have no common shape, and many of them carry text off the machine
 * (a file pushed to GitHub, a Slack message), so every string in the input is
 * scanned.
 */
const MCP_TOOL_PREFIX = "mcp__";
const MCP_MAX_DEPTH = 32;

/**
 * Map each write tool's input onto the { file_path, content } shape that
 * evaluateWrite reads: Continue's Write names its path `filepath`; Claude
 * Code's NotebookEdit carries `notebook_path` and `new_source`; MultiEdit
 * and Windsurf's pre_write_code carry `edits[].new_string`; Codex's
 * apply_patch carries the whole patch in `command`, with its target paths
 * in the patch headers (`patch_paths`).
 */
function normalizeWriteInput(toolName: string, input: Record<string, any>): Record<string, any> {
  const out = { ...input };
  if (out.file_path === undefined && typeof input.filepath === "string") out.file_path = input.filepath;
  if (out.file_path === undefined && typeof input.notebook_path === "string") out.file_path = input.notebook_path;
  if (!out.content && typeof input.new_source === "string") out.content = input.new_source;
  if (!out.content && !out.new_string) {
    if (Array.isArray(input.edits)) {
      out.content = input.edits.map((e: any) => (typeof e?.new_string === "string" ? e.new_string : "")).join("\n");
    } else if (toolName === "apply_patch" && typeof input.command === "string") {
      out.content = input.command;
    }
  }
  if (toolName === "apply_patch" && typeof input.command === "string") {
    out.patch_paths = applyPatchPaths(input.command);
  }
  return out;
}

/**
 * Every path an apply_patch names. The patch format carries its targets only
 * in hunk headers, which Codex matches on the trimmed line:
 * `*** Add File: <path>`, `*** Update File: <path>`, `*** Delete File: <path>`
 * and `*** Move to: <path>` (codex-rs/apply-patch, apply_patch.lark).
 */
const APPLY_PATCH_HEADERS = ["*** Add File: ", "*** Update File: ", "*** Delete File: ", "*** Move to: "];

function applyPatchPaths(patch: string): string[] {
  const paths: string[] = [];
  for (const raw of patch.split("\n")) {
    const line = raw.trim();
    const header = APPLY_PATCH_HEADERS.find((h) => line.startsWith(h));
    if (header) paths.push(line.slice(header.length).trim());
  }
  return paths;
}

/** The payload's cwd when it names a directory, else the hook's own. */
function agentCwd(cwd: unknown): string {
  try {
    if (typeof cwd === "string" && path.isAbsolute(cwd) && fs.statSync(cwd).isDirectory()) return cwd;
  } catch { /* fall through */ }
  return process.cwd();
}

function evaluateBash(command: string, control: HookControl, cwd: string = process.cwd()): HookDecision {
  const audit = new AuditLogger();
  let risk = "none";

  // Command-risk interception — gated by commandPolicy. When disabled, skip the
  // block/approval logic but still fall through to the staged-secret scan below
  // (a user may keep secret scanning while silencing command prompts).
  if (control.commandPolicyEnabled) {
    const interceptor = new CommandInterceptor();
    const evaluation = interceptor.evaluate(command);
    risk = evaluation.riskLevel;

    // Blocked — hard deny
    if (!evaluation.allowed && !evaluation.requiresApproval) {
      audit.logCommandIntercepted(command, false, "blocked", evaluation.reason);
      return {
        decision: "deny",
        reason: formatBlockedMessage(command, evaluation),
        risk,
      };
    }

    // Requires approval. Denied, except that Claude Code can put it to the
    // person instead (sable-g73z; see claudeCanAsk).
    if (evaluation.requiresApproval) {
      audit.logCommandIntercepted(command, false, "blocked", evaluation.reason);
      return {
        decision: "deny",
        approval: true,
        reason: formatApprovalMessage(command, evaluation),
        risk,
      };
    }
  }

  // Git commit/push — scan staged files for secrets, and on push also the
  // commits it sends, in each repo the command runs git in. Gated by
  // secretScan so the git-commit secret check survives `commandPolicy` being
  // disabled on its own.
  const scans: Array<[StagedScanResult["kind"], () => StagedScanResult]> = [];
  let unknownDir = false;
  let howToPass = "";
  if (control.secretScanEnabled) {
    const plan = commitPlan(command, cwd);
    // Before the git scans: a finding here is certain, whatever time they need.
    const inText = plan.commits ? scanMessageText(command, cwd) : null;
    if (inText) {
      audit.logCommandIntercepted(command, false, "blocked", inText.auditReason);
      return { decision: "deny", approval: inText.approval, reason: inText.reason, risk };
    }
    unknownDir = plan.unknownDir;
    if (plan.wide) howToPass = HOW_TO_PASS;
    for (const dir of plan.staged) scans.push(["staged", () => scanStagedFiles(dir)]);
    for (const step of plan.steps) {
      scans.push(["toStage", () => scanPatch(step.dir, "toStage", () => stageStepPatch(step, scanBudget), step.gitOpts)]);
    }
    for (const t of gitTargets(command, cwd)) {
      // A push sends commits, so when time runs out it is them it is said of.
      if (t.pushed.length) scans.push(["unpushed", () => scanUnpushedCommits(t.dir, t.pushed, t.gitOpts)]);
      scans.push(["staged", () => scanStagedFiles(t.dir, t.gitOpts)]);
    }
  }
  for (const [kind, scan] of scans) {
    const scanResult = scan();
    const what = GIT_SCAN_KINDS[kind];
    if (scanResult.scanError) {
      audit.logCommandIntercepted(command, false, "blocked", `secret scan could not run: ${scanResult.scanError}`);
      return {
        decision: "deny",
        reason: `Rafter: secret scan of the ${what.subject} could not run (${scanResult.scanError}); ` +
          `${what.verb} blocked rather than allowed unscanned. Run '${what.cli}' to investigate.${howToPass}`,
        risk,
      };
    }
    if (scanResult.secretsFound) {
      // Audit per file so the log records WHICH file + pattern, not a bare count.
      for (const r of scanResult.findings) {
        const rel = path.relative(scanResult.repoRoot, r.file) || path.basename(r.file);
        const names = [...new Set(r.matches.map((m) => m.pattern.name))];
        audit.logSecretDetected(rel, names.join(", "), "blocked");
      }
      return {
        decision: "deny",
        reason: formatStagedSecretReason(scanResult) + (kind === "toStage" ? howToPass : ""),
        risk,
      };
    }
    if (scanResult.unfinished) {
      audit.logCommandIntercepted(command, false, "blocked", `secret scan of the ${what.subject} not finished in time`);
      return {
        decision: "deny",
        approval: true,
        reason: `Rafter: not fully scanned for secrets. The ${what.subject} ${what.are} too large to scan in the ` +
          `${SCAN_BUDGET_MS / 1000} seconds the hook has. Nothing was found in the part that was scanned. ` +
          `Run '${what.cli}' to scan everything, or ${what.verb} in smaller parts.${howToPass}`,
        risk,
      };
    }
  }

  if (unknownDir) {
    audit.logCommandIntercepted(command, false, "blocked", "cannot tell which repository this command commits in");
    return {
      decision: "deny",
      approval: true,
      reason: "Rafter: not scanned for secrets. This command changes to a directory only the shell can work out, " +
        `and may commit there. Write the directory out.${HOW_TO_PASS}`,
      risk,
    };
  }

  audit.logCommandIntercepted(command, true, "allowed");
  return { decision: "allow", risk };
}

/** The rest of one command: up to a separator outside quotes. */
const COMMAND_REST = /^(?:"[^"\\]*(?:\\.[^"\\]*)*"|'[^']*'|[^;&|\n"']+)*/;
/** A shell word with its quotes, so that nothing inside a quoted message reads as an option. */
const SHELL_WORD = /(?:"[^"\\]*(?:\\.[^"\\]*)*"|'[^']*'|[^\s"'()<>]+)+/g;
/** `-F`, alone or after flags that take no value, or `--file`; then the name when it is attached. */
const FILE_OPTION = /^(?:-[aeinqsv]*F|--file(?:=|$))(.*)$/s;

/** The file names the `-F` and `--file` options among `rest` give. */
function messageFileNames(rest: string): string[] {
  const words = rest.match(SHELL_WORD) ?? [];
  const names: string[] = [];
  for (let i = 0; i < words.length; i++) {
    const option = FILE_OPTION.exec(words[i]);
    if (option) names.push(option[1] || (words[++i] ?? ""));
  }
  return names.filter(Boolean);
}
const MAX_MESSAGE_FILE = 1024 * 1024;
const COMMAND_TEXT = "command text";

/**
 * The lines of each file a literal `git commit -F` in `command` reads and that
 * exists by now. One the command writes itself has its text in the command.
 */
function messageFileLines(command: string, cwd: string): { lines: AddedDiffLine[]; tooLarge?: string } {
  const lines: AddedDiffLine[] = [];
  for (const m of command.matchAll(new RegExp(`${GIT_CALL}commit(?![\\w-])`, "g"))) {
    const dir = gitOptionDir(m[1], shellDirAt(command.slice(0, m.index), cwd) ?? cwd)?.dir ?? cwd;
    const rest = COMMAND_REST.exec(command.slice(m.index! + m[0].length))![0];
    for (const word of messageFileNames(rest)) {
      const name = shellWord(word);
      if (name === null || name === "-") continue;
      const file = path.resolve(dir, name);
      try {
        const stat = fs.statSync(file);
        if (!stat.isFile()) continue;
        if (stat.size > MAX_MESSAGE_FILE) return { lines, tooLarge: name };
        fs.readFileSync(file, "utf-8").split("\n")
          .forEach((text, i) => lines.push({ file: `message file ${name}`, line: i + 1, text }));
      } catch {
        // git cannot read it either.
      }
    }
  }
  return { lines };
}

/**
 * A secret in the text of a command that could commit, or in the file it takes
 * its message from. The message is pushed with the commit, and no diff holds it.
 */
function scanMessageText(command: string, cwd: string): { reason: string; auditReason: string; approval?: boolean } | null {
  const files = messageFileLines(command, cwd);
  const lines = command.split("\n").map((text, i) => ({ file: COMMAND_TEXT, line: i + 1, text })).concat(files.lines);
  const { scanCfg, suppressions } = loadScanConfig(cwd);
  let raw: ScanResult[];
  let unfinished = false;
  try {
    raw = scanAddedDiffLines(lines, cwd, scanCfg?.customPatterns, scanBudget);
  } catch (error) {
    if (!(error instanceof TimeUp)) throw error;
    unfinished = true;
    raw = error.partial as ScanResult[];
  }
  const { results: kept } = applySuppressions(raw, suppressions);
  if (kept.length > 0) {
    const found = kept.flatMap((r) => r.matches.map((m) => `  ${path.relative(cwd, r.file)}:${m.line} — ${m.pattern.name}`));
    const audit = new AuditLogger();
    for (const r of kept) {
      audit.logSecretDetected(path.relative(cwd, r.file), [...new Set(r.matches.map((m) => m.pattern.name))].join(", "), "blocked");
    }
    return {
      auditReason: "secret in the text of a command that could commit",
      reason: [
        "Rafter: secret in the text of a command that could commit:",
        ...found.slice(0, MAX_REASON_FINDINGS),
        "A commit message is pushed with its commit. Take the secret out. If it is not meant for the commit, " +
          "run that part in a command of its own, or add an ignore rule to .rafter.yml if this is a false positive.",
      ].join("\n"),
    };
  }
  if (unfinished || files.tooLarge) {
    return {
      approval: true,
      auditReason: "commit message not fully scanned",
      reason: "Rafter: not fully scanned for secrets. The " +
        (files.tooLarge ? `message file ${files.tooLarge} is too large` : "command text is too large to scan in time") + ".",
    };
  }
  return null;
}

/**
 * True if this write targets rafter's own configuration directory.
 *
 * rf-vnxs, fourth route. Blocking the CLI invocation is not enough: the config
 * is a FILE, and an agent holding a Write/Edit tool does not need the CLI to
 * disable the hook — it can write `~/.rafter/config.json` directly. Three
 * independent routes to the unblockable tier had already been found one at a
 * time in this codebase; this is the one that would have been the fourth.
 */
function writesRafterSecurityConfig(filePath: string): boolean {
  if (!filePath) return false;
  try {
    const expanded = filePath.startsWith("~")
      ? path.join(os.homedir(), filePath.slice(1))
      : filePath;
    // Compare real paths, as Python's Path.resolve() does: a symlink into the
    // rafter dir must not be a way around this check (sable-rxqr).
    const target = realpathNearest(path.resolve(expanded));
    const rafterDir = realpathNearest(path.resolve(getRafterDir()));
    return target === rafterDir || target.startsWith(rafterDir + path.sep);
  } catch {
    return false;
  }
}

/** Real path of `p`, resolving symlinks in its longest existing prefix. */
function realpathNearest(p: string): string {
  let head = p;
  const tail: string[] = [];
  while (!fs.existsSync(head)) {
    const parent = path.dirname(head);
    if (parent === head) return p;
    tail.unshift(path.basename(head));
    head = parent;
  }
  return path.join(fs.realpathSync(head), ...tail);
}

function evaluateWrite(toolInput: Record<string, any>): HookDecision {
  // rf-vnxs: checked FIRST, and before the no-content early return, because a
  // truncating write with empty content disables the hook just as well as one
  // carrying JSON. apply_patch names its targets only in the patch headers.
  const targets: string[] = [toolInput.file_path ?? "", ...(toolInput.patch_paths ?? [])];
  if (targets.some(writesRafterSecurityConfig)) {
    return {
      decision: "deny",
      reason:
        "\u2717 Rafter blocked: write to rafter's own configuration\n" +
        "  Rule: rafter security configuration is protected (rf-vnxs)\n" +
        "  Risk: CRITICAL\u2014editing this file reconfigures or removes the\n" +
        "        guardrail. The gate cannot approve its own disarming. A\n" +
        "        person must make this change outside an agent session.",
      risk: "critical",
    };
  }

  // Write uses "content", Edit uses "new_string"
  return scanContent(toolInput.content || toolInput.new_string || "", toolInput.file_path || "file content");
}

/**
 * An MCP call's target is not known to be a file, so rafter's own-config
 * guard does not apply; its strings are scanned as one text. A path-like
 * field still keys exclude_paths and suppressions.
 */
function evaluateMcp(toolName: string, toolInput: Record<string, any>): HookDecision {
  const strings: string[] = [];
  collectStrings(toolInput, 0, strings);
  const target = [toolInput.file_path, toolInput.path, toolInput.filepath].find((p) => typeof p === "string");
  return scanContent(strings.join("\n"), target ?? toolName);
}

/** A scan past a limit the user set, asked for through rafter's own MCP server. */
function overridesLimitOverMcp(toolName: string, toolInput: Record<string, any> | undefined): boolean {
  return /__sites_(create|scan)$/.test(toolName) && toolInput?.override_limit != null
    && new ConfigManager().loadWithPolicy().agent?.commandPolicy?.mode === "approve-dangerous";
}

function askForScan(toolName: string): HookDecision {
  new AuditLogger().log({
    eventType: "command_intercepted",
    action: { tool: toolName, riskLevel: "high" },
    securityCheck: { passed: false, reason: SCAN_LIMIT_RULE },
    resolution: { actionTaken: "blocked" },
  });
  return {
    decision: "deny",
    approval: true,
    reason: `\u26a0 Rafter: approval required\n  Tool: ${toolName}\n  Rule: ${SCAN_LIMIT_RULE}\n\nWhere no one can be asked here, a person can start the scan with\n\`rafter sites scan\` at a terminal and confirm.`,
    risk: "high",
  };
}

function collectStrings(value: unknown, depth: number, out: string[]): void {
  if (typeof value === "string") out.push(value);
  else if (depth >= MCP_MAX_DEPTH || value === null || typeof value !== "object") return;
  else for (const v of Object.values(value)) collectStrings(v, depth + 1, out);
}

function scanContent(content: string, filePath: string): HookDecision {
  if (!content) {
    return { decision: "allow" };
  }

  // Route through the same config pipeline as scan.ts so the hook honors
  // custom patterns, exclude_paths, and ignore rules from .rafter.yml.
  const { scanCfg, suppressions } = loadScanConfig();
  const scanner = new RegexScanner(scanCfg?.customPatterns);
  const matches = scanner.scanText(content);
  if (matches.length === 0) {
    return { decision: "allow" };
  }

  // Apply exclude_paths + suppressions keyed on the target file path, so a
  // write to a policy-excluded path is allowed (matching `rafter secrets`).
  const afterExclude = applyExcludePaths(
    [{ file: filePath, matches }],
    scanCfg?.excludePaths,
    process.cwd(),
  );
  const { results: kept } = applySuppressions(afterExclude, suppressions);
  const keptMatches = kept[0]?.matches ?? [];
  if (keptMatches.length === 0) {
    return { decision: "allow" };
  }

  const names = [...new Set(keptMatches.map((m) => m.pattern.name))];
  const audit = new AuditLogger();
  audit.logSecretDetected(filePath, names.join(", "), "blocked");
  return {
    decision: "deny",
    reason: `Secret detected in ${filePath}: ${names.join(", ")}`,
  };
}

/**
 * A `git` call wherever the shell can start one: at the start, after a separator,
 * behind a wrapper such as sudo, or as the script of `bash -c "…"`. Group 1 is
 * git's own options; append the subcommand.
 */
export const GIT_CALL = String.raw`(?:^|[\n;&|({!\`][^\S\n]*|\s-\w*c\s+["'][^\S\n]*|\b(?:sudo|doas|env|command|time|exec|nohup|nice|timeout|do|then|else|elif|if|while|until)\s+(?:-\S+\s+|\d+\s+)*)(?:\w+=\S*[^\S\n]+)*(?:[\w.-]*/)*git((?:\s+(?:-[Cc]\s+\S+|--(?:git-dir|work-tree|namespace|exec-path|config-env)(?:=\S+|\s+\S+)|--[\w-]+|-[a-zA-Z]))*)\s+`;

/**
 * Time for the git scans, counted from process start. The hooks we install for
 * Cursor and Gemini are stopped after 5 seconds, and a stopped hook lets the
 * command through, so an answer has to be out before that.
 * RAFTER_HOOK_SCAN_BUDGET_MS overrides it, for tests and slow machines.
 */
const SCAN_BUDGET_MS = (() => {
  const n = Number(process.env.RAFTER_HOOK_SCAN_BUDGET_MS);
  return Number.isFinite(n) && n > 0 ? n : 4000;
})();
let scanBudget = new TimeBudget();

/** For a command the hook cannot fully read, so it scans more than the command may need. */
const HOW_TO_PASS = "\nTo pass: stage and commit in one plain command of its own, such as git add <files> && git commit -m <message>.";

/** What each git scan reads, for its deny reasons. */
const GIT_SCAN_KINDS = {
  staged: { are: "is", subject: "staged diff", files: "staged file(s)", verb: "commit", cli: "rafter secrets --staged" },
  toStage: { are: "are", subject: "files this command commits", files: "file(s) this command would commit", verb: "commit", cli: "git add <files> && rafter secrets --staged" },
  unpushed: { are: "are", subject: "unpushed commits", files: "file(s) of commits not yet pushed", verb: "push", cli: "rafter secrets --history" },
} as const;

interface StagedScanResult {
  kind: keyof typeof GIT_SCAN_KINDS;
  secretsFound: boolean;
  count: number;
  files: number;
  /** Per-file findings kept after exclude_paths + suppressions. */
  findings: ScanResult[];
  /** Repo root, for rendering finding paths relative to the user's tree. */
  repoRoot: string;
  /** Set when the staged diff could not be read; the commit gate must deny. */
  scanError?: string;
  /** The time budget ended before everything was scanned; the gate must not allow. */
  unfinished?: boolean;
}

/**
 * Scan the git staged files for secrets, routed through the SAME config-aware
 * pipeline as `rafter secrets --staged` (sable-55u). The hook previously ran
 * RegexScanner directly on the raw staged list with no config — no custom
 * patterns, no exclude_paths, no suppressions — so it phantom-blocked commits
 * on findings the CLI would suppress. Now it loads `.rafter.yml`, applies
 * exclude_paths and ignore rules, and reports which file + pattern matched.
 *
 * Still patterns-only (no betterleaks): the hook is on the hot path and must
 * stay fast, and betterleaks version skew therefore cannot affect it.
 *
 * `gitOpts` are the `--git-dir`/`--work-tree` options the command gave git.
 */
export function scanStagedFiles(cwd: string = process.cwd(), gitOpts: string[] = []): StagedScanResult {
  return scanGitPatch(cwd, "staged", [...gitOpts, "-c", "core.fsmonitor=false", "-c", "core.quotePath=false", "diff", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--text", ...DIFF_PREFIXES, "--cached", "--diff-filter=ACMRT"], gitOpts);
}

/**
 * Scan every line added by a commit no remote has yet among `revisions`: what
 * `git push` sends. Staged files are not pushed, so the staged scan alone let
 * a secret committed earlier go out (sable-5nv3). Candidates that do not name
 * a commit (a remote name, an option's value) are dropped.
 */
export function scanUnpushedCommits(cwd: string, revisions: string[], gitOpts: string[] = []): StagedScanResult {
  // Not a revision: it sends the annotated tags of the commits being pushed.
  const followTags = revisions.includes("--follow-tags");
  const revs = revisions.filter((r) => r !== "--follow-tags" && (r.startsWith("--") || resolvesToCommit(cwd, r, gitOpts)));
  if (revs.length === 0) {
    return { kind: "unpushed", secretsFound: false, count: 0, files: 0, findings: [], repoRoot: cwd };
  }
  const sent = [...revs, "--not", "--remotes"];
  const messages = () => {
    const log = scanBudget.child(() => execFileSync("git", [...gitOpts, ...messageArgs(sent)], {
      cwd, encoding: "utf-8", stdio: ["pipe", "pipe", "ignore"], maxBuffer: gitDiffMaxBuffer(), timeout: scanBudget.childTimeout,
    }));
    const commits = commitMessageLines(log).lines;
    const named = revs.filter((r) => !r.startsWith("--")).flatMap((r) => tagMessageLines(cwd, r, gitOpts, scanBudget));
    const sentTags = revs.includes("--tags") ? allTagLines(cwd, gitOpts)
      : followTags ? allTagLines(cwd, gitOpts, new Set(commits.map((l) => l.commit!))) : [];
    const seen = new Set(named.map((l) => l.file));
    return [...commits, ...named, ...sentTags.filter((l) => !seen.has(l.file))];
  };
  return scanGitPatch(cwd, "unpushed", [...gitOpts, "--no-replace-objects", ...LOG_CONFIG, ...LOG_PATCH, ...sent], gitOpts, messages);
}

/** The messages of the annotated tags, or of those on one of `targets`, in one git call. */
function allTagLines(cwd: string, gitOpts: string[], targets?: Set<string>): AddedDiffLine[] {
  const out = scanBudget.child(() => execFileSync("git", [
    ...gitOpts, "--no-replace-objects", "for-each-ref", "--format=%(objecttype)%00%(refname:lstrip=2)%00%(*objectname)%00%(contents)%00", "refs/tags",
  ], { cwd, encoding: "utf-8", stdio: ["pipe", "pipe", "ignore"], maxBuffer: gitDiffMaxBuffer(), timeout: scanBudget.childTimeout }));
  const fields = out.split("\0");
  const lines: AddedDiffLine[] = [];
  for (let i = 0; i + 3 < fields.length; i += 4) {
    const [type, name, target, message] = [fields[i].trim(), fields[i + 1], fields[i + 2], fields[i + 3]];
    if (type !== "tag" || (targets && !targets.has(target))) continue;
    message.split("\n").forEach((text, n) => lines.push({ file: `tag ${name} message`, line: n + 1, text }));
  }
  return lines;
}

function resolvesToCommit(cwd: string, rev: string, gitOpts: string[]): boolean {
  try {
    execFileSync("git", [...gitOpts, "rev-parse", "--verify", "-q", "--end-of-options", `${rev}^{commit}`], { cwd, stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

/** One repo a command runs `git commit` or `git push` in. */
export interface GitTarget {
  /** Where git starts: the shell's directory at that point, then each `-C`. */
  dir: string;
  /** The `--git-dir`/`--work-tree` options given, for the scan's own git calls. */
  gitOpts: string[];
  /**
   * What a push there could send: HEAD, every source a refspec names (`feat`,
   * `+feat`, `feat:main`), all branches for `--all`/`--mirror` and all tags
   * for `--tags`. Empty when the command only commits there. Leaning wide
   * only costs a scan of commits that are not on a remote.
   */
  pushed: string[];
}

/**
 * Each repo `command` commits or pushes in, starting from `cwd`. A scan of the
 * hook's own directory missed `git -C ../other push` and `cd ../other && git
 * push` (sable-7xal). A directory the hook cannot work out (`cd "$DIR"`)
 * leaves the scan in `cwd`. Twin of _git_targets in
 * python/rafter_cli/commands/hook.py.
 */
export function gitTargets(command: string, cwd: string): GitTarget[] {
  const targets = new Map<string, { dir: string; gitOpts: string[]; pushed: Set<string> }>();
  for (const m of command.matchAll(new RegExp(GIT_COMMIT_OR_PUSH.source, "g"))) {
    const where = gitOptionDir(m[1], shellDirAt(command.slice(0, m.index), cwd) ?? cwd)
      ?? { dir: cwd, gitOpts: [] };
    const key = JSON.stringify([where.dir, where.gitOpts]);
    const t = targets.get(key) ?? { ...where, pushed: new Set<string>() };
    targets.set(key, t);
    if (!m[0].endsWith("push")) continue;
    t.pushed.add("HEAD");
    const args = command.slice(m.index! + m[0].length).split(/[\n;&|)`]/, 1)[0];
    for (const tok of args.trim().split(/\s+/)) {
      if (tok === "--all" || tok === "--mirror") t.pushed.add("--branches");
      else if (tok === "--tags" || tok === "--follow-tags") t.pushed.add(tok);
      else if (tok && !tok.startsWith("-")) {
        const src = tok.replace(/^\+/, "").split(":")[0];
        if (src) t.pushed.add(src);
      }
    }
  }
  return [...targets.values()].map((t) => ({ ...t, pushed: [...t.pushed] }));
}

/**
 * The shell's directory at the end of `prefix`, following `cd` and `pushd`
 * and dropping a subshell's when it closes. Null when a step cannot be
 * resolved statically.
 */
export function shellDirAt(prefix: string, cwd: string): string | null {
  const dirs: (string | null)[] = [cwd];
  for (const part of prefix.split(/([;&|\n()])/)) {
    if (part === "(") dirs.push(dirs[dirs.length - 1]);
    else if (part === ")") { if (dirs.length > 1) dirs.pop(); }
    else {
      const m = /^\s*(cd|pushd|popd)(?:\s+(?:-[LPe@]+\s+)*([^\s<>]+))?/.exec(part);
      if (!m) continue;
      const arg = m[1] === "popd" || m[2] === "-" ? null : shellWord(m[2] ?? "~");
      const cur = dirs[dirs.length - 1];
      dirs[dirs.length - 1] = arg === null ? null
        : path.isAbsolute(arg) ? arg
        : cur === null ? null
        : path.resolve(cur, arg);
    }
  }
  return dirs[dirs.length - 1];
}

/** `git -C to` from `dir`: past a symbolic link, `..` is the parent of its target. */
export function physicalDir(dir: string, to: string): string {
  try {
    return fs.realpathSync.native(path.isAbsolute(to) ? to : `${dir}/${to}`);
  } catch {
    return path.resolve(dir, to);
  }
}

/** Apply git's `-C` options to `dir`, and keep `--git-dir`/`--work-tree`. */
export function gitOptionDir(opts: string, dir: string): { dir: string; gitOpts: string[] } | null {
  const gitOpts: string[] = [];
  const toks = opts.trim().split(/\s+/).filter(Boolean);
  for (let i = 0; i < toks.length; i++) {
    let name = toks[i];
    let value: string | undefined;
    const eq = /^(--[\w-]+)=(.*)$/.exec(name);
    if (eq) [name, value] = [eq[1], eq[2]];
    else if (/^(?:-[Cc]|--(?:git-dir|work-tree|namespace|exec-path|config-env))$/.test(name)) value = toks[++i];
    if (value === undefined || !["-C", "--git-dir", "--work-tree"].includes(name)) continue;
    const v = shellWord(value);
    if (v === null) return null;
    if (name === "-C") dir = physicalDir(dir, v);
    else gitOpts.push(`${name}=${v}`);
  }
  return { dir, gitOpts };
}

/** A shell word's literal value, or null when it expands to something unknown. */
function shellWord(word: string): string | null {
  let w = word;
  const q = /^(["'])(.*)\1$/.exec(w);
  if (q) w = q[2];
  else if (w === "~" || w.startsWith("~/")) w = os.homedir() + w.slice(1);
  return /[$`*?[\\"'~]/.test(w) ? null : w;
}

function scanGitPatch(
  cwd: string, kind: StagedScanResult["kind"], gitArgs: string[], gitOpts: string[] = [], messages?: () => AddedDiffLine[],
): StagedScanResult {
  // At the default 1 MiB buffer a larger staged diff threw ENOBUFS, the catch in
  // scanPatch returned "no secrets", and the commit skipped the scan (#274).
  return scanPatch(cwd, kind, () => scanBudget.child(() => execFileSync("git", gitArgs, {
    cwd, encoding: "utf-8", stdio: ["pipe", "pipe", "ignore"], maxBuffer: gitDiffMaxBuffer(), timeout: scanBudget.childTimeout,
  })), gitOpts, messages);
}

/** `messages` are lines of no file, which `exclude_paths` cannot name. */
function scanPatch(
  cwd: string, kind: StagedScanResult["kind"], readPatch: () => string, gitOpts: string[], messages?: () => AddedDiffLine[],
): StagedScanResult {
  const execOpts: ExecSyncOptionsWithStringEncoding = {
    cwd, encoding: "utf-8", stdio: ["pipe", "pipe", "ignore"],
  };
  const empty: StagedScanResult = {
    kind, secretsFound: false, count: 0, files: 0, findings: [], repoRoot: cwd,
  };
  let repoRoot: string;
  try {
    repoRoot = execFileSync("git", [...gitOpts, "rev-parse", "--show-toplevel"], execOpts).trim() || cwd;
  } catch {
    return empty; // Not a git repo: no staged files to scan.
  }
  try {
    const patch = readPatch().trim();
    const binaries: Array<[string, string]> = [];
    const addedLines = parseUnifiedDiffAddedLines(patch, scanBudget, (commit, file) => binaries.push([commit, file]));
    const messageLines = messages?.() ?? [];
    if (addedLines.length === 0 && messageLines.length === 0 && binaries.length === 0) {
      return { ...empty, repoRoot };
    }

    const { scanCfg, suppressions } = loadScanConfig(cwd);
    let unfinished = false;
    const scan = (lines: AddedDiffLine[]): ScanResult[] => {
      try {
        return scanAddedDiffLines(lines, repoRoot, scanCfg?.customPatterns, scanBudget);
      } catch (error) {
        if (!(error instanceof TimeUp)) throw error;
        unfinished = true;
        return error.partial as ScanResult[];
      }
    };
    // Messages first: there is little of them.
    const inMessages = scan(messageLines);
    const inFiles = scan(addedLines);
    // One file at a time, so what is found before the time ends still denies.
    try {
      for (const [commit, file] of binaries) inFiles.push(...scan(mergedBinaryLines(repoRoot, commit, file, gitOpts, scanBudget)));
    } catch (error) {
      if (!(error instanceof TimeUp)) throw error;
      unfinished = true;
    }
    const afterExclude = applyExcludePaths(inFiles, scanCfg?.excludePaths, repoRoot).concat(inMessages);
    const { results: kept } = applySuppressions(afterExclude, suppressions);
    const count = kept.reduce((sum, r) => sum + r.matches.length, 0);

    return {
      kind,
      secretsFound: kept.length > 0,
      count,
      files: kept.length,
      findings: kept,
      repoRoot,
      unfinished,
    };
  } catch (error: any) {
    if (error instanceof TimeUp) return { ...empty, repoRoot, unfinished: true };
    // Inside a repo, a scan that could not run must not read as "no secrets".
    const scanError = error?.code === "ENOBUFS"
      ? `${GIT_SCAN_KINDS[kind].subject} too large for the scanner to read`
      : (error?.message ?? String(error));
    return { ...empty, repoRoot, scanError };
  }
}

/** Cap on individual findings listed in a deny reason before truncating. */
const MAX_REASON_FINDINGS = 10;

/**
 * Render a deny reason that names each offending file + pattern (+ line when
 * known) instead of a bare count, so the agent knows what to fix without a
 * second `rafter secrets` run. Truncates long lists.
 */
export function formatStagedSecretReason(scan: StagedScanResult): string {
  const lines: string[] = [];
  let shown = 0;
  outer: for (const r of scan.findings) {
    const rel = path.relative(scan.repoRoot, r.file) || path.basename(r.file);
    for (const m of r.matches) {
      if (shown >= MAX_REASON_FINDINGS) {
        lines.push(`  …and ${scan.count - shown} more`);
        break outer;
      }
      const loc = m.line ? `:${m.line}` : "";
      lines.push(`  ${rel}${loc} — ${m.pattern.name}`);
      shown++;
    }
  }
  // --history reads no messages.
  const cli = scan.findings.some((r) => r.file.endsWith(" message"))
    ? "rafter secrets --range <remote>/<branch>..HEAD"
    : GIT_SCAN_KINDS[scan.kind].cli;
  return [
    `${scan.count} secret(s) detected in ${scan.files} ${GIT_SCAN_KINDS[scan.kind].files}:`,
    ...lines,
    "Hook scan is pattern-only (betterleaks version is irrelevant). " +
      `Run '${cli}' for full detail, or add an exclude_paths/ignore rule to .rafter.yml if this is a false positive.`,
  ].join("\n");
}

/**
 * True when `command` runs `git commit` or `git push` anywhere, not only at the
 * start: `cd x && git commit`, `git -C . push`, `FOO=1 git push`, `sudo git
 * commit`. A prefix check let all of those skip the staged-secret scan
 * (sable-5nv3). Leaning wide only costs a scan. Twin of
 * _invokes_git_commit_or_push in python/rafter_cli/commands/hook.py.
 */
const GIT_COMMIT_OR_PUSH = new RegExp(`${GIT_CALL}(?:commit|push)(?![\\w-])`);
export function invokesGitCommitOrPush(command: string): boolean {
  return GIT_COMMIT_OR_PUSH.test(command);
}

// Bound the stdin read so a hung/never-closing stdin can't wedge the hook.
// Overridable via env (milliseconds) as an operator safety valve / for tests.
function stdinTimeoutMs(): number {
  const n = Number(process.env.RAFTER_HOOK_STDIN_TIMEOUT_MS);
  return Number.isFinite(n) && n > 0 ? n : 5000;
}

function readStdin(): Promise<string> {
  return new Promise((resolve) => {
    let data = "";
    const onData = (chunk: string) => { data += chunk; };
    const finish = () => {
      clearTimeout(timeout);
      process.stdin.removeListener("data", onData);
      process.stdin.removeListener("end", finish);
      process.stdin.removeListener("error", finish);
      // A piped stdin with no EOF stays in flowing mode and keeps the Node
      // event loop alive indefinitely — even after we resolve. Pause it so the
      // process can exit once the decision is written (was a hard hang on the
      // timeout path: output emitted at 5s but the process never exited).
      process.stdin.pause();
      // Some Windows tools start UTF-8 with a byte order mark, which JSON.parse refuses.
      resolve(data.replace(/^\uFEFF/, ""));
    };
    const timeout = setTimeout(finish, stdinTimeoutMs());
    process.stdin.setEncoding("utf-8");
    process.stdin.on("data", onData);
    process.stdin.on("end", finish);
    process.stdin.on("error", finish);
    process.stdin.resume();
  });
}

/**
 * Write the decision in the platform's format. The hook never approves: an
 * internal "allow" means "rafter has no objection", and is written as the
 * platform's no-decision form so the platform's own permission settings still
 * apply. Approving would skip those settings (a Claude Code PreToolUse "allow"
 * skips the permission prompt), making an agent more permissive with rafter
 * installed than without it. Cursor is the one exception; see below.
 */
function writeDecision(decision: HookDecision, format: HookFormat): void {
  const isDeny = decision.decision === "deny";
  const reason = decision.reason ?? "";

  switch (format) {
    case "cursor": {
      // Cursor: { permission: "allow"|"deny"|"ask", agentMessage?, userMessage? }
      // Cursor has no neutral answer: its permission hooks block on an empty or
      // schema-invalid response, so "allow" is the only way to let a call
      // proceed. "ask" would force a prompt on every call, overriding the
      // user's own allowlist in the other direction.
      const output: Record<string, any> = {
        permission: isDeny ? "deny" : "allow",
      };
      if (isDeny && reason) {
        output.agentMessage = reason;
        output.userMessage = reason;
      }
      process.stdout.write(JSON.stringify(output) + "\n");
      break;
    }

    case "gemini": {
      // Gemini: {} for no decision, { decision: "deny", reason: "..." } for deny
      if (isDeny) {
        process.stdout.write(JSON.stringify({ decision: "deny", reason }) + "\n");
      } else {
        process.stdout.write("{}\n");
      }
      break;
    }

    case "windsurf": {
      // Windsurf: exit 0 to proceed normally, exit 2 + stderr for deny
      if (isDeny) {
        process.stderr.write(reason + "\n");
        process.exit(2);
      }
      // No decision: exit 0 (no output needed)
      break;
    }

    default: {
      // Claude Code / Codex / Continue.dev: hookSpecificOutput envelope for a
      // deny; `{}` (no permissionDecision) leaves the call to the normal flow.
      if (!isDeny) {
        process.stdout.write("{}\n");
        break;
      }
      const output = {
        hookSpecificOutput: {
          hookEventName: "PreToolUse",
          permissionDecision: decision.ask ? "ask" : "deny",
          permissionDecisionReason: reason,
        },
      };
      process.stdout.write(JSON.stringify(output) + "\n");
      break;
    }
  }
}
