import { Command } from "commander";
import { RegexScanner } from "../../scanners/regex-scanner.js";
import { AuditLogger } from "../../core/audit-logger.js";

type HookFormat = "claude" | "cursor" | "gemini" | "windsurf";

interface PostToolInput {
  session_id?: string;
  tool_name: string;
  tool_input: Record<string, any>;
  tool_response?: {
    output?: string;
    content?: string;
    error?: string;
  };
}

interface PostToolOutput {
  action: "continue" | "modify";
  tool_response?: Record<string, any>;
}

export function createHookPosttoolCommand(): Command {
  return new Command("posttool")
    .description("PostToolUse hook handler (reads stdin, redacts secrets in output, writes JSON to stdout)")
    // Tolerate extra flags/args the host harness appends to the hook command
    // (e.g. Claude Code adds `--hook-json <data>`). Hook input comes from stdin,
    // so anything else is unused — discard it instead of erroring out.
    .allowUnknownOption()
    .allowExcessArguments()
    .option("--format <format>", "Output format: claude (default, also Codex/Continue), cursor, gemini, windsurf", "claude")
    .action(async (opts) => {
      const format = (opts.format || "claude") as HookFormat;
      try {
        const input = await readStdin();
        let raw: Record<string, any>;

        try {
          raw = JSON.parse(input);
        } catch {
          writeOutput({ action: "continue" }, format);
          return;
        }

        // Validate payload is an object with expected shape
        if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
          writeOutput({ action: "continue" }, format);
          return;
        }

        const payload = normalizePostInput(raw, format);
        const output = evaluateToolResponse(payload);
        writeOutput(output, format);
      } catch {
        // Any unexpected error → fail open
        writeOutput({ action: "continue" }, format);
      }
    });
}

/**
 * Normalize platform-specific PostToolUse stdin into common shape.
 * Windsurf sends { tool_info: { stdout, stderr } }, Cursor sends { output, ... }.
 */
function normalizePostInput(raw: Record<string, any>, format: HookFormat): PostToolInput {
  if (format === "windsurf") {
    const toolInfo = raw.tool_info || {};
    return {
      session_id: raw.trajectory_id,
      tool_name: raw.agent_action_name?.includes("run_command") ? "Bash" : (toolInfo.mcp_tool_name || "unknown"),
      tool_input: {},
      tool_response: {
        output: toolInfo.stdout || toolInfo.output || "",
        error: toolInfo.stderr || "",
      },
    };
  }

  if (format === "cursor") {
    return {
      session_id: raw.conversation_id,
      tool_name: raw.hook_event_name === "afterShellExecution" ? "Bash" : (raw.tool_name || "unknown"),
      tool_input: raw.tool_input || {},
      tool_response: {
        output: raw.output || raw.tool_response?.output || "",
        content: raw.content || raw.tool_response?.content || "",
        error: raw.error || raw.tool_response?.error || "",
      },
    };
  }

  // Claude, Codex, Continue, Gemini — same shape
  return {
    session_id: raw.session_id,
    tool_name: raw.tool_name || "",
    tool_input: raw.tool_input || {},
    tool_response: raw.tool_response,
  };
}

function evaluateToolResponse(payload: PostToolInput): PostToolOutput {
  const { tool_response } = payload;

  // No response body — pass through
  if (!tool_response || typeof tool_response !== "object") {
    return { action: "continue" };
  }

  const scanner = new RegexScanner();
  const counter = { matches: 0 };
  const redacted = redactDeep(tool_response, scanner, counter, 0);

  if (counter.matches > 0) {
    const audit = new AuditLogger();
    audit.logContentSanitized(`${payload.tool_name} tool response`, counter.matches);
    return { action: "modify", tool_response: redacted };
  }

  return { action: "continue" };
}

// Deeper than any real tool response; bounds work on a hostile payload.
const MAX_REDACT_DEPTH = 32;

/**
 * Copy of `value` with every secret in every string redacted, keys and shape
 * unchanged. Claude Code ignores an updatedToolOutput that does not match the
 * tool's own output schema and shows the original instead, so the redacted
 * response must keep the structure it came in with: Bash returns
 * {stdout, stderr, ...}, Read nests the text under file.content, MCP tools
 * return content arrays (sable-qp1g).
 */
function redactDeep(value: unknown, scanner: RegexScanner, counter: { matches: number }, depth: number): any {
  if (typeof value === "string") {
    if (!value || !scanner.hasSecrets(value)) return value;
    counter.matches += scanner.scanText(value).length;
    return scanner.redact(value);
  }
  if (depth >= MAX_REDACT_DEPTH || value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) return value.map((v) => redactDeep(v, scanner, counter, depth + 1));
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value)) out[k] = redactDeep(v, scanner, counter, depth + 1);
  return out;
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
      // process can exit once the output is written (was a hard hang on the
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

function writeOutput(output: PostToolOutput, format: HookFormat): void {
  const isModify = output.action === "modify" && output.tool_response;

  switch (format) {
    case "cursor": {
      // Cursor: { agentMessage?: string } for post-tool notifications
      if (isModify) {
        process.stdout.write(JSON.stringify({
          agentMessage: "Rafter redacted secrets from tool output",
        }) + "\n");
      }
      // No output for continue (noop)
      break;
    }

    case "gemini": {
      // Gemini AfterTool: { systemMessage?: string } or {}
      if (isModify) {
        process.stdout.write(JSON.stringify({
          systemMessage: "Rafter redacted secrets from tool output",
        }) + "\n");
      } else {
        process.stdout.write("{}\n");
      }
      break;
    }

    case "windsurf": {
      // Windsurf: exit 0 for continue, stderr for notification
      if (isModify) {
        process.stderr.write("Rafter: secrets redacted from tool output\n");
      }
      // Always exit 0 for post-tool (never block after execution)
      break;
    }

    default: {
      // Claude Code / Codex / Continue.dev: hookSpecificOutput envelope
      const hookOutput: Record<string, any> = {
        hookSpecificOutput: {
          hookEventName: "PostToolUse",
        },
      };
      if (isModify) {
        // Claude Code reads updatedToolOutput, for built-in and MCP tools
        // alike; modifiedToolResult was never a field it read (sable-qp1g).
        // Kept for the other platforms that share this envelope.
        hookOutput.hookSpecificOutput.updatedToolOutput = output.tool_response;
        hookOutput.hookSpecificOutput.modifiedToolResult = output.tool_response;
        hookOutput.hookSpecificOutput.additionalContext =
          "Rafter redacted secrets from this tool output before you saw it. Do not try to recover them.";
      }
      process.stdout.write(JSON.stringify(hookOutput) + "\n");
      break;
    }
  }
}
