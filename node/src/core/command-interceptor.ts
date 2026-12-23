import { ConfigManager } from "./config-manager.js";
import { AuditLogger } from "./audit-logger.js";
import {
  assessCommandRisk,
  matchedCriticalPattern,
  sanitizeCommandForMatching,
  CommandRiskLevel,
  isChainedCommand,
} from "./risk-rules.js";
import { findDynamicProgram, StrictFinding } from "./strict-mode.js";
import { RegexScanner } from "../scanners/regex-scanner.js";

export type { CommandRiskLevel } from "./risk-rules.js";

export interface CommandEvaluation {
  command: string;
  riskLevel: CommandRiskLevel;
  allowed: boolean;
  requiresApproval: boolean;
  reason?: string;
  matchedPattern?: string;
}

// evaluate() matches one command against every policy pattern; sanitizing it
// afresh for each one made a long command cost (patterns x sanitize), seconds
// on a 400 KB line (sable-9zw1). sanitizeCommandForMatching is pure, so the
// last result is reused.
let lastSanitized: { command: string; target: string } | null = null;
function sanitizedOnce(command: string): string {
  if (lastSanitized?.command !== command) {
    lastSanitized = { command, target: sanitizeCommandForMatching(command) };
  }
  return lastSanitized.target;
}

/** `matchedPattern` of a command held by strict mode. */
export const STRICT_RULE = "commandPolicy.strict";

function strictReason(finding: StrictFinding): string {
  if (finding.word === null) {
    return "Strict mode: this command could not be parsed, so the programs it runs are unknown. " +
      "Fix its quoting, or have the user approve it.";
  }
  // The reason is logged, and a substitution can carry a credential.
  const word = [...new RegexScanner().redact(finding.word).replace(/[\x00-\x1f\x7f]+/g, " ")];
  const shown = word.slice(0, 60).join("") + (word.length > 60 ? "..." : "");
  return `Strict mode: what runs depends on ${shown}, which is not written out. ` +
    "Write the program out literally, or have the user approve the command.";
}

export class CommandInterceptor {
  private config: ConfigManager;
  private audit: AuditLogger;

  constructor() {
    this.config = new ConfigManager();
    this.audit = new AuditLogger();
  }

  /**
   * Evaluate if a command should be allowed
   */
  evaluate(command: string): CommandEvaluation {
    const riskLevel = this.assessRisk(command);

    // Unconditional hard-block: catastrophic destructive commands (rm -rf /,
    // fork bombs, disk wipes, mkfs, …) are NEVER allowed, regardless of the
    // configured policy — or its absence. Security must not depend on a policy
    // being present (the default config may be missing one) or on the chosen
    // mode (even allow-all / a custom deny-list cannot opt out of these).
    if (riskLevel === "critical") {
      return {
        command,
        riskLevel,
        allowed: false,
        requiresApproval: false,
        reason: "Matches built-in blocked pattern (critical destructive command)",
        matchedPattern: matchedCriticalPattern(command) ?? "builtin:critical-destructive"
      };
    }

    const cfg = this.config.loadWithPolicy();
    const policy = cfg.agent?.commandPolicy;

    if (!policy) {
      // No policy configured — fall back to safe built-in defaults rather than
      // allow-all: high-risk commands still require approval.
      if (riskLevel === "high") {
        return {
          command,
          riskLevel,
          allowed: false,
          requiresApproval: true,
          reason: "High risk command requires approval"
        };
      }
      return {
        command,
        riskLevel,
        allowed: true,
        requiresApproval: false
      };
    }

    // Check blocked patterns (always block).
    //
    // A deny-list match denies — that is what a deny-list is for — but it must
    // NOT rewrite the command's risk. Reporting every deny-list hit as
    // "critical" made the hook tell users a `gh pr create` was an irreversible
    // system-damage command. The assessed risk is reported as assessed; the
    // genuinely unconditional hard-blocks are the CRITICAL_PATTERNS handled
    // above, and the default deny-list is exactly that set.
    for (const pattern of policy.blockedPatterns) {
      if (this.matchesPattern(command, pattern)) {
        return {
          command,
          riskLevel,
          allowed: false,
          requiresApproval: false,
          reason: `Matches blocked pattern: ${pattern}`,
          matchedPattern: pattern
        };
      }
    }

    // Strict mode, before the allowlist: an allowed pattern vouches for the
    // text it matched, and here that text does not say what will run.
    if (policy.strict === true) {
      const finding = findDynamicProgram(command);
      if (finding) {
        return {
          command,
          riskLevel: "high",
          allowed: false,
          requiresApproval: true,
          reason: strictReason(finding),
          matchedPattern: STRICT_RULE
        };
      }
    }

    // Check the positive allowlist. Deliberately AFTER blockedPatterns and
    // BEFORE requireApproval: a deny rule always wins, and an allow rule's
    // whole job is to suppress the approval prompt for a known-safe command.
    //
    // Two guards keep an allowlist from becoming a hole in the guard rail:
    //
    //   - A `critical` command is never allowlistable. NOTE: this guard is
    //     currently UNREACHABLE — evaluate() hard-blocks critical at the top of
    //     the method, before this loop — and a mutation sweep proved it:
    //     deleting the guard leaves every test green, in both runtimes. Kept as
    //     defence in depth, because it becomes the only protection the day that
    //     early block is narrowed. Do not write a test claiming to exercise it;
    //     such a test passes with the guard deleted.
    //   - A match does not apply when the command holds more than one
    //     statement. Patterns are unanchored by request, so without this
    //     "^git push" would wave through `rm -rf / && git push` — or, via the
    //     newline the original regex missed, anything on a second line.
    // Defence in depth behind the config validator: a non-array here is not
    // merely wrong, it is dangerous. A bare string iterates as CHARACTERS, and
    // the first one of `"^git status"` is `^`, which matches every command —
    // the allowlist would allow everything. The validator catches the shape
    // `config set` writes; this catches every other way it could arrive.
    const allowedPatterns = Array.isArray(policy.allowedPatterns) ? policy.allowedPatterns : [];
    for (const pattern of allowedPatterns) {
      if (!this.matchesPattern(command, pattern)) continue;

      if (isChainedCommand(command)) {
        // Fall through to normal classification rather than allowing.
        break;
      }
      if (this.assessRisk(command) === "critical") {
        break;
      }
      return {
        command,
        riskLevel: "low",
        allowed: true,
        requiresApproval: false,
        reason: `Matches allowed pattern: ${pattern}`,
        matchedPattern: pattern
      };
    }

    // Check approval patterns
    for (const pattern of policy.requireApproval) {
      if (this.matchesPattern(command, pattern)) {
        return {
          command,
          riskLevel,
          allowed: false,
          requiresApproval: true,
          reason: `Matches approval pattern: ${pattern}`,
          matchedPattern: pattern
        };
      }
    }

    // Check policy mode. `riskLevel` is the assessment made at the top of
    // evaluate() — critical already returned, so it is high/medium/low here.
    if (policy.mode === "approve-dangerous" && riskLevel === "high") {
      return {
        command,
        riskLevel,
        allowed: false,
        requiresApproval: true,
        reason: `High risk command requires approval`
      };
    }

    // deny-list / allow-all / unknown mode: not blocked, not approval-gated.
    return {
      command,
      riskLevel,
      allowed: true,
      requiresApproval: false
    };
  }

  /**
   * Log command evaluation result
   */
  logEvaluation(evaluation: CommandEvaluation, actionTaken: "blocked" | "allowed" | "overridden"): void {
    this.audit.logCommandIntercepted(
      evaluation.command,
      evaluation.allowed,
      actionTaken,
      evaluation.reason,
      undefined,
      evaluation.allowed ? undefined : evaluation.riskLevel
    );
  }

  /**
   * Match a command against a policy pattern.
   *
   * Matching runs against the SANITIZED command line, not the raw string: the
   * policy patterns describe commands, so quoted text a command merely consumes
   * as data (a commit message, a PR body) must not match them, while text a
   * shell or eval wrapper executes (`bash -c "…"`) must. See
   * `sanitizeCommandForMatching`.
   */
  private matchesPattern(command: string, pattern: string): boolean {
    const target = sanitizedOnce(command);
    try {
      const regex = new RegExp(pattern, "i");
      return regex.test(target);
    } catch {
      // If pattern is not valid regex, try case-insensitive substring match
      return target.toLowerCase().includes(pattern.toLowerCase());
    }
  }

  /**
   * Assess risk level of command
   */
  private assessRisk(command: string): CommandRiskLevel {
    return assessCommandRisk(command);
  }
}
