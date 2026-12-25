import { execFileSync } from "child_process";
import path from "path";

export type RuleFileState = "not committed" | "new in this commit" | "changed in this commit" | "changed since the last commit";

/**
 * How a file that hides findings differs from the last commit, or null when it
 * does not. An exclusion that is not committed leaves no trace for a reviewer.
 * Null too outside a git repository, where nothing is committed.
 */
export function ruleFileState(file: string): RuleFileState | null {
  try {
    const status = execFileSync(
      "git", ["-c", "core.fsmonitor=false", "status", "--porcelain", "--ignored", "--", path.basename(file)],
      { cwd: path.dirname(file), encoding: "utf-8", stdio: ["ignore", "pipe", "ignore"], env: { ...process.env, GIT_OPTIONAL_LOCKS: "0" } },
    );
    if (!status.trim()) return null;
    if (/^(\?\?|!!)/.test(status)) return "not committed";
    if (/^A /.test(status)) return "new in this commit";
    return /^[A-Z] /.test(status) ? "changed in this commit" : "changed since the last commit";
  } catch {
    return null;
  }
}
