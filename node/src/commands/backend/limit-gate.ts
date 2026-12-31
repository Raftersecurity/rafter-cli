import { claimScan, CLI_OVERRIDE_HOW, EMPTY_OVERRIDE, isStop, LimitStop, ScanClaim, ScanRequest } from "../../core/scan-limits.js";
import { EXIT_SCAN_LIMIT } from "../../utils/api.js";
import { askYesNo } from "../../utils/prompt.js";

export const OVERRIDE_LIMIT_FLAG = "--override-limit <reason>";
export const OVERRIDE_LIMIT_HELP = "start this scan although a scan limit is reached; only with a person's permission: say who allowed it and why";

export interface LimitGateOpts {
  overrideLimit?: string;
  /** A person already said yes to this scan at a terminal. */
  approved?: boolean;
  format?: string;
}

/** An override without a reason is a wrong command line. Exits 2. */
export function checkOverrideReason(reason: string | undefined): void {
  if (reason === undefined || reason.trim()) return;
  console.error(`Error: ${EMPTY_OVERRIDE}`);
  process.exit(2);
}

/**
 * Ask the scan limits (core/scan-limits.ts) before a scan request goes out.
 * Returns the claim to report to, or null when no limit is set. When a limit
 * stops the scan, a person at a terminal is asked; anything else exits 7.
 */
export async function passScanLimits(req: ScanRequest, key: string, opts: LimitGateOpts): Promise<ScanClaim | null> {
  const ask = (override?: string) => claimScan(req, key, { override, approved: opts.approved, how: CLI_OVERRIDE_HOW });
  let result = await ask(opts.overrideLimit);
  if (isStop(result) && process.stdin.isTTY) {
    console.error(result.text);
    if (await askYesNo("Start this scan anyway?", false)) result = await ask("confirmed at a terminal");
    else return stopped(result, opts.format);
  }
  if (!isStop(result)) return result;
  console.error(result.message);
  return stopped(result, opts.format);
}

function stopped(stop: LimitStop, format?: string): never {
  if (format === "json") process.stdout.write(JSON.stringify(stop.json, null, 2) + "\n");
  process.exit(EXIT_SCAN_LIMIT);
}
