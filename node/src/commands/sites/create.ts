import { Command } from "commander";
import { apiUrl, resolveKey, writePayload, EXIT_GENERAL_ERROR, apiClient} from "../../utils/api.js";
import { siteClaimId, siteTarget } from "../../core/scan-limits.js";
import { checkOverrideReason, OVERRIDE_LIMIT_FLAG, OVERRIDE_LIMIT_HELP, passScanLimits } from "../backend/limit-gate.js";
import { describeSitesError, rejectUnsupportedFormat } from "./errors.js";

export interface SitesCreateOpts {
  apiKey?: string;
  format?: string;
  quiet?: boolean;
  overrideLimit?: string;
}

/** Register a URL as a Site and kick off its first scan. Returns the process exit code. */
export async function runSitesCreate(url: string, opts: SitesCreateOpts): Promise<number> {
  if (rejectUnsupportedFormat(opts.format)) return EXIT_GENERAL_ERROR;
  checkOverrideReason(opts.overrideLimit);
  const key = resolveKey(opts.apiKey);
  const claim = await passScanLimits(
    { kind: "site", target: siteTarget(url), name: url, command: `rafter sites create ${url}` },
    key,
    { overrideLimit: opts.overrideLimit, format: opts.format ?? "json" },
  );
  try {
    const { data } = await apiClient.post(
      apiUrl("static/sites"),
      { url },
      { headers: { "x-api-key": key } }
    );
    claim?.started(siteClaimId(data));
    return writePayload(data, opts.format, opts.quiet);
  } catch (e: any) {
    claim?.requestFailed(e);
    const { message, exitCode } = describeSitesError(e);
    console.error(`Error: ${message}`);
    return exitCode;
  }
}

export function createSitesCreateCommand(): Command {
  return new Command("create")
    .description("Register a site for live monitoring and kick off its first scan")
    .argument("<url>", "URL of the site to monitor")
    .option("-k, --api-key <key>", "API key or RAFTER_API_KEY env var")
    .option("-f, --format <format>", "json | md", "json")
    .option(OVERRIDE_LIMIT_FLAG, OVERRIDE_LIMIT_HELP)
    .option("--quiet", "suppress status messages")
    .action(async (url, opts) => {
      process.exit(await runSitesCreate(url, opts));
    });
}
