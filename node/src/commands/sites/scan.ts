import { Command } from "commander";
import { apiUrl, resolveKey, writePayload, EXIT_GENERAL_ERROR, apiClient} from "../../utils/api.js";
import { siteClaimId, siteTarget } from "../../core/scan-limits.js";
import { checkOverrideReason, OVERRIDE_LIMIT_FLAG, OVERRIDE_LIMIT_HELP, passScanLimits } from "../backend/limit-gate.js";
import { describeSitesError, rejectUnsupportedFormat } from "./errors.js";

const VALID_SECTIONS = new Set(["flight", "security", "dns"]);

/** True when the argument parses as an absolute URL (has a scheme); false → treat as a project id. */
function looksLikeUrl(value: string): boolean {
  try {
    new URL(value);
    return true;
  } catch {
    return false;
  }
}

export interface SitesScanOpts {
  apiKey?: string;
  format?: string;
  sections?: string;
  quiet?: boolean;
  overrideLimit?: string;
}

/** Trigger a re-scan of an existing site, identified by project id or URL. Returns the process exit code. */
export async function runSitesScan(projectIdOrUrl: string, opts: SitesScanOpts): Promise<number> {
  if (rejectUnsupportedFormat(opts.format)) return EXIT_GENERAL_ERROR;
  checkOverrideReason(opts.overrideLimit);
  const key = resolveKey(opts.apiKey);

  const body: Record<string, unknown> = looksLikeUrl(projectIdOrUrl)
    ? { url: projectIdOrUrl }
    : { projectId: projectIdOrUrl };

  if (opts.sections) {
    const sections = String(opts.sections).split(",").map((s) => s.trim()).filter(Boolean);
    const invalid = sections.filter((s) => !VALID_SECTIONS.has(s));
    if (invalid.length > 0) {
      console.error(`Error: invalid --sections value(s): ${invalid.join(", ")} (expected: flight, security, dns)`);
      return 1;
    }
    body.sections = sections;
  }

  const claim = await passScanLimits(
    { kind: "site", target: siteTarget(projectIdOrUrl), name: projectIdOrUrl, command: `rafter sites scan ${projectIdOrUrl}` },
    key,
    { overrideLimit: opts.overrideLimit, format: opts.format ?? "json" },
  );
  try {
    const { data } = await apiClient.post(
      apiUrl("static/sites/scan"),
      body,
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

export function createSitesScanCommand(): Command {
  return new Command("scan")
    .description("Trigger a re-scan of an existing site")
    .argument("<projectIdOrUrl>", "site's project id, or its URL")
    .option("-k, --api-key <key>", "API key or RAFTER_API_KEY env var")
    .option("-f, --format <format>", "json | md", "json")
    .option("--sections <sections>", "comma-separated subset of flight,security,dns (default: all)")
    .option(OVERRIDE_LIMIT_FLAG, OVERRIDE_LIMIT_HELP)
    .option("--quiet", "suppress status messages")
    .action(async (projectIdOrUrl, opts) => {
      process.exit(await runSitesScan(projectIdOrUrl, opts));
    });
}
