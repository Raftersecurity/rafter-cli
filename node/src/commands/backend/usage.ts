import { Command } from "commander";
import { API, resolveKey, EXIT_GENERAL_ERROR, apiClient, apiUrl} from "../../utils/api.js";
import { anyLimit, limitsReport, loadScanLimits } from "../../core/scan-limits.js";
import { fmt } from "../../utils/formatter.js";
import { describeHttpError } from "./scan-status.js";

export function createUsageCommand(): Command {
  return new Command("usage")
    .option("-k, --api-key <key>", "API key or RAFTER_API_KEY env var")
    .action(async (opts) => {
      const key = resolveKey(opts.apiKey);
      try {
        const { data } = await apiClient.get(apiUrl("static/usage"), { headers: { "x-api-key": key } });
        const limits = loadScanLimits();
        const report = anyLimit(limits) ? { ...data, scan_limits: limitsReport(limits) } : data;
        console.log(JSON.stringify(report, null, 2));
      } catch (e: any) {
        console.error(fmt.error(describeHttpError(e)));
        process.exit(EXIT_GENERAL_ERROR);
      }
    });
}
