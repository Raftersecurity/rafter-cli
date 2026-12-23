import { Command } from "commander";
import ora from "ora";
import { detectRepo, git, remoteBranchSha } from "../../utils/git.js";
import {
  API,
  resolveKey,
  EXIT_GENERAL_ERROR,
  EXIT_QUOTA_EXHAUSTED,
  EXIT_CONFIRMATION_REQUIRED,
  EXIT_SCAN_NOT_FOUND,
  handle403,
  apiClient,
  apiUrl} from "../../utils/api.js";
import { ConfigManager } from "../../core/config-manager.js";
import { loadPolicy } from "../../core/policy-loader.js";
import { askYesNo } from "../../utils/prompt.js";
import { fmt } from "../../utils/formatter.js";
import { handleScanStatus, describeHttpError, CommitScanOpts } from "./scan-status.js";
import { hasCommitTarget, resolveCommitTarget, TargetError } from "./commit-target.js";

export interface RunOpts {
  repo?: string;
  branch?: string;
  apiKey?: string;
  format?: string;
  mode?: string;
  skipInteractive?: boolean;
  quiet?: boolean;
  githubToken?: string;
  provider?: string;
  repoUrl?: string;
  yes?: boolean;
  pr?: string;
  commit?: string;
  commits?: string;
  range?: string;
  failOn?: string;
  allowPartial?: boolean;
}

// Server-side rejections of a commit target are bad input, like a bad flag.
const TARGET_ERROR_CODES = new Set(["TOO_MANY_COMMITS", "PR_NOT_FOUND", "COMMIT_NOT_FOUND", "GITHUB_TOKEN_REQUIRED", "INVALID_REF"]);

function targetRejection(e: any): number | undefined {
  const data = e?.response?.data;
  if (!data || !TARGET_ERROR_CODES.has(data.error_code)) return undefined;
  const msg = typeof data.error === "string" ? data.error : data.message ?? data.error_code;
  console.error(`Scan refused (${data.error_code}): ${msg}`);
  if (data.error_code === "GITHUB_TOKEN_REQUIRED") {
    console.error("Pass --github-token (or set RAFTER_GITHUB_TOKEN) with read access to the repository.");
  }
  return EXIT_SCAN_NOT_FOUND;
}

/**
 * sable-9ddf — is the Plus-scan approval gate enabled?
 *
 * OR semantics across the machine-owner's global config and the project's
 * `.rafter.yml`: if EITHER opts in, approval is required. A project policy can
 * turn the gate ON but can NEVER turn it OFF — a hostile repo must not be able
 * to silently re-open the credit-burn hole a user closed globally.
 *
 * Fails open (returns false) if config/policy can't be read, consistent with
 * the OFF-by-default product behavior and the codebase's config-load fallback.
 */
export function plusApprovalGateEnabled(): boolean {
  let globalFlag = false;
  try {
    globalFlag = new ConfigManager().load().agent?.scan?.plusRequiresApproval === true;
  } catch { /* fail open */ }
  let policyFlag = false;
  try {
    policyFlag = loadPolicy()?.scan?.plusRequiresApproval === true;
  } catch { /* fail open */ }
  return globalFlag || policyFlag;
}

/**
 * Gate a paid Plus scan behind explicit confirmation when the switch is on.
 * Returns normally if the scan may proceed; calls process.exit otherwise.
 * No-op for non-plus modes and when the gate is disabled (the default).
 */
export async function confirmPlusScan(opts: RunOpts): Promise<void> {
  if ((opts.mode ?? "fast") !== "plus") return;
  if (!plusApprovalGateEnabled()) return;

  const envConfirm = process.env.RAFTER_CONFIRM;
  const confirmed = opts.yes === true || envConfirm === "1" || envConfirm === "true";
  if (confirmed) return;

  if (process.stdin.isTTY) {
    const ok = await askYesNo(
      "Plus is a PAID scan tier and will consume your credits. Proceed?",
      false
    );
    if (ok) return;
    console.error("Plus scan cancelled.");
    process.exit(EXIT_CONFIRMATION_REQUIRED);
  }

  console.error(
    "Refusing to run a paid Plus scan: approval is required " +
      "(scan.plus_requires_approval is enabled).\n" +
      "Re-run with --yes (or set RAFTER_CONFIRM=1) to confirm the credit spend, " +
      "or use the free --mode fast scan."
  );
  process.exit(EXIT_CONFIRMATION_REQUIRED);
}

/**
 * Shared handler for the remote backend scan (used by both `rafter run` and `rafter scan` / `rafter scan remote`).
 */
export async function runRemoteScan(opts: RunOpts): Promise<void> {
  // sable-9ddf — gate paid Plus scans before doing any work (key resolution,
  // repo detection, or the billable API call).
  await confirmPlusScan(opts);

  const key = resolveKey(opts.apiKey);
  const ghToken = opts.githubToken || process.env.RAFTER_GITHUB_TOKEN;

  // sable-aytn — a PR, commit, commit list or range instead of a branch.
  const commitScan = hasCommitTarget(opts);
  let target: Record<string, unknown> | undefined;
  let targetRepo: string | undefined;
  if (commitScan) {
    if (!["error", "warning", "note", "never"].includes(opts.failOn ?? "error")) {
      console.error(`--fail-on takes error, warning, note or never, not "${opts.failOn}".`);
      process.exit(EXIT_SCAN_NOT_FOUND);
    }
    try {
      const resolved = resolveCommitTarget(opts);
      target = resolved.target;
      targetRepo = resolved.repo;
    } catch (e) {
      if (!(e instanceof TargetError)) throw e;
      console.error(e.message);
      process.exit(EXIT_SCAN_NOT_FOUND);
    }
  }

  let repo: string | undefined, branch: string | undefined;
  let detectedProvider: string | undefined, detectedRepoUrl: string | undefined;
  let localBranch: boolean | undefined;
  try {
    ({ repo, branch, provider: detectedProvider, repo_url: detectedRepoUrl, local_branch: localBranch } = detectRepo({
      repo: targetRepo ?? opts.repo,
      branch: opts.branch,
      quiet: opts.quiet,
      branchOptional: commitScan,
    }));
  } catch (e) {
    if (e instanceof Error) {
      console.error(fmt.error(e.message));
    } else {
      console.error(fmt.error(describeHttpError(e)));
    }
    process.exit(EXIT_GENERAL_ERROR);
  }

  // The backend clones the remote, so an auto-detected branch that was never
  // pushed can only fail there. Say so now instead of queueing that scan.
  if (localBranch) {
    const remoteSha = remoteBranchSha(branch!);
    if (remoteSha === null) {
      console.error(fmt.error(
        `Branch "${branch}" does not exist on the remote (origin). Rafter scans the remote ` +
          "repository: push the branch first, or pass --branch to scan one that exists."
      ));
      process.exit(EXIT_GENERAL_ERROR);
    }
    if (remoteSha && !opts.quiet) {
      let head: string | undefined;
      try { head = git("rev-parse HEAD"); } catch { head = undefined; }
      if (head && head !== remoteSha) {
        console.error(
          `Note: local HEAD differs from origin/${branch}; the scan covers the pushed commit ${remoteSha.slice(0, 7)}.`
        );
      }
    }
  }

  // Explicit flags override inferred values.
  const provider = opts.provider ?? detectedProvider;
  const repoUrl = opts.repoUrl ?? detectedRepoUrl;

  if (commitScan && provider && provider !== "github") {
    console.error(`--pr/--commit/--commits/--range work with GitHub repositories only, not ${provider}.`);
    process.exit(EXIT_SCAN_NOT_FOUND);
  }

  const body: Record<string, unknown> = {
    repository_name: repo!,
    scan_mode: opts.mode ?? "fast",
    ...target,
  };
  if (branch) body.branch_name = branch;
  if (ghToken) body.github_token = ghToken;
  const commitOpts: CommitScanOpts | undefined = commitScan
    ? { failOn: opts.failOn ?? "error", allowPartial: opts.allowPartial === true }
    : undefined;

  // Additive, backward-compatible: only send provider + repo_url for non-github
  // remotes. For github (or an unknown host that defaulted to github), omit both
  // so the request body is byte-identical to the legacy github-only behavior.
  if (provider && provider !== "github" && repoUrl) {
    body.provider = provider;
    body.repo_url = repoUrl;
  }

  if (!opts.quiet) {
    const spinner = ora("Submitting scan").start();
    try {
      const { data } = await apiClient.post(
        apiUrl("static/scan"),
        body,
        { headers: { "x-api-key": key } }
      );
      spinner.succeed(`Scan ID: ${data.scan_id}`);
      if (opts.skipInteractive) return;
      const exitCode = await handleScanStatus(data.scan_id, { "x-api-key": key }, opts.format ?? "md", opts.quiet, commitOpts);
      process.exit(exitCode);
    } catch (e: any) {
      spinner.fail("Request failed");
      const rejected = targetRejection(e);
      if (rejected !== undefined) process.exit(rejected);
      const forbiddenCode = handle403(e);
      if (forbiddenCode >= 0) {
        process.exit(forbiddenCode);
      } else if (e.response?.status === 429) {
        console.error(fmt.error("Quota exhausted"));
        process.exit(EXIT_QUOTA_EXHAUSTED);
      } else {
        console.error(fmt.error(describeHttpError(e)));
      }
      process.exit(EXIT_GENERAL_ERROR);
    }
  } else {
    try {
      const { data } = await apiClient.post(
        apiUrl("static/scan"),
        body,
        { headers: { "x-api-key": key } }
      );
      if (opts.skipInteractive) return;
      const exitCode = await handleScanStatus(data.scan_id, { "x-api-key": key }, opts.format ?? "md", opts.quiet, commitOpts);
      process.exit(exitCode);
    } catch (e: any) {
      const rejected = targetRejection(e);
      if (rejected !== undefined) process.exit(rejected);
      const forbiddenCode = handle403(e);
      if (forbiddenCode >= 0) {
        process.exit(forbiddenCode);
      } else if (e.response?.status === 429) {
        console.error(fmt.error("Quota exhausted"));
        process.exit(EXIT_QUOTA_EXHAUSTED);
      } else {
        console.error(fmt.error(describeHttpError(e)));
      }
      process.exit(EXIT_GENERAL_ERROR);
    }
  }
}

function addRunOptions(cmd: Command): Command {
  return cmd
    .option("-r, --repo <repo>", "org/repo (default: current)")
    .option("-b, --branch <branch>", "branch (default: current else main)")
    .option("-k, --api-key <key>", "API key or RAFTER_API_KEY env var")
    .option("-f, --format <format>", "json | md", "md")
    .option("-m, --mode <mode>", "scan mode: fast | plus", "fast")
    .option("--github-token <token>", "GitHub PAT for private repos (or RAFTER_GITHUB_TOKEN env var)")
    .option("--provider <provider>", "git provider: gitlab | gitea | bitbucket (default: auto-detected; github requires nothing)")
    .option("--repo-url <url>", "full https clone URL for non-github remotes (default: auto-detected)")
    .option("--skip-interactive", "do not wait for scan to complete")
    .option("-y, --yes", "confirm a paid Plus scan without prompting (when scan.plus_requires_approval is on)")
    .option("--pr <number|url>", "scan what a GitHub pull request changes")
    .option("--commit <sha>", "scan the tree at one commit")
    .option("--commits <sha,...>", "scan what each listed commit changes")
    .option("--range <base..head>", "scan what each commit in a range changes")
    .option("--fail-on <level>", "with --pr/--commit/--commits/--range: exit 1 on introduced findings at this level or above: error | warning | note | never", "error")
    .option("--allow-partial", "with --pr/--commit/--commits/--range: exit 0 even if some commit was not scanned completely")
    .option("--quiet", "suppress status messages");
}

export function createRunCommand(): Command {
  return addRunOptions(
    new Command("run")
      .description("Trigger a remote security scan")
  ).action(async (opts) => {
    await runRemoteScan(opts);
  });
}
