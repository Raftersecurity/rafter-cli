/**
 * rafter scan — top-level scan command group.
 *
 * Default (no subcommand): remote scan (same as `rafter run`)
 * rafter scan remote:       explicit alias for remote scan
 * rafter scan local [path]: hidden back-compat alias for `rafter secrets`
 *                           (was `rafter agent scan` before 0.7.4).
 */
import { Command } from "commander";
import { EXIT_SCAN_NOT_FOUND } from "../../utils/api.js";
import { addRunOptions, runRemoteScan, TARGET_FLAGS } from "../backend/run.js";
import { createScanCommand as createLocalScanCommand } from "../agent/scan.js";

export function createScanGroupCommand(): Command {
  // "local" subcommand — back-compat alias for `rafter secrets`. Hidden from help.
  const localCmd = createLocalScanCommand();
  localCmd.name("local");
  localCmd.description("(deprecated alias for 'rafter secrets')");

  // "remote" subcommand — same handler as `rafter run`
  const remoteCmd = addRunOptions(
    new Command("remote")
      .description("Trigger a remote backend security scan (explicit alias for 'rafter run')")
  ).action(async (opts, command) => {
    await runRemoteScan(opts, command.args);
  });

  // Root scan group — default action is remote scan
  const scanGroup = addRunOptions(
    new Command("scan")
      .description("Trigger a remote security scan (requires RAFTER_API_KEY).")
      .enablePositionalOptions()
  );

  // The subcommand parses its own options, so these would be dropped with no sign.
  scanGroup.hook("preSubcommand", (group, subcommand) => {
    const misplaced = Object.entries(TARGET_FLAGS).filter(([name]) => group.opts()[name] !== undefined).map(([, flag]) => flag);
    if (misplaced.length) {
      console.error(`Put ${misplaced.join(", ")} after "${subcommand.name()}".`);
      process.exit(EXIT_SCAN_NOT_FOUND);
    }
  });

  scanGroup.addCommand(localCmd, { hidden: true });
  scanGroup.addCommand(remoteCmd);

  // When invoked with no subcommand, run remote scan
  scanGroup.action(async (opts, command) => {
    await runRemoteScan(opts, command.args);
  });

  return scanGroup;
}
