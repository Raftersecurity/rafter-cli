import { Command } from "commander";
import { createHookPretoolCommand } from "./pretool.js";
import { createHookPosttoolCommand } from "./posttool.js";
import { leaveOutUnknownKeys } from "../../core/policy-loader.js";

export function createHookCommand(): Command {
  const hook = new Command("hook")
    .description("Hook handlers for agent platform integration")
    .hook("preAction", leaveOutUnknownKeys);

  hook.addCommand(createHookPretoolCommand());
  hook.addCommand(createHookPosttoolCommand());

  return hook;
}
