import { Command } from "commander";
import { ConfigFileError, ConfigManager, redactConfigSecrets, isSecretConfigKey, maskSecretValue } from "../../core/config-manager.js";
import { canonicalConfigKey, canonicalConfigValue, configSetError, isStringConfigKey } from "../../core/config-keys.js";
import { fmt } from "../../utils/formatter.js";

export function createConfigCommand(): Command {
  const config = new Command("config")
    .description("Manage agent configuration");

  // Show all config
  config
    .command("show")
    .description("Show current configuration")
    .action(() => {
      const manager = new ConfigManager();
      const cfg = manager.load();
      console.log(JSON.stringify(redactConfigSecrets(cfg), null, 2));
    });

  // Get specific value
  config
    .command("get")
    .description("Get a configuration value")
    .argument("<key>", "Config key (e.g., agent.riskLevel)")
    .action((key) => {
      const manager = new ConfigManager();
      const value = manager.get(canonicalConfigKey(key)) ?? manager.get(key);

      if (value === undefined) {
        console.error(`Key not found: ${key}`);
        process.exit(1);
      }

      const leaf = key.split(".").pop() ?? key;
      if (typeof value === "object") {
        console.log(JSON.stringify(redactConfigSecrets(value), null, 2));
      } else if (isSecretConfigKey(leaf) && typeof value === "string") {
        console.log(maskSecretValue(value));
      } else {
        console.log(value);
      }
    });

  // Set specific value
  config
    .command("set")
    .description("Set a configuration value")
    .argument("<key>", "Config key (e.g., agent.riskLevel)")
    .argument("<value>", "Value to set")
    .action((key, value) => {
      const manager = new ConfigManager();

      const storedKey = canonicalConfigKey(key);

      let parsedValue: any = value;
      try {
        const json = JSON.parse(value);
        if (typeof json === "string" || !isStringConfigKey(storedKey)) parsedValue = json;
      } catch {
        // Not JSON: a plain string.
      }
      parsedValue = canonicalConfigValue(storedKey, parsedValue);

      const error = configSetError(storedKey, parsedValue);
      if (error) {
        console.error(fmt.error(error));
        process.exit(2);
      }

      try {
        manager.set(storedKey, parsedValue);
      } catch (e) {
        if (!(e instanceof ConfigFileError)) throw e;
        console.error(fmt.error(e.message));
        process.exit(2);
      }
      manager.load(); // warns about what else in the file is not used
      const leaf = key.split(".").pop() ?? key;
      const echo = isSecretConfigKey(leaf) && typeof parsedValue === "string"
        ? JSON.stringify(maskSecretValue(parsedValue))
        : JSON.stringify(parsedValue);
      console.log(fmt.success(`Set ${key} = ${echo}`));
    });

  return config;
}
