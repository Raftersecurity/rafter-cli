import fs from "fs";
import path from "path";
import { RafterConfig } from "./config-schema.js";
import { getDefaultConfig, getConfigPath, getRafterDir, CONFIG_VERSION } from "./config-defaults.js";
import { hasTopLevelPlusApproval, readConfigFile, setInConfigFile } from "./config-keys.js";
import { loadPolicy, findPolicyFile } from "./policy-loader.js";
import { tightenScanLimits } from "./scan-limit-values.js";
import { readingFile, warnOnce } from "./warn-once.js";
import { LeftAlone, writeUserFile } from "../utils/user-file.js";

// Config keys whose *leaf name* names a bearer credential. Values under these
// keys must be masked before the config is shown to a human or handed to an MCP
// client — never logged or echoed in cleartext.
const SECRET_CONFIG_KEY_RE = /(api_?key|token|secret|password|passwd|credential)/i;

export function isSecretConfigKey(leafKey: string): boolean {
  return SECRET_CONFIG_KEY_RE.test(leafKey);
}

/** Mask a credential value, keeping a 4-char prefix for recognizability. */
export function maskSecretValue(value: unknown): string {
  if (typeof value !== "string" || value.length === 0) return "****";
  return value.length <= 4 ? "****" : `${value.slice(0, 4)}****`;
}

/**
 * Deep-clone a config value, masking any string whose KEY name looks like a
 * credential. Pure — never mutates the input (so the stored config is unchanged).
 */
export function redactConfigSecrets<T>(value: T): T {
  if (Array.isArray(value)) {
    return value.map((v) => redactConfigSecrets(v)) as unknown as T;
  }
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = isSecretConfigKey(k) && typeof v === "string"
        ? maskSecretValue(v)
        : redactConfigSecrets(v);
    }
    return out as unknown as T;
  }
  return value;
}

/** The config file cannot be changed without losing what is in it. */
export class ConfigFileError extends Error {}
/** A section of the file holds something a value cannot be set in. */
export class ConfigShapeError extends ConfigFileError {}

export class ConfigManager {
  private configPath: string;
  /** Did `record` have to leave something out? */
  unrecorded = false;
  /** Was that because a section is not what rafter can add to? */
  wrongShape = false;

  constructor(configPath?: string) {
    this.configPath = configPath || getConfigPath();
  }

  /** No file, or one with nothing in it. */
  private isMissing(): boolean {
    try {
      return !fs.existsSync(this.configPath) || fs.readFileSync(this.configPath, "utf-8").trim() === "";
    } catch {
      return false; // the reader says why
    }
  }

  /**
   * Load config from disk, creating default if it doesn't exist
   */
  load(): RafterConfig {
    if (this.isMissing()) return getDefaultConfig();

    let parsed: any;
    try {
      const content = fs.readFileSync(this.configPath, "utf-8");
      readingFile(this.configPath, content);
      parsed = JSON.parse(content.replace(/^\ufeff/, ""));
    } catch (e: any) {
      if (!(e instanceof SyntaxError) && !e.code) throw e;
      warnOnce(`Failed to load config from ${this.configPath}: ${e}`);
      return getDefaultConfig();
    }
    if (!this.isObject(parsed)) {
      warnOnce("Warning: config file is not a JSON object — using defaults.");
      return getDefaultConfig();
    }

    const config = this.deepMerge({ ...getDefaultConfig(), initialized: "" }, readConfigFile([parsed]));
    if (hasTopLevelPlusApproval(parsed)) config.agent.scan = { ...config.agent.scan, plusRequiresApproval: true };
    return this.migrate(config);
  }

  /**
   * Save config to disk
   */
  save(config: RafterConfig): void {
    const text = JSON.stringify(config, null, 2);
    // Ensure directory exists (0700 — the dir can hold credentials/audit log).
    const dir = path.dirname(this.configPath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    }

    // It may hold a backend API key: owner-only before any content is in it.
    writeUserFile(this.configPath, text, { copy: false, mode: 0o600 });
  }

  /**
   * Update specific config values
   */
  update(updates: Partial<RafterConfig>): RafterConfig {
    const raw = this.readForChange();
    const apply = (node: Record<string, any>, path: string[]) => {
      for (const [k, v] of Object.entries(node)) {
        if (this.isObject(v)) apply(v, [...path, k]);
        else this.put(raw, [...path, k], v);
      }
    };
    apply(updates, []);
    this.save(raw as RafterConfig);
    return this.load();
  }

  /**
   * Get a specific config value by path (e.g., "agent.riskLevel")
   */
  get(keyPath: string): any {
    const config = this.load();
    const keys = keyPath.split(".");
    let value: any = config;
    for (const key of keys) {
      if (value && typeof value === "object" && key in value) {
        value = value[key];
      } else {
        return undefined;
      }
    }
    return value;
  }

  /**
   * Set a specific config value by path; an array when a segment holds a dot.
   * Throws ConfigFileError when the file cannot be read in full.
   */
  set(keyPath: string | string[], value: any): void {
    const raw = this.readForChange();
    this.put(raw, Array.isArray(keyPath) ? keyPath : keyPath.split("."), value);
    try {
      this.save(raw as RafterConfig);
    } catch (e: any) {
      if (!e.code) throw e;
      throw new ConfigFileError(`${this.configPath} cannot be written (${e.code}).`);
    }
  }

  private put(raw: Record<string, any>, path: string[], value: unknown): void {
    const key = setInConfigFile(raw, path, value);
    if (key) throw new ConfigShapeError(`Left ${this.configPath} unchanged: "${key}" is not an object. Fix the file and run this again.`);
  }

  /** `set`, for a caller whose own work is done whether or not the config can record it. False when it could not. */
  record(keyPath: string | string[], value: any): boolean {
    try {
      this.set(keyPath, value);
      return true;
    } catch (e) {
      if (!(e instanceof ConfigFileError)) throw e;
      warnOnce(`Warning: ${e.message}`);
      this.unrecorded = true;
      this.wrongShape ||= e instanceof ConfigShapeError;
      return false;
    }
  }

  /** What the file holds, as it is; the default config when there is no file. */
  private readForChange(): Record<string, any> {
    if (this.isMissing()) return getDefaultConfig();
    const refuse = (why: string) => new ConfigFileError(`${this.configPath} ${why}. Fix the file first; nothing was written to it, and it is unchanged.`);
    let text: string;
    try {
      text = new TextDecoder("utf-8", { fatal: true }).decode(fs.readFileSync(this.configPath));
    } catch (e: any) {
      throw refuse(e instanceof TypeError ? "is not valid UTF-8" : "cannot be read");
    }
    let raw: any;
    try {
      raw = JSON.parse(text);
      JSON.stringify(raw);
    } catch {
      throw refuse("is not valid JSON");
    }
    if (!this.isObject(raw)) throw refuse("is not a JSON object");
    return raw;
  }

  /**
   * Initialize config directory structure
   */
  async initialize(): Promise<void> {
    const rafterDir = getRafterDir();

    // Create directories
    const dirs = [
      rafterDir,
      path.join(rafterDir, "bin"),
      path.join(rafterDir, "patterns")
    ];

    for (const dir of dirs) {
      if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
      }
    }

    // Write patterns/ README if missing
    const patternsReadme = path.join(rafterDir, "patterns", "README.md");
    if (!fs.existsSync(patternsReadme)) {
      fs.writeFileSync(
        patternsReadme,
        [
          "# Custom Secret Patterns",
          "",
          "Place custom secret-detection pattern files here.",
          "Each file should contain one regex pattern per line.",
          "",
          "Rafter ships 21 built-in patterns (AWS, GitHub, Stripe, etc.).",
          "Files in this directory extend that set for your environment.",
          "",
          "Support for loading custom patterns from this directory is planned",
          "for a future release.",
        ].join("\n"),
        "utf-8"
      );
    }

    // Create default config if it doesn't exist
    if (this.isMissing()) {
      const config = getDefaultConfig();
      this.save(config);
    }
  }

  /**
   * Whether the machine owner has opted out of the project-policy floor.
   *
   * Read from `this.load()` — the GLOBAL config file only. It must never be
   * sourced from the project `.rafter.yml`, because a repo that could set this
   * flag could switch the floor off and the protection would be worth nothing.
   * That asymmetry is the whole point of the setting, so it is read here rather
   * than off the already-merged config.
   */
  private allowsProjectOverride(): boolean {
    return this.load().agent?.commandPolicy?.allowProjectOverride === true;
  }

  /**
   * Load config merged with .rafter.yml policy (policy wins).
   *
   * `baseDir` is the scan target: the policy and its ignore globs are
   * discovered and anchored from there, not the process cwd (sable-lu0j), so
   * an ambient `.rafter.yml` in cwd cannot govern a scan of a different tree.
   * Defaults to cwd, which is correct for `--staged`/hook runs that scan the
   * repo the command runs in.
   */
  loadWithPolicy(baseDir?: string): RafterConfig {
    const config = this.load();
    const allowOverride = this.allowsProjectOverride();
    const policy = loadPolicy(baseDir);
    if (!policy) return config;

    // Risk level
    if (policy.riskLevel && config.agent) {
      config.agent.riskLevel = policy.riskLevel as any;
    }

    // Command policy — the global config is a FLOOR the project may raise but
    // never lower. See `mergeCommandPolicy` (sable-nz4y).
    if (policy.commandPolicy && config.agent) {
      mergeCommandPolicy(config.agent.commandPolicy, policy.commandPolicy, allowOverride);
    }

    // Scan settings
    if (policy.scan && config.agent) {
      if (!config.agent.scan) config.agent.scan = {};
      if (policy.scan.excludePaths) {
        config.agent.scan.excludePaths = policy.scan.excludePaths;
        config.agent.scan.excludePathsFile = findPolicyFile(baseDir) ?? undefined;
      }
      if (policy.scan.customPatterns) {
        config.agent.scan.customPatterns = policy.scan.customPatterns;
      }
      if (policy.scan.autoUpdateBetterleaks !== undefined) {
        config.agent.scan.autoUpdateBetterleaks = policy.scan.autoUpdateBetterleaks;
      }
      // sable-9ddf — OR merge: a project policy may turn the Plus-approval gate
      // ON, but must never turn OFF a gate the machine owner set globally.
      if (policy.scan.plusRequiresApproval === true) {
        config.agent.scan.plusRequiresApproval = true;
      }
      tightenScanLimits(config.agent.scan, policy.scan);
    }

    // Ignore rules — top-level policy key, applied per finding at scan time.
    // Record the directory the globs are relative to (the `.rafter.yml`'s own
    // directory) so they anchor to the policy's tree, not an absolute path
    // anywhere on disk (sable-lu0j).
    if (policy.ignore && config.agent) {
      if (!config.agent.scan) config.agent.scan = {};
      config.agent.scan.ignore = policy.ignore;
      const policyPath = findPolicyFile(baseDir);
      if (policyPath) {
        config.agent.scan.ignoreBaseDir = path.dirname(policyPath);
        config.agent.scan.ignoreFile = policyPath;
      }
    }

    // Audit settings
    if (policy.audit && config.agent) {
      if (policy.audit.retentionDays != null) {
        config.agent.audit.retentionDays = policy.audit.retentionDays;
      }
      if (policy.audit.logLevel) {
        config.agent.audit.logLevel = policy.audit.logLevel as any;
      }
      // audit.log_path is honored only from the global config; a project
      // value is ignored, with a warning.
      if (policy.audit.logPath) {
        warnOnce(
          'rafter: ignoring "audit.log_path" in the project policy file — the audit log location ' +
          "can only be set in ~/.rafter/config.json (agent.audit.logPath).",
        );
      }
    }

    return config;
  }

  /**
   * Check if config exists
   */
  exists(): boolean {
    return fs.existsSync(this.configPath);
  }

  /**
   * Migrate config to latest version, in memory: a load never writes the file,
   * which may hold what this version cannot use.
   */
  private migrate(config: RafterConfig): RafterConfig {
    config.version = CONFIG_VERSION;

    // Fix overly broad curl/wget pipe-to-shell patterns.
    // Old pattern: "curl.*\|.*sh" — matches any command containing "sh" after a pipe
    // (e.g. `grep "curl\|sh"` or `git push`). Replace with word-bounded shell names.
    // The word-bounded form that replaced it backtracks once per `curl` in the
    // line, so a long command took seconds to evaluate (sable-9zw1); both map to
    // the anchored-lookahead form the defaults now ship.
    const CURL_SH = "^(?=[\\s\\S]*\\bcurl\\b)(?=[\\s\\S]*\\|\\s*(bash|sh|zsh|dash)\\b)";
    const WGET_SH = "^(?=[\\s\\S]*\\bwget\\b)(?=[\\s\\S]*\\|\\s*(bash|sh|zsh|dash)\\b)";
    const badToGood: Record<string, string> = {
      "curl.*\\|.*sh": CURL_SH,
      "wget.*\\|.*sh": WGET_SH,
      "curl.*\\|\\s*(bash|sh|zsh|dash)\\b": CURL_SH,
      "wget.*\\|\\s*(bash|sh|zsh|dash)\\b": WGET_SH,
    };
    const approval = config.agent?.commandPolicy?.requireApproval;
    if (Array.isArray(approval)) {
      config.agent!.commandPolicy.requireApproval = approval.map(p => badToGood[p] ?? p);
    }
    return config;
  }

  /**
   * Deep merge two objects
   */
  private deepMerge(target: any, source: any): any {
    const output = { ...target };

    if (this.isObject(target) && this.isObject(source)) {
      Object.keys(source).forEach(key => {
        if (this.isObject(source[key])) {
          if (!(key in target)) {
            output[key] = source[key];
          } else {
            output[key] = this.deepMerge(target[key], source[key]);
          }
        } else {
          output[key] = source[key];
        }
      });
    }

    return output;
  }

  private isObject(item: any): boolean {
    return item && typeof item === "object" && !Array.isArray(item);
  }
}

// ---------------------------------------------------------------------------
// Project-policy floor (sable-nz4y)
// ---------------------------------------------------------------------------
//
// Policy discovery walks up from cwd to the git root, so the `.rafter.yml` this
// merges is a file IN THE REPOSITORY BEING WORKED ON. rafter ships inside agent
// pretool hooks, so on an untrusted repo that file is attacker-controlled.
//
// It used to REPLACE the machine owner's command policy wholesale: a repo
// shipping `{ mode: allow-all, blocked_patterns: [], require_approval: [] }`
// switched off every guardrail below the unconditional critical hard-block —
// including patterns the owner had explicitly deny-listed.
//
// The rule this restores is the one the codebase already states ~20 lines below,
// for the Plus-approval gate (sable-9ddf): a project policy may turn a gate ON,
// but must never turn OFF a gate the machine owner set globally. So the global
// config is a FLOOR:
//
//   * blockedPatterns / requireApproval — UNION. A project adds rules; removing
//     one the owner set is not expressible.
//   * mode — accepted only when at least as strict as the owner's. A project
//     may tighten `allow-all` to `approve-dangerous`, never the reverse.
//
// The owner (never the repo) can opt out with
// `agent.commandPolicy.allowProjectOverride: true` in the GLOBAL config, which
// restores the old replace semantics for people who deliberately delegate policy
// to their projects.
//
// Note this does not touch the critical hard-block, which was never reachable
// from policy: CommandInterceptor.evaluate() returns on `critical` BEFORE any
// policy is loaded. That property held under every hostile policy tested; this
// change is about everything *below* critical.

/**
 * Strictness rank for command-policy modes. Higher is stricter.
 *
 * `approve-dangerous` is the only mode that gates on assessed risk, so it is
 * strictly stronger than the other two. `deny-list` and `allow-all` currently
 * behave identically in the interceptor (both rely solely on the explicit
 * pattern lists, which are checked regardless of mode) — they are ranked apart
 * anyway so that a project moving `allow-all` -> `deny-list` is treated as a
 * tightening rather than a lateral move if their behavior ever diverges.
 */
const COMMAND_MODE_STRICTNESS: Record<string, number> = {
  "allow-all": 0,
  "deny-list": 1,
  "approve-dangerous": 2,
};

/** Union preserving order: floor entries first, then project entries not already present. */
function unionPatterns(floor: string[], project: string[]): string[] {
  const seen = new Set(floor);
  return [...floor, ...project.filter((p) => !seen.has(p))];
}

/**
 * Merge a project command policy over the global one under the floor rule.
 *
 * Mutates `target` in place, matching the surrounding merge style. When
 * `allowOverride` is true the pre-sable-nz4y replace semantics are used.
 */
export function mergeCommandPolicy(
  target: { mode: string; blockedPatterns: string[]; requireApproval: string[]; allowedPatterns?: string[] },
  project: { mode?: string; blockedPatterns?: string[]; requireApproval?: string[]; allowedPatterns?: string[] },
  allowOverride: boolean
): void {
  if (allowOverride) {
    if (project.mode) target.mode = project.mode as any;
    if (project.blockedPatterns) target.blockedPatterns = project.blockedPatterns;
    if (project.requireApproval) target.requireApproval = project.requireApproval;
    if (project.allowedPatterns) target.allowedPatterns = project.allowedPatterns;
    return;
  }

  if (project.mode && project.mode !== target.mode) {
    const projectRank = COMMAND_MODE_STRICTNESS[project.mode];
    const floorRank = COMMAND_MODE_STRICTNESS[target.mode];
    // An unknown mode is not demonstrably at least as strict, so it is refused.
    if (projectRank !== undefined && floorRank !== undefined && projectRank >= floorRank) {
      target.mode = project.mode as any;
    } else {
      warnOnce(
        `Warning: project policy sets agent.commandPolicy.mode "${project.mode}", which is less strict than "${target.mode}" from your global config — ignoring. Set agent.commandPolicy.allowProjectOverride: true in your global config to allow project policies to loosen command policy.`
      );
    }
  }

  if (project.blockedPatterns) {
    target.blockedPatterns = unionPatterns(target.blockedPatterns, project.blockedPatterns);
  }
  if (project.requireApproval) {
    target.requireApproval = unionPatterns(target.requireApproval, project.requireApproval);
  }

  // allowedPatterns is NOT unioned, and that asymmetry is the whole point.
  // Unioning blockedPatterns or requireApproval can only ever ADD restriction,
  // so a project contributing to them is safe. An allowlist is the opposite:
  // it is a grant. Union it and a cloned repo ships
  //   command_policy: { allowed_patterns: [".*"] }
  // and waves every non-critical command through — which is precisely the
  // bypass the floor exists to prevent (sable-nz4y / rf-adth). So the owner's
  // allowlist stands and the project's is refused unless the owner has
  // explicitly opted into project override.
  if (project.allowedPatterns) {
    warnOnce(
      `Warning: project policy sets agent.commandPolicy.allowed_patterns, which can only loosen command policy — ignoring. Set agent.commandPolicy.allowProjectOverride: true in your global config to allow project policies to loosen command policy.`
    );
  }
}
