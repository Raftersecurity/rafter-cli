import fs from "fs";
import path from "path";
import { RafterConfig } from "./config-schema.js";
import { getDefaultConfig, getConfigPath, getRafterDir, CONFIG_VERSION } from "./config-defaults.js";
import { loadPolicy, findPolicyFile } from "./policy-loader.js";
import { loadConfig, stripBom } from "../utils/config-file.js";
import { LeftAlone, writeUserFile } from "../utils/user-file.js";

const VALID_RISK_LEVELS = new Set(["minimal", "moderate", "aggressive"]);
const VALID_COMMAND_MODES = new Set(["allow-all", "approve-dangerous", "deny-list"]);
const VALID_LOG_LEVELS = new Set(["debug", "info", "warn", "error"]);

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

/**
 * Validate a parsed config JSON object, warning and falling back to defaults for invalid fields.
 */
/**
 * The Python CLI writes the shared config file with snake_case keys
 * (`backend.api_key`, `agent.risk_level`). Rename them to camelCase so a config
 * written by either CLI reads the same here. Component IDs under
 * `agent.components` are data, not field names, and keep their spelling.
 * Where both spellings exist, the camelCase one (Node's own) wins.
 */
function camelizeKeys(value: any, keepKeys = false): any {
  if (Array.isArray(value)) return value.map((v) => camelizeKeys(v));
  if (!value || typeof value !== "object") return value;
  const out: Record<string, any> = {};
  for (const [key, v] of Object.entries(value)) {
    const camel = keepKeys ? key : key.replace(/_([a-z0-9])/g, (_, c) => c.toUpperCase());
    if (camel !== key && camel in value) continue;
    out[camel] = camelizeKeys(v, !keepKeys && camel === "components");
  }
  return out;
}

/**
 * The docs also give this key as `scan.plus_requires_approval` in the global
 * config, and releases through 0.13.0 wrote it there. Either place turns the
 * gate on; the stray copy goes, so a later `config set ... false` holds.
 */
function adoptTopLevelPlusApproval(raw: any): void {
  const scan = raw?.scan;
  if (!scan || typeof scan !== "object" || scan.plusRequiresApproval === undefined) return;
  if (scan.plusRequiresApproval === true) {
    if (!raw.agent || typeof raw.agent !== "object") raw.agent = getDefaultConfig().agent;
    if (!raw.agent.scan || typeof raw.agent.scan !== "object") raw.agent.scan = {};
    raw.agent.scan.plusRequiresApproval = true;
  }
  delete scan.plusRequiresApproval;
  if (Object.keys(scan).length === 0) delete raw.scan;
}

function validateConfig(raw: any): RafterConfig {
  if (!raw || typeof raw !== "object") {
    console.error("Warning: config file is not a JSON object — using defaults.");
    return getDefaultConfig();
  }

  const defaults = getDefaultConfig();

  // Top-level scalars
  if (raw.version !== undefined && typeof raw.version !== "string") {
    console.error('Warning: config "version" must be a string — using default.');
    raw.version = defaults.version;
  }
  if (raw.initialized !== undefined && typeof raw.initialized !== "string") {
    console.error('Warning: config "initialized" must be a string — using default.');
    raw.initialized = defaults.initialized;
  }

  const agent = raw.agent;
  if (agent && typeof agent === "object") {
    // riskLevel
    if (agent.riskLevel !== undefined && !VALID_RISK_LEVELS.has(agent.riskLevel)) {
      console.error(`Warning: config "agent.riskLevel" must be one of: minimal, moderate, aggressive — using default.`);
      agent.riskLevel = defaults.agent!.riskLevel;
    }

    // commandPolicy
    const cp = agent.commandPolicy;
    if (cp && typeof cp === "object") {
      if (cp.mode !== undefined && !VALID_COMMAND_MODES.has(cp.mode)) {
        console.error(`Warning: config "agent.commandPolicy.mode" must be one of: allow-all, approve-dangerous, deny-list — using default.`);
        cp.mode = defaults.agent!.commandPolicy.mode;
      }
      if (cp.blockedPatterns !== undefined && (!Array.isArray(cp.blockedPatterns) || !cp.blockedPatterns.every((v: any) => typeof v === "string"))) {
        console.error('Warning: config "agent.commandPolicy.blockedPatterns" must be an array of strings — using default.');
        cp.blockedPatterns = [...defaults.agent!.commandPolicy.blockedPatterns];
      }
      if (cp.allowedPatterns !== undefined && (!Array.isArray(cp.allowedPatterns) || !cp.allowedPatterns.every((v: any) => typeof v === "string"))) {
        console.error('Warning: config "agent.commandPolicy.allowedPatterns" must be an array of strings — using default.');
        cp.allowedPatterns = [...(defaults.agent!.commandPolicy.allowedPatterns ?? [])];
      }
      if (cp.requireApproval !== undefined && (!Array.isArray(cp.requireApproval) || !cp.requireApproval.every((v: any) => typeof v === "string"))) {
        console.error('Warning: config "agent.commandPolicy.requireApproval" must be an array of strings — using default.');
        cp.requireApproval = [...defaults.agent!.commandPolicy.requireApproval];
      }
      if (cp.allowProjectOverride !== undefined && typeof cp.allowProjectOverride !== "boolean") {
        console.error('Warning: config "agent.commandPolicy.allowProjectOverride" must be a boolean — ignoring (project policies cannot loosen command policy).');
        delete cp.allowProjectOverride;
      }
    }

    // audit
    const audit = agent.audit;
    if (audit && typeof audit === "object") {
      if (audit.retentionDays !== undefined && (typeof audit.retentionDays !== "number" || isNaN(audit.retentionDays))) {
        console.error('Warning: config "agent.audit.retentionDays" must be a number — using default.');
        audit.retentionDays = defaults.agent!.audit.retentionDays;
      }
      if (audit.logLevel !== undefined && !VALID_LOG_LEVELS.has(audit.logLevel)) {
        console.error(`Warning: config "agent.audit.logLevel" must be one of: debug, info, warn, error — using default.`);
        audit.logLevel = defaults.agent!.audit.logLevel;
      }
    }

    // outputFiltering
    const of = agent.outputFiltering;
    if (of && typeof of === "object") {
      if (of.redactSecrets !== undefined && typeof of.redactSecrets !== "boolean") {
        console.error('Warning: config "agent.outputFiltering.redactSecrets" must be a boolean — using default.');
        of.redactSecrets = defaults.agent!.outputFiltering.redactSecrets;
      }
      if (of.blockPatterns !== undefined && typeof of.blockPatterns !== "boolean") {
        console.error('Warning: config "agent.outputFiltering.blockPatterns" must be a boolean — using default.');
        of.blockPatterns = defaults.agent!.outputFiltering.blockPatterns;
      }
    }

    // scan.customPatterns — validate regex compilation
    const scan = agent.scan;
    if (scan && typeof scan === "object") {
      if (scan.excludePaths !== undefined && (!Array.isArray(scan.excludePaths) || !scan.excludePaths.every((v: any) => typeof v === "string"))) {
        console.error('Warning: config "agent.scan.excludePaths" must be an array of strings — using default.');
        delete scan.excludePaths;
      }
      if (Array.isArray(scan.customPatterns)) {
        scan.customPatterns = scan.customPatterns.filter((p: any) => {
          if (!p || typeof p !== "object" || typeof p.name !== "string" || !p.name || typeof p.regex !== "string" || !p.regex) {
            console.error(`Warning: skipping malformed scan.customPatterns entry — must have name and regex.`);
            return false;
          }
          try {
            new RegExp(p.regex);
          } catch {
            console.error(`Warning: skipping custom pattern "${p.name}" — invalid regex.`);
            return false;
          }
          return true;
        });
      }
      if (scan.autoUpdateBetterleaks !== undefined && typeof scan.autoUpdateBetterleaks !== "boolean") {
        console.error('Warning: config "agent.scan.autoUpdateBetterleaks" must be a boolean — using default.');
        delete scan.autoUpdateBetterleaks;
      }
      if (scan.plusRequiresApproval !== undefined && typeof scan.plusRequiresApproval !== "boolean") {
        console.error('Warning: config "agent.scan.plusRequiresApproval" must be a boolean — using default.');
        delete scan.plusRequiresApproval;
      }
    }
  }

  return raw as RafterConfig;
}

let warnedProjectLogPath = false;

export class ConfigManager {
  private configPath: string;

  constructor(configPath?: string) {
    this.configPath = configPath || getConfigPath();
  }

  /**
   * Load config from disk, creating default if it doesn't exist
   */
  load(): RafterConfig {
    if (!fs.existsSync(this.configPath)) {
      return getDefaultConfig();
    }

    try {
      const content = stripBom(fs.readFileSync(this.configPath, "utf-8"));
      const parsed = JSON.parse(content);
      const raw = camelizeKeys(parsed);
      adoptTopLevelPlusApproval(raw);
      const config = validateConfig(raw);

      // Migrate config if needed
      return this.migrate(config);
    } catch (e) {
      console.error(`Failed to load config from ${this.configPath}: ${e}`);
      return getDefaultConfig();
    }
  }

  /**
   * Save config to disk
   */
  save(config: RafterConfig): void {
    // Ensure directory exists (0700 — the dir can hold credentials/audit log).
    const dir = path.dirname(this.configPath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    }

    // Write config 0600 — it may hold a backend API key. writeFileSync's `mode`
    // only applies when the file is *created*, so chmod existing files too.
    try {
      loadConfig(this.configPath);
      writeUserFile(this.configPath, JSON.stringify(config, null, 2), { copy: false, mode: 0o600 });
    } catch (e) {
      if (!(e instanceof LeftAlone)) throw e;
      // Defaults stand in for what could not be read; they must not replace it.
      console.error(e.message);
      return;
    }
    try {
      fs.chmodSync(this.configPath, 0o600);
    } catch {
      // Best effort — chmod is a no-op/throws on some platforms (e.g. Windows).
    }
  }

  /**
   * Update specific config values
   */
  update(updates: Partial<RafterConfig>): RafterConfig {
    const config = this.load();
    const merged = this.deepMerge(config, updates);
    this.save(merged);
    return merged;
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
   * Set a specific config value by path
   */
  set(keyPath: string, value: any): void {
    const config = this.load();
    const keys = keyPath.split(".");
    let current: any = config;

    for (let i = 0; i < keys.length - 1; i++) {
      const key = keys[i];
      if (!(key in current)) {
        current[key] = {};
      }
      current = current[key];
    }

    const lastKey = keys[keys.length - 1];
    current[lastKey] = value;

    this.save(config);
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
    if (!fs.existsSync(this.configPath)) {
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
    const policy = loadPolicy(baseDir);
    if (!policy) return config;

    // Ensure agent block exists, AND that commandPolicy inside it does.
    //
    // Checking only for `agent` was not enough. A config file that carries an
    // `agent` block without a `commandPolicy` key — a partial or hand-edited
    // ~/.rafter/config.json, which is a normal thing to have — reaches the
    // assignments below and throws
    //   TypeError: Cannot set properties of undefined (setting 'mode')
    // the moment the repo also has a .rafter.yml with a command_policy block.
    // Found 2026-09-10 by an end-to-end test that loads a real config instead
    // of a stub; the stubbed unit tests could not see it.
    const agentDefaults = getDefaultConfig().agent!;
    if (!config.agent) {
      config.agent = agentDefaults;
    }
    if (!config.agent.commandPolicy) {
      config.agent.commandPolicy = { ...agentDefaults.commandPolicy };
    }

    // Risk level
    if (policy.riskLevel && config.agent) {
      config.agent.riskLevel = policy.riskLevel as any;
    }

    // Command policy — the global config is a FLOOR the project may raise but
    // never lower. See `mergeCommandPolicy` (sable-nz4y).
    if (policy.commandPolicy && config.agent) {
      mergeCommandPolicy(config.agent.commandPolicy, policy.commandPolicy, this.allowsProjectOverride());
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
      // value is ignored, with a warning, logged once per process.
      if (policy.audit.logPath && !warnedProjectLogPath) {
        warnedProjectLogPath = true;
        console.error(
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
   * Migrate config to latest version
   */
  private migrate(config: RafterConfig): RafterConfig {
    let dirty = false;

    if (config.version !== CONFIG_VERSION) {
      config.version = CONFIG_VERSION;
      dirty = true;
    }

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
      const fixed = approval.map(p => badToGood[p] ?? p);
      if (fixed.some((p, i) => p !== approval[i])) {
        config.agent!.commandPolicy!.requireApproval = fixed;
        dirty = true;
      }
    }

    if (dirty) {
      this.save(config);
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
      console.error(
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
    console.error(
      `Warning: project policy sets agent.commandPolicy.allowed_patterns, which can only loosen command policy — ignoring. Set agent.commandPolicy.allowProjectOverride: true in your global config to allow project policies to loosen command policy.`
    );
  }
}
