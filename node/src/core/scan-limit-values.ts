/**
 * The values `scan.cooldown` and `scan.monthly_cap` take, in the config and in
 * `.rafter.yml`. Same rules as python/rafter_cli/core/scan_limits.py.
 *
 * Each parser gives a number, `null` for "no limit", or `undefined` for a value
 * that means nothing. `false` is what YAML 1.1 makes of `off`.
 */
export const COOLDOWN_EXPECTED = 'a time such as "30m", "24h" or "7d" (at most 365d), or "off"';
export const MONTHLY_CAP_EXPECTED = 'a whole number of scans, or "off"';

const UNIT_SECONDS: Record<string, number> = { m: 60, h: 3600, d: 86_400 };
const MAX_COOLDOWN_SECONDS = 365 * 86_400;
const MAX_MONTHLY_CAP = 1_000_000;

const isOff = (value: unknown) => value === "off" || value === false;

/** The cooldown in seconds. */
export function parseCooldown(value: unknown): number | null | undefined {
  if (isOff(value)) return null;
  const m = typeof value === "string" ? /^([1-9][0-9]{0,5})([mhd])$/.exec(value) : null;
  if (!m) return undefined;
  const seconds = Number(m[1]) * UNIT_SECONDS[m[2]];
  return seconds <= MAX_COOLDOWN_SECONDS ? seconds : undefined;
}

export function parseMonthlyCap(value: unknown): number | null | undefined {
  if (isOff(value)) return null;
  return Number.isInteger(value) && (value as number) >= 0 && (value as number) <= MAX_MONTHLY_CAP
    ? value as number : undefined;
}

const OFF = /^(?:off|no|false)$/i;
const ON = /^(?:on|yes|true)$/i;

/**
 * A limit from the text that stands in `.rafter.yml`. The two CLIs' YAML
 * parsers disagree on `yes`, `off`, `010` and `1_0`, so neither decides.
 */
export function limitAsWritten(key: string, text: unknown): unknown {
  if (typeof text !== "string") return text;
  if (key === "require_approval") return ON.test(text) ? true : OFF.test(text) ? false : text;
  if (OFF.test(text)) return "off";
  return key === "monthly_cap" && /^[0-9]{1,9}$/.test(text) ? Number(text) : text;
}

/** The value that allows fewer scans: the longer cooldown, the lower cap. "No limit" loses to any limit. */
function stricter(parse: (v: unknown) => number | null | undefined, wins: (a: number, b: number) => boolean) {
  return (values: unknown[]): any => values.reduce((best, v) => {
    const [a, b] = [parse(best), parse(v)];
    return b != null && (a == null || wins(b, a)) ? v : best;
  });
}
export const strictestCooldown = stricter(parseCooldown, (a, b) => a > b);
export const strictestMonthlyCap = stricter(parseMonthlyCap, (a, b) => a < b);

export interface ScanLimitSettings {
  cooldown?: string | false;
  monthlyCap?: number | "off" | false;
  requireApproval?: boolean;
}

/** Tighten `target` with the limits of a project policy, which can never loosen them. */
export function tightenScanLimits(target: ScanLimitSettings, policy: ScanLimitSettings): void {
  if (policy.cooldown !== undefined) target.cooldown = strictestCooldown([target.cooldown, policy.cooldown]);
  if (policy.monthlyCap !== undefined) target.monthlyCap = strictestMonthlyCap([target.monthlyCap, policy.monthlyCap]);
  if (policy.requireApproval === true) target.requireApproval = true;
}
