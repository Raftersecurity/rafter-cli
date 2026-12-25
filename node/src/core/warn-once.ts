/**
 * Characters a terminal acts on or hides: C0/C1 controls, line separators,
 * zero-width and bidirectional marks, and lone surrogates. Same set as
 * python/rafter_cli/core/warn_once.py.
 */
const UNSAFE = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff\ud800-\udfff]/gu;

const seen = new Set<string>();

/** `text` with every unsafe character written as a `\uXXXX` escape. */
export function escapeUnsafe(text: string): string {
  return text.replace(UNSAFE, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
}

/**
 * Print a warning to stderr, once per process: one command loads the config
 * and the policy several times. Newlines pass; other control characters are
 * escaped, because a message may quote text from a file in the repository.
 */
export function warnOnce(message: string): void {
  if (seen.has(message)) return;
  seen.add(message);
  console.error(message.split("\n").map(escapeUnsafe).join("\n"));
}

/** For tests, which run many "processes" in one. */
export function resetWarnings(): void {
  seen.clear();
}
