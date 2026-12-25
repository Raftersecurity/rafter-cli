/**
 * Characters a terminal acts on or hides: C0/C1 controls, soft hyphen, line
 * separators, zero-width, bidirectional and tag marks, and lone surrogates.
 * Same set as python/rafter_cli/core/warn_once.py.
 */
const UNSAFE = /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff\ud800-\udfff\u{e0000}-\u{e007f}]/gu;

/** What was said about each file, for the content it had then. */
const files = new Map<string, { content: string; said: Set<string> }>();
let said = new Set<string>();

/** `text` with every unsafe character written as a `\uXXXX` escape (`\u{XXXXX}` above U+FFFF). */
export function escapeUnsafe(text: string): string {
  return text.replace(UNSAFE, (c) => {
    const hex = c.codePointAt(0)!.toString(16).padStart(4, "0");
    return hex.length > 4 ? `\\u{${hex}}` : `\\u${hex}`;
  });
}

/** The warnings that follow are about this file. Once it has changed, they are due again. */
export function readingFile(path: string, content: string): void {
  let file = files.get(path);
  if (file?.content !== content) files.set(path, file = { content, said: new Set() });
  said = file!.said;
}

/**
 * Print a warning to stderr, once per content of the file it is about: one
 * command loads the config and the policy several times, and the MCP server
 * runs for days. Newlines pass; other control characters are escaped, because
 * a message may quote text from a file in the repository.
 */
export function warnOnce(message: string): void {
  if (said.has(message)) return;
  said.add(message);
  console.error(message.split("\n").map(escapeUnsafe).join("\n"));
}

/** For tests, which run many "processes" in one. */
export function resetWarnings(): void {
  files.clear();
  said = new Set();
}
