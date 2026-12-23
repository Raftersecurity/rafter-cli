import { createInterface } from "readline";

/**
 * Ask a question and resolve to the line typed, or `null` if input ends
 * (Ctrl-D, closed stdin) before a line arrives.
 */
export function askLine(
  question: string,
  input: NodeJS.ReadableStream = process.stdin,
  output: NodeJS.WritableStream = process.stderr,
): Promise<string | null> {
  const rl = createInterface({ input, output });
  return new Promise((resolve) => {
    // rl.close() emits "close" synchronously, so the answer must settle the
    // promise before close runs, or the EOF path wins and the answer is lost.
    rl.once("close", () => resolve(null));
    rl.question(question, (answer) => {
      resolve(answer);
      rl.close();
    });
  });
}

/**
 * Ask a yes/no question on stderr (keeps stdout clean for JSON output) and
 * resolve to a boolean. An empty answer resolves to `defaultYes`; end of
 * input resolves to false.
 *
 * Callers MUST gate this on `process.stdin.isTTY` — with no TTY the readline
 * prompt has no interactive input and would hang waiting for a line.
 */
export async function askYesNo(
  question: string,
  defaultYes = true,
  input: NodeJS.ReadableStream = process.stdin,
  output: NodeJS.WritableStream = process.stderr,
): Promise<boolean> {
  const suffix = defaultYes ? "[Y/n]" : "[y/N]";
  const answer = await askLine(`  ${question} ${suffix} `, input, output);
  if (answer === null) return false;
  const trimmed = answer.trim().toLowerCase();
  if (trimmed === "") return defaultYes;
  return trimmed === "y" || trimmed === "yes";
}
