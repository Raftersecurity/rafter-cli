/**
 * Strict command mode (`commandPolicy.strict`): find a program the command does
 * not write out, so the interceptor can ask for approval.
 *
 * The risk patterns read what is written, so they can only judge a program that
 * is. This module asks the narrower question the patterns cannot: is every
 * program in the command line spelled literally? It parses the line itself
 * instead of reusing the sanitizer's tokenizer, which drops the difference
 * between `'$x'` and `"$x"` and does not follow compound commands. Anything it
 * cannot parse is held, never passed.
 *
 * Kept in step with python/rafter_cli/core/strict_mode.py; both run
 * fixtures/battery/strict-mode-battery.json.
 */
import {
  decodeAnsiCStringAt,
  execName,
  PACKAGE_RUNNERS,
  RAFTER_EXECS,
  RAFTER_PACKAGE,
  SHELL_EXECS,
  TEXT_EXECS,
} from "./risk-rules.js";

/** What strict mode holds a command for: the dynamic word, or null when the command does not parse. */
export interface StrictFinding {
  word: string | null;
}

/** Thrown to leave the parse at the first finding. */
class Held {
  constructor(readonly word: string | null) {}
}

/** Bound on nesting, so a crafted command cannot exhaust the stack. */
const MAX_DEPTH = 40;

/**
 * Brackets around an expansion kept in a word's text. A shell expands `"$x"`
 * before `sh -c` reads it, so when the text is parsed again as a script the
 * expansion must still count as one, even inside that script's single quotes.
 */
const MARK = "\x01";
const MARK_END = "\x02";
const MARKED = /\x01[^\x02]*\x02/g;

interface Word {
  /** Source text, for the message. */
  raw: string;
  /** The word with its quotes removed and each expansion marked. */
  text: string;
  /** Unquoted characters only (quoted ones are "_"), for glob and brace checks. */
  shape: string;
  /** Whether the word spells characters with `$'…'` escapes. */
  escapes: boolean;
  end: number;
}

interface Heredoc {
  delimiter: string;
  stripTabs: boolean;
  expands: boolean;
  owner: Owner;
}

/** A command, for the here-documents that outlive its parse. */
interface Owner {
  /** Whether it runs the program it reads on stdin (`bash <<EOF`). */
  runsStdin: boolean;
}

const ASSIGNMENT = /^[A-Za-z_][A-Za-z0-9_]*(?:\[(?:\x01[^\x02]*\x02|[^\]\x01])*\])?\+?=/;
const ARRAY_ASSIGNMENT = /^[A-Za-z_][A-Za-z0-9_]*\+?=$/;
const REDIRECT = /&>>?|<<<|<<-?|<>|<&|<(?!\()|>>|>\||>&|>(?!\()/y;
const REDIRECT_FD = /^(?:[0-9]+|\{[A-Za-z_][A-Za-z0-9_]*\})$/;
const FUNCTION_PARENS = /\([ \t]*\)/y;
const COPROC_NAME = /[ \t]+[A-Za-z_][A-Za-z0-9_]*(?=[ \t]+[{(])/y;
const TEST_END = /\]\](?=[ \t\n\r;&|)]|$)/y;
const CASE_END = /esac(?=[ \t\n\r;&|)]|$)/y;

/** Reserved words a command follows directly. */
const COMMAND_KEYWORDS = new Set([
  "if", "then", "elif", "else", "fi", "while", "until", "do", "done", "{", "}", "!",
]);

interface OptionSpec {
  /** Short options that take a value, attached or as the next word. */
  short?: string;
  /** Short options whose value can only be attached. */
  attached?: string;
  long?: string[];
  /** Whether options may follow operands. */
  permute?: boolean;
}

interface WrapperSpec extends OptionSpec {
  /** Operands before the command: timeout's duration, chrt's priority. */
  operands?: number;
  /** Options with which the wrapper runs no command. */
  query?: string[];
}

/** Commands that run the command after them, with the options that take a value. */
const WRAPPERS = new Map<string, WrapperSpec>([
  ["sudo", {
    short: "ugpCcDRrTtUh",
    long: ["--user", "--group", "--prompt", "--close-from", "--chdir", "--chroot", "--role", "--type",
      "--command-timeout", "--other-user", "--host"],
    query: ["e", "--edit", "l", "--list", "v", "--validate"],
  }],
  ["doas", { short: "uC" }],
  ["nohup", {}],
  ["setsid", {}],
  ["unbuffer", {}],
  ["builtin", {}],
  ["noglob", {}],
  ["nocorrect", {}],
  ["command", { query: ["v", "V"] }],
  ["exec", { short: "a" }],
  ["time", { short: "fo", long: ["--format", "--output"] }],
  ["timeout", { short: "sk", long: ["--signal", "--kill-after"], operands: 1 }],
  ["nice", { short: "n", long: ["--adjustment"] }],
  ["ionice", { short: "cnpPu", long: ["--class", "--classdata", "--pid", "--pgid", "--uid"], query: ["p", "P", "u"] }],
  ["chrt", { short: "TPD", operands: 1, query: ["p", "--pid", "m", "--max"] }],
  ["stdbuf", { short: "ioe", long: ["--input", "--output", "--error"] }],
  ["strace", { short: "eopsEabIOSuPUX", query: ["p"] }],
  ["sshpass", { short: "pfdP" }],
]);

/** Interpreters that run a string, with the options that carry it. */
const INTERPRETERS: Array<{ name: RegExp; code: string[]; spec: OptionSpec }> = [
  { name: /^python[0-9.]*$/, code: ["c"], spec: { short: "cWX", attached: "m" } },
  { name: /^perl$/, code: ["e", "E"], spec: { short: "eEI", attached: "iMmlF0" } },
  { name: /^ruby$/, code: ["e"], spec: { short: "eIr", attached: "iKEFl0" } },
  { name: /^node(?:js)?$/, code: ["e", "p", "--eval", "--print"], spec: { short: "epr", long: ["--eval", "--print", "--require", "--import"] } },
  { name: /^php$/, code: ["r"], spec: { short: "rdc" } },
];

const FIND_EXECS = new Set(["-exec", "-execdir", "-ok", "-okdir"]);
const RUN_SUBCOMMANDS = new Set(["dlx", "exec", "x"]);

/**
 * The first program in `command` that is not written out literally, or null
 * when every one is.
 */
export function findDynamicProgram(command: string): StrictFinding | null {
  try {
    // The markers are ours alone: text that already holds them cannot be parsed.
    if (command.includes(MARK) || command.includes(MARK_END)) return { word: null };
    new Script(command, 0).run();
    return null;
  } catch (e) {
    if (e instanceof Held) return { word: e.word === null ? null : e.word.replace(/[\x01\x02]/g, "") };
    throw e;
  }
}

function hold(word: Word): never {
  throw new Held(word.raw);
}

function mark(raw: string): string {
  return MARK + raw.replace(/[\x01\x02]/g, "") + MARK_END;
}

/** Whether the shell could run something other than the word as written. */
function isLiteral(word: Word): boolean {
  if (word.escapes || word.text.includes(MARK)) return false;
  const s = word.shape;
  if (s.includes("*") || s.includes("?")) return false;
  const bracket = s.indexOf("[");
  if (bracket !== -1 && s.lastIndexOf("]") > bracket) return false;
  const brace = s.indexOf("{");
  if (brace === -1) return true;
  const list = s.slice(brace, s.lastIndexOf("}") + 1);
  return !list.includes(",") && !list.includes("..");
}

/** Split options from operands, pairing each option that takes a value with it. */
function parseOptions(args: Word[], spec: OptionSpec): { options: Array<[string, Word | null]>; rest: Word[] } {
  const options: Array<[string, Word | null]> = [];
  const operands: Word[] = [];
  let k = 0;
  for (; k < args.length; k++) {
    const t = args[k].text;
    if (t === "--") { k++; break; }
    if (t === "-" || !t.startsWith("-")) {
      if (!spec.permute) break;
      operands.push(args[k]);
      continue;
    }
    if (t.startsWith("--")) {
      const eq = t.indexOf("=");
      const name = eq === -1 ? t : t.slice(0, eq);
      if (eq !== -1) options.push([name, { ...args[k], text: t.slice(eq + 1) }]);
      else options.push([name, spec.long?.includes(name) ? args[++k] ?? null : null]);
      continue;
    }
    for (let j = 1; j < t.length; j++) {
      if (spec.short?.includes(t[j])) {
        options.push([t[j], j + 1 < t.length ? { ...args[k], text: t.slice(j + 1) } : args[++k] ?? null]);
        break;
      }
      options.push([t[j], null]);
      if (spec.attached?.includes(t[j])) break;
    }
  }
  return { options, rest: [...operands, ...args.slice(k)] };
}

function joined(words: Word[]): string {
  return words.map((w) => w.text).join(" ");
}

class Script {
  private i = 0;
  private heredocs: Heredoc[] = [];

  constructor(private readonly s: string, private depth: number) {}

  /** Check every command in the text. */
  run(): void {
    this.list(null);
    if (this.heredocs.length > 0) throw new Held(null);
  }

  private nested<T>(fn: () => T): T {
    if (++this.depth > MAX_DEPTH) throw new Held(null);
    const r = fn();
    this.depth--;
    return r;
  }

  private blanks(): void {
    for (;;) {
      const c = this.s[this.i];
      if (c === " " || c === "\t") this.i++;
      else if (c === "\\" && this.continuation() > 0) this.i += this.continuation();
      else return;
    }
  }

  /** Length of the line continuation at the cursor, or 0. */
  private continuation(): number {
    if (this.s[this.i + 1] === "\n") return 2;
    return this.s[this.i + 1] === "\r" && this.s[this.i + 2] === "\n" ? 3 : 0;
  }

  private atNewline(): boolean {
    return this.s[this.i] === "\n" || this.s[this.i] === "\r";
  }

  /** Skip blanks, newlines (with the here-documents they start) and comments. */
  private lines(): void {
    for (;;) {
      this.blanks();
      if (this.atNewline()) this.newline();
      else if (this.s[this.i] === "#") this.comment();
      else return;
    }
  }

  private newline(): void {
    if (this.s[this.i] === "\r" && this.s[this.i + 1] === "\n") this.i++;
    this.i++;
    const pending = this.heredocs;
    this.heredocs = [];
    for (const h of pending) this.heredocBody(h);
  }

  private comment(): void {
    while (this.i < this.s.length && !this.atNewline()) this.i++;
  }

  private accept(re: RegExp): string | null {
    re.lastIndex = this.i;
    const m = re.exec(this.s);
    if (!m) return null;
    this.i += m[0].length;
    return m[0];
  }

  /**
   * Commands up to `closer`: the end of the text, the `)` of a subshell or
   * substitution, or the end of a case clause. True when `esac` ended it.
   */
  private list(closer: null | ")" | "esac"): boolean {
    return this.nested(() => {
      for (;;) {
        this.lines();
        const c = this.s[this.i];
        if (c === undefined) {
          if (closer !== null) throw new Held(null);
          return false;
        }
        if (c === ")") {
          if (closer !== ")") throw new Held(null);
          this.i++;
          return false;
        }
        const next = this.s[this.i + 1];
        if (c === ";" && (next === ";" || next === "&")) {
          if (closer !== "esac") throw new Held(null);
          this.i += next === ";" && this.s[this.i + 2] === "&" ? 3 : 2;
          return false;
        }
        if (c === ";" || c === "|" || (c === "&" && next !== ">")) { this.i++; continue; }
        if (c === "(") {
          const end = next === "(" ? this.arithmeticEnd(this.i) : -1;
          if (end === -1) { this.i++; this.list(")"); } else this.arithmetic(this.i + 2, end);
          continue;
        }
        if (this.command() === "esac") {
          if (closer !== "esac") throw new Held(null);
          return true;
        }
      }
    });
  }

  /** One simple command, or the keyword that opens or joins a compound one. */
  private command(): "esac" | null {
    const words: Word[] = [];
    const owner: Owner = { runsStdin: false };
    const hereStrings: Word[] = [];
    for (;;) {
      this.blanks();
      const c = this.s[this.i];
      if (c === undefined || c === ";" || c === ")" || c === "|" || c === "#" || this.atNewline()) break;
      if (c === "&" && this.s[this.i + 1] !== ">") break;
      const last = words[words.length - 1];
      const redirect = this.accept(REDIRECT);
      if (redirect) {
        // `2>` and `{fd}>`: part of the redirect, not a word of the command.
        if (last && last.end === this.i - redirect.length && REDIRECT_FD.test(last.raw)) words.pop();
        this.blanks();
        const target = this.word();
        if (redirect === "<<<") hereStrings.push(target);
        else if (redirect === "<<" || redirect === "<<-") {
          this.heredocs.push({
            delimiter: target.text.replace(/[\x01\x02]/g, ""),
            stripTabs: redirect === "<<-",
            expands: target.raw === target.text.replace(/[\x01\x02]/g, ""),
            owner,
          });
        }
        continue;
      }
      if (c === "(") {
        // `name() body`: the body is the next command.
        if (words.length === 1 && this.accept(FUNCTION_PARENS)) return null;
        throw new Held(null);
      }
      const word = this.word();
      if (words.length === 0 && word.raw === word.text) {
        if (word.text === "esac") return "esac";
        if (this.keyword(word.text)) return null;
      }
      words.push(word);
    }
    owner.runsStdin = this.check(words);
    if (owner.runsStdin) for (const w of hereStrings) this.script(w.text);
    return null;
  }

  /** Consume what belongs to a reserved word; true when a command may follow it. */
  private keyword(word: string): boolean {
    if (COMMAND_KEYWORDS.has(word)) return true;
    switch (word) {
      case "time":
        for (;;) {
          this.blanks();
          if (this.s[this.i] !== "-") return true;
          const option = this.word().text;
          if (option === "-f" || option === "-o") { this.blanks(); this.word(); }
        }
      case "coproc":
        this.accept(COPROC_NAME);
        return true;
      case "function":
        this.blanks();
        this.word();
        this.blanks();
        this.accept(FUNCTION_PARENS);
        return true;
      case "for":
      case "select":
        this.loopHeader();
        return true;
      case "case":
        this.caseClauses();
        return true;
      case "[[":
        this.conditional();
        return true;
      default:
        return false;
    }
  }

  private loopHeader(): void {
    this.blanks();
    if (this.s[this.i] === "(") {
      const end = this.s[this.i + 1] === "(" ? this.arithmeticEnd(this.i) : -1;
      if (end === -1) throw new Held(null);
      this.arithmetic(this.i + 2, end);
      return;
    }
    this.word();
    this.lines();
    if (!this.accept(/in(?=[ \t\n\r;]|$)/y)) return;
    for (;;) {
      this.blanks();
      if (this.i >= this.s.length || this.s[this.i] === ";" || this.s[this.i] === "#" || this.atNewline()) return;
      this.word();
    }
  }

  private caseClauses(): void {
    this.blanks();
    this.word();
    this.lines();
    if (this.word().text !== "in") throw new Held(null);
    for (;;) {
      this.lines();
      if (this.accept(CASE_END)) return;
      if (this.s[this.i] === "(") this.i++;
      for (;;) {
        this.blanks();
        const c = this.s[this.i];
        if (c === ")") { this.i++; break; }
        if (c === "|") this.i++;
        else this.word();
      }
      if (this.list("esac")) return;
    }
  }

  private conditional(): void {
    for (;;) {
      this.lines();
      if (this.accept(TEST_END)) return;
      const c = this.s[this.i];
      const substitution = (c === "<" || c === ">") && this.s[this.i + 1] === "(";
      if (c !== undefined && "()<>|&".includes(c) && !substitution) this.i++;
      else this.word();
    }
  }

  /** The index past the `))` that closes the `((` at `at`, or -1 when it opens two subshells instead. */
  private arithmeticEnd(at: number): number {
    let depth = 0;
    for (let j = at; j < this.s.length; j++) {
      const c = this.s[j];
      if (c === "\\") j++;
      else if (c === "'" || c === '"') {
        j++;
        while (j < this.s.length && this.s[j] !== c) j += c === '"' && this.s[j] === "\\" ? 2 : 1;
      } else if (c === "(") depth++;
      else if (c === ")" && --depth === 1) return this.s[j + 1] === ")" ? j + 2 : -1;
    }
    return -1;
  }

  private arithmetic(start: number, end: number): void {
    this.nested(() => new Script(this.s.slice(start, end - 2), this.depth).quotedText(null));
    this.i = end;
  }

  /** One word. Throws when the cursor is not on one. */
  private word(): Word {
    const start = this.i;
    let text = "";
    let shape = "";
    let escapes = false;
    const add = (value: string) => { text += value; shape += "_"; };
    for (;;) {
      const c = this.s[this.i];
      if (c === undefined || " \t\n\r;&|)".includes(c)) break;
      if (c === "<" || c === ">") {
        if (this.s[this.i + 1] !== "(") break;
        add(this.processSubstitution());
      } else if (c === "(") {
        // `?(a|b)`, and zsh's group in a path, `app/(auth)/page.tsx`, which bash rejects.
        if (/[?*+@!]$/.test(shape) || shape.includes("/")) { this.globGroup(); shape += "*"; }
        else if (ARRAY_ASSIGNMENT.test(text)) this.array();
        else break;
      } else if (c === "\\") {
        const skip = this.continuation();
        if (skip > 0) { this.i += skip; continue; }
        add(this.s[this.i + 1] ?? "\\");
        this.i += 2;
      } else if (c === "'") {
        this.i++;
        add(this.singleQuoted());
      } else if (c === '"') {
        this.i++;
        add(this.quotedText('"'));
      } else if (c === "$" && this.s[this.i + 1] === "'") {
        const at = this.i;
        const raw = this.ansiQuoted();
        escapes ||= raw.includes("\\");
        // The decoder does not know these; what they spell stays unread.
        add(/\\[uUc]/.test(raw) ? mark(raw) : decodeAnsiCStringAt(this.s, at).decoded);
      } else if (c === "$" && this.s[this.i + 1] === '"') {
        this.i += 2;
        add(this.quotedText('"'));
      } else if (c === "$") {
        add(this.expansion(false));
      } else if (c === "`") {
        add(this.backticks(false));
      } else if (c === MARK) {
        add(this.marked());
      } else if (c === MARK_END) {
        throw new Held(null);
      } else {
        text += c;
        shape += c;
        this.i++;
      }
    }
    if (this.i === start) throw new Held(null);
    return { raw: this.s.slice(start, this.i), text, shape, escapes, end: this.i };
  }

  private marked(): string {
    const end = this.s.indexOf(MARK_END, this.i);
    if (end === -1) throw new Held(null);
    const text = this.s.slice(this.i, end + 1);
    this.i = end + 1;
    return text;
  }

  /** Consume the `$'…'` at the cursor, in which `\'` does not end the string. */
  private ansiQuoted(): string {
    const start = this.i;
    this.i += 2;
    while (this.s[this.i] !== "'") {
      if (this.i >= this.s.length) throw new Held(null);
      this.i += this.s[this.i] === "\\" ? 2 : 1;
    }
    this.i++;
    return this.s.slice(start, this.i);
  }

  private singleQuoted(): string {
    let text = "";
    for (;;) {
      const c = this.s[this.i];
      if (c === undefined) throw new Held(null);
      if (c === MARK) { text += this.marked(); continue; }
      this.i++;
      if (c === "'") return text;
      text += c;
    }
  }

  /**
   * Text in which only `$`, backticks and backslash are special, up to
   * `closer`, or to the end for a here-document body or arithmetic.
   */
  private quotedText(closer: '"' | null): string {
    let text = "";
    for (;;) {
      const c = this.s[this.i];
      if (c === undefined) {
        if (closer !== null) throw new Held(null);
        return text;
      }
      if (c === closer) { this.i++; return text; }
      if (c === "$") text += this.expansion(true);
      else if (c === "`") text += this.backticks(closer !== null);
      else if (c === MARK) text += this.marked();
      else if (c === "\\") {
        const skip = this.continuation();
        if (skip > 0) { this.i += skip; continue; }
        const next = this.s[this.i + 1] ?? "";
        text += next !== "" && ("$`\\".includes(next) || next === closer) ? next : c + next;
        this.i += 2;
      } else {
        text += c;
        this.i++;
      }
    }
  }

  /** The `$…` at the cursor, marked; a `$` that expands nothing is itself. */
  private expansion(quoted: boolean): string {
    const start = this.i;
    const c = this.s[this.i + 1] ?? "";
    if (c === "(") {
      const end = this.s[this.i + 2] === "(" ? this.arithmeticEnd(this.i + 1) : -1;
      if (end === -1) { this.i += 2; this.list(")"); } else this.arithmetic(this.i + 3, end);
    } else if (c === "{") {
      this.i += 2;
      this.nested(() => this.parameter(quoted, "}"));
    } else if (c === "[") {
      this.i += 2;
      this.nested(() => this.parameter(true, "]"));
    } else if (!this.accept(/\$(?:[=~^+]?[A-Za-z_][A-Za-z0-9_]*|[0-9@*#?$!-])/y)) {
      this.i++;
      return "$";
    }
    return mark(this.s.slice(start, this.i));
  }

  /** The rest of `${…}` or `$[…]`, for the substitutions inside it. */
  private parameter(quoted: boolean, closer: "}" | "]"): void {
    // `${ cmd; }` and `${| cmd; }` run a command.
    if (closer === "}" && /[ \t\n\r|]/.test(this.s[this.i] ?? "")) throw new Held(null);
    for (;;) {
      const c = this.s[this.i];
      if (c === undefined) throw new Held(null);
      if (c === closer) { this.i++; return; }
      if (c === "\\") this.i += 2;
      else if (c === "$" && this.s[this.i + 1] === "'" && !quoted) this.ansiQuoted();
      else if (c === "$") this.expansion(quoted);
      else if (c === "`") this.backticks(quoted);
      else if (c === MARK) this.marked();
      else if (c === '"') { this.i++; this.quotedText('"'); }
      else if (c === "'" && !quoted) { this.i++; this.singleQuoted(); }
      else if ((c === "<" || c === ">") && this.s[this.i + 1] === "(" && !quoted) this.processSubstitution();
      else this.i++;
    }
  }

  private backticks(quoted: boolean): string {
    const start = this.i++;
    let inner = "";
    for (;;) {
      const c = this.s[this.i];
      if (c === undefined) throw new Held(null);
      this.i++;
      if (c === "`") break;
      const next = this.s[this.i] ?? "";
      if (c === "\\" && next !== "" && ("\\`$".includes(next) || (quoted && next === '"'))) {
        inner += next;
        this.i++;
      } else inner += c;
    }
    this.script(inner);
    return mark(this.s.slice(start, this.i));
  }

  private processSubstitution(): string {
    const start = this.i;
    this.i += 2;
    this.list(")");
    return mark(this.s.slice(start, this.i));
  }

  private globGroup(): void {
    this.nested(() => {
      this.i++;
      for (;;) {
        const c = this.s[this.i];
        if (c === ")") { this.i++; return; }
        if (c === "(") this.globGroup();
        else if (c === "|" || c === " ") this.i++;
        else this.word();
      }
    });
  }

  private array(): void {
    this.i++;
    for (;;) {
      this.lines();
      if (this.s[this.i] === ")") { this.i++; return; }
      this.word();
    }
  }

  private heredocBody(h: Heredoc): void {
    const start = this.i;
    for (;;) {
      if (this.i >= this.s.length) throw new Held(null);
      const from = this.i;
      const nl = this.s.indexOf("\n", from);
      const end = nl === -1 ? this.s.length : nl;
      let line = this.s.slice(from, end).replace(/\r$/, "");
      if (h.stripTabs) line = line.replace(/^\t+/, "");
      this.i = nl === -1 ? end : end + 1;
      if (line !== h.delimiter) continue;
      const body = this.s.slice(start, from);
      const text = h.expands ? this.nested(() => new Script(body, this.depth).quotedText(null)) : body;
      if (h.owner.runsStdin) this.script(text);
      return;
    }
  }

  /** Check text that a command runs as shell code. */
  private script(text: string): void {
    this.nested(() => new Script(text, this.depth).run());
  }

  /**
   * Hold the command when the program these words run is not literal. True when
   * the program is a shell that reads its commands from stdin.
   *
   * `more` is set when further arguments arrive at run time (xargs), so a
   * wrapper left without a command takes its program from there.
   */
  private check(words: Word[], more = false): boolean {
    return this.nested(() => {
      let k = 0;
      // A lone `-` is env's `-i`, and in zsh a prefix that runs the command after it.
      while (k < words.length && (words[k].text === "-" || ASSIGNMENT.test(words[k].text))) k++;
      if (k === words.length) {
        if (more) throw new Held("xargs");
        return false;
      }
      const program = words[k];
      if (!isLiteral(program)) hold(program);
      return this.checkProgram(execName(program.text), words.slice(k + 1), more);
    });
  }

  private checkProgram(name: string, args: Word[], more: boolean): boolean {
    const wrapper = WRAPPERS.get(name);
    if (wrapper) {
      const { options, rest } = parseOptions(args, wrapper);
      if (options.some(([o]) => wrapper.query?.includes(o))) return false;
      return this.check(rest.slice(wrapper.operands ?? 0), more);
    }
    if (name === "su") return this.checkSu(args);
    if (SHELL_EXECS.has(name)) return this.checkShell(args, more);
    if (RAFTER_EXECS.has(name)) return this.checkRafter(args);
    if (PACKAGE_RUNNERS.has(name) || name === "npm") return this.checkRunner(name, args, more);

    switch (name) {
      case "env": {
        const { options, rest } = parseOptions(args, { short: "uCSP", long: ["--unset", "--chdir", "--split-string"] });
        const split = options.find(([o]) => o === "S" || o === "--split-string")?.[1];
        if (!split) return this.check(rest, more);
        this.script(joined([split, ...rest]));
        return false;
      }
      case "eval": {
        const dynamic = args.find((a) => a.text.includes(MARK));
        if (dynamic) hold(dynamic);
        this.script(joined(args));
        return false;
      }
      case "source":
      case ".": {
        const file = args[0]?.text === "--" ? args[1] : args[0];
        if (file && !isLiteral(file)) hold(file);
        return false;
      }
      case "trap": {
        const { rest } = parseOptions(args, {});
        if (rest.length > 1 && rest[0].text !== "-") this.script(rest[0].text);
        return false;
      }
      case "alias":
        for (const a of args) {
          const eq = a.text.indexOf("=");
          if (eq !== -1) this.script(a.text.slice(eq + 1));
          else if (a.text.includes(MARK)) hold(a);
        }
        return false;
      case "watch":
        this.script(joined(parseOptions(args, { short: "nq", long: ["--interval", "--equexit"] }).rest));
        return false;
      case "xargs":
        return this.checkXargs(args);
      case "find":
        this.checkFind(args);
        return false;
      case "ssh": {
        const spec = { short: "BbcDEeFIiJLlmOoPpQRSWw" };
        const command = parseOptions(parseOptions(args, spec).rest.slice(1), spec).rest;
        if (command.length === 0) return true;
        this.script(joined(command));
        return false;
      }
    }

    for (const interpreter of INTERPRETERS) {
      if (!interpreter.name.test(name)) continue;
      for (const [option, value] of parseOptions(args, interpreter.spec).options) {
        if (value && interpreter.code.includes(option) && value.text.includes(MARK) &&
            value.text.replace(MARKED, "").trim() === "") hold(value);
      }
      return false;
    }

    // `docker exec app sh -c "…"`: a shell handed to a command we do not know.
    if (TEXT_EXECS.has(name)) return false;
    const shell = args.findIndex((a) => a.raw === a.text && a.text !== "su" && SHELL_EXECS.has(execName(a.text)));
    return shell !== -1 && this.check(args.slice(shell), more);
  }

  private checkShell(args: Word[], more: boolean): boolean {
    let words = args;
    let command = false;
    let stdin = false;
    for (;;) {
      const { options, rest } = parseOptions(words, { short: "oO", long: ["--rcfile", "--init-file"] });
      for (const [option, value] of options) {
        if (option === "--command" && value) { this.script(value.text); return false; }
        if (option === "c" || option === "--command") command = true;
        if (option === "s") stdin = true;
      }
      words = rest;
      // `bash +x -c …`: an option that turns a setting off.
      if (!words[0]?.text.startsWith("+")) break;
      words = words.slice(/^\+[A-Za-z]*[oO]$/.test(words[0].text) ? 2 : 1);
    }
    if (!command) return stdin || words.length === 0;
    if (words.length > 0) this.script(words[0].text);
    else if (more) throw new Held("xargs");
    return false;
  }

  private checkSu(args: Word[]): boolean {
    const { options } = parseOptions(args, {
      short: "csgGw",
      long: ["--command", "--session-command", "--shell", "--group", "--supp-group"],
      permute: true,
    });
    let command = false;
    for (const [option, value] of options) {
      if (!value) continue;
      if (option === "c" || option === "--command" || option === "--session-command") {
        command = true;
        this.script(value.text);
      } else if ((option === "s" || option === "--shell") && !isLiteral(value)) hold(value);
    }
    return !command;
  }

  /** `rafter agent exec` runs its operand: one word is a script, several are an argv. */
  private checkRafter(args: Word[]): boolean {
    const end = args.findIndex((a) => a.text === "--");
    const before = (end === -1 ? args : args.slice(0, end)).filter((a) => !a.text.startsWith("-"));
    if (before[0]?.text !== "agent" || before[1]?.text !== "exec") return false;
    if (args.slice(0, end === -1 ? args.length : end).some((a) => a.raw === "--dry-run")) return false;
    const operands = [...before.slice(2), ...(end === -1 ? [] : args.slice(end + 1))];
    if (operands.length !== 1) return this.check(operands);
    this.script(operands[0].text);
    return false;
  }

  private checkRunner(name: string, args: Word[], more: boolean): boolean {
    let words = args;
    if (name === "npm" || name === "pnpm" || name === "yarn" || name === "bun") {
      const at = args.findIndex((a) => RUN_SUBCOMMANDS.has(a.text));
      // `pnpm --filter web exec …`: only options and their values come first.
      const onlyOptions = args.slice(0, Math.max(at, 0)).every(
        (a, i) => a.text.startsWith("-") || (i > 0 && args[i - 1].text.startsWith("-")),
      );
      if (at === -1 || !onlyOptions) return false;
      words = args.slice(at + 1);
    }
    const { options, rest } = parseOptions(words, { short: "pc", long: ["--package", "--call"] });
    const call = options.find(([o]) => o === "c" || o === "--call")?.[1];
    if (call) {
      this.script(call.text);
      return false;
    }
    if (rest.length > 0 && RAFTER_PACKAGE.test(rest[0].text.toLowerCase())) return this.checkRafter(rest.slice(1));
    return this.check(rest, more);
  }

  private checkXargs(args: Word[]): boolean {
    const { options, rest } = parseOptions(args, {
      short: "adEILnPsJR",
      attached: "eil",
      long: ["--arg-file", "--delimiter", "--max-args", "--max-procs", "--max-chars", "--process-slot-var"],
    });
    let placeholder = "";
    for (const [option, value] of options) {
      if (option === "I" || option === "J" || option === "--replace") placeholder = value?.text || "{}";
      else if (option === "i") placeholder = "{}";
    }
    // Without a command xargs runs echo.
    if (rest.length === 0) return false;
    this.check(fillIn(rest, placeholder), placeholder === "");
    return false;
  }

  private checkFind(args: Word[]): void {
    for (let k = 0; k < args.length; k++) {
      if (!FIND_EXECS.has(args[k].text)) continue;
      let end = k + 1;
      while (end < args.length && args[end].text !== ";" && !(args[end].text === "+" && args[end - 1].text === "{}")) end++;
      this.check(fillIn(args.slice(k + 1, end), "{}"));
      k = end;
    }
  }
}

/** Mark each place where xargs or find puts a run-time value. */
function fillIn(words: Word[], placeholder: string): Word[] {
  if (placeholder === "") return words;
  return words.map((w) => w.text.includes(placeholder)
    ? { ...w, text: w.text.split(placeholder).join(mark(placeholder)) }
    : w);
}
