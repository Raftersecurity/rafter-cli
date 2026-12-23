"""Strict command mode (``command_policy.strict``): find a program the command
does not write out, so the interceptor can ask for approval.

The risk patterns read what is written, so they can only judge a program that
is. This module asks the narrower question the patterns cannot: is every
program in the command line spelled literally? It parses the line itself
instead of reusing the sanitizer's tokenizer, which drops the difference
between ``'$x'`` and ``"$x"`` and does not follow compound commands. Anything it
cannot parse is held, never passed.

Kept in step with node/src/core/strict-mode.ts; both run
fixtures/battery/strict-mode-battery.json.
"""
from __future__ import annotations

import re
from contextlib import contextmanager
from dataclasses import dataclass, field, replace

from .risk_rules import (
    _PACKAGE_RUNNERS,
    _RAFTER_EXECS,
    _RAFTER_PACKAGE,
    _SHELL_EXECS,
    _TEXT_EXECS,
    _decode_ansi_c_string_at,
    _exec_name,
)


@dataclass
class StrictFinding:
    """What strict mode holds a command for: the dynamic word, or None when the
    command does not parse."""

    word: str | None


class _Held(Exception):
    """Raised to leave the parse at the first finding."""

    def __init__(self, word: str | None) -> None:
        super().__init__(word)
        self.word = word


# Bound on nesting, so a crafted command cannot exhaust the stack.
_MAX_DEPTH = 40

# Brackets around an expansion kept in a word's text. A shell expands `"$x"`
# before `sh -c` reads it, so when the text is parsed again as a script the
# expansion must still count as one, even inside that script's single quotes.
_MARK = "\x01"
_MARK_END = "\x02"
_MARKS = re.compile(r"[\x01\x02]")
_MARKED = re.compile(r"\x01[^\x02]*\x02")


@dataclass
class _Word:
    #: Source text, for the message.
    raw: str
    #: The word with its quotes removed and each expansion marked.
    text: str
    #: Unquoted characters only (quoted ones are "_"), for glob and brace checks.
    shape: str
    #: Whether the word spells characters with `$'…'` escapes.
    escapes: bool
    end: int


@dataclass
class _Owner:
    """A command, for the here-documents that outlive its parse."""

    #: Whether it runs the program it reads on stdin (`bash <<EOF`).
    runs_stdin: bool = False


@dataclass
class _Heredoc:
    delimiter: str
    strip_tabs: bool
    expands: bool
    owner: _Owner


_NAME = r"[A-Za-z_][A-Za-z0-9_]*"
_WORD_END = r"(?=[ \t\n\r;&|)]|\Z)"
_ASSIGNMENT = re.compile(rf"{_NAME}(?:\[(?:\x01[^\x02]*\x02|[^\]\x01])*\])?\+?=")
_ARRAY_ASSIGNMENT = re.compile(rf"{_NAME}\+?=\Z")
_REDIRECT = re.compile(r"&>>?|<<<|<<-?|<>|<&|<(?!\()|>>|>\||>&|>(?!\()")
_REDIRECT_FD = re.compile(rf"(?:[0-9]+|\{{{_NAME}\}})\Z")
_FUNCTION_PARENS = re.compile(r"\([ \t]*\)")
_COPROC_NAME = re.compile(rf"[ \t]+{_NAME}(?=[ \t]+[{{(])")
_TEST_END = re.compile(r"\]\]" + _WORD_END)
_CASE_END = re.compile(r"esac" + _WORD_END)
_LOOP_IN = re.compile(r"in(?=[ \t\n\r;]|\Z)")
_VARIABLE = re.compile(rf"\$(?:[=~^+]?{_NAME}|[0-9@*#?$!-])")

# Reserved words a command follows directly.
_COMMAND_KEYWORDS = {
    "if", "then", "elif", "else", "fi", "while", "until", "do", "done", "{", "}", "!",
}


@dataclass(frozen=True)
class _Options:
    #: Short options that take a value, attached or as the next word.
    short: str = ""
    #: Short options whose value can only be attached.
    attached: str = ""
    long: tuple[str, ...] = ()
    #: Whether options may follow operands.
    permute: bool = False


@dataclass(frozen=True)
class _Wrapper(_Options):
    #: Operands before the command: timeout's duration, chrt's priority.
    operands: int = 0
    #: Options with which the wrapper runs no command.
    query: tuple[str, ...] = field(default=())


# Commands that run the command after them, with the options that take a value.
_WRAPPERS: dict[str, _Wrapper] = {
    "sudo": _Wrapper(
        short="ugpCcDRrTtUh",
        long=("--user", "--group", "--prompt", "--close-from", "--chdir", "--chroot", "--role", "--type",
              "--command-timeout", "--other-user", "--host"),
        query=("e", "--edit", "l", "--list", "v", "--validate"),
    ),
    "doas": _Wrapper(short="uC"),
    "nohup": _Wrapper(),
    "setsid": _Wrapper(),
    "unbuffer": _Wrapper(),
    "builtin": _Wrapper(),
    "noglob": _Wrapper(),
    "nocorrect": _Wrapper(),
    "command": _Wrapper(query=("v", "V")),
    "exec": _Wrapper(short="a"),
    "time": _Wrapper(short="fo", long=("--format", "--output")),
    "timeout": _Wrapper(short="sk", long=("--signal", "--kill-after"), operands=1),
    "nice": _Wrapper(short="n", long=("--adjustment",)),
    "ionice": _Wrapper(short="cnpPu", long=("--class", "--classdata", "--pid", "--pgid", "--uid"), query=("p", "P", "u")),
    "chrt": _Wrapper(short="TPD", operands=1, query=("p", "--pid", "m", "--max")),
    "stdbuf": _Wrapper(short="ioe", long=("--input", "--output", "--error")),
    "strace": _Wrapper(short="eopsEabIOSuPUX", query=("p",)),
    "sshpass": _Wrapper(short="pfdP"),
}

# Interpreters that run a string, with the options that carry it.
_INTERPRETERS: tuple[tuple[re.Pattern[str], tuple[str, ...], _Options], ...] = (
    (re.compile(r"python[0-9.]*\Z"), ("c",), _Options(short="cWX", attached="m")),
    (re.compile(r"perl\Z"), ("e", "E"), _Options(short="eEI", attached="iMmlF0")),
    (re.compile(r"ruby\Z"), ("e",), _Options(short="eIr", attached="iKEFl0")),
    (re.compile(r"node(?:js)?\Z"), ("e", "p", "--eval", "--print"),
     _Options(short="epr", long=("--eval", "--print", "--require", "--import"))),
    (re.compile(r"php\Z"), ("r",), _Options(short="rdc")),
)

_ENV_OPTIONS = _Options(short="uCSP", long=("--unset", "--chdir", "--split-string"))
_WATCH_OPTIONS = _Options(short="nq", long=("--interval", "--equexit"))
_SSH_OPTIONS = _Options(short="BbcDEeFIiJLlmOoPpQRSWw")
_SHELL_OPTIONS = _Options(short="oO", long=("--rcfile", "--init-file"))
_SU_OPTIONS = _Options(
    short="csgGw",
    long=("--command", "--session-command", "--shell", "--group", "--supp-group"),
    permute=True,
)
_RUNNER_OPTIONS = _Options(short="pc", long=("--package", "--call"))
_XARGS_OPTIONS = _Options(
    short="adEILnPsJR",
    attached="eil",
    long=("--arg-file", "--delimiter", "--max-args", "--max-procs", "--max-chars", "--process-slot-var"),
)

_FIND_EXECS = {"-exec", "-execdir", "-ok", "-okdir"}
_RUN_SUBCOMMANDS = {"dlx", "exec", "x"}


def find_dynamic_program(command: str) -> StrictFinding | None:
    """The first program in ``command`` that is not written out literally, or
    None when every one is."""
    # The markers are ours alone: text that already holds them cannot be parsed.
    if _MARKS.search(command):
        return StrictFinding(None)
    try:
        _Script(command, 0).run()
    except _Held as held:
        return StrictFinding(None if held.word is None else _MARKS.sub("", held.word))
    return None


def _mark(raw: str) -> str:
    return _MARK + _MARKS.sub("", raw) + _MARK_END


def _is_literal(word: _Word) -> bool:
    """False when the shell could run something other than the word as written."""
    if word.escapes or _MARK in word.text:
        return False
    s = word.shape
    if "*" in s or "?" in s:
        return False
    bracket = s.find("[")
    if bracket != -1 and s.rfind("]") > bracket:
        return False
    brace = s.find("{")
    if brace == -1:
        return True
    group = s[brace:s.rfind("}") + 1]
    return "," not in group and ".." not in group


def _parse_options(args: list[_Word], spec: _Options) -> tuple[list[tuple[str, _Word | None]], list[_Word]]:
    """Split options from operands, pairing each option that takes a value with it."""
    options: list[tuple[str, _Word | None]] = []
    operands: list[_Word] = []
    k = 0
    while k < len(args):
        t = args[k].text
        if t == "--":
            k += 1
            break
        if t == "-" or not t.startswith("-"):
            if not spec.permute:
                break
            operands.append(args[k])
            k += 1
            continue
        if t.startswith("--"):
            name, eq, value = t.partition("=")
            if eq:
                options.append((name, replace(args[k], text=value)))
            elif name in spec.long:
                k += 1
                options.append((name, args[k] if k < len(args) else None))
            else:
                options.append((name, None))
            k += 1
            continue
        for j in range(1, len(t)):
            if t[j] in spec.short:
                if j + 1 < len(t):
                    options.append((t[j], replace(args[k], text=t[j + 1:])))
                else:
                    k += 1
                    options.append((t[j], args[k] if k < len(args) else None))
                break
            options.append((t[j], None))
            if t[j] in spec.attached:
                break
        k += 1
    return options, [*operands, *args[k:]]


def _joined(words: list[_Word]) -> str:
    return " ".join(w.text for w in words)


def _fill_in(words: list[_Word], placeholder: str) -> list[_Word]:
    """Mark each place where xargs or find puts a run-time value."""
    if not placeholder:
        return words
    return [
        replace(w, text=w.text.replace(placeholder, _mark(placeholder))) if placeholder in w.text else w
        for w in words
    ]


class _Script:
    def __init__(self, s: str, depth: int) -> None:
        self.s = s
        self.i = 0
        self.depth = depth
        self.heredocs: list[_Heredoc] = []

    def run(self) -> None:
        """Check every command in the text."""
        self._list(None)
        if self.heredocs:
            raise _Held(None)

    @contextmanager
    def _nested(self):
        self.depth += 1
        if self.depth > _MAX_DEPTH:
            raise _Held(None)
        yield
        self.depth -= 1

    def _at(self, offset: int = 0) -> str:
        """The character at the cursor plus ``offset``, or "" past the end."""
        j = self.i + offset
        return self.s[j] if j < len(self.s) else ""

    def _blanks(self) -> None:
        while True:
            c = self._at()
            if c in (" ", "\t"):
                self.i += 1
            elif c == "\\" and self._continuation() > 0:
                self.i += self._continuation()
            else:
                return

    def _continuation(self) -> int:
        """Length of the line continuation at the cursor, or 0."""
        if self._at(1) == "\n":
            return 2
        return 3 if self._at(1) == "\r" and self._at(2) == "\n" else 0

    def _at_newline(self) -> bool:
        return self._at() in ("\n", "\r")

    def _lines(self) -> None:
        """Skip blanks, newlines (with the here-documents they start) and comments."""
        while True:
            self._blanks()
            if self._at_newline():
                self._newline()
            elif self._at() == "#":
                self._comment()
            else:
                return

    def _newline(self) -> None:
        if self._at() == "\r" and self._at(1) == "\n":
            self.i += 1
        self.i += 1
        pending, self.heredocs = self.heredocs, []
        for h in pending:
            self._heredoc_body(h)

    def _comment(self) -> None:
        while self.i < len(self.s) and not self._at_newline():
            self.i += 1

    def _accept(self, pattern: re.Pattern[str]) -> str | None:
        m = pattern.match(self.s, self.i)
        if not m:
            return None
        self.i = m.end()
        return m.group(0)

    def _list(self, closer: str | None) -> bool:
        """Commands up to ``closer``: the end of the text (None), the ")" of a
        subshell or substitution, or the end of a case clause ("esac"). True
        when ``esac`` ended it."""
        with self._nested():
            while True:
                self._lines()
                c = self._at()
                if c == "":
                    if closer is not None:
                        raise _Held(None)
                    return False
                if c == ")":
                    if closer != ")":
                        raise _Held(None)
                    self.i += 1
                    return False
                following = self._at(1)
                if c == ";" and following in (";", "&"):
                    if closer != "esac":
                        raise _Held(None)
                    self.i += 3 if following == ";" and self._at(2) == "&" else 2
                    return False
                if c in (";", "|") or (c == "&" and following != ">"):
                    self.i += 1
                    continue
                if c == "(":
                    end = self._arithmetic_end(self.i) if following == "(" else -1
                    if end == -1:
                        self.i += 1
                        self._list(")")
                    else:
                        self._arithmetic(self.i + 2, end)
                    continue
                if self._command():
                    if closer != "esac":
                        raise _Held(None)
                    return True

    def _command(self) -> bool:
        """One simple command, or the keyword that opens or joins a compound
        one. True when it was ``esac``."""
        words: list[_Word] = []
        owner = _Owner()
        here_strings: list[_Word] = []
        while True:
            self._blanks()
            c = self._at()
            if c in ("", ";", ")", "|", "#") or self._at_newline():
                break
            if c == "&" and self._at(1) != ">":
                break
            redirect = self._accept(_REDIRECT)
            if redirect:
                # `2>` and `{fd}>`: part of the redirect, not a word of the command.
                if words and words[-1].end == self.i - len(redirect) and _REDIRECT_FD.match(words[-1].raw):
                    words.pop()
                self._blanks()
                target = self._word()
                if redirect == "<<<":
                    here_strings.append(target)
                elif redirect in ("<<", "<<-"):
                    delimiter = _MARKS.sub("", target.text)
                    self.heredocs.append(_Heredoc(
                        delimiter=delimiter,
                        strip_tabs=redirect == "<<-",
                        expands=target.raw == delimiter,
                        owner=owner,
                    ))
                continue
            if c == "(":
                # `name() body`: the body is the next command.
                if len(words) == 1 and self._accept(_FUNCTION_PARENS):
                    return False
                raise _Held(None)
            word = self._word()
            if not words and word.raw == word.text:
                if word.text == "esac":
                    return True
                if self._keyword(word.text):
                    return False
            words.append(word)
        owner.runs_stdin = self._check(words)
        if owner.runs_stdin:
            for w in here_strings:
                self._script(w.text)
        return False

    def _keyword(self, word: str) -> bool:
        """Consume what belongs to a reserved word; True when a command may follow it."""
        if word in _COMMAND_KEYWORDS:
            return True
        if word == "time":
            while True:
                self._blanks()
                if self._at() != "-":
                    return True
                if self._word().text in ("-f", "-o"):
                    self._blanks()
                    self._word()
        if word == "coproc":
            self._accept(_COPROC_NAME)
        elif word == "function":
            self._blanks()
            self._word()
            self._blanks()
            self._accept(_FUNCTION_PARENS)
        elif word in ("for", "select"):
            self._loop_header()
        elif word == "case":
            self._case_clauses()
        elif word == "[[":
            self._conditional()
        else:
            return False
        return True

    def _loop_header(self) -> None:
        self._blanks()
        if self._at() == "(":
            end = self._arithmetic_end(self.i) if self._at(1) == "(" else -1
            if end == -1:
                raise _Held(None)
            self._arithmetic(self.i + 2, end)
            return
        self._word()
        self._lines()
        if not self._accept(_LOOP_IN):
            return
        while True:
            self._blanks()
            if self._at() in ("", ";", "#") or self._at_newline():
                return
            self._word()

    def _case_clauses(self) -> None:
        self._blanks()
        self._word()
        self._lines()
        if self._word().text != "in":
            raise _Held(None)
        while True:
            self._lines()
            if self._accept(_CASE_END):
                return
            if self._at() == "(":
                self.i += 1
            while True:
                self._blanks()
                c = self._at()
                if c == ")":
                    self.i += 1
                    break
                if c == "|":
                    self.i += 1
                else:
                    self._word()
            if self._list("esac"):
                return

    def _conditional(self) -> None:
        while True:
            self._lines()
            if self._accept(_TEST_END):
                return
            c = self._at()
            substitution = c in ("<", ">") and self._at(1) == "("
            if c != "" and c in "()<>|&" and not substitution:
                self.i += 1
            else:
                self._word()

    def _arithmetic_end(self, at: int) -> int:
        """The index past the ``))`` that closes the ``((`` at ``at``, or -1
        when it opens two subshells instead."""
        s, n = self.s, len(self.s)
        depth = 0
        j = at
        while j < n:
            c = s[j]
            if c == "\\":
                j += 1
            elif c in ("'", '"'):
                j += 1
                while j < n and s[j] != c:
                    j += 2 if c == '"' and s[j] == "\\" else 1
            elif c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 1:
                    return j + 2 if s[j + 1:j + 2] == ")" else -1
            j += 1
        return -1

    def _arithmetic(self, start: int, end: int) -> None:
        with self._nested():
            _Script(self.s[start:end - 2], self.depth)._quoted_text(None)
        self.i = end

    def _word(self) -> _Word:
        """One word. Raises when the cursor is not on one."""
        start = self.i
        text: list[str] = []
        shape: list[str] = []
        escapes = False
        while True:
            c = self._at()
            if c == "" or c in " \t\n\r;&|)":
                break
            quoted = None
            if c in ("<", ">"):
                if self._at(1) != "(":
                    break
                quoted = self._process_substitution()
            elif c == "(":
                # `?(a|b)`, and zsh's group in a path, `app/(auth)/page.tsx`, which bash rejects.
                if shape and (shape[-1] in ("?", "*", "+", "@", "!") or "/" in shape):
                    self._glob_group()
                    shape.append("*")
                elif _ARRAY_ASSIGNMENT.match("".join(text)):
                    self._array()
                else:
                    break
                continue
            elif c == "\\":
                skip = self._continuation()
                if skip > 0:
                    self.i += skip
                    continue
                quoted = self._at(1) or "\\"
                self.i += 2
            elif c == "'":
                self.i += 1
                quoted = self._single_quoted()
            elif c == '"':
                self.i += 1
                quoted = self._quoted_text('"')
            elif c == "$" and self._at(1) == "'":
                at = self.i
                raw = self._ansi_quoted()
                escapes = escapes or "\\" in raw
                # The decoder does not know these; what they spell stays unread.
                quoted = _mark(raw) if re.search(r"\\[uUc]", raw) else _decode_ansi_c_string_at(self.s, at)[0]
            elif c == "$" and self._at(1) == '"':
                self.i += 2
                quoted = self._quoted_text('"')
            elif c == "$":
                quoted = self._expansion(False)
            elif c == "`":
                quoted = self._backticks(False)
            elif c == _MARK:
                quoted = self._marked()
            elif c == _MARK_END:
                raise _Held(None)
            if quoted is None:
                text.append(c)
                shape.append(c)
                self.i += 1
            else:
                text.append(quoted)
                shape.append("_")
        if self.i == start:
            raise _Held(None)
        return _Word(self.s[start:self.i], "".join(text), "".join(shape), escapes, self.i)

    def _marked(self) -> str:
        end = self.s.find(_MARK_END, self.i)
        if end == -1:
            raise _Held(None)
        text = self.s[self.i:end + 1]
        self.i = end + 1
        return text

    def _ansi_quoted(self) -> str:
        r"""Consume the ``$'…'`` at the cursor, in which ``\'`` does not end the string."""
        start = self.i
        self.i += 2
        while self._at() != "'":
            if self.i >= len(self.s):
                raise _Held(None)
            self.i += 2 if self._at() == "\\" else 1
        self.i += 1
        return self.s[start:self.i]

    def _single_quoted(self) -> str:
        text: list[str] = []
        while True:
            c = self._at()
            if c == "":
                raise _Held(None)
            if c == _MARK:
                text.append(self._marked())
                continue
            self.i += 1
            if c == "'":
                return "".join(text)
            text.append(c)

    def _quoted_text(self, closer: str | None) -> str:
        """Text in which only ``$``, backticks and backslash are special, up to
        ``closer``, or to the end for a here-document body or arithmetic."""
        text: list[str] = []
        while True:
            c = self._at()
            if c == "":
                if closer is not None:
                    raise _Held(None)
                return "".join(text)
            if c == closer:
                self.i += 1
                return "".join(text)
            if c == "$":
                text.append(self._expansion(True))
            elif c == "`":
                text.append(self._backticks(closer is not None))
            elif c == _MARK:
                text.append(self._marked())
            elif c == "\\":
                skip = self._continuation()
                if skip > 0:
                    self.i += skip
                    continue
                following = self._at(1)
                escaped = following != "" and (following in "$`\\" or following == closer)
                text.append(following if escaped else c + following)
                self.i += 2
            else:
                text.append(c)
                self.i += 1

    def _expansion(self, quoted: bool) -> str:
        """The ``$…`` at the cursor, marked; a ``$`` that expands nothing is itself."""
        start = self.i
        c = self._at(1)
        if c == "(":
            end = self._arithmetic_end(self.i + 1) if self._at(2) == "(" else -1
            if end == -1:
                self.i += 2
                self._list(")")
            else:
                self._arithmetic(self.i + 3, end)
        elif c == "{":
            self.i += 2
            with self._nested():
                self._parameter(quoted, "}")
        elif c == "[":
            self.i += 2
            with self._nested():
                self._parameter(True, "]")
        elif not self._accept(_VARIABLE):
            self.i += 1
            return "$"
        return _mark(self.s[start:self.i])

    def _parameter(self, quoted: bool, closer: str) -> None:
        """The rest of ``${…}`` or ``$[…]``, for the substitutions inside it."""
        # `${ cmd; }` and `${| cmd; }` run a command.
        if closer == "}" and self._at() != "" and self._at() in " \t\n\r|":
            raise _Held(None)
        while True:
            c = self._at()
            if c == "":
                raise _Held(None)
            if c == closer:
                self.i += 1
                return
            if c == "\\":
                self.i += 2
            elif c == "$" and self._at(1) == "'" and not quoted:
                self._ansi_quoted()
            elif c == "$":
                self._expansion(quoted)
            elif c == "`":
                self._backticks(quoted)
            elif c == _MARK:
                self._marked()
            elif c == '"':
                self.i += 1
                self._quoted_text('"')
            elif c == "'" and not quoted:
                self.i += 1
                self._single_quoted()
            elif c in ("<", ">") and self._at(1) == "(" and not quoted:
                self._process_substitution()
            else:
                self.i += 1

    def _backticks(self, quoted: bool) -> str:
        start = self.i
        self.i += 1
        inner: list[str] = []
        while True:
            c = self._at()
            if c == "":
                raise _Held(None)
            self.i += 1
            if c == "`":
                break
            following = self._at()
            if c == "\\" and following != "" and (following in "\\`$" or (quoted and following == '"')):
                inner.append(following)
                self.i += 1
            else:
                inner.append(c)
        self._script("".join(inner))
        return _mark(self.s[start:self.i])

    def _process_substitution(self) -> str:
        start = self.i
        self.i += 2
        self._list(")")
        return _mark(self.s[start:self.i])

    def _glob_group(self) -> None:
        with self._nested():
            self.i += 1
            while True:
                c = self._at()
                if c == ")":
                    self.i += 1
                    return
                if c == "(":
                    self._glob_group()
                elif c in ("|", " "):
                    self.i += 1
                else:
                    self._word()

    def _array(self) -> None:
        self.i += 1
        while True:
            self._lines()
            if self._at() == ")":
                self.i += 1
                return
            self._word()

    def _heredoc_body(self, h: _Heredoc) -> None:
        start = self.i
        while True:
            if self.i >= len(self.s):
                raise _Held(None)
            begin = self.i
            nl = self.s.find("\n", begin)
            end = len(self.s) if nl == -1 else nl
            line = self.s[begin:end].removesuffix("\r")
            if h.strip_tabs:
                line = line.lstrip("\t")
            self.i = end if nl == -1 else end + 1
            if line != h.delimiter:
                continue
            text = self.s[start:begin]
            if h.expands:
                with self._nested():
                    text = _Script(text, self.depth)._quoted_text(None)
            if h.owner.runs_stdin:
                self._script(text)
            return

    def _script(self, text: str) -> None:
        """Check text that a command runs as shell code."""
        with self._nested():
            _Script(text, self.depth).run()

    def _check(self, words: list[_Word], more: bool = False) -> bool:
        """Hold the command when the program these words run is not literal.
        True when the program is a shell that reads its commands from stdin.

        ``more`` is set when further arguments arrive at run time (xargs), so a
        wrapper left without a command takes its program from there.
        """
        with self._nested():
            k = 0
            # A lone `-` is env's `-i`, and in zsh a prefix that runs the command after it.
            while k < len(words) and (words[k].text == "-" or _ASSIGNMENT.match(words[k].text)):
                k += 1
            if k == len(words):
                if more:
                    raise _Held("xargs")
                return False
            program = words[k]
            if not _is_literal(program):
                raise _Held(program.raw)
            return self._check_program(_exec_name(program.text), words[k + 1:], more)

    def _check_program(self, name: str, args: list[_Word], more: bool) -> bool:
        wrapper = _WRAPPERS.get(name)
        if wrapper:
            options, rest = _parse_options(args, wrapper)
            if any(o in wrapper.query for o, _ in options):
                return False
            return self._check(rest[wrapper.operands:], more)
        if name == "su":
            return self._check_su(args)
        if name in _SHELL_EXECS:
            return self._check_shell(args, more)
        if name in _RAFTER_EXECS:
            return self._check_rafter(args)
        if name in _PACKAGE_RUNNERS or name == "npm":
            return self._check_runner(name, args, more)

        if name == "env":
            options, rest = _parse_options(args, _ENV_OPTIONS)
            split = next((v for o, v in options if o in ("S", "--split-string")), None)
            if split is None:
                return self._check(rest, more)
            self._script(_joined([split, *rest]))
            return False
        if name == "eval":
            for a in args:
                if _MARK in a.text:
                    raise _Held(a.raw)
            self._script(_joined(args))
            return False
        if name in ("source", "."):
            operands = args[1:] if args and args[0].text == "--" else args
            if operands and not _is_literal(operands[0]):
                raise _Held(operands[0].raw)
            return False
        if name == "trap":
            _, rest = _parse_options(args, _Options())
            if len(rest) > 1 and rest[0].text != "-":
                self._script(rest[0].text)
            return False
        if name == "alias":
            for a in args:
                _, eq, value = a.text.partition("=")
                if eq:
                    self._script(value)
                elif _MARK in a.text:
                    raise _Held(a.raw)
            return False
        if name == "watch":
            self._script(_joined(_parse_options(args, _WATCH_OPTIONS)[1]))
            return False
        if name == "xargs":
            return self._check_xargs(args)
        if name == "find":
            self._check_find(args)
            return False
        if name == "ssh":
            host = _parse_options(args, _SSH_OPTIONS)[1]
            command = _parse_options(host[1:], _SSH_OPTIONS)[1]
            if not command:
                return True
            self._script(_joined(command))
            return False

        for pattern, code, spec in _INTERPRETERS:
            if not pattern.match(name):
                continue
            for option, value in _parse_options(args, spec)[0]:
                if value and option in code and _MARK in value.text and not _MARKED.sub("", value.text).strip(" \t\n\r"):
                    raise _Held(value.raw)
            return False

        # `docker exec app sh -c "…"`: a shell handed to a command we do not know.
        if name in _TEXT_EXECS:
            return False
        for j, a in enumerate(args):
            if a.raw == a.text and a.text != "su" and _exec_name(a.text) in _SHELL_EXECS:
                return self._check(args[j:], more)
        return False

    def _check_shell(self, args: list[_Word], more: bool) -> bool:
        words = args
        command = stdin = False
        while True:
            options, words = _parse_options(words, _SHELL_OPTIONS)
            for option, value in options:
                if option == "--command" and value:
                    self._script(value.text)
                    return False
                if option in ("c", "--command"):
                    command = True
                if option == "s":
                    stdin = True
            # `bash +x -c …`: an option that turns a setting off.
            if not words or not words[0].text.startswith("+"):
                break
            words = words[2 if re.match(r"\+[A-Za-z]*[oO]\Z", words[0].text) else 1:]
        if not command:
            return stdin or not words
        if words:
            self._script(words[0].text)
        elif more:
            raise _Held("xargs")
        return False

    def _check_su(self, args: list[_Word]) -> bool:
        command = False
        for option, value in _parse_options(args, _SU_OPTIONS)[0]:
            if value is None:
                continue
            if option in ("c", "--command", "--session-command"):
                command = True
                self._script(value.text)
            elif option in ("s", "--shell") and not _is_literal(value):
                raise _Held(value.raw)
        return not command

    def _check_rafter(self, args: list[_Word]) -> bool:
        """``rafter agent exec`` runs its operand: one word is a script, several are an argv."""
        end = next((j for j, a in enumerate(args) if a.text == "--"), len(args))
        before = [a for a in args[:end] if not a.text.startswith("-")]
        if [a.text for a in before[:2]] != ["agent", "exec"]:
            return False
        if any(a.raw == "--dry-run" for a in args[:end]):
            return False
        operands = [*before[2:], *args[end + 1:]]
        if len(operands) != 1:
            return self._check(operands)
        self._script(operands[0].text)
        return False

    def _check_runner(self, name: str, args: list[_Word], more: bool) -> bool:
        words = args
        if name in ("npm", "pnpm", "yarn", "bun"):
            at = next((j for j, a in enumerate(args) if a.text in _RUN_SUBCOMMANDS), -1)
            # `pnpm --filter web exec …`: only options and their values come first.
            only_options = all(
                a.text.startswith("-") or (j > 0 and args[j - 1].text.startswith("-"))
                for j, a in enumerate(args[:max(at, 0)])
            )
            if at == -1 or not only_options:
                return False
            words = args[at + 1:]
        options, rest = _parse_options(words, _RUNNER_OPTIONS)
        call = next((v for o, v in options if o in ("c", "--call")), None)
        if call:
            self._script(call.text)
            return False
        if rest and _RAFTER_PACKAGE.match(rest[0].text.lower()):
            return self._check_rafter(rest[1:])
        return self._check(rest, more)

    def _check_xargs(self, args: list[_Word]) -> bool:
        options, rest = _parse_options(args, _XARGS_OPTIONS)
        placeholder = ""
        for option, value in options:
            if option in ("I", "J", "--replace"):
                placeholder = value.text if value and value.text else "{}"
            elif option == "i":
                placeholder = "{}"
        # Without a command xargs runs echo.
        if rest:
            self._check(_fill_in(rest, placeholder), placeholder == "")
        return False

    def _check_find(self, args: list[_Word]) -> None:
        k = 0
        while k < len(args):
            if args[k].text in _FIND_EXECS:
                end = k + 1
                while end < len(args) and args[end].text != ";" and not (
                    args[end].text == "+" and args[end - 1].text == "{}"
                ):
                    end += 1
                self._check(_fill_in(args[k + 1:end], "{}"))
                k = end
            k += 1
