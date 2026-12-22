"""Fish source handling: one tokenizer shared by block tracking, value parsing and redaction.

`tokenize` splits text into commands (words plus the operator that ends them) with source
spans, honouring quotes, `(...)` substitutions, `{...}` groups, comments and line
continuations. A quote or paren left open makes the last command run to the end of the text.
"""

from __future__ import annotations

import functools
import posixpath
import re
from bisect import bisect_right
from dataclasses import dataclass, field
from operator import itemgetter

from mac2nix.scanners._utils import (
    PRIVATE_KEY_RE,
    REDACTED,
    SENSITIVE_VALUE_PREFIX_RE,
    is_sensitive_shell_name,
)

Span = tuple[int, int]

_MAX_DEPTH = 24
_MAX_PASSES = 4
JOINING_OPS = frozenset({"|", "&&", "||"})
_DECORATORS = frozenset({"and", "or", "not", "!", "time"})
_PREFIX = _DECORATORS | {"command", "builtin", "env", "sudo", "exec"}
_BLOCK_PREFIX = _DECORATORS | {"command", "builtin", "if", "while", "begin", "else", "{"}
_REDACT_PREFIX = _PREFIX | _BLOCK_PREFIX
_OPENERS = frozenset({"if", "while", "for", "switch", "begin", "function"})
_ENV_ASSIGN = re.compile(r"[A-Za-z_]\w*=")
_SET_NO_ASSIGN = re.compile(r"-[A-Za-z]*[eqh][A-Za-z]*|--(?:erase|query|help)")
_READ_TAKES_VALUE = re.compile(
    r"-(?:-(?:prompt|prompt-str|right-prompt|command|nchars|delimiter|mode-name)|[A-Za-z]*[pPRcndm])"
)
_FUNCTION_VALUE_OPTIONS = frozenset(
    {"--on-event", "--on-variable", "--on-job-exit", "--on-process-exit", "--on-signal"}
    | {"--description", "--wraps", "--argument-names", "--inherit-variable"}
)

# --- redaction patterns; a NUL stands for a backslash that a level of quoting has consumed ---
_VARREF = r"\$[A-Za-z_]\w*(?:\[[^\]]*\])?"
_FIXED = re.compile(rf"(?:{_VARREF}|\b(?:bearer|basic|token|digest|negotiate)\b|[\s:/@,'\"\\\0])*+", re.IGNORECASE)
_SUB_INDEX = re.compile(r"\[(?:\d+|\$\w+|[\s.-])*+\]")
_SHORT_FLAG = re.compile(r"-[A-Za-z]")
_DEFAULT_OPTION = re.compile(r"--?(?:default|fallback|placeholder)(?:-\w+)*(?:=(.*))?", re.DOTALL)
# Commands whose output can be a literal taken from their own arguments.
_PRINTERS = frozenset(
    {"echo", "printf", "env", "base64", "eval", "sh", "bash", "zsh", "dash", "ksh", "fish"}
    | {"python", "perl", "ruby", "node", "osascript"}
)
_PROSE_NAMES = frozenset({"session", "private"})  # before a colon these are prose, unlike cookie
_LONG_OPTION = re.compile(r"--[A-Za-z][\w-]*")
_ABBR_TAKES_VALUE = frozenset({"-p", "--position", "-r", "--regex", "-f", "--function", "-c", "--command"})
# `name: value` / `name=value` anywhere in a word, quoted text or a comment (assignments, headers, JSON, URLs).
_TEXT_KEY = re.compile(r"""(?<![\w$.-])-{0,2}(?P<n>[A-Za-z_][\w.-]*)[\\\0]*["']?[ \t]*+(?P<s>[:=])[ \t]*+""")
# The value as it reads up to its first delimiter; a value that is only a variable ends there.
_FIRST_VALUE = {
    ":": re.compile(r"""[\\\0]*["'](?P<q>[^"'\\\0]*+)|(?P<h>[^"'\\\0\n]++)"""),
    "=": re.compile(r"""[\\\0]*["'](?P<q>[^"'\\\0]*+)|(?P<h>[^\s"'\\\0;,}&]++)"""),
}
_VALUE_END = re.compile(r"""[\\\0"']*(?:$|(?=[\s;,}&)\]|]))""")
_PROSE_QUOTE = re.compile(r"""(?<![^\s=(\[{,:\0])(?:"[^"]*"|'[^']*')(?![^\s;)\]},:\\\0])""")
_CONTRACTION = re.compile(r"[A-Za-z]+'[A-Za-z]")  # don't, it's
_ESCAPED = {'"': re.compile(r'\\(["\\$\n])'), "'": re.compile(r"\\(['\\])")}

_ANY = re.compile("")
_USERINFO = re.compile(r"[^\s/:@]+:[^\s@]+@")  # name:password@host without a scheme
_NAME_AND_PASSWORD = re.compile(r"\A(?!\d+:\d+\Z)[^\s:]+:(?!//).")
_COOKIE_PAIR = re.compile("=")
_HTPASSWD_FLAGS = re.compile(r"-[A-Za-z0-9]+")


@dataclass(frozen=True, slots=True)
class _Tool:
    """How a command takes credentials: its short options that take a value, and what makes a value secret."""

    value_letters: str
    secret: dict[str, re.Pattern[str]]
    attached_only: bool = False

    def option(self, word: str) -> tuple[str, int]:
        """The option in *word* and where its attached value would start."""
        if word.startswith("--"):
            name, equals, _value = word.partition("=")
            return name, len(name) + len(equals)
        match = re.match(rf"-[^-{self.value_letters}]*([{self.value_letters}])", word)
        return ("-" + match[1], match.end()) if match else ("", len(word))


_CURL = _Tool(
    "AbcCdDeEFhHKmoPQrtTuUwxXyYz",
    {
        **dict.fromkeys(("-u", "--user", "-U", "--proxy-user"), _ANY),
        **dict.fromkeys(("-x", "--proxy", "--preproxy"), _USERINFO),
        **dict.fromkeys(("-b", "--cookie"), _COOKIE_PAIR),
    },
)
# Options kept in a string or variable name no tool, so only `name:password` counts, not `--user 1000:1000`.
_LOOSE_OPTIONS = _Tool(_CURL.value_letters, _CURL.secret | dict.fromkeys(("-u", "--user", "-U"), _NAME_AND_PASSWORD))
_CREDENTIAL_TOOLS = {
    "curl": _CURL,
    "wget": _Tool("U", {"--user": _ANY}),
    "sshpass": _Tool("dfePp", {"-p": _ANY}),
    "mysql": _Tool("hPSDeup", {"-p": _ANY}, attached_only=True),  # `mysql -p DATABASE` prompts
    "redis-cli": _Tool("hpsatnrdDiIuX", {"-a": _ANY}),
}
_CONTAINER_LOGIN = _Tool("pu", {"-p": _ANY})  # `docker login -p PASSWORD`, unlike `docker run -p PORTS`
# Commands that store a value under a name, and the words that select that action.
_SETTERS = {
    "git": ({"config"},),
    "aws": ({"configure"}, {"set"}),
    "setenv": (),
    "npm": ({"set"},),
    "pnpm": ({"set"},),
    "yarn": ({"set"},),
    "launchctl": ({"setenv"},),
    "tmux": ({"setenv", "set-environment"},),
}


@dataclass(slots=True)
class Command:
    words: list[Span] = field(default_factory=list)
    op: str = ""
    unclosed: bool = False
    subs: list[Span] = field(default_factory=list)  # content of each `(...)` outside other substitutions
    quotes: list[Span] = field(default_factory=list)  # content of each quoted part
    taken: bool = False  # redaction already took this command as the input of a later `read`


def normalize_text(text: str) -> str:
    """Drop NULs and convert CRLF/CR to LF; callers split on LF only."""
    return text.replace("\x00", "").replace("\r\n", "\n").replace("\r", "\n")


def unquote(word: str) -> str:
    """Remove fish quoting and escapes from one word."""
    word = word.replace("\0", "")
    out: list[str] = []
    quote = ""
    i = 0
    while i < len(word):
        char = word[i]
        if char == "\\" and i + 1 < len(word):
            nxt = word[i + 1]
            escapable = {"'": "\\'", '"': '\\"$'}.get(quote)
            if nxt != "\n" or quote == "'":
                out.append(nxt if escapable is None or nxt in escapable else char + nxt)
            i += 2
            continue
        if not quote and char in "'\"":
            quote = char
        elif char == quote:
            quote = ""
        else:
            out.append(char)
        i += 1
    return "".join(out)


def _skip_quote(text: str, i: int, end: int) -> int | None:
    """Index after the quote opened at *i*, or None when it never closes."""
    quote = text[i]
    i += 1
    while i < end:
        if text[i] == "\\":
            i += 2
        elif text[i] == quote:
            return i + 1
        else:
            i += 1
    return None


def _group_end(
    text: str, i: int, end: int, *, prose: bool = False, ends: dict[int, int | None] | None = None
) -> int | None:
    """Index after the `(` or `{` group that opens at *i*, or None when it never closes.

    The groups nested in it are entered in *ends* too, so that a caller who keeps it reads the text once.
    """
    ends = {} if ends is None else ends
    if i in ends:
        return ends[i]
    opener = text[i]
    closer = ")" if opener == "(" else "}"
    first = i
    opened = [i]
    i += 1
    while i < end and opened:
        char = text[i]
        if char == "\\":
            i += 2
            continue
        if char in "'\"":
            skipped = _skip_quote(text, i, end)
            if skipped is None:
                break
            i = skipped
            continue
        if char == "#" and text[i - 1] in " \t\n;(" and not prose:
            newline = text.find("\n", i, end)
            i = end if newline < 0 else newline
            continue
        i += 1
        if char == opener:
            opened.append(i - 1)
        elif char == closer:
            ends[opened.pop()] = i
    ends.update(dict.fromkeys(opened))
    return ends[first]


def _double_quoted_subs(text: str, start: int, end: int, subs: list[Span]) -> None:
    """Record the `$(...)` substitutions inside the double-quoted string text[start:end]."""
    i = text.find("$(", start, end)
    while i >= 0:
        group = _group_end(text, i + 1, end)
        if group is None:
            return
        subs.append((i + 2, group - 1))
        i = text.find("$(", group, end)


class _Words:
    """Reads the words of text[:end], remembering where its groups end."""

    def __init__(self, text: str, end: int, *, prose: bool) -> None:
        self.text, self.end, self.prose = text, end, prose
        self.group_ends: dict[int, int | None] = {}

    def group_end(self, i: int) -> int | None:
        return _group_end(self.text, i, self.end, prose=self.prose, ends=self.group_ends)

    def skip_enclosed(self, i: int, command: Command) -> int | None:
        """Record the quoted part or `(...)` that opens at *i*, and return the index after it, None if it stays open."""
        if self.text[i] == "(":
            after = self.group_end(i)
            found = command.subs
        else:
            after = _skip_quote(self.text, i, self.end)
            found = command.quotes
            if after is not None and self.text[i] == '"':
                _double_quoted_subs(self.text, i, after, command.subs)
        if after is not None:
            found.append((i + 1, after - 1))
        return after

    def scan(self, start: int, command: Command) -> tuple[int, bool]:
        """End of the word at *start* and whether a quote or paren is left open; in prose neither can be."""
        text, end = self.text, self.end
        i = brace_end = start
        while i < end:
            char = text[i]
            if char == "\\":
                i += 2  # a backslash-newline inside a word joins its two halves
            elif self.prose and char == "'" and _CONTRACTION.fullmatch(text, start, i + 2):
                i += 1
            elif char in "'\"(":
                after = self.skip_enclosed(i, command)
                if after is None and not self.prose:
                    return end, True
                i = after or i + 1
            elif char == "{":
                if i >= brace_end:
                    brace_end = self.group_end(i) or i
                i += 1
            elif i >= brace_end and (
                char in " \t\n;|" or (char == "&" and text[i - 1] not in "<>" and text[i + 1 : i + 2] != ">")
            ):
                return i, False
            else:
                i += 1
        return min(i, end), False


def tokenize(text: str, start: int, end: int, *, prose: bool = False) -> tuple[list[Command], list[Span]]:
    """Commands and comment spans within text[start:end].

    With *prose* the text is quoted text or a comment: a quote, paren or apostrophe that does not pair up is
    an ordinary character, and `#` starts another command instead of a comment.
    """
    commands: list[Command] = []
    comments: list[Span] = []
    scanner = _Words(text, end, prose=prose)
    current = Command()
    previous_op = ""
    continued = comment_continues = False  # after a backslash-newline, a comment line does not end the command
    i = start
    while i < end:
        char = text[i]
        if char in " \t":
            i += 1
        elif char == "\\" and text.startswith("\n", i + 1):
            i += 2
            continued = True
        elif char == "#" and not prose:
            newline = text.find("\n", i, end)
            comments.append((i, end if newline < 0 else newline))
            i = comments[-1][1]
            comment_continues = continued
        elif char in ";\n|#" or (char == "&" and text[i + 1 : i + 2] != ">"):
            if char == "\n" and (comment_continues or (not current.words and previous_op in JOINING_OPS)):
                i += 1
                continued = comment_continues = False
                continue
            op = char * 2 if char in "|&" and text[i + 1 : i + 2] == char else char
            i += len(op)
            continued = comment_continues = False
            if current.words:
                current.op = op
                commands.append(current)
                current = Command()
            if op != "\n" or commands:
                previous_op = op
        else:
            at_head = not current.words and (i + 1 >= end or text[i + 1] in " \t\n") and char == "{"
            word_end, unclosed = (i + 1, False) if at_head else scanner.scan(i, current)
            current.words.append((i, word_end))
            i = word_end
            continued = comment_continues = False
            if unclosed:
                current.unclosed = True
                break
    if current.words:
        commands.append(current)
    return commands, comments


def command_words(text: str, command: Command) -> list[str]:
    return [text[a:b] for a, b in command.words]


@functools.lru_cache(maxsize=4096)
def _plain(word: str) -> str:
    """Keyword form of a word: quotes removed, never a keyword when escaped."""
    word = word.replace("\\\n", "")
    return "\x00" if "\\" in word else word.replace("'", "").replace('"', "")


def _skip(words: list[str], names: frozenset[str], i: int = 0) -> int:
    while i < len(words) and (_ENV_ASSIGN.match(words[i]) or _plain(words[i]) in names):
        i += 1
    return i


def split_flags(words: list[str], i: int = 0) -> tuple[list[str], int]:
    """Leading option words (unquoted) from index *i*, and the index of the first operand."""
    flags: list[str] = []
    while i < len(words) and unquote(words[i]).startswith("-"):
        flag = unquote(words[i])
        i += 1
        if flag == "--":
            break
        flags.append(flag)
    return flags, i


# --- blocks ---


def block_delta(words: list[str]) -> int:
    """Net blocks opened by one command (negative when it closes more than it opens)."""
    delta = -sum(w == "}" for w in words)
    i = _skip(words, _DECORATORS)
    while i < len(words):
        word = _plain(words[i])
        following = _plain(words[i + 1]) if i + 1 < len(words) else ""
        if word in _OPENERS:
            if following in {"-h", "--help"}:
                break
            delta += 1
            if word not in {"if", "while"}:
                break
            i = _skip(words, _DECORATORS, i + 1)
        elif word == "{":
            delta += 1
            i = _skip(words, _DECORATORS, i + 1)
        elif word == "else" and following == "if":
            i = _skip(words, _DECORATORS, i + 2)
        else:
            delta -= word == "end"
            break
    return delta


def block_depth(text: str) -> int:
    """Net block depth of top-level commands in *text*."""
    return sum(block_delta(command_words(text, c)) for c in tokenize(text, 0, len(text))[0])


def function_header(words: list[str]) -> str | None:
    """Name defined by `function ARGS...` (the words after the keyword)."""
    name: str | None = None
    i = 0
    while i < len(words):
        word = unquote(words[i])
        i += 1
        if word == "--":
            return name or (unquote(words[i]) if i < len(words) else None)
        if word in {"-h", "--help"}:
            return None
        if not word.startswith("-"):
            name = name or word
        elif word.startswith("--"):
            i += word in _FUNCTION_VALUE_OPTIONS
        elif match := re.search("[dwaevjpsV]", word):
            i += match.end() == len(word)  # the value is the next word unless attached
    return name


def head(words: list[str], *, past_blocks: bool = False) -> str:
    """The command word after any and/or/not/time, quotes removed; *past_blocks* also skips `if`, `begin` etc."""
    i = _skip(words, _BLOCK_PREFIX if past_blocks else _DECORATORS)
    return _plain(words[i]) if i < len(words) else ""


@dataclass(frozen=True, slots=True)
class FunctionBlock:
    """One `function ... end` definition; *conditional* when a block, `and`, `or`, && or || decides if it runs."""

    name: str
    start: int
    end: int
    conditional: bool


def function_blocks(text: str) -> tuple[list[FunctionBlock], list[str]]:
    """Function definitions in *text*, plus the names of those that never close.

    A function defined inside another function gets no entry of its own.
    """
    blocks: list[FunctionBlock] = []
    depth = 0
    pending: tuple[str, int, int, bool] | None = None
    joined = False
    for command in tokenize(text, 0, len(text))[0]:
        words = command_words(text, command)
        before = depth
        depth += block_delta(words)
        if pending is not None:
            if depth <= pending[2]:
                blocks.append(FunctionBlock(pending[0], pending[1], command.words[-1][1], pending[3]))
                pending = None
        else:
            i = _skip(words, _DECORATORS)
            if i < len(words) and _plain(words[i]) == "function" and (name := function_header(words[i + 1 :])):
                conditional = before > 0 or joined or not {"and", "or"}.isdisjoint(words[:i])
                pending = (name, command.words[i][0], before, conditional)
        joined = command.op in {"&&", "||"}
    return blocks, [pending[0]] if pending else []


@dataclass(frozen=True, slots=True)
class Statement:
    head: str
    words: list[str]
    text: str


def source_pipelines(text: str) -> list[str]:
    """Source text of each top-level pipeline up to its last `source` (or `.`), e.g. `starship init fish | source`."""
    ends: dict[int, int] = {}  # start of the pipeline to the end of that command
    start = 0
    previous_op = ""
    for command in tokenize(text, 0, len(text))[0]:
        words = command_words(text, command)
        k = _skip(words, _PREFIX)
        if previous_op != "|":
            start = command.words[0][0]
        elif k < len(words) and unquote(words[k]) in {"source", "."}:
            ends[start] = command.words[-1][1]
        previous_op = command.op
    return [text[a:b] for a, b in ends.items()]


def statements(text: str) -> list[Statement]:
    """Top-level commands with their leading modifiers (and, command, VAR=x ...) removed."""
    result: list[Statement] = []
    for command in tokenize(text, 0, len(text))[0]:
        words = command_words(text, command)
        k = _skip(words, _PREFIX)
        if k < len(words):
            source = text[command.words[k][0] : command.words[-1][1]]
            result.append(Statement(unquote(words[k]), words[k + 1 :], source))
    return result


# --- redaction ---


def _blank_subs(text: str, subs: list[Span]) -> str:
    """*text* with every `(...)`, its `$` and its `[index]` overwritten by slashes, offsets unchanged."""
    parts: list[str] = []
    copied = 0
    for a, b in subs:
        start = a - 2 if text[a - 2 : a - 1] == "$" else a - 1
        index = _SUB_INDEX.match(text, b + 1)
        end = index.end() if index else b + 1
        parts += [text[copied:start], "/" * (end - start)]
        copied = end
    return "".join(parts) + text[copied:]


def _is_safe_substitution(source: str, depth: int = 0) -> bool:
    """Whether `(source)` is one command that computes its output instead of printing a literal from it."""
    commands, comments = tokenize(source, 0, len(source))
    if depth > _MAX_DEPTH or len(commands) != 1 or commands[0].op or comments:
        return False
    if not all(_is_safe_substitution(source[a:b], depth + 1) for a, b in commands[0].subs):
        return False
    words = command_words(_blank_subs(source, commands[0].subs), commands[0])
    first = _skip(words, frozenset({"command", "builtin"}))
    if first >= len(words):
        return False
    name = posixpath.basename(unquote(words[first]))
    operands = words[first + 1 :]
    if name == "string":  # literals other than separators could be the secret being assembled
        operands = [w for w in operands[1:] if not w.startswith("-")]
    elif not _PRINTERS.isdisjoint({name, name.rstrip("0123456789.")}):
        operands = [w for w in operands if not _SHORT_FLAG.fullmatch(w)]
    else:  # `--default VALUE` is printed when the command finds nothing
        found = [(_DEFAULT_OPTION.fullmatch(unquote(w)), i) for i, w in enumerate(operands)]
        operands = [(m[1] or "".join(operands[i + 1 : i + 2])) for m, i in found if m]
    return _FIXED.fullmatch(" ".join(operands)) is not None


def _exempt(value: str, *, quoted: bool = False) -> bool:
    """Whether *value* consists of variable references, fixed scheme words and safe substitutions only.

    In *quoted* text only `$(...)` is a substitution.
    """
    if "(" in value:
        commands, _comments = tokenize(value, 0, len(value))
        subs = [(a, b) for command in commands for a, b in command.subs if not quoted or value[a - 2 : a - 1] == "$"]
        if not all(_is_safe_substitution(value[a:b]) for a, b in subs):
            return False
        value = _blank_subs(value, subs)
    return _FIXED.fullmatch(value) is not None


def _holds_userinfo(value: str) -> bool:
    match = _USERINFO.search(value)
    return match is not None and not _exempt(match[0])


class _CommandRedactor:
    """Finds the secret spans of one command, given the commands of its level (for pipelines)."""

    def __init__(self, text: str, level: list[Command], index: int, *, prose: bool) -> None:
        self.text, self.level, self.index, self.prose = text, level, index, prose
        self.out: list[Span] = []
        self.words = command_words(text, level[index])
        self.plain = [unquote(word) for word in self.words]
        self.spans = level[index].words
        self.k = _skip(self.words, _REDACT_PREFIX)
        self.last = len(self.words) - 1
        if level[index].unclosed:
            self.out.append(self.spans[-1])

    def redact(self, first: int, last: int, offset: int = 0) -> None:
        """Redact words *first* to *last*, sparing *offset* characters of the first one."""
        if first <= last <= self.last:
            start, end = self.spans[first][0] + offset, self.spans[last][1]
            if not _exempt(self.text[start:end]):
                self.out.append((start, end))

    def run(self) -> list[Span]:
        rules = {
            "set": self.set_rule,
            "alias": self.alias_rule,
            "abbr": self.abbr_rule,
            "read": self.read_rule,
            "for": self.for_rule,
        }
        if self.k <= self.last and (rule := rules.get(self.plain[self.k])):
            rule(self.k)
        self.tool_rules()
        for i, word in enumerate(self.plain):
            name, equals, value = word.partition("=")
            following = self.plain[i + 1] if i < self.last else "-"
            if equals and name.lower().endswith("proxy") and _holds_userinfo(value):
                self.redact(i, i)
            elif _LONG_OPTION.fullmatch(word) and is_sensitive_shell_name(word) and not following.startswith("-"):
                self.redact(i + 1, i + 1)
        if self.prose and "set" in self.plain[self.k + 1 : -1]:  # `e.g. set -gx NAME VALUE`
            i = self.plain.index("set", self.k + 1)
            if self.plain[i + 1].startswith("-"):
                self.set_rule(i)
        return self.out

    def set_rule(self, k: int) -> None:
        flags, i = split_flags(self.words, k + 1)
        if i > self.last or any(_SET_NO_ASSIGN.fullmatch(f) for f in flags):
            return
        name = self.plain[i].split("[")[0]
        proxy = name.lower().endswith("proxy") and any(map(_holds_userinfo, self.plain[i + 1 :]))
        if proxy or is_sensitive_shell_name(name):
            self.redact(i + 1, self.last)
        for n in range(i + 1, self.last + 1):
            if self.plain[n].startswith("-"):
                self.credential_option(n, _LOOSE_OPTIONS)

    def alias_rule(self, k: int) -> None:
        operands = [i for i in range(k + 1, self.last + 1) if not self.words[i].startswith("-")]
        if len(operands) == 2 and self.plain[operands[0]] != "pw" and is_sensitive_shell_name(self.plain[operands[0]]):
            self.redact(operands[1], operands[1])

    def abbr_rule(self, k: int) -> None:
        i = k + 1
        while i <= self.last and self.plain[i].startswith("-"):
            i += 2 if self.plain[i] in _ABBR_TAKES_VALUE else 1
        if i <= self.last and is_sensitive_shell_name(self.plain[i]):
            self.redact(i + 1, self.last)

    def read_rule(self, k: int) -> None:
        names: list[str] = []
        i = k + 1
        while i <= self.last and (word := self.plain[i]) != "<":
            if not word.startswith("-"):
                names.append(word)
            elif _READ_TAKES_VALUE.fullmatch(word):
                i += 1
            i += 1
        if not any(is_sensitive_shell_name(n) for n in names):
            return
        self.redact(i + 1, i + 1)  # `read token < (echo SECRET | psub)`
        first = self.index
        while first > 0 and self.level[first - 1].op == "|" and not self.level[first - 1].taken:
            first -= 1
            self.level[first].taken = True  # not walked again by an earlier read in the same pipeline
            self.out.append((self.level[first].words[0][0], self.level[first].words[-1][1]))

    def for_rule(self, k: int) -> None:
        if self.plain[k + 2 : k + 3] == ["in"] and is_sensitive_shell_name(self.plain[k + 1]):
            self.redact(k + 3, self.last)

    def tool_rules(self) -> None:
        """Rules for tools that may follow a wrapper (`sudo -E`, `env -i`, `xargs`), so any word can be the tool."""
        tools: dict[str, _Tool] = {}
        if self.prose and self.plain[0].startswith("-"):
            tools[""] = _LOOSE_OPTIONS
        names: set[str] = set()
        settings: set[str] = set()
        for i, word in enumerate(self.plain):
            name = posixpath.basename(word)
            names.add(name)
            tool = "mysql" if name.startswith("mysql") else name
            if tool in _CREDENTIAL_TOOLS:
                tools[tool] = _CREDENTIAL_TOOLS[tool]
            elif word == "login" and not {"docker", "podman"}.isdisjoint(names):
                tools[word] = _CONTAINER_LOGIN
            elif word.startswith("-"):
                for candidate in tools.values():
                    self.credential_option(i, candidate)
            if tool in _SETTERS and tool not in settings:
                settings.add(tool)
                self.setter_rule(i, _SETTERS[tool])
        if "htpasswd" in names:
            self.htpasswd_rule()

    def htpasswd_rule(self) -> None:
        """`htpasswd -b FILE USER PASSWORD`, or `-nb USER PASSWORD`."""
        rest = iter(range([posixpath.basename(word) for word in self.plain].index("htpasswd") + 1, self.last + 1))
        flags = ""
        operands: list[int] = []
        for n in rest:
            if _HTPASSWD_FLAGS.fullmatch(self.plain[n]):
                flags += self.plain[n]
                if self.plain[n][-1] in "Cr":  # cost and rounds
                    next(rest, None)
            else:
                operands.append(n)
        for n in operands[1 if "n" in flags else 2 :][:1]:
            if "b" in flags:
                self.redact(n, n)

    def setter_rule(self, i: int, verbs: tuple[set[str], ...]) -> None:
        """`git config NAME VALUE`, `aws configure set NAME VALUE` and the like, with options anywhere."""
        rest = iter(range(i + 1, self.last + 1))
        if all(any(self.plain[n] in verb for n in rest) for verb in verbs):
            for n in rest:
                if not self.words[n].startswith("-") and is_sensitive_shell_name(self.plain[n]):
                    self.redact(n + 1, self.last)
                    return

    def credential_option(self, i: int, tool: _Tool) -> None:
        """Redact the credential that option word *i* carries, attached or as the next word."""
        word = self.plain[i]
        option, offset = tool.option(word)
        secret = tool.secret.get(option)
        if secret is None:
            return
        if offset < len(word):
            if secret.search(word[offset:]):
                self.redact(i, i, offset if self.words[i][:offset] == word[:offset] else 0)
        elif i < self.last and not tool.attached_only and secret.search(self.plain[i + 1]):
            self.redact(i + 1, i + 1)


def _enclosing(spans: list[Span], pos: int) -> Span | None:
    """The span that holds *pos*, among disjoint spans in order; the offset just after its text counts."""
    i = bisect_right(spans, pos, key=itemgetter(0)) - 1
    return spans[i] if i >= 0 and pos <= spans[i][1] else None


def _value_spans(text: str, pos: int, limit: int, separator: str, *, prose: bool) -> tuple[Span | None, int]:
    """What to redact of the value at *pos*, up to *limit*, and where to look for the next key."""
    first = _FIRST_VALUE[separator].match(text, pos, limit)
    if first and _exempt(first[first.lastgroup or 0], quoted=prose) and _VALUE_END.match(text, first.end(), limit):
        return None, first.end()
    return None if _exempt(text[pos:limit], quoted=prose) else (pos, limit), limit


def _text_spans(text: str, start: int, end: int, command: Command | None = None) -> list[Span]:
    """Values of sensitive `name: value` / `name=value` text, each taken to the end of what encloses it.

    Within a word of *command* that is the end of the word; names inside its quotes are read when that
    quoted text is, except for a value that continues after the closing quote. Without a *command* the
    text is prose: the enclosing quotes are those that open and close like words.
    """
    found: list[Span] = []
    quotes: list[Span] | None = None if command is None else command.quotes
    pos = start
    while key := _TEXT_KEY.search(text, pos, end):
        pos = key.end()
        name, separator, limit = key["n"], key["s"], end
        not_a_key = separator == ":" and (name.lower() in _PROSE_NAMES or text[key.start() - 1 : key.start()] == "/")
        if not_a_key or not is_sensitive_shell_name(name):
            continue
        if command and _enclosing(command.subs, key.start()):
            continue
        if quotes is None:
            quotes = [(m.start() + 1, m.end() - 1) for m in _PROSE_QUOTE.finditer(text, start, end)]
        enclosing = _enclosing(quotes, key.start())
        if enclosing and pos > enclosing[1]:
            enclosing = None
        if enclosing and command:
            pos, separator = enclosing[1] + 1, "="
        elif enclosing:
            limit = enclosing[1]
        span, pos = _value_spans(text, pos, limit, separator, prose=command is None)
        if span:
            # `token"=abc"`: the value starts inside the quotes, and the closing quote has to stay
            opened = _enclosing(command.quotes, span[0]) if command else None
            found += [(span[0], opened[1]), (opened[1] + 1, span[1])] if opened else [span]
    return found


class _Collector:
    """Gathers the secret spans of a source and of everything nested in it."""

    def __init__(self) -> None:
        self.out: list[Span] = []
        self.seen: set[tuple[int, str, bool]] = set()

    def walk(self, text: str, base: int = 0, depth: int = 0, *, prose: bool = False) -> None:
        """Add the secret spans of *text*, which starts at offset *base* of the whole source.

        *prose* marks quoted text and comments: possibly code, but quotes and parens need not balance.
        """
        if (base, text, prose) in self.seen:
            return
        self.seen.add((base, text, prose))
        if depth > _MAX_DEPTH:
            self.out.append((base, base + len(text)))
            return
        commands, comments = tokenize(text, 0, len(text), prose=prose)
        spans = _text_spans(text, 0, len(text)) if prose else []
        for index, command in enumerate(commands):
            spans += _CommandRedactor(text, commands, index, prose=prose).run()
            if not prose:
                for a, b in command.words:
                    spans += _text_spans(text, a, b, command)
            for a, b in command.subs:
                self.walk(text[a:b], base + a, depth + 1, prose=prose)
            for a, b in command.quotes:
                content = _ESCAPED[text[a - 1]].sub(lambda m: "\0" + m[1].replace("\n", "\0"), text[a:b])
                self.walk(content, base + a, depth + 1, prose=True)
        for a, b in comments:
            content = text[a:b].lstrip("#")
            self.walk(content, base + b - len(content), depth + 1, prose=True)
        self.out += [(base + a, base + b) for a, b in spans]


def _apply(text: str, spans: list[Span]) -> str:
    merged: list[list[int]] = []
    for a, b in sorted(span for span in spans if span[0] < span[1]):
        if merged and a <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], b)
        else:
            merged.append([a, b])
    parts: list[str] = []
    copied = 0
    for a, b in merged:
        parts += [text[copied:a], REDACTED]
        copied = b
    return "".join(parts) + text[copied:]


def redact_fish_source(text: str) -> str:
    """Replace secret values in fish source with a marker, keeping everything else as written.

    Redacting can change quote and comment state, so passes repeat until the text is stable;
    text that never settles is withheld whole. That makes the function idempotent.
    """
    text = PRIVATE_KEY_RE.sub(REDACTED, normalize_text(text))
    for _ in range(_MAX_PASSES):
        collector = _Collector()
        collector.walk(text)
        redacted = SENSITIVE_VALUE_PREFIX_RE.sub(REDACTED, _apply(text, collector.out))
        if redacted == text:
            return text
        text = redacted
    return REDACTED
