"""Leaves out of a scanned config.fish what holds a secret, and all that depended on it.

Leaving out only the secret could make other code run that the part left out used to prevent, so whatever
acted on it goes too. The text is read as pieces: single commands, and whole function definitions. Starting
from the pieces that hold a secret, four rules are followed until nothing new goes:

1. A piece that shares its line, its pipeline or its `$status` with others takes its unit along: the whole
   top-level statement, and those joined to it. So does a block header, and anything in a `while`. Here the
   last line acts on how curl ended, so all four go:

       if test -d /srv
           curl --token SECRET https://example.com
       end
       and rm -r /srv/old

2. A function or alias takes along every piece that calls it, other functions included.
3. A variable that is no longer set takes along the later code that uses it. A function that reads it stays,
   but calls of that function in config.fish go. Here the second line would otherwise remove /tmp:

       set -l cache SECRET
       rm -r "$cache"/tmp

4. Code that could have ended the file (`exit`, `return`, `exec`) takes along the rest of the file. Here
   rule 2 applies to the second line, and then this one to all that follows it:

       function on_vpn; curl --token SECRET https://vpn.example.com; end
       on_vpn; or exit

Functions and variables are followed by name. Not followed are names that are only known when the config runs
(`$cmd`), files that it sources, and events: an `--on-event` function counts as one that nothing calls.
"""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections import defaultdict, deque
from collections.abc import Iterable
from dataclasses import dataclass, field

from mac2nix.scanners._fish import (
    JOINING_OPS,
    Command,
    block_delta,
    block_depth,
    command_words,
    function_blocks,
    function_header,
    head,
    past_prefix,
    split_flags,
    tokenize,
    unquote,
)
from mac2nix.scanners._utils import REDACTED, SENSITIVE_VALUE_PREFIX_RE

_LABEL_RE = re.compile(r"[\w.+?=:@%,-]{1,100}", re.ASCII)
_INDENT_RE = re.compile(r"[ \t]*")
_SECRET_RE = re.compile(f"{re.escape(REDACTED)}|{SENSITIVE_VALUE_PREFIX_RE.pattern}")

_MAX_DEPTH = 24
_BLOCK_WORDS = frozenset({"if", "while", "for", "switch", "begin", "function", "else", "case", "end", "{", "}"})
_LEAVES_SHELL = frozenset({"exit", "exec"})
_LEAVES_FILE = _LEAVES_SHELL | {"return"}

_ON_STATUS = "$status"  # in place of a command word, for a command that acts on how the one before it ended
_STATUS_RE = re.compile(r"\$(?:pipe)?status\b")
_KEEPS_STATUS = frozenset({"", "set", "for", "switch", "case", "end", "}"})  # "" is a bare begin, else or {
_VARIABLE_RE = re.compile(r"\$(\w+)")
_MATCH_GROUP_RE = re.compile(r"\(\?P?<(\w+)>")  # `string match -r` sets a variable for each
_ON_VARIABLE_RE = re.compile(r"(?:-v|--on-variable=?)(\w*)")
_SET_QUERY_RE = re.compile(r"-[A-Za-z]*[qnS][A-Za-z]*|--(?:query|names|show)")
_SET_ERASE_RE = re.compile(r"-[A-Za-z]*e[A-Za-z]*|--erase")

_SENSITIVE = "sensitive"
_DEPENDS = "depends on a withheld part"
_LINE = "# mac2nix: line withheld ({})"
_REST = "# mac2nix: rest of config.fish withheld ({}): the part left out here can exit or return"
_FILE_WITHHELD = "# mac2nix: config.fish withheld (sensitive)\n"


def is_secret(text: str) -> bool:
    return _SECRET_RE.search(text) is not None


# --- what a piece involves ---


@dataclass(slots=True)
class _Code:
    """Names that a stretch of fish source involves, as far as its text shows."""

    calls: set[str] = field(default_factory=set)
    reads: set[str] = field(default_factory=set)
    sets: set[str] = field(default_factory=set)
    defines: set[str] = field(default_factory=set)  # functions and aliases

    def add(self, text: str, commands: Iterable[Command] | None = None, depth: int = 0) -> None:
        """Take in *text*, or only its *commands*, with its substitutions, `eval` arguments and alias bodies."""
        if depth > _MAX_DEPTH:
            return
        for command in tokenize(text, 0, len(text))[0] if commands is None else commands:
            words = command_words(text, command)
            first = past_prefix(words)
            if first < len(words):
                name = unquote(words[first])
                # `command NAME` does not run the function NAME, but `builtin exit` does exit.
                if name in _LEAVES_FILE or {"command", "builtin"}.isdisjoint(words[:first]):
                    self.calls.add(name)
                self.add(self._take_in(name, words[first + 1 :]), depth=depth + 1)
            for a, b in command.subs:
                self.add(text[a:b], depth=depth + 1)

    def _take_in(self, name: str, args: list[str]) -> str:
        """Take in one command, and return the source text in its arguments: what it evaluates, now or later."""
        flags, i = split_flags(args)
        operands = [unquote(word) for word in args[i:]]
        if name == "set":
            names = [operand.split("[")[0] for operand in operands]
            tests = any(map(_SET_QUERY_RE.fullmatch, flags))
            erases = any(map(_SET_ERASE_RE.fullmatch, flags))
            if tests or erases:  # `set -e` fails for a variable that is not set
                self.reads.update(names)
            if not tests:
                self.sets.update(names if erases else names[:1])
        elif name in {"read", "export", "for"}:
            names = operands[:1] if name == "for" else operands
            self.sets.update(operand.split("=")[0] for operand in names)
        elif name == "string":
            self.sets.update(group for operand in operands for group in _MATCH_GROUP_RE.findall(operand))
        elif name == "function":
            self.defines.add(function_header(args) or "")
        elif name == "alias":
            alias, body = _alias(args)
            self.defines.add(alias)
            return body
        elif name in {"functions", "type"}:  # `functions -q NAME` tests it, `functions -c NAME NEW` copies it
            self.calls.update(operands)
            if {"-c", "--copy"} & set(flags):
                self.defines.update(operands[1:])
            elif {"-e", "--erase"} & set(flags):
                self.defines.update(operands)
        elif name == "eval":
            return " ".join(map(unquote, args))
        elif name in {"bind", "trap"}:  # a key or a signal runs it later
            return "\n".join(operands)
        return ""


def _alias(args: list[str]) -> tuple[str, str]:
    """Name and body given by the words after `alias`, as in `NAME BODY` or `NAME=BODY`; empty for anything else."""
    operands = [unquote(word) for word in args[split_flags(args)[1] :]]
    if operands and "=" in operands[0]:
        operands[:1] = operands[0].split("=", 1)
    return (operands[0], " ".join(operands[1:])) if len(operands) > 1 else ("", "")


# --- how pieces hang together ---


@dataclass(slots=True)
class _Step:
    """What one command does with blocks and with `$status`."""

    entry: str  # its command word; _ON_STATUS, or "" when the status before it is still there after it
    word: str = ""  # its first word, which can be a block keyword
    op: str = ""
    delta: int = 0  # net blocks opened
    inner: set[str] = field(default_factory=set)  # the entry of each substitution
    returns: bool = False
    loops: bool = False  # a `while`
    decides: bool = False  # its own status is used right away, as a condition or by a pipe, && or ||


def _step(text: str, command: Command) -> _Step:
    words = command_words(text, command)
    prefix = words[: past_prefix(words)]
    step = _Step(_entry(words), head(words), command.op, block_delta(words))
    step.returns = head(words, past_blocks=True) == "return"
    step.loops = "while" in prefix
    step.decides = step.loops or "if" in prefix or command.op in JOINING_OPS
    for a, b in command.subs:
        entries = (_entry(command_words(text, nested)) for nested in tokenize(text, a, b)[0])
        step.inner.add(next(filter(None, entries), ""))
    return step


def _entry(words: list[str]) -> str:
    """What `_Step.entry` is for one command."""
    if unquote(words[0]) in {"and", "or"} or any(map(_STATUS_RE.search, words)):
        return _ON_STATUS
    name = head(words, past_blocks=True)
    args = words[past_prefix(words) + 1 :]
    if name == "set":
        flags = split_flags(args)[0]
        tests = any(_SET_QUERY_RE.fullmatch(flag) or _SET_ERASE_RE.fullmatch(flag) for flag in flags)
        return name if tests or any("(" in word for word in words) else ""
    if name == "eval":
        source = " ".join(map(unquote, args))
        nested = next((command_words(source, command) for command in tokenize(source, 0, len(source))[0]), words)
        return name if head(nested, past_blocks=True) == name else _entry(nested)
    return "" if name in _KEEPS_STATUS or (name == "return" and not args) else name


@dataclass(slots=True)
class _Piece:
    """A top-level command or a whole function definition of config.fish, or a function file."""

    step: _Step
    code: _Code = field(default_factory=_Code)
    name: str | None = None  # of the function or alias it defines; `code` only runs when that is called
    body: list[_Step] = field(default_factory=list)  # that code
    source: str | None = None  # of a function that is always defined
    is_function: bool = False
    watches: str = ""  # the variable of an --on-variable function, which runs when that is set
    start: int = 0
    end: int = 0
    lines: tuple[int, int] = (0, 0)
    joined: bool = False  # by a pipe, && or || to the next piece, or that one acts on its status
    unit: int = -1  # -1 is before all of config.fish
    alone: bool = True  # can go without the rest of its unit


def _definition(text: str, commands: list[Command], name: str) -> _Piece:
    piece = _Piece(_Step("function"), _Code(defines={name}), name, is_function=True)
    piece.code.add(text, commands)
    piece.body = [_step(text, command) for command in commands]
    for step in piece.body:
        if step.word == "function":  # a call of the function does not run this line
            step.entry = ""
    return piece


def _single(text: str, command: Command) -> _Piece:
    words = command_words(text, command)
    piece = _Piece(_step(text, command))
    if head(words, past_blocks=True) == "alias" and (alias := _alias(words[past_prefix(words) + 1 :]))[0]:
        piece.name, body = alias
        piece.body = [_step(body, nested) for nested in tokenize(body, 0, len(body))[0]]
    piece.code.add(text, [command])
    return piece


def _watched(words: list[str]) -> str:
    """The variable of `--on-variable` among the words of a function header."""
    for word, following in zip(words, [*words[1:], ""], strict=True):
        if match := _ON_VARIABLE_RE.fullmatch(word):
            return match[1] or following
    return ""


def _pieces(text: str, files: Iterable[_Piece] = ()) -> list[_Piece]:
    """The pieces of *text*, with how they hang together; *files* are functions they may call."""
    blocks = iter(function_blocks(text)[0])
    block = next(blocks, None)
    commands = tokenize(text, 0, len(text))[0]
    newlines = [m.start() for m in re.finditer("\n", text)] + [len(text)]
    pieces: list[_Piece] = []
    i = 0
    while i < len(commands):
        first, end = commands[i], commands[i].words[-1][1]
        if block and block.start < end:
            last = i
            while last + 1 < len(commands) and commands[last + 1].words[0][0] < block.end:
                last += 1
            piece = _definition(text, commands[i : last + 1], block.name)
            words, end = command_words(text, first), block.end
            piece.source = None if block.conditional else text[block.start : end]
            piece.watches = _watched(words)
            piece.step.op = commands[last].op
            if _entry(words) == _ON_STATUS:
                piece.step.entry = _ON_STATUS
            block = next(blocks, None)
            i = last
        else:
            piece = _single(text, first)
        start = piece.start = first.words[0][0]
        piece.end = end
        piece.code.reads.update(_VARIABLE_RE.findall(text, start, end))
        line = bisect_left(newlines, start)
        piece.lines = (newlines[line - 1] + 1 if line else 0, newlines[bisect_left(newlines, end)])
        pieces.append(piece)
        i += 1
    _link(pieces, files)
    return pieces


def _link(pieces: list[_Piece], files: Iterable[_Piece]) -> None:
    """Fill in `joined`, `unit` and `alone`."""
    acting, passing = _status_functions([*pieces, *files])
    acts = _flow([piece.step for piece in pieces], acting, passing, at_end=False)
    for i, piece in enumerate(pieces):
        piece.joined = piece.step.op in JOINING_OPS or acts[i + 1]

    opened: list[int] = []  # one entry per open block
    tied = [0] * len(pieces)  # changes in the number of blocks around that only go whole
    apart = [True] * (len(pieces) + 1)  # whether nothing connects piece i to the one before it
    unit = -1
    for i, piece in enumerate(pieces):
        if i:
            apart[i] = not pieces[i - 1].joined and piece.lines[0] > pieces[i - 1].lines[1]
        unit += apart[i] and not opened
        piece.unit = unit
        opened += [i] * piece.step.delta
        for _ in range(min(-piece.step.delta, len(opened))):
            start = opened.pop()
            opener = pieces[start]
            # A `for` whose first command acts on the status that the last one left the time before.
            repeats_on_status = opener.step.entry == "" and opener.joined
            piped = start > 0 and pieces[start - 1].step.op == "|"
            if opener.step.loops or piece.joined or piped or repeats_on_status:
                tied[start] += 1
                tied[i] -= 1
    around = 0
    for i, piece in enumerate(pieces):
        around += tied[i]
        is_block = piece.step.delta != 0 or piece.step.word in _BLOCK_WORDS
        piece.alone = apart[i] and apart[i + 1] and not (is_block or around)


def _status_functions(pieces: list[_Piece]) -> tuple[set[str], set[str]]:
    """Names of the functions that act on the status they are called with, and of those that keep it.

    A function is one of the first when something in its body acts on that status, and one of the second when
    something after the body could.
    """
    definitions = [piece for piece in pieces if piece.name is not None]
    # Of a copy, and of a function defined inside another one, the body is not looked at.
    acting = {_ON_STATUS} | {name for piece in pieces for name in piece.code.defines if name != piece.name}
    passing: set[str] = set()
    callers: dict[str, list[_Piece]] = defaultdict(list)
    for piece in definitions:
        for name in {name for step in piece.body for name in (step.entry, *step.inner)}:
            callers[name].append(piece)
    waiting = {id(piece): piece for piece in definitions}  # in order, and each only once
    while waiting:
        piece = waiting.pop(next(iter(waiting)))
        for names, at_end in ((acting, False), (passing, True)):
            if piece.name and piece.name not in names and _flow(piece.body, acting, passing, at_end=at_end)[0]:
                names.add(piece.name)
                waiting.update((id(caller), caller) for caller in callers[piece.name])
    return acting, passing


def _flow(steps: list[_Step], acting: set[str], passing: set[str], *, at_end: bool) -> list[bool]:
    """Whether something acts on the status that each step starts with; *at_end* is that for what follows them."""
    result = [False] * len(steps) + [at_end]
    skips = _skips(steps)
    for i in reversed(range(len(steps))):
        step = steps[i]
        after = at_end if step.returns else result[i + 1] or result[skips.get(i, i + 1)]
        result[i] = step.entry in acting or not (step.inner.isdisjoint(acting) and step.inner.isdisjoint(passing))
        result[i] |= (after or step.decides) and (step.entry == "" or step.entry in passing)
    return result


def _skips(steps: list[_Step]) -> dict[int, int]:
    """Where a block goes on when one of its branches does not run: the next case, else or end."""
    result: dict[int, int] = {}
    markers: list[int] = []  # the last one of each open block
    for i, step in enumerate(steps):
        if markers and step.delta <= 0 and step.word in _BLOCK_WORDS:
            if steps[markers[-1]].word not in {"begin", "{", "function"}:  # these always run
                result[markers[-1]] = i
            markers[-1] = i
        markers += [i] * step.delta
        del markers[len(markers) + min(step.delta, 0) :]
    return result


# --- what goes along ---


class _Spread:
    """What goes when some pieces go.

    `out` has the indexes of the pieces left out, `lost` those of the definitions whose function is then
    gone, and `rest` is the unit from which on everything is out. A definition in `movable` can become a
    function file, so it is only lost by holding a secret or by calling something that is lost.
    """

    def __init__(self, pieces: list[_Piece], movable: set[int]) -> None:
        self.pieces, self.movable = pieces, movable
        self.out: set[int] = set()
        self.lost: set[int] = set()
        self.units: dict[int, list[int]] = defaultdict(list)
        self.definitions: dict[str, list[int]] = defaultdict(list)
        self.callers: dict[str, list[int]] = defaultdict(list)
        self.readers: dict[str, list[int]] = defaultdict(list)
        self.watchers: dict[str, list[int]] = defaultdict(list)
        for i, piece in enumerate(pieces):
            self.units[piece.unit].append(i)
            for name in piece.code.calls:
                self.callers[name].append(i)
            for name in piece.code.reads:
                self.readers[name].append(i)
            for name in piece.code.defines if piece.name is not None else ():
                self.definitions[name].append(i)
            if piece.watches:
                self.watchers[piece.watches].append(i)
        self.first_calls = self._first_calls()
        self.rest = max(self.units, default=-1) + 1
        self._whole: set[int] = set()
        self._events: deque[tuple[str, str, int]] = deque()  # what happened to which name, from which unit on
        self._seen: dict[tuple[str, str], int] = {}

    def take(self, i: int, *, along: bool = False) -> None:
        """Leave piece *i* out; *along* when that is only because its unit goes."""
        piece = self.pieces[i]
        new = i not in self.out
        self.out.add(i)
        if new and (piece.name is None or piece.watches):
            self._skip(piece, piece.unit)
        if piece.name is not None and i not in self.lost and not (along and self._can_move(i)):
            self.lost.add(i)
            self._events += [("gone", name, piece.unit) for name in piece.code.defines]
        if new and not piece.alone:
            self.take_unit(piece.unit)

    def take_unit(self, unit: int) -> None:
        if unit not in self._whole:
            self._whole.add(unit)
            for i in self.units[unit]:
                self.take(i, along=True)

    def take_rest(self, unit: int) -> None:
        end, self.rest = self.rest, min(unit, self.rest)
        for taken in range(self.rest, end):
            self.take_unit(taken)

    def follow(self) -> None:
        """Take out what depends on what is out. Code outside functions only depends on what comes before it."""
        while self._events:
            event, name, unit = self._events.popleft()
            if self._seen.get((event, name), unit + 1) <= unit:
                continue
            self._seen[event, name] = unit
            if event == "skipped":  # a call of the function
                for i in self.definitions[name]:
                    self._skip(self.pieces[i], unit)
                continue
            if event == "unset":
                for i in self.watchers[name]:
                    self._skip(self.pieces[i], unit)
            for i in (self.readers if event == "unset" else self.callers)[name]:
                piece = self.pieces[i]
                if piece.name is None:
                    if piece.unit >= unit:
                        self.take(i)
                elif event == "gone" or piece.watches:
                    self.take(i)
                else:  # the definition stays, but calling it does something else now
                    self._events += [("changed", defined, unit) for defined in piece.code.defines]

    def _skip(self, piece: _Piece, unit: int) -> None:
        """The code of *piece* would have run at *unit*."""
        self._events += [("unset", name, unit) for name in piece.code.sets]
        self._events += [("gone", name, unit) for name in piece.code.defines if name != piece.name]
        self._events += [("skipped", name, unit) for name in piece.code.calls]
        if piece.code.calls & (_LEAVES_FILE if piece.name is None else _LEAVES_SHELL):
            self.take_rest(unit)

    def _can_move(self, i: int) -> bool:
        """Whether the function can become a file. Code before the definition would find that, too."""
        piece = self.pieces[i]
        return i in self.movable and self.first_calls.get(piece.name or "", piece.unit) >= piece.unit

    def _first_calls(self) -> dict[str, int]:
        """The unit that first calls each function, itself or through others."""
        result: dict[str, int] = {}
        for piece in self.pieces:
            waiting = list(piece.code.calls) if piece.name is None or piece.watches else []
            while waiting:
                name = waiting.pop()
                if name not in result:
                    result[name] = piece.unit
                    waiting += [call for i in self.definitions[name] for call in self.pieces[i].code.calls]
        return result


# --- the resulting text ---


@dataclass(frozen=True, slots=True)
class Carried:
    """config.fish without its secrets, and what that means for the functions."""

    text: str
    withheld: int  # comments that stand for a secret
    dependent: int  # comments that stand for code that only depended on one, apart from functions in `lost`
    functions: frozenset[str]  # defined in `text`
    files: dict[str, str]  # functions that `text` does not take care of, by name
    lost: frozenset[str]  # functions that hold a secret or call something withheld


@dataclass(frozen=True, slots=True)
class _Region:
    """Text that a comment replaces; *piece* when it is a single one."""

    start: int
    end: int
    label: str
    piece: _Piece | None = None


def withhold(text: str, bodies: dict[str, str]) -> Carried:
    """config.fish *text* with a comment in place of every part that has to go.

    *bodies* has the source of the known functions by name. All of *text* goes when a secret would remain, or
    when what remains would not have its blocks balanced.
    """
    blocks = function_blocks(text)[0]
    always = {block.name for block in blocks if not block.conditional}
    # A conditional definition must not become a file, which would define it always.
    sometimes = {(block.name, text[block.start : block.end]) for block in blocks if block.conditional}
    files = {name: body for name, body in bodies.items() if name not in always and (name, body) not in sometimes}
    file_pieces = [_definition(body, tokenize(body, 0, len(body))[0], name) for name, body in files.items()]
    for piece, body in zip(file_pieces, files.values(), strict=True):
        piece.code.reads.update(_VARIABLE_RE.findall(body))
    pieces = _pieces(text, file_pieces)

    secrets = [match.start() for match in _SECRET_RE.finditer(text)]
    starts = [piece.start for piece in pieces]
    held = {i for secret in secrets if (i := bisect_right(starts, secret) - 1) >= 0 and secret < pieces[i].end}
    held |= {i for i, body in enumerate(files.items(), len(pieces)) if any(map(is_secret, body))}
    spread = _Spread([*pieces, *file_pieces], {i for i, piece in enumerate(pieces) if _is_movable(piece, bodies)})
    for i in sorted(held):
        spread.take(i)
    spread.follow()

    regions = _regions(text, spread, secrets)
    result = _replace(text, regions)
    if is_secret(result) or block_depth(result) != block_depth(text):
        spread.take_rest(0)
        spread.follow()
        regions = [_Region(0, len(text), _FILE_WITHHELD)]
        result = _FILE_WITHHELD

    kept = {piece.name or "" for i, piece in enumerate(pieces) if piece.is_function and i not in spread.out}
    named = {r.piece.name for r in regions if r.piece and r.piece.source and _DEPENDS not in r.label}
    files |= {name: bodies[name] for name in always - kept - named if name in bodies}
    lost = {spread.pieces[i].name or "" for i in spread.lost if spread.pieces[i].unit < 0 or spread.pieces[i].source}
    dependent = [region for region in regions if _DEPENDS in region.label]
    return Carried(
        text=result,
        withheld=len(regions) - len(dependent),
        dependent=sum(not (region.piece and region.piece.name in files) for region in dependent),
        functions=frozenset(kept),
        files=files,
        lost=frozenset(lost),
    )


def _is_movable(piece: _Piece, bodies: dict[str, str]) -> bool:
    """Whether the piece is a function that works the same from a file, which fish only loads to call it."""
    return piece.source is not None and piece.source == bodies.get(piece.name or "") and not piece.watches


def _regions(text: str, spread: _Spread, secrets: list[int]) -> list[_Region]:
    """What to replace, in order: whole units, single pieces on lines of their own, and comments with a secret."""

    def why(start: int, end: int) -> str:
        i = bisect_left(secrets, start)
        return _SENSITIVE if i < len(secrets) and secrets[i] < end else _DEPENDS

    regions: list[_Region] = []
    for unit, members in spread.units.items():
        pieces = [spread.pieces[i] for i in members if i in spread.out]
        if not pieces or not 0 <= unit < spread.rest:
            continue
        if all(piece.alone for piece in pieces):
            for piece in pieces:
                reason = why(*piece.lines)
                label = _label(text, piece) if reason == _SENSITIVE else _LINE.format(reason)
                regions.append(_Region(*piece.lines, label, piece))
        else:
            start, end = pieces[0].lines[0], pieces[-1].lines[1]
            regions.append(_Region(start, end, _LINE.format(why(start, end))))
    if spread.rest in spread.units:
        start = spread.pieces[spread.units[spread.rest][0]].lines[0]
        regions.append(_Region(start, len(text), _REST.format(why(start, len(text)))))

    starts = [region.start for region in regions]
    for start, end in tokenize(text, 0, len(text))[1]:
        i = bisect_right(starts, start) - 1
        if is_secret(text[start:end]) and not (i >= 0 and start < regions[i].end):
            regions.append(_Region(start, end, _LINE.format(_SENSITIVE)))
    return sorted(regions, key=lambda region: region.start)


def _label(text: str, piece: _Piece) -> str:
    """The comment for a sensitive piece: a function's name, or the `set`/`alias` target, when it is a plain word."""
    line = _LINE.format(_SENSITIVE)
    words = command_words(text, tokenize(text, piece.start, piece.end)[0][0])
    kind, first = head(words, past_blocks=True), past_prefix(words) + 1
    name = piece.name if piece.is_function else ""
    if kind in {"set", "alias"}:
        operand = split_flags(words, first)[1]
        name = re.split(r"[=\[]", unquote(words[operand]))[0] if operand < len(words) else ""
    if not name or not _LABEL_RE.fullmatch(name):
        return line
    return f"# mac2nix: function {name} withheld ({_SENSITIVE})" if piece.is_function else f"{line}: {kind} {name}"


def _replace(text: str, regions: list[_Region]) -> str:
    parts: list[str] = []
    copied = 0
    for region in regions:
        indent = _INDENT_RE.match(text, region.start)
        parts += [text[copied : region.start], indent[0] if indent else "", region.label]
        copied = region.end
    return "".join(parts) + text[copied:]
