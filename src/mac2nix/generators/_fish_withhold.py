"""Leaves out of a scanned config.fish what holds a secret, and all that depended on it.

Leaving out only the secret could make other code run that the part left out used to prevent, so whatever
acted on it goes too. The text is read as pieces: single commands, and whole function definitions. Starting
from the pieces that hold a secret, four rules are followed until nothing new goes:

1. A piece takes along the statement it is part of, with all that shares its line, its pipeline or its
   `$status`. That is the innermost such statement: others in the same `if` or `begin` block stay. The block
   goes as well when its own output or status is used, or when it is a `while`, and so on outwards. Here the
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

4. Code that could have ended the file (`exit`, `return`, `exec`) takes along the rest of the file, and code
   with a `break` or `continue` the loop around it. Here rule 2 applies to the second line, and then this one
   to all that follows it:

       function on_vpn; curl --token SECRET https://vpn.example.com; end
       on_vpn; or exit

Functions and variables are followed by name. What else a part left out may have changed is not followed: the
working directory, files, the umask, and exported variables that only other programs read. Neither are names
that are only known when the config runs (`$cmd`), files that it sources, and events: an `--on-event` function
counts as one that nothing calls.
"""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from heapq import heappop, heappush
from itertools import accumulate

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
_BRANCH_WORDS = frozenset({"else", "case", "end", "}"})
_LEAVES_SHELL = frozenset({"exit", "exec"})
_LEAVES_FILE = _LEAVES_SHELL | {"return"}
_LEAVES_LOOP = frozenset({"break", "continue"})

_ON_STATUS = "$status"  # in place of a command word, for a command that acts on how the one before it ended
_STATUS_RE = re.compile(r"\$(?:pipe)?status\b")
# Commands after which the status before them can still be there; "" is a bare begin, else or {, and `source` one
# of a file without commands.
_KEEPS_STATUS = frozenset({"", "set", "for", "switch", "case", "end", "}", "source", "."})
_VARIABLE_RE = re.compile(r"\$(\w+)")
_MATCH_GROUP_RE = re.compile(r"\(\?P?<(\w+)>")  # `string match -r` sets a variable for each
# The option of a function header that makes an event call the function: its letter or name, and its value.
_EVENT_RE = re.compile(r"-(?!-)[^dwaVevjps]*([evjps])(.*)|--on-([a-z-]+)=?(.*)")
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
        else:
            self.sets.update(_assigned(name, operands))
        return ""


def _assigned(name: str, operands: list[str]) -> Iterable[str]:
    """The variables that a command other than `set` sets."""
    if name == "for":
        return operands[:1]
    if name in {"read", "export"}:
        return [operand.split("=")[0] for operand in operands]
    if name == "string":
        return [group for operand in operands for group in _MATCH_GROUP_RE.findall(operand)]
    if name == "argparse":  # `t/token=` sets $_flag_t and $_flag_token
        specs = [re.split(r"[=!?+*&]", operand)[0].replace("-", "_") for operand in operands]
        return ["argv", *(f"_flag_{option}" for spec in specs for option in spec.split("/"))]
    return []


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
    """A command or a whole function definition of config.fish, or a function file."""

    step: _Step
    code: _Code = field(default_factory=_Code)
    name: str | None = None  # of the function or alias it defines; `code` only runs when that is called
    body: list[_Step] = field(default_factory=list)  # that code
    source: str | None = None  # of a function that is always defined
    is_function: bool = False
    on_event: bool = False  # an event can call the function
    watches: str = ""  # the variable of an --on-variable function, which runs when that is set
    start: int = 0
    end: int = 0
    lines: tuple[int, int] = (0, 0)
    joined: bool = False  # by a pipe, && or || to the next piece, or that one acts on its status
    # Indexes of pieces; -1 for a function file, which is there before all of config.fish.
    group: tuple[int, int] = (-1, -1)  # first and last of those that go when this one does
    top: int = -1  # the first one of its top-level statement
    place: int = -1  # from which on code may depend on it: its own, or that of the outermost `for` around it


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


def _set_event(piece: _Piece, words: list[str]) -> None:
    """Fill in `on_event` and `watches` from the words of the function header."""
    plain = [unquote(word) for word in words]
    for word, following in zip(plain, [*plain[1:], ""], strict=True):
        if match := _EVENT_RE.fullmatch(word):
            piece.on_event = True
            if (match[1] or match[3]) in {"v", "variable"}:
                piece.watches = match[2] or match[4] or following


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
            _set_event(piece, words)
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


@dataclass(slots=True, eq=False)
class _Group:
    """Statements next to each other in the same block that only go together."""

    first: int
    last: int
    outer: _Group | None  # the group with the block that these are in, None at the top level
    apart: bool  # can go without `outer`
    top: int  # first piece of the outermost one
    goes_with: _Group | None = None


@dataclass(slots=True)
class _Level:
    """An open block, or the file."""

    opener: _Group | None = None  # the group that the block is in
    loop: int = -1  # the piece that opens the outermost `for` around the contents
    group: _Group | None = None  # the last one of the contents


def _link(pieces: list[_Piece], files: Iterable[_Piece]) -> None:
    """Fill in what the pieces have to do with each other: `joined`, `group`, `top` and `place`."""
    acting, passing = _status_functions([*pieces, *files])
    acts = _flow([piece.step for piece in pieces], acting, passing, at_end=False)
    for i, piece in enumerate(pieces):
        piece.joined = piece.step.op in JOINING_OPS or acts[i + 1]

    ties = _ties(pieces)
    groups: list[_Group] = []
    levels = [_Level()]
    of_piece: list[_Group] = []
    for i, piece in enumerate(pieces):
        connected = i > 0 and (pieces[i - 1].joined or piece.lines[0] <= pieces[i - 1].lines[1])
        step = piece.step
        if len(levels) > 1 and (step.delta < 0 or step.word in _BRANCH_WORDS):  # part of what opened the block
            if connected and (inner := levels[-1].group):
                inner.apart = False
            opener = levels[max(len(levels) + min(step.delta, -1), 1)].opener
            del levels[max(len(levels) + step.delta, 1) :]
            levels[-1].group = opener if step.delta < 0 else None
            group = opener
        else:
            group = levels[-1].group if connected else None
        if group is None:
            outer = levels[-1].opener
            group = _Group(i, i, outer, apart=not (connected or ties[i]), top=outer.top if outer else i)
            groups.append(group)
            levels[-1].group = group
        group.last = i
        of_piece.append(group)
        in_loop = levels[-1].loop
        piece.place = i if in_loop < 0 else in_loop
        loop = i if in_loop < 0 and step.word == "for" else in_loop
        levels += [_Level(group, loop) for _ in range(step.delta)]

    for group in groups:  # a block comes before those inside it
        if group.outer and not group.apart:
            group.goes_with = group.outer.goes_with or group.outer
    for piece, group in zip(pieces, of_piece, strict=True):
        largest = group.goes_with or group
        piece.group = (largest.first, largest.last)
        piece.top = group.top


def _ties(pieces: list[_Piece]) -> list[int]:
    """For each piece, how many of the blocks around it only go whole."""
    changes = [0] * (len(pieces) + 1)
    opened: list[tuple[int, bool]] = []  # the piece that opens each block, and whether the block is a condition
    for i, piece in enumerate(pieces):
        step = piece.step
        opened += [(i, step.word == "else" or n > 0) for n in range(step.delta)]  # `if begin` opens two
        for _ in range(min(-step.delta, len(opened))):
            start, condition = opened.pop()
            opener = pieces[start]
            # A `for` whose first command acts on the status that the last one left the time before.
            repeats_on_status = opener.step.entry == "" and opener.joined
            piped = start > 0 and pieces[start - 1].step.op == "|"
            if condition or opener.step.loops or piece.joined or piped or repeats_on_status:
                changes[start + 1] += 1
                changes[i] -= 1
    return list(accumulate(changes))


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
        # The status is only set when a pipeline ends, and not at all by a command in the background.
        result[i] |= step.op in {"|", "&"} and result[i + 1]
    return result


def _skips(steps: list[_Step]) -> dict[int, int]:
    """Where a block goes on when one of its branches does not run: the next case, else or end."""
    result: dict[int, int] = {}
    markers: list[int] = []  # the last one of each open block
    for i, step in enumerate(steps):
        if markers and step.delta <= 0 and step.word in _BRANCH_WORDS:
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
    gone, and `rest` is the piece from which on everything is out. A definition in `movable` can become a
    function file, so it is only lost by holding a secret or by calling something that is lost.
    """

    def __init__(self, pieces: list[_Piece], files: list[_Piece], movable: set[int]) -> None:
        self.pieces, self.movable = [*pieces, *files], movable
        self.out: set[int] = set()
        self.lost: set[int] = set()
        self.groups: dict[int, int] = {}  # those that are out: first piece to last
        self.definitions: dict[str, list[int]] = defaultdict(list)
        self.callers: dict[str, list[int]] = defaultdict(list)
        self.readers: dict[str, list[int]] = defaultdict(list)
        self.watchers: dict[str, list[int]] = defaultdict(list)
        for i, piece in enumerate(self.pieces):
            for name in piece.code.calls:
                self.callers[name].append(i)
            for name in piece.code.reads:
                self.readers[name].append(i)
            for name in piece.code.defines if piece.name is not None else ():
                self.definitions[name].append(i)
            if piece.watches:
                self.watchers[piece.watches].append(i)
        self.first_calls = self._first_calls()
        self.rest = len(pieces)
        # What happened to which name, from which piece on. In that order, each has to be followed only once.
        self._events: list[tuple[int, str, str]] = []
        self._seen: dict[tuple[str, str], int] = {}

    def take(self, i: int, *, along: bool = False) -> None:
        """Leave piece *i* out; *along* when that is only because its group goes, or the rest of the file."""
        piece = self.pieces[i]
        new = i not in self.out
        self.out.add(i)
        if new and (piece.name is None or piece.watches):
            self._skip(piece, piece.place)
        if piece.name is not None and i not in self.lost and not (along and self._can_move(i)):
            self.lost.add(i)
            self._add("gone", piece.code.defines, piece.place)
        if new and not along and piece.group[0] >= 0:
            first, last = piece.group
            self.groups[first] = last
            for member in range(first, last + 1):
                self.take(member, along=True)

    def take_rest(self, first: int) -> None:
        end, self.rest = self.rest, min(first, self.rest)
        for i in range(self.rest, end):
            self.take(i, along=True)

    def follow(self) -> None:
        """Take out what depends on what is out. Code outside functions only depends on what comes before it."""
        while self._events:
            place, event, name = heappop(self._events)
            if self._seen.get((event, name), place + 1) <= place:
                continue
            self._seen[event, name] = place
            if event == "skipped":  # a call of the function
                for i in self.definitions[name]:
                    self._skip(self.pieces[i], place)
                continue
            if event == "unset":
                for i in self.watchers[name]:
                    self._skip(self.pieces[i], place)
            for i in (self.readers if event == "unset" else self.callers)[name]:
                piece = self.pieces[i]
                if piece.name is None:
                    if i >= place:
                        self.take(i)
                elif event == "gone" or piece.watches:
                    self.take(i)
                else:  # the definition stays, but calling it does something else now
                    self._add("changed", piece.code.defines, place)

    def _add(self, event: str, names: Iterable[str], place: int) -> None:
        for name in names:
            heappush(self._events, (place, event, name))

    def _skip(self, piece: _Piece, place: int) -> None:
        """The code of *piece* would have run at *place*."""
        self._add("unset", piece.code.sets, place)
        self._add("gone", piece.code.defines - {piece.name}, place)
        self._add("skipped", piece.code.calls, place)
        if piece.code.calls & (_LEAVES_FILE if piece.name is None else _LEAVES_SHELL):
            self.take_rest(self.pieces[place].top)
        if piece.code.calls & _LEAVES_LOOP:
            self.take(place)

    def _can_move(self, i: int) -> bool:
        """Whether the function can become a file. Code before the definition would find that, too."""
        return i in self.movable and self.first_calls.get(self.pieces[i].name or "", i) >= i

    def _first_calls(self) -> dict[str, int]:
        """The piece that first calls each function, itself or through others."""
        result: dict[str, int] = {}
        for i, piece in enumerate(self.pieces):
            waiting = list(piece.code.calls) if piece.name is None or piece.watches else []
            while waiting:
                name = waiting.pop()
                if name not in result:
                    result[name] = i
                    waiting += [call for n in self.definitions[name] for call in self.pieces[n].code.calls]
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
    spread = _Spread(pieces, file_pieces, {i for i, piece in enumerate(pieces) if _is_movable(piece, bodies)})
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
    lost = {spread.pieces[i].name or "" for i in spread.lost if i >= len(pieces) or pieces[i].source}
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
    return piece.source is not None and piece.source == bodies.get(piece.name or "") and not piece.on_event


def _regions(text: str, spread: _Spread, secrets: list[int]) -> list[_Region]:
    """What to replace, in order: groups of pieces, the rest of the file, and comments with a secret."""

    def why(start: int, end: int) -> str:
        i = bisect_left(secrets, start)
        return _SENSITIVE if i < len(secrets) and secrets[i] < end else _DEPENDS

    regions: list[_Region] = []
    i = 0
    while i < spread.rest:
        last = spread.groups.get(i)
        if last is not None:
            piece = spread.pieces[i]
            start, end = piece.lines[0], spread.pieces[last].lines[1]
            reason = why(start, end)
            single = piece if last == i else None
            label = _label(text, single) if single and reason == _SENSITIVE else _LINE.format(reason)
            regions.append(_Region(start, end, label, single))
            i = last
        i += 1
    if spread.rest < len(spread.pieces) and spread.pieces[spread.rest].top >= 0:
        start = spread.pieces[spread.rest].lines[0]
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
