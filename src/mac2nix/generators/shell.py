"""Fish shell generator: ports a scanned fish configuration to nix-darwin as fish.

config.fish is carried over whole as `/etc/fish/mac2nix.fish`, which `programs.fish.shellInit`
loads for non-root users. Parts of it that hold a secret are replaced by a comment; everything
else is byte-identical to the scanned text. Functions that exist only as autoload files become
`/etc/fish/functions/*.fish`.
"""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from dataclasses import dataclass

from mac2nix.generators._nix_render import nix_comment, render_template
from mac2nix.mappings.classifier import (
    FISH_CONFIG_DESTINATION,
    FISH_FUNCTIONS_DESTINATION,
    ClassificationResult,
    ClassificationTier,
    classify_shell_setting,
)
from mac2nix.models.services import ShellConfig
from mac2nix.scanners._fish import (
    JOINING_OPS,
    block_delta,
    block_depth,
    command_words,
    function_blocks,
    function_header,
    head,
    split_flags,
    statements,
    tokenize,
    unquote,
)
from mac2nix.scanners._utils import REDACTED, SENSITIVE_VALUE_PREFIX_RE

_TEMPLATE_NAME = "shell.nix.j2"

# Homebrew's PATH comes first, as in a login shell that already has it: the config may test for its tools
# and puts its own entries ahead of it. A shell started from another one inherits both, order included.
_SHELL_INIT = """\
if not fish_is_root_user
    if set -q HOMEBREW_PREFIX; and contains -- $HOMEBREW_PREFIX/bin $PATH
    else if test -x /opt/homebrew/bin/brew
        /opt/homebrew/bin/brew shellenv fish 2>/dev/null | source
    else if test -x /usr/local/bin/brew
        /usr/local/bin/brew shellenv fish 2>/dev/null | source
    end
    set -g fish_function_path $fish_function_path[1] /etc/fish/functions $fish_function_path[2..-1]
    source /etc/fish/mac2nix.fish
end
"""

_FUNCTION_NAME_RE = re.compile(r"[A-Za-z0-9_.+?=-]{1,100}", re.ASCII)
_LABEL_RE = re.compile(r"[\w.+?=:@%,-]{1,100}", re.ASCII)
_INDENT_RE = re.compile(r"[ \t]*")
_BLOCK_WORDS = frozenset({"if", "while", "for", "switch", "begin", "function", "else", "case", "end", "{", "}"})
_LEAVING_WORDS = frozenset({"exit", "return", "exec"})
_STATUS_RE = re.compile(r"\$(?:pipe)?status\b")

_LINE_WITHHELD = "# mac2nix: line withheld (sensitive)"
_REST_WITHHELD = "# mac2nix: rest of config.fish withheld (sensitive): the part left out here can exit or return"
_FILE_WITHHELD = "# mac2nix: config.fish withheld (sensitive)\n"

_REPORT_DETAIL_KEYS = ("frameworks", "conf_d_files", "sourced_files")

_NOT_CARRIED_NOTE = (
    "not carried over: conf.d content, files sourced by config.fish (functions they always define are "
    "written to /etc/fish/functions), universal variables, "
    "plugins and frameworks, completions; review your fish config for anything missing"
)


@dataclass(frozen=True, slots=True)
class GenerateShellResult:
    """Rendered shell.nix text plus how many functions were ported and how many items were withheld.

    `ported_functions` counts functions defined in the carried config.fish and in function files.
    `withheld` counts every part of config.fish, function file or report entry left out because it
    looked like a secret.
    """

    rendered: str
    ported_functions: int
    withheld: int


def _is_secret(text: str) -> bool:
    return REDACTED in text or SENSITIVE_VALUE_PREFIX_RE.search(text) is not None


def _is_label(name: str) -> bool:
    return _LABEL_RE.fullmatch(name) is not None and not _is_secret(name)


def unsupported_shell_reason(shell_type: str) -> str:
    shown = "".join(char if char.isprintable() else "?" for char in shell_type)  # it goes to the terminal
    return f"only fish is ported; the scanned login shell is {shown}"


@dataclass(slots=True)
class _Piece:
    """One top-level command, or one whole function definition, with its source span."""

    start: int
    end: int
    joined: bool  # a pipe, && or || joins it to the next piece, or the next piece acts on its status
    delta: int = 0  # net blocks opened
    block: bool = False  # opens or closes a block, or is else/case
    in_while: bool = False
    leaves: bool = False  # exits the shell or stops reading the file
    function: str | None = None


def _continues(words: list[str]) -> bool:
    """Whether the command depends on how the one before it ended."""
    return unquote(words[0]) in {"and", "or"} or any(map(_STATUS_RE.search, words))


def _pieces(text: str) -> list[_Piece]:
    functions = iter(function_blocks(text)[0])
    function = next(functions, None)
    commands = tokenize(text, 0, len(text))[0]
    pieces: list[_Piece] = []
    whiles: list[bool] = []  # one entry per open block
    open_whiles = 0
    i = 0
    while i < len(commands):
        words, start, end = command_words(text, commands[i]), commands[i].words[0][0], commands[i].words[-1][1]
        if pieces and _continues(words):
            pieces[-1].joined = True
        if function and function.start < end:
            while i + 1 < len(commands) and commands[i + 1].words[0][0] < function.end:
                i += 1
            pieces.append(_Piece(start, function.end, commands[i].op in JOINING_OPS, function=function.name))
            function = next(functions, None)
        else:
            delta = block_delta(words)
            word = head(words)
            whiles += [word == "while"] * delta
            open_whiles += (word == "while") * max(delta, 0)
            pieces.append(
                _Piece(
                    start,
                    end,
                    commands[i].op in JOINING_OPS,
                    delta,
                    block=delta != 0 or word in _BLOCK_WORDS,
                    in_while=open_whiles > 0,
                    leaves=head(words, past_blocks=True) in _LEAVING_WORDS,
                )
            )
            for _ in range(min(-delta, len(whiles))):
                open_whiles -= whiles.pop()
        i += 1
    return pieces


def _label(text: str, piece: _Piece) -> str:
    """The comment that replaces a piece: a function's name, or the `set`/`alias` target, when safe to show."""
    if piece.function:
        return (
            f"# mac2nix: function {piece.function} withheld (sensitive)"
            if _is_label(piece.function)
            else _LINE_WITHHELD
        )
    for statement in statements(text[piece.start : piece.end])[:1]:
        i = split_flags(statement.words)[1]
        if statement.head in {"set", "alias"} and i < len(statement.words):
            name = re.split(r"[=\[]", unquote(statement.words[i]))[0]
            if _is_label(name):
                return f"{_LINE_WITHHELD}: {statement.head} {name}"
    return _LINE_WITHHELD


def _groups(pieces: list[_Piece], lines: list[tuple[int, int]]) -> dict[int, list[int]]:
    """For each piece, the pieces that share a source line or a pipeline with it (itself included)."""
    groups: list[list[int]] = []
    for i in range(len(pieces)):
        if groups and (pieces[groups[-1][-1]].joined or lines[i][0] <= lines[groups[-1][-1]][1]):
            groups[-1].append(i)
        else:
            groups.append([i])
    return {i: members for members in groups for i in members}


def _units(pieces: list[_Piece]) -> list[tuple[int, int]]:
    """First and last piece of each top-level block or statement."""
    units: list[tuple[int, int]] = []
    depth = first = 0
    for i, piece in enumerate(pieces):
        depth = max(depth + piece.delta, 0)
        if depth == 0 and not piece.joined:
            units.append((first, i))
            first = i + 1
    if first < len(pieces):
        units.append((first, len(pieces) - 1))
    return units


@dataclass(frozen=True, slots=True)
class _Carried:
    """config.fish with its secret parts replaced, how many there were, and the functions replaced by name."""

    text: str
    withheld: int = 0
    functions: frozenset[str] = frozenset()


def _regions(
    text: str, pieces: list[_Piece], lines: list[tuple[int, int]]
) -> tuple[set[tuple[int, int]], set[tuple[int, int]]]:
    """What holds a secret: ranges of pieces that must go together, and the spans of comments."""
    atoms = [m.start() for m in SENSITIVE_VALUE_PREFIX_RE.finditer(text)]
    atoms += [m.start() for m in re.finditer(re.escape(REDACTED), text)]
    starts = [piece.start for piece in pieces]
    group_of = _groups(pieces, lines)
    units = _units(pieces)
    unit_starts = [unit[0] for unit in units]
    comment_spans = tokenize(text, 0, len(text))[1]
    comment_starts = [comment[0] for comment in comment_spans]
    ranges: set[tuple[int, int]] = set()
    comments: set[tuple[int, int]] = set()
    for atom in atoms:
        i = bisect_right(starts, atom) - 1
        if i < 0 or atom >= pieces[i].end:
            if (c := bisect_right(comment_starts, atom) - 1) >= 0:
                comments.add(comment_spans[c])
        elif len(group_of[i]) == 1 and not pieces[i].block and not pieces[i].in_while:
            ranges.add((i, i))
        else:
            first, last = units[bisect_right(unit_starts, i) - 1]
            ranges.add((group_of[first][0], group_of[last][-1]))
    return ranges, comments


def _withhold(text: str) -> _Carried | None:
    """*text* with every part that holds a secret replaced by a comment.

    A function definition goes as a whole. A command alone on its lines goes by itself; a one-liner, a
    pipeline, commands joined by and/or, a block header and anything inside `while` take their whole
    top-level statement with them; a comment is replaced in place. When a part that goes could have left the
    file early, so does the rest of the file. None when a secret would remain or blocks would not balance.
    """
    if not _is_secret(text):
        return _Carried(text)
    pieces = _pieces(text)
    newlines = [m.start() for m in re.finditer("\n", text)] + [len(text)]
    lines = [
        (newlines[k - 1] + 1 if (k := bisect_left(newlines, p.start)) else 0, newlines[bisect_left(newlines, p.end)])
        for p in pieces
    ]
    ranges, comments = _regions(text, pieces, lines)
    found = [(*span, _LINE_WITHHELD) for span in comments]
    named: set[str] = set()
    rest = len(text) + 1
    for first, last in sorted(ranges):
        start, end = lines[first][0], lines[last][1]
        found.append((start, end, _label(text, pieces[first]) if first == last else _LINE_WITHHELD))
        if first == last and pieces[first].function:
            named.add(pieces[first].function or "")
        if any(piece.leaves for piece in pieces[first : last + 1]):
            unit = next(unit for unit in _units(pieces) if unit[1] >= first)
            rest = lines[unit[0]][0]
            break

    merged: list[tuple[int, int, str]] = []
    for a, b, label in sorted(found):
        if not merged or a > merged[-1][1]:
            merged.append((a, b, label))
        elif b > merged[-1][1]:
            merged[-1] = (merged[-1][0], b, _LINE_WITHHELD)
    if rest <= len(text):
        merged = [region for region in merged if region[0] < rest] + [(rest, len(text), _REST_WITHHELD)]
    parts: list[str] = []
    copied = 0
    for a, b, label in merged:
        indent = _INDENT_RE.match(text, a)
        parts += [text[copied:a], indent[0] if indent else "", label]
        copied = b
    result = "".join(parts) + text[copied:]
    if _is_secret(result) or block_depth(result) != block_depth(text):
        return None
    return _Carried(result, len(merged), frozenset(named))


def _report_comments(results: list[ClassificationResult]) -> tuple[list[str], int]:
    """Report entries for the manual-report results that list names, and how many entries looked like secrets."""
    comments: list[str] = []
    withheld = 0
    for result in results:
        metadata = result.metadata or {}
        detail = next((metadata[key] for key in _REPORT_DETAIL_KEYS if key in metadata), None)
        if result.tier != ClassificationTier.MANUAL_REPORT or detail is None:
            continue
        items = [nix_comment(item) for item in detail]
        shown = [item for item in items if not _is_secret(item)]
        withheld += len(items) - len(shown)
        text = result.destination.removeprefix("manual report: ")
        comments.append(f"{text}: {'; '.join(shown)}" if shown else text)
    return comments, withheld


def _function_files(bodies: dict[str, str]) -> tuple[dict[str, str], list[str], int]:
    """Function files to write (name to source), not-ported notes, and how many were withheld."""
    files: dict[str, str] = {}
    notes: list[str] = []
    withheld = 0
    for name, body in bodies.items():
        if _is_secret(nix_comment(name)):
            withheld += 1
        elif _is_secret(body):
            withheld += 1
            notes.append(f"[sensitive] function {name}")
        elif not _FUNCTION_NAME_RE.fullmatch(name):
            notes.append(f"[unsupported] function {name}")
        elif name.lower() in map(str.lower, files):
            notes.append(f"[name differs only by case from another function] function {name}")
        else:
            files[name] = body if body.endswith("\n") else body + "\n"
    return files, notes, withheld


def _not_captured(scanned: ShellConfig, source: str) -> list[str]:
    """Notes for what the scan saw but could not read."""
    notes: list[str] = []
    if scanned.rc_files and scanned.config_source is None:
        notes.append("[not captured] config.fish: unreadable or too large when it was scanned")
    if scanned.functions_unreadable:
        notes.append("[not captured] the functions directory: unreadable when it was scanned")
    names = [name for name in scanned.functions if name not in scanned.function_bodies]
    if names:  # a function defined inside another one, or only on a condition, has no body of its own
        texts = (source, *scanned.function_bodies.values())
        defined = {function_header(s.words) for text in texts for s in statements(text) if s.head == "function"}
        names = [name for name in names if name not in defined and not _is_secret(nix_comment(name))]
    return notes + [f"[not captured] function {name}" for name in names]


def generate_shell(scanned: ShellConfig) -> GenerateShellResult:
    """Render shell.nix from a scanned fish configuration. Raises ValueError for any other shell."""
    if scanned.shell_type != "fish":
        raise ValueError(unsupported_shell_reason(scanned.shell_type))

    results = classify_shell_setting(scanned)
    native = {r.destination: r.metadata or {} for r in results if r.tier == ClassificationTier.NATIVE}
    source: str = native.get(FISH_CONFIG_DESTINATION, {}).get("config_source", "")
    bodies: dict[str, str] = native.get(FISH_FUNCTIONS_DESTINATION, {}).get("function_bodies", {})

    carried = _withhold(source) or _Carried(_FILE_WITHHELD, 1)
    config = carried.text if carried.text.endswith("\n") or not carried.text else carried.text + "\n"
    # A function that config.fish always defines hides a file of the same name. One that it defines only
    # on a condition does not, but its own source must not become a file, which would define it always.
    blocks = function_blocks(source)[0]
    always = {block.name for block in blocks if not block.conditional}
    sometimes = {(block.name, source[block.start : block.end]) for block in blocks if block.conditional}
    in_config = {block.name for block in function_blocks(config)[0]}
    replaced = always & (in_config | carried.functions)
    files, notes, files_withheld = _function_files(
        {name: body for name, body in bodies.items() if name not in replaced and (name, body) not in sometimes}
    )
    reported, report_withheld = _report_comments(results)

    mac2nix_fish = "# Generated by mac2nix. Loaded by programs.fish.shellInit for non-root users.\n"
    rendered = render_template(
        _TEMPLATE_NAME,
        {
            "shell_init": _SHELL_INIT,
            "mac2nix_fish": mac2nix_fish + config,
            "functions": [{"path": f"fish/functions/{name}.fish", "source": body} for name, body in files.items()],
            "not_ported": notes + _not_captured(scanned, source),
            "not_automated": [*reported, _NOT_CARRIED_NOTE],
        },
    )
    if SENSITIVE_VALUE_PREFIX_RE.search(rendered):
        msg = "refusing to render shell.nix: the generated text contains a credential-shaped string"
        raise ValueError(msg)
    return GenerateShellResult(
        rendered=rendered,
        ported_functions=len(in_config | files.keys()),
        withheld=carried.withheld + files_withheld + report_withheld,
    )
