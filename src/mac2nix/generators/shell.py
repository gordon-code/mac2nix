"""Fish shell generator: ports a scanned fish configuration to nix-darwin as fish.

config.fish is carried over whole as `/etc/fish/mac2nix.fish`, which `programs.fish.shellInit`
loads for non-root users. Parts of it that hold a secret, and what depended on them, are replaced by
comments; everything else is byte-identical to the scanned text. Functions that exist only as autoload files become
`/etc/fish/functions/*.fish`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from mac2nix.generators._fish_withhold import is_secret, withhold
from mac2nix.generators._nix_render import nix_comment, render_template
from mac2nix.mappings.classifier import (
    FISH_CONFIG_DESTINATION,
    FISH_FUNCTIONS_DESTINATION,
    ClassificationResult,
    ClassificationTier,
    classify_shell_setting,
)
from mac2nix.models.services import ShellConfig
from mac2nix.scanners._fish import function_header, statements
from mac2nix.scanners._utils import SENSITIVE_VALUE_PREFIX_RE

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
    looked like a secret, `dependent` every part or function file left out because it depended on one.
    """

    rendered: str
    ported_functions: int
    withheld: int
    dependent: int = 0


def unsupported_shell_reason(shell_type: str) -> str:
    shown = "".join(char if char.isprintable() else "?" for char in shell_type)  # it goes to the terminal
    return f"only fish is ported; the scanned login shell is {shown}"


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
        shown = [item for item in items if not is_secret(item)]
        withheld += len(items) - len(shown)
        text = result.destination.removeprefix("manual report: ")
        comments.append(f"{text}: {'; '.join(shown)}" if shown else text)
    return comments, withheld


def _function_files(bodies: dict[str, str], lost: frozenset[str]) -> tuple[dict[str, str], list[str], int, int]:
    """Function files to write (name to source), not-ported notes, and how many were withheld or in *lost* only."""
    files: dict[str, str] = {}
    notes: list[str] = []
    taken: set[str] = set()  # in lower case
    withheld = dependent = 0
    for name, body in bodies.items():
        if is_secret(nix_comment(name)):
            withheld += 1
        elif is_secret(body):
            withheld += 1
            notes.append(f"[sensitive] function {name}")
        elif name in lost:
            dependent += 1
            notes.append(f"[depends on a withheld part] function {name}")
        elif not _FUNCTION_NAME_RE.fullmatch(name):
            notes.append(f"[unsupported] function {name}")
        elif name.lower() in taken:
            notes.append(f"[name differs only by case from another function] function {name}")
        else:
            taken.add(name.lower())
            files[name] = body if body.endswith("\n") else body + "\n"
    return files, notes, withheld, dependent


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
        names = [name for name in names if name not in defined and not is_secret(nix_comment(name))]
    return notes + [f"[not captured] function {name}" for name in names]


def generate_shell(scanned: ShellConfig) -> GenerateShellResult:
    """Render shell.nix from a scanned fish configuration. Raises ValueError for any other shell."""
    if scanned.shell_type != "fish":
        raise ValueError(unsupported_shell_reason(scanned.shell_type))

    results = classify_shell_setting(scanned)
    native = {r.destination: r.metadata or {} for r in results if r.tier == ClassificationTier.NATIVE}
    source: str = native.get(FISH_CONFIG_DESTINATION, {}).get("config_source", "")
    bodies: dict[str, str] = native.get(FISH_FUNCTIONS_DESTINATION, {}).get("function_bodies", {})

    carried = withhold(source, bodies)
    config = carried.text if carried.text.endswith("\n") or not carried.text else carried.text + "\n"
    files, notes, files_withheld, files_dependent = _function_files(carried.files, carried.lost)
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
        ported_functions=len(carried.functions | files.keys()),
        withheld=carried.withheld + files_withheld + report_withheld,
        dependent=carried.dependent + files_dependent,
    )
