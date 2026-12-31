"""Marked blocks in the scaffold's files, and the taps block built from every host's sidecar.

A block sits between ``# MAC2NIX:<NAME>:BEGIN`` and ``# MAC2NIX:<NAME>:END``.
Its content is rewritten wholesale. The hash of a flake.nix block is kept in
``.mac2nix-state.json``, so a later rewrite can warn about a hand-edit.

This module cannot import ``mac2nix.generators`` names at top level (that
package imports it); failures are ``ValueError``, which callers convert.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import stat
import tempfile
from pathlib import Path
from typing import Any

from mac2nix._brew_taps import is_valid_flake_ref, normalize_tap_name, tap_input_name
from mac2nix.generators._nix_render import nix_string

logger = logging.getLogger(__name__)

TAPS_META_KEY = "homebrew_taps"

META_FILENAME = ".mac2nix-meta.json"
STATE_FILENAME = ".mac2nix-state.json"

# The names `tap_input_name()` makes.
_TAP_INPUT = re.compile(r"\btap_[a-z0-9_-]+_[0-9a-f]{8}\b")
# Declared input bindings in a comment-stripped TAPS block (not URL query/path segments).
_DECLARED_TAP_INPUT = re.compile(
    rf'(?:^|[;\n])\s*"?({_TAP_INPUT.pattern})"?(?:\s*\.\s*(?:[A-Za-z0-9_\'-]+|"[A-Za-z0-9_\'-]+"))*\s*='
)
# Nix tokens in code and in the two kinds of string. A string can hold code in `${ }`, which can hold
# strings again, so `strip_nix_comments()` tracks the nesting. Unquoted URIs match before comments/quotes
# because `/*` and `''` are literal inside a Nix URI.
_NIX_CODE = re.compile(
    r"(?P<comment>/\*(?:.*?\*/|.*)|#[^\n]*)"
    r"|[A-Za-z][A-Za-z0-9+.-]*:[A-Za-z0-9%/?:@&=+$,_.!~*'-]+"
    r"|[A-Za-z_][A-Za-z0-9_'-]*|''|.",
    re.DOTALL,
)
_NIX_STRINGS = {
    '"': re.compile(r'\\.|\$\{|\$[^{"\\]|.', re.DOTALL),
    "''": re.compile(r"'''|''\$|''\\.|''|\$\{|\$[^{']|.", re.DOTALL),
}
# Not `result`: Nix's build output is a symlink out of the repo, which the walk skips, but a host can have that name.
_WALK_PRUNE_DIRS = frozenset({".git", ".direnv", ".venv", "node_modules"})


def strip_nix_comments(text: str) -> str:
    """Replace each Nix `#` or `/* ... */` comment with a space, leaving string literals alone."""
    out: list[str] = []
    nesting: list[str] = []  # what is open: `{`, or a string's delimiter
    pos = 0
    while pos < len(text):
        string = _NIX_STRINGS.get(nesting[-1]) if nesting else None
        match = (string or _NIX_CODE).match(text, pos)
        if match is None:
            break
        lexeme = match.group()
        pos = match.end()
        if string is not None:
            if lexeme == nesting[-1]:
                nesting.pop()
            elif lexeme == "${":
                nesting.append("{")
        elif match["comment"]:
            lexeme = " "
        elif lexeme in ("{", *_NIX_STRINGS):
            nesting.append(lexeme)
        elif lexeme == "}" and nesting:
            nesting.pop()
        out.append(lexeme)
    return "".join(out)


def flake_hosts_block(flake_content: str) -> str:
    """Return flake.nix's HOSTS block with Nix comments stripped."""
    start, end = inner_span(flake_content, "HOSTS")
    return strip_nix_comments(flake_content[start:end])


def is_host_listed(hosts_block: str, hostname: str) -> bool:
    """Return whether a comment-stripped HOSTS block binds `hostname` (or `"hostname"`) to *hostname*."""
    pattern = rf"(?:(?<![A-Za-z0-9_'-])hostname|\"hostname\")\s*=\s*{re.escape(nix_string(hostname))}"
    return re.search(pattern, hosts_block) is not None


def _symlink_error(path: Path) -> str:
    return f"{path} is a symlink, and mac2nix does not write through one -- replace it with a regular file"


def refuse_symlinks(*paths: Path) -> None:
    """Raise ValueError if one of *paths* is a symlink: writing through it would change a file elsewhere."""
    for path in paths:
        if path.is_symlink():
            raise ValueError(_symlink_error(path))


def replace_file(path: Path, data: bytes) -> None:
    """Replace *path* through a temporary file in its directory, keeping its mode.

    A full disk then fails the write and leaves the old file, not a truncated one.
    Raises ValueError if *path* is a symlink.
    """
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        umask = os.umask(0o022)
        os.umask(umask)
        mode = 0o666 & ~umask
    else:
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(_symlink_error(path))
        mode = stat.S_IMODE(st.st_mode)

    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
            os.fchmod(handle.fileno(), mode)
        refuse_symlinks(path)
        tmp.replace(path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def write_atomic(path: Path, text: str) -> None:
    """`replace_file()` for text."""
    replace_file(path, text.encode())


def _markers(name: str) -> tuple[str, str]:
    return f"# MAC2NIX:{name}:BEGIN", f"# MAC2NIX:{name}:END"


def has_taps_markers(flake_content: str) -> bool:
    """Return whether *flake_content* contains both MAC2NIX:TAPS markers."""
    begin, end = _markers("TAPS")
    return begin in flake_content and end in flake_content


def inner_span(content: str, name: str, filename: str = "flake.nix") -> tuple[int, int]:
    """Return the start and end offsets of the *name* block's content.

    Raises ValueError unless each marker occurs exactly once and BEGIN comes
    first: with swapped or repeated markers the slice would drop or duplicate
    content. *filename* is only used in the message.
    """
    begin, end = _markers(name)
    if content.count(begin) != 1 or content.count(end) != 1:
        msg = f"{filename} must contain each of {begin!r} and {end!r} exactly once"
        raise ValueError(msg)
    # Start after the BEGIN line, not just the marker: the line also carries a
    # "-- generated by ...; do not edit by hand" comment that must survive.
    newline = content.find("\n", content.index(begin))
    inner_start = newline + 1 if newline != -1 else len(content)
    inner_end = content.index(end)
    if inner_end < inner_start:
        msg = f"{filename}: {begin!r} must come before {end!r}, on its own line"
        raise ValueError(msg)
    return inner_start, inner_end


def _read_state(output_dir: Path) -> dict[str, Any]:
    try:
        state = json.loads((output_dir / STATE_FILENAME).read_text())
    except (OSError, ValueError):
        return {}
    return state if isinstance(state, dict) else {}


def _warn_if_hand_edited(
    output_dir: Path, name: str, current_inner: str, written_by: str, *, warn_if_unrecorded: bool
) -> None:
    stored_hash = _read_state(output_dir).get(f"flake_{name.lower()}_block_hash")
    if stored_hash is None:
        edited = warn_if_unrecorded and bool(current_inner.strip())
    else:
        edited = hashlib.sha256(current_inner.encode()).hexdigest() != stored_hash
    if edited:
        logger.warning(
            "flake.nix's MAC2NIX:%s block doesn't match what %s last wrote there "
            "(likely a hand-edit, or corrupted/manually-deleted host metadata) — "
            "this regeneration will overwrite it.",
            name,
            written_by,
        )


def splice_block(output_dir: Path, name: str, inner: str, *, written_by: str, warn_if_unrecorded: bool = False) -> None:
    """Replace the content of flake.nix's *name* block with *inner* and store its hash.

    *inner* is the text as it sits in the file, ending with the END marker's
    indentation. Warns first if the current content is not what *written_by*
    last wrote; with *warn_if_unrecorded* it also warns when no hash is stored
    and the block is not blank. Other keys in ``.mac2nix-state.json`` are kept.

    Raises ValueError if the markers are missing, repeated or out of order;
    flake.nix is then unchanged.
    """
    flake_path = output_dir / "flake.nix"
    state_path = output_dir / STATE_FILENAME
    refuse_symlinks(flake_path, state_path)
    content = flake_path.read_text()
    start, end = inner_span(content, name)

    _warn_if_hand_edited(output_dir, name, content[start:end], written_by, warn_if_unrecorded=warn_if_unrecorded)

    write_atomic(flake_path, content[:start] + inner + content[end:])
    state = _read_state(output_dir)
    state[f"flake_{name.lower()}_block_hash"] = hashlib.sha256(inner.encode()).hexdigest()
    write_atomic(state_path, json.dumps(state, indent=2))


def _in_repo_target(path: Path, root: Path) -> Path | None:
    """Return *path*'s resolved path if it stays within *root*, else None."""
    resolved = path.resolve()
    return resolved if resolved.is_relative_to(root) else None


def _is_host_dir(path: Path, root: Path) -> bool:
    """Whether *path* is a directory whose real path stays within *root*."""
    return path.is_dir() and _in_repo_target(path, root) is not None


def _has_in_repo_sidecar(host_dir: Path, root: Path) -> bool:
    """Whether *host_dir* has a `.mac2nix-meta.json` whose real path stays within *root*."""
    meta = host_dir / META_FILENAME
    return meta.exists() and _in_repo_target(meta, root) is not None


def _read_host_taps(output_dir: Path) -> set[tuple[str, str]]:
    """Return every (tap, ref) pin in every host's sidecar, each one validated.

    Skips host directories or sidecars whose symlinks leave *output_dir*.
    Messages name the sidecar and the tap, never the stored value.
    """
    root = output_dir.resolve()
    pins: set[tuple[str, str]] = set()
    for meta_path in sorted((output_dir / "hosts" / "darwin").glob(f"*/{META_FILENAME}")):
        if not _is_host_dir(meta_path.parent, root) or _in_repo_target(meta_path, root) is None:
            continue
        try:
            meta = json.loads(meta_path.read_text())
        except (OSError, ValueError):
            # Dropping this host's taps would break its next build.
            msg = f"cannot read {meta_path}"
            raise ValueError(msg) from None
        if not isinstance(meta, dict):
            msg = f"{meta_path} is not a JSON object"
            raise ValueError(msg)
        taps = meta.get(TAPS_META_KEY, {})
        if not isinstance(taps, dict):
            msg = f"{meta_path}: {TAPS_META_KEY} is not an object"
            raise ValueError(msg)
        for tap, ref in taps.items():
            if normalize_tap_name(tap) != tap or not isinstance(ref, str) or not is_valid_flake_ref(tap, ref):
                msg = f"{meta_path}: {TAPS_META_KEY} entry {ascii(tap)[:100]} is not a valid pin"
                raise ValueError(msg)
            pins.add((tap, ref))
    return pins


def _scan_dir_nix_files(
    directory: Path,
    filenames: list[str],
    root: Path,
    skip: frozenset[Path],
) -> list[Path]:
    """Return in-repo resolved `.nix` files in *directory*, omitting regular files in *skip*."""
    found: list[Path] = []
    for name in filenames:
        if not name.endswith(".nix"):
            continue
        path = directory / name
        if not path.is_symlink() and path in skip:
            continue
        if not path.is_file():
            continue
        resolved = _in_repo_target(path, root)
        if resolved is not None:
            found.append(resolved)
    return found


def _iter_nix_files(output_dir: Path, *, skip: frozenset[Path] = frozenset()) -> list[Path]:
    """Return the `.nix` files under *output_dir*, each once at its real path, pruning VCS and cache dirs.

    Symlinks are followed only to targets inside *output_dir*. One can lead into a
    pruned directory: a module there is in use, unlike the rest of that directory.
    Regular files in *skip* are omitted, though a symlink pointing to one is still
    followed so another host's link to a regenerated module is not missed.
    """
    root = output_dir.resolve()
    nix_files: set[Path] = set()
    seen: set[Path] = set()
    pending = [root]
    while pending:
        for dirpath, dirnames, filenames in os.walk(pending.pop()):
            directory = Path(dirpath)
            if directory in seen:
                dirnames.clear()
                continue
            seen.add(directory)
            for name in dirnames:  # os.walk lists links to directories here, but does not enter them
                entry = directory / name
                target = _in_repo_target(entry, root) if entry.is_symlink() else None
                if target is not None and target not in seen:
                    pending.append(target)
            dirnames[:] = [name for name in dirnames if name not in _WALK_PRUNE_DIRS]
            nix_files.update(_scan_dir_nix_files(directory, filenames, root, skip))
    return sorted(nix_files)


def _is_host_missing_sidecar(path: Path, root: Path, hosts_block: str | None) -> bool:
    """Whether *path* under `hosts/darwin/` looks like a host that lost its sidecar."""
    if _has_in_repo_sidecar(path, root):
        return False
    if hosts_block is not None and is_host_listed(hosts_block, path.name):
        return True
    return (path / "configuration.nix").exists() or (path / "homebrew-packages.nix").exists()


def _check_no_used_input_is_lost(output_dir: Path, kept: set[str]) -> None:
    """Raise ValueError if an input not in *kept* would go while a host without a sidecar may still use it.

    Such a host's pins are unknown, and it can import any module in the repo. So every
    module counts, except the generated ones of the hosts that have a sidecar. So does
    flake.nix outside its TAPS block.
    """
    content = (output_dir / "flake.nix").read_text()
    start, end = inner_span(content, "TAPS")
    taps_block = strip_nix_comments(content[start:end])
    lost = set(_DECLARED_TAP_INPUT.findall(taps_block)) - kept
    if not lost:
        return

    root = output_dir.resolve()
    host_dirs = [path for path in sorted((output_dir / "hosts" / "darwin").glob("*/")) if _is_host_dir(path, root)]
    try:
        hosts_block: str | None = flake_hosts_block(content)
    except ValueError:
        hosts_block = None
    unknown = [path for path in host_dirs if _is_host_missing_sidecar(path, root, hosts_block)]
    if not unknown:
        return

    # The walk finds a linked host at its real path.
    known_generated = frozenset(
        path.resolve() / "homebrew-packages.nix" for path in host_dirs if _has_in_repo_sidecar(path, root)
    )
    flake_path = root / "flake.nix"
    for module in _iter_nix_files(output_dir, skip=known_generated):
        text = content[:start] + content[end:] if module == flake_path else module.read_text(errors="replace")
        module_text = strip_nix_comments(text)
        if not lost.isdisjoint(_TAP_INPUT.findall(module_text)):
            missing = ", ".join(str(path / META_FILENAME) for path in unknown)
            if len(unknown) == 1:
                detail = (
                    f"{missing} is missing -- "
                    "restore it (from git, say), or delete the host's directory if the host is gone"
                )
            else:
                detail = (
                    f"{missing} are missing -- "
                    "restore them (from git, say), or delete each host's directory if the host is gone"
                )
            msg = f"{module} still uses taps pinned in flake.nix, but {detail}"
            raise ValueError(msg)


def rebuild_taps_block(output_dir: Path) -> None:
    """Rewrite flake.nix's TAPS block from the taps of every host's sidecar.

    A tap leaves the block when no host lists it. Every sidecar entry is
    validated before flake.nix is touched.

    Raises ValueError for an unreadable sidecar, an invalid entry, a missing
    sidecar whose host may still use a tap, or markers that are missing, repeated
    or out of order.
    """
    refuse_symlinks(output_dir / "flake.nix", output_dir / STATE_FILENAME)
    inputs = sorted((tap_input_name(tap, ref), ref) for tap, ref in _read_host_taps(output_dir))
    lines = "".join(f"    {name} = {{ url = {nix_string(ref)}; flake = false; }};\n" for name, ref in inputs)
    _check_no_used_input_is_lost(output_dir, {name for name, _ref in inputs})
    splice_block(output_dir, "TAPS", lines + "    ", written_by="generate", warn_if_unrecorded=True)
