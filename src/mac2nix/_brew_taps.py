"""Homebrew tap names, tap remotes, the flake references built from them, and formula base names.

Pure functions with no mac2nix imports, shared by the Homebrew scanner and the
generators. Tap names and URLs come from a scan, so each pattern is an
allowlist matched with ``fullmatch`` (``$`` would accept a trailing newline).
Nothing here puts a refused URL into an exception or a log message.
"""

from __future__ import annotations

import hashlib
import re

# The scaffold's flake.nix already provides these.
SCAFFOLD_TAPS = frozenset({"homebrew/core", "homebrew/cask", "homebrew/homebrew"})

_TAP_PART = r"[a-z0-9][a-z0-9._-]*"
_TAP_NAME = re.compile(rf"({_TAP_PART})/({_TAP_PART})")
# Homebrew strips these from the repo part, so two spellings name one tap.
_STRIPPED_REPO_PREFIXES = ("homebrew-", "linuxbrew-")

_HOST_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
_HOST = rf"{_HOST_LABEL}(?:\.{_HOST_LABEL})*"
_PORT = r"(?::(?P<port>[1-9][0-9]{0,4}))?"
# No segment is empty, '.', '..' or starts with '-'; '%', '@', '?' and '#' never match.
_SEGMENT = r"[A-Za-z0-9_~][A-Za-z0-9._~+-]*"
_PATH = rf"(?P<path>{_SEGMENT}(?:/{_SEGMENT})*)/?"

_HTTPS_URL = re.compile(rf"https://(?P<host>{_HOST}){_PORT}/{_PATH}")
_SSH_URL = re.compile(rf"ssh://git@(?P<host>{_HOST}){_PORT}/{_PATH}")
_SCP_URL = re.compile(rf"git@(?P<host>{_HOST}):{_PATH}")

# What the github: form accepts here. Nix itself accepts more; a URL outside
# this pattern stays a git+https reference.
_GITHUB_OWNER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]*")
_GITHUB_REPO = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")

_MAX_PORT = 65535


def base_name(name: str) -> str:
    """Drop a ``user/tap/`` prefix: scanner output can qualify a name on either side of a comparison."""
    return name.rsplit("/", maxsplit=1)[-1]


def normalize_tap_name(name: str) -> str | None:
    """Return the lowercase ``user/repo`` form of *name*, or None if it is not a plain tap name."""
    # ASCII first: lowercasing U+212A (Kelvin sign) would produce an ASCII 'k'.
    if not name.isascii():
        return None
    lowered = name.lower()
    match = _TAP_NAME.fullmatch(lowered)
    if match is None or match.group(2).startswith(_STRIPPED_REPO_PREFIXES):
        return None
    return lowered


def _split_url(url: str) -> tuple[str, str, str | None, list[str]] | None:
    """Return (scheme, host, port, path segments) of an allowed tap URL, else None."""
    for scheme, pattern in (("https", _HTTPS_URL), ("ssh", _SSH_URL), ("ssh", _SCP_URL)):
        match = pattern.fullmatch(url)
        if match is None:
            continue
        port = match.groupdict().get("port")
        if port is not None and int(port) > _MAX_PORT:
            return None
        return scheme, match.group("host"), port, match.group("path").split("/")
    return None


def is_safe_tap_url(url: str) -> bool:
    """Return whether *url* is a tap remote that can be pinned: https, or ssh as the user ``git``."""
    return _split_url(url) is not None


def _url_to_ref(url: str) -> str | None:
    # git@host:path is read as on GitHub-like hosts, where the path is not relative to a home directory.
    parts = _split_url(url)
    if parts is None:
        return None
    scheme, host, port, segments = parts
    if scheme == "https" and host.lower() == "github.com" and port is None and len(segments) == 2:
        owner, repo = segments[0], segments[1].removesuffix(".git")
        if _GITHUB_OWNER.fullmatch(owner) and _GITHUB_REPO.fullmatch(repo):
            # A repo that still ends in .git would read back as another repository.
            return None if repo.endswith(".git") else f"github:{owner}/{repo}"
    authority = f"{host}:{port}" if port else host
    path = "/".join(segments)
    if scheme == "https":
        return f"git+https://{authority}/{path}"
    return f"git+ssh://git@{authority}/{path}"


def tap_flake_ref(tap: str, url: str | None) -> str | None:
    """Return the flake reference that pins *tap*, or None if it cannot be pinned safely.

    *url* None means the tap's default remote, ``github:<user>/homebrew-<repo>``.
    A tap of the ``homebrew`` user is pinned only to that default repository.
    """
    name = normalize_tap_name(tap)
    if name is None:
        return None
    user, repo = name.split("/")
    default = f"github:{user}/homebrew-{repo}"
    ref = _url_to_ref(f"https://github.com/{user}/homebrew-{repo}" if url is None else url)
    if ref is None:
        return None
    if url is None or user == "homebrew":
        # The default remote must come out as exactly the github: form (not a
        # git+https fallback, and not a repo with a .git suffix stripped).
        return default if ref.lower() == default else None
    return ref


def is_valid_flake_ref(tap: str, ref: str) -> bool:
    """Return whether *ref* is exactly what ``tap_flake_ref`` produces for *tap*."""
    if ref.startswith("github:"):
        url = "https://github.com/" + ref.removeprefix("github:")
    elif ref.startswith(("git+https://", "git+ssh://")):
        url = ref.removeprefix("git+")
    else:
        return False
    return tap_flake_ref(tap, url) == ref


def tap_input_name(tap: str, ref: str) -> str:
    """Return the flake input name for *tap* pinned to *ref*.

    The digest keeps two refs for one tap apart, so one host never changes
    which repository another host's input resolves to.
    """
    digest = hashlib.sha256(f"{tap}\0{ref}".encode()).hexdigest()[:8]
    return f"tap_{re.sub('[^a-z0-9-]', '_', tap)}_{digest}"
