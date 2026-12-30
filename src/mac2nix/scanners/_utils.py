"""Shared utilities for scanner plugins."""

from __future__ import annotations

import contextvars
import errno
import functools
import hashlib
import logging
import plistlib
import re
import shlex
import shutil
import subprocess
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import Any, Literal
from xml.etree import ElementTree
from xml.parsers.expat import ExpatError

logger = logging.getLogger(__name__)

WALK_SKIP_DIRS = frozenset(
    {
        # Caches & transient data
        "Caches",
        "Cache",
        "cache",
        ".cache",
        "GPUCache",
        "ShaderCache",
        "Code Cache",
        "CachedData",
        "Service Worker",
        "blob_storage",
        "IndexedDB",
        "GrShaderCache",
        "component_crx_cache",
        # Logs
        "Logs",
        "logs",
        "log",
        # VCS
        ".git",
        ".svn",
        ".hg",
        # Build artifacts & dependency trees
        "node_modules",
        "__pycache__",
        ".tox",
        ".nox",
        "DerivedData",
        "Build",
        ".build",
        "build",
        "target",
        "dist",
        ".next",
        ".nuxt",
        # Temp
        "tmp",
        "temp",
        ".tmp",
        # Trash
        ".Trash",
        ".Trashes",
        # Python packaging (biggest single source: 33K+ .py files on test system)
        "site-packages",
        ".venv",
        "venv",
        ".eggs",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        ".pytype",
        ".direnv",
        # Electron/Chromium (every Electron app generates these)
        "Crashpad",
        "Session Storage",
        "WebStorage",
        "Local Storage",
        "_locales",
        # macOS internal metadata
        ".Spotlight-V100",
        ".fseventsd",
        ".DocumentRevisions-V100",
        ".TemporaryItems",
        # Developer tools & large data stores
        "CoreSimulator",
        "DeviceSupport",
        "steamapps",
        "drive_c",
    }
)

NON_CONFIG_EXTENSIONS = frozenset(
    {
        # Source code (not user config — package/library files)
        ".py",
        ".pyi",
        ".pyc",
        ".pyo",
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".mjs",
        ".cjs",
        ".c",
        ".cpp",
        ".cc",
        ".h",
        ".hpp",
        ".m",
        ".mm",
        ".swift",
        ".go",
        ".rs",
        ".java",
        ".class",
        ".jar",
        ".rb",
        ".pl",
        ".pm",
        ".lua",
        ".r",
        # Compiled/binary artifacts
        ".so",
        ".dylib",
        ".dll",
        ".o",
        ".a",
        ".lib",
        ".wasm",
        ".node",
        ".framework",
        ".exe",
        ".msi",
        # Media & images
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".bmp",
        ".ico",
        ".icns",
        ".svg",
        ".webp",
        ".tiff",
        ".tif",
        ".heic",
        ".heif",
        ".mp3",
        ".mp4",
        ".m4a",
        ".m4v",
        ".wav",
        ".aac",
        ".flac",
        ".ogg",
        ".avi",
        ".mov",
        ".mkv",
        ".webm",
        ".ttf",
        ".otf",
        ".woff",
        ".woff2",
        ".eot",
        # Archives & compressed
        ".zip",
        ".tar",
        ".gz",
        ".bz2",
        ".xz",
        ".7z",
        ".rar",
        ".dmg",
        ".iso",
        ".pkg",
        # Data files (not human-readable config)
        ".lance",
        ".parquet",
        ".arrow",
        ".feather",
        ".npy",
        ".npz",
        ".pickle",
        ".pkl",
        ".ldb",
        ".sst",
        # Web assets (Electron app bundles)
        ".css",
        ".scss",
        ".less",
        ".html",
        ".htm",
        # GPU shaders
        ".amd",
        ".glsl",
        ".hlsl",
        ".metal",
        # Debug & build
        ".map",
        ".d",
        ".dep",
        ".log",
        # Documents (not config)
        ".pdf",
        ".doc",
        ".docx",
        ".xls",
        ".xlsx",
        ".ppt",
        ".pptx",
        # Email messages (~/Library/Mail can have 500K+ .emlx files)
        ".emlx",
        ".eml",
        ".mbox",
        # Misc non-config
        ".strings",
        ".nib",
        ".storyboard",
        ".typed",
        ".manifest",
    }
)

WALK_SKIP_SUFFIXES = (".noindex", ".lproj")


def parallel_walk_dirs[T](
    dirs: list[Path],
    process_fn: Callable[[Path], T],
    *,
    max_workers: int = 8,
) -> list[T]:
    """Walk multiple independent directory trees in parallel.

    Each directory in *dirs* is submitted as an independent work unit to a
    ThreadPoolExecutor. The *process_fn* receives a single directory Path and
    should return a result of type T. Exceptions in individual workers are
    logged and skipped.

    The function is designed to be called from a scanner's ``scan()`` method,
    which already runs inside ``asyncio.to_thread()`` via the orchestrator.
    The ThreadPoolExecutor provides a second level of parallelism within
    the scanner's thread.

    Note: callers run inside asyncio.to_thread() via the orchestrator, creating
    nested thread pools. Peak thread count is bounded (~8 per scanner x
    concurrent scanners) and well within OS limits.

    Args:
        dirs: Independent directory roots to process in parallel.
        process_fn: Function that processes one directory and returns a result.
        max_workers: Maximum concurrent workers (default 8, suitable for NVMe SSD).

    Returns:
        List of results from successful process_fn calls (order not guaranteed).
    """
    if not dirs:
        return []

    results: list[T] = []

    # For very small dir lists, skip the pool overhead
    if len(dirs) <= 2:
        for d in dirs:
            try:
                results.append(process_fn(d))
            except Exception:
                logger.exception("Failed to process directory: %s", d)
    else:
        with ThreadPoolExecutor(max_workers=min(max_workers, len(dirs))) as pool:
            futures = {pool.submit(contextvars.copy_context().run, process_fn, d): d for d in dirs}
            for future in as_completed(futures):
                directory = futures[future]
                try:
                    results.append(future.result())
                except Exception:
                    logger.exception("Failed to process directory: %s", directory)

    return results


LAUNCHD_DIRS: list[tuple[Path, str]] = [
    (Path.home() / "Library" / "LaunchAgents", "user"),
    (Path("/Library/LaunchAgents"), "system"),
    (Path("/Library/LaunchDaemons"), "daemon"),
]


REDACTED = "***REDACTED***"

SENSITIVE_KEY_PATTERNS = frozenset(
    {"_KEY", "_TOKEN", "_SECRET", "_PASSWORD", "_CREDENTIAL", "_AUTH", "_PASSPHRASE", "_BEARER"}
)

# Redacts values in key=value / key: value lines where the key contains a sensitive word.
# Uses separator-prefixed compound patterns ([_.-]key, [_.-]token, etc.) to avoid false
# positives on words like "monkey", "turkey", "keyboard". Standalone patterns (password,
# secret, token) are anchored to the start of the key. Handles JSON quoted keys.
SENSITIVE_VALUE_RE = re.compile(
    r'^(\s*"?(?:\S*[_.\-](?:key|token|secret|password|credential|auth|private|cookie|session|bearer)'
    r'|password|passwd|secret|token)"?\s*[:=]\s*).+',
    re.IGNORECASE | re.MULTILINE,
)

# Credential shapes recognisable without a key name. Possessive quantifiers keep matching linear;
# the character classes never include quotes, `;` or whitespace, so a match cannot swallow shell syntax. A `;` only
# counts where it is quoted or escaped.
SENSITIVE_VALUE_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    r"gh[opsur]_[A-Za-z0-9]{6,}+"
    r"|github_pat_[A-Za-z0-9_]{6,}+"
    r"|[sr]k_(?:live|test)_[A-Za-z0-9]{6,}+"
    r"|sk-(?=[A-Za-z_-]{0,64}[0-9])[A-Za-z0-9_-]{16,}+"
    r"|A(?:KIA|SIA)[A-Z0-9]{16}"
    r"|xox[baprs]-[A-Za-z0-9-]{8,}+"
    r"|hooks\.slack\.com/services/[A-Za-z0-9/_-]{8,}+"
    r"|eyJ[A-Za-z0-9_=-]{4,}+\.[A-Za-z0-9_=-]{4,}+(?:\.[A-Za-z0-9_=-]*+)?"
    r"|glpat-[A-Za-z0-9_-]{16,}+"
    r"|npm_[A-Za-z0-9]{20,}+"
    r"|AIza[A-Za-z0-9_-]{30,}+"
    r"|hf_[A-Za-z0-9]{30,}+"
    r"|pypi-[A-Za-z0-9_-]{50,}+"
    r"|SG\.[A-Za-z0-9_-]{16,}+\.[A-Za-z0-9_-]{16,}+"
    r"|dop_v1_[a-f0-9]{40,}+"
    r"|whsec_[A-Za-z0-9]{16,}+"
    r"|hv[sbr]\.[A-Za-z0-9_-]{20,}+"
    r"|discord(?:app)?\.com/api/(?:v[0-9]++/)?webhooks/[0-9]++/[A-Za-z0-9_-]{8,}+"
    r"|AGE-SECRET-KEY-[A-Z0-9]{20,}+"
    r"|bot[0-9]{5,}+:[A-Za-z0-9_-]{20,}+"  # the path of a Telegram bot URL
    r"|(?<=[?&])sig=[A-Za-z0-9%+/=_-]{6,}+"  # Azure shared access signature
    r"|(?i:bearer)[ \t]++(?=[A-Za-z._~+/=-]{0,64}[0-9])[A-Za-z0-9._~+/=-]{8,}+"
    r")"
    r"|-----BEGIN (?:[A-Z0-9]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----"
    r"|(?<=://)[^\s/:@'\";(\[?<]*+:(?!\$)[^\s/@'\";]++(?=@)"
    r"|(?<=://)(?!\$)[^\s/:@'\";]{20,}+(?=@)"
    # mount_smbfs //me:pw@host, '//DOMAIN;me:pw@host' or //DOMAIN\;me:pw@host
    r"|(?:(?<=\A//)|(?<=[\s'\"=(]//))(?:(?<=['\"]//)[^\s/:@'\";(\[?<]++;|[^\s/:@'\";(\[?<\\]++\\;)?"
    r"[^\s/:@'\";(\[?<]*+:(?!\$)[^\s/@'\";]++(?=@)"
)

# A private key from its first line to its last, or to the end of the text when it has no last line.
PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN ((?:[A-Z0-9]+ ){0,3}PRIVATE KEY(?: BLOCK)?)-----.*?(?:-----END \1-----|\Z)", re.DOTALL
)

# Bare-word complement to SENSITIVE_KEY_PATTERNS' underscore-delimited substrings: catches
# the same concepts split across camelCase boundaries or plain-text delimiters instead of
# underscores (e.g. "authToken=...", "Authorization: Bearer ..."). "key" is deliberately
# excluded -- unlike the other words here, it's an overloaded, common word in identifiers
# that have nothing to do with secrets (sort key, primary key, hot key, dictionary key,
# "SomeUnknownKey" as a generic placeholder name, a preference literally named "Key"), and
# no tokenization heuristic reliably separates "ApiKey" from "PrimaryKey" or "SortKey".
# SENSITIVE_KEY_PATTERNS' underscore-anchored "_KEY" already covers the safe SNAKE_CASE
# form. Bare high-entropy secrets with no accompanying keyword at all are not detectable by
# any keyword list and are out of scope here.
_SENSITIVE_TOKENS: frozenset[str] = frozenset(
    {"token", "secret", "password", "credential", "auth", "passphrase", "bearer"}
)

# Mirrors ephemeral_filter.py's camelCase/non-alnum tokenizer.
_CAMEL_TOKEN_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z0-9]+|[A-Z0-9]+")
_NON_ALNUM_RE = re.compile(r"[^A-Za-z0-9]+")


def _tokenize(text: str) -> list[str]:
    tokens: list[str] = []
    for segment in _NON_ALNUM_RE.split(text):
        if segment:
            tokens.extend(match.lower() for match in _CAMEL_TOKEN_RE.findall(segment))
    return tokens


def contains_sensitive_pattern(text: str) -> bool:
    upper = text.upper()
    if any(pattern in upper for pattern in SENSITIVE_KEY_PATTERNS):
        return True
    return any(token in _SENSITIVE_TOKENS for token in _tokenize(text))


# Shell names are judged word by word (`API_KEY` and `apiKey` are both "api", "key"). The first
# set counts as a whole word, the parts anywhere in a word (GITHUBTOKEN), the endings at its end
# (APIKEY, DBPASS). `pwd` counts only at the end of a longer name: elsewhere it is the directory.
_SECRET_WORDS = frozenset({"bearer", "cred", "creds", "jwt", "pw"})
_SECRET_PARTS = (
    *("token", "secret", "password", "passwd", "pswd", "passphrase", "passcode"),
    *("credential", "apikey", "auth"),
)
_SECRET_ENDINGS = ("key", "pass")
_SECRET_LAST_WORD_RE = re.compile(r"(?:\w pat|\bg(?:h|it|ithub|itlab)pat|\wpwd|\w pwd)[0-9]*$")
# Words with an everyday meaning as well (`set session main`): they need a value that looks like a token.
_WEAK_WORDS = frozenset({"cookie", "pat", "private", "session"})
_ORDINARY_WORDS = frozenset(
    {"author", "monkey", "turkey", "donkey", "hotkey", "whiskey", "hockey", "jockey"}
    | {"compass", "encompass", "bypass", "trespass", "surpass", "overpass", "underpass"}
)
_ORDINARY_NAMES = frozenset({"pwd", "oldpwd", "old_pwd", "ssh_auth_sock"})
# Names of keyboard keys and key bindings: fish_key_bindings, FZF_CTRL_T_KEY, MY_TMUX_KEY (not FZF_API_KEY).
_KEYBOARD_KEY_RE = re.compile(
    r"\bkeys?(?= (?:binds?|bindings?|reader|repeat|timeout)\b)"
    r"|(?<=tmux )keys?$"
    r"|^fzf (?!api )(?:\w+ )*?keys?(?=$| (?:opts|options|command)$)"
)


def _opaque(length: int) -> str:
    """Pattern for *length* or more characters with a digit and no slash; the bounded look-ahead keeps it linear."""
    char = r"[^\s/'\"\\\0=:;,&()$]"
    return rf"(?={char}{{0,256}}[0-9]){char}{{{length},}}+(?!/)"


# What a value has to look like for a name of each hint. A lower-case `short_pwd` or `file_pat` is as often a
# local variable as a secret, unlike MYSQL_PWD and GITHUB_PAT.
OPAQUE_VALUES = {"weak": _opaque(16), "local": _opaque(8), "strong": ""}
_OPAQUE_WORDS = {hint: re.compile(r"(?<![^\s'\"=:;,&()])" + value) for hint, value in OPAQUE_VALUES.items()}


@functools.lru_cache(maxsize=4096)
def shell_name_hint(name: str) -> Literal["strong", "local", "weak"] | None:
    """How strongly a shell variable, alias or option name suggests that its value is a secret."""
    if name.lower().replace("-", "_") in _ORDINARY_NAMES:
        return None
    hint = None
    for words in ([part.lower() for part in _NON_ALNUM_RE.split(name)], _tokenize(name)):
        text = _KEYBOARD_KEY_RE.sub("", " ".join(words)).strip()
        for numbered in text.split():
            word = numbered.rstrip("0123456789")
            singular = word if word.endswith("ss") else word.removesuffix("s")
            if singular in _ORDINARY_WORDS:
                continue
            if word in _SECRET_WORDS or any(p in word for p in _SECRET_PARTS) or singular.endswith(_SECRET_ENDINGS):
                return "strong"
            if singular in _WEAK_WORDS:
                hint = hint or "weak"
        if _SECRET_LAST_WORD_RE.search(text):
            hint = "local" if name.islower() else "strong"
    return hint


def holds_secret(name: str, value: str) -> bool:
    """Whether *value*, given to a shell variable, alias or option called *name*, is likely a secret."""
    hint = shell_name_hint(name)
    return hint is not None and (REDACTED in value or _OPAQUE_WORDS[hint].search(value) is not None)


def redact_sensitive_keys(data: dict[str, Any]) -> None:
    """Recursively redact values whose key contains a sensitive pattern."""
    for key in list(data.keys()):
        if any(p in key.upper() for p in SENSITIVE_KEY_PATTERNS):
            data[key] = REDACTED
        elif isinstance(data[key], dict):
            redact_sensitive_keys(data[key])
        elif isinstance(data[key], list):
            for item in data[key]:
                if isinstance(item, dict):
                    redact_sensitive_keys(item)


def sanitize_plist_values(obj: Any) -> Any:
    """Recursively convert non-JSON-safe plist values.

    plistlib returns datetime objects (for NSDate), bytes objects (for NSData),
    and UID objects that are not JSON-serializable. Convert them to strings/ints.
    """
    if isinstance(obj, datetime):
        return obj.isoformat()
    if isinstance(obj, bytes):
        return f"<data:{len(obj)} bytes>"
    if isinstance(obj, plistlib.UID):
        return int(obj)
    if isinstance(obj, dict):
        return {k: sanitize_plist_values(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [sanitize_plist_values(item) for item in obj]
    return obj


def run_command(
    cmd: list[str],
    *,
    timeout: int = 30,
    warn_on_nonzero: bool = True,
) -> subprocess.CompletedProcess[str] | None:
    """Run a subprocess command safely.

    Validates that the executable exists before running. Never uses shell=True.
    Returns None if the executable is not found or on timeout.

    Set warn_on_nonzero=False for commands known to exit non-zero in benign
    cases (e.g. npm's peer-dependency warnings) so callers can inspect stdout
    themselves without generating a false-alarm WARNING log.
    """
    executable = cmd[0]
    if shutil.which(executable) is None:
        logger.warning("Executable not found: %s", executable)
        return None

    logger.debug("Running command: %s", cmd)
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)  # noqa: S603
        if warn_on_nonzero and result.returncode != 0:
            logger.warning(
                'Warning: "%s" failed (exit %d)\nstderr: %s',
                shlex.join(cmd),
                result.returncode,
                result.stderr.strip(),
            )
        return result
    except subprocess.TimeoutExpired:
        logger.warning('Warning: "%s" timed out after %ds', shlex.join(cmd), timeout)
        return None
    except FileNotFoundError:
        logger.warning("Executable not found during execution: %s", executable)
        return None


# What plistlib raises for bad content. Broken XML escapes as ExpatError, a malformed
# <date> as AttributeError, and an unknown XML encoding as LookupError.
PLIST_PARSE_ERRORS = (
    plistlib.InvalidFileException,
    ExpatError,
    ValueError,
    TypeError,
    OverflowError,
    AttributeError,
    LookupError,
)


def read_plist_safe(path: Path) -> dict[str, Any] | list[Any] | None:
    """Read a plist file safely, returning None on failure.

    Handles both binary and XML plists. Converts datetime values to ISO strings
    since PreferenceValue does not include datetime.
    """
    try:
        with path.open("rb") as f:
            data = plistlib.load(f)
    except PermissionError as exc:
        # Per Apple DTS guidance: EACCES means a traditional BSD permission/ACL
        # denial (e.g. a root-owned, 0600 system file -- Full Disk Access cannot
        # override Unix file modes). EPERM means the block came from somewhere
        # else -- TCC, sandboxing, or another security layer -- which Full Disk
        # Access can actually resolve.
        if exc.errno == errno.EPERM:
            logger.warning("Permission denied reading plist (TCC-protected): %s", path)
        else:
            logger.warning("Permission denied reading plist (root-only, not a Full Disk Access issue): %s", path)
        return None
    except PLIST_PARSE_ERRORS:
        # plistlib can't handle NeXTStep-format plists, some newer binary plist
        # variants, broken XML, or dates like year 0.  Fall back to plutil XML conversion.
        data = _read_plist_via_plutil(path)
        if data is None:
            logger.debug("Skipping unreadable plist: %s", path)
            return None
    except OSError as exc:
        logger.warning("Failed to read plist %s: %s", path, exc)
        return None

    return sanitize_plist_values(data)


def _read_plist_via_plutil(path: Path) -> dict[str, Any] | list[Any] | None:
    """Fallback plist reader using plutil XML conversion.

    Parses the XML manually to handle dates that Python's datetime can't
    represent (e.g., year 0000, year 4001). Dates are kept as ISO strings.
    """
    result = run_command(["plutil", "-convert", "xml1", "-o", "-", str(path)])
    if result is None or result.returncode != 0:
        return None

    try:
        root = ElementTree.fromstring(result.stdout)  # noqa: S314
    except ElementTree.ParseError as exc:
        logger.warning("Skipping unreadable plist %s: plutil output is not valid XML (%s)", path, exc)
        return None

    top_dict = root.find("dict")
    if top_dict is not None:
        return _parse_xml_dict(top_dict)

    top_array = root.find("array")
    if top_array is not None:
        return [_parse_xml_value(child) for child in top_array]

    logger.warning("Skipping unreadable plist %s: plutil output has no top-level dict or array", path)
    return None


def _parse_xml_dict(element: ElementTree.Element) -> dict[str, Any]:
    """Parse a plist <dict> element into a Python dict."""
    result: dict[str, Any] = {}
    children = list(element)
    i = 0
    while i + 1 < len(children):
        if children[i].tag == "key":
            key = children[i].text or ""
            value_elem = children[i + 1]
            result[key] = _parse_xml_value(value_elem)
            i += 2
        else:
            i += 1
    return result


_XML_LITERAL_TAGS: dict[str, Any] = {"true": True, "false": False}


def _parse_xml_value(element: ElementTree.Element) -> Any:
    """Parse a plist value element into a Python object."""
    tag = element.tag
    text = element.text or ""

    if tag in _XML_LITERAL_TAGS:
        return _XML_LITERAL_TAGS[tag]
    if tag == "dict":
        return _parse_xml_dict(element)
    if tag == "array":
        return [_parse_xml_value(child) for child in element]
    # string, date, data → text; integer/real → parsed; unknown → text
    converters: dict[str, Any] = {"integer": int, "real": float}
    converter = converters.get(tag)
    if converter and text:
        return converter(text)
    return text


def read_launchd_plists() -> list[tuple[Path, str, dict[str, Any]]]:
    """Read all launchd plists from LAUNCHD_DIRS.

    Returns list of (plist_path, source_key, parsed_data) tuples.
    Shared between launch_agents and cron scanners to avoid duplicate reads.
    """
    results: list[tuple[Path, str, dict[str, Any]]] = []
    for agent_dir, source_key in LAUNCHD_DIRS:
        if not agent_dir.is_dir():
            continue
        try:
            plist_files = sorted(agent_dir.glob("*.plist"))
        except PermissionError as exc:
            if exc.errno == errno.EPERM:
                logger.debug("Skipping TCC-protected directory: %s", agent_dir)
            else:
                logger.warning("Permission denied reading: %s", agent_dir)
            continue
        for plist_path in plist_files:
            data = read_plist_safe(plist_path)
            if isinstance(data, dict):
                results.append((plist_path, source_key, data))
    return results


def hash_file(path: Path, max_bytes: int = 65536) -> str | None:
    """Compute SHA-256 hash of a file's first max_bytes bytes. Returns None on error."""
    try:
        h = hashlib.sha256()
        with path.open("rb") as f:
            h.update(f.read(max_bytes))
        return h.hexdigest()[:16]
    except (PermissionError, OSError):
        return None
