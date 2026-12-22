"""Shell scanner — reads shell configuration files."""

from __future__ import annotations

import getpass
import logging
import os
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from mac2nix.models.services import ShellConfig, ShellFramework
from mac2nix.scanners._fish import (
    Statement,
    function_blocks,
    function_header,
    normalize_text,
    redact_fish_source,
    source_pipelines,
    split_flags,
    statements,
    unquote,
)
from mac2nix.scanners._utils import REDACTED, SENSITIVE_VALUE_PREFIX_RE, holds_secret, run_command
from mac2nix.scanners.base import BaseScannerPlugin, register

logger = logging.getLogger(__name__)

_RC_FILES: dict[str, list[str]] = {
    "fish": [".config/fish/config.fish"],
    "zsh": [".zshrc", ".zprofile", ".zshenv"],
    "bash": [".bashrc", ".bash_profile", ".profile"],
}

_MAX_SOURCE_BYTES = 256 * 1024  # of a fish file, whose text is kept

_ALIAS_PATTERN = re.compile(r"^alias\s+(\S+?)=(.+)$")
_SENSITIVE_PARTS = ("KEY", "TOKEN", "SECRET", "PASSWORD", "CREDENTIAL", "AUTH")
_EXPORT_PATTERN = re.compile(r"^export\s+([A-Za-z_][A-Za-z0-9_]*)=(.+)$")
_PATH_EXPORT = re.compile(r"^export\s+PATH=(.+)$")
# Line-by-line parsing — may false-positive inside heredocs, which is acceptable
# for rc-file scanning since heredocs in rc files are rare.
_FUNCTION_PATTERN = re.compile(r"^(?:function\s+)?(\w+)\s*\(\)\s*\{?")
_FISH_PLAIN_QUOTED = re.compile(r"""(["'])([\w./:@%+,=-]+)\1""")
_FISH_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_FISH_GLOBAL = re.compile(r"--global|-[A-Za-z]*g[A-Za-z]*")
_FISH_EXPORT = re.compile(r"--export|-[A-Za-z]*x[A-Za-z]*")

_SOURCE_PATTERN = re.compile(r"^(?:source|\.)\s+(.+)$")
_EVAL_PATTERN = re.compile(r'^eval\s+["\(]|^eval\s+"?\$\(')


@dataclass
class _ParsedShellData:
    """Accumulator for parsed shell configuration data."""

    aliases: dict[str, str] = field(default_factory=dict)
    env_vars: dict[str, str] = field(default_factory=dict)
    path_components: list[str] = field(default_factory=list)
    functions: list[str] = field(default_factory=list)
    function_bodies: dict[str, str] = field(default_factory=dict)
    always_defined: set[str] = field(default_factory=set)  # functions that hide an autoload file of their name
    functions_unreadable: bool = False
    config_source: str | None = None
    sourced_files: list[Path] = field(default_factory=list)
    dynamic_commands: list[str] = field(default_factory=list)


def _read_text(path: Path, max_bytes: int | None = None) -> str | None:
    """Read a regular file as text; None when unreadable or over *max_bytes*. Warnings never carry content."""
    try:
        if not path.is_file():
            return None
        if max_bytes is not None and path.stat().st_size > max_bytes:
            logger.warning("Skipping shell config over %d bytes: %s", max_bytes, path)
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        logger.warning("Failed to read shell config %s: %s", path, type(exc).__name__)
        return None


def _fish_value(text: str) -> str:
    """Fish text as written, minus quotes that only wrap a plain word."""
    match = _FISH_PLAIN_QUOTED.fullmatch(text)
    return match[2] if match else text


def _capture_fish_functions(text: str, parsed: _ParsedShellData, *, sourced: bool) -> None:
    """Store the source of each `function ... end` block, keyed by function name.

    A definition that depends on a condition gives way to an autoload file of the same name, and so does any
    in a *sourced* file, since whether that is sourced can depend on one. A sourced file is not carried over, so
    a conditional definition in it is left out: on its own it would lose its condition.
    """
    text = normalize_text(text)
    blocks, unclosed = function_blocks(text)
    for block in blocks:
        if not (sourced or block.conditional):
            parsed.always_defined.add(block.name)
        elif block.name in parsed.always_defined or (sourced and block.conditional):
            continue
        parsed.function_bodies[block.name] = redact_fish_source(text[block.start : block.end])
    for name in unclosed:
        logger.warning("Fish function %s has no matching end; its source was not captured", name)


def _fish_alias(statement: Statement, parsed: _ParsedShellData) -> None:
    """`alias NAME BODY` or `alias NAME=BODY`; anything else is an error in fish."""
    operands = [unquote(word) for word in statement.words[split_flags(statement.words)[1] :]]
    if len(operands) == 1 and "=" in operands[0]:
        name, _, body = operands[0].partition("=")
    elif len(operands) == 2 and "=" not in operands[0]:
        name, body = operands
    else:
        return
    if name and body:
        parsed.aliases[name] = body


def _fish_export(statement: Statement, parsed: _ParsedShellData) -> None:
    """`set -gx NAME value...` with the value kept as written."""
    flags, first = split_flags(statement.words)
    is_global_export = any(_FISH_EXPORT.fullmatch(f) for f in flags) and any(_FISH_GLOBAL.fullmatch(f) for f in flags)
    if not is_global_export or first + 1 >= len(statement.words):
        return
    name = unquote(statement.words[first])
    if not _FISH_ENV_NAME.fullmatch(name):
        return
    value = " ".join(statement.words[first + 1 :])
    if holds_secret(name, value):
        logger.debug("Skipping sensitive env var: %s", name)
        return
    parsed.env_vars[name] = _fish_value(value)


def _fish_add_path(statement: Statement, parsed: _ParsedShellData) -> None:
    parsed.path_components.extend(_fish_value(word) for word in statement.words[split_flags(statement.words)[1] :])


def _fish_function(statement: Statement, parsed: _ParsedShellData) -> None:
    name = function_header(statement.words)
    if name and name not in parsed.functions:
        parsed.functions.append(name)


def _fish_eval(statement: Statement, parsed: _ParsedShellData) -> None:
    if statement.words and statement.words[0].startswith("("):
        parsed.dynamic_commands.append(statement.text)


@register("shell")
class ShellScanner(BaseScannerPlugin):
    @property
    def name(self) -> str:
        return "shell"

    def scan(self) -> ShellConfig:
        shell_path = self._get_login_shell()
        shell_type = Path(shell_path).name
        # Normalize to known types
        if shell_type not in _RC_FILES:
            shell_type = "zsh"

        home = Path.home()
        rc_files: list[Path] = []
        parsed = _ParsedShellData()
        seen_files: set[Path] = set()

        rc_names = _RC_FILES.get(shell_type, [])
        for rc_name in rc_names:
            # Respect XDG_CONFIG_HOME for fish
            if shell_type == "fish" and rc_name.startswith(".config/"):
                xdg = os.environ.get("XDG_CONFIG_HOME")
                rc_path = Path(xdg) / rc_name.removeprefix(".config/") if xdg else home / rc_name
            else:
                rc_path = home / rc_name
            if rc_path.is_file():
                rc_files.append(rc_path)
                seen_files.add(rc_path.resolve())
                self._parse_rc_file(rc_path, shell_type, parsed, home, seen_files)

        # Fish functions directory
        if shell_type == "fish":
            func_dir = self._get_fish_config_dir(home) / "functions"
            if func_dir.is_dir():
                try:
                    func_files = sorted(path for path in func_dir.iterdir() if path.match("*.fish"))
                except OSError as exc:
                    logger.warning("Failed to list fish functions in %s: %s", func_dir, type(exc).__name__)
                    func_files = []
                    parsed.functions_unreadable = True
                for func_file in func_files:
                    if func_file.stem not in parsed.functions:
                        parsed.functions.append(func_file.stem)
                    if func_file.stem in parsed.always_defined:
                        continue
                    if (source := _read_text(func_file, _MAX_SOURCE_BYTES)) is not None:
                        # The last newline tells a file from the same definition captured out of config.fish.
                        body = redact_fish_source(source)
                        parsed.function_bodies[func_file.stem] = body if body.endswith("\n") else body + "\n"

        # Scan conf.d and completions directories
        conf_d_files = self._scan_conf_d(home, shell_type)
        completion_files = self._scan_completions(home, shell_type)

        # Detect shell frameworks
        frameworks = self._detect_frameworks(home, shell_type)

        return ShellConfig(
            shell_type=shell_type,
            rc_files=rc_files,
            path_components=parsed.path_components,
            aliases=parsed.aliases,
            functions=parsed.functions,
            function_bodies=parsed.function_bodies,
            functions_unreadable=parsed.functions_unreadable,
            config_source=parsed.config_source,
            env_vars=parsed.env_vars,
            conf_d_files=conf_d_files,
            completion_files=completion_files,
            sourced_files=parsed.sourced_files,
            frameworks=frameworks,
            dynamic_commands=parsed.dynamic_commands,
        )

    @staticmethod
    def _get_login_shell() -> str:
        """Get the user's login shell via dscl (macOS directory service).

        Falls back to $SHELL, then /bin/zsh.
        """
        username = getpass.getuser()
        result = run_command(["dscl", ".", "-read", f"/Users/{username}", "UserShell"])
        if result is not None and result.returncode == 0:
            # Output: "UserShell: /opt/homebrew/bin/fish"
            output = result.stdout.strip()
            if "UserShell:" in output:
                return output.split("UserShell:", 1)[1].strip()

        return os.environ.get("SHELL", "/bin/zsh")

    @staticmethod
    def _get_fish_config_dir(home: Path) -> Path:
        """Get fish config directory, respecting XDG_CONFIG_HOME."""
        xdg = os.environ.get("XDG_CONFIG_HOME")
        if xdg:
            return Path(xdg) / "fish"
        return home / ".config" / "fish"

    def _scan_conf_d(self, home: Path, shell_type: str) -> list[Path]:
        """Scan conf.d directories for shell configuration snippets."""
        files: list[Path] = []
        if shell_type == "fish":
            conf_d = self._get_fish_config_dir(home) / "conf.d"
            if conf_d.is_dir():
                try:
                    for f in sorted(conf_d.glob("*.fish")):
                        files.append(f)
                except PermissionError:
                    logger.warning("Permission denied reading: %s", conf_d)
        elif shell_type == "zsh":
            for zsh_dir in [home / ".zsh", home / ".config" / "zsh"]:
                if zsh_dir.is_dir():
                    try:
                        for f in sorted(zsh_dir.iterdir()):
                            if f.is_file():
                                files.append(f)
                    except PermissionError:
                        logger.warning("Permission denied reading: %s", zsh_dir)
        return files

    def _scan_completions(self, home: Path, shell_type: str) -> list[Path]:
        """Scan completions directories."""
        files: list[Path] = []
        if shell_type == "fish":
            comp_dir = self._get_fish_config_dir(home) / "completions"
            if comp_dir.is_dir():
                try:
                    for f in sorted(comp_dir.glob("*.fish")):
                        files.append(f)
                except PermissionError:
                    logger.warning("Permission denied reading: %s", comp_dir)
        elif shell_type == "zsh":
            for comp_dir in [home / ".zsh" / "completions", home / ".config" / "zsh" / "completions"]:
                if comp_dir.is_dir():
                    try:
                        for f in sorted(comp_dir.iterdir()):
                            if f.is_file():
                                files.append(f)
                    except PermissionError:
                        logger.warning("Permission denied reading: %s", comp_dir)
        return files

    def _parse_rc_file(
        self,
        rc_path: Path,
        shell_type: str,
        parsed: _ParsedShellData,
        home: Path,
        seen_files: set[Path],
    ) -> None:
        content = _read_text(rc_path, _MAX_SOURCE_BYTES if shell_type == "fish" else None)
        if content is None:
            return
        if shell_type == "fish":
            parsed.config_source = self._parse_fish(content, parsed, home, seen_files, follow_sources=True)
            return
        for stripped in self._config_lines(content):
            self._parse_posix_line(stripped, parsed)
            self._check_source_posix(stripped, parsed, home, seen_files)

    @staticmethod
    def _config_lines(content: str) -> Iterator[str]:
        """Yield stripped, non-blank, non-comment lines."""
        for raw_line in content.splitlines():
            stripped = raw_line.strip()
            if stripped and not stripped.startswith("#"):
                yield stripped

    def _check_source_posix(self, line: str, parsed: _ParsedShellData, home: Path, seen_files: set[Path]) -> None:
        match = _SOURCE_PATTERN.match(line)
        if not match:
            return
        self._resolve_and_track_source(match.group(1).strip("'\""), parsed, home, seen_files, shell_type="bash")

    def _resolve_and_track_source(
        self, raw_path: str, parsed: _ParsedShellData, home: Path, seen_files: set[Path], shell_type: str = "fish"
    ) -> None:
        """Resolve a sourced file path, add to sourced_files, and parse it (one level only)."""
        # Expand ~ and $HOME
        resolved_str = raw_path.replace("$HOME", str(home)).replace("~", str(home))
        try:
            resolved = Path(resolved_str).expanduser().resolve()
        except (ValueError, OSError):
            return

        if not resolved.is_file():
            return
        if resolved in seen_files:
            return

        seen_files.add(resolved)
        parsed.sourced_files.append(resolved)

        # Parse the sourced file for aliases/env vars (one level — no recursive sourcing)
        content = _read_text(resolved, _MAX_SOURCE_BYTES if shell_type == "fish" else None)
        if content is None:
            return
        if shell_type == "fish":
            self._parse_fish(content, parsed, home, seen_files, follow_sources=False)
            return
        for stripped in self._config_lines(content):
            self._parse_posix_line(stripped, parsed)

    def _parse_fish(
        self, content: str, parsed: _ParsedShellData, home: Path, seen_files: set[Path], *, follow_sources: bool
    ) -> str:
        """Capture function sources, then read aliases, exports, PATH, functions and sources from redacted text.

        Returns the redacted text.
        """
        text = normalize_text(content)
        _capture_fish_functions(text, parsed, sourced=not follow_sources)
        redacted = redact_fish_source(text)
        parsed.dynamic_commands.extend(source_pipelines(redacted))
        for statement in statements(redacted):
            if statement.head in {"source", "."} and follow_sources and statement.words:
                self._resolve_and_track_source(unquote(statement.words[0]), parsed, home, seen_files)
            else:
                self._parse_fish_statement(statement, parsed)
        return redacted

    @staticmethod
    def _parse_fish_statement(statement: Statement, parsed: _ParsedShellData) -> None:
        handler = {
            "alias": _fish_alias,
            "set": _fish_export,
            "fish_add_path": _fish_add_path,
            "function": _fish_function,
            "eval": _fish_eval,
        }.get(statement.head)
        if handler:
            handler(statement, parsed)

    def _parse_posix_line(self, line: str, parsed: _ParsedShellData) -> None:
        match = _ALIAS_PATTERN.match(line)
        if match:
            parsed.aliases[match.group(1)] = match.group(2).strip("'\"")
            return

        match = _PATH_EXPORT.match(line)
        if match:
            raw = match.group(1).strip("'\"")
            for part in raw.split(":"):
                component = part.strip()
                if component and component != "$PATH":
                    parsed.path_components.append(component)
            return

        match = _EXPORT_PATTERN.match(line)
        if match:
            key = match.group(1)
            if any(part in key.upper() for part in _SENSITIVE_PARTS) or holds_secret(key, match.group(2)):
                logger.debug("Skipping sensitive env var: %s", key)
                return
            parsed.env_vars[key] = match.group(2).strip("'\"")
            return

        match = _FUNCTION_PATTERN.match(line)
        if match:
            parsed.functions.append(match.group(1))
            return

        # Detect eval/command substitution
        if _EVAL_PATTERN.match(line):
            parsed.dynamic_commands.append(line)

    def _detect_frameworks(self, home: Path, shell_type: str) -> list[ShellFramework]:
        """Detect installed shell frameworks."""
        frameworks: list[ShellFramework] = []
        fish_config = self._get_fish_config_dir(home)

        if shell_type == "fish":
            # Oh My Fish
            omf_dir = fish_config / "omf"
            if not omf_dir.is_dir():
                omf_dir = home / ".local" / "share" / "omf"
            if omf_dir.is_dir():
                plugins = self._list_dir_names(omf_dir / "pkg")
                theme = self._read_first_line(omf_dir / "theme")
                frameworks.append(ShellFramework(name="oh-my-fish", path=omf_dir, plugins=plugins, theme=theme))

            # Fisher
            fish_plugins = fish_config / "fish_plugins"
            if fish_plugins.is_file():
                try:
                    lines = SENSITIVE_VALUE_PREFIX_RE.sub(
                        REDACTED, fish_plugins.read_text(encoding="utf-8", errors="replace")
                    ).splitlines()
                    plugins = [line.strip() for line in lines if line.strip()]
                except OSError:
                    plugins = []
                frameworks.append(ShellFramework(name="fisher", path=fish_plugins, plugins=plugins))

        elif shell_type == "zsh":
            # Oh My Zsh
            omz_dir = home / ".oh-my-zsh"
            if omz_dir.is_dir():
                plugins = self._list_dir_names(omz_dir / "custom" / "plugins")
                frameworks.append(ShellFramework(name="oh-my-zsh", path=omz_dir, plugins=plugins))

            # Prezto
            prezto_dir = home / ".zprezto"
            if prezto_dir.is_dir():
                frameworks.append(ShellFramework(name="prezto", path=prezto_dir))

        # Starship (works with any shell)
        starship_config = home / ".config" / "starship.toml"
        if not starship_config.is_file():
            xdg = os.environ.get("XDG_CONFIG_HOME")
            if xdg:
                starship_config = Path(xdg) / "starship.toml"
        if starship_config.is_file():
            frameworks.append(ShellFramework(name="starship", path=starship_config))

        return frameworks

    @staticmethod
    def _list_dir_names(path: Path) -> list[str]:
        """List directory names in a path."""
        if not path.is_dir():
            return []
        try:
            return sorted(d.name for d in path.iterdir() if d.is_dir())
        except PermissionError:
            return []

    @staticmethod
    def _read_first_line(path: Path) -> str | None:
        """Read the first non-empty line from a file."""
        if not path.is_file():
            return None
        try:
            for line in path.read_text().splitlines():
                stripped = line.strip()
                if stripped:
                    return stripped
        except OSError:
            pass
        return None
