"""Homebrew scanner — reads brew bundle dump and package versions."""

from __future__ import annotations

import json
import logging
import re
import shutil
from pathlib import Path

from mac2nix._brew_taps import SCAFFOLD_TAPS, base_name, is_safe_tap_url, normalize_tap_name
from mac2nix.models.application import BrewCask, BrewFormula, BrewService, HomebrewState, MasApp
from mac2nix.scanners._utils import run_command
from mac2nix.scanners.base import BaseScannerPlugin, register

logger = logging.getLogger(__name__)

_MAS_PATTERN = re.compile(r'^mas\s+"(.+?)",\s*id:\s*(\d+)')
# The whole tap line: name, optional remote, optional trusted option. A remote
# that holds a quote (such as an interpolated token) does not match.
_TAP_LINE = re.compile(r'tap "(?P<name>[^"]+)"(?:, "(?P<url>[^"]*)")?(?:, trusted: (?:true|\{[^{}]*\}))?')
_QUOTED = re.compile(r'"[^"]*"')
_LINK_OPTION = re.compile(r", link: (true|false)(?=,|$)")
# brew prints args right after the formula name.
_ARGS_OPTION = re.compile(r'brew "[^"]*", args: \[((?:"[^"]*"(?:, )?)*)\]')


def _extract_quoted(line: str) -> str:
    """Extract first quoted string from a Brewfile line."""
    return line.split('"')[1] if '"' in line else ""


@register("homebrew")
class HomebrewScanner(BaseScannerPlugin):
    @property
    def name(self) -> str:
        return "homebrew"

    def is_available(self) -> bool:
        return shutil.which("brew") is not None

    def scan(self) -> HomebrewState:
        state = self._parse_brewfile()
        formulae, casks = state.formulae, state.casks

        # Enrich with versions from brew list
        versions = self._get_versions()
        # brew list and the Caskroom use the short name.
        formulae = [f.model_copy(update={"version": versions.get(base_name(f.name), f.version)}) for f in formulae]

        # Enrich cask versions from Caskroom directory
        cask_versions = self._get_cask_versions()
        casks = [c.model_copy(update={"version": cask_versions.get(base_name(c.name), c.version)}) for c in casks]

        # Mark pinned formulae
        unreadable = list(state.unreadable)
        pinned_names = self._get_pinned()
        if pinned_names is None:
            unreadable.append("pins")
        elif pinned_names:
            formulae = [f.model_copy(update={"pinned": base_name(f.name) in pinned_names}) for f in formulae]

        services = self._get_services()
        if services is None:
            unreadable.append("services")
        prefix = self._get_prefix()

        if casks:
            checksums = self._get_cask_checksums()
            casks = [c.model_copy(update={"has_checksum": checksums.get(c.name)}) for c in casks]

        return state.model_copy(
            update={
                "formulae": formulae,
                "casks": casks,
                "services": services or [],
                "prefix": prefix,
                "unreadable": unreadable,
            }
        )

    def _parse_brewfile(self) -> HomebrewState:
        """Parse ``brew bundle dump`` into a state holding taps, tap_urls, formulae, casks and apps."""
        taps: list[str] = []
        tap_urls: dict[str, str | None] = {}
        formulae: list[BrewFormula] = []
        casks: list[BrewCask] = []
        mas_apps: list[MasApp] = []

        # tap_urls is always passed, even empty, so model_fields_set shows the scan captured it.
        result = run_command(["brew", "bundle", "dump", "--file=-"])
        if result is None:
            # run_command() already logged the specific cause (timeout or
            # executable disappeared mid-run) -- nothing more to add here.
            return HomebrewState(tap_urls=tap_urls)
        if result.returncode != 0:
            # run_command() already logged the exit code and stderr -- add
            # homebrew-specific framing only.
            logger.warning("Unable to enumerate Homebrew state via 'brew bundle dump'")
            return HomebrewState(tap_urls=tap_urls)

        for raw_line in result.stdout.splitlines():
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            self._parse_brewfile_line(stripped, taps, formulae, casks, mas_apps, tap_urls=tap_urls)
        taps_found = self._check_remotes_of_default_taps(taps, tap_urls)

        return HomebrewState(
            taps=taps,
            tap_urls=tap_urls,
            formulae=formulae,
            casks=casks,
            mas_apps=mas_apps,
            unreadable=[] if taps_found else ["taps"],
        )

    def _check_remotes_of_default_taps(self, taps: list[str], tap_urls: dict[str, str | None]) -> bool:
        """Record what a tap that dumps without a remote really is; False if brew did not say where the taps are.

        brew prints a remote only when one exists and differs from the default,
        so a local tap (brew tap-new, or one nix-homebrew placed) dumps like
        a default one. Each tap's directory comes from brew itself. An entry
        stays absent when the tap has a git remote (the default one); "" means
        the directory exists without one; None means it could not be checked.
        Only git config is read: the remote's value is never kept or logged.
        """
        named = [(tap, normalize_tap_name(tap)) for tap in taps]
        pending = [(tap, name) for tap, name in named if (name or tap) not in tap_urls and name not in SCAFFOLD_TAPS]
        valid = [name for _tap, name in pending if name is not None]
        directories = self._get_tap_directories(valid) if valid else []
        by_name = dict(zip(valid, directories, strict=True)) if directories else {}
        for tap, name in pending:
            directory = by_name.get(name) if name is not None else None
            remote = self._local_remote_state(directory) if directory is not None else None
            if remote is True:
                continue
            if remote is None:
                logger.warning("Tap %s could not be checked for a git remote and is not pinned", ascii(tap)[:100])
            tap_urls[name or tap] = None if remote is None else ""
        return bool(directories) or not valid

    @staticmethod
    def _local_remote_state(tap_dir: Path) -> bool | None:
        """Whether the tap directory has a git remote; None if that could not be checked."""
        if not tap_dir.is_dir():
            return None
        # --git-dir names the tap's own .git: without it git would search the
        # parent directories, and Homebrew's repository is itself a checkout.
        git_dir = tap_dir / ".git"
        if not git_dir.is_dir():
            return False
        result = run_command(
            ["git", "--git-dir", str(git_dir), "config", "--local", "--get", "remote.origin.url"],
            warn_on_nonzero=False,
        )
        if result is None or result.returncode not in (0, 1):
            return None
        # Exit 1 is a missing key.
        return result.returncode == 0 and bool(result.stdout.strip())

    @staticmethod
    def _get_tap_directories(names: list[str]) -> list[Path]:
        """Get each tap's directory from brew, in order; empty if the answer is not one line per tap."""
        result = run_command(["brew", "--repository", *names])
        if result is None or result.returncode != 0:
            return []
        lines = result.stdout.splitlines()
        if len(lines) != len(names) or not all(line.startswith("/") for line in lines):
            return []
        return [Path(line) for line in lines]

    @staticmethod
    def _record_tap_remote(line: str, tap_name: str, tap_urls: dict[str, str | None]) -> None:
        """Record a tap's remote: no entry for the default, a safe URL, or None when it is not stored."""
        match = _TAP_LINE.fullmatch(line)
        if match is not None and match["url"] is None:
            return
        url = match["url"] if match is not None else None
        if url is not None and is_safe_tap_url(url):
            stored: str | None = url
        else:
            stored = None
            # Name the tap only: the remote may hold credentials.
            logger.warning("Tap %s has a custom remote that is not stored", ascii(tap_name)[:100])
        tap_urls[normalize_tap_name(tap_name) or tap_name] = stored

    def _parse_brewfile_line(  # noqa: PLR0913
        self,
        line: str,
        taps: list[str],
        formulae: list[BrewFormula],
        casks: list[BrewCask],
        mas_apps: list[MasApp],
        *,
        tap_urls: dict[str, str | None],
    ) -> None:
        if line.startswith("tap "):
            tap_name = _extract_quoted(line)
            if tap_name:
                taps.append(tap_name)
                self._record_tap_remote(line, tap_name, tap_urls)
        elif line.startswith("brew "):
            formula_name = _extract_quoted(line)
            if formula_name:
                # Blank the quoted strings so an argument cannot pose as an option.
                link = _LINK_OPTION.search(_QUOTED.sub('""', line))
                args = _ARGS_OPTION.match(line)
                formulae.append(
                    BrewFormula(
                        name=formula_name,
                        link=link[1] == "true" if link else None,
                        args=[quoted[1:-1] for quoted in _QUOTED.findall(args[1])] if args else [],
                    )
                )
        elif line.startswith("cask "):
            cask_name = _extract_quoted(line)
            if cask_name:
                casks.append(BrewCask(name=cask_name))
        elif line.startswith("mas "):
            match = _MAS_PATTERN.match(line)
            if match:
                mas_apps.append(MasApp(name=match.group(1), app_id=int(match.group(2))))

    def _get_versions(self) -> dict[str, str]:
        """Parse brew list --versions output into name->version dict."""
        result = run_command(["brew", "list", "--versions"], warn_on_nonzero=False)
        if result is None:
            return {}
        # Parse stdout even on non-zero exit — brew may report errors about
        # broken cask references while still outputting valid version data.
        versions: dict[str, str] = {}
        for line in result.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 2 and not line.startswith("Error:"):
                versions[parts[0]] = parts[-1]
        return versions

    @staticmethod
    def _get_cask_versions() -> dict[str, str]:
        """Read cask versions from the Caskroom directory structure."""
        versions: dict[str, str] = {}
        for caskroom in [Path("/opt/homebrew/Caskroom"), Path("/usr/local/Caskroom")]:
            if not caskroom.is_dir():
                continue
            try:
                for cask_dir in caskroom.iterdir():
                    if not cask_dir.is_dir():
                        continue
                    # Each cask has version subdirectories; use the latest one
                    try:
                        version_dirs = sorted(
                            (d.name for d in cask_dir.iterdir() if d.is_dir() and d.name != ".metadata"),
                        )
                        if version_dirs:
                            versions[cask_dir.name] = version_dirs[-1]
                    except PermissionError:
                        pass
            except PermissionError:
                pass
        return versions

    @staticmethod
    def _get_cask_checksums() -> dict[str, bool]:
        """Map each installed cask's full token to whether it declares a checksum.

        Casks missing from the answer, and every cask when the call fails, are
        left out: their checksum state is unknown.
        """
        result = run_command(["brew", "info", "--cask", "--json=v2", "--installed"], timeout=120)
        try:
            data = json.loads(result.stdout) if result is not None and result.returncode == 0 else None
            entries = data["casks"] if isinstance(data, dict) else None
        except (json.JSONDecodeError, KeyError):
            entries = None
        if not isinstance(entries, list):
            logger.warning("Unable to read cask checksums via 'brew info'; checksum state is unknown")
            return {}

        checksums: dict[str, bool] = {}
        for entry in entries:
            if not isinstance(entry, dict) or not isinstance(entry.get("full_token"), str):
                continue
            sha256 = entry.get("sha256")
            if isinstance(sha256, str) and sha256:
                checksums[entry["full_token"]] = sha256 != "no_check"
        return checksums

    def _get_pinned(self) -> set[str] | None:
        """Get the set of pinned formula names; None if brew could not say."""
        result = run_command(["brew", "list", "--pinned"])
        if result is None or result.returncode != 0:
            return None
        return {line.strip() for line in result.stdout.splitlines() if line.strip()}

    def _get_services(self) -> list[BrewService] | None:
        """Parse brew services list via JSON output; None if brew could not say.

        With no services brew prints ``[]``, so anything that is not a JSON list is a failure.
        """
        result = run_command(["brew", "services", "list", "--json"])
        if result is None or result.returncode != 0:
            return None

        try:
            data = json.loads(result.stdout)
        except ValueError:
            return None
        if not isinstance(data, list):
            return None

        services: list[BrewService] = []
        for entry in data:
            if not isinstance(entry, dict):
                continue
            name = entry.get("name")
            status = entry.get("status")
            if not name or not status:
                continue
            user = entry.get("user") or None
            file_path = entry.get("file") or None
            plist_path = Path(file_path) if file_path else None
            services.append(BrewService(name=name, status=status, user=user, plist_path=plist_path))
        return services

    def _get_prefix(self) -> str | None:
        """Get Homebrew prefix path."""
        result = run_command(["brew", "--prefix"])
        if result is None or result.returncode != 0:
            return None
        prefix = result.stdout.strip()
        return prefix or None
