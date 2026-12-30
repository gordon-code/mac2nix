"""generate_all() orchestrator -- fans out to each domain generator, then
regenerates a host's configuration.nix generated-imports section from
actual on-disk file existence.

Each domain is one sibling `if` block plus one `(domain, filename, import_line)`
triple in `_GENERATED_IMPORT_FILES`.
"""

from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mac2nix.generators._flake_blocks import (
    META_FILENAME,
    STATE_FILENAME,
    TAPS_META_KEY,
    has_taps_markers,
    inner_span,
    rebuild_taps_block,
    refuse_symlinks,
    replace_file,
    write_atomic,
)
from mac2nix.generators.homebrew import HomebrewGeneratorOutput, generate_homebrew, is_valid_package_name
from mac2nix.generators.preferences import WallpaperAsset, generate_preferences
from mac2nix.generators.shell import GenerateShellResult, generate_shell, unsupported_shell_reason
from mac2nix.models.application import HomebrewState
from mac2nix.models.system_state import SystemState

logger = logging.getLogger(__name__)


class Mac2NixError(Exception):
    """Base for every mac2nix-raised, user-facing error across scaffold.py and generate_all()."""


class GenerateError(Mac2NixError):
    """Raised for generate_all() failures -- an unregistered host, etc."""


@dataclass(frozen=True, slots=True)
class GenerateResult:
    """The outcome of one `generate_all()` call.

    `unrecognized` is always empty for a CLI-originated call (the CLI's own
    `_ALLOWED_DOMAINS` membership check rejects those first) -- it exists
    for callers that invoke `generate_all()` directly, bypassing the CLI.
    `homebrew_audit_manifest` is `None` unless the homebrew domain ran; then
    `homebrew_taps` holds the taps it pinned (name to flake reference) and
    `homebrew_report` the path of the report file holding the manifest,
    `homebrew_kept_taps` the pinned taps whose reference came from an earlier run, and
    `homebrew_lost_taps` the taps (name to the reference this host had recorded) that
    are no longer pinned because their remote was refused or could not be read.
    `shell` carries the shell generator's counts when it ran.
    """

    ran: set[str]
    skipped: dict[str, str]
    unrecognized: frozenset[str]
    homebrew_audit_manifest: list[dict[str, Any]] | None
    shell: GenerateShellResult | None = None
    homebrew_taps: dict[str, str] = field(default_factory=dict)
    homebrew_report: Path | None = None
    homebrew_kept_taps: frozenset[str] = frozenset()
    homebrew_lost_taps: dict[str, str] = field(default_factory=dict)


# Where messages send the user for the switch steps.
RUNBOOK = (
    "docs/runbooks/homebrew-switch.md in the mac2nix repository "
    "(https://github.com/gordon-code/mac2nix/blob/main/docs/runbooks/homebrew-switch.md)"
)
_HOMEBREW_REPORT_FILENAME = "homebrew-migration-report.json"
# The sidecar key listing the formulae moved to nixpkgs, so a later scan that no
# longer contains them (they were uninstalled from Homebrew) does not drop them.
MIGRATED_META_KEY = "homebrew_migrated"
_EMPTY_SCAN = "no Homebrew packages were found in the scan"
_HOMEBREW_FILES = ("homebrew-packages.nix", "packages.nix")

# (domain, filename, import_line) triples -- `domain` is this module's single
# source of truth for "which domains actually run" (drives both the
# unrecognized-domain check and the on-disk import regeneration below).
_GENERATED_IMPORT_FILES: list[tuple[str, str, str]] = [
    ("preferences", "preferences.nix", "./preferences.nix"),
    ("shell", "shell.nix", "./shell.nix"),
    ("homebrew", "homebrew-packages.nix", "./homebrew-packages.nix"),
]


def _refuse_symlinks(*paths: Path) -> None:
    try:
        refuse_symlinks(*paths)
    except ValueError as exc:
        raise GenerateError(str(exc)) from exc


def _write_generated(path: Path, data: str | bytes) -> None:
    """Replace the generated file *path*; raises GenerateError if it is a symlink."""
    try:
        replace_file(path, data.encode() if isinstance(data, str) else data)
    except ValueError as exc:
        raise GenerateError(str(exc)) from exc


def _write_meta(path: Path, text: str) -> None:
    """Replace the host sidecar *path* atomically; raises GenerateError if it is a symlink."""
    try:
        write_atomic(path, text)
    except ValueError as exc:
        raise GenerateError(str(exc)) from exc


def _read_host_meta(host_dir: Path) -> dict[str, Any]:
    return json.loads((host_dir / META_FILENAME).read_text())


def _warn_if_host_imports_hand_edited(host_dir: Path, current_inner: str) -> None:
    try:
        stored_hash = _read_host_meta(host_dir).get("generate_imports_hash")
    except (OSError, json.JSONDecodeError):
        return
    if stored_hash is None:
        return

    if hashlib.sha256(current_inner.encode()).hexdigest() != stored_hash:
        logger.warning(
            "%s's MAC2NIX:GENERATE block doesn't match what generate last wrote there "
            "(likely a hand-edit, or corrupted/manually-deleted host metadata) -- "
            "this regeneration will overwrite it.",
            host_dir / "configuration.nix",
        )


def _store_host_imports_hash(host_dir: Path, inner: str) -> None:
    try:
        meta = _read_host_meta(host_dir)
    except (OSError, json.JSONDecodeError):
        return
    meta["generate_imports_hash"] = hashlib.sha256(inner.encode()).hexdigest()
    _write_meta(host_dir / META_FILENAME, json.dumps(meta, indent=2))


def _write_wallpaper_asset(host_dir: Path, asset: WallpaperAsset) -> None:
    """Write a bundled wallpaper asset under `host_dir/assets/`.

    Mirrors `_warn_if_host_imports_hand_edited`/`_store_host_imports_hash`'s
    hash-tracking pattern: warns if the on-disk file was hand-edited since
    mac2nix last wrote it, and skips a gratuitous rewrite when the content
    hasn't actually changed. Orphaned assets left behind by a wallpaper
    change/removal are an accepted non-goal, consistent with this module's
    existing never-deletes-stale-files behavior for `.nix` outputs.
    """
    dest = host_dir / "assets" / asset.filename
    _refuse_symlinks(dest.parent, dest)

    try:
        meta: dict[str, Any] | None = _read_host_meta(host_dir)
    except (OSError, json.JSONDecodeError):
        meta = None

    if dest.is_file():
        on_disk = dest.read_bytes()
        if meta is not None and meta.get("wallpaper_asset_filename") == asset.filename:
            stored_hash = meta.get("wallpaper_asset_hash")
            if stored_hash is not None and hashlib.sha256(on_disk).hexdigest() != stored_hash:
                logger.warning(
                    "%s doesn't match what generate last wrote there (likely a hand-edit) -- "
                    "this regeneration will overwrite it.",
                    dest,
                )
        if on_disk == asset.data:
            return

    dest.parent.mkdir(parents=True, exist_ok=True)
    _write_generated(dest, asset.data)

    if meta is not None:
        meta["wallpaper_asset_filename"] = asset.filename
        meta["wallpaper_asset_hash"] = hashlib.sha256(asset.data).hexdigest()
        _write_meta(host_dir / META_FILENAME, json.dumps(meta, indent=2))


def _regenerate_host_imports(output_dir: Path, hostname: str) -> None:
    """Fully regenerate configuration.nix's sentinel-bounded imports line from
    actual on-disk file existence for this host -- not which domains ran in
    this specific `generate_all()` invocation. This is what makes `generate`
    safely repeatable with a narrower `--domains` subset: an already-present,
    untouched file is never dropped from the imports list.

    Raises :exc:`GenerateError` if configuration.nix is missing or is not a
    regular file, or if its sentinel markers are missing, repeated or out of
    order; configuration.nix is then unchanged.
    """
    host_dir = output_dir / "hosts" / "darwin" / hostname
    config_path = host_dir / "configuration.nix"
    if not config_path.is_file():
        msg = (
            f"{config_path} is missing or is not a regular file -- the host directory is "
            "registered but its configuration.nix isn't usable; restore it (see "
            "templates/scaffold/hosts/darwin/configuration.nix) before running generate again"
        )
        raise GenerateError(msg)
    content = config_path.read_text()

    try:
        inner_start, inner_end = inner_span(content, "GENERATE", config_path.name)
    except ValueError as exc:
        msg = (
            f"cannot use the sentinel markers in {config_path}: {exc} -- restore them "
            "(see templates/scaffold/hosts/darwin/configuration.nix) before running generate again"
        )
        raise GenerateError(msg) from exc
    old_inner = content[inner_start:inner_end]

    present_imports = [
        import_line for _domain, filename, import_line in _GENERATED_IMPORT_FILES if (host_dir / filename).exists()
    ]
    new_inner = f"  imports = [ {' '.join(present_imports)} ];\n  " if present_imports else "  "

    _warn_if_host_imports_hand_edited(host_dir, old_inner)

    _write_generated(config_path, content[:inner_start] + new_inner + content[inner_end:])
    _store_host_imports_hash(host_dir, new_inner)


def _homebrew_skip_reason(homebrew: HomebrewState, output_dir: Path) -> str | None:
    """Why the homebrew domain cannot run on a scanned *homebrew*, or None if it can.

    A skipped domain writes nothing, so a formula moved earlier stays in packages.nix.
    """
    if "tap_urls" not in homebrew.model_fields_set:
        return "this scan predates Homebrew tap capture; run `mac2nix scan` again"
    if not (homebrew.formulae or homebrew.casks or homebrew.mas_apps):
        return _EMPTY_SCAN
    if homebrew.unreadable:
        # Without them a running service or a pin would look like none, and its formula would move.
        return f"the scan could not read Homebrew's {' and '.join(homebrew.unreadable)}; scan again"
    try:
        flake = (output_dir / "flake.nix").read_text()
    except OSError:
        flake = ""
    if not has_taps_markers(flake):
        return (
            "flake.nix has no MAC2NIX:TAPS block, so this framework predates Homebrew support; "
            f"see 'Updating a flake from an older mac2nix' in {RUNBOOK}"
        )
    return None


def _generate_homebrew(
    homebrew: HomebrewState | None, output_dir: Path, host_dir: Path, ran: set[str], skipped: dict[str, str]
) -> HomebrewGeneratorOutput | None:
    """Run the homebrew domain, recording it in *ran* or *skipped*; return its output if it ran."""
    if homebrew is None:
        reason = "not scanned"
    elif (reason := _homebrew_skip_reason(homebrew, output_dir)) is None:
        output = _write_homebrew(homebrew, output_dir, host_dir)
        ran.add("homebrew")
        return output
    # user.nix imports packages.nix whenever it exists, so a left-over one still applies.
    left_over = [name for name in _HOMEBREW_FILES if (host_dir / name).exists()]
    empty_scan = reason == _EMPTY_SCAN
    if left_over:
        reason += f"; the earlier {' and '.join(left_over)} {'is' if len(left_over) == 1 else 'are'} still imported"
    if empty_scan and "packages.nix" in left_over:
        # A scan with nothing in it is also what a failed dump looks like, so it never edits packages.nix.
        reason += (
            "; to drop a tool that moved to nixpkgs, edit packages.nix by hand "
            f"and delete its name from {MIGRATED_META_KEY} in {META_FILENAME}"
        )
    skipped["homebrew"] = reason
    return None


def _read_recorded(meta: dict[str, Any], meta_path: Path) -> tuple[dict[str, str], list[str]]:
    """The tap refs and the moved formulae this host's sidecar records.

    Raises GenerateError for a recorded formula list that is not a list of valid
    names. A recorded tap ref is not checked here: an invalid one is simply not used.
    """
    taps = meta.get(TAPS_META_KEY)
    refs = {tap: ref for tap, ref in taps.items() if isinstance(ref, str)} if isinstance(taps, dict) else {}
    moved = meta.get(MIGRATED_META_KEY, [])
    if not isinstance(moved, list) or not all(isinstance(name, str) and is_valid_package_name(name) for name in moved):
        msg = f"{meta_path}: {MIGRATED_META_KEY} is not a list of formula names"
        raise GenerateError(msg)
    return refs, moved


def _write_homebrew(homebrew: HomebrewState, output_dir: Path, host_dir: Path) -> HomebrewGeneratorOutput:
    """Render the homebrew files, pin the taps, then write the host's files and the report.

    Rendering, the sidecar and the taps block come first, because they can fail on
    bad input; no host file is written until they have worked. If the block cannot
    be rebuilt the sidecar text is restored, so the sidecar never lists taps that
    flake.nix lacks. flake.nix is written before its state file: if only the state
    file fails, flake.nix keeps the new taps while the sidecar is restored, and the
    next run rebuilds the block from the sidecars.
    """
    packages_path, moved_path = (host_dir / name for name in _HOMEBREW_FILES)
    report_path = host_dir / _HOMEBREW_REPORT_FILENAME
    _refuse_symlinks(packages_path, moved_path, report_path, output_dir / "flake.nix", output_dir / STATE_FILENAME)

    meta_path = host_dir / META_FILENAME
    msg = f"cannot read {meta_path}"
    try:
        before = meta_path.read_text()
        meta = json.loads(before)
    except (OSError, ValueError):
        raise GenerateError(msg) from None
    if not isinstance(meta, dict):
        raise GenerateError(msg)

    known_refs, moved_earlier = _read_recorded(meta, meta_path)
    output = generate_homebrew(homebrew, known_refs, moved_earlier)

    meta[TAPS_META_KEY] = output.taps
    meta[MIGRATED_META_KEY] = output.migrated_formulae
    _write_meta(meta_path, json.dumps(meta, indent=2))
    try:
        rebuild_taps_block(output_dir)
    except Exception as exc:
        _write_meta(meta_path, before)
        if isinstance(exc, ValueError):
            raise GenerateError(str(exc)) from exc
        raise

    _write_generated(packages_path, output.darwin_module)
    _write_generated(moved_path, output.home_manager_packages)
    _write_generated(report_path, json.dumps(output.audit_manifest, indent=2) + "\n")
    return output


def generate_all(system_state: SystemState, output_dir: Path, hostname: str, domains: set[str]) -> GenerateResult:
    """Fill in *hostname*'s already-`add-host`-registered directory from *system_state*.

    Raises :exc:`GenerateError` if *hostname* isn't registered -- `generate`
    only populates an existing host, it never registers one itself. Any
    other exception raised by a domain generator (e.g. a Jinja2 template
    error, an `OSError` writing the output file) propagates uncaught --
    turning it into a clean, user-facing error is the CLI's job, not this
    function's. A failure partway through leaves whichever domains already
    wrote their files on disk as-is: `generate` is safely re-runnable, so a
    subsequent successful call regenerates every requested-and-available
    domain's output again. The homebrew domain is the exception: it checks and
    writes its taps (this host's sidecar and flake.nix's TAPS block) before any
    of its files, and puts the sidecar back if flake.nix cannot take them.
    It raises :exc:`GenerateError` for an unreadable sidecar or a bad pin, or if
    another host's sidecar is missing while that host may still use a tap; the
    taps block can change what every host in the flake resolves.

    A path to be written that is a symlink is a :exc:`GenerateError` too: its
    target is never changed.

    Not safe for concurrent invocations against the same *hostname* --
    its read-modify-write cycle on configuration.nix/.mac2nix-meta.json
    assumes single-operator, sequential use, matching `add_host()`'s own
    documented limitation on flake.nix/.sops.yaml.
    """
    host_dir = output_dir / "hosts" / "darwin" / hostname
    if not host_dir.exists():
        msg = f"host {hostname!r} is not registered under {output_dir} — run `mac2nix add-host` first"
        raise GenerateError(msg)
    _refuse_symlinks(
        output_dir / "hosts", host_dir.parent, host_dir, host_dir / "configuration.nix", host_dir / META_FILENAME
    )

    ran: set[str] = set()
    skipped: dict[str, str] = {}

    if "preferences" in domains:
        if system_state.preferences is not None and system_state.system is not None:
            generated = generate_preferences(system_state)
            _write_generated(host_dir / "preferences.nix", generated.rendered)
            if generated.asset is not None:
                _write_wallpaper_asset(host_dir, generated.asset)
            ran.add("preferences")
        else:
            skipped["preferences"] = "not scanned"

    shell_result: GenerateShellResult | None = None
    if "shell" in domains:
        shell = system_state.shell
        if shell is None:
            skipped["shell"] = "not scanned"
        elif shell.shell_type != "fish":
            skipped["shell"] = unsupported_shell_reason(shell.shell_type)
        elif "config_source" not in shell.model_fields_set:
            skipped["shell"] = "this scan predates fish source capture; run `mac2nix scan` again"
        elif not (
            shell.rc_files
            or shell.config_source
            or shell.functions
            or shell.function_bodies
            or shell.functions_unreadable
            or shell.conf_d_files
            or any(framework.name != "starship" for framework in shell.frameworks)  # works with any shell
        ):
            skipped["shell"] = "no fish configuration was found in the scan"
        else:
            shell_result = generate_shell(shell)
            _write_generated(host_dir / "shell.nix", shell_result.rendered)
            ran.add("shell")
        if "shell" in skipped and (host_dir / "shell.nix").exists():
            skipped["shell"] += "; the shell.nix from an earlier run is still imported"

    homebrew_result = (
        _generate_homebrew(system_state.homebrew, output_dir, host_dir, ran, skipped) if "homebrew" in domains else None
    )

    known_domains = {domain for domain, _filename, _import_line in _GENERATED_IMPORT_FILES}
    unrecognized = domains - known_domains

    _regenerate_host_imports(output_dir, hostname)

    return GenerateResult(
        ran=ran,
        skipped=skipped,
        unrecognized=frozenset(unrecognized),
        homebrew_audit_manifest=homebrew_result.audit_manifest if homebrew_result else None,
        shell=shell_result,
        homebrew_taps=homebrew_result.taps if homebrew_result else {},
        homebrew_report=host_dir / _HOMEBREW_REPORT_FILENAME if homebrew_result else None,
        homebrew_kept_taps=homebrew_result.kept_taps if homebrew_result else frozenset(),
        homebrew_lost_taps=homebrew_result.lost_taps if homebrew_result else {},
    )
