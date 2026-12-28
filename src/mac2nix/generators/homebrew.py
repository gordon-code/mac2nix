"""Homebrew generator: splits a scanned Homebrew installation into nixpkgs packages and Homebrew entries.

Formulae with a verified nixpkgs equivalent move to `home.packages`; everything else
stays in `homebrew.brews`, `homebrew.casks` and `homebrew.masApps`. Each tap is pinned
as a flake input. Scanned names reach a Brewfile that nix-darwin builds without
escaping and `brew` evaluates as Ruby, so a name that does not match the allowlist is
left out instead of escaped. Every decision is recorded in the audit manifest.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from typing import Any

from mac2nix._brew_taps import (
    SCAFFOLD_TAPS,
    base_name,
    is_valid_flake_ref,
    normalize_tap_name,
    tap_flake_ref,
    tap_input_name,
)
from mac2nix.generators._nix_render import render_template
from mac2nix.mappings.classifier import ClassificationResult, ClassificationTier, classify_brew_formula
from mac2nix.models.application import BrewFormula, HomebrewState

_PART = r"[A-Za-z0-9][A-Za-z0-9._+@-]*"
# `name` or `user/tap/name`. fullmatch: `$` would accept a trailing newline.
_PACKAGE_NAME = re.compile(rf"(?:{_PART}/{_PART}/)?{_PART}")
_BUILD_OPTION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+=@-]*")

_TRUSTED_CONFIDENCE = frozenset({"OVERRIDE", "VERSIONED_PATTERN"})
_INACTIVE_SERVICE_STATUSES = frozenset({"none", "stopped"})
_MAX_APP_ID = 2**63 - 1  # the largest integer Nix holds
_MAX_SHOWN = 100

_NO_CHECKSUM_COMMENT = "the cask declares no checksum, so its download is not verified"
_UNKNOWN_CHECKSUM_COMMENT = "the scan could not tell whether this cask has a checksum; without one, a new install fails"


@dataclass(frozen=True, slots=True)
class HomebrewGeneratorOutput:
    """The two rendered files, the audit manifest and the pinned taps.

    Every manifest entry has the keys `kind` (formula, cask, tap or mas_app), `name`,
    `resolved_attr`, `confidence`, `migrated`, `carried`, `exclude_reason`, `note` and
    `moved_earlier`. All formulae are listed; casks, taps and App Store apps only when
    they are left out (`carried` False). `moved_earlier` is True for a formula that an
    earlier run moved to nixpkgs and the scan no longer contains: it is kept
    (`migrated`) while it still qualifies, otherwise listed with `migrated` False,
    `carried` False and the reason it no longer qualifies.
    `taps` maps each pinned tap name to its flake reference; `kept_taps` names those
    whose reference came from an earlier run. `lost_taps` maps each scanned tap that is
    not pinned although the host had recorded a valid reference for it to that reference.
    `migrated_formulae` lists the sorted names of every formula in `home.packages`, to
    be recorded for the next run.
    """

    darwin_module: str
    home_manager_packages: str
    audit_manifest: list[dict[str, Any]]
    taps: dict[str, str]
    migrated_formulae: list[str] = field(default_factory=list)
    kept_taps: frozenset[str] = frozenset()
    lost_taps: dict[str, str] = field(default_factory=dict)


def _entry(  # noqa: PLR0913
    kind: str,
    name: str,
    *,
    carried: bool,
    migrated: bool = False,
    reason: str | None = None,
    attr: str | None = None,
    confidence: str | None = None,
    note: str | None = None,
    moved_earlier: bool = False,
) -> dict[str, Any]:
    return {
        "kind": kind,
        "name": name,
        "resolved_attr": attr,
        "confidence": confidence,
        "migrated": migrated,
        "carried": carried,
        "exclude_reason": reason,
        "note": note,
        "moved_earlier": moved_earlier,
    }


def is_valid_package_name(name: str) -> bool:
    """Whether *name* is a formula or cask name that may reach a Brewfile."""
    return _PACKAGE_NAME.fullmatch(name) is not None


def _shown(name: str) -> str:
    """*name*, which failed an allowlist, as it appears in comments and the report: through ascii(), cut short."""
    return ascii(name)[:_MAX_SHOWN]


def _remotes(tap_urls: Mapping[str, str | None]) -> dict[str, str | None]:
    """*tap_urls* under normalized tap names; a name given two different values gets None (not pinned)."""
    remotes: dict[str, str | None] = {}
    for key, url in tap_urls.items():
        name = normalize_tap_name(key)
        if name is not None:
            remotes[name] = url if remotes.get(name, url) == url else None
    return remotes


def _tap_ref(tap: str, remotes: Mapping[str, str | None], known_refs: Mapping[str, str]) -> tuple[str | None, bool]:
    """The ref that pins *tap* and whether it was kept from an earlier run.

    A tap without a git remote (nix-homebrew's own copy, for one) keeps the ref this
    host already pins, if that ref is valid. A tap whose custom remote was refused
    (None) is never pinned, and a usable URL or no entry resolves from the scan alone.
    """
    if tap not in remotes:
        return tap_flake_ref(tap, None), False
    url = remotes[tap]
    if url == "":
        known = known_refs.get(tap)
        return (known, True) if known is not None and is_valid_flake_ref(tap, known) else (None, False)
    return (None if url is None else tap_flake_ref(tap, url)), False


def _pin_taps(
    state: HomebrewState, known_refs: Mapping[str, str]
) -> tuple[dict[str, str], list[str], frozenset[str], dict[str, str]]:
    """The pinned taps (name to flake reference), the names of those that cannot be pinned, the taps whose ref
    was kept from an earlier run, and the unpinned taps that had a valid recorded ref (name to that ref)."""
    remotes = _remotes(state.tap_urls)
    pinned: dict[str, str] = {}
    unpinned: list[str] = []
    kept: set[str] = set()
    lost: dict[str, str] = {}
    for scanned in state.taps:
        tap = normalize_tap_name(scanned)
        if tap in SCAFFOLD_TAPS:
            continue
        if tap is None:
            unpinned.append(_shown(scanned))
            continue
        ref, from_earlier = _tap_ref(tap, remotes, known_refs)
        if ref is None:
            unpinned.append(tap)
            recorded = known_refs.get(tap)
            if recorded is not None and is_valid_flake_ref(tap, recorded):
                lost[tap] = recorded
        else:
            pinned[tap] = ref
            if from_earlier:
                kept.add(tap)
    return pinned, unpinned, frozenset(kept), lost


def _tap_available(name: str, pinned: Mapping[str, str]) -> bool:
    """Whether the tap a package comes from is provided: the scaffold's, a pinned one, or none (a core name)."""
    parts = name.split("/")
    if len(parts) != 3:
        return True
    tap = normalize_tap_name("/".join(parts[:2]))
    return tap is not None and (tap in SCAFFOLD_TAPS or tap in pinned)


def _migrates(result: ClassificationResult) -> bool:
    metadata = result.metadata or {}
    return (
        result.tier == ClassificationTier.NATIVE
        and metadata.get("confidence") in _TRUSTED_CONFIDENCE
        and not metadata.get("exclude_auto_migrate")
    )


def _stay_reason(result: ClassificationResult) -> str:
    metadata = result.metadata or {}
    if metadata.get("unnecessary_in_nix"):
        return "version_manager"
    if result.tier != ClassificationTier.NATIVE:
        return "no_nixpkgs_equivalent"
    return metadata.get("exclude_reason") or "identity_guess"


_Classified = list[tuple[BrewFormula, ClassificationResult]]


def _attr(result: ClassificationResult) -> str:
    return (result.metadata or {})["nixpkgs_attr"]


def _multiple_version_attrs(scanned: _Classified, earlier: _Classified) -> set[str]:
    """Attributes of scanned formulae that would migrate but share a family (python, jdk, ...) with another version.

    The family is the attribute without trailing digits and underscores. Two versions
    of one runtime provide the same commands, which conflict in one profile. A version
    that stays in Homebrew counts too: its commands come first in PATH and would hide
    those of the one that moves. A formula moved earlier stays where it is, so only the
    scanned ones are returned.
    """
    families: dict[str, set[str]] = {}
    for _formula, result in [*scanned, *earlier]:
        attr = (result.metadata or {}).get("nixpkgs_attr")
        if attr is not None:
            families.setdefault(attr.rstrip("0123456789_"), set()).add(attr)
    return {
        _attr(result)
        for _formula, result in scanned
        if _migrates(result) and len(families[_attr(result).rstrip("0123456789_")]) > 1
    }


def _classify_earlier(moved_earlier: Collection[str], state: HomebrewState) -> tuple[_Classified, list[dict[str, Any]]]:
    """The formulae an earlier run moved that the scan lacks, classified like scanned ones.

    Returns those that still qualify, and a manifest entry for each that no longer
    does (nothing is installed for it any more, so it is not carried). The attribute
    always comes from the classification, never from the sidecar.
    """
    scanned = {formula.name for formula in state.formulae}
    kept: _Classified = []
    dropped: list[dict[str, Any]] = []
    for name in sorted(set(moved_earlier) - scanned):
        formula = BrewFormula(name=name)
        result = classify_brew_formula(formula, state)
        if _migrates(result):
            kept.append((formula, result))
            continue
        metadata = result.metadata or {}
        dropped.append(
            _entry(
                "formula",
                name,
                carried=False,
                reason=_stay_reason(result),
                attr=result.nix_path,
                confidence=metadata.get("confidence"),
                note=metadata.get("note"),
                moved_earlier=True,
            )
        )
    return kept, dropped


def _brew_value(formula: BrewFormula, restarting: set[str]) -> str | dict[str, Any]:
    attrs: dict[str, Any] = {}
    if formula.args:
        attrs["args"] = formula.args
    if formula.link is not None:
        attrs["link"] = formula.link
    if base_name(formula.name) in restarting:
        attrs["restart_service"] = "changed"
    return {"name": formula.name, **attrs} if attrs else formula.name


def _split_formulae(
    state: HomebrewState, pinned: Mapping[str, str], moved_earlier: Collection[str]
) -> tuple[list[str | dict[str, Any]], set[str], list[dict[str, Any]]]:
    """Brew entries to render, nixpkgs paths for `home.packages`, and one manifest entry per formula."""
    # Unlinked after its move, so the nixpkgs copy is the one on PATH: being unlinked, or another version, is
    # no reason to take that copy away.
    replaced = {f.name for f in state.formulae if f.link is False and f.name in moved_earlier}
    manifest: list[dict[str, Any]] = []
    classified: _Classified = []
    for formula in sorted(state.formulae, key=lambda f: f.name):
        if is_valid_package_name(formula.name) and all(_BUILD_OPTION.fullmatch(arg) for arg in formula.args):
            judged = formula.model_copy(update={"link": None}) if formula.name in replaced else formula
            classified.append((formula, classify_brew_formula(judged, state)))
        else:
            manifest.append(_entry("formula", _shown(formula.name), carried=False, reason="invalid_name"))

    earlier, dropped = _classify_earlier(moved_earlier, state)
    manifest += dropped
    conflicting = _multiple_version_attrs(classified, earlier)
    # A service that brew has registered is restarted when its formula is installed or upgraded.
    restarting = {base_name(s.name) for s in state.services if s.status not in _INACTIVE_SERVICE_STATUSES}
    brews: list[str | dict[str, Any]] = []
    packages: set[str] = set()
    for formula, result, is_earlier in [(f, r, False) for f, r in classified] + [(f, r, True) for f, r in earlier]:
        metadata = result.metadata or {}
        decision = {
            "attr": result.nix_path,
            "confidence": metadata.get("confidence"),
            "note": metadata.get("note"),
            "moved_earlier": is_earlier,
        }
        if _migrates(result) and (is_earlier or formula.name in replaced or _attr(result) not in conflicting):
            packages.add(str(result.nix_path))
            manifest.append(_entry("formula", formula.name, carried=True, migrated=True, **decision))
            continue
        if _tap_available(formula.name, pinned):
            brews.append(_brew_value(formula, restarting))
            reason = "multiple_versions" if _migrates(result) else _stay_reason(result)
            manifest.append(_entry("formula", formula.name, carried=True, reason=reason, **decision))
        else:
            manifest.append(_entry("formula", formula.name, carried=False, reason="tap_not_pinnable", **decision))
    manifest.sort(key=lambda entry: entry["name"])
    return brews, packages, manifest


def _split_casks(state: HomebrewState, pinned: Mapping[str, str]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Cask entries to render, and a manifest entry for each cask that is left out."""
    casks: list[dict[str, Any]] = []
    left_out: list[dict[str, Any]] = []
    for cask in sorted(state.casks, key=lambda c: c.name):
        if not is_valid_package_name(cask.name):
            left_out.append(_entry("cask", _shown(cask.name), carried=False, reason="invalid_name"))
        elif not _tap_available(cask.name, pinned):
            left_out.append(_entry("cask", cask.name, carried=False, reason="tap_not_pinnable"))
        elif cask.has_checksum is False:
            # caskArgs.require_sha is on for every cask; this one would never install.
            value = {"name": cask.name, "args": {"require_sha": False}}
            casks.append({"value": value, "comment": _NO_CHECKSUM_COMMENT})
        else:
            comment = _UNKNOWN_CHECKSUM_COMMENT if cask.has_checksum is None else None
            casks.append({"value": cask.name, "comment": comment})
    return casks, left_out


def _clean_app_name(name: str) -> str:
    """Drop what could end the Brewfile string or start Ruby interpolation, and control characters."""
    return "".join(c for c in name if c.isprintable() and c not in '"\\#').strip()


def _split_mas_apps(state: HomebrewState) -> tuple[dict[str, int], list[dict[str, Any]]]:
    """App Store apps by cleaned, unique name, and a manifest entry for each one that is left out."""
    apps: dict[str, int] = {}
    left_out: list[dict[str, Any]] = []
    for app in sorted(state.mas_apps, key=lambda a: a.app_id):
        if not 1 <= app.app_id <= _MAX_APP_ID:
            left_out.append(_entry("mas_app", _shown(app.name), carried=False, reason="invalid_app_id"))
            continue
        name = _clean_app_name(app.name) or str(app.app_id)
        while name in apps:  # a duplicate key would not parse
            name = f"{name} ({app.app_id})"
        apps[name] = app.app_id
    return apps, left_out


def generate_homebrew(
    state: HomebrewState,
    known_refs: Mapping[str, str] | None = None,
    moved_earlier: Collection[str] = (),
) -> HomebrewGeneratorOutput:
    """Render `homebrew-packages.nix` and `packages.nix` from a scanned Homebrew installation.

    *known_refs* maps tap names to the flake references this host already pins, and
    *moved_earlier* names the formulae an earlier run moved to nixpkgs (valid package
    names). A formula moved earlier that the scan no longer contains, because it was
    uninstalled from Homebrew, stays in `home.packages` while it still qualifies. So
    does one that is still installed but unlinked.
    The scan is untrusted: only :func:`tap_flake_ref` decides what a tap is pinned to.
    """
    pinned, unpinned, kept_taps, lost_taps = _pin_taps(state, known_refs or {})
    brews, packages, manifest = _split_formulae(state, pinned, moved_earlier)
    casks, left_out_casks = _split_casks(state, pinned)
    apps, left_out_apps = _split_mas_apps(state)

    manifest += left_out_casks
    manifest += [_entry("tap", name, carried=False, reason="tap_not_pinnable") for name in unpinned]
    manifest += left_out_apps
    moved = sorted(entry["name"] for entry in manifest if entry["kind"] == "formula" and entry["migrated"])

    darwin_module = render_template(
        "homebrew-packages.nix.j2",
        {
            "tap_inputs": [
                {"key": "{}/homebrew-{}".format(*tap.split("/")), "input": tap_input_name(tap, ref)}
                for tap, ref in sorted(pinned.items())
            ],
            "unpinned_taps": unpinned,
            "brews": brews,
            "casks": casks,
            "mas_apps": sorted(apps.items()),
        },
    )
    home_manager_packages = render_template("packages.nix.j2", {"packages": sorted(packages)})
    return HomebrewGeneratorOutput(
        darwin_module=darwin_module,
        home_manager_packages=home_manager_packages,
        audit_manifest=manifest,
        taps=pinned,
        migrated_formulae=moved,
        kept_taps=kept_taps,
        lost_taps=lost_taps,
    )
