"""Four-tier classifier: routes scanned macOS settings to their nix-darwin destination.

Tier 1 (NATIVE) -> a typed nix-darwin option exists (system.defaults.* or a
non-defaults module option). Tier 2 (CUSTOM_PREFS) -> known domain/structure,
but no typed option; passed through generically (CustomUserPreferences,
CustomSystemPreferences, or a generic launchd.*.serviceConfig block). Tier 3
(ACTIVATION_SCRIPT) -> requires an imperative `defaults write`/similar at
activation time (binary data, root-level launchd daemons). Tier 4
(MANUAL_REPORT) -> no automated mapping; surfaced to the user, or (via
metadata.skipped) silently dropped as ephemeral noise.

This module is the integration point for all other mapping modules -- see
hack/PROJECT.md's "Mapping Layer Architecture" section for the tier
rationale and hack/swarm/roadmap-phase-1-mapping-layer-1784561690/ for the
architect plan and security design review this implementation follows.
"""

from __future__ import annotations

import copy
import re
from collections.abc import Callable
from dataclasses import dataclass
from enum import IntEnum
from pathlib import Path
from typing import Any

from mac2nix._brew_taps import base_name
from mac2nix.mappings import app_to_package
from mac2nix.mappings.app_config_registry import get_app_config
from mac2nix.mappings.app_to_hm import get_hm_module
from mac2nix.mappings.brew_to_nixpkgs import NixpkgsEquivalent, get_nixpkgs_equivalent, is_unnecessary_in_nix
from mac2nix.mappings.defaults_to_nix import get_nix_option
from mac2nix.mappings.dotfile_to_hm import get_hm_program
from mac2nix.mappings.ephemeral_filter import is_ephemeral
from mac2nix.mappings.non_defaults_to_nix import (
    ENVIRONMENT_MAP,
    NETWORKING_MAP,
    SECURITY_MAP,
    TIMEZONE_NIX_OPTION,
    get_font_nixpkgs,
    get_launchd_service,
    get_power_nix_option,
    get_shell_program,
    is_launchd_key_droppable,
)
from mac2nix.models.application import BrewFormula, BrewService, HomebrewState, InstalledApp
from mac2nix.models.files import DotfileEntry, FontEntry
from mac2nix.models.preferences import PreferencesDomain, PreferenceValue
from mac2nix.models.services import LaunchAgentEntry, LaunchAgentSource, ShellConfig
from mac2nix.scanners._fish import redact_fish_source
from mac2nix.scanners._utils import REDACTED, contains_sensitive_pattern, holds_secret


class ClassificationTier(IntEnum):
    NATIVE = 1
    CUSTOM_PREFS = 2
    ACTIVATION_SCRIPT = 3
    MANUAL_REPORT = 4


@dataclass(frozen=True, slots=True)
class ClassificationResult:
    """The routing decision for a single scanned setting.

    `destination` is a human-readable description of where the setting
    lands (a nix option path, "CustomUserPreferences", or a manual-report
    reason). `metadata` for Tier 3 entries must contain only structured
    data (domain/key/value_type/value) -- never a pre-built shell command
    string; escaping is a Phase 6 generator concern (SEC-2).
    """

    tier: ClassificationTier
    destination: str
    nix_path: str | None = None
    coercion: Callable[[Any], Any] | None = None
    metadata: dict[str, Any] | None = None


# sanitize_plist_values() (scanners/_utils.py) converts plist <data> blobs into
# this sentinel string before scanner output ever reaches this layer -- real
# `bytes` objects never appear here. Matching the sentinel is the only way to
# detect binary-origin values (SEC-3): isinstance(value, bytes) would be dead code.
_BINARY_SENTINEL_RE = re.compile(r"^<data:\d+ bytes>$")

# The Application Firewall's alf domain has no entry in DEFAULTS_TO_NIX (the
# module was removed from nix-darwin in June 2025); these are the only two
# alf plist keys with a confirmed, unambiguous SECURITY_MAP equivalent.
# Everything else in com.apple.alf (loggingenabled, exceptions, applications,
# ...) falls through to the generic Tier 2 CustomSystemPreferences path.
_ALF_DOMAIN = "com.apple.alf"
_ALF_KEY_ALIASES: dict[str, str] = {
    "globalstate": "firewall_enabled",
    "stealthenabled": "firewall_stealth_mode",
}


def _value_contains_sensitive_pattern(value: Any) -> bool:
    """Recursively check a (possibly nested) preference value for a sensitive pattern.

    PreferenceValue permits arbitrarily nested dict/list structures (e.g. a plist value
    that is itself a dict with a "refresh_token" key) -- a flat top-level check would miss
    those entirely.
    """
    if isinstance(value, str):
        return contains_sensitive_pattern(value)
    if isinstance(value, dict):
        return any(contains_sensitive_pattern(k) or _value_contains_sensitive_pattern(v) for k, v in value.items())
    if isinstance(value, list):
        return any(_value_contains_sensitive_pattern(item) for item in value)
    return False


def _redact_sensitive_dict_entries(entries: dict[str, str]) -> tuple[dict[str, str], bool]:
    """Redact dict entries (shell aliases, env vars) whose name or value looks like a secret.

    Credentials routinely appear inline in alias bodies and env var values
    (e.g. `alias awsprod='AWS_SECRET_ACCESS_KEY=... aws --profile prod'`), so
    both the key and the value must be checked -- not just the key name.
    """
    redacted_any = False
    result: dict[str, str] = {}
    for key, value in entries.items():
        if contains_sensitive_pattern(key) or contains_sensitive_pattern(value):
            result[key] = REDACTED
            redacted_any = True
        else:
            result[key] = value
    return result, redacted_any


def _redact_fish_entries(entries: dict[str, str]) -> tuple[dict[str, str], bool]:
    """Fish aliases/env vars: a sensitive name hides its value; otherwise only secret-shaped parts of it go."""
    result = {
        key: REDACTED if holds_secret(key, value) else redact_fish_source(value) for key, value in entries.items()
    }
    return result, result != entries


def _redact_sensitive_list_entries(entries: list[str]) -> tuple[list[str], bool]:
    """Redact list entries (dynamically-generated shell commands) that look like they embed a secret."""
    redacted_any = False
    result: list[str] = []
    for entry in entries:
        if contains_sensitive_pattern(entry):
            result.append(REDACTED)
            redacted_any = True
        else:
            result.append(entry)
    return result, redacted_any


def is_binary_sentinel(value: Any) -> bool:
    """Whether *value* stands in for binary plist data that the scan did not keep."""
    return isinstance(value, str) and bool(_BINARY_SENTINEL_RE.match(value))


def _preferences_tier2_destination(domain: PreferencesDomain) -> str:
    """Distinguish CustomUserPreferences vs CustomSystemPreferences by source_path.

    cfprefsd-only domains (source_path is None) default to CustomUserPreferences --
    most such domains reflect per-user cached settings with no system-wide plist.
    """
    if domain.source_path is not None and not domain.source_path.is_relative_to(Path.home()):
        return "CustomSystemPreferences"
    return "CustomUserPreferences"


def _classify_preference_precheck(
    domain: PreferencesDomain, key: str, value: PreferenceValue
) -> ClassificationResult | None:
    """SEC-1/SEC-3 gating checks plus ephemeral-noise filtering, run before any tier routing."""
    if contains_sensitive_pattern(key) or _value_contains_sensitive_pattern(value):
        # The key name itself is redacted in `destination` (not just `value`)
        # -- a secret is sometimes embedded in the key rather than the value
        # (e.g. a literal API key used as a dict key), and `destination` is
        # what generators surface into real, on-disk output.
        return ClassificationResult(
            tier=ClassificationTier.MANUAL_REPORT,
            destination=f"[sensitive] manual report: key '{REDACTED}' in domain '{domain.domain_name}' "
            "matches a sensitive pattern",
            metadata={
                "potentially_sensitive": True,
                "reason": "key or value matches a sensitive pattern",
                "domain": domain.domain_name,
                "key": key,
                "value": REDACTED,
            },
        )

    if is_binary_sentinel(value):
        return ClassificationResult(
            tier=ClassificationTier.ACTIVATION_SCRIPT,
            destination=f"activationScripts: defaults write for {domain.domain_name} {key} (binary data)",
            metadata={
                "command_type": "defaults_write",
                "domain": domain.domain_name,
                "key": key,
                "value_type": "data",
                "value": value,
            },
        )

    if is_ephemeral(key, value):
        # Phase 6 generators must check metadata.get("skipped") before surfacing
        # MANUAL_REPORT entries, so ephemeral values aren't shown in a manual-steps report.
        return ClassificationResult(
            tier=ClassificationTier.MANUAL_REPORT,
            destination="skipped: ephemeral UI/runtime state, not reproducible config",
            metadata={
                "skipped": True,
                "reason": "ephemeral value (UI state, timestamp, cache, or transient identifier)",
            },
        )

    return None


def classify_preference(domain: PreferencesDomain, key: str, value: PreferenceValue) -> ClassificationResult:
    """Classify a single scanned (domain, key, value) preference triple."""
    precheck = _classify_preference_precheck(domain, key, value)
    if precheck is not None:
        return precheck

    domain_name = domain.domain_name
    if domain_name == _ALF_DOMAIN:
        alias = _ALF_KEY_ALIASES.get(key)
        alf_nix_path = SECURITY_MAP.get(alias) if alias is not None else None
        if alf_nix_path is not None:
            return ClassificationResult(
                tier=ClassificationTier.NATIVE,
                destination=alf_nix_path,
                nix_path=alf_nix_path,
                metadata={"domain": domain_name, "key": key, "alf_alias": alias},
            )

    option = get_nix_option(domain_name, key)
    if option is not None:
        conditions = option.conditions or {}
        tier_override = conditions.get("tier_override")
        if tier_override is None:
            metadata: dict[str, Any] = {"nix_type": option.nix_type}
            if conditions:
                # Deep-copy: `conditions` is the same dict object stored in the
                # module-level DEFAULTS_TO_NIX table -- mutating this result's
                # metadata in place would otherwise corrupt every future lookup.
                metadata["conditions"] = copy.deepcopy(conditions)
            return ClassificationResult(
                tier=ClassificationTier.NATIVE,
                destination=option.nix_path,
                nix_path=option.nix_path,
                coercion=option.coercion,
                metadata=metadata,
            )
        return ClassificationResult(
            tier=ClassificationTier(tier_override),
            destination=_preferences_tier2_destination(domain),
            metadata={
                "native_nix_path_available": option.nix_path,
                "reason": "complex struct type not directly mappable to a typed nix-darwin option",
            },
        )

    return ClassificationResult(
        tier=ClassificationTier.CUSTOM_PREFS,
        destination=_preferences_tier2_destination(domain),
        metadata={"domain": domain_name, "key": key},
    )


def classify_launch_agent(entry: LaunchAgentEntry) -> ClassificationResult:
    """Classify a scanned LaunchAgent/LaunchDaemon/login item entry.

    Agents (user or system-scoped) route to Tier 2 generic serviceConfig
    passthrough, matching CustomUserPreferences' role for preferences: a
    known nix-darwin sink, but a whole-structure passthrough rather than a
    per-key typed mapping. Daemons run as root and route to Tier 3 --
    treated with the same activation-time caution as other privileged
    changes. Login items have no launchd-based nix-darwin equivalent at all.
    """
    service = get_launchd_service(entry.label)
    if service is not None:
        return ClassificationResult(
            tier=ClassificationTier.NATIVE,
            destination=service,
            nix_path=service,
            metadata={"label": entry.label},
        )

    if entry.source == LaunchAgentSource.LOGIN_ITEM:
        return ClassificationResult(
            tier=ClassificationTier.MANUAL_REPORT,
            destination=f"manual report: login item '{entry.label}' has no nix-darwin equivalent",
            metadata={"label": entry.label, "source": entry.source.value},
        )

    cleaned_plist = {k: copy.deepcopy(v) for k, v in entry.raw_plist.items() if not is_launchd_key_droppable(k)}
    if entry.source == LaunchAgentSource.DAEMON:
        tier = ClassificationTier.ACTIVATION_SCRIPT
        destination = f'launchd.daemons."{entry.label}".serviceConfig'
    else:
        tier = ClassificationTier.CUSTOM_PREFS
        namespace = "user.agents" if entry.source == LaunchAgentSource.USER else "agents"
        destination = f'launchd.{namespace}."{entry.label}".serviceConfig'

    return ClassificationResult(
        tier=tier,
        destination=destination,
        nix_path=destination,
        metadata={"label": entry.label, "source": entry.source.value, "raw_plist": cleaned_plist},
    )


def classify_app(app: InstalledApp) -> ClassificationResult:
    """Classify a scanned installed application by its installation channel."""
    classification = app_to_package.classify_app(app.name)
    if classification is None:
        return ClassificationResult(
            tier=ClassificationTier.MANUAL_REPORT,
            destination=f"manual report: unrecognized app '{app.name}', no package classification available",
            metadata={"app_name": app.name, "bundle_id": app.bundle_id},
        )

    if classification.source == "nixpkgs":
        return ClassificationResult(
            tier=ClassificationTier.NATIVE,
            destination="environment.systemPackages",
            nix_path=f"pkgs.{classification.package_name}",
            metadata={"source": "nixpkgs", "package_name": classification.package_name},
        )
    if classification.source == "cask":
        return ClassificationResult(
            tier=ClassificationTier.NATIVE,
            destination="homebrew.casks",
            nix_path="homebrew.casks",
            metadata={
                "source": "cask",
                "cask_name": classification.package_name,
                "nix_alternative": classification.nix_alternative,
            },
        )
    if classification.source == "appstore":
        return ClassificationResult(
            tier=ClassificationTier.NATIVE,
            destination="homebrew.masApps",
            nix_path="homebrew.masApps",
            metadata={
                "source": "appstore",
                "display_name": classification.package_name,
                "note": "app-id must be resolved from HomebrewState.mas_apps",
            },
        )
    return ClassificationResult(
        tier=ClassificationTier.MANUAL_REPORT,
        destination="pre-bundled with macOS, no installation action needed",
        metadata={"source": "system", "app_name": app.name},
    )


def classify_app_config(bundle_id: str) -> ClassificationResult:
    """Classify an app's Application Support (or equivalent) config location via app_config_registry.

    Registry entries flagged `scannable` route to Tier 2 as a candidate for
    further per-key analysis; entries flagged not scannable (opaque
    databases, encrypted vaults, LevelDB stores) and bundle IDs with no
    registry entry both route to Tier 4.
    """
    info = get_app_config(bundle_id)
    if info is None:
        return ClassificationResult(
            tier=ClassificationTier.MANUAL_REPORT,
            destination=f"manual report: unknown app config location for bundle id '{bundle_id}'",
            metadata={"bundle_id": bundle_id},
        )

    metadata: dict[str, Any] = {
        "bundle_id": bundle_id,
        "config_paths": list(info.config_paths),
        "file_type": info.file_type.value,
        "notes": info.notes,
    }
    if info.scannable:
        return ClassificationResult(
            tier=ClassificationTier.CUSTOM_PREFS,
            destination="CustomUserPreferences: further scan recommended",
            metadata=metadata,
        )

    return ClassificationResult(
        tier=ClassificationTier.MANUAL_REPORT,
        destination=f"manual report: app config for '{bundle_id}' not scannable (e.g. database)",
        metadata=metadata,
    )


def classify_dotfile(entry: DotfileEntry) -> ClassificationResult:
    """Classify a scanned dotfile by its home-manager program module, if any."""
    hm_program = get_hm_program(entry.path)
    if hm_program is not None:
        return ClassificationResult(
            tier=ClassificationTier.NATIVE,
            destination=hm_program,
            nix_path=hm_program,
            metadata={"managed_by": entry.managed_by.value, "sensitive": entry.sensitive},
        )
    return ClassificationResult(
        tier=ClassificationTier.MANUAL_REPORT,
        destination=f"manual report: no home-manager program module found for dotfile '{entry.path}'",
        metadata={"managed_by": entry.managed_by.value, "sensitive": entry.sensitive},
    )


_LAUNCHD_PLIST_DIRS = frozenset({"LaunchAgents", "LaunchDaemons"})


def _service_is_active(service: BrewService) -> bool:
    """Whether launchd would run the service: brew loaded it, or its plist sits in a launchd directory.

    Status "none" means brew has not loaded the service, but a plist linked
    into a LaunchAgents/LaunchDaemons directory still starts at login or boot.
    """
    if service.status != "none":
        return True
    return service.plist_path is not None and service.plist_path.parent.name in _LAUNCHD_PLIST_DIRS


def _brew_exclude_reason(
    formula: BrewFormula, equivalent: NixpkgsEquivalent, homebrew_state: HomebrewState
) -> str | None:
    """The first reason *formula* must stay in Homebrew, or None if it may move to Nix."""
    base = base_name(formula.name)
    if any(base_name(s.name) == base and _service_is_active(s) for s in homebrew_state.services):
        return "active_launchd_service"
    if any(base_name(c.name) == base for c in homebrew_state.casks):
        return "cask_pairing"
    if formula.pinned:
        return "pinned"
    if formula.args:
        return "build_options"
    if formula.link is False:  # its commands are not on PATH, and nixpkgs would put them there
        return "unlinked"
    return equivalent.blocked


def classify_brew_formula(formula: BrewFormula, homebrew_state: HomebrewState | None = None) -> ClassificationResult:
    """Classify a scanned Homebrew formula by its nixpkgs equivalent.

    A formula with a nixpkgs equivalent is always Tier 1 and its metadata
    carries the mapping `confidence`. When the formula should stay in
    Homebrew, metadata also has `exclude_auto_migrate` and the first matching
    `exclude_reason`. A running service or a same-named cask is found only
    through *homebrew_state*; a pin, build options, a missing link or a blocked
    mapping are found without it.
    Whether to move the formula is the caller's decision.
    """
    if homebrew_state is None:
        homebrew_state = HomebrewState()

    if is_unnecessary_in_nix(formula.name):
        return ClassificationResult(
            tier=ClassificationTier.MANUAL_REPORT,
            destination=f"skip: '{formula.name}' is a version manager redundant under Nix's declarative package model",
            metadata={"unnecessary_in_nix": True, "formula": formula.name},
        )

    equivalent = get_nixpkgs_equivalent(formula.name)
    if equivalent is None:
        return ClassificationResult(
            tier=ClassificationTier.MANUAL_REPORT,
            destination=f"manual report: no nixpkgs equivalent for brew formula '{formula.name}'",
            metadata={"formula": formula.name},
        )

    metadata: dict[str, Any] = {
        "formula": formula.name,
        "nixpkgs_attr": equivalent.attr_name,
        "confidence": equivalent.confidence.name,
    }
    if equivalent.note:
        metadata["note"] = equivalent.note
    exclude_reason = _brew_exclude_reason(formula, equivalent, homebrew_state)
    if exclude_reason is not None:
        metadata["exclude_auto_migrate"] = True
        metadata["exclude_reason"] = exclude_reason
    hm_info = get_hm_module(formula.name)
    if hm_info is not None:
        metadata["hm_module_available"] = hm_info.module_path

    return ClassificationResult(
        tier=ClassificationTier.NATIVE,
        destination="environment.systemPackages",
        nix_path=f"pkgs.{equivalent.attr_name}",
        metadata=metadata,
    )


def classify_font(entry: FontEntry) -> ClassificationResult:
    """Classify a scanned font by its nixpkgs package, if any."""
    nix_attr = get_font_nixpkgs(entry.name)
    if nix_attr is None:
        return ClassificationResult(
            tier=ClassificationTier.MANUAL_REPORT,
            destination=f"manual report: no nixpkgs package for font '{entry.name}'",
            metadata={"font_name": entry.name},
        )
    return ClassificationResult(
        tier=ClassificationTier.NATIVE,
        destination="fonts.packages",
        nix_path=nix_attr,
        metadata={"font_name": entry.name},
    )


def classify_system_setting(field_name: str, value: Any) -> ClassificationResult:
    """Classify a SystemConfig field: pmset power settings via POWER_SETTING_MAP,
    plus the standalone ``timezone`` field routed to TIMEZONE_NIX_OPTION.
    """
    if field_name == "timezone":
        return ClassificationResult(
            tier=ClassificationTier.NATIVE,
            destination=TIMEZONE_NIX_OPTION,
            nix_path=TIMEZONE_NIX_OPTION,
            metadata={"field_name": field_name, "value": value},
        )

    nix_path = get_power_nix_option(field_name)
    if nix_path is None:
        return ClassificationResult(
            tier=ClassificationTier.MANUAL_REPORT,
            destination=f"[coverage gap] manual report: no nix-darwin option for system setting '{field_name}'",
            metadata={"field_name": field_name, "value": value},
        )
    return ClassificationResult(
        tier=ClassificationTier.NATIVE,
        destination=nix_path,
        nix_path=nix_path,
        metadata={"field_name": field_name, "value": value},
    )


def classify_security_setting(field_name: str, value: Any) -> ClassificationResult:
    """Classify a SecurityState field against SECURITY_MAP."""
    nix_path = SECURITY_MAP.get(field_name)
    if nix_path is None:
        return ClassificationResult(
            tier=ClassificationTier.MANUAL_REPORT,
            destination=f"manual report: no nix-darwin option for security setting '{field_name}'",
            metadata={"field_name": field_name, "value": value},
        )
    return ClassificationResult(
        tier=ClassificationTier.NATIVE,
        destination=nix_path,
        nix_path=nix_path,
        metadata={"field_name": field_name, "value": value},
    )


def classify_wallpaper(path: Path) -> ClassificationResult:
    """Classify the scanned desktop wallpaper path as a Tier 3 activation script.

    No native nix-darwin option exists for the desktop picture. Metadata
    carries only the structured path -- shell escaping is a generator concern.

    Destination is `postActivation`, not `postUserActivation`: nix-darwin
    removed `{pre,post}UserActivation` -- all activation now runs as root, so
    a generator targeting this destination must wrap any user-context
    command (e.g. `osascript` talking to the logged-in user's WindowServer
    session) in `sudo -u ${config.system.primaryUser}` itself. It's also not
    a custom `mac2nixWallpaper`-style key: nix-darwin's own
    activation-scripts.nix module only ever concatenates a fixed, hardcoded
    set of named entries into the script `darwin-rebuild switch` actually
    runs -- an arbitrary custom key evaluates and builds fine but is
    silently never executed (confirmed via a real Tart-VM switch and
    nix-darwin's own GitHub issue #663). `postActivation` is one of the few
    real hook points.
    """
    return ClassificationResult(
        tier=ClassificationTier.ACTIVATION_SCRIPT,
        destination="system.activationScripts.postActivation",
        metadata={"wallpaper_path": str(path)},
    )


def classify_network_setting(field_name: str, value: Any) -> ClassificationResult:
    """Classify a SystemConfig/NetworkConfig field against NETWORKING_MAP."""
    nix_path = NETWORKING_MAP.get(field_name)
    if nix_path is None:
        return ClassificationResult(
            tier=ClassificationTier.MANUAL_REPORT,
            destination=f"manual report: no nix-darwin option for network setting '{field_name}'",
            metadata={"field_name": field_name, "value": value},
        )
    return ClassificationResult(
        tier=ClassificationTier.NATIVE,
        destination=nix_path,
        nix_path=nix_path,
        metadata={"field_name": field_name, "value": value},
    )


FISH_FUNCTIONS_DESTINATION = 'environment.etc."fish/functions"'
FISH_CONFIG_DESTINATION = 'environment.etc."fish/mac2nix.fish"'


def _classify_shell_sources(config: ShellConfig) -> list[ClassificationResult]:
    """Captured fish config and function source (native); conf.d snippet and sourced file names (manual report)."""
    results: list[ClassificationResult] = []
    if config.config_source:
        source = redact_fish_source(config.config_source)
        source_metadata: dict[str, Any] = {"config_source": source}
        if source != config.config_source:
            source_metadata["potentially_sensitive_entries_redacted"] = True
        results.append(
            ClassificationResult(
                tier=ClassificationTier.NATIVE,
                destination=FISH_CONFIG_DESTINATION,
                nix_path=FISH_CONFIG_DESTINATION,
                metadata=source_metadata,
            )
        )
    if config.function_bodies:
        bodies = {name: redact_fish_source(body) for name, body in config.function_bodies.items()}
        metadata: dict[str, Any] = {"function_bodies": bodies}
        if bodies != config.function_bodies:
            metadata["potentially_sensitive_entries_redacted"] = True
        results.append(
            ClassificationResult(
                tier=ClassificationTier.NATIVE,
                destination=FISH_FUNCTIONS_DESTINATION,
                nix_path=FISH_FUNCTIONS_DESTINATION,
                metadata=metadata,
            )
        )
    if config.conf_d_files:
        results.append(
            ClassificationResult(
                tier=ClassificationTier.MANUAL_REPORT,
                destination="manual report: shell conf.d snippets are not captured",
                metadata={"conf_d_files": [path.name for path in config.conf_d_files]},
            )
        )
    if config.sourced_files:
        results.append(
            ClassificationResult(
                tier=ClassificationTier.MANUAL_REPORT,
                destination="manual report: files sourced by the shell config are not carried over",
                metadata={"sourced_files": [str(path) for path in config.sourced_files]},
            )
        )
    return results


def classify_shell_setting(config: ShellConfig) -> list[ClassificationResult]:
    """Classify a scanned shell configuration: program enablement, environment
    state (aliases/env vars/PATH), and any framework or dynamically-generated
    command with no direct nix-darwin equivalent.
    """
    results: list[ClassificationResult] = []

    nix_path = get_shell_program(config.shell_type)
    if nix_path is None:
        results.append(
            ClassificationResult(
                tier=ClassificationTier.MANUAL_REPORT,
                destination=f"manual report: no nix-darwin program mapping for shell type '{config.shell_type}'",
                metadata={"shell_type": config.shell_type},
            )
        )
    else:
        results.append(
            ClassificationResult(
                tier=ClassificationTier.NATIVE,
                destination=nix_path,
                nix_path=nix_path,
                metadata={"shell_type": config.shell_type},
            )
        )

    for field_name in ENVIRONMENT_MAP:
        field_value = getattr(config, field_name)
        if not field_value:
            continue
        destination = ENVIRONMENT_MAP[field_name]
        metadata: dict[str, Any]
        if field_name == "path_components":
            redacted_paths = [redact_fish_source(entry) for entry in field_value]
            metadata = {field_name: redacted_paths}
            if redacted_paths != field_value:
                metadata["potentially_sensitive_entries_redacted"] = True
        else:
            redact = _redact_fish_entries if config.shell_type == "fish" else _redact_sensitive_dict_entries
            redacted_value, redacted_any = redact(field_value)
            metadata = {field_name: redacted_value}
            if redacted_any:
                metadata["potentially_sensitive_entries_redacted"] = True
        results.append(
            ClassificationResult(
                tier=ClassificationTier.NATIVE,
                destination=destination,
                nix_path=destination,
                metadata=metadata,
            )
        )

    results.extend(_classify_shell_sources(config))

    if config.frameworks:
        results.append(
            ClassificationResult(
                tier=ClassificationTier.MANUAL_REPORT,
                destination="manual report: shell framework(s) have no direct nix-darwin equivalent",
                metadata={"frameworks": [framework.name for framework in config.frameworks]},
            )
        )

    if config.dynamic_commands:
        redacted_commands, redacted_any = _redact_sensitive_list_entries(config.dynamic_commands)
        dynamic_metadata: dict[str, Any] = {"dynamic_commands": redacted_commands}
        if redacted_any:
            dynamic_metadata["potentially_sensitive_entries_redacted"] = True
        results.append(
            ClassificationResult(
                tier=ClassificationTier.MANUAL_REPORT,
                destination="manual report: dynamically-generated shell commands have no direct nix-darwin equivalent",
                metadata=dynamic_metadata,
            )
        )

    return results
