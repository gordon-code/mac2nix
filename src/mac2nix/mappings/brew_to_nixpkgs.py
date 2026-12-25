"""Homebrew formula name -> nixpkgs attribute name mapping.

Homebrew formula names and nixpkgs attribute names diverge for a meaningful
slice of common formulae. :func:`get_nixpkgs_equivalent` resolves a formula
name to a nixpkgs attribute. A full formula name that is a key of the static
override table (tap-qualified keys included) resolves straight from it.
Every other name runs through an ordered pipeline of naming rules -- tap
stripping, versioned package patterns (Python/Node/OpenJDK/PostgreSQL/PHP),
GNU tool renaming, dot-to-hyphen normalization, the static override table,
the reviewed same-name list, and finally an identity fallback.

Each result carries a :class:`MappingConfidence` saying how the attribute was
found, and an optional ``blocked`` reason when the attribute exists but must
not replace the formula (unfree, a different program, a third-party tap, or
a version nixpkgs does not ship). Resolving a name does not mean the version
matches: Homebrew's ``node`` can be a newer major than nixpkgs' ``nodejs``,
and nixpkgs' ``jdk`` is its own default release.

Source: hack/research/feat-research-1777834576-nixpkgs-hm-mapping-tables.md
(Category 1) and hack/plans/2026-05-03-brew-to-nixpkgs-mapping-research.md.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from enum import IntEnum


class MappingConfidence(IntEnum):
    OVERRIDE = 1  # a table entry or the reviewed same-name list: verified by name
    VERSIONED_PATTERN = 2  # a versioned-package regex rule: verified by pattern
    IDENTITY_GUESS = 3  # fell through to the identity rule: unverified


@dataclass(frozen=True, slots=True)
class NixpkgsEquivalent:
    """A nixpkgs attribute for a formula.

    `confidence` and `blocked` are excluded from equality: equality compares
    the attribute and note only. `blocked` is None for a usable attribute;
    otherwise one of "unfree", "not_equivalent", "third_party_tap" or
    "not_in_nixpkgs".
    """

    attr_name: str
    note: str | None = None
    confidence: MappingConfidence = field(default=MappingConfidence.OVERRIDE, compare=False)
    blocked: str | None = field(default=None, compare=False)


# Formulae that are version managers made redundant by Nix's declarative,
# multi-version package model (e.g. pkgs.python313 instead of pyenv).
VERSION_MANAGER_FORMULAE: frozenset[str] = frozenset({"nvm", "pyenv", "rbenv", "tfenv"})

# Versioned attributes that exist in nixpkgs. The versioned-package regexes
# derive an attribute for any version number; one outside this set (for
# example python@3.8) would be a missing attribute at evaluation time.
NIXPKGS_VERSIONED_ATTRS: frozenset[str] = frozenset(
    {
        "python311",
        "python312",
        "python313",
        "python314",
        "python315",
        "nodejs_22",
        "nodejs_24",
        "nodejs_26",
        "jdk8",
        "jdk11",
        "jdk17",
        "jdk21",
        "jdk25",
        "jdk27",
        "postgresql_15",
        "postgresql_16",
        "postgresql_17",
        "postgresql_18",
        "postgresql_19",
        "php83",
        "php84",
        "php85",
    }
)

# Formulae whose same-named nixpkgs attribute is the same program, so the
# identity rule is safe for them. Chosen on 2026-12-22 from the 400 most
# installed-on-request core formulae over the previous 365 days (Homebrew
# analytics), dropping versioned names, keg-only formulae, formulae with a
# service and deprecated ones. Each remaining name had a same-named nixpkgs
# attribute (aarch64-darwin, not broken, unfree or insecure) with the same
# homepage, every command Homebrew lists for the formula, and the same major
# version; each pair was then read by hand. Libraries, toolchains, runtimes,
# shells and tools with system-level setup were left out. Disjoint from
# BREW_TO_NIXPKGS and VERSION_MANAGER_FORMULAE.
REVIEWED_SAME_NAME: frozenset[str] = frozenset(
    {
        "actionlint",
        "allure",
        "apktool",
        "aria2",
        "bat",
        "biome",
        "bitwarden-cli",
        "btop",
        "chezmoi",
        "cloc",
        "cosign",
        "ctlptl",
        "direnv",
        "dos2unix",
        "dust",
        "exiftool",
        "fastfetch",
        "fd",
        "gallery-dl",
        "git-filter-repo",
        "glances",
        "glow",
        "go-task",
        "golangci-lint",
        "gomplate",
        "grype",
        "htop",
        "hugo",
        "jadx",
        "jq",
        "k6",
        "kubeconform",
        "kustomize",
        "lazydocker",
        "lazygit",
        "lefthook",
        "llmfit",
        "mkcert",
        "mongosh",
        "neovim",
        "ninja",
        "oci-cli",
        "opentofu",
        "oras",
        "p7zip",
        "pipenv",
        "podman-compose",
        "poetry",
        "pre-commit",
        "prettier",
        "pv",
        "qpdf",
        "rclone",
        "ripgrep",
        "scrcpy",
        "semgrep",
        "shfmt",
        "skopeo",
        "socat",
        "sops",
        "sshpass",
        "starship",
        "stress-ng",
        "swiftformat",
        "syft",
        "tectonic",
        "terragrunt",
        "tilt",
        "tmux",
        "topgrade",
        "tree",
        "vale",
        "wget",
        "xmlstarlet",
        "yamllint",
        "yt-dlp",
        "zizmor",
        "zoxide",
    }
)

# Static overrides for brew-formula -> nixpkgs-attribute pairs that no
# programmatic rule can derive. A value of `None` marks a formula that is
# deliberately not mapped (a nixpkgs package may exist, but it is not an
# equivalent) -- looked up deliberately, not a fallthrough for an
# unrecognized name.
BREW_TO_NIXPKGS: dict[str, NixpkgsEquivalent | None] = {
    "node": NixpkgsEquivalent(
        "nodejs",
        note="nixpkgs' default nodejs can be an older major version than Homebrew's node",
    ),
    "kubernetes-cli": NixpkgsEquivalent("kubectl"),
    "docker": NixpkgsEquivalent(
        "docker-client",
        note="Full pkgs.docker is Linux-only; docker-client is the Darwin client-only equivalent",
    ),
    "openjdk": NixpkgsEquivalent(
        "jdk",
        note="Alias; pkgs.openjdk is also available. nixpkgs' default jdk can be an older major version "
        "than Homebrew's openjdk",
    ),
    "rust": NixpkgsEquivalent(
        "rustc",
        note="brew rust installs rustc+cargo; consider pkgs.rustup for full toolchain management",
        blocked="not_equivalent",
    ),
    "awscli": NixpkgsEquivalent("awscli2", note="v2 is brew's default; pkgs.awscli is v1"),
    "llvm": NixpkgsEquivalent(
        "llvmPackages.clang",
        note="Use pkgs.llvmPackages_XX.clang for a pinned version",
        blocked="not_equivalent",
    ),
    "helm": NixpkgsEquivalent("kubernetes-helm"),
    "yq": NixpkgsEquivalent("yq-go", note="brew yq is mikefarah's Go implementation; nixpkgs yq is python-yq"),
    "ca-certificates": NixpkgsEquivalent(
        "cacert",
        note="brew's bundle also includes certificates trusted in the macOS keychain; pkgs.cacert does not",
        blocked="not_equivalent",
    ),
    "jpeg-xl": NixpkgsEquivalent(
        "libjxl",
        note=(
            "pkgs.libjxl installs only cjxl, djxl, jxlinfo and jxltran, with no library; "
            "brew's formula has the library and more tools"
        ),
        blocked="not_equivalent",
    ),
    "composer": NixpkgsEquivalent(
        "phpPackages.composer",
        note="Not top-level; lives under the PHP package set. brew's formula brings PHP along; "
        "the Nix package exposes only composer",
        blocked="not_equivalent",
    ),
    "telnet": NixpkgsEquivalent(
        "inetutils",
        note="inetutils provides telnet plus other utilities; known aarch64-darwin build failures as of early 2026",
        blocked="not_equivalent",
    ),
    "terraform": NixpkgsEquivalent(
        "terraform",
        note="terraform >= 1.6 is BSL-licensed (unfree); pkgs.opentofu is the FOSS alternative",
        blocked="unfree",
    ),
    # Keyed by the full tap-qualified name: the core formula `flux` is a
    # different program, so the bare name must not map to fluxcd.
    "fluxcd/tap/flux": NixpkgsEquivalent(
        "fluxcd",
        note="nixpkgs attribute is fluxcd, not flux",
    ),
    "nvm": None,
    "tfenv": None,
    "xcbeautify": None,
    "cocoapods": None,
    "fastlane": None,
    "mint": None,
    "xclogparser": None,
    "xcodegen": None,
    "xcresultparser": None,
}

_PYTHON_VERSIONED_RE = re.compile(r"^python@3\.(\d+)$")
_NODE_VERSIONED_RE = re.compile(r"^node@(\d+)$")
_OPENJDK_VERSIONED_RE = re.compile(r"^openjdk@(\d+)$")
_POSTGRESQL_VERSIONED_RE = re.compile(r"^postgresql@(\d+)$")
_PHP_VERSIONED_RE = re.compile(r"^php@(\d)\.(\d+)$")
_GNU_TOOL_RE = re.compile(r"^gnu-(.+)$")


def _strip_tap(formula: str) -> str:
    """Rule 1: `org/tap/pkg` -> `pkg` (last path segment)."""
    return formula.rsplit("/", maxsplit=1)[-1]


def _versioned_pattern(name: str) -> str | None:
    """Rules 2-6: versioned patterns for Python, Node, OpenJDK, PostgreSQL, PHP."""
    if match := _PYTHON_VERSIONED_RE.match(name):
        return f"python3{match.group(1)}"
    if match := _NODE_VERSIONED_RE.match(name):
        return f"nodejs_{match.group(1)}"
    if match := _OPENJDK_VERSIONED_RE.match(name):
        return f"jdk{match.group(1)}"
    if match := _POSTGRESQL_VERSIONED_RE.match(name):
        return f"postgresql_{match.group(1)}"
    if match := _PHP_VERSIONED_RE.match(name):
        return f"php{match.group(1)}{match.group(2)}"
    return None


def _strip_gnu_hyphen(name: str) -> str:
    """Rule 7: `gnu-X` -> `gnuX` (e.g. gnu-sed -> gnused)."""
    if match := _GNU_TOOL_RE.match(name):
        return f"gnu{match.group(1)}"
    return name


def _dot_to_hyphen(name: str) -> str:
    """Rule 8: `name.suffix` -> `name-suffix` (e.g. llama.cpp -> llama-cpp)."""
    return name.replace(".", "-")


def _resolve_base_name(name: str, *, tapped: bool) -> NixpkgsEquivalent | None:
    """Resolve a tap-stripped name by the versioned patterns, naming rules, table and identity rule.

    *tapped* says the name came from a tap.
    """
    if (versioned := _versioned_pattern(name)) is not None:
        return NixpkgsEquivalent(
            attr_name=versioned,
            confidence=MappingConfidence.VERSIONED_PATTERN,
            blocked=None if versioned in NIXPKGS_VERSIONED_ATTRS else "not_in_nixpkgs",
        )

    name = _strip_gnu_hyphen(name)
    name = _dot_to_hyphen(name)

    if name in BREW_TO_NIXPKGS:
        return BREW_TO_NIXPKGS[name]

    # A tap can ship a different program under a reviewed core name.
    if name in REVIEWED_SAME_NAME and not tapped:
        return NixpkgsEquivalent(attr_name=name)

    return NixpkgsEquivalent(attr_name=name, confidence=MappingConfidence.IDENTITY_GUESS)


def get_nixpkgs_equivalent(formula: str) -> NixpkgsEquivalent | None:
    """Resolve a Homebrew formula name to its nixpkgs equivalent.

    A *formula* that is a key of :data:`BREW_TO_NIXPKGS` resolves from the
    table as is. Anything else runs through the ordered pipeline described in
    the module docstring. Returns ``None`` only for formulae in
    :data:`BREW_TO_NIXPKGS` explicitly mapped to ``None`` (macOS/Xcode-only
    tools and version managers that are deliberately not mapped).
    Unrecognized formulae fall through to the identity rule and resolve to a
    :class:`NixpkgsEquivalent` with the same name and ``IDENTITY_GUESS``
    confidence.

    A name that came from a tap is resolved by its last path segment, but the
    result is marked ``blocked="third_party_tap"``: a tap formula can be a
    different program from the nixpkgs attribute of the same name.
    """
    if formula in BREW_TO_NIXPKGS:
        return BREW_TO_NIXPKGS[formula]

    name = _strip_tap(formula)
    tapped = name != formula
    result = _resolve_base_name(name, tapped=tapped)
    if result is not None and tapped:
        # A new instance: table entries are shared module-level objects.
        return replace(result, blocked="third_party_tap")
    return result


def is_unnecessary_in_nix(formula: str) -> bool:
    """Whether *formula* is a version manager made redundant by Nix."""
    return formula in VERSION_MANAGER_FORMULAE
