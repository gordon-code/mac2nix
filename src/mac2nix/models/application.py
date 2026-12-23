"""Application and Homebrew models."""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path
from typing import Literal

from pydantic import BaseModel


class AppSource(StrEnum):
    APPSTORE = "appstore"
    CASK = "cask"
    MANUAL = "manual"


class BinarySource(StrEnum):
    ASDF = "asdf"
    BREW = "brew"
    CARGO = "cargo"
    CONDA = "conda"
    GEM = "gem"
    GO = "go"
    JENV = "jenv"
    MACPORTS = "macports"
    MANUAL = "manual"
    MISE = "mise"
    NIX = "nix"
    NPM = "npm"
    NVM = "nvm"
    PIPX = "pipx"
    PYENV = "pyenv"
    RBENV = "rbenv"
    SDKMAN = "sdkman"
    SYSTEM = "system"


class InstalledApp(BaseModel):
    name: str
    bundle_id: str | None = None
    path: Path
    version: str | None = None
    source: AppSource


class PathBinary(BaseModel):
    name: str
    path: Path
    source: BinarySource
    version: str | None = None


class ApplicationsResult(BaseModel):
    apps: list[InstalledApp]
    path_binaries: list[PathBinary] = []
    xcode_path: str | None = None
    xcode_version: str | None = None
    clt_version: str | None = None


class BrewFormula(BaseModel):
    name: str
    version: str | None = None
    pinned: bool = False
    link: bool | None = None  # None: the dump had no link option
    args: list[str] = []  # "HEAD" and build options such as "with-x"


class BrewCask(BaseModel):
    name: str
    version: str | None = None
    has_checksum: bool | None = None  # False: the cask declares no_check; None: unknown


class MasApp(BaseModel):
    name: str
    app_id: int
    version: str | None = None


class BrewService(BaseModel):
    name: str
    status: str
    user: str | None = None
    plist_path: Path | None = None


class HomebrewState(BaseModel):
    taps: list[str] = []
    # Remote per normalized tap name. No key: the default remote. A URL that passed
    # is_safe_tap_url. "": the tap directory exists and has no git remote (a local
    # tap, or one nix-homebrew placed). None: a remote that was refused, or the
    # check could not run.
    tap_urls: dict[str, str | None] = {}
    formulae: list[BrewFormula] = []
    casks: list[BrewCask] = []
    mas_apps: list[MasApp] = []
    services: list[BrewService] = []
    prefix: str | None = None
    # The parts of the scan that could not be read. A scan file without it counts as complete.
    unreadable: list[Literal["taps", "pins", "services"]] = []
