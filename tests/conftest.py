"""Fixtures shared by the whole test suite."""

from __future__ import annotations

from pathlib import Path

import pytest

# These run real tools (nix, tart, op) that keep caches, images and credentials in the home directory.
_NEEDS_REAL_HOME = ("integration", "nix_vm", "nix_build", "nix_darwin_switch", "op_cli")


@pytest.fixture(scope="session")
def _scratch_home(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return tmp_path_factory.mktemp("home")


@pytest.fixture(autouse=True)
def _isolate_home(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch, _scratch_home: Path) -> None:
    """Point HOME at an empty directory, so no test reads the shell configuration of whoever runs it."""
    if any(request.node.get_closest_marker(name) for name in _NEEDS_REAL_HOME):
        return
    monkeypatch.setenv("HOME", str(_scratch_home))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
