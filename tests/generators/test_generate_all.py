"""Tests for generate_all() -- the preferences-scoped foundation of the `generate` orchestrator."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from mac2nix._brew_taps import tap_input_name
from mac2nix.generators import GenerateError, generate_all
from mac2nix.generators._flake_blocks import write_atomic
from mac2nix.generators.scaffold import init_framework
from mac2nix.models.application import BrewCask, BrewFormula, HomebrewState
from mac2nix.models.preferences import PreferencesDomain, PreferencesResult
from mac2nix.models.services import ShellConfig, ShellFramework
from mac2nix.models.system import SystemConfig
from mac2nix.models.system_state import SystemState
from tests._generate_helpers import _formulae, _register_fake_host

# Fake credential, assembled so no source line is shaped like a real one.
_TOKEN = "gh" + "p_" + "A1b2C3d4E5f6G7h8"


def _state(*, preferences: PreferencesResult | None, system: SystemConfig | None) -> SystemState:
    return SystemState(hostname="h", macos_version="26.0", architecture="arm64", preferences=preferences, system=system)


def _full_state() -> SystemState:
    domains = [PreferencesDomain(domain_name="com.apple.dock", keys={"tilesize": 48})]
    return _state(preferences=PreferencesResult(domains=domains), system=SystemConfig(hostname="h"))


def _state_with_wallpaper(wallpaper_path: Path) -> SystemState:
    domains = [PreferencesDomain(domain_name="com.apple.dock", keys={"tilesize": 48})]
    system = SystemConfig(hostname="h", wallpaper_path=wallpaper_path)
    return _state(preferences=PreferencesResult(domains=domains), system=system)


_JPEG_MAGIC = b"\xff\xd8\xff\xe0" + b"\x00" * 50


class TestGenerateAll:
    def test_writes_preferences_and_updates_imports(self, tmp_path: Path) -> None:
        output_dir = tmp_path / "repo"
        host_dir = _register_fake_host(output_dir, "myhost")

        # Hand-added content outside the sentinel markers must survive regeneration.
        config_path = host_dir / "configuration.nix"
        hand_added = 'system.stateVersion = 7;\n  networking.hostName = "myhost";'
        config_path.write_text(config_path.read_text().replace("system.stateVersion = 7;", hand_added))

        result = generate_all(_full_state(), output_dir, "myhost", {"preferences"})

        assert result.ran == {"preferences"}
        assert result.skipped == {}
        assert result.unrecognized == frozenset()
        assert result.homebrew_audit_manifest is None

        assert (host_dir / "preferences.nix").exists()
        rendered_config = config_path.read_text()
        assert "./preferences.nix" in rendered_config
        assert 'networking.hostName = "myhost";' in rendered_config

    def test_missing_system_domain_skips_preferences(self, tmp_path: Path) -> None:
        output_dir = tmp_path / "repo"
        _register_fake_host(output_dir, "myhost")
        domains = [PreferencesDomain(domain_name="com.apple.dock", keys={"tilesize": 48})]
        state = _state(preferences=PreferencesResult(domains=domains), system=None)

        result = generate_all(state, output_dir, "myhost", {"preferences"})

        assert result.ran == set()
        assert result.skipped == {"preferences": "not scanned"}

    def test_repeatable_generate_keeps_file_in_imports_with_empty_domains(self, tmp_path: Path) -> None:
        output_dir = tmp_path / "repo"
        host_dir = _register_fake_host(output_dir, "myhost")

        generate_all(_full_state(), output_dir, "myhost", {"preferences"})
        assert (host_dir / "preferences.nix").exists()

        result = generate_all(_full_state(), output_dir, "myhost", set())

        assert result.ran == set()
        assert result.skipped == {}
        config_content = (host_dir / "configuration.nix").read_text()
        assert "./preferences.nix" in config_content

    def test_unregistered_host_raises_and_writes_nothing(self, tmp_path: Path) -> None:
        output_dir = tmp_path / "repo"
        output_dir.mkdir(parents=True)

        with pytest.raises(GenerateError):
            generate_all(_full_state(), output_dir, "ghost-host", {"preferences"})

        assert not (output_dir / "hosts" / "darwin" / "ghost-host").exists()

    def test_unrecognized_domain_returns_without_raising(self, tmp_path: Path) -> None:
        output_dir = tmp_path / "repo"
        _register_fake_host(output_dir, "myhost")

        result = generate_all(_full_state(), output_dir, "myhost", {"bogus"})

        assert result.ran == set()
        assert result.skipped == {}
        assert result.unrecognized == frozenset({"bogus"})
        assert result.homebrew_audit_manifest is None

    def test_hand_edited_imports_section_warns_but_still_overwrites(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        output_dir = tmp_path / "repo"
        host_dir = _register_fake_host(output_dir, "myhost")

        generate_all(_full_state(), output_dir, "myhost", {"preferences"})

        # Simulate a hand-edit of the generated-imports section.
        config_path = host_dir / "configuration.nix"
        content = config_path.read_text()
        hand_edited = content.replace(
            "imports = [ ./preferences.nix ];", "imports = [ ./preferences.nix ./hand-added.nix ];"
        )
        config_path.write_text(hand_edited)

        with caplog.at_level(logging.WARNING):
            generate_all(_full_state(), output_dir, "myhost", {"preferences"})

        assert any("hand-edit" in record.message for record in caplog.records)
        # Still overwrites -- the hand-added import doesn't survive.
        assert "hand-added.nix" not in config_path.read_text()

    def test_missing_sentinel_markers_raise_clear_generate_error(self, tmp_path: Path) -> None:
        """A stripped/corrupted sentinel pair must raise a purpose-written
        GenerateError, not a raw, unhelpful `ValueError: substring not found`.
        """
        output_dir = tmp_path / "repo"
        host_dir = _register_fake_host(output_dir, "myhost")
        config_path = host_dir / "configuration.nix"
        stripped = config_path.read_text().replace(
            "  # MAC2NIX:GENERATE:BEGIN -- generated by `mac2nix generate`; do not edit by hand\n"
            "  # MAC2NIX:GENERATE:END\n",
            "",
        )
        config_path.write_text(stripped)

        with pytest.raises(GenerateError, match="sentinel"):
            generate_all(_full_state(), output_dir, "myhost", {"preferences"})

        # generate_all()'s documented partial-failure guarantee: a domain
        # generator that already ran and wrote its file before the later
        # sentinel-parsing failure must have that file survive on disk.
        assert (host_dir / "preferences.nix").exists()

    @pytest.mark.parametrize("damage", ["swapped", "repeated"])
    def test_unusable_sentinel_markers_leave_configuration_nix_unchanged(self, tmp_path: Path, damage: str) -> None:
        output_dir = tmp_path / "repo"
        host_dir = _register_fake_host(output_dir, "myhost")
        config_path = host_dir / "configuration.nix"
        begin, end = "# MAC2NIX:GENERATE:BEGIN", "# MAC2NIX:GENERATE:END"
        head, tail = config_path.read_text().split(begin)[0], "\n}\n"
        middle = '\n  networking.hostName = "made-up";\n  '
        block = f"{end}{middle}{begin}" if damage == "swapped" else f"{begin}\n  {end}{middle}{begin}\n  {end}"
        config_path.write_text(head + block + tail)
        before = config_path.read_text()

        with pytest.raises(GenerateError, match="sentinel"):
            generate_all(_full_state(), output_dir, "myhost", {"preferences"})

        assert config_path.read_text() == before

    def test_missing_configuration_nix_raises_clear_generate_error(self, tmp_path: Path) -> None:
        """A registered host whose configuration.nix was deleted must raise a
        purpose-written GenerateError, not a raw `FileNotFoundError`.
        """
        output_dir = tmp_path / "repo"
        host_dir = _register_fake_host(output_dir, "myhost")
        config_path = host_dir / "configuration.nix"
        config_path.unlink()

        with pytest.raises(GenerateError, match="is missing or is not a regular file"):
            generate_all(_full_state(), output_dir, "myhost", {"preferences"})

        # generate_all()'s documented partial-failure guarantee: a domain
        # generator that already ran and wrote its file before the later
        # missing-configuration.nix failure must have that file survive on disk.
        assert (host_dir / "preferences.nix").exists()

    def test_configuration_nix_replaced_with_directory_raises_clear_generate_error(self, tmp_path: Path) -> None:
        """A registered host whose configuration.nix was replaced with a directory
        must raise the same purpose-written GenerateError, not a raw
        `IsADirectoryError` -- `is_file()` is False for both this and the
        deleted-file case, so both must be guarded identically.
        """
        output_dir = tmp_path / "repo"
        host_dir = _register_fake_host(output_dir, "myhost")
        config_path = host_dir / "configuration.nix"
        config_path.unlink()
        config_path.mkdir()

        with pytest.raises(GenerateError, match="is missing or is not a regular file"):
            generate_all(_full_state(), output_dir, "myhost", {"preferences"})

        assert (host_dir / "preferences.nix").exists()

    def test_corrupt_meta_file_handled_gracefully(self, tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
        """A hand-corrupted `.mac2nix-meta.json` must not crash generate_all() or
        spuriously warn -- mirrors test_scaffold.py's
        test_corrupt_state_file_handled_gracefully for add_host()'s analogous
        `.mac2nix-state.json` mechanism.
        """
        output_dir = tmp_path / "repo"
        host_dir = _register_fake_host(output_dir, "myhost")

        generate_all(_full_state(), output_dir, "myhost", {"preferences"})

        (host_dir / ".mac2nix-meta.json").write_text("{not valid json")

        with caplog.at_level(logging.WARNING):
            result = generate_all(_full_state(), output_dir, "myhost", {"preferences"})

        assert not caplog.records
        assert result.ran == {"preferences"}
        assert result.skipped == {}
        assert (host_dir / "preferences.nix").exists()


class TestGenerateAllWallpaperAsset:
    def _bundleable_wallpaper_source(self, tmp_path: Path) -> tuple[Path, Path]:
        home = tmp_path / "home"
        (home / "Pictures").mkdir(parents=True)
        source = home / "Pictures" / "sunset.jpg"
        source.write_bytes(_JPEG_MAGIC)
        return home, source

    def test_writes_bundled_wallpaper_asset_alongside_preferences(self, tmp_path: Path) -> None:
        output_dir = tmp_path / "repo"
        host_dir = _register_fake_host(output_dir, "myhost")
        home, source = self._bundleable_wallpaper_source(tmp_path)

        with patch("mac2nix.generators.preferences.Path.home", return_value=home):
            result = generate_all(_state_with_wallpaper(source), output_dir, "myhost", {"preferences"})

        assert result.ran == {"preferences"}
        asset_path = host_dir / "assets" / "wallpaper.jpg"
        assert asset_path.is_file()
        assert asset_path.read_bytes() == _JPEG_MAGIC
        assert "toString ./assets/wallpaper.jpg" in (host_dir / "preferences.nix").read_text()

    def test_second_generate_with_unchanged_wallpaper_does_not_rewrite_asset(self, tmp_path: Path) -> None:
        output_dir = tmp_path / "repo"
        host_dir = _register_fake_host(output_dir, "myhost")
        home, source = self._bundleable_wallpaper_source(tmp_path)

        with patch("mac2nix.generators.preferences.Path.home", return_value=home):
            generate_all(_state_with_wallpaper(source), output_dir, "myhost", {"preferences"})
            asset_path = host_dir / "assets" / "wallpaper.jpg"
            mtime_before = asset_path.stat().st_mtime_ns

            generate_all(_state_with_wallpaper(source), output_dir, "myhost", {"preferences"})

        assert asset_path.stat().st_mtime_ns == mtime_before

    def test_hand_edited_asset_warns_but_still_overwrites(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        output_dir = tmp_path / "repo"
        host_dir = _register_fake_host(output_dir, "myhost")
        home, source = self._bundleable_wallpaper_source(tmp_path)

        with patch("mac2nix.generators.preferences.Path.home", return_value=home):
            generate_all(_state_with_wallpaper(source), output_dir, "myhost", {"preferences"})
            asset_path = host_dir / "assets" / "wallpaper.jpg"
            asset_path.write_bytes(b"hand-edited content")

            with caplog.at_level(logging.WARNING):
                generate_all(_state_with_wallpaper(source), output_dir, "myhost", {"preferences"})

        assert any("hand-edit" in record.message for record in caplog.records)
        assert asset_path.read_bytes() == _JPEG_MAGIC

    def test_corrupt_meta_file_still_writes_asset(self, tmp_path: Path) -> None:
        """`_write_wallpaper_asset`'s `_read_host_meta` exception path (`meta = None`
        on a corrupt/unreadable `.mac2nix-meta.json`) is only reached when a wallpaper
        asset actually needs writing -- `test_corrupt_meta_file_handled_gracefully`
        (this module) covers the exception path in isolation but never with a
        wallpaper present, so the `meta = None` fallback inside this specific function
        was untested. The asset write itself must still succeed even though the
        hash-tracking/hand-edit-warning half of the function can't run without meta.
        """
        output_dir = tmp_path / "repo"
        host_dir = _register_fake_host(output_dir, "myhost")
        home, source = self._bundleable_wallpaper_source(tmp_path)
        (host_dir / ".mac2nix-meta.json").write_text("{not valid json")

        with patch("mac2nix.generators.preferences.Path.home", return_value=home):
            result = generate_all(_state_with_wallpaper(source), output_dir, "myhost", {"preferences"})

        assert result.ran == {"preferences"}
        asset_path = host_dir / "assets" / "wallpaper.jpg"
        assert asset_path.is_file()
        assert asset_path.read_bytes() == _JPEG_MAGIC


class TestGenerateAllSidecarWrites:
    """The sidecar can hold the only copy of the pins and the moved formulae, so a write never truncates it."""

    def test_a_failed_write_of_the_imports_hash_leaves_the_old_sidecar(self, tmp_path: Path) -> None:
        output_dir = tmp_path / "repo"
        host_dir = _register_fake_host(output_dir, "myhost")
        before = (host_dir / _META).read_text()

        with (
            patch("mac2nix.generators.write_atomic", side_effect=OSError("disk full")),
            pytest.raises(OSError, match="disk full"),
        ):
            generate_all(_full_state(), output_dir, "myhost", {"preferences"})

        assert (host_dir / _META).read_text() == before

    def test_the_wallpaper_hash_and_the_imports_hash_are_both_written_atomically(self, tmp_path: Path) -> None:
        output_dir = tmp_path / "repo"
        host_dir = _register_fake_host(output_dir, "myhost")
        home = tmp_path / "home"
        (home / "Pictures").mkdir(parents=True)
        source = home / "Pictures" / "sunset.jpg"
        source.write_bytes(_JPEG_MAGIC)
        written: list[Path] = []

        def spy(path: Path, text: str) -> None:
            written.append(path)
            write_atomic(path, text)

        with (
            patch("mac2nix.generators.preferences.Path.home", return_value=home),
            patch("mac2nix.generators.write_atomic", side_effect=spy),
        ):
            generate_all(_state_with_wallpaper(source), output_dir, "myhost", {"preferences"})

        assert written == [host_dir / _META, host_dir / _META]
        meta = json.loads((host_dir / _META).read_text())
        assert "wallpaper_asset_hash" in meta
        assert "generate_imports_hash" in meta


def _fish_shell() -> ShellConfig:
    return ShellConfig(
        shell_type="fish",
        config_source="set -gx EDITOR nvim\n",
        function_bodies={
            "greet": "function greet\n  echo hi\nend\n",
            "leaky": f"function leaky\n  echo {_TOKEN}\nend\n",
        },
    )


def _shell_state(shell: ShellConfig | None) -> SystemState:
    state = _full_state()
    return state.model_copy(update={"shell": shell})


class TestGenerateAllShell:
    def test_both_domains_are_written_and_imported(self, tmp_path: Path) -> None:
        output_dir = tmp_path / "repo"
        host_dir = _register_fake_host(output_dir, "myhost")

        result = generate_all(_shell_state(_fish_shell()), output_dir, "myhost", {"preferences", "shell"})

        assert result.ran == {"preferences", "shell"}
        assert result.skipped == {}
        assert result.unrecognized == frozenset()
        assert result.shell is not None
        assert (result.shell.ported_functions, result.shell.withheld) == (1, 1)
        assert (host_dir / "shell.nix").read_text() == result.shell.rendered
        imports = (host_dir / "configuration.nix").read_text()
        assert "./preferences.nix" in imports
        assert "./shell.nix" in imports

    def test_shell_alone_does_not_write_preferences(self, tmp_path: Path) -> None:
        output_dir = tmp_path / "repo"
        host_dir = _register_fake_host(output_dir, "myhost")

        result = generate_all(_shell_state(_fish_shell()), output_dir, "myhost", {"shell"})

        assert result.ran == {"shell"}
        assert (host_dir / "shell.nix").is_file()
        assert not (host_dir / "preferences.nix").exists()
        assert "./shell.nix" in (host_dir / "configuration.nix").read_text()
        assert "./preferences.nix" not in (host_dir / "configuration.nix").read_text()

    def test_unscanned_shell_skips_only_shell(self, tmp_path: Path) -> None:
        output_dir = tmp_path / "repo"
        host_dir = _register_fake_host(output_dir, "myhost")

        result = generate_all(_shell_state(None), output_dir, "myhost", {"preferences", "shell"})

        assert result.ran == {"preferences"}
        assert result.skipped == {"shell": "not scanned"}
        assert result.shell is None
        assert (host_dir / "preferences.nix").is_file()
        assert not (host_dir / "shell.nix").exists()

    @pytest.mark.parametrize("shell_type", ["zsh", "bash"])
    def test_a_login_shell_other_than_fish_is_skipped_with_the_reason(self, tmp_path: Path, shell_type: str) -> None:
        output_dir = tmp_path / "repo"
        host_dir = _register_fake_host(output_dir, "myhost")

        result = generate_all(_shell_state(ShellConfig(shell_type=shell_type)), output_dir, "myhost", {"shell"})

        assert result.ran == set()
        assert shell_type in result.skipped["shell"]
        assert "only fish is ported" in result.skipped["shell"]
        assert not (host_dir / "shell.nix").exists()

    @pytest.mark.parametrize("shell", [None, ShellConfig(shell_type="zsh"), ShellConfig(shell_type="fish")])
    def test_a_skip_says_that_an_earlier_shell_nix_is_still_imported(
        self, tmp_path: Path, shell: ShellConfig | None
    ) -> None:
        output_dir = tmp_path / "repo"
        host_dir = _register_fake_host(output_dir, "myhost")
        generate_all(_shell_state(_fish_shell()), output_dir, "myhost", {"shell"})

        result = generate_all(_shell_state(shell), output_dir, "myhost", {"shell"})

        assert result.skipped["shell"].endswith("; the shell.nix from an earlier run is still imported")
        assert "./shell.nix" in (host_dir / "configuration.nix").read_text()

    def test_a_scan_from_before_source_capture_is_skipped(self, tmp_path: Path) -> None:
        output_dir = tmp_path / "repo"
        host_dir = _register_fake_host(output_dir, "myhost")
        old_scan = ShellConfig.model_validate({"shell_type": "fish", "aliases": {"ll": "ls"}})

        result = generate_all(_shell_state(old_scan), output_dir, "myhost", {"shell"})

        assert result.ran == set()
        assert "predates" in result.skipped["shell"]
        assert "mac2nix scan" in result.skipped["shell"]
        assert not (host_dir / "shell.nix").exists()

    def test_a_scan_that_found_nothing_does_not_replace_an_earlier_shell_nix(self, tmp_path: Path) -> None:
        output_dir = tmp_path / "repo"
        host_dir = _register_fake_host(output_dir, "myhost")
        generate_all(_shell_state(_fish_shell()), output_dir, "myhost", {"shell"})
        earlier = (host_dir / "shell.nix").read_text()
        starship = ShellFramework(name="starship", path=Path("/h/.config/starship.toml"))
        empty = ShellConfig(shell_type="fish", config_source=None, frameworks=[starship])

        result = generate_all(_shell_state(empty), output_dir, "myhost", {"shell"})

        assert result.ran == set()
        assert result.skipped["shell"].startswith("no fish configuration was found in the scan")
        assert (host_dir / "shell.nix").read_text() == earlier

    @pytest.mark.parametrize(
        "found", [{"rc_files": [Path("/h/config.fish")]}, {"functions": ["big"]}, {"functions_unreadable": True}]
    )
    def test_a_scan_that_could_not_read_what_it_found_is_rendered_with_notes(
        self, tmp_path: Path, found: dict[str, Any]
    ) -> None:
        output_dir = tmp_path / "repo"
        host_dir = _register_fake_host(output_dir, "myhost")
        shell = ShellConfig(shell_type="fish", config_source=None, **found)

        result = generate_all(_shell_state(shell), output_dir, "myhost", {"shell"})

        assert result.ran == {"shell"}
        assert "# not ported: [not captured]" in (host_dir / "shell.nix").read_text()

    @pytest.mark.parametrize(
        ("found", "note"),
        [
            ({"conf_d_files": [Path("/h/conf.d/00-main.fish")]}, "conf.d snippets are not captured: 00-main.fish"),
            ({"frameworks": [ShellFramework(name="fisher")]}, "no direct nix-darwin equivalent: fisher"),
        ],
    )
    def test_a_setup_without_a_config_or_functions_is_rendered_with_what_is_not_carried(
        self, tmp_path: Path, found: dict[str, Any], note: str
    ) -> None:
        output_dir = tmp_path / "repo"
        host_dir = _register_fake_host(output_dir, "myhost")
        shell = ShellConfig(shell_type="fish", config_source=None, **found)

        result = generate_all(_shell_state(shell), output_dir, "myhost", {"shell"})

        assert result.ran == {"shell"}
        assert note in (host_dir / "shell.nix").read_text()

    def test_a_scan_file_round_trip_keeps_the_source_capture_marker(self, tmp_path: Path) -> None:
        output_dir = tmp_path / "repo"
        _register_fake_host(output_dir, "myhost")
        scan_file = tmp_path / "scan.json"
        _shell_state(ShellConfig(shell_type="fish", rc_files=[Path("/h/config.fish")])).to_json(scan_file)

        result = generate_all(SystemState.from_json(scan_file), output_dir, "myhost", {"shell"})

        assert result.ran == {"shell"}

    def test_repeat_with_no_domains_keeps_both_imports(self, tmp_path: Path) -> None:
        output_dir = tmp_path / "repo"
        host_dir = _register_fake_host(output_dir, "myhost")
        generate_all(_shell_state(_fish_shell()), output_dir, "myhost", {"preferences", "shell"})

        result = generate_all(_shell_state(_fish_shell()), output_dir, "myhost", set())

        assert result.ran == set()
        config_content = (host_dir / "configuration.nix").read_text()
        assert "./preferences.nix" in config_content
        assert "./shell.nix" in config_content

    def test_unrecognized_domain_is_reported_alongside_a_known_one(self, tmp_path: Path) -> None:
        output_dir = tmp_path / "repo"
        _register_fake_host(output_dir, "myhost")

        result = generate_all(_shell_state(_fish_shell()), output_dir, "myhost", {"shell", "bogus"})

        assert result.ran == {"shell"}
        assert result.unrecognized == frozenset({"bogus"})


# ---------------------------------------------------------------------------
# homebrew domain
# ---------------------------------------------------------------------------

_META = ".mac2nix-meta.json"


def _brew_state(**kwargs: Any) -> SystemState:
    """A scan holding Homebrew state; tap_urls is passed (even empty), as a current scan does."""
    kwargs.setdefault("tap_urls", {})
    return SystemState(hostname="h", macos_version="26.0", architecture="arm64", homebrew=HomebrewState(**kwargs))


def _repo(tmp_path: Path, *hosts: str) -> tuple[Path, list[Path]]:
    output_dir = tmp_path / "repo"
    init_framework(output_dir)
    return output_dir, [_register_fake_host(output_dir, host) for host in hosts]


def _snapshot(output_dir: Path) -> dict[str, bytes]:
    return {str(p.relative_to(output_dir)): p.read_bytes() for p in sorted(output_dir.rglob("*")) if p.is_file()}


def _sidecar(host_dir: Path) -> dict[str, Any]:
    return json.loads((host_dir / _META).read_text())


def _flake_inputs(output_dir: Path) -> str:
    text = (output_dir / "flake.nix").read_text()
    return text[text.index("# MAC2NIX:TAPS:BEGIN") : text.index("# MAC2NIX:TAPS:END")]


_HOMEBREW_FILES = ("homebrew-packages.nix", "packages.nix", "homebrew-migration-report.json")


class TestGenerateAllHomebrew:
    def test_all_three_domains_write_every_file_and_import(self, tmp_path: Path) -> None:
        output_dir, [host_dir] = _repo(tmp_path, "myhost")
        state = _full_state()
        state.shell = _fish_shell()
        state.homebrew = HomebrewState(tap_urls={}, formulae=_formulae("node", "pyenv"))

        result = generate_all(state, output_dir, "myhost", {"preferences", "shell", "homebrew"})

        assert result.ran == {"preferences", "shell", "homebrew"}
        assert result.skipped == {}
        for name in ("preferences.nix", "shell.nix", *_HOMEBREW_FILES):
            assert (host_dir / name).is_file(), name
        config = (host_dir / "configuration.nix").read_text()
        for name in ("preferences.nix", "shell.nix", "homebrew-packages.nix"):
            assert f"./{name}" in config

    def test_homebrew_alone(self, tmp_path: Path) -> None:
        output_dir, [host_dir] = _repo(tmp_path, "myhost")
        state = _brew_state(taps=["acme/tools"], formulae=_formulae("node", "pyenv"))

        result = generate_all(state, output_dir, "myhost", {"homebrew"})

        assert result.ran == {"homebrew"}
        assert result.skipped == {}
        assert result.homebrew_taps == {"acme/tools": "github:acme/homebrew-tools"}
        assert result.homebrew_report == host_dir / "homebrew-migration-report.json"
        assert json.loads((host_dir / "homebrew-migration-report.json").read_text()) == result.homebrew_audit_manifest
        assert {e["name"] for e in result.homebrew_audit_manifest or []} == {"node", "pyenv"}
        assert not (host_dir / "preferences.nix").exists()
        assert not (host_dir / "shell.nix").exists()
        config = (host_dir / "configuration.nix").read_text()
        assert "./homebrew-packages.nix" in config
        assert "./preferences.nix" not in config
        assert "pkgs.nodejs" in (host_dir / "packages.nix").read_text()
        assert _sidecar(host_dir)["homebrew_taps"] == {"acme/tools": "github:acme/homebrew-tools"}

    def test_an_unknown_domain_is_reported_beside_homebrew(self, tmp_path: Path) -> None:
        output_dir, _hosts = _repo(tmp_path, "myhost")

        result = generate_all(_brew_state(formulae=_formulae("pyenv")), output_dir, "myhost", {"homebrew", "bogus"})

        assert result.ran == {"homebrew"}
        assert result.unrecognized == frozenset({"bogus"})

    def test_a_rerun_with_no_domains_keeps_all_three_imports(self, tmp_path: Path) -> None:
        output_dir, [host_dir] = _repo(tmp_path, "myhost")
        state = _full_state()
        state.shell = _fish_shell()
        state.homebrew = HomebrewState(tap_urls={}, formulae=_formulae("pyenv"))
        generate_all(state, output_dir, "myhost", {"preferences", "shell", "homebrew"})

        result = generate_all(state, output_dir, "myhost", set())

        assert result.ran == set()
        config = (host_dir / "configuration.nix").read_text()
        for name in ("preferences.nix", "shell.nix", "homebrew-packages.nix"):
            assert f"./{name}" in config

    @pytest.mark.parametrize(
        ("scenario", "expected_reason"),
        [
            ("not_scanned", "not scanned"),
            ("older_scan", "predates Homebrew tap capture"),
            ("no_packages", "no Homebrew packages were found in the scan"),
            ("unreadable", "could not read Homebrew's services and pins; scan again"),
            ("no_taps_block", "MAC2NIX:TAPS block"),
        ],
    )
    @pytest.mark.parametrize("earlier", [True, False])
    def test_a_skipped_domain_writes_nothing_and_names_the_earlier_file(
        self, tmp_path: Path, scenario: str, expected_reason: str, *, earlier: bool
    ) -> None:
        output_dir, [host_dir] = _repo(tmp_path, "myhost")
        if earlier:
            generate_all(_brew_state(formulae=_formulae("node", "pyenv")), output_dir, "myhost", {"homebrew"})
        if scenario == "no_taps_block":
            flake = output_dir / "flake.nix"
            flake.write_text(
                flake.read_text().replace("# MAC2NIX:TAPS:BEGIN", "# x").replace("# MAC2NIX:TAPS:END", "# y")
            )
        state = {
            "not_scanned": SystemState(hostname="h", macos_version="26.0", architecture="arm64"),
            "older_scan": SystemState(
                hostname="h",
                macos_version="26.0",
                architecture="arm64",
                homebrew=HomebrewState(formulae=_formulae("node")),
            ),
            "no_packages": _brew_state(taps=["acme/tools"]),
            "unreadable": _brew_state(formulae=_formulae("node"), unreadable=["services", "pins"]),
            "no_taps_block": _brew_state(formulae=_formulae("node")),
        }[scenario]
        before = _snapshot(output_dir)

        result = generate_all(state, output_dir, "myhost", {"homebrew"})

        assert result.ran == set()
        assert result.homebrew_audit_manifest is None
        assert result.homebrew_report is None
        reason = result.skipped["homebrew"]
        assert ("homebrew-packages.nix" in reason) is earlier
        assert expected_reason in reason
        after = _snapshot(output_dir)
        assert after["flake.nix"] == before["flake.nix"]
        if earlier:
            assert after == before
        else:
            assert not any((host_dir / name).exists() for name in _HOMEBREW_FILES)
            sidecar = _sidecar(host_dir)
            assert "homebrew_taps" not in sidecar
            assert "homebrew_migrated" not in sidecar

    def test_an_empty_scan_is_reported_before_the_unreadable_parts(self, tmp_path: Path) -> None:
        output_dir, _hosts = _repo(tmp_path, "myhost")

        result = generate_all(_brew_state(unreadable=["services"]), output_dir, "myhost", {"homebrew"})

        assert "no Homebrew packages were found" in result.skipped["homebrew"]

    def test_a_left_over_packages_file_alone_is_named_in_the_skip_reason(self, tmp_path: Path) -> None:
        output_dir, [host_dir] = _repo(tmp_path, "myhost")
        (host_dir / "packages.nix").write_text("{ }\n")

        result = generate_all(
            SystemState(hostname="h", macos_version="26.0", architecture="arm64"), output_dir, "myhost", {"homebrew"}
        )

        assert "packages.nix" in result.skipped["homebrew"]
        assert "homebrew-packages.nix" not in result.skipped["homebrew"]


class TestGenerateAllHomebrewTaps:
    def test_generating_one_host_keeps_the_other_hosts_inputs(self, tmp_path: Path) -> None:
        output_dir, [dir_a, dir_b] = _repo(tmp_path, "hosta", "hostb")
        generate_all(_brew_state(taps=["acme/tools"], formulae=_formulae("pyenv")), output_dir, "hosta", {"homebrew"})
        generate_all(_brew_state(taps=["acme/extra"], formulae=_formulae("pyenv")), output_dir, "hostb", {"homebrew"})

        block = _flake_inputs(output_dir)
        name_tools = tap_input_name("acme/tools", "github:acme/homebrew-tools")
        name_extra = tap_input_name("acme/extra", "github:acme/homebrew-extra")
        assert name_tools in block
        assert name_extra in block
        assert f"inputs.{json.dumps(name_tools)}" in (dir_a / "homebrew-packages.nix").read_text()
        assert f"inputs.{json.dumps(name_extra)}" in (dir_b / "homebrew-packages.nix").read_text()

        generate_all(_brew_state(taps=[], formulae=_formulae("pyenv")), output_dir, "hosta", {"homebrew"})

        block = _flake_inputs(output_dir)
        assert name_tools not in block
        assert name_extra in block

    def test_two_hosts_with_different_refs_for_one_tap_each_name_their_own_input(self, tmp_path: Path) -> None:
        output_dir, [dir_a, dir_b] = _repo(tmp_path, "hosta", "hostb")
        generate_all(_brew_state(taps=["acme/tools"], formulae=_formulae("pyenv")), output_dir, "hosta", {"homebrew"})
        custom = "https://git.example.com/acme/tools"
        generate_all(
            _brew_state(taps=["acme/tools"], tap_urls={"acme/tools": custom}, formulae=_formulae("pyenv")),
            output_dir,
            "hostb",
            {"homebrew"},
        )

        ref_a = "github:acme/homebrew-tools"
        ref_b = f"git+{custom}"
        name_a, name_b = tap_input_name("acme/tools", ref_a), tap_input_name("acme/tools", ref_b)
        block = _flake_inputs(output_dir)
        assert f"url = {json.dumps(ref_a)}" in block
        assert f"url = {json.dumps(ref_b)}" in block
        assert json.dumps(name_a) in (dir_a / "homebrew-packages.nix").read_text()
        assert json.dumps(name_b) in (dir_b / "homebrew-packages.nix").read_text()
        assert json.dumps(name_b) not in (dir_a / "homebrew-packages.nix").read_text()

    def test_a_recorded_ref_is_kept_for_a_tap_without_a_git_remote(self, tmp_path: Path) -> None:
        output_dir, [host_dir] = _repo(tmp_path, "myhost")
        recorded = "git+https://git.example.com/acme/tools"
        meta = _sidecar(host_dir)
        meta["homebrew_taps"] = {"acme/tools": recorded}
        (host_dir / _META).write_text(json.dumps(meta))

        result = generate_all(
            _brew_state(taps=["acme/tools"], tap_urls={"acme/tools": ""}, formulae=_formulae("pyenv")),
            output_dir,
            "myhost",
            {"homebrew"},
        )

        assert result.homebrew_taps == {"acme/tools": recorded}
        assert result.homebrew_kept_taps == frozenset({"acme/tools"})
        assert result.homebrew_lost_taps == {}

    def test_a_tap_whose_remote_can_no_longer_be_read_is_reported_with_its_old_ref(self, tmp_path: Path) -> None:
        output_dir, [host_dir] = _repo(tmp_path, "myhost")
        recorded = "git+https://git.example.com/acme/tools"
        meta = _sidecar(host_dir)
        meta["homebrew_taps"] = {"acme/tools": recorded, "acme/gone": "github:acme/homebrew-gone"}
        (host_dir / _META).write_text(json.dumps(meta))

        result = generate_all(
            _brew_state(taps=["acme/tools"], tap_urls={"acme/tools": None}, formulae=_formulae("pyenv")),
            output_dir,
            "myhost",
            {"homebrew"},
        )

        assert result.homebrew_taps == {}
        assert result.homebrew_kept_taps == frozenset()
        assert result.homebrew_lost_taps == {"acme/tools": recorded}
        assert _sidecar(host_dir)["homebrew_taps"] == {}

    def test_a_failure_in_the_taps_step_restores_the_sidecar_and_writes_no_file(self, tmp_path: Path) -> None:
        output_dir, [host_dir] = _repo(tmp_path, "myhost")
        flake = output_dir / "flake.nix"
        # Both markers still occur, so the domain runs, but the block cannot be rebuilt.
        flake.write_text(
            flake.read_text().replace("# MAC2NIX:TAPS:BEGIN", "# MAC2NIX:TAPS:BEGIN\n    # MAC2NIX:TAPS:BEGIN", 1)
        )
        before = _snapshot(output_dir)

        with pytest.raises(GenerateError, match="MAC2NIX:TAPS"):
            generate_all(
                _brew_state(taps=["acme/tools"], formulae=_formulae("node")), output_dir, "myhost", {"homebrew"}
            )

        assert _snapshot(output_dir) == before
        assert not any((host_dir / name).exists() for name in _HOMEBREW_FILES)

    def test_an_unexpected_error_in_the_taps_step_also_restores_the_sidecar(self, tmp_path: Path) -> None:
        output_dir, [host_dir] = _repo(tmp_path, "myhost")
        before = _snapshot(output_dir)

        with (
            patch("mac2nix.generators.rebuild_taps_block", side_effect=OSError("disk full")),
            pytest.raises(OSError, match="disk full"),
        ):
            generate_all(
                _brew_state(taps=["acme/tools"], formulae=_formulae("node")), output_dir, "myhost", {"homebrew"}
            )

        assert _snapshot(output_dir) == before
        assert not any((host_dir / name).exists() for name in _HOMEBREW_FILES)

    def test_a_failed_sidecar_write_leaves_the_old_sidecar(self, tmp_path: Path) -> None:
        output_dir, [host_dir] = _repo(tmp_path, "myhost")
        before = _snapshot(output_dir)

        with (
            patch("mac2nix.generators.write_atomic", side_effect=OSError("disk full")),
            pytest.raises(OSError, match="disk full"),
        ):
            generate_all(_brew_state(formulae=_formulae("node")), output_dir, "myhost", {"homebrew"})

        assert _snapshot(output_dir) == before
        assert not any((host_dir / name).exists() for name in _HOMEBREW_FILES)

    def test_a_second_run_over_the_same_state_changes_nothing_and_warns_about_nothing(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        output_dir, _hosts = _repo(tmp_path, "myhost")
        state = _brew_state(taps=["acme/tools"], formulae=_formulae("node", "pyenv"), casks=[BrewCask(name="app")])
        generate_all(state, output_dir, "myhost", {"homebrew"})
        before = _snapshot(output_dir)

        with caplog.at_level(logging.WARNING):
            generate_all(state, output_dir, "myhost", {"homebrew"})

        assert _snapshot(output_dir) == before
        assert caplog.records == []

    @pytest.mark.parametrize("content", ["{not json", "[]", '"text"', ""])
    def test_a_corrupt_sidecar_is_a_generate_error(self, tmp_path: Path, content: str) -> None:
        output_dir, [host_dir] = _repo(tmp_path, "myhost")
        (host_dir / _META).write_text(content)
        before = _snapshot(output_dir)

        with pytest.raises(GenerateError):
            generate_all(_brew_state(formulae=_formulae("node")), output_dir, "myhost", {"homebrew"})

        assert _snapshot(output_dir) == before

    def test_another_hosts_bad_pin_is_a_generate_error_that_leaves_this_host_untouched(self, tmp_path: Path) -> None:
        output_dir, [dir_a, dir_b] = _repo(tmp_path, "hosta", "hostb")
        meta = _sidecar(dir_b)
        meta["homebrew_taps"] = {"acme/tools": "path:/zzz-secret"}
        (dir_b / _META).write_text(json.dumps(meta))
        before = _snapshot(output_dir)

        with pytest.raises(GenerateError) as excinfo:
            generate_all(_brew_state(formulae=_formulae("node")), output_dir, "hosta", {"homebrew"})

        assert "zzz-secret" not in str(excinfo.value)
        assert _snapshot(output_dir) == before
        assert not (dir_a / "homebrew-packages.nix").exists()


class TestGenerateAllHomebrewScanFile:
    def test_a_scan_written_to_json_and_read_back_runs(self, tmp_path: Path) -> None:
        output_dir, [host_dir] = _repo(tmp_path, "myhost")
        scan = tmp_path / "scan.json"
        _brew_state(
            taps=["acme/tools", "acme/local"],
            tap_urls={"acme/local": None},
            formulae=_formulae("node", "pyenv"),
        ).to_json(scan)

        result = generate_all(SystemState.from_json(scan), output_dir, "myhost", {"homebrew"})

        assert result.ran == {"homebrew"}
        assert list(result.homebrew_taps) == ["acme/tools"]
        assert "acme/local" in (host_dir / "homebrew-packages.nix").read_text()

    def test_an_older_scan_file_without_tap_urls_is_skipped_with_the_reason(self, tmp_path: Path) -> None:
        output_dir, [host_dir] = _repo(tmp_path, "myhost")
        scan = tmp_path / "scan.json"
        _brew_state(taps=["acme/tools"], formulae=_formulae("node")).to_json(scan)
        data = json.loads(scan.read_text())
        del data["homebrew"]["tap_urls"]
        scan.write_text(json.dumps(data))

        result = generate_all(SystemState.from_json(scan), output_dir, "myhost", {"homebrew"})

        assert result.ran == set()
        assert "predates Homebrew tap capture" in result.skipped["homebrew"]
        assert not (host_dir / "homebrew-packages.nix").exists()

    def test_a_scan_file_from_before_the_unreadable_field_is_treated_as_complete(self, tmp_path: Path) -> None:
        output_dir, [host_dir] = _repo(tmp_path, "myhost")
        scan = tmp_path / "scan.json"
        _brew_state(formulae=_formulae("node")).to_json(scan)
        data = json.loads(scan.read_text())
        del data["homebrew"]["unreadable"]
        scan.write_text(json.dumps(data))

        result = generate_all(SystemState.from_json(scan), output_dir, "myhost", {"homebrew"})

        assert result.ran == {"homebrew"}
        assert (host_dir / "homebrew-packages.nix").is_file()


class TestGenerateAllHomebrewMovedEarlier:
    @staticmethod
    def _packages(host_dir: Path) -> str:
        return (host_dir / "packages.nix").read_text()

    @staticmethod
    def _entry(result: Any, name: str) -> dict[str, Any]:
        return next(e for e in result.homebrew_audit_manifest if e["kind"] == "formula" and e["name"] == name)

    def test_the_sidecar_records_the_formulae_that_moved(self, tmp_path: Path) -> None:
        output_dir, [host_dir] = _repo(tmp_path, "myhost")

        generate_all(_brew_state(formulae=_formulae("node", "ripgrep", "pyenv")), output_dir, "myhost", {"homebrew"})

        assert sorted(_sidecar(host_dir)["homebrew_migrated"]) == ["node", "ripgrep"]

    def test_a_formula_uninstalled_since_stays_in_packages_and_is_marked(self, tmp_path: Path) -> None:
        output_dir, [host_dir] = _repo(tmp_path, "myhost")
        generate_all(_brew_state(formulae=_formulae("node", "ripgrep")), output_dir, "myhost", {"homebrew"})

        result = generate_all(_brew_state(formulae=_formulae("node", "pyenv")), output_dir, "myhost", {"homebrew"})

        assert "pkgs.ripgrep" in self._packages(host_dir)
        assert "pkgs.nodejs" in self._packages(host_dir)
        assert self._entry(result, "ripgrep")["moved_earlier"] is True
        assert self._entry(result, "node")["moved_earlier"] is False
        assert sorted(_sidecar(host_dir)["homebrew_migrated"]) == ["node", "ripgrep"]

    def test_a_formula_the_scan_still_contains_follows_the_scan(self, tmp_path: Path) -> None:
        output_dir, [host_dir] = _repo(tmp_path, "myhost")
        generate_all(_brew_state(formulae=_formulae("node", "ripgrep")), output_dir, "myhost", {"homebrew"})
        pinned = BrewFormula(name="ripgrep", pinned=True)

        result = generate_all(
            _brew_state(formulae=[BrewFormula(name="node"), pinned]), output_dir, "myhost", {"homebrew"}
        )

        assert "pkgs.ripgrep" not in self._packages(host_dir)
        assert self._entry(result, "ripgrep")["exclude_reason"] == "pinned"
        assert _sidecar(host_dir)["homebrew_migrated"] == ["node"]

    def test_a_kept_attribute_counts_in_the_multiple_versions_rule(self, tmp_path: Path) -> None:
        output_dir, [host_dir] = _repo(tmp_path, "myhost")
        generate_all(_brew_state(formulae=_formulae("python@3.13")), output_dir, "myhost", {"homebrew"})

        result = generate_all(_brew_state(formulae=_formulae("python@3.12")), output_dir, "myhost", {"homebrew"})

        assert self._entry(result, "python@3.12")["exclude_reason"] == "multiple_versions"
        assert "pkgs.python312" not in self._packages(host_dir)

    @pytest.mark.parametrize(
        "value",
        ["zzz-secret", ["a b zzz-secret"], [1], ['zzz"secret'], ["a/b"], {"zzz-secret": 1}],
    )
    def test_invalid_recorded_data_is_a_generate_error_without_the_value(self, tmp_path: Path, value: Any) -> None:
        output_dir, [host_dir] = _repo(tmp_path, "myhost")
        meta = _sidecar(host_dir)
        meta["homebrew_migrated"] = value
        (host_dir / _META).write_text(json.dumps(meta))
        before = _snapshot(output_dir)

        with pytest.raises(GenerateError) as excinfo:
            generate_all(_brew_state(formulae=_formulae("node")), output_dir, "myhost", {"homebrew"})

        assert "zzz" not in str(excinfo.value)
        assert _snapshot(output_dir) == before

    def test_the_whole_life_of_a_moved_formula(self, tmp_path: Path) -> None:
        """Run, uninstall from Homebrew, rescan, reinstall by hand, add a same-named cask, delete the name."""
        output_dir, [host_dir] = _repo(tmp_path, "myhost")
        moved = lambda: _sidecar(host_dir)["homebrew_migrated"]  # noqa: E731

        first = generate_all(
            _brew_state(formulae=_formulae("jq", "ripgrep", "pyenv")), output_dir, "myhost", {"homebrew"}
        )
        assert moved() == ["jq", "ripgrep"]
        assert self._entry(first, "jq")["moved_earlier"] is False

        # Both were uninstalled from Homebrew: the scan no longer has them, packages.nix keeps them.
        second = generate_all(_brew_state(formulae=_formulae("pyenv")), output_dir, "myhost", {"homebrew"})
        assert "pkgs.jq" in self._packages(host_dir)
        assert "pkgs.ripgrep" in self._packages(host_dir)
        assert [self._entry(second, n)["moved_earlier"] for n in ("jq", "ripgrep")] == [True, True]
        assert moved() == ["jq", "ripgrep"]

        # ripgrep is installed by hand again: the scan has it, and its result follows the scan.
        third = generate_all(_brew_state(formulae=_formulae("pyenv", "ripgrep")), output_dir, "myhost", {"homebrew"})
        assert self._entry(third, "ripgrep")["moved_earlier"] is False
        assert self._entry(third, "jq")["moved_earlier"] is True
        assert moved() == ["jq", "ripgrep"]

        # A cask named jq appears: the recorded formula no longer qualifies, and the report says why.
        fourth = generate_all(
            _brew_state(formulae=_formulae("pyenv", "ripgrep"), casks=[BrewCask(name="jq")]),
            output_dir,
            "myhost",
            {"homebrew"},
        )
        jq = self._entry(fourth, "jq")
        assert (jq["moved_earlier"], jq["migrated"], jq["exclude_reason"]) == (True, False, "cask_pairing")
        assert "pkgs.jq" not in self._packages(host_dir)
        assert "pkgs.ripgrep" in self._packages(host_dir)
        assert moved() == ["ripgrep"]

        # The user deletes the name from the sidecar: ripgrep leaves packages.nix on the next run.
        meta = _sidecar(host_dir)
        meta["homebrew_migrated"] = []
        (host_dir / _META).write_text(json.dumps(meta))
        generate_all(_brew_state(formulae=_formulae("pyenv")), output_dir, "myhost", {"homebrew"})
        assert "pkgs.ripgrep" not in self._packages(host_dir)
        assert moved() == []

    def test_a_scan_with_no_packages_changes_nothing_and_says_how_to_drop_a_tool(self, tmp_path: Path) -> None:
        output_dir, _hosts = _repo(tmp_path, "myhost")
        generate_all(_brew_state(formulae=_formulae("ripgrep")), output_dir, "myhost", {"homebrew"})
        before = _snapshot(output_dir)

        result = generate_all(_brew_state(), output_dir, "myhost", {"homebrew"})

        assert _snapshot(output_dir) == before
        assert "edit packages.nix by hand" in result.skipped["homebrew"]
        assert "delete its name from homebrew_migrated in .mac2nix-meta.json" in result.skipped["homebrew"]

    def test_the_hint_to_edit_packages_is_only_for_an_empty_scan_and_an_existing_packages_file(
        self, tmp_path: Path
    ) -> None:
        output_dir, [host_dir] = _repo(tmp_path, "myhost")
        empty = generate_all(_brew_state(), output_dir, "myhost", {"homebrew"})
        assert "by hand" not in empty.skipped["homebrew"]

        (host_dir / "packages.nix").write_text("{ }\n")
        older = SystemState(
            hostname="h", macos_version="26.0", architecture="arm64", homebrew=HomebrewState(formulae=_formulae("node"))
        )
        assert "by hand" not in generate_all(older, output_dir, "myhost", {"homebrew"}).skipped["homebrew"]
        assert "by hand" in generate_all(_brew_state(), output_dir, "myhost", {"homebrew"}).skipped["homebrew"]


class TestGenerateAllSymlinks:
    """A generated file that is a symlink is refused, so its target is never overwritten."""

    @staticmethod
    def _state() -> SystemState:
        state = _full_state()
        state.shell = _fish_shell()
        state.homebrew = HomebrewState(taps=["acme/tools"], tap_urls={}, formulae=_formulae("node", "pyenv"))
        return state

    @pytest.mark.parametrize("name", ["preferences.nix", "shell.nix", *_HOMEBREW_FILES, "configuration.nix", _META])
    def test_a_symlinked_host_file_is_refused(self, tmp_path: Path, name: str) -> None:
        output_dir, [host_dir] = _repo(tmp_path, "myhost")
        path = host_dir / name
        outside = tmp_path / "outside"
        outside.write_text(path.read_text() if path.exists() else "unrelated")
        path.unlink(missing_ok=True)
        path.symlink_to(outside)
        before = outside.read_text()

        with pytest.raises(GenerateError, match="symlink"):
            generate_all(self._state(), output_dir, "myhost", {"preferences", "shell", "homebrew"})

        assert outside.read_text() == before
        assert path.is_symlink()

    @pytest.mark.parametrize("name", [*_HOMEBREW_FILES, "../../../flake.nix", "../../../.mac2nix-state.json"])
    def test_a_symlink_stops_homebrew_before_it_changes_anything(self, tmp_path: Path, name: str) -> None:
        output_dir, [host_dir] = _repo(tmp_path, "myhost")
        path = host_dir / name
        outside = tmp_path / "outside"
        outside.write_text(path.read_text() if path.exists() else "unrelated")
        path.unlink(missing_ok=True)
        path.symlink_to(outside)
        before = _snapshot(output_dir)

        with pytest.raises(GenerateError, match="symlink"):
            generate_all(self._state(), output_dir, "myhost", {"homebrew"})

        assert _snapshot(output_dir) == before

    def test_a_dangling_symlink_is_refused(self, tmp_path: Path) -> None:
        output_dir, [host_dir] = _repo(tmp_path, "myhost")
        outside = tmp_path / "outside"
        (host_dir / "preferences.nix").symlink_to(outside)

        with pytest.raises(GenerateError, match="symlink"):
            generate_all(_full_state(), output_dir, "myhost", {"preferences"})

        assert not outside.exists()

    @pytest.mark.parametrize("rel", ["hosts", "hosts/darwin", "hosts/darwin/myhost"])
    def test_a_host_directory_that_is_a_symlink_is_refused(self, tmp_path: Path, rel: str) -> None:
        output_dir, [_host_dir] = _repo(tmp_path, "myhost")
        target_dir = output_dir / rel
        outside = tmp_path / "outside"
        target_dir.rename(outside)
        target_dir.symlink_to(outside)
        before = _snapshot(outside)

        with pytest.raises(GenerateError, match="symlink"):
            generate_all(_full_state(), output_dir, "myhost", {"preferences"})

        assert _snapshot(outside) == before

    @pytest.mark.parametrize("linked", ["assets", "assets/wallpaper.jpg"])
    def test_a_symlinked_wallpaper_asset_is_refused(self, tmp_path: Path, linked: str) -> None:
        output_dir, [host_dir] = _repo(tmp_path, "myhost")
        source = tmp_path / "home" / "Pictures" / "sunset.jpg"
        source.parent.mkdir(parents=True)
        source.write_bytes(_JPEG_MAGIC)
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "wallpaper.jpg").write_bytes(b"unrelated")
        link = host_dir / linked
        link.parent.mkdir(exist_ok=True)
        link.symlink_to(outside if linked == "assets" else outside / "wallpaper.jpg")

        with (
            patch("mac2nix.generators.preferences.Path.home", return_value=tmp_path / "home"),
            pytest.raises(GenerateError, match="symlink"),
        ):
            generate_all(_state_with_wallpaper(source), output_dir, "myhost", {"preferences"})

        assert (outside / "wallpaper.jpg").read_bytes() == b"unrelated"


class TestGenerateAllMissingSidecar:
    def test_homebrew_stops_when_another_host_lost_its_sidecar(self, tmp_path: Path) -> None:
        output_dir, [dir_a, _dir_b] = _repo(tmp_path, "hosta", "hostb")
        generate_all(_brew_state(taps=["acme/tools"], formulae=_formulae("pyenv")), output_dir, "hosta", {"homebrew"})
        (dir_a / _META).unlink()
        before = _snapshot(output_dir)

        with pytest.raises(GenerateError, match="hosta"):
            generate_all(_brew_state(formulae=_formulae("pyenv")), output_dir, "hostb", {"homebrew"})

        assert _snapshot(output_dir) == before

    def test_homebrew_stops_when_a_new_tap_url_only_mentions_the_lost_input(self, tmp_path: Path) -> None:
        output_dir, [dir_a, _dir_b] = _repo(tmp_path, "hosta", "hostb")
        generate_all(_brew_state(taps=["acme/tools"], formulae=_formulae("pyenv")), output_dir, "hosta", {"homebrew"})
        (dir_a / _META).unlink()
        before = _snapshot(output_dir)
        url = f"https://git.example.com/x/{tap_input_name('acme/tools', 'github:acme/homebrew-tools')}"
        state = _brew_state(taps=["other/tap"], tap_urls={"other/tap": url}, formulae=_formulae("pyenv"))

        with pytest.raises(GenerateError, match="hosta"):
            generate_all(state, output_dir, "hostb", {"homebrew"})

        assert _snapshot(output_dir) == before

    @pytest.mark.parametrize("module", ["brew-local.nix", "brew/local.nix", "../../../modules/darwin/brew-local.nix"])
    def test_homebrew_stops_when_the_lost_input_is_used_by_another_module(self, tmp_path: Path, module: str) -> None:
        output_dir, [dir_a, _dir_b] = _repo(tmp_path, "hosta", "hostb")
        generate_all(_brew_state(taps=["acme/tools"], formulae=_formulae("pyenv")), output_dir, "hosta", {"homebrew"})
        (dir_a / module).parent.mkdir(exist_ok=True)
        (dir_a / "homebrew-packages.nix").rename(dir_a / module)
        config = dir_a / "configuration.nix"
        config.write_text(config.read_text().replace("./homebrew-packages.nix", f"./{module}"))
        (dir_a / _META).unlink()
        before = _snapshot(output_dir)

        with pytest.raises(GenerateError, match="hosta"):
            generate_all(_brew_state(formulae=_formulae("pyenv")), output_dir, "hostb", {"homebrew"})

        assert _snapshot(output_dir) == before

    def test_an_unused_tap_still_leaves_the_flake_when_a_sidecar_is_missing(self, tmp_path: Path) -> None:
        output_dir, [dir_a, _dir_b] = _repo(tmp_path, "hosta", "hostb")
        generate_all(_brew_state(taps=["acme/tools"], formulae=_formulae("pyenv")), output_dir, "hostb", {"homebrew"})
        (dir_a / _META).unlink()

        generate_all(_brew_state(formulae=_formulae("pyenv")), output_dir, "hostb", {"homebrew"})

        assert "tap_acme_tools" not in _flake_inputs(output_dir)
