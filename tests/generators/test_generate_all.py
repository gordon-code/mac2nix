"""Tests for generate_all() -- the preferences-scoped foundation of the `generate` orchestrator."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from mac2nix.generators import GenerateError, generate_all
from mac2nix.models.preferences import PreferencesDomain, PreferencesResult
from mac2nix.models.services import ShellConfig, ShellFramework
from mac2nix.models.system import SystemConfig
from mac2nix.models.system_state import SystemState
from tests._generate_helpers import _register_fake_host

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
