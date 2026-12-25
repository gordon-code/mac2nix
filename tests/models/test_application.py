"""Tests for application and homebrew models."""

import json
from pathlib import Path

import pytest

from mac2nix.models import (
    AppSource,
    BrewCask,
    BrewFormula,
    HomebrewState,
    InstalledApp,
    MasApp,
)


class TestInstalledApp:
    def test_appstore_app(self):
        app = InstalledApp(
            name="Xcode",
            bundle_id="com.apple.dt.Xcode",
            path=Path("/Applications/Xcode.app"),
            version="16.2",
            source=AppSource.APPSTORE,
        )
        assert app.name == "Xcode"
        assert app.source == AppSource.APPSTORE
        assert app.bundle_id == "com.apple.dt.Xcode"

    def test_cask_app(self):
        app = InstalledApp(
            name="Firefox",
            bundle_id="org.mozilla.firefox",
            path=Path("/Applications/Firefox.app"),
            version="135.0",
            source=AppSource.CASK,
        )
        assert app.source == AppSource.CASK

    def test_manual_app_minimal(self):
        app = InstalledApp(
            name="CustomTool",
            path=Path("/Applications/CustomTool.app"),
            source=AppSource.MANUAL,
        )
        assert app.source == AppSource.MANUAL
        assert app.bundle_id is None
        assert app.version is None


class TestHomebrewState:
    def test_full_state(self):
        state = HomebrewState(
            taps=["homebrew/core", "homebrew/cask"],
            formulae=[
                BrewFormula(name="git", version="2.47.0"),
                BrewFormula(name="ripgrep"),
            ],
            casks=[
                BrewCask(name="firefox", version="135.0"),
            ],
            mas_apps=[
                MasApp(name="Xcode", app_id=497799835, version="16.2"),
            ],
        )
        assert len(state.taps) == 2
        assert len(state.formulae) == 2
        assert state.formulae[0].name == "git"
        assert state.formulae[1].version is None
        assert state.casks[0].name == "firefox"
        assert state.mas_apps[0].app_id == 497799835

    def test_empty_defaults(self):
        state = HomebrewState()
        assert state.taps == []
        assert state.formulae == []
        assert state.casks == []
        assert state.mas_apps == []

    def test_json_roundtrip(self):
        original = HomebrewState(
            taps=["homebrew/core"],
            formulae=[BrewFormula(name="git", version="2.47.0")],
            casks=[BrewCask(name="firefox")],
            mas_apps=[MasApp(name="Xcode", app_id=497799835)],
        )
        json_str = original.model_dump_json()
        restored = HomebrewState.model_validate_json(json_str)
        assert restored.taps == ["homebrew/core"]
        assert restored.formulae[0].name == "git"
        assert restored.formulae[0].version == "2.47.0"
        assert restored.casks[0].name == "firefox"
        assert restored.mas_apps[0].app_id == 497799835


class TestTapUrls:
    def test_default_is_empty_and_not_set(self):
        state = HomebrewState()
        assert state.tap_urls == {}
        assert "tap_urls" not in state.model_fields_set

    def test_roundtrip_keeps_every_state_and_marks_the_field_set(self):
        original = HomebrewState(
            taps=["acme/tools", "acme/local", "acme/unchecked", "acme/default"],
            tap_urls={"acme/tools": "https://git.example.com/acme/tools", "acme/local": "", "acme/unchecked": None},
        )
        restored = HomebrewState.model_validate_json(original.model_dump_json())

        assert restored.tap_urls == {
            "acme/tools": "https://git.example.com/acme/tools",
            "acme/local": "",
            "acme/unchecked": None,
        }
        assert "acme/local" in restored.tap_urls
        assert "acme/default" not in restored.tap_urls
        assert "tap_urls" in restored.model_fields_set

    def test_empty_captured_value_survives_a_roundtrip(self):
        restored = HomebrewState.model_validate_json(HomebrewState(tap_urls={}).model_dump_json())
        assert "tap_urls" in restored.model_fields_set

    def test_scan_from_before_the_field_existed_does_not_have_it_set(self):
        dumped = json.loads(HomebrewState(taps=["homebrew/core"]).model_dump_json())
        del dumped["tap_urls"]
        restored = HomebrewState.model_validate_json(json.dumps(dumped))

        assert restored.tap_urls == {}
        assert "tap_urls" not in restored.model_fields_set


class TestBrewOptionFields:
    @pytest.mark.parametrize("link", [True, False, None])
    def test_formula_link_roundtrip(self, link):
        restored = BrewFormula.model_validate_json(BrewFormula(name="widget", link=link).model_dump_json())
        assert restored.link is link

    @pytest.mark.parametrize("has_checksum", [True, False, None])
    def test_cask_has_checksum_roundtrip(self, has_checksum):
        restored = BrewCask.model_validate_json(BrewCask(name="widget", has_checksum=has_checksum).model_dump_json())
        assert restored.has_checksum is has_checksum

    def test_defaults_are_unknown(self):
        assert BrewFormula(name="widget").link is None
        assert BrewCask(name="widget").has_checksum is None
