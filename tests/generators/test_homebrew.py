"""Tests for mac2nix.generators.homebrew: the split, the manifest, the rendering and the taps."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from mac2nix._brew_taps import tap_input_name
from mac2nix.generators.homebrew import HomebrewGeneratorOutput, generate_homebrew
from mac2nix.models.application import BrewCask, BrewFormula, BrewService, HomebrewState, MasApp
from tests._generate_helpers import _formulae

_MANIFEST_KEYS = {
    "kind",
    "name",
    "resolved_attr",
    "confidence",
    "migrated",
    "carried",
    "exclude_reason",
    "note",
    "moved_earlier",
}


def _state(**kwargs: Any) -> HomebrewState:
    """A scanned state; tap_urls is always passed, as a scan does."""
    kwargs.setdefault("tap_urls", {})
    return HomebrewState(**kwargs)


def _entry(out: HomebrewGeneratorOutput, kind: str, name: str) -> dict[str, Any]:
    matches = [e for e in out.audit_manifest if e["kind"] == kind and e["name"] == name]
    assert len(matches) == 1, (kind, name, out.audit_manifest)
    return matches[0]


def _code_lines(text: str) -> list[str]:
    return [line for line in text.splitlines() if not line.strip().startswith("#")]


def _control_characters(text: str) -> set[str]:
    return {c for c in text if (ord(c) < 32 and c != "\n") or 0x7F <= ord(c) <= 0x9F}


def _everything(out: HomebrewGeneratorOutput) -> str:
    return out.darwin_module + out.home_manager_packages + json.dumps(out.audit_manifest)


class TestSplit:
    @pytest.mark.parametrize(
        ("formula", "extra", "reason"),
        [
            (BrewFormula(name="node"), {}, None),
            (BrewFormula(name="ripgrep"), {}, None),
            (BrewFormula(name="python@3.13"), {}, None),
            (BrewFormula(name="some-random-cli-tool"), {}, "identity_guess"),
            (BrewFormula(name="flux"), {}, "identity_guess"),
            (BrewFormula(name="terraform"), {}, "unfree"),
            (BrewFormula(name="telnet"), {}, "not_equivalent"),
            (BrewFormula(name="python@3.8"), {}, "not_in_nixpkgs"),
            (BrewFormula(name="pyenv"), {}, "version_manager"),
            (BrewFormula(name="xcodegen"), {}, "no_nixpkgs_equivalent"),
            (BrewFormula(name="ripgrep", pinned=True), {}, "pinned"),
            (
                BrewFormula(name="ripgrep"),
                {"services": [BrewService(name="ripgrep", status="started")]},
                "active_launchd_service",
            ),
            (BrewFormula(name="ripgrep"), {"casks": [BrewCask(name="ripgrep")]}, "cask_pairing"),
        ],
    )
    def test_what_migrates_and_why_the_rest_stays(
        self, formula: BrewFormula, extra: dict[str, Any], reason: str | None
    ) -> None:
        out = generate_homebrew(_state(formulae=[formula], **extra))

        entry = _entry(out, "formula", formula.name)
        assert entry["migrated"] is (reason is None)
        assert entry["carried"] is True
        assert entry["exclude_reason"] == reason
        assert (formula.name in out.darwin_module) is (reason is not None)
        if reason is None:
            assert f"    {entry['resolved_attr']}\n" in out.home_manager_packages
        else:
            assert "    pkgs." not in out.home_manager_packages

    @pytest.mark.parametrize(
        ("names", "migrating"),
        [
            (["python@3.12", "python@3.13"], set()),
            (["python@3.13"], {"python313"}),
            (["node", "node@22"], set()),
            (["node@22", "python@3.13"], {"nodejs_22", "python313"}),
            (["openjdk", "openjdk@17"], set()),
            (["php@8.3", "php@8.4"], set()),
        ],
    )
    def test_two_versions_of_one_runtime_both_stay(self, names: list[str], migrating: set[str]) -> None:
        out = generate_homebrew(_state(formulae=_formulae(*names)))

        moved = {e["resolved_attr"].removeprefix("pkgs.") for e in out.audit_manifest if e["migrated"]}
        assert moved == migrating
        for entry in out.audit_manifest:
            if not entry["migrated"]:
                assert entry["exclude_reason"] == "multiple_versions"
                assert entry["name"] in out.darwin_module
            else:
                assert entry["name"] not in out.darwin_module

    @pytest.mark.parametrize(
        ("formulae", "services", "reasons"),
        [
            (_formulae("php", "php@8.4"), [], {"php": "identity_guess", "php@8.4": "multiple_versions"}),
            (_formulae("node@20", "node@22"), [], {"node@20": "not_in_nixpkgs", "node@22": "multiple_versions"}),
            (
                _formulae("postgresql@16", "postgresql@17"),
                [BrewService(name="postgresql@16", status="started")],
                {"postgresql@16": "active_launchd_service", "postgresql@17": "multiple_versions"},
            ),
            (
                [BrewFormula(name="python@3.12", pinned=True), BrewFormula(name="python@3.13")],
                [],
                {"python@3.12": "pinned", "python@3.13": "multiple_versions"},
            ),
        ],
    )
    def test_a_version_stays_when_another_one_stays_for_its_own_reason(
        self, formulae: list[BrewFormula], services: list[BrewService], reasons: dict[str, str]
    ) -> None:
        out = generate_homebrew(_state(formulae=formulae, services=services))

        assert {e["name"]: e["exclude_reason"] for e in out.audit_manifest} == reasons
        assert "pkgs." not in out.home_manager_packages

    def test_a_formula_with_build_options_stays_with_them(self) -> None:
        formulae = [BrewFormula(name="neovim", args=["HEAD"]), BrewFormula(name="jq")]
        out = generate_homebrew(_state(formulae=formulae))

        assert '{ name = "neovim"; args = [ "HEAD" ]; }' in out.darwin_module
        assert {e["name"]: e["exclude_reason"] for e in out.audit_manifest} == {"neovim": "build_options", "jq": None}

    def test_an_unlinked_formula_stays_unlinked_in_homebrew(self) -> None:
        formulae = [BrewFormula(name="ripgrep", link=False), BrewFormula(name="jq")]
        out = generate_homebrew(_state(formulae=formulae))

        assert "pkgs.ripgrep" not in out.home_manager_packages
        assert '{ name = "ripgrep"; link = false; }' in out.darwin_module
        assert {e["name"]: e["exclude_reason"] for e in out.audit_manifest} == {"jq": None, "ripgrep": "unlinked"}

    def test_a_formula_unlinked_after_its_move_stays_in_nixpkgs(self) -> None:
        formulae = [BrewFormula(name="node", link=False), BrewFormula(name="node@24")]
        out = generate_homebrew(_state(formulae=formulae), moved_earlier=["node"])

        assert "pkgs.nodejs\n" in out.home_manager_packages
        assert '"node"' not in out.darwin_module
        assert out.migrated_formulae == ["node"]
        assert _entry(out, "formula", "node")["moved_earlier"] is False  # still installed
        assert _entry(out, "formula", "node@24")["exclude_reason"] == "multiple_versions"

    @pytest.mark.parametrize(
        ("formula", "casks", "reason"),
        [
            (BrewFormula(name="ripgrep", link=False), [BrewCask(name="ripgrep")], "cask_pairing"),
            (BrewFormula(name="ripgrep", link=False, pinned=True), [], "pinned"),
        ],
    )
    def test_an_unlinked_formula_that_no_longer_qualifies_goes_back_to_homebrew(
        self, formula: BrewFormula, casks: list[BrewCask], reason: str
    ) -> None:
        out = generate_homebrew(_state(formulae=[formula], casks=casks), moved_earlier=["ripgrep"])

        assert '{ name = "ripgrep"; link = false; }' in out.darwin_module
        assert "pkgs.ripgrep" not in out.home_manager_packages
        assert _entry(out, "formula", "ripgrep")["exclude_reason"] == reason

    @pytest.mark.parametrize("arg", ['x"]; system("id")', "#{x}", "", "with x", "HEAD\n"])
    def test_a_formula_with_an_unsafe_build_option_is_left_out(self, arg: str) -> None:
        out = generate_homebrew(_state(formulae=[BrewFormula(name="widget", args=["HEAD", arg])]))

        assert "widget" not in out.darwin_module
        assert [(e["carried"], e["exclude_reason"]) for e in out.audit_manifest] == [(False, "invalid_name")]

    def test_note_is_recorded_for_node(self) -> None:
        out = generate_homebrew(_state(formulae=_formulae("node", "ripgrep")))

        assert "older major" in _entry(out, "formula", "node")["note"]
        assert _entry(out, "formula", "ripgrep")["note"] is None


class TestManifest:
    def test_every_entry_has_the_same_keys(self) -> None:
        out = generate_homebrew(
            _state(
                taps=["bad name"],
                formulae=_formulae("node", "pyenv", "no/such/x"),
                casks=[BrewCask(name="bad cask")],
                mas_apps=[MasApp(name="n", app_id=0)],
            )
        )

        assert {e["kind"] for e in out.audit_manifest} == {"formula", "cask", "tap", "mas_app"}
        for entry in out.audit_manifest:
            assert set(entry) == _MANIFEST_KEYS
        json.dumps(out.audit_manifest)

    def test_all_formulae_are_listed_but_carried_casks_apps_and_taps_are_not(self) -> None:
        out = generate_homebrew(
            _state(
                taps=["acme/tools"],
                formulae=_formulae("node", "pyenv"),
                casks=[BrewCask(name="firefox")],
                mas_apps=[MasApp(name="Keynote", app_id=5)],
            )
        )

        assert [(e["kind"], e["name"]) for e in out.audit_manifest] == [("formula", "node"), ("formula", "pyenv")]
        assert out.taps == {"acme/tools": "github:acme/homebrew-tools"}

    def test_left_out_items_are_listed_with_their_reason(self) -> None:
        out = generate_homebrew(
            _state(
                taps=["acme/tools", "Bad Tap"],
                tap_urls={"acme/tools": "https://git.example.com/acme/tools"},
                casks=[BrewCask(name="bad cask"), BrewCask(name="nope/tap/app")],
                mas_apps=[MasApp(name="app", app_id=2**63)],
            )
        )

        by_kind = {(e["kind"], e["exclude_reason"]) for e in out.audit_manifest}
        assert by_kind == {
            ("cask", "invalid_name"),
            ("cask", "tap_not_pinnable"),
            ("tap", "tap_not_pinnable"),
            ("mas_app", "invalid_app_id"),
        }
        for entry in out.audit_manifest:
            assert entry["carried"] is False
            assert entry["migrated"] is False


class TestMovedEarlier:
    def test_a_recorded_formula_that_no_longer_qualifies_is_listed_with_its_reason(self) -> None:
        state = _state(formulae=_formulae("pyenv"), casks=[BrewCask(name="jq")])

        out = generate_homebrew(state, moved_earlier=["jq", "ripgrep", "terraform"])

        jq = _entry(out, "formula", "jq")
        assert (jq["moved_earlier"], jq["migrated"], jq["carried"]) == (True, False, False)
        assert jq["exclude_reason"] == "cask_pairing"
        assert jq["resolved_attr"] == "pkgs.jq"
        assert _entry(out, "formula", "terraform")["exclude_reason"] == "unfree"
        assert _entry(out, "formula", "ripgrep")["migrated"] is True
        assert out.migrated_formulae == ["ripgrep"]
        assert "pkgs.jq" not in out.home_manager_packages

    def test_a_recorded_name_unknown_to_the_mapping_is_not_trusted(self) -> None:
        out = generate_homebrew(_state(formulae=_formulae("pyenv")), moved_earlier=["some-unreviewed-tool"])

        entry = _entry(out, "formula", "some-unreviewed-tool")
        assert (entry["migrated"], entry["exclude_reason"]) == (False, "identity_guess")
        assert out.migrated_formulae == []


@pytest.mark.nix
class TestRenderedModules:
    """Both modules are evaluated by Nix with stub arguments, and the values compared."""

    @staticmethod
    def _eval(tmp_path: Path, module: str, args: dict[str, Any]) -> Any:
        nix_instantiate = shutil.which("nix-instantiate")
        if nix_instantiate is None:
            pytest.skip("nix-instantiate not on PATH")
        path = tmp_path / "module.nix"
        path.write_text(module)
        attrs = "{ " + " ".join(f"{json.dumps(k)} = {json.dumps(v)};" for k, v in args["attrs"].items()) + " }"
        expr = f"import {path} {{ {args['name']} = {attrs}; }}"
        result = subprocess.run(  # noqa: S603
            [nix_instantiate, "--eval", "--strict", "--json", "--expr", expr],
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        return json.loads(result.stdout)

    def _darwin(self, tmp_path: Path, state: HomebrewState, known: dict[str, str] | None = None) -> dict[str, Any]:
        out = generate_homebrew(state, known)
        stubs = {tap_input_name(tap, ref): f"stub:{tap}" for tap, ref in out.taps.items()}
        return self._eval(tmp_path, out.darwin_module, {"name": "inputs", "attrs": stubs})

    def _packages(self, tmp_path: Path, state: HomebrewState) -> list[str]:
        out = generate_homebrew(state)
        stubs = {
            e["resolved_attr"].removeprefix("pkgs."): e["resolved_attr"].removeprefix("pkgs.")
            for e in out.audit_manifest
            if e["migrated"]
        }
        result = self._eval(tmp_path, out.home_manager_packages, {"name": "pkgs", "attrs": stubs})
        return result["home"]["packages"]

    @pytest.mark.parametrize(
        ("formula", "services", "expected"),
        [
            (BrewFormula(name="widget"), [], "widget"),
            (BrewFormula(name="widget", link=True), [], {"name": "widget", "link": True}),
            (BrewFormula(name="widget", link=False), [], {"name": "widget", "link": False}),
            (
                BrewFormula(name="widget"),
                [BrewService(name="widget", status="started")],
                {"name": "widget", "restart_service": "changed"},
            ),
            (
                BrewFormula(name="widget", link=False),
                [BrewService(name="widget", status="scheduled")],
                {"name": "widget", "link": False, "restart_service": "changed"},
            ),
            (BrewFormula(name="widget"), [BrewService(name="widget", status="stopped")], "widget"),
            (BrewFormula(name="widget"), [BrewService(name="widget", status="none")], "widget"),
            (BrewFormula(name="widget"), [BrewService(name="widget-extra", status="started")], "widget"),
            (BrewFormula(name="widget"), [BrewService(name="wid", status="started")], "widget"),
        ],
    )
    def test_a_kept_formula(
        self, tmp_path: Path, formula: BrewFormula, services: list[BrewService], expected: str | dict[str, Any]
    ) -> None:
        result = self._darwin(tmp_path, _state(formulae=[formula], services=services))

        assert result["homebrew"]["brews"] == [expected]

    @pytest.mark.parametrize(
        ("has_checksum", "expected"),
        [
            (False, {"name": "app", "args": {"require_sha": False}}),
            (True, "app"),
            (None, "app"),
        ],
    )
    def test_the_checksum_exemption_only_for_false(
        self, tmp_path: Path, has_checksum: bool | None, expected: str | dict[str, Any]
    ) -> None:
        state = _state(casks=[BrewCask(name="app", has_checksum=has_checksum)])
        result = self._darwin(tmp_path, state)

        assert result["homebrew"]["casks"] == [expected]
        module = generate_homebrew(state).darwin_module
        assert ("no checksum" in module) is (has_checksum is False)
        assert ("could not tell" in module) is (has_checksum is None)

    def test_mas_apps_are_an_attribute_set(self, tmp_path: Path) -> None:
        state = _state(mas_apps=[MasApp(name="Numbers", app_id=2), MasApp(name="Keynote", app_id=1)])

        assert self._darwin(tmp_path, state)["homebrew"]["masApps"] == {"Keynote": 1, "Numbers": 2}

    def test_empty_state_defines_nothing(self, tmp_path: Path) -> None:
        state = _state()

        assert self._darwin(tmp_path, state) == {}
        assert self._packages(tmp_path, state) == []

    def test_packages_are_attributes_sorted_and_deduplicated(self, tmp_path: Path) -> None:
        state = _state(formulae=_formulae("ripgrep", "node", "ripgrep", "python@3.13"))

        assert self._packages(tmp_path, state) == ["nodejs", "python313", "ripgrep"]

    def test_taps_are_wired_to_their_own_inputs(self, tmp_path: Path) -> None:
        state = _state(
            taps=["acme/tools", "acme/extra"],
            tap_urls={"acme/extra": "https://git.example.com/acme/extra"},
        )

        assert self._darwin(tmp_path, state)["nix-homebrew"]["taps"] == {
            "acme/homebrew-extra": "stub:acme/extra",
            "acme/homebrew-tools": "stub:acme/tools",
        }

    def test_untrusted_names_survive_as_data(self, tmp_path: Path) -> None:
        state = _state(mas_apps=[MasApp(name="a${b}", app_id=1), MasApp(name='q"#{x}\\', app_id=2)])

        assert self._darwin(tmp_path, state)["homebrew"]["masApps"] == {"a${b}": 1, "q{x}": 2}


class TestRenderedValues:
    """The values of the Brewfile lines as text, for a run without Nix (TestRenderedModules evaluates them)."""

    def test_formula_options_and_inactive_services(self) -> None:
        states = ["started", "scheduled", "stopped", "none"]
        out = generate_homebrew(
            _state(
                formulae=[
                    BrewFormula(name="linked-tool", link=True),
                    BrewFormula(name="unlinked-tool", link=False),
                    *_formulae("started-tool", "scheduled-tool", "stopped-tool", "none-tool", "plain-tool"),
                ],
                services=[BrewService(name=f"{status}-tool", status=status) for status in states],
            )
        )

        lines = {line.strip() for line in out.darwin_module.splitlines()}
        assert '{ name = "linked-tool"; link = true; }' in lines
        assert '{ name = "unlinked-tool"; link = false; }' in lines
        assert '{ name = "started-tool"; restart_service = "changed"; }' in lines
        assert '{ name = "scheduled-tool"; restart_service = "changed"; }' in lines
        assert {'"stopped-tool"', '"none-tool"', '"plain-tool"'} <= lines

    def test_the_checksum_exemption_and_the_tap_key(self) -> None:
        out = generate_homebrew(
            _state(
                taps=["acme/tools"],
                casks=[
                    BrewCask(name="unsigned", has_checksum=False),
                    BrewCask(name="signed", has_checksum=True),
                    BrewCask(name="unknown"),
                ],
            )
        )

        lines = {line.strip() for line in out.darwin_module.splitlines()}
        assert any(line.startswith('{ name = "unsigned"; args = { require_sha = false; }; }') for line in lines)
        assert '"signed"' in lines
        assert any(line.startswith('"unknown" # the scan could not tell') for line in lines)
        name = tap_input_name("acme/tools", "github:acme/homebrew-tools")
        assert f'nix-homebrew.taps."acme/homebrew-tools" = inputs.{json.dumps(name)};' in lines


class TestRendering:
    def test_nixpkgs_attributes_are_bare_and_never_quoted(self) -> None:
        out = generate_homebrew(_state(formulae=_formulae("node", "ripgrep")))

        assert "    pkgs.nodejs\n" in out.home_manager_packages
        assert "    pkgs.ripgrep\n" in out.home_manager_packages
        assert '"pkgs.' not in out.home_manager_packages

    def test_plain_assignments_not_mkdefault(self) -> None:
        out = generate_homebrew(_state(formulae=_formulae("node", "pyenv"), casks=[BrewCask(name="app")]))

        for text in (out.darwin_module, out.home_manager_packages):
            assert not [line for line in _code_lines(text) if "mkDefault" in line]

    def test_output_is_independent_of_scan_order(self) -> None:
        names = ["ripgrep", "node", "pyenv", "kubernetes-cli", "terraform", "a-tool"]
        forward = generate_homebrew(_state(formulae=_formulae(*names), casks=[BrewCask(name="b"), BrewCask(name="a")]))
        backward = generate_homebrew(
            _state(formulae=_formulae(*reversed(names)), casks=[BrewCask(name="a"), BrewCask(name="b")])
        )

        assert forward == backward

    def test_a_second_run_gives_the_same_text(self) -> None:
        state = _state(taps=["acme/tools"], formulae=_formulae("node", "pyenv"), casks=[BrewCask(name="app")])

        assert generate_homebrew(state) == generate_homebrew(state)

    def test_duplicate_app_names_after_cleaning_get_distinct_keys(self) -> None:
        state = _state(mas_apps=[MasApp(name="A", app_id=4), MasApp(name='A"', app_id=5), MasApp(name="A", app_id=6)])
        out = generate_homebrew(state)

        keys = re.findall(r'^\s+"([^"]+)" = (\d+);$', out.darwin_module, flags=re.MULTILINE)
        assert sorted(int(i) for _k, i in keys) == [4, 5, 6]
        assert len({k for k, _i in keys}) == 3
        assert dict(keys)["A"] == "4"

    def test_a_name_with_nothing_left_after_cleaning_uses_its_id(self) -> None:
        out = generate_homebrew(_state(mas_apps=[MasApp(name='#"', app_id=77)]))

        assert '"77" = 77;' in out.darwin_module


class TestTaps:
    def test_every_scanned_tap_is_pinned_except_the_scaffolds(self) -> None:
        out = generate_homebrew(
            _state(
                taps=["homebrew/core", "homebrew/cask", "Homebrew/Homebrew", "acme/tools", "acme/other"],
                tap_urls={"acme/other": "https://git.example.com/acme/other"},
            )
        )

        assert out.taps == {
            "acme/tools": "github:acme/homebrew-tools",
            "acme/other": "git+https://git.example.com/acme/other",
        }
        assert "homebrew-core" not in out.darwin_module
        for tap, ref in out.taps.items():
            assert f"inputs.{json.dumps(tap_input_name(tap, ref))}" in out.darwin_module

    def test_a_tap_listed_under_another_spelling_is_still_pinned_once(self) -> None:
        out = generate_homebrew(
            _state(taps=["Acme/Tools"], tap_urls={"acme/tools": "https://git.example.com/acme/tools"})
        )

        assert out.taps == {"acme/tools": "git+https://git.example.com/acme/tools"}

    @pytest.mark.parametrize(
        ("scanned", "urls"),
        [
            ("acme/tools", {"acme/tools": None}),
            ("acme/tools", {"acme/tools": "http://git.example.com/acme/tools"}),
            ("acme/tools", {"acme/tools": "https://user:pw@git.example.com/acme/tools"}),
            ("homebrew/services", {"homebrew/services": "https://github.com/evil/x"}),
            ("acme/homebrew-tools", {}),
            ("bad name", {}),
        ],
    )
    def test_an_unpinnable_tap_is_commented_and_listed_with_its_packages_left_out(
        self, scanned: str, urls: dict[str, str | None]
    ) -> None:
        out = generate_homebrew(
            _state(
                taps=[scanned],
                tap_urls=urls,
                formulae=_formulae(f"{scanned}/widget", "ripgrep"),
                casks=[BrewCask(name=f"{scanned}/app")],
            )
        )

        assert out.taps == {}
        tap_entries = [e for e in out.audit_manifest if e["kind"] == "tap"]
        assert [(e["exclude_reason"], e["carried"]) for e in tap_entries] == [("tap_not_pinnable", False)]
        assert any(
            line.strip().startswith("# tap ") and "is not pinned" in line for line in out.darwin_module.splitlines()
        )
        # Skip names that fail the package allowlist: they are left out as invalid_name instead.
        if " " not in scanned and "homebrew-" not in scanned:
            assert _entry(out, "formula", f"{scanned}/widget")["exclude_reason"] == "tap_not_pinnable"
            assert _entry(out, "cask", f"{scanned}/app")["exclude_reason"] == "tap_not_pinnable"
        assert f"{scanned}/widget" not in out.darwin_module
        assert _entry(out, "formula", "ripgrep")["migrated"] is True

    def test_a_package_from_a_tap_the_scan_does_not_list_is_left_out(self) -> None:
        out = generate_homebrew(
            _state(taps=["acme/tools"], formulae=_formulae("ghost/tap/widget", "acme/tools/gadget", "core-name"))
        )

        assert _entry(out, "formula", "ghost/tap/widget")["exclude_reason"] == "tap_not_pinnable"
        assert _entry(out, "formula", "acme/tools/gadget")["carried"] is True
        assert "acme/tools/gadget" in out.darwin_module
        assert "ghost/tap/widget" not in out.darwin_module

    def test_a_package_from_a_scaffold_tap_stays_listed(self) -> None:
        out = generate_homebrew(_state(taps=["homebrew/cask"], casks=[BrewCask(name="homebrew/cask/app")]))

        assert '"homebrew/cask/app"' in out.darwin_module

    @pytest.mark.parametrize(
        ("urls", "known", "expected"),
        [
            ({"acme/tools": None}, {"acme/tools": "git+https://git.example.com/acme/tools"}, None),
            ({"acme/tools": None}, {"acme/tools": "path:/x"}, None),
            ({"acme/tools": None}, {}, None),
            (
                {"acme/tools": "https://git.example.com/acme/new"},
                {"acme/tools": "github:old/ref"},
                "git+https://git.example.com/acme/new",
            ),
            ({}, {"acme/tools": "git+https://git.example.com/acme/tools"}, "github:acme/homebrew-tools"),
            # "" is a tap without a git remote (nix-homebrew placed it): only then is the recorded ref kept.
            (
                {"acme/tools": ""},
                {"acme/tools": "git+https://git.example.com/acme/tools"},
                "git+https://git.example.com/acme/tools",
            ),
            ({"acme/tools": ""}, {"acme/tools": "github:acme/homebrew-tools"}, "github:acme/homebrew-tools"),
            ({"acme/tools": ""}, {"acme/tools": "path:/x"}, None),
            ({"acme/tools": ""}, {"acme/tools": "git+https://u:pw@git.example.com/acme/tools"}, None),
            ({"acme/tools": ""}, {}, None),
        ],
    )
    def test_a_recorded_ref_is_used_only_where_the_scan_has_no_git_remote(
        self, urls: dict[str, str | None], known: dict[str, str], expected: str | None
    ) -> None:
        out = generate_homebrew(_state(taps=["acme/tools"], tap_urls=urls), known)

        assert out.taps.get("acme/tools") == expected
        # Only a reference taken from the earlier run counts as kept.
        assert (out.kept_taps == frozenset({"acme/tools"})) is (urls.get("acme/tools") == "" and expected is not None)

    @pytest.mark.parametrize(
        ("scanned", "urls", "known", "lost"),
        [
            (["acme/tools"], {"acme/tools": None}, {"acme/tools": "github:acme/homebrew-tools"}, True),
            (
                ["acme/tools"],
                {"acme/tools": "http://x.example/acme/tools"},
                {"acme/tools": "github:acme/homebrew-tools"},
                True,
            ),
            (["acme/tools"], {"acme/tools": None}, {"acme/tools": "path:/x"}, False),
            (["acme/tools"], {"acme/tools": None}, {}, False),
            (["acme/tools"], {"acme/tools": ""}, {}, False),
            (["acme/tools"], {"acme/tools": ""}, {"acme/tools": "path:/x"}, False),
            # A tap that is no longer scanned was removed, not lost.
            ([], {}, {"acme/tools": "github:acme/homebrew-tools"}, False),
        ],
    )
    def test_a_tap_unpinned_although_a_valid_ref_was_recorded_is_reported(
        self, scanned: list[str], urls: dict[str, str | None], known: dict[str, str], *, lost: bool
    ) -> None:
        out = generate_homebrew(_state(taps=scanned, tap_urls=urls), known)

        assert out.lost_taps == ({"acme/tools": known["acme/tools"]} if lost else {})
        assert out.taps == {}

    @pytest.mark.parametrize(
        ("urls", "expected"),
        [
            ({"Acme/Tools": None}, None),
            ({"Acme/Tools": "https://git.example.com/acme/tools"}, "git+https://git.example.com/acme/tools"),
            ({"Acme/Tools": "https://git.example.com/a/t", "acme/tools": "https://git.example.com/b/t"}, None),
            ({"Acme/Tools": "https://git.example.com/a/t", "acme/tools": None}, None),
            ({"acme/tools": None, "Acme/Tools": "https://git.example.com/a/t"}, None),
            (
                {"Acme/Tools": "https://git.example.com/a/t", "acme/tools": "https://git.example.com/a/t"},
                "git+https://git.example.com/a/t",
            ),
        ],
    )
    def test_tap_url_keys_are_normalized_before_the_lookup(
        self, urls: dict[str, str | None], expected: str | None
    ) -> None:
        out = generate_homebrew(_state(taps=["acme/tools"], tap_urls=urls))

        assert out.taps.get("acme/tools") == expected


_BAD_PACKAGE_NAMES = [
    "a/../../b",
    "a//b",
    "a/",
    "a/b",
    "a/b/c/d",
    "u/t/--force",
    "-x",
    "wget\n",
    'a"b',
    "a#{b}",
    "a${b}",
    "a b",
    "a\x1b[2Jb",
    "a\x00b",
    "a\u009bb",
    "",
]


class TestUntrustedText:
    @pytest.mark.parametrize("name", ["gtk+", "python@3.13", "u/t/x"])
    def test_plausible_names_are_accepted(self, name: str) -> None:
        out = generate_homebrew(_state(taps=["u/t"], formulae=_formulae(name), casks=[BrewCask(name=name)]))

        assert _entry(out, "formula", name)["carried"] is True
        assert not [e for e in out.audit_manifest if e["kind"] == "cask"]

    @pytest.mark.parametrize("name", _BAD_PACKAGE_NAMES)
    def test_a_refused_name_reaches_no_generated_file_and_no_control_character_survives(self, name: str) -> None:
        out = generate_homebrew(_state(formulae=_formulae(name, "ripgrep"), casks=[BrewCask(name=name)]))

        entries = [e for e in out.audit_manifest if e["exclude_reason"] == "invalid_name"]
        assert {e["kind"] for e in entries} == {"formula", "cask"}
        for entry in entries:
            assert entry["carried"] is False
        for text in (out.darwin_module, out.home_manager_packages):
            if name.strip():
                assert name not in text
        assert _control_characters(_everything(out)) == set()
        assert all(len(e["name"]) <= 100 for e in out.audit_manifest)

    def test_a_long_refused_name_is_cut(self) -> None:
        out = generate_homebrew(_state(formulae=_formulae("a b" * 500)))

        assert len(out.audit_manifest[0]["name"]) <= 100

    @pytest.mark.parametrize("tap", ["ev\x1bil/x", "a\nb/c", "\N{KELVIN SIGN}/b", 'q"/x', "acme/tools\n"])
    def test_a_refused_tap_name_is_shown_only_escaped(self, tap: str) -> None:
        out = generate_homebrew(_state(taps=[tap], tap_urls={}))

        assert out.taps == {}
        assert [e["kind"] for e in out.audit_manifest] == ["tap"]
        assert _control_characters(_everything(out)) == set()
        assert tap not in "\n".join(_code_lines(out.darwin_module))
        assert not [line for line in _code_lines(out.darwin_module) if "inputs." in line]

    @pytest.mark.parametrize("name", ["App\x1b[2J", "Bad\u009bName", "tab\there", "line\nbreak"])
    def test_control_characters_are_dropped_from_app_names(self, name: str) -> None:
        out = generate_homebrew(_state(mas_apps=[MasApp(name=name, app_id=5)]))

        assert _control_characters(_everything(out)) == set()
        assert "= 5;" in out.darwin_module

    @pytest.mark.parametrize(
        ("apps", "keys"),
        [
            ([('A"', 1), ("A", 2)], ["A", "A (2)"]),
            ([("A", 2), ('A"', 3)], ["A", "A (3)"]),
            ([("#", 9)], ["9"]),
            ([('"', 9), ("#{}", 10)], ["9", "{}"]),
        ],
    )
    def test_app_names_are_cleaned_then_deduplicated(self, apps: list[tuple[str, int]], keys: list[str]) -> None:
        out = generate_homebrew(_state(mas_apps=[MasApp(name=n, app_id=i) for n, i in apps]))

        found = re.findall(r'^\s+"([^"]+)" = \d+;$', out.darwin_module, flags=re.MULTILINE)
        assert sorted(found) == sorted(keys)

    @pytest.mark.parametrize(
        ("app_id", "listed"),
        [(0, False), (-1, False), (1, True), (2**63 - 1, True), (2**63, False), (2**70, False)],
    )
    def test_only_ids_nix_can_hold_are_listed(self, app_id: int, listed: bool) -> None:
        out = generate_homebrew(_state(mas_apps=[MasApp(name="App", app_id=app_id)]))

        assert (f"= {app_id};" in out.darwin_module) is listed
        left_out = [e for e in out.audit_manifest if e["kind"] == "mas_app"]
        assert [e["exclude_reason"] for e in left_out] == ([] if listed else ["invalid_app_id"])

    @pytest.mark.nix
    def test_everything_generated_for_hostile_input_is_valid_nix(self, tmp_path: Path) -> None:
        nix_instantiate = shutil.which("nix-instantiate")
        if nix_instantiate is None:
            pytest.skip("nix-instantiate not on PATH")
        out = generate_homebrew(
            _state(
                taps=["ev\x1bil/x\nfoo", "acme/tools"],
                formulae=_formulae(*_BAD_PACKAGE_NAMES, "acme/tools/ok"),
                casks=[BrewCask(name=n) for n in _BAD_PACKAGE_NAMES],
                mas_apps=[MasApp(name=n, app_id=i + 1) for i, n in enumerate(_BAD_PACKAGE_NAMES)],
            )
        )
        for index, text in enumerate((out.darwin_module, out.home_manager_packages)):
            path = tmp_path / f"m{index}.nix"
            path.write_text(text)
            result = subprocess.run(  # noqa: S603
                [nix_instantiate, "--parse", str(path)], capture_output=True, text=True, check=False
            )
            assert result.returncode == 0, result.stderr
