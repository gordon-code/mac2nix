"""Tests for mac2nix.generators._flake_blocks: the taps block rebuilt from every host's sidecar."""

from __future__ import annotations

import hashlib
import json
import logging
import shutil
import stat
import subprocess
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from mac2nix._brew_taps import tap_input_name
from mac2nix.generators import _flake_blocks
from mac2nix.generators._flake_blocks import (
    META_FILENAME,
    STATE_FILENAME,
    TAPS_META_KEY,
    has_taps_markers,
    rebuild_taps_block,
    refuse_symlinks,
    replace_file,
    strip_nix_comments,
)
from mac2nix.generators.scaffold import init_framework

_BEGIN = "# MAC2NIX:TAPS:BEGIN"
_END = "# MAC2NIX:TAPS:END"
_HASH_KEY = "flake_taps_block_hash"

_DEFAULT_REF = "github:acme/homebrew-tools"
_OTHER_REF = "git+https://git.example.com/acme/tools"


@pytest.fixture
def output_dir(tmp_path: Path) -> Path:
    path = tmp_path / "repo"
    init_framework(path)
    return path


def _write_sidecar(output_dir: Path, host: str, content: Any) -> Path:
    path = output_dir / "hosts" / "darwin" / host / META_FILENAME
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content if isinstance(content, str) else json.dumps(content))
    return path


def _taps_of(host: str, taps: dict[str, str]) -> dict[str, Any]:
    return {"hostname": host, TAPS_META_KEY: taps}


def _block(output_dir: Path) -> str:
    text = (output_dir / "flake.nix").read_text()
    return text[text.index(_BEGIN) : text.index(_END)]


def _snapshot(output_dir: Path) -> tuple[bytes, bytes | None]:
    state = output_dir / ".mac2nix-state.json"
    return (output_dir / "flake.nix").read_bytes(), state.read_bytes() if state.exists() else None


def _needs_nix() -> None:
    if shutil.which("nix") is None:
        pytest.skip("nix not on PATH")


def _nix_eval(expr: str) -> Any:
    result = subprocess.run(  # noqa: S603
        ["nix", "--extra-experimental-features", "nix-command flakes", "eval", "--json", "--impure", "--expr", expr],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


class TestScaffoldTemplate:
    def test_fresh_flake_has_one_blank_taps_block(self, output_dir: Path) -> None:
        text = (output_dir / "flake.nix").read_text()
        assert has_taps_markers(text)
        assert text.count(_BEGIN) == 1
        assert text.count(_END) == 1
        assert [line.strip() for line in _block(output_dir).splitlines()[1:]] == [""]

    def test_has_taps_markers_needs_both(self) -> None:
        assert has_taps_markers(f"{_BEGIN}\n{_END}\n")
        assert not has_taps_markers(f"{_BEGIN}\n")
        assert not has_taps_markers("")


class TestRebuildTapsBlock:
    def test_two_hosts_with_different_refs_keep_both_inputs(self, output_dir: Path) -> None:
        _write_sidecar(output_dir, "hosta", _taps_of("hosta", {"acme/tools": _DEFAULT_REF}))
        _write_sidecar(
            output_dir,
            "hostb",
            _taps_of("hostb", {"acme/tools": _OTHER_REF, "acme/extra": "github:acme/homebrew-extra"}),
        )

        rebuild_taps_block(output_dir)

        block = _block(output_dir)
        name_a = tap_input_name("acme/tools", _DEFAULT_REF)
        name_b = tap_input_name("acme/tools", _OTHER_REF)
        assert name_a != name_b
        assert f'    {name_a} = {{ url = "{_DEFAULT_REF}"; flake = false; }};\n' in block
        assert f'    {name_b} = {{ url = "{_OTHER_REF}"; flake = false; }};\n' in block
        assert block.count("flake = false") == 3
        lines = [line.split()[0] for line in block.splitlines() if "flake = false" in line]
        assert lines == sorted(lines)

    def test_tap_leaves_the_block_when_no_host_lists_it(self, output_dir: Path) -> None:
        _write_sidecar(
            output_dir,
            "hosta",
            _taps_of("hosta", {"acme/tools": _DEFAULT_REF, "acme/extra": "github:acme/homebrew-extra"}),
        )
        rebuild_taps_block(output_dir)
        assert _block(output_dir).count("flake = false") == 2

        _write_sidecar(output_dir, "hosta", _taps_of("hosta", {"acme/tools": _DEFAULT_REF}))
        rebuild_taps_block(output_dir)

        block = _block(output_dir)
        assert block.count("flake = false") == 1
        assert "homebrew-extra" not in block

    def test_sidecar_without_the_key_adds_nothing(self, output_dir: Path) -> None:
        _write_sidecar(output_dir, "hosta", {"hostname": "hosta"})
        _write_sidecar(output_dir, "hostb", _taps_of("hostb", {}))
        rebuild_taps_block(output_dir)

        assert "flake = false" not in _block(output_dir)

    def test_no_hosts_at_all_leaves_an_empty_block(self, output_dir: Path) -> None:
        rebuild_taps_block(output_dir)

        assert "flake = false" not in _block(output_dir)
        assert _HASH_KEY in json.loads((output_dir / ".mac2nix-state.json").read_text())

    def test_content_outside_the_block_is_untouched(self, output_dir: Path) -> None:
        before = (output_dir / "flake.nix").read_text()
        _write_sidecar(output_dir, "hosta", _taps_of("hosta", {"acme/tools": _DEFAULT_REF}))
        rebuild_taps_block(output_dir)
        after = (output_dir / "flake.nix").read_text()

        assert after[: after.index(_BEGIN)] == before[: before.index(_BEGIN)]
        assert after[after.index(_END) :] == before[before.index(_END) :]
        assert f"{_BEGIN} -- generated by" in after

    @pytest.mark.nix
    def test_flake_with_a_taps_block_parses_and_pins_exactly_the_ref(self, output_dir: Path) -> None:
        _needs_nix()
        refs = {
            "acme/tools": _DEFAULT_REF,
            "acme/other": _OTHER_REF,
            "acme/ssh": "git+ssh://git@git.example.com:2222/acme/ssh",
            "acme/port": "git+https://git.example.com:8443/acme/port.git",
        }
        _write_sidecar(output_dir, "hosta", _taps_of("hosta", refs))
        rebuild_taps_block(output_dir)

        inputs = _nix_eval(f"(import {json.dumps(str(output_dir / 'flake.nix'))}).inputs")
        for tap, ref in refs.items():
            assert inputs[tap_input_name(tap, ref)] == {"url": ref, "flake": False}
            parsed = _nix_eval(f"builtins.parseFlakeRef {json.dumps(ref)}")
            assert not {"ref", "rev", "dir"} & parsed.keys()


class TestRebuildTapsBlockRefusals:
    @pytest.mark.parametrize(
        ("sidecar", "forbidden"),
        [
            ('{"homebrew_taps": ', None),  # truncated JSON
            ("not json at all sekret-text", "sekret-text"),
            ([], None),
            ({TAPS_META_KEY: ["acme/tools"]}, None),
            ({TAPS_META_KEY: "sekret-text"}, "sekret-text"),
            ({TAPS_META_KEY: {"acme/tools": None}}, None),
            ({TAPS_META_KEY: {"acme/tools": ["github:acme/homebrew-tools"]}}, None),
            ({TAPS_META_KEY: {"acme/tools": "path:/zzz-ref"}}, "zzz-ref"),
            ({TAPS_META_KEY: {"acme/tools": "git+file:///zzz-ref"}}, "zzz-ref"),
            ({TAPS_META_KEY: {"acme/tools": "git+https://sekret:pw@git.example.com/zzz-ref/x"}}, "sekret"),
            ({TAPS_META_KEY: {"acme/tools": "http://git.example.com/zzz-ref/x"}}, "zzz-ref"),
            ({TAPS_META_KEY: {"acme/tools": "github:zzz-ref/x/evil"}}, "zzz-ref"),
            ({TAPS_META_KEY: {"acme/tools": "github:zzz-ref/x?dir=y"}}, "zzz-ref"),
            ({TAPS_META_KEY: {"acme/tools": "git+https://git.example.com/zzz-ref/x\n"}}, "zzz-ref"),
            ({TAPS_META_KEY: {"homebrew/services": "github:zzz-ref/x"}}, "zzz-ref"),
            ({TAPS_META_KEY: {"Acme/Tools": _DEFAULT_REF}}, None),
            ({TAPS_META_KEY: {'acme/to"ols': _DEFAULT_REF}}, None),
            ({TAPS_META_KEY: {"acme/homebrew-tools": _DEFAULT_REF}}, None),
            ({TAPS_META_KEY: {"\N{KELVIN SIGN}/b": "github:k/homebrew-b"}}, None),
        ],
    )
    def test_bad_sidecar_raises_and_changes_nothing(
        self, output_dir: Path, sidecar: Any, forbidden: str | None
    ) -> None:
        _write_sidecar(output_dir, "hosta", _taps_of("hosta", {"acme/good": "github:acme/homebrew-good"}))
        rebuild_taps_block(output_dir)
        _write_sidecar(output_dir, "hostb", sidecar)
        before = _snapshot(output_dir)

        with pytest.raises(ValueError, match="hostb") as excinfo:
            rebuild_taps_block(output_dir)

        assert _snapshot(output_dir) == before
        if forbidden is not None:
            assert forbidden not in str(excinfo.value)

    @pytest.mark.parametrize(
        "mutate",
        [
            lambda t: t.replace(f"    {_BEGIN}", "    # unrelated").replace(_BEGIN, "# unrelated"),
            lambda t: t.replace(_END, "# unrelated"),
            lambda t: t.replace(_BEGIN, f"{_BEGIN}\n    {_BEGIN}", 1),
            lambda t: t.replace(_END, f"{_END}\n    {_END}", 1),
            lambda t: t.replace(_BEGIN, "@@B@@").replace(_END, _BEGIN).replace("@@B@@", _END),
        ],
        ids=["no-begin", "no-end", "two-begin", "two-end", "swapped"],
    )
    def test_marker_fault_raises_and_changes_nothing(self, output_dir: Path, mutate: Any) -> None:
        _write_sidecar(output_dir, "hosta", _taps_of("hosta", {"acme/tools": _DEFAULT_REF}))
        rebuild_taps_block(output_dir)
        flake = output_dir / "flake.nix"
        flake.write_text(mutate(flake.read_text()))
        _write_sidecar(output_dir, "hosta", _taps_of("hosta", {"acme/other": "github:acme/homebrew-other"}))
        before = _snapshot(output_dir)

        with pytest.raises(ValueError, match="MAC2NIX:TAPS"):
            rebuild_taps_block(output_dir)

        assert _snapshot(output_dir) == before


class TestMissingSidecar:
    """A host whose sidecar was lost still needs the inputs its homebrew-packages.nix names."""

    @staticmethod
    def _lose_sidecar(output_dir: Path) -> None:
        sidecar = _write_sidecar(output_dir, "hosta", _taps_of("hosta", {"acme/tools": _DEFAULT_REF}))
        name = tap_input_name("acme/tools", _DEFAULT_REF)
        (sidecar.parent / "homebrew-packages.nix").write_text(f'{{ inputs, ... }}: {{ x = inputs."{name}"; }}\n')
        rebuild_taps_block(output_dir)
        sidecar.unlink()

    @staticmethod
    def _assert_blocked(output_dir: Path, match: str = r"hosta.*\.mac2nix-meta\.json is missing") -> None:
        _write_sidecar(output_dir, "hostb", _taps_of("hostb", {}))
        before = _snapshot(output_dir)

        with pytest.raises(ValueError, match=match):
            rebuild_taps_block(output_dir)

        assert _snapshot(output_dir) == before

    def test_dropping_a_still_used_input_raises_and_changes_nothing(self, output_dir: Path) -> None:
        self._lose_sidecar(output_dir)
        self._assert_blocked(output_dir)

    def test_an_input_another_host_still_pins_is_not_a_loss(self, output_dir: Path) -> None:
        self._lose_sidecar(output_dir)
        _write_sidecar(output_dir, "hostb", _taps_of("hostb", {"acme/tools": _DEFAULT_REF}))

        rebuild_taps_block(output_dir)

        assert tap_input_name("acme/tools", _DEFAULT_REF) in _block(output_dir)

    def test_non_host_directory_under_hosts_darwin_does_not_block_tap_removal(self, output_dir: Path) -> None:
        _write_sidecar(output_dir, "hosta", _taps_of("hosta", {"acme/tools": _DEFAULT_REF}))
        rebuild_taps_block(output_dir)
        name = tap_input_name("acme/tools", _DEFAULT_REF)
        common_dir = output_dir / "hosts" / "darwin" / "common"
        common_dir.mkdir(parents=True)
        (common_dir / "shared.nix").write_text(f"# old ref: {name}\n{{ }}\n")
        _write_sidecar(output_dir, "hosta", _taps_of("hosta", {}))

        rebuild_taps_block(output_dir)

        assert name not in _block(output_dir)

    def test_query_param_tap_name_in_taps_block_is_not_treated_as_declared_input(self, output_dir: Path) -> None:
        self._lose_sidecar(output_dir)
        name = tap_input_name("acme/tools", _DEFAULT_REF)
        # Replace the declared input in flake.nix with one whose URL query mentions `name`.
        _write_sidecar(output_dir, "hostb", _taps_of("hostb", {"acme/tools": _OTHER_REF}))
        flake = output_dir / "flake.nix"
        other_name = tap_input_name("acme/tools", _OTHER_REF)
        flake.write_text(
            flake.read_text().replace(
                f'    {name} = {{ url = "{_DEFAULT_REF}"; flake = false; }};',
                f'    {other_name} = {{ url = "git+https://example.com/repo?ref={name}"; flake = false; }};',
            )
        )

        rebuild_taps_block(output_dir)

        assert other_name in _block(output_dir)

    def test_symlinked_and_git_nix_files_are_skipped(self, output_dir: Path, tmp_path: Path) -> None:
        self._lose_sidecar(output_dir)
        (output_dir / "hosts" / "darwin" / "hosta" / "homebrew-packages.nix").unlink()
        (output_dir / "hosts" / "darwin" / "hosta" / "configuration.nix").write_text("{ }\n")
        name = tap_input_name("acme/tools", _DEFAULT_REF)
        outside = tmp_path / "outside.nix"
        outside.write_text(f'{{ inputs, ... }}: {{ x = inputs."{name}"; }}\n')
        (output_dir / "linked.nix").symlink_to(outside)
        git_dir = output_dir / ".git"
        git_dir.mkdir()
        (git_dir / "ignored.nix").write_text(f'{{ inputs, ... }}: {{ x = inputs."{name}"; }}\n')
        _write_sidecar(output_dir, "hostb", _taps_of("hostb", {}))

        rebuild_taps_block(output_dir)

        assert name not in _block(output_dir)

    def test_commented_out_tap_reference_in_module_does_not_block_removal(self, output_dir: Path) -> None:
        self._lose_sidecar(output_dir)
        name = tap_input_name("acme/tools", _DEFAULT_REF)
        (output_dir / "hosts" / "darwin" / "hosta" / "homebrew-packages.nix").write_text(
            f"script = ''\n  echo ''$HOME\n'';\n# {name}\n/* {name} */\nother = ''ok'';\n"
        )
        _write_sidecar(output_dir, "hostb", _taps_of("hostb", {}))

        rebuild_taps_block(output_dir)

        assert name not in _block(output_dir)

    def test_dotted_tap_declaration_in_taps_block_is_still_protected(self, output_dir: Path) -> None:
        self._lose_sidecar(output_dir)
        name = tap_input_name("acme/tools", _DEFAULT_REF)
        flake = output_dir / "flake.nix"
        flake.write_text(
            flake.read_text().replace(
                f'    {name} = {{ url = "{_DEFAULT_REF}"; flake = false; }};',
                f'    {name}.url = "{_DEFAULT_REF}";\n    {name}.flake = false;',
            )
        )
        _write_sidecar(output_dir, "hostb", _taps_of("hostb", {}))

        with pytest.raises(ValueError, match=r"hosta.*\.mac2nix-meta\.json is missing"):
            rebuild_taps_block(output_dir)

    def test_multiple_missing_sidecars_use_plural_wording(self, output_dir: Path) -> None:
        self._lose_sidecar(output_dir)
        hostc = output_dir / "hosts" / "darwin" / "hostc"
        hostc.mkdir(parents=True)
        (hostc / "configuration.nix").write_text("{ }\n")
        _write_sidecar(output_dir, "hostb", _taps_of("hostb", {}))

        with pytest.raises(ValueError, match=r"hosta.*hostc.*are missing -- restore them"):
            rebuild_taps_block(output_dir)

    def test_a_host_named_result_is_not_taken_for_a_build_link(self, output_dir: Path) -> None:
        self._lose_sidecar(output_dir)
        darwin = output_dir / "hosts" / "darwin"
        (darwin / "hosta").rename(darwin / "result")
        self._assert_blocked(output_dir, match=r"result.*\.mac2nix-meta\.json is missing")

    def test_a_result_link_out_of_the_repo_is_skipped(self, output_dir: Path, tmp_path: Path) -> None:
        self._lose_sidecar(output_dir)
        name = tap_input_name("acme/tools", _DEFAULT_REF)
        (output_dir / "hosts" / "darwin" / "hosta" / "homebrew-packages.nix").write_text("{ }\n")
        store = tmp_path / "store"
        store.mkdir()
        (store / "module.nix").write_text(f"{{ inputs, ... }}: inputs.{name}\n")
        (output_dir / "result").symlink_to(store)
        _write_sidecar(output_dir, "hostb", _taps_of("hostb", {}))

        rebuild_taps_block(output_dir)

        assert name not in _block(output_dir)

    @staticmethod
    def _relocate(output_dir: Path, host: str, new_parent: Path) -> None:
        """Move *host*'s directory into *new_parent* and leave a link in its place."""
        host_dir = output_dir / "hosts" / "darwin" / host
        new_parent.mkdir(exist_ok=True)
        host_dir.rename(new_parent / host)
        host_dir.symlink_to(new_parent / host)

    def test_a_host_behind_an_in_repo_link_is_protected(self, output_dir: Path) -> None:
        self._lose_sidecar(output_dir)
        self._relocate(output_dir, "hosta", output_dir / "machines")
        (output_dir / "machines" / "hosta" / "loop").symlink_to(output_dir)
        self._assert_blocked(output_dir)

    @pytest.mark.parametrize("linked", ["host", "subdirectory", "file"])
    def test_a_module_linked_into_a_pruned_directory_is_protected(self, output_dir: Path, linked: str) -> None:
        self._lose_sidecar(output_dir)
        hidden = output_dir / ".direnv"
        if linked == "host":
            self._relocate(output_dir, "hosta", hidden)
        else:
            hidden.mkdir()
            host_dir = output_dir / "hosts" / "darwin" / "hosta"
            (host_dir / "configuration.nix").write_text("{ }\n")
            module = host_dir / "homebrew-packages.nix"
            module.rename(hidden / "taps.nix")
            if linked == "file":
                module.symlink_to(hidden / "taps.nix")
            else:
                (host_dir / "modules").symlink_to(hidden)
        self._assert_blocked(output_dir)

    def test_a_link_to_flake_nix_does_not_count_the_taps_block_as_a_use(self, output_dir: Path) -> None:
        self._lose_sidecar(output_dir)
        (output_dir / "hosts" / "darwin" / "hosta" / "homebrew-packages.nix").write_text("{ }\n")
        (output_dir / "alias.nix").symlink_to(output_dir / "flake.nix")
        _write_sidecar(output_dir, "hostb", _taps_of("hostb", {}))

        rebuild_taps_block(output_dir)

        assert tap_input_name("acme/tools", _DEFAULT_REF) not in _block(output_dir)

    def test_a_linked_host_with_a_sidecar_can_drop_its_tap(self, output_dir: Path) -> None:
        """Its homebrew-packages.nix is about to be regenerated, so it doesn't count as a use."""
        self._lose_sidecar(output_dir)
        _write_sidecar(output_dir, "hosta", _taps_of("hosta", {}))
        self._relocate(output_dir, "hosta", output_dir / "machines")
        hostc = output_dir / "hosts" / "darwin" / "hostc"
        hostc.mkdir()
        (hostc / "configuration.nix").write_text("{ }\n")

        rebuild_taps_block(output_dir)

        assert tap_input_name("acme/tools", _DEFAULT_REF) not in _block(output_dir)

    def test_a_missing_sidecar_host_symlinking_to_another_hosts_module_is_protected(self, output_dir: Path) -> None:
        self._lose_sidecar(output_dir)
        _write_sidecar(output_dir, "hostb", _taps_of("hostb", {}))
        darwin = output_dir / "hosts" / "darwin"
        hosta_mod = darwin / "hosta" / "homebrew-packages.nix"
        hostb_mod = darwin / "hostb" / "homebrew-packages.nix"
        hosta_mod.rename(hostb_mod)
        hosta_mod.symlink_to(hostb_mod)
        self._assert_blocked(output_dir)

    def test_a_pruned_name_symlink_to_an_in_repo_directory_is_followed(self, output_dir: Path) -> None:
        self._lose_sidecar(output_dir)
        hidden_target = output_dir / ".venv" / "shared"
        hidden_target.mkdir(parents=True)
        host_dir = output_dir / "hosts" / "darwin" / "hosta"
        (host_dir / "configuration.nix").write_text("{ }\n")
        (host_dir / "homebrew-packages.nix").rename(hidden_target / "taps.nix")
        (host_dir / ".direnv").symlink_to(hidden_target)
        self._assert_blocked(output_dir)

    def test_a_host_behind_a_link_out_of_the_repo_is_skipped(self, output_dir: Path, tmp_path: Path) -> None:
        self._lose_sidecar(output_dir)
        self._relocate(output_dir, "hosta", tmp_path / "elsewhere")
        name = tap_input_name("acme/tools", _DEFAULT_REF)
        (output_dir / "shared.nix").write_text(f"{{ inputs, ... }}: inputs.{name}\n")
        _write_sidecar(output_dir, "hostb", _taps_of("hostb", {}))

        rebuild_taps_block(output_dir)

        assert name not in _block(output_dir)

    def test_a_sidecar_behind_a_link_out_of_the_repo_is_not_read(self, output_dir: Path, tmp_path: Path) -> None:
        external = tmp_path / "elsewhere"
        external.mkdir()
        (external / META_FILENAME).write_text(json.dumps(_taps_of("ext", {"acme/tools": _DEFAULT_REF})))
        darwin = output_dir / "hosts" / "darwin"
        darwin.mkdir(parents=True, exist_ok=True)
        (darwin / "ext").symlink_to(external)

        rebuild_taps_block(output_dir)

        assert tap_input_name("acme/tools", _DEFAULT_REF) not in _block(output_dir)

    def test_an_out_of_repo_sidecar_symlink_still_protects_host_taps(self, output_dir: Path, tmp_path: Path) -> None:
        self._lose_sidecar(output_dir)
        external = tmp_path / "elsewhere" / META_FILENAME
        external.parent.mkdir()
        external.write_text(json.dumps(_taps_of("hosta", {"acme/tools": _DEFAULT_REF})))
        (output_dir / "hosts" / "darwin" / "hosta" / META_FILENAME).symlink_to(external)
        self._assert_blocked(output_dir)

    @pytest.mark.parametrize(
        ("prefix", "protected"),
        [("", True), ('tag = "${"#"}"; ', True), ("# ", False)],
        ids=["used", "after-a-nested-string", "commented-out"],
    )
    def test_a_use_in_the_users_part_of_flake_nix_counts(self, output_dir: Path, prefix: str, protected: bool) -> None:
        self._lose_sidecar(output_dir)
        name = tap_input_name("acme/tools", _DEFAULT_REF)
        (output_dir / "hosts" / "darwin" / "hosta" / "homebrew-packages.nix").write_text("{ }\n")
        flake = output_dir / "flake.nix"
        anchor = "      darwinConfigurations = {\n"
        text = flake.read_text()
        assert anchor in text
        flake.write_text(text.replace(anchor, f"      {prefix}myTap = inputs.{name};\n{anchor}"))

        if protected:
            self._assert_blocked(output_dir, match=r"flake\.nix still uses.*hosta.*is missing")
        else:
            _write_sidecar(output_dir, "hostb", _taps_of("hostb", {}))
            rebuild_taps_block(output_dir)
            assert name not in _block(output_dir)

    @pytest.mark.parametrize(
        "decl",
        [
            '    {name}."url" = "{ref}";\n',
            '    {name} . url = "{ref}";\n',
            '    {name} /* c */ .url = "{ref}";\n',
        ],
        ids=["quoted-subattr", "spaced-dot", "commented-dot"],
    )
    def test_dotted_tap_declarations_with_spaces_comments_or_quotes_are_protected(
        self, output_dir: Path, decl: str
    ) -> None:
        self._lose_sidecar(output_dir)
        name = tap_input_name("acme/tools", _DEFAULT_REF)
        flake = output_dir / "flake.nix"
        old = f'    {name} = {{ url = "{_DEFAULT_REF}"; flake = false; }};\n'
        text = flake.read_text()
        assert old in text
        flake.write_text(text.replace(old, decl.format(name=name, ref=_DEFAULT_REF)))
        self._assert_blocked(output_dir)

    def test_symlinked_state_file_refuses_without_modifying_flake_nix(self, output_dir: Path, tmp_path: Path) -> None:
        _write_sidecar(output_dir, "hosta", _taps_of("hosta", {"acme/tools": _DEFAULT_REF}))
        external = tmp_path / "external-state.json"
        external.write_text("{}")
        (output_dir / STATE_FILENAME).symlink_to(external)
        before_flake = (output_dir / "flake.nix").read_text()

        with pytest.raises(ValueError, match=r"\.mac2nix-state\.json is a symlink"):
            rebuild_taps_block(output_dir)

        assert (output_dir / "flake.nix").read_text() == before_flake
        assert external.read_text() == "{}"

    def test_in_repo_symlinked_flake_nix_refuses_with_symlink_error(self, output_dir: Path) -> None:
        self._lose_sidecar(output_dir)
        real_flake = output_dir / "real-flake.nix"
        (output_dir / "flake.nix").rename(real_flake)
        (output_dir / "flake.nix").symlink_to(real_flake)
        _write_sidecar(output_dir, "hostb", _taps_of("hostb", {}))

        with pytest.raises(ValueError, match=r"flake\.nix is a symlink"):
            rebuild_taps_block(output_dir)


class TestStripNixComments:
    @pytest.mark.parametrize(
        "code",
        [
            '"${"#"}"',
            '"${f { a = "}"; b = "/*"; }}#"',
            '"${"${"#"}"}#"',
            "''${\"#\"}#''",
            "\"${''#''}#\"",
            r'"\${" + "#"',
            '"$${" + "#"',
            '"$$${"#"}"',
            "'' ''${ '' + \"#\"",
            "'' $${ '' + \"#\"",
            "'' ''' # ''",
            r"'' ''\n # ''",
            "x'' + \"#\"",
            '{ a = { }; } // { b = "#"; }',
            "https://example.com/*wild",
            "https://example.com/''bar",
        ],
    )
    def test_only_the_comment_after_the_code_is_removed(self, code: str) -> None:
        assert strip_nix_comments(f"{code}; # gone\nkept") == f"{code};  \nkept"

    def test_a_comment_inside_an_interpolation_is_removed(self) -> None:
        assert strip_nix_comments('"${/* " } */ x # "}\n}#"') == '"${  x  \n}#"'

    def test_unclosed_block_comments_do_not_backtrack_quadratically(self) -> None:
        assert strip_nix_comments("a " + "/* " * 5000) == "a  "


class TestHandEditWarning:
    @staticmethod
    def _warnings(caplog: pytest.LogCaptureFixture) -> list[str]:
        return [r.message for r in caplog.records if "MAC2NIX:TAPS" in r.message]

    def test_normal_second_run_does_not_warn(self, output_dir: Path, caplog: pytest.LogCaptureFixture) -> None:
        _write_sidecar(output_dir, "hosta", _taps_of("hosta", {"acme/tools": _DEFAULT_REF}))
        with caplog.at_level(logging.WARNING, logger="mac2nix.generators._flake_blocks"):
            rebuild_taps_block(output_dir)
            rebuild_taps_block(output_dir)
            _write_sidecar(output_dir, "hosta", _taps_of("hosta", {}))
            rebuild_taps_block(output_dir)

        assert self._warnings(caplog) == []

    def test_hand_edit_warns_and_is_overwritten(self, output_dir: Path, caplog: pytest.LogCaptureFixture) -> None:
        _write_sidecar(output_dir, "hosta", _taps_of("hosta", {"acme/tools": _DEFAULT_REF}))
        rebuild_taps_block(output_dir)
        flake = output_dir / "flake.nix"
        flake.write_text(flake.read_text().replace(_END, f'  extra.url = "github:x/y";\n    {_END}'))

        with caplog.at_level(logging.WARNING, logger="mac2nix.generators._flake_blocks"):
            rebuild_taps_block(output_dir)

        assert len(self._warnings(caplog)) == 1
        assert "extra.url" not in flake.read_text()

    def test_non_blank_block_without_a_stored_hash_warns(
        self, output_dir: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        flake = output_dir / "flake.nix"
        flake.write_text(flake.read_text().replace(_END, f'  extra.url = "github:x/y";\n    {_END}'))
        assert not (output_dir / ".mac2nix-state.json").exists()

        with caplog.at_level(logging.WARNING, logger="mac2nix.generators._flake_blocks"):
            rebuild_taps_block(output_dir)

        assert len(self._warnings(caplog)) == 1

    def test_blank_block_without_a_stored_hash_does_not_warn(
        self, output_dir: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        with caplog.at_level(logging.WARNING, logger="mac2nix.generators._flake_blocks"):
            rebuild_taps_block(output_dir)

        assert self._warnings(caplog) == []

    def test_state_file_with_only_the_hosts_hash_keeps_it(
        self, output_dir: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        state_path = output_dir / ".mac2nix-state.json"
        state_path.write_text(json.dumps({"flake_hosts_block_hash": "abc123"}))
        _write_sidecar(output_dir, "hosta", _taps_of("hosta", {"acme/tools": _DEFAULT_REF}))

        with caplog.at_level(logging.WARNING, logger="mac2nix.generators._flake_blocks"):
            rebuild_taps_block(output_dir)

        state = json.loads(state_path.read_text())
        assert state["flake_hosts_block_hash"] == "abc123"
        assert state[_HASH_KEY] == hashlib.sha256(_inner(output_dir).encode()).hexdigest()
        assert self._warnings(caplog) == []


def _inner(output_dir: Path) -> str:
    block = _block(output_dir)
    return block[block.index("\n") + 1 :]


class TestWriteFailure:
    def test_failed_write_leaves_flake_nix_and_no_temp_file(self, output_dir: Path) -> None:
        _write_sidecar(output_dir, "hosta", _taps_of("hosta", {"acme/tools": _DEFAULT_REF}))
        before = _snapshot(output_dir)
        files_before = sorted(p.name for p in output_dir.iterdir())

        with (
            patch.object(_flake_blocks.os, "fsync", side_effect=OSError("disk full")),
            pytest.raises(OSError, match="disk full"),
        ):
            rebuild_taps_block(output_dir)

        assert _snapshot(output_dir) == before
        assert sorted(p.name for p in output_dir.iterdir()) == files_before

    def test_file_mode_is_kept(self, output_dir: Path) -> None:
        flake = output_dir / "flake.nix"
        flake.chmod(0o640)
        _write_sidecar(output_dir, "hosta", _taps_of("hosta", {"acme/tools": _DEFAULT_REF}))

        rebuild_taps_block(output_dir)

        assert stat.S_IMODE(flake.stat().st_mode) == 0o640
        assert "flake = false" in flake.read_text()


class TestReplaceFileAndSymlinks:
    def test_refuse_symlinks_allows_regular_and_missing_paths_and_rejects_symlinks(self, tmp_path: Path) -> None:
        regular = tmp_path / "regular.txt"
        regular.write_text("ok")
        missing = tmp_path / "missing.txt"
        link = tmp_path / "link.txt"
        link.symlink_to(regular)

        refuse_symlinks(regular, missing)
        with pytest.raises(ValueError, match="symlink"):
            refuse_symlinks(regular, link)

    def test_replace_file_creates_new_file_with_umask_mode(self, tmp_path: Path) -> None:
        sibling = tmp_path / "sibling.nix"
        sibling.write_bytes(b"")
        target = tmp_path / "new.nix"
        replace_file(target, b"{ }\n")

        assert target.read_bytes() == b"{ }\n"
        assert stat.S_IMODE(target.stat().st_mode) == stat.S_IMODE(sibling.stat().st_mode)

    def test_replace_file_preserves_existing_mode(self, tmp_path: Path) -> None:
        target = tmp_path / "existing.nix"
        target.write_bytes(b"old")
        target.chmod(0o640)

        replace_file(target, b"new")

        assert target.read_bytes() == b"new"
        assert stat.S_IMODE(target.stat().st_mode) == 0o640

    def test_replace_file_refuses_symlink_without_touching_target(self, tmp_path: Path) -> None:
        outside = tmp_path / "outside.nix"
        outside.write_bytes(b"keep")
        link = tmp_path / "link.nix"
        link.symlink_to(outside)

        with pytest.raises(ValueError, match="symlink"):
            replace_file(link, b"overwrite")

        assert outside.read_bytes() == b"keep"
        assert link.is_symlink()

    def test_replace_file_failure_on_new_file_leaves_no_empty_target_or_temp(self, tmp_path: Path) -> None:
        target = tmp_path / "new.nix"

        with (
            patch.object(_flake_blocks.os, "fsync", side_effect=OSError("disk full")),
            pytest.raises(OSError, match="disk full"),
        ):
            replace_file(target, b"data")

        assert not target.exists()
        assert list(tmp_path.iterdir()) == []

    def test_replace_file_refuses_symlink_appearing_before_replace(self, tmp_path: Path) -> None:
        outside = tmp_path / "outside.nix"
        outside.write_bytes(b"keep")
        target = tmp_path / "target.nix"
        real_fsync = _flake_blocks.os.fsync

        def swap_to_symlink(fd: int) -> None:
            real_fsync(fd)
            target.symlink_to(outside)

        with (
            patch.object(_flake_blocks.os, "fsync", side_effect=swap_to_symlink),
            pytest.raises(ValueError, match="symlink"),
        ):
            replace_file(target, b"overwrite")

        assert outside.read_bytes() == b"keep"
        assert target.is_symlink()
        assert sorted(p.name for p in tmp_path.iterdir()) == ["outside.nix", "target.nix"]
