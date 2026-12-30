"""Tests for mac2nix.generators._nix_render: Python-to-Nix literal rendering and Jinja2 plumbing."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import jinja2
import pytest

from mac2nix.generators._nix_render import (
    nix_comment,
    nix_mkdefault,
    nix_post_activation_script,
    nix_string,
    python_to_nix,
    render_template,
    setup_jinja_env,
)
from tests._generate_helpers import assert_activation_script_neutralizes_shell_metacharacters

_BACKSLASH = chr(92)
_DQUOTE = chr(34)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (True, "true"),
        (False, "false"),
        (42, "42"),
        (3.14, "3.14"),
        (None, "null"),
        ("hello", '"hello"'),
        (["a", 1, True], '[ "a" 1 true ]'),
        ({"key": "value"}, '{ key = "value"; }'),
        ({"outer": {"inner": 1}}, "{ outer = { inner = 1; }; }"),
        ({"has space": 1}, '{ "has space" = 1; }'),
        ({"replace": "omw", "with": "On my way!"}, '{ replace = "omw"; "with" = "On my way!"; }'),
        (-1, "(-1)"),
        (-1.5, "(-1.5)"),
        (1e-05, "1.0e-05"),
        (-1e-05, "(-1.0e-05)"),
        (1e22, "1.0e+22"),
        ("line\r\nbreak\r", '"line\\r\nbreak\\r"'),
        (
            dict.fromkeys(["assert", "else", "if", "in", "inherit", "let", "rec", "then", "with"], 1),
            (
                '{ "assert" = 1; "else" = 1; "if" = 1; "in" = 1; "inherit" = 1; '
                '"let" = 1; "rec" = 1; "then" = 1; "with" = 1; }'
            ),
        ),
    ],
    ids=[
        "bool_true",
        "bool_false",
        "int",
        "float",
        "none",
        "str",
        "list",
        "dict_bare_key",
        "nested_dict",
        "dict_key_needs_quoting",
        "dict_key_is_nix_keyword",
        "negative_int",
        "negative_float",
        "sci_notation_positive",
        "sci_notation_negative",
        "sci_notation_large",
        "carriage_return_escaped",
        "all_nix_keywords_quoted",
    ],
)
def test_python_to_nix(value: Any, expected: str) -> None:
    assert python_to_nix(value) == expected


@pytest.mark.nix
@pytest.mark.parametrize(
    "value",
    [
        dict.fromkeys(["assert", "else", "if", "in", "inherit", "let", "rec", "then", "with"], 1),
        dict.fromkeys(["or", "true", "null", "within", "with\n"], 1),
        -1,
        -1.5,
        1e-05,
        -1e-05,
        2.5e-07,
        1e22,
        [-1, 2, -0.5],
        2**63 - 1,
        -(2**63) + 1,
        sys.float_info.min,
        -sys.float_info.min,
        sys.float_info.max,
        "line\r\nbreak\r",
    ],
)
def test_python_to_nix_survives_real_nix_evaluation(require_nix_instantiate: None, value: Any) -> None:
    """A rendered value must evaluate back to itself where `lib.mkDefault` puts it: as a function argument."""
    result = subprocess.run(  # noqa: S603
        ["nix-instantiate", "--eval", "--strict", "--json", "-E", f"(x: x) {python_to_nix(value)}"],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == value


def test_python_to_nix_raises_typeerror_for_unsupported_type() -> None:
    with pytest.raises(TypeError):
        python_to_nix((1, 2, 3))


@pytest.mark.parametrize("value", ["a\x00b", {"bad\x00key": 1}])
def test_python_to_nix_raises_typeerror_for_nul_bytes(value: Any) -> None:
    with pytest.raises(TypeError, match="NUL byte"):
        python_to_nix(value)


@pytest.mark.parametrize("value", [2**63, -(2**63), 5e-324, -5e-324])
def test_python_to_nix_raises_typeerror_for_numbers_nix_cannot_parse(value: float) -> None:
    with pytest.raises(TypeError, match="outside the range Nix can parse"):
        python_to_nix(value)


@pytest.mark.parametrize("value", [float("inf"), float("-inf"), float("nan")])
def test_python_to_nix_raises_typeerror_for_non_finite_float(value: float) -> None:
    """str(float('inf')) is `inf` -- not a valid Nix number literal (Nix parses
    it as an undefined variable reference instead). Must fail loud here, not
    surface as an opaque nix-instantiate syntax error later.
    """
    with pytest.raises(TypeError, match="not a finite number"):
        python_to_nix(value)


def test_nix_string_escapes_backslash() -> None:
    value = "a" + _BACKSLASH + "b"
    assert nix_string(value) == _DQUOTE + "a" + _BACKSLASH + _BACKSLASH + "b" + _DQUOTE


def test_nix_string_escapes_double_quote() -> None:
    value = "say " + _DQUOTE + "hi" + _DQUOTE
    expected = _DQUOTE + "say " + _BACKSLASH + _DQUOTE + "hi" + _BACKSLASH + _DQUOTE + _DQUOTE
    assert nix_string(value) == expected


def test_nix_string_escapes_dollar_brace_interpolation() -> None:
    value = "${danger}"
    assert nix_string(value) == _DQUOTE + _BACKSLASH + "${danger}" + _DQUOTE


def test_nix_mkdefault_wraps_expression() -> None:
    assert nix_mkdefault("true") == "lib.mkDefault true"


def test_nix_post_activation_script_wraps_bodies_in_concat_list() -> None:
    """Deliberately NOT `lib.mkDefault`-wrapped -- confirmed via a real built
    system derivation that home-manager's own nix-darwin integration sets
    this exact option with a plain (higher-precedence) assignment, which
    would silently discard an `mkDefault`-priority definition entirely
    rather than merge with it.
    """
    rendered = nix_post_activation_script(["''\n  echo hi\n''"])
    assert rendered == (
        "system.activationScripts.postActivation.text = (\n"
        '  lib.concatStringsSep "\\n" [\n'
        "    (''\n  echo hi\n'')\n"
        "  ]\n"
        ");"
    )
    assert "mkDefault" not in rendered


def test_nix_post_activation_script_combines_multiple_bodies() -> None:
    rendered = nix_post_activation_script(["''one''", "''two''"])
    assert "(''one'')" in rendered
    assert "(''two'')" in rendered


def test_nix_comment_replaces_newline_variants_with_space() -> None:
    assert nix_comment("a\nb") == "a b"
    assert nix_comment("a\r\nb") == "a b"
    assert nix_comment("a\rb") == "a b"


def test_nix_comment_cannot_be_used_to_break_out_of_a_single_line_nix_comment() -> None:
    malicious = 'x\n  }; system.activationScripts.pwned.text = "id > /tmp/pwned"; { y'
    rendered = nix_comment(malicious)
    assert "\n" not in rendered
    assert "\r" not in rendered


def test_jinja_env_custom_delimiters_do_not_collide_with_nix_braces() -> None:
    loader = jinja2.DictLoader({"fixture.nix.j2": "<% if x %>{ y = << y|nix_value >>; }<% endif %>"})
    env = setup_jinja_env(loader=loader)
    template = env.get_template("fixture.nix.j2")

    assert template.render(x=True, y=5) == "{ y = 5; }"
    assert template.render(x=False, y=5) == ""


def test_render_template_delegates_to_environment() -> None:
    loader = jinja2.DictLoader({"fixture.nix.j2": "<< value|nix_str >>"})
    result = render_template("fixture.nix.j2", {"value": "hi"}, loader=loader)
    assert result == '"hi"'


@pytest.mark.nix
def test_nix_post_activation_script_adversarial_value_stays_quoted(tmp_path: Path) -> None:
    marker = 'inject`ed $(rm -rf /) ; "quoted"\nnewline'
    body = f"let\n  wallpaperPath = {nix_string(marker)};\nin\n''\n  ${{lib.escapeShellArg wallpaperPath}}\n''"
    rendered = nix_post_activation_script([body])

    assert_activation_script_neutralizes_shell_metacharacters(rendered, marker, tmp_path)


@pytest.fixture
def require_nix_instantiate() -> None:
    if shutil.which("nix-instantiate") is None:
        pytest.skip("nix-instantiate not on PATH")


@pytest.mark.nix
@pytest.mark.parametrize(
    "value",
    [
        pytest.param({"a": {"b": 1, "c": "x"}}, id="nested_dict"),
        pytest.param(["a", "b", "c"], id="list_of_strings"),
        pytest.param('has "quotes" and $dollar', id="string_with_quote_and_dollar"),
    ],
)
def test_nix_instantiate_parses_rendered_value(
    require_nix_instantiate: None,
    value: Any,
    tmp_path: Path,
) -> None:
    rendered = python_to_nix(value)
    module_source = f"{{ config, lib, pkgs, ... }}: {{ test = {rendered}; }}"
    module_path = tmp_path / "fixture.nix"
    module_path.write_text(module_source)

    result = subprocess.run(  # noqa: S603
        ["nix-instantiate", "--parse", str(module_path)],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stderr
