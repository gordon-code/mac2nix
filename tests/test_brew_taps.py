"""Tests for mac2nix._brew_taps: tap names, tap remotes and flake references."""

from __future__ import annotations

import itertools
import json
import re
import shutil
import subprocess

import pytest

from mac2nix._brew_taps import (
    is_safe_tap_url,
    is_valid_flake_ref,
    normalize_tap_name,
    tap_flake_ref,
    tap_input_name,
)

_ACCEPTED_URLS = {
    "https://git.example.com/acme/tools": "git+https://git.example.com/acme/tools",
    "https://git.example.com/acme/tools/": "git+https://git.example.com/acme/tools",
    "https://git.example.com/acme/tools.git": "git+https://git.example.com/acme/tools.git",
    "https://git.example.com:8443/acme/tools": "git+https://git.example.com:8443/acme/tools",
    "https://git.example.com:65535/acme/tools": "git+https://git.example.com:65535/acme/tools",
    "https://git.example.com/a/b/c": "git+https://git.example.com/a/b/c",
    "https://git.example.com/~u/r+x_1.2": "git+https://git.example.com/~u/r+x_1.2",
    "https://github.com:443/o/r": "git+https://github.com:443/o/r",
    "https://github.com/o/r/x": "git+https://github.com/o/r/x",
    "https://github.com/o": "git+https://github.com/o",
    "ssh://git@git.example.com/acme/tools": "git+ssh://git@git.example.com/acme/tools",
    "ssh://git@git.example.com:2222/acme/tools": "git+ssh://git@git.example.com:2222/acme/tools",
    "git@git.example.com:acme/tools": "git+ssh://git@git.example.com/acme/tools",
    "git@github.com:o/r.git": "git+ssh://git@github.com/o/r.git",
    "https://github.com/o/r": "github:o/r",
    "https://github.com/o/r/": "github:o/r",
    "https://github.com/o/r.git": "github:o/r",
    "https://GitHub.com/o/r": "github:o/r",
    "https://github.com/a/b.git": "github:a/b",
}

_REFUSED_URLS = [
    "",
    "http://git.example.com/acme/tools",
    "ftp://git.example.com/acme/tools",
    "git://git.example.com/acme/tools",
    "file:///acme/tools",
    "path:/acme/tools",
    "/acme/tools",
    "https://git.example.com",
    "https://git.example.com/",
    "https://sekret@git.example.com/acme/tools",
    "https://sekret:pw@git.example.com/acme/tools",
    "ssh://sekret@git.example.com/acme/tools",
    "ssh://git:sekret@git.example.com/acme/tools",
    "sekret@git.example.com:acme/tools",
    "git@git.example.com:",
    "git@git.example.com:acme/../tools",
    "https://git.example.com/acme/../tools",
    "https://git.example.com/acme/./tools",
    "https://git.example.com/acme//tools",
    "https://git.example.com//acme/tools",
    "https://git.example.com/acme/-tools",
    "https://git.example.com/acme/tools%2Fx",
    "https://git.example.com/acme/tools@x",
    "https://git.example.com/acme/tools?dir=x",
    "https://git.example.com/acme/tools#x",
    "https://git.example.com/acme/to ols",
    "https://git.example.com/acme/tools\n",
    "https://git.example.com/acme/tools\\x",
    "https://-git.example.com/acme/tools",
    "https://git-.example.com/acme/tools",
    "https://git..example.com/acme/tools",
    "https://git.example.com%2eorg/acme/tools",
    "https://[::1]/acme/tools",
    "https://git.example.com:0/acme/tools",
    "https://git.example.com:65536/acme/tools",
    "https://git.example.com:99999/acme/tools",
    "https://git.example.com:/acme/tools",
    "https://git.example.com:80a/acme/tools",
    "https://u\N{KELVIN SIGN}.example.com/acme/tools",
]

_TAPS = [
    "acme/tools",
    "Acme/Tools",
    "a.b/c",
    "a/b",
    "homebrew/services",
    "homebrew/core",
    "x/y.z",
    "\N{KELVIN SIGN}/b",
    "bad",
]


class TestNormalizeTapName:
    @pytest.mark.parametrize(
        ("name", "expected"),
        [
            ("acme/tools", "acme/tools"),
            ("Acme/Tools", "acme/tools"),
            ("a.b/c", "a.b/c"),
            ("a_b/c-d", "a_b/c-d"),
            ("homebrew/core", "homebrew/core"),
            ("homebrew/homebrew", "homebrew/homebrew"),
        ],
    )
    def test_accepted(self, name: str, expected: str) -> None:
        assert normalize_tap_name(name) == expected

    @pytest.mark.parametrize(
        "name",
        [
            "",
            "acme",
            "acme/",
            "/tools",
            "acme/tools/x",
            "homebrew/homebrew-core/x",
            "\N{KELVIN SIGN}/b",  # Kelvin sign: .lower() would turn it into an ASCII 'k'
            "acme/\N{KELVIN SIGN}",
            "acme/homebrew-tools",
            "acme/Homebrew-tools",
            "acme/linuxbrew-tools",
            "-acme/tools",
            "acme/.tools",
            "acme/tools\n",
            "acme/to ols",
            'acme/to"ols',
            "acme/to@ols",
            "acme/../tools",
        ],
    )
    def test_refused(self, name: str) -> None:
        assert normalize_tap_name(name) is None


class TestTapUrl:
    @pytest.mark.parametrize("url", _ACCEPTED_URLS)
    def test_accepted(self, url: str) -> None:
        assert is_safe_tap_url(url) is True

    @pytest.mark.parametrize("url", _REFUSED_URLS)
    def test_refused(self, url: str) -> None:
        assert is_safe_tap_url(url) is False


class TestTapFlakeRef:
    @pytest.mark.parametrize(("url", "ref"), list(_ACCEPTED_URLS.items()))
    def test_ref_for_each_accepted_url(self, url: str, ref: str) -> None:
        assert tap_flake_ref("acme/tools", url) == ref

    @pytest.mark.parametrize("url", _REFUSED_URLS)
    def test_refused_url_has_no_ref(self, url: str) -> None:
        assert tap_flake_ref("acme/tools", url) is None

    @pytest.mark.parametrize(
        ("tap", "ref"),
        [
            ("acme/tools", "github:acme/homebrew-tools"),
            ("Acme/Tools", "github:acme/homebrew-tools"),
            ("homebrew/services", "github:homebrew/homebrew-services"),
            ("a.b/c", None),  # github: would accept the owner 'a.b' differently from brew
            ("\N{KELVIN SIGN}/b", None),
            ("acme/homebrew-tools", None),
        ],
    )
    def test_no_url_means_the_default_remote(self, tap: str, ref: str | None) -> None:
        assert tap_flake_ref(tap, None) == ref

    @pytest.mark.parametrize(
        ("url", "ref"),
        [
            ("https://github.com/o/r.git.git", None),
            ("https://github.com/o/r.git.git/", None),
            ("https://github.com/o/.hidden", None),
            ("https://github.com/o.x/r", "git+https://github.com/o.x/r"),
            ("https://github.com/o/r", "github:o/r"),
        ],
    )
    def test_github_form_only_when_it_reads_back_as_the_same_repository(self, url: str, ref: str | None) -> None:
        assert tap_flake_ref("a/b", url) == ref

    @pytest.mark.parametrize(
        ("url", "ref"),
        [
            (None, "github:homebrew/homebrew-services"),
            ("https://github.com/homebrew/homebrew-services", "github:homebrew/homebrew-services"),
            ("https://github.com/evil/x", None),
            ("https://github.com/homebrew/other", None),
            ("https://github.com/evil/homebrew-services", None),
            ("https://git.example.com/homebrew/homebrew-services", None),
            ("git@github.com:homebrew/homebrew-services", None),
            ("https://github.com:443/homebrew/homebrew-services", None),
        ],
    )
    def test_homebrew_user_is_pinned_only_to_its_default_repository(self, url: str | None, ref: str | None) -> None:
        assert tap_flake_ref("homebrew/services", url) == ref

    def test_every_ref_is_none_or_accepted_by_the_reader(self) -> None:
        urls = [None, *_ACCEPTED_URLS, *_REFUSED_URLS, "https://github.com/homebrew/homebrew-core"]
        refs = {tap_flake_ref(tap, url) for tap, url in itertools.product(_TAPS, urls)} - {None}
        assert len(refs) > 10
        for tap, url in itertools.product(_TAPS, urls):
            ref = tap_flake_ref(tap, url)
            assert ref is None or is_valid_flake_ref(tap, ref), (tap, url)

    def test_a_tap_without_a_git_remote_has_no_ref(self) -> None:
        # "" is how a scan records a tap directory that has no remote.
        assert tap_flake_ref("acme/tools", "") is None
        assert tap_flake_ref("homebrew/services", "") is None


class TestIsValidFlakeRef:
    @pytest.mark.parametrize(
        ("tap", "ref"),
        [
            ("acme/tools", "github:acme/homebrew-tools"),
            ("acme/tools", "github:o/r"),
            ("acme/tools", "git+https://git.example.com/acme/tools"),
            ("acme/tools", "git+https://git.example.com:8443/acme/tools.git"),
            ("acme/tools", "git+ssh://git@git.example.com/acme/tools"),
        ],
    )
    def test_accepted(self, tap: str, ref: str) -> None:
        assert is_valid_flake_ref(tap, ref) is True

    @pytest.mark.parametrize(
        ("tap", "ref"),
        [
            ("acme/tools", ""),
            ("acme/tools", "path:/x"),
            ("acme/tools", "git+file:///x"),
            ("acme/tools", "http://git.example.com/acme/tools"),
            ("acme/tools", "git+http://git.example.com/acme/tools"),
            ("acme/tools", "git+https://sekret:pw@git.example.com/x/y"),
            ("acme/tools", "git+ssh://sekret@git.example.com/x/y"),
            ("acme/tools", "git+https://git.example.com/acme/tools/"),
            ("acme/tools", "git+https://git.example.com/acme/tools?ref=x"),
            ("acme/tools", "github:o/r/evil"),
            ("acme/tools", "github:o/r?dir=x"),
            ("acme/tools", "github:o/r%2Fevil"),
            ("acme/tools", "github:../r"),
            ("acme/tools", "github:o/r\n"),
            ("acme/tools", "github:o/r.git"),
            ("acme/tools", "git+https://github.com/o/r"),
            ("a.b/c", "github:a.b/homebrew-c"),
            ("\N{KELVIN SIGN}/b", "github:k/homebrew-b"),
            ("homebrew/services", "github:evil/x"),
            ("homebrew/services", "git+https://git.example.com/homebrew/homebrew-services"),
        ],
    )
    def test_refused(self, tap: str, ref: str) -> None:
        assert is_valid_flake_ref(tap, ref) is False


class TestTapInputName:
    def test_shape(self) -> None:
        assert re.fullmatch(r"tap_acme_tools_[0-9a-f]{8}", tap_input_name("acme/tools", "github:acme/homebrew-tools"))
        assert re.fullmatch(r"tap_a_b_c-d_[0-9a-f]{8}", tap_input_name("a.b/c-d", "github:x/y"))

    def test_stable_and_distinct_per_ref_and_tap(self) -> None:
        a = tap_input_name("acme/tools", "github:acme/homebrew-tools")
        assert a == tap_input_name("acme/tools", "github:acme/homebrew-tools")
        assert a != tap_input_name("acme/tools", "git+https://git.example.com/acme/tools")
        assert tap_input_name("a.b/c", "github:x/y") != tap_input_name("a_b/c", "github:x/y")


@pytest.mark.nix
class TestNixParsesTheRefs:
    """For each kind of ref, Nix reads back the repository and nothing else."""

    @pytest.mark.parametrize(
        ("tap", "url", "expected"),
        [
            ("acme/tools", None, {"type": "github", "owner": "acme", "repo": "homebrew-tools"}),
            ("acme/tools", "https://github.com/o/r.git", {"type": "github", "owner": "o", "repo": "r"}),
            (
                "acme/tools",
                "https://git.example.com/acme/tools",
                {"type": "git", "url": "https://git.example.com/acme/tools"},
            ),
            (
                "acme/tools",
                "https://git.example.com:8443/acme/tools.git",
                {"type": "git", "url": "https://git.example.com:8443/acme/tools.git"},
            ),
            (
                "acme/tools",
                "git@git.example.com:acme/tools",
                {"type": "git", "url": "ssh://git@git.example.com/acme/tools"},
            ),
            (
                "acme/tools",
                "ssh://git@git.example.com:2222/acme/tools",
                {"type": "git", "url": "ssh://git@git.example.com:2222/acme/tools"},
            ),
        ],
    )
    def test_parse_flake_ref(self, tap: str, url: str | None, expected: dict[str, str]) -> None:
        nix = shutil.which("nix")
        if nix is None:
            pytest.skip("nix not on PATH")
        ref = tap_flake_ref(tap, url)
        assert ref is not None
        result = subprocess.run(  # noqa: S603
            [
                nix,
                "--extra-experimental-features",
                "nix-command flakes",
                "eval",
                "--json",
                "--impure",
                "--expr",
                f"builtins.parseFlakeRef {json.dumps(ref)}",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        assert json.loads(result.stdout) == expected
