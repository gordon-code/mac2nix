"""Tests for Homebrew scanner."""

import json
import logging
import os
import subprocess
from pathlib import Path
from typing import ClassVar
from unittest.mock import patch

import pytest
from pydantic import ValidationError

from mac2nix.models.application import HomebrewState
from mac2nix.scanners._utils import run_command as real_run_command
from mac2nix.scanners.homebrew import HomebrewScanner

_BREWFILE = """\
tap "homebrew/core"
tap "homebrew/cask"
brew "git"
brew "ripgrep"
cask "firefox"
cask "iterm2"
mas "Keynote", id: 409183694
mas "Numbers", id: 409203825
"""

_VERSIONS = """\
git 2.44.0
ripgrep 14.1.0
firefox 124.0
"""


class _BrewRunner:
    """A run_command stand-in that answers by command, so call order does not matter.

    An override is a string (stdout of a successful command), a
    CompletedProcess, or None (run_command found no executable); for
    "repository" it can also be a function from the tap names to that answer.
    A git command runs for real when *git* is True; otherwise it is an error.
    """

    _COMMANDS: ClassVar[dict[tuple[str, ...], str]] = {
        ("brew", "bundle", "dump", "--file=-"): "dump",
        ("brew", "list", "--versions"): "versions",
        ("brew", "list", "--pinned"): "pinned",
        ("brew", "services", "list", "--json"): "services",
        ("brew", "--prefix"): "prefix",
        ("brew", "info", "--cask", "--json=v2", "--installed"): "info",
    }

    def __init__(self, cmd_result, *, git: bool = False, **overrides) -> None:
        self.calls: list[list[str]] = []
        self._git = git
        self._cmd_result = cmd_result
        self._answers = {
            "dump": _BREWFILE,
            "versions": _VERSIONS,
            "pinned": "",
            "services": "[]",
            "prefix": "/opt/homebrew",
            "info": '{"casks": []}',
            "repository": cmd_result("", returncode=1),
        }
        unknown = set(overrides) - set(self._answers)
        assert not unknown, unknown
        self._answers.update(overrides)

    def __call__(self, cmd, **kwargs):
        self.calls.append(list(cmd))
        if cmd[0] == "git":
            assert self._git, f"unexpected command {cmd}"
            return real_run_command(cmd, **kwargs)
        if cmd[:2] == ["brew", "--repository"]:
            answer = self._answers["repository"]
            if callable(answer):
                answer = answer(cmd[2:])
        else:
            answer = self._answers[self._COMMANDS[tuple(cmd)]]
        return self._cmd_result(answer) if isinstance(answer, str) else answer

    def ran(self, *cmd: str) -> bool:
        return list(cmd) in self.calls


def _scan(runner: _BrewRunner) -> HomebrewState:
    with patch("mac2nix.scanners.homebrew.run_command", side_effect=runner):
        return HomebrewScanner().scan()


def _parse(runner: _BrewRunner) -> HomebrewState:
    with patch("mac2nix.scanners.homebrew.run_command", side_effect=runner):
        return HomebrewScanner()._parse_brewfile()


def _git(path: Path, *args: str) -> None:
    # No GIT_* variable: GIT_DIR (set by a git hook, say) would send these commands to another repository.
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    subprocess.run(["git", "-C", str(path), *args], check=True, capture_output=True, env=env)  # noqa: S603, S607


class TestHomebrewScanner:
    def test_name_property(self) -> None:
        assert HomebrewScanner().name == "homebrew"

    def test_is_available_brew_present(self) -> None:
        with patch("mac2nix.scanners.homebrew.shutil.which", return_value="/opt/homebrew/bin/brew"):
            assert HomebrewScanner().is_available() is True

    def test_is_available_brew_absent(self) -> None:
        with patch("mac2nix.scanners.homebrew.shutil.which", return_value=None):
            assert HomebrewScanner().is_available() is False

    def test_parses_taps(self, cmd_result) -> None:
        result = _scan(_BrewRunner(cmd_result))

        assert isinstance(result, HomebrewState)
        assert "homebrew/core" in result.taps
        assert "homebrew/cask" in result.taps

    def test_parses_formulae(self, cmd_result) -> None:
        result = _scan(_BrewRunner(cmd_result))

        assert isinstance(result, HomebrewState)
        formula_names = [f.name for f in result.formulae]
        assert "git" in formula_names
        assert "ripgrep" in formula_names

    def test_parses_casks(self, cmd_result) -> None:
        result = _scan(_BrewRunner(cmd_result))

        assert isinstance(result, HomebrewState)
        cask_names = [c.name for c in result.casks]
        assert "firefox" in cask_names
        assert "iterm2" in cask_names

    def test_parses_mas_apps(self, cmd_result) -> None:
        result = _scan(_BrewRunner(cmd_result))

        assert isinstance(result, HomebrewState)
        assert len(result.mas_apps) == 2
        assert result.mas_apps[0].name == "Keynote"
        assert result.mas_apps[0].app_id == 409183694

    def test_version_enrichment(self, cmd_result) -> None:
        with patch.object(
            HomebrewScanner,
            "_get_cask_versions",
            return_value={"firefox": "124.0", "iterm2": "3.5.0"},
        ):
            result = _scan(_BrewRunner(cmd_result))

        assert isinstance(result, HomebrewState)
        git_formula = next(f for f in result.formulae if f.name == "git")
        assert git_formula.version == "2.44.0"
        firefox_cask = next(c for c in result.casks if c.name == "firefox")
        assert firefox_cask.version == "124.0"

    def test_brew_command_fails(self) -> None:
        with patch(
            "mac2nix.scanners.homebrew.run_command",
            return_value=None,
        ):
            result = HomebrewScanner().scan()

        assert isinstance(result, HomebrewState)
        assert result.taps == []
        assert result.formulae == []
        assert result.casks == []

    def test_parse_brewfile_none_result_does_not_log_brew_not_available(self, caplog: pytest.LogCaptureFixture) -> None:
        with (
            patch("mac2nix.scanners.homebrew.run_command", return_value=None),
            caplog.at_level(logging.WARNING, logger="mac2nix.scanners.homebrew"),
        ):
            state = HomebrewScanner()._parse_brewfile()

        assert state.taps == []
        assert state.formulae == []
        assert state.casks == []
        assert state.mas_apps == []
        assert "tap_urls" in state.model_fields_set
        assert not any("brew not available" in r.message for r in caplog.records)

    def test_parse_brewfile_nonzero_exit_logs_corrected_message(
        self, cmd_result, caplog: pytest.LogCaptureFixture
    ) -> None:
        with (
            patch(
                "mac2nix.scanners.homebrew.run_command",
                return_value=cmd_result("", stderr="boom", returncode=1),
            ),
            caplog.at_level(logging.WARNING, logger="mac2nix.scanners.homebrew"),
        ):
            state = HomebrewScanner()._parse_brewfile()

        assert state.taps == []
        assert state.formulae == []
        assert state.casks == []
        assert state.mas_apps == []
        assert any(r.message == "Unable to enumerate Homebrew state via 'brew bundle dump'" for r in caplog.records)

    def test_skips_comments_and_blanks(self, cmd_result) -> None:
        brewfile = '# Comment line\n\ntap "homebrew/core"\n'
        result = _scan(_BrewRunner(cmd_result, dump=brewfile, versions=""))

        assert isinstance(result, HomebrewState)
        assert result.taps == ["homebrew/core"]

    def test_pinned_formulae(self, cmd_result) -> None:
        result = _scan(_BrewRunner(cmd_result, pinned="node\nnginx\n"))

        assert isinstance(result, HomebrewState)
        git_formula = next(f for f in result.formulae if f.name == "git")
        assert git_formula.pinned is False

    def test_pinned_tap_qualified_formula_matches_its_short_name(self, cmd_result) -> None:
        dump = 'tap "acme/tools", "https://git.example.com/acme/tools"\nbrew "acme/tools/widget"\nbrew "git"\n'
        result = _scan(_BrewRunner(cmd_result, dump=dump, pinned="widget\n", versions="widget 1.2.3\n"))

        widget = next(f for f in result.formulae if f.name == "acme/tools/widget")
        assert widget.pinned is True
        assert widget.version == "1.2.3"
        assert next(f for f in result.formulae if f.name == "git").pinned is False

    def test_services_parsing(self, cmd_result) -> None:
        services_json = json.dumps(
            [
                {
                    "name": "mysql",
                    "status": "started",
                    "user": "wgordon",
                    "file": "/opt/homebrew/opt/mysql/homebrew.mysql.plist",
                    "exit_code": None,
                },
                {"name": "redis", "status": "stopped", "user": None, "file": None, "exit_code": None},
            ]
        )
        result = _scan(_BrewRunner(cmd_result, services=services_json))

        assert isinstance(result, HomebrewState)
        assert len(result.services) == 2
        mysql = next(s for s in result.services if s.name == "mysql")
        assert mysql.status == "started"
        assert mysql.user == "wgordon"
        assert mysql.plist_path == Path("/opt/homebrew/opt/mysql/homebrew.mysql.plist")
        redis = next(s for s in result.services if s.name == "redis")
        assert redis.status == "stopped"
        assert redis.user is None
        assert redis.plist_path is None

    def test_services_empty_json(self, cmd_result) -> None:
        result = _scan(_BrewRunner(cmd_result, services="[]"))

        assert isinstance(result, HomebrewState)
        assert result.services == []

    @pytest.mark.parametrize("prefix", ["/opt/homebrew", "/usr/local"])
    def test_prefix_detected(self, cmd_result, prefix: str) -> None:
        result = _scan(_BrewRunner(cmd_result, prefix=f"{prefix}\n"))

        assert isinstance(result, HomebrewState)
        assert result.prefix == prefix

    def test_prefix_command_fails(self) -> None:
        with patch(
            "mac2nix.scanners.homebrew.run_command",
            return_value=None,
        ):
            result = HomebrewScanner().scan()

        assert isinstance(result, HomebrewState)
        assert result.prefix is None

    def test_services_null_user_file(self, cmd_result) -> None:
        services_json = json.dumps(
            [
                {"name": "dnsmasq", "status": "started", "user": None, "file": None, "exit_code": None},
            ]
        )
        result = _scan(_BrewRunner(cmd_result, services=services_json))

        assert isinstance(result, HomebrewState)
        assert len(result.services) == 1
        assert result.services[0].user is None
        assert result.services[0].plist_path is None


class TestUnreadableParts:
    """A failed `brew services list` or `brew list --pinned` must not look like "none"."""

    @staticmethod
    def _failures(cmd_result) -> dict[str, object]:
        return {
            "exit_1": cmd_result("", returncode=1),
            "exit_1_with_output": cmd_result("[]", returncode=1),
            "none": None,
            "not_json": "not json",
            "blank": "",
            "not_a_list": '{"name": "postgresql@17", "status": "started"}',
        }

    @pytest.mark.parametrize("failure", ["exit_1", "exit_1_with_output", "none", "not_json", "blank", "not_a_list"])
    def test_a_failed_services_call_is_recorded(self, cmd_result, failure: str) -> None:
        state = _scan(_BrewRunner(cmd_result, services=self._failures(cmd_result)[failure]))

        assert state.unreadable == ["services"]
        assert state.services == []

    @pytest.mark.parametrize("failure", ["exit_1", "exit_1_with_output", "none"])
    def test_a_failed_pinned_call_is_recorded(self, cmd_result, failure: str) -> None:
        answers = {"exit_1_with_output": cmd_result("git\n", returncode=1)}
        state = _scan(_BrewRunner(cmd_result, pinned=answers.get(failure, self._failures(cmd_result)[failure])))

        assert state.unreadable == ["pins"]
        assert all(f.pinned is False for f in state.formulae)

    def test_both_failing_are_both_recorded(self, cmd_result) -> None:
        state = _scan(_BrewRunner(cmd_result, services=None, pinned=None))

        assert state.unreadable == ["pins", "services"]

    @pytest.mark.parametrize("pinned", ["", "git\n"])
    def test_no_services_and_no_pins_are_not_failures(self, cmd_result, pinned: str) -> None:
        state = _scan(_BrewRunner(cmd_result, services="[]", pinned=pinned))

        assert state.unreadable == []

    def test_a_scan_file_from_before_the_field_loads_as_complete(self) -> None:
        assert HomebrewState.model_validate({"taps": ["a/b"], "tap_urls": {}}).unreadable == []

    def test_a_scan_file_cannot_name_another_unreadable_part(self) -> None:
        with pytest.raises(ValidationError):
            HomebrewState.model_validate({"unreadable": ["\x1b[2J"]})


class TestTapRemotes:
    """A tap that dumps without a remote is either the default remote or a local tap."""

    @pytest.mark.parametrize(
        ("tap_dir", "expected"),
        [
            ("missing", None),
            ("plain_dir", ""),
            ("linked_dir", ""),
            ("no_remote", ""),
            ("remote", "absent"),
        ],
    )
    def test_tap_without_url_depends_on_its_own_remote(
        self, cmd_result, tmp_path: Path, caplog: pytest.LogCaptureFixture, tap_dir: str, expected: str | None
    ) -> None:
        # Homebrew's own repository is a checkout with a remote: it must not be picked up for the tap.
        repository = tmp_path / "brew"
        repository.mkdir()
        _git(repository, "init", "-q")
        _git(repository, "remote", "add", "origin", "https://git.example.com/parent/brew")
        tap_path = repository / "Library" / "Taps" / "acme" / "homebrew-tools"
        if tap_dir == "linked_dir":
            # nix-homebrew places taps as links into the store, without .git
            store = tmp_path / "store"
            store.mkdir()
            tap_path.parent.mkdir(parents=True)
            tap_path.symlink_to(store)
        elif tap_dir != "missing":
            tap_path.mkdir(parents=True)
            if tap_dir != "plain_dir":
                _git(tap_path, "init", "-q")
        if tap_dir == "remote":
            _git(tap_path, "remote", "add", "origin", "https://git.example.com/acme/tools")

        runner = _BrewRunner(cmd_result, git=True, dump='tap "acme/tools"\n', repository=f"{tap_path}\n")
        with caplog.at_level(logging.WARNING, logger="mac2nix.scanners.homebrew"):
            state = _parse(runner)

        assert state.taps == ["acme/tools"]
        assert state.tap_urls == ({} if expected == "absent" else {"acme/tools": expected})
        unpinned_warning = any("acme/tools" in r.message and "not pinned" in r.message for r in caplog.records)
        assert unpinned_warning == (expected is None)

    def test_tap_directories_come_from_brew_not_from_the_repository(self, cmd_result, tmp_path: Path) -> None:
        # Under nix-homebrew the taps do not sit in <repository>/Library/Taps.
        elsewhere = tmp_path / "nix-homebrew-taps"
        paths = {}
        for tap, has_remote in (("acme/tools", True), ("acme/other", False)):
            path = elsewhere / tap.replace("/", "/homebrew-")
            path.mkdir(parents=True)
            _git(path, "init", "-q")
            if has_remote:
                _git(path, "remote", "add", "origin", "https://git.example.com/" + tap)
            paths[tap] = path

        runner = _BrewRunner(
            cmd_result,
            git=True,
            dump='tap "acme/tools"\ntap "Acme/Other"\ntap "homebrew/core"\n',
            repository=lambda names: "\n".join(str(paths[n]) for n in names),
        )
        state = _parse(runner)

        assert state.tap_urls == {"acme/other": ""}
        assert [c for c in runner.calls if c[:2] == ["brew", "--repository"]] == [
            ["brew", "--repository", "acme/tools", "acme/other"]
        ]

    @pytest.mark.parametrize("failure", ["exit_1", "none", "blank", "short", "long", "relative"])
    def test_failed_directory_lookup_marks_the_taps_unpinned(self, cmd_result, tmp_path: Path, failure: str) -> None:
        answers = {
            "exit_1": cmd_result("", returncode=1),
            "none": None,
            "blank": "\n",
            "short": f"{tmp_path}\n",
            "long": f"{tmp_path}\n{tmp_path}\n{tmp_path}\n",
            "relative": "Library/Taps/a\nLibrary/Taps/b\n",
        }
        runner = _BrewRunner(cmd_result, dump='tap "acme/tools"\ntap "acme/other"\n', repository=answers[failure])
        state = _parse(runner)

        assert state.tap_urls == {"acme/tools": None, "acme/other": None}
        assert state.unreadable == ["taps"]

    def test_a_git_error_leaves_the_tap_unchecked(self, cmd_result, tmp_path: Path) -> None:
        tap_path = tmp_path / "tap"
        (tap_path / ".git").mkdir(parents=True)  # not a repository: git cannot read it
        runner = _BrewRunner(cmd_result, git=True, dump='tap "acme/tools"\n', repository=f"{tap_path}\n")

        state = _parse(runner)
        assert state.tap_urls == {"acme/tools": None}
        assert state.unreadable == []

    def test_scaffold_taps_and_taps_with_a_url_need_no_lookup(self, cmd_result) -> None:
        dump = 'tap "homebrew/core"\ntap "Homebrew/Cask"\ntap "Acme/Tools", "https://git.example.com/acme/tools"\n'
        runner = _BrewRunner(cmd_result, dump=dump)
        state = _parse(runner)

        assert state.tap_urls == {"acme/tools": "https://git.example.com/acme/tools"}
        assert not [c for c in runner.calls if c[:2] == ["brew", "--repository"]]

    def test_tap_name_that_cannot_be_normalized_is_unpinned(self, cmd_result) -> None:
        state = _parse(_BrewRunner(cmd_result, dump='tap "\N{KELVIN SIGN}/tools"\n'))

        assert state.tap_urls == {"\N{KELVIN SIGN}/tools": None}

    @pytest.mark.parametrize(
        "url",
        [
            "https://sekret:pw@git.example.com/acme/tools",
            "https://sekret@git.example.com/acme/tools",
            "ssh://git:sekret@git.example.com/acme/tools",
            "sekret@git.example.com:acme/tools",
            "ftp://sekret:pw@git.example.com/acme/tools",
            "https://git.example.com/acme/tools?access_token=sekret",
            'https://u:sekret"x@git.example.com/acme/tools',
            'https://sekret:#{ENV.fetch("T")}@git.example.com/acme/tools',
        ],
    )
    def test_refused_url_never_reaches_the_scan_json_or_the_log(
        self, cmd_result, caplog: pytest.LogCaptureFixture, url: str
    ) -> None:
        runner = _BrewRunner(cmd_result, dump=f'tap "acme/tools", "{url}"\ncask "widget"\n')
        with caplog.at_level(logging.DEBUG):
            state = _scan(runner)

        assert state.tap_urls == {"acme/tools": None}
        assert "sekret" not in state.model_dump_json()
        assert "sekret" not in caplog.text
        assert any("acme/tools" in r.message for r in caplog.records)

    @pytest.mark.parametrize(
        ("line", "expected"),
        [
            ('tap "acme/tools"', {}),
            ('tap "acme/tools", trusted: true', {}),
            ('tap "acme/tools", trusted: { formulae: ["a", "b"] }', {}),
            (
                'tap "acme/tools", "https://git.example.com/acme/tools"',
                {"acme/tools": "https://git.example.com/acme/tools"},
            ),
            (
                'tap "acme/tools", "https://git.example.com/acme/tools", trusted: true',
                {"acme/tools": "https://git.example.com/acme/tools"},
            ),
            ('tap "acme/tools", force_auto_update: true', {"acme/tools": None}),
            ('tap "acme/tools", "https://git.example.com/acme/tools", force_auto_update: true', {"acme/tools": None}),
            ('tap "acme/tools", trusted: maybe', {"acme/tools": None}),
        ],
    )
    def test_tap_line_forms(self, line: str, expected: dict) -> None:
        taps: list[str] = []
        tap_urls: dict[str, str | None] = {}
        HomebrewScanner()._parse_brewfile_line(line, taps, [], [], [], tap_urls=tap_urls)

        assert taps == ["acme/tools"]
        assert tap_urls == expected


class TestFormulaLink:
    @pytest.mark.parametrize(
        ("line", "link"),
        [
            ('brew "widget", link: true', True),
            ('brew "widget", link: false', False),
            ('brew "widget", args: ["with-x"], link: false', False),
            ('brew "widget", restart_service: :changed, link: false, pin: true', False),
            ('brew "acme/tools/widget", link: true, trusted: true', True),
            ('brew "widget"', None),
            ('brew "widget", args: ["--x, link: true"]', None),
            ('brew "widget, link: true"', None),
            ('brew "widget", link: truthy', None),
        ],
    )
    def test_link_option(self, line: str, link: bool | None) -> None:
        formulae: list = []
        HomebrewScanner()._parse_brewfile_line(line, [], formulae, [], [], tap_urls={})

        assert len(formulae) == 1
        assert formulae[0].link is link

    @pytest.mark.parametrize(
        ("line", "args"),
        [
            ('brew "widget"', []),
            ('brew "widget", args: ["HEAD"]', ["HEAD"]),
            ('brew "acme/tools/widget", args: ["HEAD", "with-foo"], link: false', ["HEAD", "with-foo"]),
            ('brew "widget", link: true', []),
        ],
    )
    def test_build_options(self, line: str, args: list[str]) -> None:
        formulae: list = []
        HomebrewScanner()._parse_brewfile_line(line, [], formulae, [], [], tap_urls={})

        assert len(formulae) == 1
        assert formulae[0].args == args


class TestCaskChecksums:
    _DUMP = 'cask "firefox"\ncask "iterm2"\ncask "acme/tools/app"\ncask "nullsum"\ncask "absent"\n'

    def test_checksum_state_per_cask(self, cmd_result) -> None:
        info = json.dumps(
            {
                "casks": [
                    {"full_token": "firefox", "sha256": "a" * 64},
                    {"full_token": "iterm2", "sha256": "no_check"},
                    {"full_token": "acme/tools/app", "sha256": "b" * 64},
                    {"full_token": "nullsum", "sha256": None},
                    "not a dict",
                    {"sha256": "c" * 64},
                ]
            }
        )
        runner = _BrewRunner(cmd_result, dump=self._DUMP, info=info)
        state = _scan(runner)

        assert {c.name: c.has_checksum for c in state.casks} == {
            "firefox": True,
            "iterm2": False,
            "acme/tools/app": True,
            "nullsum": None,
            "absent": None,
        }
        assert runner.ran("brew", "info", "--cask", "--json=v2", "--installed")

    @pytest.mark.parametrize(
        "info",
        ["failed", None, "not json", "[]", "{}", '{"casks": "x"}'],
    )
    def test_unreadable_answer_leaves_every_checksum_unknown(
        self, cmd_result, caplog: pytest.LogCaptureFixture, info: str | None
    ) -> None:
        answer = cmd_result("", returncode=1) if info == "failed" else info
        with caplog.at_level(logging.WARNING, logger="mac2nix.scanners.homebrew"):
            state = _scan(_BrewRunner(cmd_result, dump=self._DUMP, info=answer))

        assert [c.has_checksum for c in state.casks] == [None] * 5
        assert "checksum state is unknown" in caplog.text

    def test_no_info_call_without_casks(self, cmd_result) -> None:
        runner = _BrewRunner(cmd_result, dump='brew "git"\n')
        _scan(runner)

        assert not runner.ran("brew", "info", "--cask", "--json=v2", "--installed")
