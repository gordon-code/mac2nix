"""Tests for the mac2nix generate CLI command."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from click.testing import CliRunner

from mac2nix.cli import main
from mac2nix.generators import GenerateResult
from mac2nix.generators.scaffold import init_framework
from mac2nix.models.application import BrewCask, HomebrewState
from mac2nix.models.preferences import PreferencesDomain, PreferencesResult
from mac2nix.models.services import ShellConfig
from mac2nix.models.system import SystemConfig
from mac2nix.models.system_state import SystemState
from tests._generate_helpers import _formulae, _register_fake_host


def _write_scan_file(path: Path) -> None:
    domains = [PreferencesDomain(domain_name="com.apple.dock", keys={"tilesize": 48})]
    state = SystemState(
        hostname="h",
        macos_version="26.0",
        architecture="arm64",
        preferences=PreferencesResult(domains=domains),
        system=SystemConfig(hostname="h"),
    )
    state.to_json(path)


class TestGenerateCommand:
    def test_registered(self) -> None:
        runner = CliRunner()
        result = runner.invoke(main, ["--help"])
        assert result.exit_code == 0
        assert "generate" in result.output

    def test_produces_preferences_and_prints_summary(self, tmp_path: Path) -> None:
        output_dir = tmp_path / "repo"
        init_framework(output_dir)
        _register_fake_host(output_dir, "myhost")
        scan_file = tmp_path / "scan.json"
        _write_scan_file(scan_file)

        runner = CliRunner()
        result = runner.invoke(
            main,
            ["generate", str(output_dir), "--hostname", "myhost", "--scan-file", str(scan_file)],
        )

        assert result.exit_code == 0, result.output
        assert (output_dir / "hosts" / "darwin" / "myhost" / "preferences.nix").is_file()
        assert "Generated: preferences" in result.output

    def test_non_scaffolded_directory_fails_and_writes_nothing(self, tmp_path: Path) -> None:
        output_dir = tmp_path / "not-a-repo"
        output_dir.mkdir()
        scan_file = tmp_path / "scan.json"
        _write_scan_file(scan_file)

        runner = CliRunner()
        result = runner.invoke(
            main,
            ["generate", str(output_dir), "--hostname", "myhost", "--scan-file", str(scan_file)],
        )

        assert result.exit_code != 0
        assert not (output_dir / "hosts").exists()

    def test_unregistered_hostname_fails_before_any_scan(self, tmp_path: Path) -> None:
        output_dir = tmp_path / "repo"
        init_framework(output_dir)
        scan_file = tmp_path / "scan.json"
        _write_scan_file(scan_file)

        runner = CliRunner()
        result = runner.invoke(
            main,
            ["generate", str(output_dir), "--hostname", "ghost-host", "--scan-file", str(scan_file)],
        )

        assert result.exit_code != 0
        assert "ghost-host" in result.output
        assert not (output_dir / "hosts" / "darwin" / "ghost-host").exists()

    def test_unallowed_domain_rejected_before_scan_or_write(self, tmp_path: Path) -> None:
        output_dir = tmp_path / "repo"
        init_framework(output_dir)
        _register_fake_host(output_dir, "myhost")
        scan_file = tmp_path / "scan.json"
        _write_scan_file(scan_file)

        runner = CliRunner()
        result = runner.invoke(
            main,
            [
                "generate",
                str(output_dir),
                "--hostname",
                "myhost",
                "--scan-file",
                str(scan_file),
                "--domains",
                "nonsense",
            ],
        )

        assert result.exit_code != 0
        assert not (output_dir / "hosts" / "darwin" / "myhost" / "preferences.nix").exists()

    def test_unreadable_flake_nix_fails_cleanly_not_a_raw_traceback(self, tmp_path: Path) -> None:
        output_dir = tmp_path / "repo"
        init_framework(output_dir)
        flake_path = output_dir / "flake.nix"
        flake_path.chmod(0o000)

        try:
            runner = CliRunner()
            result = runner.invoke(main, ["generate", str(output_dir), "--hostname", "myhost"])
        finally:
            flake_path.chmod(0o644)

        assert result.exit_code != 0
        assert result.exc_info is not None
        assert result.exc_info[0] is SystemExit
        assert "Failed to read" in result.output

    def test_unreadable_hosts_dir_fails_cleanly_not_a_raw_traceback(self, tmp_path: Path) -> None:
        output_dir = tmp_path / "repo"
        init_framework(output_dir)
        hosts_dir = output_dir / "hosts"
        hosts_dir.mkdir()
        hosts_dir.chmod(0o000)

        try:
            runner = CliRunner()
            result = runner.invoke(main, ["generate", str(output_dir), "--hostname", "myhost"])
        finally:
            hosts_dir.chmod(0o755)

        assert result.exit_code != 0
        assert result.exc_info is not None
        assert result.exc_info[0] is SystemExit
        assert "Failed to check" in result.output

    def test_invalid_scan_file_fails_cleanly(self, tmp_path: Path) -> None:
        output_dir = tmp_path / "repo"
        init_framework(output_dir)
        _register_fake_host(output_dir, "myhost")
        scan_file = tmp_path / "scan.json"
        scan_file.write_text("not valid json{{{")

        runner = CliRunner()
        result = runner.invoke(
            main,
            ["generate", str(output_dir), "--hostname", "myhost", "--scan-file", str(scan_file)],
        )

        assert result.exit_code != 0
        assert "Failed to load scan file" in result.output

    def test_path_traversal_hostname_rejected(self, tmp_path: Path) -> None:
        """`--hostname` must go through the same allowlist add-host uses -- otherwise
        host_dir = output_dir / "hosts" / "darwin" / hostname escapes output_dir
        for a value like "../../../../tmp".
        """
        output_dir = tmp_path / "repo"
        init_framework(output_dir)

        runner = CliRunner()
        result = runner.invoke(main, ["generate", str(output_dir), "--hostname", "../../evil"])

        assert result.exit_code != 0
        assert not (tmp_path / "evil").exists()

    def test_inline_scan_success_when_no_scan_file_given(self, tmp_path: Path) -> None:
        output_dir = tmp_path / "repo"
        init_framework(output_dir)
        _register_fake_host(output_dir, "myhost")

        domains = [PreferencesDomain(domain_name="com.apple.dock", keys={"tilesize": 48})]
        state = SystemState(
            hostname="h",
            macos_version="26.0",
            architecture="arm64",
            preferences=PreferencesResult(domains=domains),
            system=SystemConfig(hostname="h"),
        )

        with patch("mac2nix.cli.run_scan", new=AsyncMock(return_value=state)):
            runner = CliRunner()
            result = runner.invoke(main, ["generate", str(output_dir), "--hostname", "myhost"])

        assert result.exit_code == 0, result.output
        assert (output_dir / "hosts" / "darwin" / "myhost" / "preferences.nix").is_file()

    def test_inline_scan_runtime_error_fails_cleanly(self, tmp_path: Path) -> None:
        output_dir = tmp_path / "repo"
        init_framework(output_dir)
        _register_fake_host(output_dir, "myhost")

        with patch("mac2nix.cli.run_scan", new=AsyncMock(side_effect=RuntimeError("orchestrator failed"))):
            runner = CliRunner()
            result = runner.invoke(main, ["generate", str(output_dir), "--hostname", "myhost"])

        assert result.exit_code != 0
        assert "orchestrator failed" in result.output
        assert not (output_dir / "hosts" / "darwin" / "myhost" / "preferences.nix").exists()

    def test_generate_all_failure_wraps_as_click_exception(self, tmp_path: Path) -> None:
        """generate_all() can raise after _check_host_registered has already passed --
        e.g. GenerateError from corrupted sentinel markers (mirrors
        test_generate_all.py::test_missing_sentinel_markers_raise_clear_generate_error).
        This must surface as a clean ClickException through the CLI, not a raw traceback.
        """
        output_dir = tmp_path / "repo"
        init_framework(output_dir)
        host_dir = _register_fake_host(output_dir, "myhost")
        config_path = host_dir / "configuration.nix"
        stripped = config_path.read_text().replace(
            "  # MAC2NIX:GENERATE:BEGIN -- generated by `mac2nix generate`; do not edit by hand\n"
            "  # MAC2NIX:GENERATE:END\n",
            "",
        )
        config_path.write_text(stripped)
        scan_file = tmp_path / "scan.json"
        _write_scan_file(scan_file)

        runner = CliRunner()
        result = runner.invoke(
            main,
            ["generate", str(output_dir), "--hostname", "myhost", "--scan-file", str(scan_file)],
        )

        assert result.exit_code != 0
        assert result.exc_info is not None
        assert result.exc_info[0] is SystemExit
        assert "sentinel" in result.output

    def test_skipped_domain_prints_reason(self, tmp_path: Path) -> None:
        """Mirrors test_generate_all.py::test_missing_system_domain_skips_preferences,
        but asserts on the CLI's own echo formatting for result.skipped (cli.py:477-478),
        which had no coverage at the CLI layer.
        """
        output_dir = tmp_path / "repo"
        init_framework(output_dir)
        _register_fake_host(output_dir, "myhost")
        scan_file = tmp_path / "scan.json"
        domains = [PreferencesDomain(domain_name="com.apple.dock", keys={"tilesize": 48})]
        state = SystemState(
            hostname="h",
            macos_version="26.0",
            architecture="arm64",
            preferences=PreferencesResult(domains=domains),
            system=None,
        )
        state.to_json(scan_file)

        runner = CliRunner()
        result = runner.invoke(
            main,
            ["generate", str(output_dir), "--hostname", "myhost", "--scan-file", str(scan_file)],
        )

        assert result.exit_code == 0, result.output
        assert "Skipped preferences: not scanned" in result.output
        assert "Generated:" not in result.output
        assert not (output_dir / "hosts" / "darwin" / "myhost" / "preferences.nix").exists()

    def test_unrecognized_domain_prints_when_reported_by_generate_all(self, tmp_path: Path) -> None:
        """result.unrecognized is always empty for a real CLI call today -- the CLI's own
        _ALLOWED_DOMAINS membership check (cli.py:450-453) rejects any non-'preferences'
        domain before generate_all() ever runs, per GenerateResult's own docstring. The
        echo branch at cli.py:479-480 is otherwise unreachable from a real invocation, so
        this patches generate_all() directly to simulate a future domain that's allowed by
        the CLI but not yet handled by generate_all()'s own if-block (mirrors
        test_generate_all.py::test_unrecognized_domain_returns_without_raising at the
        generate_all() unit level).
        """
        output_dir = tmp_path / "repo"
        init_framework(output_dir)
        _register_fake_host(output_dir, "myhost")
        scan_file = tmp_path / "scan.json"
        _write_scan_file(scan_file)

        fake_result = GenerateResult(
            ran=set(),
            skipped={},
            unrecognized=frozenset({"future_domain"}),
            homebrew_audit_manifest=None,
        )
        with patch("mac2nix.cli.generate_all", return_value=fake_result):
            runner = CliRunner()
            result = runner.invoke(
                main,
                ["generate", str(output_dir), "--hostname", "myhost", "--scan-file", str(scan_file)],
            )

        assert result.exit_code == 0, result.output
        assert "Unrecognized (not generated): future_domain" in result.output


# Fake credential, assembled so no source line is shaped like a real one.
_TOKEN = "gh" + "p_" + "A1b2C3d4E5f6G7h8"


def _write_shell_scan_file(path: Path, shell: ShellConfig | None) -> None:
    domains = [PreferencesDomain(domain_name="com.apple.dock", keys={"tilesize": 48})]
    SystemState(
        hostname="h",
        macos_version="26.0",
        architecture="arm64",
        preferences=PreferencesResult(domains=domains),
        system=SystemConfig(hostname="h"),
        shell=shell,
    ).to_json(path)


def _fish_shell() -> ShellConfig:
    return ShellConfig(
        shell_type="fish",
        config_source=f"echo ok\nset -gx API_TOKEN {_TOKEN}\n",
        function_bodies={"greet": "function greet\nend\n", "leaky": f"function leaky\n  echo {_TOKEN}\nend\n"},
    )


def _run_generate(tmp_path: Path, shell: ShellConfig | None, *extra: str):
    output_dir = tmp_path / "repo"
    init_framework(output_dir)
    host_dir = _register_fake_host(output_dir, "myhost")
    scan_file = tmp_path / "scan.json"
    _write_shell_scan_file(scan_file, shell)
    result = CliRunner().invoke(
        main, ["generate", str(output_dir), "--hostname", "myhost", "--scan-file", str(scan_file), *extra]
    )
    return result, host_dir


class TestGenerateShellDomain:
    def test_default_domains_generate_preferences_and_shell(self, tmp_path: Path) -> None:
        result, host_dir = _run_generate(tmp_path, _fish_shell())

        assert result.exit_code == 0, result.output
        assert (host_dir / "preferences.nix").is_file()
        assert (host_dir / "shell.nix").is_file()
        assert "Generated: preferences, shell" in result.output

    def test_summary_prints_counts_and_review_advice(self, tmp_path: Path) -> None:
        result, _host_dir = _run_generate(tmp_path, _fish_shell())

        assert "Shell: ported 1 function(s), withheld 2 sensitive item(s)." in result.output
        assert "Review shell.nix before committing or pushing it." in result.output
        assert _TOKEN not in result.output

    def test_summary_counts_what_depended_on_a_withheld_part(self, tmp_path: Path) -> None:
        shell = _fish_shell()
        shell.config_source = "leaky; or echo no\necho ok\n"

        result, _host_dir = _run_generate(tmp_path, shell)

        assert "withheld 1 sensitive item(s) and 1 that depended on one. Review shell.nix" in result.output

    @pytest.mark.parametrize("domains", ["shell", "preferences,shell", "shell, preferences"])
    def test_shell_domain_can_be_requested(self, tmp_path: Path, domains: str) -> None:
        result, host_dir = _run_generate(tmp_path, _fish_shell(), "--domains", domains)

        assert result.exit_code == 0, result.output
        assert (host_dir / "shell.nix").is_file()
        assert (host_dir / "preferences.nix").is_file() is ("preferences" in domains)

    def test_preferences_only_prints_no_shell_summary(self, tmp_path: Path) -> None:
        result, host_dir = _run_generate(tmp_path, _fish_shell(), "--domains", "preferences")

        assert result.exit_code == 0, result.output
        assert "Shell:" not in result.output
        assert not (host_dir / "shell.nix").exists()

    def test_an_unknown_domain_is_rejected_and_the_allowed_domains_are_listed(self, tmp_path: Path) -> None:
        result, host_dir = _run_generate(tmp_path, _fish_shell(), "--domains", "preferences,shell,nonsense")

        assert result.exit_code != 0
        assert "nonsense" in result.output
        assert "preferences, shell, homebrew" in result.output
        assert not (host_dir / "preferences.nix").exists()
        assert not (host_dir / "shell.nix").exists()

    @pytest.mark.parametrize("content", ['{"hostname": "h", "shell": {"config_source": ["%s"]}}', "{%s"])
    def test_a_rejected_scan_file_is_explained_without_its_values(self, tmp_path: Path, content: str) -> None:
        output_dir = tmp_path / "repo"
        init_framework(output_dir)
        _register_fake_host(output_dir, "myhost")
        scan_file = tmp_path / "scan.json"
        scan_file.write_text(content % _TOKEN)

        result = CliRunner().invoke(
            main, ["generate", str(output_dir), "--hostname", "myhost", "--scan-file", str(scan_file)]
        )

        assert result.exit_code != 0
        assert "Failed to load scan file: " in result.output
        assert ("shell.config_source: Input should be a valid string" in result.output) is ("shell" in content)
        assert _TOKEN not in result.output

    @pytest.mark.parametrize(
        ("key", "shown"),
        [
            ("acme/tools", "acme/tools"),
            ("https://sekret@h/x", "[key]"),
            ("git@h:sekret", "[key]"),
            ("a\x1b]0;x\x07b\u009bc\x00d\re\nFAKE LINE", "[key]"),
            ("a" * 101, "[key]"),
            ("", "[key]"),
        ],
    )
    def test_a_key_of_a_rejected_scan_file_is_shown_only_when_it_is_a_plain_word(
        self, tmp_path: Path, key: str, shown: str
    ) -> None:
        output_dir = tmp_path / "repo"
        init_framework(output_dir)
        _register_fake_host(output_dir, "myhost")
        scan_file = tmp_path / "scan.json"
        scan = {"hostname": "h", "macos_version": "26.0", "architecture": "arm64", "homebrew": {"tap_urls": {key: 5}}}
        scan_file.write_text(json.dumps(scan))

        result = CliRunner().invoke(
            main, ["generate", str(output_dir), "--hostname", "myhost", "--scan-file", str(scan_file)]
        )

        assert result.exit_code != 0
        assert f"homebrew.tap_urls.{shown}: Input should be a valid string" in result.output
        for forbidden in ("sekret", "\x1b", "\x07", "\u009b", "\x00", "\r", "FAKE LINE"):
            assert forbidden not in result.output

    def test_a_login_shell_other_than_fish_is_skipped_with_the_reason(self, tmp_path: Path) -> None:
        result, host_dir = _run_generate(tmp_path, ShellConfig(shell_type="zsh"))

        assert result.exit_code == 0, result.output
        assert "Generated: preferences" in result.output
        assert "Skipped shell: only fish is ported; the scanned login shell is zsh" in result.output
        assert "Shell:" not in result.output
        assert not (host_dir / "shell.nix").exists()

    def test_a_scan_without_a_shell_prints_the_skip_reason(self, tmp_path: Path) -> None:
        result, _host_dir = _run_generate(tmp_path, None)

        assert result.exit_code == 0, result.output
        assert "Skipped shell: not scanned" in result.output


def _write_brew_scan_file(path: Path, **homebrew: Any) -> None:
    homebrew.setdefault("tap_urls", {})
    SystemState(
        hostname="h",
        macos_version="26.0",
        architecture="arm64",
        homebrew=HomebrewState(**homebrew),
    ).to_json(path)


def _run_brew(tmp_path: Path, *extra: str, scan: dict[str, Any] | None = None, homebrew_module: str | None = None):
    output_dir = tmp_path / "repo"
    init_framework(output_dir)
    if homebrew_module is not None:
        (output_dir / "modules" / "darwin" / "homebrew.nix").write_text(homebrew_module)
    host_dir = _register_fake_host(output_dir, "myhost")
    scan_file = tmp_path / "scan.json"
    if scan is None:
        _write_scan_file(scan_file)
    else:
        _write_brew_scan_file(scan_file, **scan)
    result = CliRunner().invoke(
        main, ["generate", str(output_dir), "--hostname", "myhost", "--scan-file", str(scan_file), *extra]
    )
    return result, host_dir


def _stop_line(output: str) -> str:
    lines = [line for line in output.splitlines() if "first switch" in line or "nothing to uninstall" in line]
    assert len(lines) == 1, output
    return lines[0]


class TestGenerateHomebrewDomain:
    def test_default_domains_include_homebrew(self, tmp_path: Path) -> None:
        result, host_dir = _run_brew(tmp_path, scan={"formulae": _formulae("node", "pyenv")})

        assert result.exit_code == 0, result.output
        assert (host_dir / "homebrew-packages.nix").is_file()
        assert "Generated: homebrew" in result.output

    def test_summary_has_the_counts_and_the_report_path(self, tmp_path: Path) -> None:
        scan = {"formulae": _formulae("node", "ripgrep", "terraform"), "casks": [BrewCask(name="bad cask")]}
        result, host_dir = _run_brew(tmp_path, "--domains", "homebrew", scan=scan)

        assert result.exit_code == 0, result.output
        assert re.search(r"2 of 3 formulae.*1 stay in Homebrew.*1 item\(s\) are left out", result.output)
        assert str(host_dir / "homebrew-migration-report.json") in result.output
        assert "docs/runbooks/homebrew-switch.md in the mac2nix repository" in result.output
        assert "https://github.com/gordon-code/mac2nix/blob/main/docs/runbooks/homebrew-switch.md" in result.output
        assert (host_dir / "homebrew-migration-report.json").is_file()

    def test_the_line_on_the_first_switch_speaks_of_the_formulae_the_check_lists(self, tmp_path: Path) -> None:
        result, _host_dir = _run_brew(
            tmp_path, "--domains", "homebrew", scan={"formulae": _formulae("node", "ripgrep")}
        )

        line = _stop_line(result.output)
        assert "moved formulae that nix-darwin's cleanup check lists" in line
        assert "(2)" not in line

    def test_a_line_names_the_files_to_git_add_before_building(self, tmp_path: Path) -> None:
        result, _host_dir = _run_brew(tmp_path, "--domains", "homebrew", scan={"formulae": _formulae("pyenv")})

        assert "run `git add flake.nix .mac2nix-state.json hosts/darwin/myhost` in " in result.output
        assert "Nix ignores files that git does not track" in result.output

    def test_no_git_add_line_without_a_homebrew_run(self, tmp_path: Path) -> None:
        result, _host_dir = _run_brew(tmp_path, "--domains", "preferences")

        assert "git add" not in result.output

    def test_a_scan_that_could_not_read_the_services_is_skipped_with_the_reason(self, tmp_path: Path) -> None:
        scan = {"formulae": _formulae("node"), "unreadable": ["services"]}
        result, host_dir = _run_brew(tmp_path, "--domains", "homebrew", scan=scan)

        assert result.exit_code == 0, result.output
        assert "Skipped homebrew: the scan could not read Homebrew's services; scan again" in result.output
        assert not (host_dir / "homebrew-packages.nix").exists()

    @pytest.mark.parametrize(
        ("scan", "moved", "left_out"),
        [
            ({"formulae": _formulae("node", "ripgrep")}, True, False),
            ({"formulae": _formulae("pyenv"), "casks": [BrewCask(name="bad cask")]}, False, True),
            ({"formulae": _formulae("node"), "casks": [BrewCask(name="bad cask")]}, True, True),
            ({"formulae": _formulae("pyenv")}, False, False),
        ],
    )
    def test_the_line_on_the_first_switch_follows_the_counts(
        self, tmp_path: Path, scan: dict[str, Any], *, moved: bool, left_out: bool
    ) -> None:
        result, _host_dir = _run_brew(tmp_path, "--domains", "homebrew", scan=scan)

        line = _stop_line(result.output)
        assert ("moved formulae" in line) is moved
        assert ("left-out" in line) is left_out
        assert ("nothing to uninstall" in line) is (not moved and not left_out)

    def test_every_pinned_tap_is_listed_with_its_ref_and_only_custom_ones_are_marked(self, tmp_path: Path) -> None:
        scan = {
            "taps": ["acme/tools", "acme/custom"],
            "tap_urls": {"acme/custom": "https://git.example.com/acme/custom"},
            "formulae": _formulae("pyenv"),
        }
        result, _host_dir = _run_brew(tmp_path, "--domains", "homebrew", scan=scan)

        lines = {line.strip().split(":")[0]: line for line in result.output.splitlines() if line.startswith("  acme/")}
        assert set(lines) == {"acme/tools", "acme/custom"}
        assert "github:acme/homebrew-tools" in lines["acme/tools"]
        assert "default" not in lines["acme/tools"]
        assert "git+https://git.example.com/acme/custom" in lines["acme/custom"]
        assert "not the default" in lines["acme/custom"]

    @pytest.mark.parametrize(
        ("url", "marked"),
        [
            ("https://github.com/Acme/homebrew-Tools", False),
            ("https://github.com/ACME/homebrew-tools.git", False),
            ("https://github.com/other/homebrew-tools", True),
            ("https://github.com/acme/homebrew-tools2", True),
            ("https://git.example.com/acme/homebrew-tools", True),
        ],
    )
    def test_the_default_remote_is_recognised_whatever_its_case(
        self, tmp_path: Path, url: str, *, marked: bool
    ) -> None:
        scan = {"taps": ["acme/tools"], "tap_urls": {"acme/tools": url}, "formulae": _formulae("pyenv")}
        result, _host_dir = _run_brew(tmp_path, "--domains", "homebrew", scan=scan)

        (line,) = [line for line in result.output.splitlines() if line.startswith("  acme/tools:")]
        assert ("not the default remote" in line) is marked

    def test_a_tap_whose_ref_came_from_an_earlier_run_says_so_and_only_that_tap(self, tmp_path: Path) -> None:
        first_scan = {"taps": ["acme/tools", "acme/other"], "formulae": _formulae("pyenv")}
        first, _host_dir = _run_brew(tmp_path, "--domains", "homebrew", scan=first_scan)
        assert first.exit_code == 0, first.output
        assert "carried over from an earlier run" not in first.output

        result = TestGenerateHomebrewMovedEarlier._rerun(
            tmp_path, taps=["acme/tools", "acme/other"], tap_urls={"acme/tools": ""}, formulae=_formulae("pyenv")
        )

        lines = {line.strip().split(":")[0]: line for line in result.output.splitlines() if line.startswith("  acme/")}
        assert "[carried over from an earlier run; the tap has no git remote now]" in lines["acme/tools"]
        assert "carried over" not in lines["acme/other"]

    def test_a_tap_that_is_no_longer_pinned_is_named_with_its_old_ref_and_the_way_back(self, tmp_path: Path) -> None:
        first_scan = {"taps": ["acme/tools", "acme/other"], "formulae": _formulae("pyenv")}
        _first, host_dir = _run_brew(tmp_path, "--domains", "homebrew", scan=first_scan)

        result = TestGenerateHomebrewMovedEarlier._rerun(
            tmp_path, taps=["acme/tools", "acme/other"], tap_urls={"acme/tools": None}, formulae=_formulae("pyenv")
        )

        (line,) = [line for line in result.output.splitlines() if line.startswith("Tap acme/tools is no longer pinned")]
        assert "github:acme/homebrew-tools" in line
        assert '"acme/tools": "github:acme/homebrew-tools"' in line
        assert f"homebrew_taps in {host_dir / '.mac2nix-meta.json'}" in line
        assert "acme/other is no longer pinned" not in result.output

    def test_no_tap_is_reported_as_lost_on_a_first_run(self, tmp_path: Path) -> None:
        scan = {"taps": ["acme/tools"], "tap_urls": {"acme/tools": None}, "formulae": _formulae("pyenv")}
        result, _host_dir = _run_brew(tmp_path, "--domains", "homebrew", scan=scan)

        assert "no longer pinned" not in result.output

    def test_no_tap_lines_without_pinned_taps(self, tmp_path: Path) -> None:
        result, _host_dir = _run_brew(tmp_path, "--domains", "homebrew", scan={"formulae": _formulae("pyenv")})

        assert not [line for line in result.output.splitlines() if line.startswith("  ")]

    def test_a_host_without_the_file_gets_the_notice(self, tmp_path: Path) -> None:
        result, host_dir = _run_brew(tmp_path, "--domains", "preferences")

        assert result.exit_code == 0, result.output
        assert not (host_dir / "homebrew-packages.nix").exists()
        assert "No homebrew-packages.nix for host 'myhost'" in result.output

    def test_a_skipped_domain_prints_its_reason_and_the_notice(self, tmp_path: Path) -> None:
        result, _host_dir = _run_brew(tmp_path, "--domains", "homebrew")

        assert result.exit_code == 0, result.output
        assert "Skipped homebrew: not scanned" in result.output
        assert "No homebrew-packages.nix" in result.output

    def test_no_notice_once_the_file_exists(self, tmp_path: Path) -> None:
        result, _host_dir = _run_brew(tmp_path, "--domains", "homebrew", scan={"formulae": _formulae("pyenv")})

        assert "No homebrew-packages.nix" not in result.output

    def test_all_three_domains_run_together(self, tmp_path: Path) -> None:
        output_dir = tmp_path / "repo"
        init_framework(output_dir)
        host_dir = _register_fake_host(output_dir, "myhost")
        scan_file = tmp_path / "scan.json"
        SystemState(
            hostname="h",
            macos_version="26.0",
            architecture="arm64",
            preferences=PreferencesResult(
                domains=[PreferencesDomain(domain_name="com.apple.dock", keys={"tilesize": 48})]
            ),
            system=SystemConfig(hostname="h"),
            shell=ShellConfig(shell_type="fish", config_source="alias ll 'ls -l'\n"),
            homebrew=HomebrewState(formulae=_formulae("jq", "pyenv")),
        ).to_json(scan_file)

        args = ["generate", str(output_dir), "--hostname", "myhost", "--scan-file", str(scan_file)]
        result = CliRunner().invoke(main, [*args, "--domains", "preferences,shell,homebrew"])

        assert result.exit_code == 0, result.output
        assert "Generated: homebrew, preferences, shell" in result.output
        assert "Skipped" not in result.output
        assert f"Report: {host_dir / 'homebrew-migration-report.json'}" in result.output
        assert (host_dir / "homebrew-packages.nix").is_file()

    def test_a_scan_without_tap_capture_is_skipped_with_the_reason(self, tmp_path: Path) -> None:
        output_dir = tmp_path / "repo"
        init_framework(output_dir)
        host_dir = _register_fake_host(output_dir, "myhost")
        scan_file = tmp_path / "scan.json"
        _write_brew_scan_file(scan_file, formulae=_formulae("node"))
        data = json.loads(scan_file.read_text())
        del data["homebrew"]["tap_urls"]
        scan_file.write_text(json.dumps(data))

        result = CliRunner().invoke(
            main,
            [
                "generate",
                str(output_dir),
                "--hostname",
                "myhost",
                "--scan-file",
                str(scan_file),
                "--domains",
                "homebrew",
            ],
        )

        assert result.exit_code == 0, result.output
        assert "Skipped homebrew: this scan predates Homebrew tap capture" in result.output
        assert not (host_dir / "homebrew-packages.nix").exists()


# modules/darwin/homebrew.nix as an older mac2nix scaffolded it; `cleanup = "zap"` is also in a comment.
_OLD_HOMEBREW_MODULE = """\
{ config, lib, pkgs, ... }:

{
  homebrew = {
    enable = true;
    # Keep brew bundle cleanup aligned with nix-homebrew's immutable taps;
    # otherwise `cleanup = "zap"` tries to untap read-only /nix/store symlinks.
    taps = builtins.attrNames config.nix-homebrew.taps;
    onActivation = {
      autoUpdate = true;
      upgrade = true;
      cleanup = "zap";
    };
  };
}
"""
_ZAP_WARNING = 'sets cleanup = "zap"'


class TestGenerateCleanupZap:
    @pytest.mark.parametrize("domains", ["preferences", "homebrew", "preferences,shell,homebrew"])
    def test_a_framework_that_still_sets_zap_is_warned_on_every_run(self, tmp_path: Path, domains: str) -> None:
        scan = {"formulae": _formulae("node", "pyenv")}
        result, _host_dir = _run_brew(tmp_path, "--domains", domains, scan=scan, homebrew_module=_OLD_HOMEBREW_MODULE)

        assert result.exit_code == 0, result.output
        assert _ZAP_WARNING in result.output
        assert "delete the casks' data" in result.output
        assert "'Updating a flake from an older mac2nix' in docs/runbooks/homebrew-switch.md" in result.output

    def test_the_warning_replaces_the_claim_that_the_first_switch_stops(self, tmp_path: Path) -> None:
        scan = {"formulae": _formulae("node", "pyenv"), "casks": [BrewCask(name="bad cask")]}
        result, _host_dir = _run_brew(
            tmp_path, "--domains", "homebrew", scan=scan, homebrew_module=_OLD_HOMEBREW_MODULE
        )

        assert _ZAP_WARNING in result.output
        assert "first switch" not in result.output
        assert "nothing to uninstall" not in result.output

    def test_a_host_without_the_file_gets_the_warning_and_not_the_notice(self, tmp_path: Path) -> None:
        result, _host_dir = _run_brew(tmp_path, "--domains", "preferences", homebrew_module=_OLD_HOMEBREW_MODULE)

        assert _ZAP_WARNING in result.output
        assert "No homebrew-packages.nix" not in result.output

    @pytest.mark.parametrize(
        "line",
        [
            'cleanup = "zap";',
            'cleanup="zap";',
            '\tcleanup   =   "zap"   ;  # everything',
            'homebrew.onActivation.cleanup = "zap";',
        ],
    )
    def test_the_setting_is_found_however_it_is_written(self, tmp_path: Path, line: str) -> None:
        module = _OLD_HOMEBREW_MODULE.replace('cleanup = "zap";', line)
        result, _host_dir = _run_brew(tmp_path, "--domains", "preferences", homebrew_module=module)

        assert _ZAP_WARNING in result.output

    @pytest.mark.parametrize(
        "module",
        [
            _OLD_HOMEBREW_MODULE.replace('cleanup = "zap";', 'cleanup = "check";'),
            _OLD_HOMEBREW_MODULE.replace('cleanup = "zap";', '# cleanup = "zap";'),
            _OLD_HOMEBREW_MODULE.replace('cleanup = "zap";', 'cleanup = "zapped";'),
            "",
            None,
        ],
    )
    def test_no_warning_when_the_setting_is_gone_commented_or_changed(self, tmp_path: Path, module: str | None) -> None:
        result, _host_dir = _run_brew(tmp_path, "--domains", "preferences", homebrew_module=module)

        assert result.exit_code == 0, result.output
        assert _ZAP_WARNING not in result.output
        assert "Warning:" not in result.output

    @pytest.mark.parametrize("damage", ["missing", "not_utf8", "directory"])
    def test_an_unreadable_or_missing_file_gives_no_warning_and_no_failure(self, tmp_path: Path, damage: str) -> None:
        output_dir = tmp_path / "repo"
        init_framework(output_dir)
        _register_fake_host(output_dir, "myhost")
        module = output_dir / "modules" / "darwin" / "homebrew.nix"
        module.unlink()
        if damage == "not_utf8":
            module.write_bytes(b'cleanup = "zap";\xff\xfe')
        elif damage == "directory":
            module.mkdir()
        scan_file = tmp_path / "scan.json"
        _write_scan_file(scan_file)

        result = CliRunner().invoke(
            main, ["generate", str(output_dir), "--hostname", "myhost", "--scan-file", str(scan_file)]
        )

        assert result.exit_code == 0, result.output
        assert _ZAP_WARNING not in result.output


class TestGenerateHomebrewMovedEarlier:
    @staticmethod
    def _rerun(tmp_path: Path, **homebrew: Any):
        scan_file = tmp_path / "again.json"
        _write_brew_scan_file(scan_file, **homebrew)
        return CliRunner().invoke(
            main,
            [
                "generate",
                str(tmp_path / "repo"),
                "--hostname",
                "myhost",
                "--scan-file",
                str(scan_file),
                "--domains",
                "homebrew",
            ],
        )

    def test_a_formula_that_no_longer_qualifies_is_named_and_not_counted_as_left_out(self, tmp_path: Path) -> None:
        first, _host_dir = _run_brew(tmp_path, "--domains", "homebrew", scan={"formulae": _formulae("jq", "ripgrep")})
        assert first.exit_code == 0, first.output

        result = self._rerun(tmp_path, formulae=_formulae("pyenv"), casks=[BrewCask(name="jq")])

        assert result.exit_code == 0, result.output
        assert "No longer installed from nixpkgs: jq (cask_pairing)." in result.output
        assert "add it to homebrew.brews in configuration.nix, or install it another way" in result.output
        assert re.search(r"1 more carried over from an earlier run.*0 item\(s\) are left out", result.output)
        assert "nothing to uninstall" in _stop_line(result.output)

    def test_a_formula_kept_from_an_earlier_run_is_counted_apart_and_the_way_to_drop_it_is_shown(
        self, tmp_path: Path
    ) -> None:
        first, host_dir = _run_brew(tmp_path, "--domains", "homebrew", scan={"formulae": _formulae("ripgrep")})
        assert first.exit_code == 0, first.output

        result = self._rerun(tmp_path, formulae=_formulae("pyenv"))

        assert "0 of 1 formulae move to nixpkgs (1 more carried over from an earlier run)" in result.output
        assert "nothing to uninstall" in _stop_line(result.output)
        assert "Carried over from an earlier run: ripgrep. To stop installing one, " in result.output
        assert f"delete its name from homebrew_migrated in {host_dir / '.mac2nix-meta.json'}" in result.output
        assert "No longer installed" not in result.output
        # "kept" is for what stays in Homebrew.
        assert "kept from an earlier run" not in result.output

    def test_the_wording_fits_any_count(self, tmp_path: Path) -> None:
        result, _host_dir = _run_brew(tmp_path, "--domains", "homebrew", scan={"formulae": _formulae("node")})

        assert "the Homebrew copies of the moved formulae that nix-darwin's cleanup check lists are uninstalled" in (
            result.output
        )

    def test_a_requested_but_skipped_domain_does_not_tell_the_user_to_request_it(self, tmp_path: Path) -> None:
        result, _host_dir = _run_brew(tmp_path, "--domains", "homebrew")

        assert "No homebrew-packages.nix" in result.output
        assert "--domains homebrew" not in result.output

    def test_an_unrequested_domain_does_tell_the_user(self, tmp_path: Path) -> None:
        result, _host_dir = _run_brew(tmp_path, "--domains", "preferences")

        assert "`mac2nix generate --domains homebrew` writes the list" in result.output
