"""Tests for the mac2nix generate CLI command."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from click.testing import CliRunner

from mac2nix.cli import main
from mac2nix.generators import GenerateResult
from mac2nix.generators.scaffold import init_framework
from mac2nix.models.preferences import PreferencesDomain, PreferencesResult
from mac2nix.models.services import ShellConfig
from mac2nix.models.system import SystemConfig
from mac2nix.models.system_state import SystemState
from tests._generate_helpers import _register_fake_host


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
                "homebrew",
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

    def test_homebrew_is_still_rejected_and_the_allowed_domains_are_listed(self, tmp_path: Path) -> None:
        result, host_dir = _run_generate(tmp_path, _fish_shell(), "--domains", "preferences,shell,homebrew")

        assert result.exit_code != 0
        assert "homebrew" in result.output
        assert "preferences, shell" in result.output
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
