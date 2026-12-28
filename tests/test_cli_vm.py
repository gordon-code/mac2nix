"""Tests for the mac2nix validate and discover CLI commands."""

from __future__ import annotations

import inspect
import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

from click.testing import CliRunner

from mac2nix.cli import main
from mac2nix.models.system_state import SystemState
from mac2nix.vm.discovery import DiscoveryResult
from mac2nix.vm.validator import DomainScore, FidelityReport, ValidationResult

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_state(**kwargs: object) -> SystemState:
    defaults: dict[str, object] = {
        "hostname": "test-mac",
        "macos_version": "15.3.0",
        "architecture": "arm64",
    }
    defaults.update(kwargs)
    return SystemState(**defaults)  # type: ignore[arg-type]


def _make_fidelity(score: float = 0.95) -> FidelityReport:
    return FidelityReport(
        overall_score=score,
        domain_scores={
            "homebrew": DomainScore(
                domain="homebrew",
                score=score,
                total_fields=10,
                matching_fields=int(score * 10),
                mismatches=[],
            )
        },
        mismatches=[],
    )


def _make_discovery_result(package: str = "ripgrep") -> DiscoveryResult:
    return DiscoveryResult(
        package=package,
        package_type="brew",
        created_files=["/opt/homebrew/bin/rg"],
        modified_files=[],
        deleted_files=[],
        executables_found={"apps": [], "binaries": ["/opt/homebrew/bin/rg"]},
    )


# ---------------------------------------------------------------------------
# validate command — registration and help
# ---------------------------------------------------------------------------


class TestValidateCommandRegistration:
    def test_validate_registered(self) -> None:
        runner = CliRunner()
        result = runner.invoke(main, ["--help"])
        assert result.exit_code == 0
        assert "validate" in result.output

    def test_validate_help_shows_options(self) -> None:
        runner = CliRunner()
        result = runner.invoke(main, ["validate", "--help"])
        assert result.exit_code == 0
        assert "--flake-path" in result.output
        assert "--scan-file" in result.output
        assert "--base-vm" in result.output
        assert "--vm-user" in result.output
        assert "--vm-password" in result.output


# ---------------------------------------------------------------------------
# validate command — tart not available
# ---------------------------------------------------------------------------


class TestValidateTartUnavailable:
    def test_exits_with_error_when_tart_missing(self, tmp_path: Path) -> None:
        scan_file = tmp_path / "state.json"
        scan_file.write_text(_make_state().to_json())
        flake_dir = tmp_path / "flake"
        flake_dir.mkdir()

        runner = CliRunner()
        with patch("mac2nix.vm.manager.TartVMManager.is_available", return_value=False):
            result = runner.invoke(
                main,
                ["validate", "--flake-path", str(flake_dir), "--scan-file", str(scan_file)],
            )

        assert result.exit_code != 0
        assert "tart" in result.output.lower()


# ---------------------------------------------------------------------------
# validate command — successful run
# ---------------------------------------------------------------------------


class TestValidateSuccess:
    def test_validate_calls_asyncio_run(self, tmp_path: Path) -> None:
        scan_file = tmp_path / "state.json"
        scan_file.write_text(_make_state().to_json())
        flake_dir = tmp_path / "flake"
        flake_dir.mkdir()

        received_coroutine = False

        runner = CliRunner()
        with (
            patch("mac2nix.vm.manager.TartVMManager.is_available", return_value=True),
            patch("mac2nix.cli.asyncio.run") as mock_run,
        ):

            def fake_run(coro: object) -> None:  # type: ignore[return]
                nonlocal received_coroutine
                received_coroutine = inspect.iscoroutine(coro)
                # Close the coroutine to avoid RuntimeWarning
                if hasattr(coro, "close"):
                    coro.close()

            mock_run.side_effect = fake_run
            result = runner.invoke(
                main,
                ["validate", "--flake-path", str(flake_dir), "--scan-file", str(scan_file)],
            )

        assert result.exit_code == 0
        assert received_coroutine, "asyncio.run was not called with a real coroutine"

    def test_missing_scan_file_exits_nonzero(self, tmp_path: Path) -> None:
        flake_dir = tmp_path / "flake"
        flake_dir.mkdir()

        runner = CliRunner()
        result = runner.invoke(
            main,
            [
                "validate",
                "--flake-path",
                str(flake_dir),
                "--scan-file",
                str(tmp_path / "nonexistent.json"),
            ],
        )
        assert result.exit_code != 0


# ---------------------------------------------------------------------------
# validate command — --mac2nix-source option
# ---------------------------------------------------------------------------


class TestValidateMac2nixSourceOption:
    def test_help_shows_option_with_default(self) -> None:
        runner = CliRunner()
        result = runner.invoke(main, ["validate", "--help"])
        assert result.exit_code == 0
        assert "--mac2nix-source" in result.output
        assert "github:gordon-code/mac2nix" in result.output

    def _invoke_validate(self, tmp_path: Path, extra_args: list[str] | None = None):
        scan_file = tmp_path / "state.json"
        scan_file.write_text(_make_state().to_json())
        flake_dir = tmp_path / "flake"
        flake_dir.mkdir()

        mock_vm = MagicMock()
        mock_vm.__aenter__ = AsyncMock(return_value=mock_vm)
        mock_vm.__aexit__ = AsyncMock(return_value=False)
        mock_vm.clone = AsyncMock()
        mock_vm.start = AsyncMock()

        mock_validator_instance = MagicMock()
        mock_validator_instance.validate = AsyncMock(
            return_value=ValidationResult(success=True, fidelity=None, build_output="", errors=[])
        )
        mock_validator_cls = MagicMock(return_value=mock_validator_instance)

        runner = CliRunner()
        with (
            patch("mac2nix.vm.manager.TartVMManager.is_available", return_value=True),
            patch("mac2nix.cli.TartVMManager", return_value=mock_vm),
            patch("mac2nix.cli.Validator", mock_validator_cls),
        ):
            args = ["validate", "--flake-path", str(flake_dir), "--scan-file", str(scan_file), *(extra_args or [])]
            result = runner.invoke(main, args)

        return result, mock_validator_cls

    def test_default_reaches_validator(self, tmp_path: Path) -> None:
        result, mock_validator_cls = self._invoke_validate(tmp_path)
        assert result.exit_code == 0, result.output
        _, kwargs = mock_validator_cls.call_args
        assert kwargs["mac2nix_source"] == "github:gordon-code/mac2nix"

    def test_override_reaches_validator(self, tmp_path: Path) -> None:
        result, mock_validator_cls = self._invoke_validate(tmp_path, ["--mac2nix-source", "."])
        assert result.exit_code == 0, result.output
        _, kwargs = mock_validator_cls.call_args
        assert kwargs["mac2nix_source"] == "."

    def test_a_bad_source_is_refused_before_a_vm_is_cloned(self, tmp_path: Path) -> None:
        scan_file = tmp_path / "state.json"
        scan_file.write_text(_make_state().to_json())

        with (
            patch("mac2nix.vm.manager.TartVMManager.is_available", return_value=True),
            patch("mac2nix.vm.manager.TartVMManager.clone", new=AsyncMock()) as clone,
        ):
            args = ["--flake-path", str(tmp_path), "--scan-file", str(scan_file)]
            result = CliRunner().invoke(main, ["validate", *args, "--mac2nix-source", str(tmp_path / "typo")])

        assert result.exit_code != 0
        assert "is not a directory" in result.output
        clone.assert_not_awaited()


# ---------------------------------------------------------------------------
# discover command — registration and help
# ---------------------------------------------------------------------------


class TestDiscoverCommandRegistration:
    def test_discover_registered(self) -> None:
        runner = CliRunner()
        result = runner.invoke(main, ["--help"])
        assert result.exit_code == 0
        assert "discover" in result.output

    def test_discover_help_shows_options(self) -> None:
        runner = CliRunner()
        result = runner.invoke(main, ["discover", "--help"])
        assert result.exit_code == 0
        assert "--package" in result.output
        assert "--type" in result.output
        assert "--base-vm" in result.output
        assert "--output" in result.output


# ---------------------------------------------------------------------------
# discover command — tart not available
# ---------------------------------------------------------------------------


class TestDiscoverTartUnavailable:
    def test_exits_with_error_when_tart_missing(self) -> None:
        runner = CliRunner()
        with patch("mac2nix.vm.manager.TartVMManager.is_available", return_value=False):
            result = runner.invoke(main, ["discover", "--package", "ripgrep"])

        assert result.exit_code != 0
        assert "tart" in result.output.lower()


# ---------------------------------------------------------------------------
# discover command — successful run
# ---------------------------------------------------------------------------


class TestDiscoverSuccess:
    def test_prints_json_to_stdout(self) -> None:
        discovery = _make_discovery_result("ripgrep")
        json_out = discovery.model_dump_json(indent=2)

        def fake_run(coro: object) -> str:
            if hasattr(coro, "close"):
                coro.close()
            return json_out

        runner = CliRunner()
        with (
            patch("mac2nix.vm.manager.TartVMManager.is_available", return_value=True),
            patch("mac2nix.cli.asyncio.run", side_effect=fake_run),
        ):
            result = runner.invoke(main, ["discover", "--package", "ripgrep"])

        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["package"] == "ripgrep"
        assert data["package_type"] == "brew"

    def test_writes_json_to_file(self, tmp_path: Path) -> None:
        discovery = _make_discovery_result("ripgrep")
        json_out = discovery.model_dump_json(indent=2)
        out_file = tmp_path / "result.json"

        def fake_run(coro: object) -> str:
            if hasattr(coro, "close"):
                coro.close()
            return json_out

        runner = CliRunner()
        with (
            patch("mac2nix.vm.manager.TartVMManager.is_available", return_value=True),
            patch("mac2nix.cli.asyncio.run", side_effect=fake_run),
        ):
            result = runner.invoke(
                main,
                ["discover", "--package", "ripgrep", "--output", str(out_file)],
            )

        assert result.exit_code == 0
        assert out_file.exists()
        data = json.loads(out_file.read_text())
        assert data["package"] == "ripgrep"

    def test_cask_type_accepted(self) -> None:
        discovery = _make_discovery_result("firefox")
        json_out = discovery.model_dump_json(indent=2)

        def fake_run(coro: object) -> str:
            if hasattr(coro, "close"):
                coro.close()
            return json_out

        runner = CliRunner()
        with (
            patch("mac2nix.vm.manager.TartVMManager.is_available", return_value=True),
            patch("mac2nix.cli.asyncio.run", side_effect=fake_run),
        ):
            result = runner.invoke(
                main,
                ["discover", "--package", "firefox", "--type", "cask"],
            )

        assert result.exit_code == 0

    def test_invalid_type_rejected(self) -> None:
        runner = CliRunner()
        result = runner.invoke(main, ["discover", "--package", "foo", "--type", "pip"])
        assert result.exit_code != 0
