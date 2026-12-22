"""Tests for shell scanner."""

import logging
import os
from pathlib import Path
from unittest.mock import patch

import pytest

from mac2nix.models.services import ShellConfig
from mac2nix.scanners.shell import _MAX_SOURCE_BYTES, ShellScanner
from tests.fish_helpers import patch_login_shell, scan_fish


class TestShellScanner:
    def test_name_property(self) -> None:
        assert ShellScanner().name == "shell"

    def test_detects_fish(self, tmp_path: Path) -> None:
        config_fish = tmp_path / ".config" / "fish"
        config_fish.mkdir(parents=True)
        (config_fish / "config.fish").write_text("# fish config")

        with (
            patch_login_shell("/opt/homebrew/bin/fish"),
            patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
        ):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)
        assert result.shell_type == "fish"

    def test_detects_zsh(self, tmp_path: Path) -> None:
        (tmp_path / ".zshrc").write_text("# zsh config")

        with (
            patch_login_shell("/bin/zsh"),
            patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
        ):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)
        assert result.shell_type == "zsh"

    def test_zsh_alias_extraction(self, tmp_path: Path) -> None:
        (tmp_path / ".zshrc").write_text("alias ll='ls -la'\nalias gs='git status'\n")

        with (
            patch_login_shell("/bin/zsh"),
            patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
        ):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)
        assert "ll" in result.aliases
        assert result.aliases["ll"] == "ls -la"

    def test_fish_path_extraction(self, tmp_path: Path) -> None:
        config_fish = tmp_path / ".config" / "fish"
        config_fish.mkdir(parents=True)
        (config_fish / "config.fish").write_text("fish_add_path /opt/homebrew/bin\nfish_add_path ~/.local/bin\n")

        with (
            patch_login_shell("/usr/local/bin/fish"),
            patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
        ):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)
        assert "/opt/homebrew/bin" in result.path_components

    def test_export_env_vars(self, tmp_path: Path) -> None:
        (tmp_path / ".zshrc").write_text("export EDITOR=vim\nexport GOPATH=/home/user/go\n")

        with (
            patch_login_shell("/bin/zsh"),
            patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
        ):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)
        assert result.env_vars.get("EDITOR") == "vim"

    def test_fish_set_export(self, tmp_path: Path) -> None:
        config_fish = tmp_path / ".config" / "fish"
        config_fish.mkdir(parents=True)
        (config_fish / "config.fish").write_text("set -gx EDITOR nvim\n")

        with (
            patch_login_shell("/usr/local/bin/fish"),
            patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
        ):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)
        assert result.env_vars.get("EDITOR") == "nvim"

    def test_fish_functions_dir(self, tmp_path: Path) -> None:
        config_fish = tmp_path / ".config" / "fish"
        config_fish.mkdir(parents=True)
        (config_fish / "config.fish").write_text("# config")
        func_dir = config_fish / "functions"
        func_dir.mkdir()
        (func_dir / "fish_prompt.fish").write_text("function fish_prompt; end")
        (func_dir / "my_func.fish").write_text("function my_func; end")

        with (
            patch_login_shell("/opt/homebrew/bin/fish"),
            patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
        ):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)
        assert "fish_prompt" in result.functions
        assert "my_func" in result.functions

    def test_missing_rc_file(self, tmp_path: Path) -> None:
        with (
            patch_login_shell("/bin/zsh"),
            patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
        ):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)
        assert result.rc_files == []

    def test_unknown_shell_defaults_to_zsh(self, tmp_path: Path) -> None:
        with (
            patch_login_shell("/usr/local/bin/nu"),
            patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
        ):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)
        assert result.shell_type == "zsh"

    def test_sensitive_posix_vars_filtered(self, tmp_path: Path) -> None:
        (tmp_path / ".zshrc").write_text(
            "export API_KEY=secret123\nexport GH_TOKEN=ghp_abc\nexport DB_PASSWORD=hunter2\nexport EDITOR=vim\n"
        )

        with (
            patch_login_shell("/bin/zsh"),
            patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
        ):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)
        assert "API_KEY" not in result.env_vars
        assert "GH_TOKEN" not in result.env_vars
        assert "DB_PASSWORD" not in result.env_vars
        assert result.env_vars.get("EDITOR") == "vim"

    def test_sensitive_fish_vars_filtered(self, tmp_path: Path) -> None:
        config_fish = tmp_path / ".config" / "fish"
        config_fish.mkdir(parents=True)
        (config_fish / "config.fish").write_text(
            "set -gx API_KEY secret123\nset -gx AWS_SECRET_ACCESS_KEY abc\nset -gx EDITOR nvim\n"
        )

        with (
            patch_login_shell("/usr/local/bin/fish"),
            patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
        ):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)
        assert "API_KEY" not in result.env_vars
        assert "AWS_SECRET_ACCESS_KEY" not in result.env_vars
        assert result.env_vars.get("EDITOR") == "nvim"

    def test_posix_function_detection(self, tmp_path: Path) -> None:
        (tmp_path / ".zshrc").write_text("my_func() {\n  echo hello\n}\n")

        with (
            patch_login_shell("/bin/zsh"),
            patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
        ):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)
        assert "my_func" in result.functions

    def test_dscl_login_shell_detection(self, cmd_result) -> None:
        with patch(
            "mac2nix.scanners.shell.run_command",
            return_value=cmd_result("UserShell: /opt/homebrew/bin/fish\n"),
        ):
            shell = ShellScanner._get_login_shell()

        assert shell == "/opt/homebrew/bin/fish"

    def test_dscl_fallback_to_env(self) -> None:
        with (
            patch("mac2nix.scanners.shell.run_command", return_value=None),
            patch.dict("os.environ", {"SHELL": "/bin/bash"}),
        ):
            shell = ShellScanner._get_login_shell()

        assert shell == "/bin/bash"

    def test_returns_shell_config(self, tmp_path: Path) -> None:
        with (
            patch_login_shell("/bin/zsh"),
            patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
        ):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)

    def test_fish_conf_d(self, tmp_path: Path) -> None:
        conf_d = tmp_path / ".config" / "fish" / "conf.d"
        conf_d.mkdir(parents=True)
        (conf_d / "abbr.fish").write_text("abbr -a g git")
        (conf_d / "path.fish").write_text("fish_add_path /opt/bin")
        (tmp_path / ".config" / "fish" / "config.fish").write_text("# config")

        with (
            patch_login_shell("/opt/homebrew/bin/fish"),
            patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
        ):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)
        assert len(result.conf_d_files) == 2
        names = {f.name for f in result.conf_d_files}
        assert "abbr.fish" in names
        assert "path.fish" in names

    def test_fish_completions(self, tmp_path: Path) -> None:
        comp_dir = tmp_path / ".config" / "fish" / "completions"
        comp_dir.mkdir(parents=True)
        (comp_dir / "git.fish").write_text("complete -c git")
        (comp_dir / "docker.fish").write_text("complete -c docker")
        (tmp_path / ".config" / "fish" / "config.fish").write_text("# config")

        with (
            patch_login_shell("/opt/homebrew/bin/fish"),
            patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
        ):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)
        assert len(result.completion_files) == 2

    def test_zsh_conf_d(self, tmp_path: Path) -> None:
        zsh_dir = tmp_path / ".zsh"
        zsh_dir.mkdir()
        (zsh_dir / "aliases.zsh").write_text("alias ll='ls -la'")
        (zsh_dir / "exports.zsh").write_text("export EDITOR=vim")
        (tmp_path / ".zshrc").write_text("# zsh")

        with (
            patch_login_shell("/bin/zsh"),
            patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
        ):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)
        assert len(result.conf_d_files) == 2

    def test_zsh_completions(self, tmp_path: Path) -> None:
        comp_dir = tmp_path / ".zsh" / "completions"
        comp_dir.mkdir(parents=True)
        (comp_dir / "_git").write_text("#compdef git")
        (tmp_path / ".zshrc").write_text("# zsh")

        with (
            patch_login_shell("/bin/zsh"),
            patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
        ):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)
        assert len(result.completion_files) == 1

    def test_posix_source_detection(self, tmp_path: Path) -> None:
        sourced = tmp_path / ".shell_aliases"
        sourced.write_text("alias g='git'")
        (tmp_path / ".zshrc").write_text(f"source {sourced}\n")

        with (
            patch_login_shell("/bin/zsh"),
            patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
        ):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)
        assert len(result.sourced_files) == 1
        assert result.sourced_files[0].name == ".shell_aliases"

    def test_fish_source_detection(self, tmp_path: Path) -> None:
        fish_dir = tmp_path / ".config" / "fish"
        fish_dir.mkdir(parents=True)
        sourced = fish_dir / "extras.fish"
        sourced.write_text("set -gx EXTRA true")
        (fish_dir / "config.fish").write_text(f"source {sourced}\n")

        with (
            patch_login_shell("/opt/homebrew/bin/fish"),
            patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
        ):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)
        assert len(result.sourced_files) == 1

    def test_source_tilde_expansion(self, tmp_path: Path) -> None:
        sourced = tmp_path / ".my_aliases"
        sourced.write_text("alias ll='ls -la'")
        (tmp_path / ".zshrc").write_text("source ~/.my_aliases\n")

        with (
            patch_login_shell("/bin/zsh"),
            patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
        ):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)
        assert len(result.sourced_files) == 1

    def test_source_nonexistent_ignored(self, tmp_path: Path) -> None:
        (tmp_path / ".zshrc").write_text("source /nonexistent/file\n")

        with (
            patch_login_shell("/bin/zsh"),
            patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
        ):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)
        assert result.sourced_files == []

    def test_source_no_infinite_loop(self, tmp_path: Path) -> None:
        rc = tmp_path / ".zshrc"
        # Source itself — should not loop
        rc.write_text(f"source {rc}\n")

        with (
            patch_login_shell("/bin/zsh"),
            patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
        ):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)
        # .zshrc is the rc file itself, already in seen_files — not in sourced_files
        assert len(result.sourced_files) == 0

    def test_posix_path_export(self, tmp_path: Path) -> None:
        (tmp_path / ".zshrc").write_text("export PATH=/usr/local/bin:/opt/bin:$PATH\n")

        with (
            patch_login_shell("/bin/zsh"),
            patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
        ):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)
        assert "/usr/local/bin" in result.path_components
        assert "/opt/bin" in result.path_components
        assert "$PATH" not in result.path_components

    def test_comments_and_blanks_skipped(self, tmp_path: Path) -> None:
        (tmp_path / ".zshrc").write_text("# comment\n\n  \nalias ll='ls -la'\n# another comment\n")

        with (
            patch_login_shell("/bin/zsh"),
            patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
        ):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)
        assert len(result.aliases) == 1

    def test_multiple_rc_files(self, tmp_path: Path) -> None:
        (tmp_path / ".zshrc").write_text("alias a='b'\n")
        (tmp_path / ".zprofile").write_text("export EDITOR=vim\n")

        with (
            patch_login_shell("/bin/zsh"),
            patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
        ):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)
        assert len(result.rc_files) == 2
        assert "a" in result.aliases
        assert result.env_vars.get("EDITOR") == "vim"

    def test_fish_alias_extraction(self, tmp_path: Path) -> None:
        fish_dir = tmp_path / ".config" / "fish"
        fish_dir.mkdir(parents=True)
        (fish_dir / "config.fish").write_text("alias g git\nalias ll 'ls -la'\n")

        with (
            patch_login_shell("/opt/homebrew/bin/fish"),
            patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
        ):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)
        assert "g" in result.aliases
        assert result.aliases["g"] == "git"

    def test_bash_detection(self, tmp_path: Path) -> None:
        (tmp_path / ".bashrc").write_text("alias ll='ls -la'\n")

        with (
            patch_login_shell("/bin/bash"),
            patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
        ):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)
        assert result.shell_type == "bash"
        assert "ll" in result.aliases

    def test_oh_my_fish_detection(self, tmp_path: Path) -> None:
        fish_dir = tmp_path / ".config" / "fish"
        fish_dir.mkdir(parents=True)
        (fish_dir / "config.fish").write_text("# config")
        omf_dir = fish_dir / "omf"
        omf_dir.mkdir()
        pkg_dir = omf_dir / "pkg"
        pkg_dir.mkdir()
        (pkg_dir / "z").mkdir()
        theme_file = omf_dir / "theme"
        theme_file.write_text("bobthefish\n")

        with (
            patch_login_shell("/opt/homebrew/bin/fish"),
            patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
        ):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)
        omf = next(f for f in result.frameworks if f.name == "oh-my-fish")
        assert "z" in omf.plugins
        assert omf.theme == "bobthefish"

    def test_fisher_detection(self, tmp_path: Path) -> None:
        fish_dir = tmp_path / ".config" / "fish"
        fish_dir.mkdir(parents=True)
        (fish_dir / "config.fish").write_text("# config")
        (fish_dir / "fish_plugins").write_text("jorgebucaran/fisher\npatrickf1/fzf.fish\n")

        with (
            patch_login_shell("/opt/homebrew/bin/fish"),
            patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
        ):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)
        fisher = next(f for f in result.frameworks if f.name == "fisher")
        assert "jorgebucaran/fisher" in fisher.plugins
        assert "patrickf1/fzf.fish" in fisher.plugins

    def test_oh_my_zsh_detection(self, tmp_path: Path) -> None:
        omz_dir = tmp_path / ".oh-my-zsh"
        omz_dir.mkdir()
        custom_plugins = omz_dir / "custom" / "plugins"
        custom_plugins.mkdir(parents=True)
        (custom_plugins / "zsh-autosuggestions").mkdir()
        (tmp_path / ".zshrc").write_text("# zsh")

        with (
            patch_login_shell("/bin/zsh"),
            patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
        ):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)
        omz = next(f for f in result.frameworks if f.name == "oh-my-zsh")
        assert "zsh-autosuggestions" in omz.plugins

    def test_prezto_detection(self, tmp_path: Path) -> None:
        (tmp_path / ".zprezto").mkdir()
        (tmp_path / ".zshrc").write_text("# zsh")

        with (
            patch_login_shell("/bin/zsh"),
            patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
        ):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)
        prezto = next(f for f in result.frameworks if f.name == "prezto")
        assert prezto.path == tmp_path / ".zprezto"

    def test_starship_detection(self, tmp_path: Path) -> None:
        (tmp_path / ".config").mkdir()
        (tmp_path / ".config" / "starship.toml").write_text("format = '$all'")
        (tmp_path / ".zshrc").write_text("# zsh")

        with (
            patch_login_shell("/bin/zsh"),
            patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
        ):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)
        starship = next(f for f in result.frameworks if f.name == "starship")
        assert starship.path is not None

    def test_starship_xdg_detection(self, tmp_path: Path) -> None:
        custom_config = tmp_path / "custom_xdg"
        custom_config.mkdir()
        (custom_config / "starship.toml").write_text("format = '$all'")
        (tmp_path / ".zshrc").write_text("# zsh")

        with (
            patch_login_shell("/bin/zsh"),
            patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
            patch.dict(os.environ, {"XDG_CONFIG_HOME": str(custom_config)}),
        ):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)
        assert any(f.name == "starship" for f in result.frameworks)

    def test_eval_detection_posix(self, tmp_path: Path) -> None:
        (tmp_path / ".zshrc").write_text('eval "$(starship init zsh)"\n')

        with (
            patch_login_shell("/bin/zsh"),
            patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
        ):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)
        assert len(result.dynamic_commands) >= 1
        assert any("starship" in cmd for cmd in result.dynamic_commands)

    def test_eval_detection_fish(self, tmp_path: Path) -> None:
        fish_dir = tmp_path / ".config" / "fish"
        fish_dir.mkdir(parents=True)
        (fish_dir / "config.fish").write_text("eval (starship init fish)\n")

        with (
            patch_login_shell("/opt/homebrew/bin/fish"),
            patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
        ):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)
        assert len(result.dynamic_commands) >= 1

    def test_fish_xdg_config_home(self, tmp_path: Path) -> None:
        custom_xdg = tmp_path / "custom_config"
        fish_dir = custom_xdg / "fish"
        fish_dir.mkdir(parents=True)
        (fish_dir / "config.fish").write_text("set -gx EDITOR nvim\n")

        with (
            patch_login_shell("/opt/homebrew/bin/fish"),
            patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
            patch.dict(os.environ, {"XDG_CONFIG_HOME": str(custom_xdg)}),
        ):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)
        assert result.shell_type == "fish"
        assert result.env_vars.get("EDITOR") == "nvim"
        assert any(f.name == "config.fish" for f in result.rc_files)

    def test_no_frameworks(self, tmp_path: Path) -> None:
        (tmp_path / ".zshrc").write_text("alias ll='ls -la'\n")

        with (
            patch_login_shell("/bin/zsh"),
            patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
        ):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)
        assert result.frameworks == []


# Fake credential body, split so no source line is shaped like a real secret.
_SECRET = "hunter" + "2zz"
_USERPASS = "me:" + _SECRET


class TestFishFunctionBodies:
    def test_bodies_come_from_config_fish_and_the_functions_directory(self, tmp_path: Path) -> None:
        result = scan_fish(
            tmp_path,
            "function inline\n  echo inline\nend\n",
            {"filed": "function filed\n  echo filed\nend\n"},
        )

        assert result.function_bodies == {
            "inline": "function inline\n  echo inline\nend",
            "filed": "function filed\n  echo filed\nend\n",
        }
        assert sorted(result.functions) == ["filed", "inline"]
        assert "function_bodies" in result.model_fields_set

    def test_config_fish_wins_over_the_functions_directory(self, tmp_path: Path) -> None:
        result = scan_fish(
            tmp_path,
            "function f\n  echo from-config\nend\n",
            {"f": "function f\n  echo from-file\nend\n"},
        )

        assert result.function_bodies == {"f": "function f\n  echo from-config\nend"}

    @pytest.mark.parametrize(
        "config",
        [
            "if false\n  function f\n    echo from-config\n  end\nend\n",
            "test (uname) = Linux; and function f; echo from-config; end\n",
        ],
    )
    def test_a_function_file_wins_over_a_conditional_definition(self, tmp_path: Path, config: str) -> None:
        body = "function f\n  echo from-file\nend\n"

        result = scan_fish(tmp_path, config, {"f": body})

        assert result.function_bodies == {"f": body}

    def test_a_function_file_wins_over_a_file_that_is_only_sourced_on_a_condition(self, tmp_path: Path) -> None:
        extra = tmp_path / "extra.fish"
        extra.write_text("function f\n  echo from-sourced\nend\nfunction g; echo from-sourced; end\n")
        body = "function f\n  echo from-file\nend\n"
        config = f"function g; echo from-config; end\nif false; source {extra}; end\n"

        result = scan_fish(tmp_path, config, {"f": body})

        assert result.function_bodies == {"f": body, "g": "function g; echo from-config; end"}

    def test_a_conditional_definition_in_a_sourced_file_is_named_but_not_captured(self, tmp_path: Path) -> None:
        extra = tmp_path / "extra.fish"
        extra.write_text("if false\n  function f; end\nend\nfunction g; end\n")

        result = scan_fish(tmp_path, f"source {extra}\n")

        assert result.functions == ["f", "g"]
        assert result.function_bodies == {"g": "function g; end"}

    def test_functions_inside_an_if_block_are_captured(self, tmp_path: Path) -> None:
        result = scan_fish(tmp_path, "if status is-interactive\n  function f\n    echo hi\n  end\nend\n")

        assert result.function_bodies == {"f": "function f\n    echo hi\n  end"}

    def test_secrets_are_redacted_before_a_body_is_stored(self, tmp_path: Path) -> None:
        result = scan_fish(tmp_path, None, {"up": f"function up\n  curl -u {_USERPASS} https://example.com\nend\n"})

        assert _SECRET not in result.function_bodies["up"]
        assert "https://example.com" in result.function_bodies["up"]

    def test_a_function_without_end_is_not_captured_and_the_warning_names_only_the_function(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        config = f"function broken\n  echo {_SECRET}-body-text\n\nfunction fine\nend\n"
        caplog.set_level(logging.DEBUG)

        result = scan_fish(tmp_path, config)

        assert "broken" not in result.function_bodies
        assert any("broken" in record.getMessage() for record in caplog.records if record.levelno == logging.WARNING)
        assert f"{_SECRET}-body-text" not in caplog.text

    def test_additive_rule_aliases_and_exports_inside_a_function_are_still_recorded(self, tmp_path: Path) -> None:
        config = "function setup\n  alias zz 'ls -la'\n  set -gx AWS_PROFILE prod\nend\n"

        result = scan_fish(tmp_path, config)

        assert result.aliases == {"zz": "ls -la"}
        assert result.env_vars == {"AWS_PROFILE": "prod"}
        assert "setup" in result.function_bodies

    def test_environment_values_keep_the_quotes_that_fish_needs(self, tmp_path: Path) -> None:
        config = (
            'set -gx GREETING "hello world"\n'
            "set -gx PLAIN 'plain'\n"
            "set -gx WITH_VAR $HOME/go\n"
            "set -gx TILDE ~/bin\n"
            "set -gx MANY a b c\n"
        )

        result = scan_fish(tmp_path, config)

        assert result.env_vars == {
            "GREETING": '"hello world"',
            "PLAIN": "plain",
            "WITH_VAR": "$HOME/go",
            "TILDE": "~/bin",
            "MANY": "a b c",
        }

    def test_fish_add_path_arguments_are_recorded_in_source_order(self, tmp_path: Path) -> None:
        config = "fish_add_path /a /b\nfish_add_path --global --move '/c'\nfish_add_path -a $HOME/d\n"

        result = scan_fish(tmp_path, config)

        assert result.path_components == ["/a", "/b", "/c", "$HOME/d"]

    @pytest.mark.parametrize(
        "command",
        ["starship init fish | source", "zoxide init fish | source", "direnv hook fish | source"],
    )
    def test_init_scripts_piped_into_source_are_dynamic_commands(self, tmp_path: Path, command: str) -> None:
        result = scan_fish(tmp_path, f"{command}\nset -gx EDITOR nvim\n")

        assert command in result.dynamic_commands
        assert result.env_vars == {"EDITOR": "nvim"}

    def test_oversize_files_are_skipped_with_a_warning_that_names_only_the_file(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        filler = "# " + "x" * 100 + "\n"
        huge = filler * (_MAX_SOURCE_BYTES // len(filler) + 1)
        assert len(huge) > _MAX_SOURCE_BYTES
        caplog.set_level(logging.DEBUG)

        result = scan_fish(
            tmp_path,
            huge + f"set -gx HUGE_CONFIG_VAR yes {_SECRET}\n",
            {"big": huge + "function big\nend\n", "small": "function small\nend\n"},
        )

        assert result.env_vars == {}
        assert list(result.function_bodies) == ["small"]
        assert "big" in result.functions
        assert _SECRET not in caplog.text
        assert any(record.levelno == logging.WARNING for record in caplog.records)

    def test_non_regular_files_in_the_functions_directory_are_not_read(self, tmp_path: Path) -> None:
        fish_dir = tmp_path / ".config" / "fish"
        (fish_dir / "functions" / "directory.fish").mkdir(parents=True)
        os.mkfifo(fish_dir / "functions" / "pipe.fish")
        (fish_dir / "functions" / "plain.fish").write_text("function plain\nend\n")

        with (
            patch_login_shell("/opt/homebrew/bin/fish"),
            patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
        ):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)
        assert result.function_bodies == {"plain": "function plain\nend\n"}

    @pytest.mark.skipif(os.geteuid() == 0, reason="root can list every directory")
    def test_a_functions_directory_that_cannot_be_listed_is_reported(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        functions = tmp_path / ".config" / "fish" / "functions"
        functions.mkdir(parents=True)
        (functions / "f.fish").write_text("function f; end\n")
        functions.chmod(0)
        try:
            with (
                patch_login_shell("/opt/homebrew/bin/fish"),
                patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path),
            ):
                result = ShellScanner().scan()
        finally:
            functions.chmod(0o700)

        assert isinstance(result, ShellConfig)
        assert result.functions_unreadable
        assert any("Failed to list fish functions" in record.getMessage() for record in caplog.records)

    def test_the_body_of_a_function_file_ends_with_a_newline(self, tmp_path: Path) -> None:
        result = scan_fish(
            tmp_path, "if false\nfunction a; end\nend\n", {"a": "function a; end", "b": "function b; end"}
        )

        assert result.function_bodies == {"a": "function a; end\n", "b": "function b; end\n"}

    def test_a_byte_order_mark_is_dropped_from_the_config_and_from_function_files(self, tmp_path: Path) -> None:
        config = f"\ufeffset -gx API_TOKEN {_SECRET}\nset -gx B 2\n"
        function = f"\ufeffset -gx API_TOKEN {_SECRET}\nfunction f; end\n"

        result = scan_fish(tmp_path, config, {"f": function})

        assert result.config_source == "set -gx API_TOKEN ***REDACTED***\nset -gx B 2\n"
        assert result.function_bodies == {"f": "set -gx API_TOKEN ***REDACTED***\nfunction f; end\n"}
        assert result.env_vars == {"B": "2"}

    def test_exports_named_by_everyday_words_are_kept_unless_the_value_looks_like_a_token(self, tmp_path: Path) -> None:
        opaque = "A1b2C3d4" + "E5f6G7h8I9"
        config = f"set -gx XDG_SESSION_TYPE x11\nset -gx MY_SESSION {opaque}\nset -gx MY_PAT x\n"

        result = scan_fish(tmp_path, config)

        assert result.env_vars == {"XDG_SESSION_TYPE": "x11"}

    def test_invalid_utf8_does_not_stop_the_scan(self, tmp_path: Path) -> None:
        result = scan_fish(
            tmp_path,
            b"set -gx BEFORE yes\nfunction f\n  echo \xff\xfe\nend\nset -gx AFTER yes\n",
            {"g": b"function g\n  echo \xc3\n  end\n"},
        )

        assert result.env_vars == {"BEFORE": "yes", "AFTER": "yes"}
        assert set(result.function_bodies) == {"f", "g"}
        assert result.function_bodies["f"].startswith("function f\n  echo ")

    def test_secret_is_absent_from_the_result_and_from_every_log_record(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        config = (
            f"set -gx API_TOKEN {_SECRET}\n"
            f"set -gx MY_DB_PASS {_SECRET}\n"
            f"alias up 'curl -u {_USERPASS} https://example.com'\n"
            f"set -gx URL https://me:{_SECRET}@example.com/x\n"
            f"function deploy\n  set -gx AWS_SECRET_ACCESS_KEY {_SECRET}\n  curl --token {_SECRET} x\nend\n"
            f"function open\n  echo 'unterminated {_SECRET}\n"
        )
        caplog.set_level(logging.DEBUG)

        result = scan_fish(
            tmp_path,
            config,
            {"login": f"function login\n  echo {_SECRET} | read -l password\nend\n"},
            conf_d={"a.fish": f"set -gx CONF_TOKEN {_SECRET}\n"},
        )

        assert _SECRET not in result.model_dump_json()
        assert _SECRET not in caplog.text


def test_invalid_utf8_in_fish_plugins_does_not_stop_the_scan(tmp_path: Path) -> None:
    fish_dir = tmp_path / ".config" / "fish"
    fish_dir.mkdir(parents=True)
    (fish_dir / "fish_plugins").write_bytes(b"jorgebucaran/fisher\n# caf\xe9\n")
    with patch_login_shell("/opt/homebrew/bin/fish"), patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path):
        result = ShellScanner().scan()

    assert isinstance(result, ShellConfig)
    assert result.frameworks[0].plugins == ["jorgebucaran/fisher", "# caf\ufffd"]


def test_credentials_in_fish_plugins_urls_are_redacted(tmp_path: Path) -> None:
    fish_dir = tmp_path / ".config" / "fish"
    fish_dir.mkdir(parents=True)
    (fish_dir / "fish_plugins").write_text(f"jorgebucaran/fisher\nhttps://{_USERPASS}@git.example.com/x\n")
    with patch_login_shell("/opt/homebrew/bin/fish"), patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path):
        result = ShellScanner().scan()

    assert isinstance(result, ShellConfig)
    assert result.frameworks[0].plugins == ["jorgebucaran/fisher", "https://***REDACTED***@git.example.com/x"]


class TestFishConfigSource:
    def test_config_fish_is_stored_as_written_when_nothing_is_secret(self, tmp_path: Path) -> None:
        config = (
            "# my config\nset -gx EDITOR nvim\nswitch (uname)\n    case Darwin\n        set -gx OS mac\nend\n"
            "if status is-interactive\n    abbr -a gs 'git status'\nend\n"
        )

        result = scan_fish(tmp_path, config)

        assert result.config_source == config
        assert "config_source" in result.model_fields_set

    def test_extraction_is_unchanged_by_carrying_the_source(self, tmp_path: Path) -> None:
        config = (
            "set -gx EDITOR nvim\nfish_add_path /a\nalias ll 'ls -la'\nfunction f\n  set -gx IN_FUNCTION yes\nend\n"
        )

        result = scan_fish(tmp_path, config)

        assert result.env_vars == {"EDITOR": "nvim", "IN_FUNCTION": "yes"}
        assert result.path_components == ["/a"]
        assert result.aliases == {"ll": "ls -la"}
        assert result.functions == ["f"]

    def test_secrets_are_redacted_in_the_stored_source(self, tmp_path: Path) -> None:
        config = f"set -gx API_TOKEN {_SECRET}\necho ok\nalias up 'curl -u {_USERPASS} x'\n"

        result = scan_fish(tmp_path, config)

        assert result.config_source is not None
        assert _SECRET not in result.config_source
        assert "echo ok\n" in result.config_source

    def test_line_endings_are_normalised_to_lf(self, tmp_path: Path) -> None:
        result = scan_fish(tmp_path, b"set -gx A 1\r\nset -gx B 2\rset -gx C 3\n")

        assert result.config_source == "set -gx A 1\nset -gx B 2\nset -gx C 3\n"

    def test_there_is_no_source_without_a_config_fish_but_the_field_is_still_set(self, tmp_path: Path) -> None:
        result = scan_fish(tmp_path, None, {"f": "function f\nend\n"})

        assert result.config_source is None
        assert "config_source" in result.model_fields_set

    def test_an_oversize_config_fish_is_not_stored(self, tmp_path: Path) -> None:
        result = scan_fish(tmp_path, "# " + "x" * _MAX_SOURCE_BYTES + "\n")

        assert result.config_source is None

    def test_sourced_files_are_listed_and_their_text_is_not_carried(self, tmp_path: Path) -> None:
        extra = tmp_path / "extra.fish"
        extra.write_text(f"set -gx FROM_EXTRA yes\n# {_SECRET}\n")

        result = scan_fish(tmp_path, f"source {extra}\n")

        assert result.sourced_files == [extra.resolve()]
        assert result.config_source == f"source {extra}\n"
        assert "FROM_EXTRA" not in (result.config_source or "")


@pytest.mark.parametrize(
    ("name", "value", "kept"),
    [
        ("MY_KEYBOARD", "us", False),
        ("SSH_AUTH_SOCK", "/x", False),
        ("API_TOKEN", "x", False),
        ("DB_PASS", "x", False),
        ("XDG_SESSION_TYPE", "x11", True),
        ("MY_SESSION", "A1b2C3d4" + "E5f6G7h8I9", False),
        ("EDITOR", "vim", True),
    ],
)
def test_zsh_exports_that_may_hold_a_secret_are_left_out(tmp_path: Path, name: str, value: str, kept: bool) -> None:
    (tmp_path / ".zshrc").write_text(f"export {name}={value}\n")

    with patch_login_shell("/bin/zsh"), patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path):
        result = ShellScanner().scan()

    assert isinstance(result, ShellConfig)
    assert (name in result.env_vars) is kept


class TestNonFishFunctionBodies:
    def test_zsh_scan_has_an_empty_function_bodies_field_that_was_set(self, tmp_path: Path) -> None:
        (tmp_path / ".zshrc").write_text("greet() { echo hi; }\n")

        with patch_login_shell("/bin/zsh"), patch("mac2nix.scanners.shell.Path.home", return_value=tmp_path):
            result = ShellScanner().scan()

        assert isinstance(result, ShellConfig)
        assert result.functions == ["greet"]
        assert result.function_bodies == {}
        assert "function_bodies" in result.model_fields_set


class TestPosixFiles:
    """The size limit is for fish files, whose text is kept; of these only single lines are."""

    def _scan(self, home: Path) -> ShellConfig:
        with patch_login_shell("/bin/zsh"), patch("mac2nix.scanners.shell.Path.home", return_value=home):
            result = ShellScanner().scan()
        assert isinstance(result, ShellConfig)
        return result

    def test_large_files_are_read(self, tmp_path: Path) -> None:
        filler = "# " + "x" * _MAX_SOURCE_BYTES + "\n"
        (tmp_path / "extra").write_text(filler + "alias g=git\n")
        (tmp_path / ".zshrc").write_text(filler + f"export EDITOR=vim\nsource {tmp_path}/extra\n")

        result = self._scan(tmp_path)

        assert (result.env_vars, result.aliases) == ({"EDITOR": "vim"}, {"g": "git"})

    def test_invalid_utf8_does_not_stop_the_scan(self, tmp_path: Path) -> None:
        (tmp_path / ".zshrc").write_bytes(b"# caf\xe9\nexport EDITOR=vim\n")

        assert self._scan(tmp_path).env_vars == {"EDITOR": "vim"}
