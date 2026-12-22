"""Real `nix flake lock`/`nix build` integration test — the assembled flake, with
real curated-preferences output, actually evaluates.

Marked `nix_build` — excluded from the default `pytest`/`make test` run,
invoked via `make test-nix`. Like `test_scaffold_integration.py`, this test
NEVER calls `pytest.skip()`: if `nix`/`age`/`sops` aren't on PATH, or
there's no network access to resolve flake inputs, the test fails loudly.

This is the first point any *generated, data-driven* Nix content (as
opposed to the static scaffold templates) gets evaluated for real — proving
`preferences.nix`'s Jinja2-rendered output is not just individually
`nix-instantiate --parse`-valid (test_preferences.py's own `-m nix` test)
but actually composes correctly with the rest of the flake.
"""

from __future__ import annotations

import getpass
import json
import os
import subprocess
from pathlib import Path

import pytest

from mac2nix.generators import generate_all
from mac2nix.generators.scaffold import add_host, init_framework
from mac2nix.models.preferences import PreferencesDomain, PreferencesResult
from mac2nix.models.services import ShellConfig
from mac2nix.models.system import SystemConfig
from mac2nix.models.system_state import SystemState
from tests._scaffold_helpers import _nix_extra_access_tokens_args, _redirect_age_keys

pytestmark = pytest.mark.nix_build

_HOSTNAME = "mac2nix-generate-nix-build-test"


# Fake credential, assembled so no source line is shaped like a real one.
_FAKE_TOKEN = "gh" + "p_" + "A1b2C3d4E5f6G7h8"

_WITHHELD_FUNCTION = "mac2nix_leaky"


_GREET = "function mac2nix_greet --description 'say hello'\n  echo hello $argv[1]\nend\n"
_FILED = "function mac2nix_filed\n  echo filed $argv[1]\nend\n"
_LEAKY = f"function {_WITHHELD_FUNCTION}\n  curl -H 'X-Token: {_FAKE_TOKEN}' https://example.com\nend\n"


# The entries that the PATH lines add, then a system directory, in PATH order: Homebrew may or may not be there.
PATH_LINES_IN_ORDER = "(string match -r '^(?:/mac2nix-test-.*|/usr/bin)$' -- $PATH)[1..3]"
PATH_LINES_EXPECTED = "PATH_LINES=/mac2nix-test-two:/mac2nix-test-one:/usr/bin"


def realistic_config(bin_dir: str) -> str:
    """A config.fish with a conditional, an abbreviation, an alias, a path entry, repeated PATH lines and functions.

    The credential in `mac2nix_leaky` must be withheld. `bin_dir` must exist where the result is
    loaded: `fish_add_path` skips directories that do not.
    """
    return (
        "set -gx EDITOR nvim\n"
        "set -gx MAC2NIX_TEST_BASE /opt/mac2nix\n"
        "set -gx MAC2NIX_TEST_DERIVED $MAC2NIX_TEST_BASE/derived\n"
        'set -gx MAC2NIX_TEST_GREETING "hello world"\n'
        "set -gx PATH /mac2nix-test-one $PATH\n"
        "set -gx PATH /mac2nix-test-two $PATH\n"
        f"fish_add_path --global {bin_dir}\n"
        "alias mac2nix_say 'echo said'\n"
        "abbr -a mac2nix_gs 'echo expanded'\n"
        "switch (uname)\n"
        "    case Darwin\n"
        "        set -gx MAC2NIX_TEST_OS darwin\n"
        "    case '*'\n"
        "        set -gx MAC2NIX_TEST_OS other\n"
        "end\n"
        f"if test -d {bin_dir}\n"
        "    set -gx MAC2NIX_TEST_CONDITION met\n"
        "end\n" + _GREET + _LEAKY
    )


def realistic_shell(bin_dir: str, *, malformed_function: bool = False) -> ShellConfig:
    """A scanned fish configuration that exercises every part of the shell generator.

    `config.fish` is carried whole (see `realistic_config`); `mac2nix_filed` exists only as an autoload
    file; `malformed_function` adds an autoload file whose source is not valid fish.
    """
    functions = {"mac2nix_greet": _GREET, _WITHHELD_FUNCTION: _LEAKY, "mac2nix_filed": _FILED}
    if malformed_function:
        functions["mac2nix_broken"] = "function mac2nix_broken\n  if true\nend\n"
    return ShellConfig(shell_type="fish", config_source=realistic_config(bin_dir), function_bodies=functions)


def _realistic_state(shell: ShellConfig | None = None) -> SystemState:
    """Covers all four render buckets: NATIVE (dock, plus a POWER_SETTING_MAP-mapped
    sleep key, not just an unmapped one -- a real `nix build` failure caught
    power.sleep.* needing `null | positive-int | "never"`, not a raw scanned
    string, so this fixture must actually exercise that coercion path),
    CUSTOM_PREFS (symbolichotkeys-shaped), ACTIVATION_SCRIPT (wallpaper, the
    two hardware-dependent power/networking keys Step 14 renders as their
    own self-guarding `systemsetup`-probing scripts instead of a native
    assignment, and `hibernatemode`, one of Step 13's promoted `pmset -a`
    cases), and a genuinely-unmapped pmset key that stays MANUAL_REPORT.
    """
    domains = [
        PreferencesDomain(domain_name="com.apple.dock", keys={"tilesize": 48}),
        PreferencesDomain(
            domain_name="com.apple.symbolichotkeys",
            keys={"AppleSymbolicHotKeys": {"32": {"enabled": 0}}},
        ),
    ]
    system = SystemConfig(
        hostname=_HOSTNAME,
        power_settings={
            "ac_power.sleep": "0",  # POWER_SETTING_MAP-mapped -> power.sleep.computer ("never")
            "battery_power.displaysleep": "10",  # POWER_SETTING_MAP-mapped -> power.sleep.display (int)
            "ac_power.womp": "1",  # -> networking.wakeOnLan.enable (ACTIVATION_SCRIPT, hardware-dependent)
            "ac_power.autorestart": "0",  # -> power.restartAfterPowerFailure (ACTIVATION_SCRIPT, hardware-dependent)
            "ac_power.hibernatemode": "3",  # promoted (Step 13) -> ACTIVATION_SCRIPT via `pmset -a`
            "ac_power.gpuswitch": "2",  # not in POWER_SETTING_MAP or promoted -> MANUAL_REPORT
        },
        wallpaper_path=Path("/System/Library/Desktop Pictures/The Cliffs.heic"),
    )
    return SystemState(
        hostname=_HOSTNAME,
        macos_version="26.0",
        architecture="arm64",
        preferences=PreferencesResult(domains=domains),
        system=system,
        shell=shell,
    )


def test_generate_with_hardware_dependent_settings_builds_for_real(tmp_path: Path) -> None:
    output_dir = tmp_path / "mac2nix-scaffold"
    username = getpass.getuser()
    token_args = _nix_extra_access_tokens_args()

    init_framework(output_dir)
    with _redirect_age_keys(tmp_path / "age-keys"):
        add_host(output_dir, _HOSTNAME, username, confirm_backup=lambda _fingerprint: True)

    result = generate_all(_realistic_state(), output_dir, _HOSTNAME, {"preferences"})
    assert result.ran == {"preferences"}
    preferences_path = output_dir / "hosts" / "darwin" / _HOSTNAME / "preferences.nix"
    assert preferences_path.is_file()

    # Step 14's two hardware-dependent activation scripts, plus Step 13's
    # promoted hibernatemode case, must actually be part of what gets built
    # below -- not silently dropped before this point. All three combine
    # into the single real `postActivation` hook nix-darwin's own
    # activation-scripts.nix module actually concatenates and executes; an
    # arbitrary custom activationScripts key (e.g. "mac2nixWallpaper") is
    # valid Nix and builds successfully but is silently never run.
    rendered = preferences_path.read_text()
    assert "system.activationScripts.postActivation.text" in rendered
    assert "restart-after-power-failure" in rendered
    assert "wake-on-LAN" in rendered
    assert "pmset -a hibernatemode" in rendered

    lock_result = subprocess.run(  # noqa: S603
        ["nix", "flake", "lock", *token_args],  # noqa: S607
        cwd=output_dir,
        capture_output=True,
        text=True,
        check=False,
    )
    assert lock_result.returncode == 0, f"nix flake lock failed (exit {lock_result.returncode}):\n{lock_result.stderr}"

    build_result = subprocess.run(  # noqa: S603
        ["nix", "build", f".#darwinConfigurations.{_HOSTNAME}.system", "--no-link", *token_args],  # noqa: S607
        cwd=output_dir,
        capture_output=True,
        text=True,
        check=False,
    )
    assert build_result.returncode == 0, f"nix build failed (exit {build_result.returncode}):\n{build_result.stderr}"


def _nix(args: list[str], cwd: Path) -> str:
    result = subprocess.run(  # noqa: S603
        ["nix", *args, *_nix_extra_access_tokens_args()],  # noqa: S607
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, f"nix {' '.join(args)} failed (exit {result.returncode}):\n{result.stderr}"
    return result.stdout


def _run_fish(fish: Path, home: Path, script: str) -> subprocess.CompletedProcess[str]:
    """Run the built fish with no user config and a throwaway home."""
    env = {"HOME": str(home), "PATH": "/usr/bin:/bin", "TERM": "dumb"}
    return subprocess.run(  # noqa: S603
        [str(fish), "--no-config", "-c", script], capture_output=True, text=True, env=env, check=False
    )


def test_generated_shell_builds_and_the_built_fish_loads_it(tmp_path: Path) -> None:
    output_dir = tmp_path / "mac2nix-scaffold"
    bin_dir = tmp_path / "fish-bin"
    bin_dir.mkdir()
    shell = realistic_shell(str(bin_dir))

    init_framework(output_dir)
    with _redirect_age_keys(tmp_path / "age-keys"):
        add_host(output_dir, _HOSTNAME, getpass.getuser(), confirm_backup=lambda _fingerprint: True)

    result = generate_all(_realistic_state(shell), output_dir, _HOSTNAME, {"preferences", "shell"})
    assert result.ran == {"preferences", "shell"}
    assert result.shell is not None
    assert (result.shell.ported_functions, result.shell.withheld) == (2, 1)  # greet and filed; leaky is withheld
    assert _FAKE_TOKEN not in (output_dir / "hosts" / "darwin" / _HOSTNAME / "shell.nix").read_text()

    _nix(["flake", "lock"], output_dir)
    config = f".#darwinConfigurations.{_HOSTNAME}.config"

    # shell.nix only sets a default, which has to beat the default of the option itself
    assert json.loads(_nix(["eval", "--json", f"{config}.nix-homebrew.enableFishIntegration"], output_dir)) is False

    shells = json.loads(_nix(["eval", "--json", f"{config}.environment.shells", "--apply", "map toString"], output_dir))
    assert any(Path(entry).name.split("-", 1)[-1].startswith("fish") for entry in shells), shells

    projection = (
        'etc: { loader = etc."fish/mac2nix.fish".text; filed = etc."fish/functions/mac2nix_filed.fish".text; '
        'greet = etc ? "fish/functions/mac2nix_greet.fish"; '
        f'withheld = etc ? "fish/functions/{_WITHHELD_FUNCTION}.fish"; }}'
    )
    evaluated = json.loads(_nix(["eval", "--json", f"{config}.environment.etc", "--apply", projection], output_dir))
    assert evaluated["filed"] == _FILED
    assert evaluated["greet"] is False  # defined in the carried config, so not written again
    assert evaluated["withheld"] is False
    assert evaluated["loader"] == (
        "# Generated by mac2nix. Loaded by programs.fish.shellInit for non-root users.\n"
        + shell.config_source.replace(_LEAKY, f"# mac2nix: function {_WITHHELD_FUNCTION} withheld (sensitive)\n")
    )

    system_path = Path(
        _nix(
            ["build", f".#darwinConfigurations.{_HOSTNAME}.system", "--no-link", "--print-out-paths"], output_dir
        ).strip()
    )
    fish = system_path / "sw" / "bin" / "fish"
    etc_fish = system_path / "etc" / "fish"
    home = tmp_path / "scratch-home"
    home.mkdir()

    fish_files = [
        Path(root) / name
        for root, _dirs, names in os.walk(etc_fish, followlinks=True)
        for name in names
        if name.endswith(".fish")
    ]
    assert {path.name for path in fish_files} >= {"mac2nix.fish", "mac2nix_filed.fish"}
    for fish_file in fish_files:
        parsed = subprocess.run(  # noqa: S603
            [str(fish), "--no-config", "--no-execute", str(fish_file)],
            capture_output=True,
            text=True,
            env={"HOME": str(home), "PATH": "/usr/bin:/bin"},
            check=False,
        )
        assert (parsed.returncode, parsed.stdout, parsed.stderr) == (0, "", ""), fish_file

    # the init code as nix-darwin merged it, reading the built files instead of the installed ones
    shell_init = json.loads(_nix(["eval", "--json", f"{config}.programs.fish.shellInit"], output_dir))
    assert shell_init.count("/etc/fish/") == 2
    assert "source /etc/fish/mac2nix.fish" in (etc_fish / "config.fish").read_text()

    script = "\n".join(
        [
            shell_init.replace("/etc/fish/", f"{etc_fish}/"),
            "echo EDITOR=$EDITOR",
            "echo DERIVED=$MAC2NIX_TEST_DERIVED",
            "echo GREETING=$MAC2NIX_TEST_GREETING",
            "echo OS=$MAC2NIX_TEST_OS",
            "echo CONDITION=$MAC2NIX_TEST_CONDITION",
            f"echo PATH_LINES=(string join : {PATH_LINES_IN_ORDER})",
            f"contains -- {bin_dir} $fish_user_paths; and echo USER_PATH=present",
            "abbr --query mac2nix_gs; and echo ABBR=defined",
            "mac2nix_say hi",
            "mac2nix_greet world",
            "mac2nix_filed x",
            f"functions -q {_WITHHELD_FUNCTION}; or echo WITHHELD=absent",
        ]
    )
    run = _run_fish(fish, home, script)
    assert run.returncode == 0, run.stderr
    assert run.stderr == ""
    assert run.stdout.splitlines() == [
        "EDITOR=nvim",
        "DERIVED=/opt/mac2nix/derived",
        "GREETING=hello world",
        "OS=darwin",
        "CONDITION=met",
        PATH_LINES_EXPECTED,
        "USER_PATH=present",
        "ABBR=defined",
        "said hi",
        "hello world",
        "filed x",
        "WITHHELD=absent",
    ]
