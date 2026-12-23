"""Real VM-based apply-and-verify: the first switch on a Mac that already uses Homebrew.

Marked `nix_vm` (skips only if `tart` is unavailable, otherwise must run to
completion and pass). `nix build` (test_generate_integration.py) proves the
flake evaluates; this proves *applying* it works on a real system.

The base image ships with Homebrew, three taps and a set of formulae. The test
removes most of them, scans the VM with the code under test, generates all
three domains from that scan and then follows docs/runbooks/homebrew-switch.md
step by step. The commands come out of that file, so the guide and the test
cannot drift apart. The guide describes the edits of `cleanup` in words, so the
test makes them with sed; step 8 is left out, as the VM has no fish config.
After the first switch the two formulae that stay in Homebrew are uninstalled, and
another switch has to install them, as on a new Mac. The formulae are:

- `jq`, which migrates to nixpkgs and so has to be uninstalled first,
- `zip`, a core formula that stays in Homebrew,
- `equinix-labs/otel-cli/otel-cli`, a formula from a small public tap that installs a
  prebuilt binary (the tap has that one formula).

The two other taps of the image stay, unused, to show that every scanned tap
is pinned.

Composes Validator's pieces manually rather than calling `Validator.validate()`
in one shot -- mirroring `test_scaffold_vm.py`'s own already-verified
approach, since a plain `nix run nix-darwin -- switch --flake .` (no
`#hostname`) relies on hostname auto-detection that doesn't hold for this
multi-host-capable scaffold.
"""

from __future__ import annotations

import asyncio
import json
import re
import textwrap
from pathlib import Path

import pytest

from mac2nix.generators import generate_all
from mac2nix.generators.scaffold import add_host, init_framework
from mac2nix.vm._utils import VMError, async_run_command
from mac2nix.vm.manager import TartVMManager
from mac2nix.vm.validator import Validator, compute_fidelity
from tests.generators.test_generate_integration import (
    OTEL_FORMULA,
    OTEL_TAP,
    PATH_LINES_EXPECTED,
    PATH_LINES_IN_ORDER,
    _nix,
    _realistic_state,
    realistic_shell,
)

pytestmark = pytest.mark.nix_vm

_HOSTNAME = "mac2nix-generate-vm-test"
_VM_USERNAME = "admin"
_VM_FISH = "/run/current-system/sw/bin/fish"
_VM_BIN_DIR = f"/Users/{_VM_USERNAME}/.mac2nix-test-bin"

# A clean login shell of the switched system's own fish, as a new terminal would start one.
_LOGIN_FISH_SCRIPT = "\n".join(
    [
        "echo EDITOR=$EDITOR",
        "echo DERIVED=$MAC2NIX_TEST_DERIVED",
        "echo GREETING=$MAC2NIX_TEST_GREETING",
        "echo OS=$MAC2NIX_TEST_OS",
        "echo CONDITION=$MAC2NIX_TEST_CONDITION",
        f"echo PATH_LINES=(string join : {PATH_LINES_IN_ORDER})",
        f"contains -- {_VM_BIN_DIR} $fish_user_paths; and echo USER_PATH=present",
        "abbr --query mac2nix_gs; and echo ABBR=defined",
        "mac2nix_say hi",
        "mac2nix_greet world",
        "mac2nix_filed x",
        "echo SOURCED=$__fish_nix_darwin_interactive_config_sourced",
        "mac2nix_broken 2>/dev/null; echo AFTER_BROKEN=reached",
        "functions -q mac2nix_leaky; or echo WITHHELD=absent",
        "echo JQ=(command -v jq)",
    ]
)
_LOGIN_FISH_COMMAND = [
    "env",
    "-i",
    f"HOME=/Users/{_VM_USERNAME}",
    f"USER={_VM_USERNAME}",
    "TERM=xterm-256color",
    _VM_FISH,
    "-lic",
    _LOGIN_FISH_SCRIPT,
]
_EXPECTED_FISH_LINES = [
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
    "SOURCED=1",
    "AFTER_BROKEN=reached",
    "WITHHELD=absent",
    f"JQ=/etc/profiles/per-user/{_VM_USERNAME}/bin/jq",
]

_REPO_ROOT = Path(__file__).resolve().parents[2]
_RUNBOOK = _REPO_ROOT / "docs" / "runbooks" / "homebrew-switch.md"
_VM_BREW = "/opt/homebrew/bin/brew"
_NIX_ENV = ". /nix/var/nix/profiles/default/etc/profile.d/nix-daemon.sh"
_BREW_ENV = (
    "export PATH=/opt/homebrew/bin:$PATH"
    " HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1 HOMEBREW_NO_ENV_HINTS=1"
)

# What the image's Homebrew is cut down to before the scan: `brew bundle dump`, as a set of lines.
_MIGRATED = "jq"
_STAYS = "zip"
_UNUSED_TAPS = ("buildkite/buildkite", "cirruslabs/cli")
_PREPARED_DUMP = {
    *(f'tap "{tap}"' for tap in (*_UNUSED_TAPS, OTEL_TAP)),
    f'brew "{_MIGRATED}"',
    f'brew "{_STAYS}"',
    f'brew "{OTEL_FORMULA}"',
}
_UNLISTED_FORMULA = "tree"
# What a check must leave alone: installed versions, taps, the trust store and the Library/Taps link.
_HOMEBREW_STATE = (
    "brew list --versions; echo ---; brew tap; echo ---; cat ~/.homebrew/trust.json 2>&1; echo ---;"
    " ls -la /opt/homebrew/Library/Taps"
)

# A shared `is_transient_auth_failure()` detector for this exact class of
# host-load-related SSH auth flakiness was built and verified on the
# YubiKey PIV branch (see hack/PROJECT.md's Task 10 entries) -- but that
# branch was abandoned and closed unmerged, so the fix never reached `main`.
# Retry locally here rather than depending on it, or reimplementing it in
# shared vm/ production code (out of this task's scope).
_AUTH_FAILURE_MARKER = "Permission denied (publickey,password,keyboard-interactive)"


async def _retry_transient(coro_fn, *, attempts: int = 5, delay: float = 10.0):
    last_exc: VMError | None = None
    for attempt in range(attempts):
        try:
            return await coro_fn()
        except VMError as exc:
            if _AUTH_FAILURE_MARKER not in str(exc):
                raise
            last_exc = exc
            if attempt < attempts - 1:
                await asyncio.sleep(delay)
    assert last_exc is not None
    raise last_exc


async def _exec_with_retry(
    vm: TartVMManager, cmd: list[str], *, timeout: int = 30, attempts: int = 5, delay: float = 10.0
):
    ok, out, err = False, "", ""
    for attempt in range(attempts):
        ok, out, err = await vm.exec_command(cmd, timeout=timeout)
        if ok or _AUTH_FAILURE_MARKER not in err:
            return ok, out, err
        if attempt < attempts - 1:
            await asyncio.sleep(delay)
    return ok, out, err


async def _copy_age_key_to_vm(vm: TartVMManager, local_key_path: Path, username: str) -> None:
    """SCP the age key to where `lib/helpers.nix` expects it, offering the password only.

    tests/vm/test_scaffold_vm.py's helper of the same name leaves ssh's key offers on: a machine
    whose ssh agent holds several keys is refused with "Too many authentication failures".
    """
    ip = await vm.get_ip()
    if not ip:
        raise VMError("Cannot copy age key — VM has no IP address")
    remote_dir = f"/Users/{username}/.config/sops/age"
    ok, _out, err = await _exec_with_retry(vm, ["mkdir", "-p", remote_dir])
    if not ok:
        raise VMError(f"mkdir {remote_dir!r} failed: {err.strip()}")
    scp_cmd = [
        "sshpass",
        "-e",
        "scp",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "LogLevel=ERROR",
        "-o",
        "PreferredAuthentications=password",
        "-o",
        "PubkeyAuthentication=no",
        str(local_key_path),
        f"{vm.vm_user}@{ip}:{remote_dir}/keys.txt",
    ]
    returncode, _stdout, stderr = await async_run_command(scp_cmd, timeout=30, env={"SSHPASS": vm.vm_password})
    if returncode != 0:
        raise VMError(f"scp age key to VM failed (exit {returncode}): {stderr.strip()}")
    ok, _out, err = await _exec_with_retry(vm, ["chmod", "600", f"{remote_dir}/keys.txt"])
    if not ok:
        raise VMError(f"chmod age key in VM failed: {err.strip()}")


# ---------------------------------------------------------------------------
# The guide: the commands the test runs on the way to the switch are read from it.
# ---------------------------------------------------------------------------


def _runbook_blocks(heading_start: str) -> list[str]:
    """The fenced code blocks, dedented, of the runbook section whose heading starts with *heading_start*."""
    text = _RUNBOOK.read_text()
    start = text.index(f"\n## {heading_start}")
    end = text.find("\n## ", start + 1)
    section = text[start : end if end != -1 else len(text)]
    return [textwrap.dedent(block).strip("\n") for block in re.findall(r"```[a-z]*\n(.*?)```", section, re.DOTALL)]


def _runbook_line(heading_start: str, prefix: str) -> str:
    """The one line of a runbook section's code blocks that starts with *prefix*."""
    lines = [line for block in _runbook_blocks(heading_start) for line in block.splitlines()]
    matching = [line for line in lines if line.startswith(prefix)]
    assert len(matching) == 1, f"{heading_start!r}: expected one line starting {prefix!r}, got {matching}"
    return matching[0]


def _runbook_inline_command(prefix: str) -> str:
    """The one inline code span of the runbook that starts with *prefix*."""
    spans = [span for span in re.findall(r"`([^`\n]+)`", _RUNBOOK.read_text()) if span.startswith(prefix)]
    assert len(spans) == 1, f"expected one inline command starting {prefix!r}, got {spans}"
    return spans[0]


def _would_uninstall(output: str, header: str = "Would uninstall formulae:") -> list[str]:
    """The names a `brew bundle cleanup` report lists under *header*."""
    lines = output.splitlines()
    if header not in lines:
        return []
    names: list[str] = []
    for line in lines[lines.index(header) + 1 :]:
        if not line.strip() or line.startswith(("Would ", "Run ")):
            break
        names.append(line.strip())
    return names


def _assert_nothing_listed(output: str) -> None:
    assert "Error:" not in output, output
    for header in ("Would uninstall formulae:", "Would uninstall casks:", "Would untap:"):
        assert _would_uninstall(output, header) == [], output


def test_generate_switches_and_matches_scan(  # noqa: PLR0915
    nix_darwin_vm: TartVMManager, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """generate_all() + a real nix-darwin switch of a Mac that already uses Homebrew.

    Follows the runbook: check (fails on the migrated formula), resolve `/etc` files, uninstall, check
    (passes), move `Library/Taps`, switch. Then the migrated tool must come from the Nix profile, the
    retained formulae and the tap must still be in Homebrew, and the check must keep guarding the list.
    """
    key_root = tmp_path / "age-keys"

    def _fake_age_key_path(username: str, key_dir: Path | None = None) -> Path:
        return (key_dir or key_root / username) / "keys.txt"

    monkeypatch.setattr("mac2nix.generators.scaffold._age_key_path", _fake_age_key_path)

    output_dir = tmp_path / "mac2nix-scaffold"
    init_framework(output_dir)
    add_host(output_dir, _HOSTNAME, _VM_USERNAME, confirm_backup=lambda _fingerprint: True)

    source_state = _realistic_state(realistic_shell(_VM_BIN_DIR, malformed_function=True))

    local_key_path = _fake_age_key_path(_VM_USERNAME)
    validator = Validator(nix_darwin_vm, mac2nix_source=str(_REPO_ROOT))
    flake_dir = validator._REMOTE_FLAKE_DIR
    transcript: list[str] = []

    async def _sh(script: str, *, timeout: int = 120) -> tuple[bool, str, str]:
        ok, out, err = await _exec_with_retry(nix_darwin_vm, ["bash", "-c", script], timeout=timeout)
        transcript.append(f"$ {script}\n[ok={ok}]\n{out}{('STDERR: ' + err) if err.strip() else ''}")
        return ok, out, err

    async def _must(script: str, what: str, *, timeout: int = 120) -> str:
        ok, out, err = await _sh(script, timeout=timeout)
        if not ok:
            raise VMError(f"{what} failed:\nstdout:\n{out}\nstderr:\n{err}")
        return out + err

    async def _in_flake(command: str, *, timeout: int = 1800) -> tuple[bool, str]:
        ok, out, err = await _sh(f"cd {flake_dir} && {_NIX_ENV} && {command}", timeout=timeout)
        return ok, out + err

    async def _check() -> str:
        """The runbook's check: print the Brewfile the flake builds, list what Homebrew has beyond it."""
        commands = _runbook_blocks("3. Check")[0].replace("<host>", _HOSTNAME)
        assert "brew bundle cleanup --file=" in commands
        assert "darwin-rebuild" not in commands
        return await _must(
            f"set -e; cd {flake_dir} && {_NIX_ENV} && {_BREW_ENV}\n{commands}", "the Homebrew check", timeout=600
        )

    async def _run():  # noqa: PLR0915
        # --- the image's Homebrew, cut down to three formulae and three taps ---
        # A scan runs from a terminal where brew is on the PATH; a non-interactive ssh command has no such PATH.
        await _must("echo 'export PATH=/opt/homebrew/bin:$PATH' >> ~/.zshenv", "write .zshenv")
        dump_before = await _must(f"{_BREW_ENV}; brew bundle dump --file=-", "brew bundle dump")
        assert f'brew "{OTEL_FORMULA}"' in dump_before, dump_before  # the tap formula is on the image
        assert f'brew "{_MIGRATED}"' in dump_before, dump_before
        await _must(
            f"{_BREW_ENV}; brew uninstall --cask git-credential-manager"
            " && brew uninstall --formula --ignore-dependencies"
            f" $(brew leaves | grep -vxE '{_MIGRATED}|{_STAYS}|{OTEL_FORMULA}')"
            " libyaml && brew autoremove",
            "cut the image's Homebrew down",
            timeout=600,
        )
        dump_after = await _must(f"{_BREW_ENV}; brew bundle dump --file=-", "brew bundle dump")
        assert set(dump_after.splitlines()) == _PREPARED_DUMP, dump_after

        # --- scan the VM with the code under test, generate all three domains from it ---
        await _retry_transient(validator._bootstrap_nix_darwin)
        scanned = await _retry_transient(validator._scan_vm)
        assert scanned.homebrew is not None
        assert {f.name for f in scanned.homebrew.formulae} == {_MIGRATED, _STAYS, OTEL_FORMULA}, scanned.homebrew
        assert set(scanned.homebrew.taps) >= {*_UNUSED_TAPS, OTEL_TAP}, scanned.homebrew.taps
        assert scanned.homebrew.casks == []
        assert "tap_urls" in scanned.homebrew.model_fields_set

        state = source_state.model_copy(update={"homebrew": scanned.homebrew})
        gen_result = generate_all(state, output_dir, _HOSTNAME, {"preferences", "shell", "homebrew"})
        assert gen_result.ran == {"preferences", "shell", "homebrew"}, gen_result.skipped
        assert gen_result.homebrew_taps == {
            "buildkite/buildkite": "github:buildkite/homebrew-buildkite",
            "cirruslabs/cli": "github:cirruslabs/homebrew-cli",
            OTEL_TAP: "github:equinix-labs/homebrew-otel-cli",
        }
        report = {(e["kind"], e["name"]): e for e in gen_result.homebrew_audit_manifest or []}
        assert report[("formula", _MIGRATED)]["migrated"] is True
        assert report[("formula", _STAYS)]["migrated"] is False
        assert report[("formula", _STAYS)]["carried"] is True
        assert report[("formula", OTEL_FORMULA)]["carried"] is True
        host_dir = output_dir / "hosts" / "darwin" / _HOSTNAME
        assert "fish/functions/mac2nix_broken.fish" in (host_dir / "shell.nix").read_text()
        assert f"pkgs.{_MIGRATED}" in (host_dir / "packages.nix").read_text()
        _nix(["flake", "lock"], output_dir)

        await _retry_transient(lambda: validator._copy_flake_to_vm(output_dir))
        await _retry_transient(lambda: _copy_age_key_to_vm(nix_darwin_vm, local_key_path, _VM_USERNAME))

        # --- 1. Build. The flake is a git repository, as on a user's Mac: Nix sees only tracked files ---
        await _must(
            f"cd {flake_dir} && git init -q"
            " && git add -A -- . ':(exclude)flake.nix' ':(exclude)flake.lock' ':(exclude)hosts'",
            "git init",
        )
        git_add = _runbook_line("1. Build", "git add flake.nix").replace("<host>", _HOSTNAME)
        await _must(f"cd {flake_dir} && {git_add} && git add flake.lock", "git add (runbook step 1)")
        # the runbook's build step points at gate 2 of the shell guide for this command
        build_lines = [
            line
            for line in (_RUNBOOK.parent / "shell-verification.md").read_text().splitlines()
            if line.startswith("nix build .#darwinConfigurations.<host>.system --out-link")
        ]
        assert len(build_lines) == 1, build_lines
        build = build_lines[0].replace("<host>", _HOSTNAME)
        await _must("mkdir -p ~/mac2nix-verify/home", "mkdir verify")
        ok, out = await _in_flake(build)
        assert ok, f"the build failed:\n{out}"
        ok, listing = await _in_flake("ls ~/mac2nix-verify/result/etc/profiles/per-user/$USER/bin")
        assert ok, listing
        assert _MIGRATED in listing.split(), f"the migrated tool is not in the build's profile: {listing}"

        # --- 2. Save the package lists ---
        await _must(f"{_BREW_ENV}\n{_runbook_blocks('2. Save')[0]}", "save lists")
        saved = await _must("cat ~/mac2nix-homebrew-before/formulae.txt", "read saved formulae")
        assert _MIGRATED in saved
        assert _STAYS in saved

        # --- 3. Check: it lists the migrated formula and its leftover dependency, and changes nothing ---
        state_before = await _must(f"{_BREW_ENV}; {_HOMEBREW_STATE}", "snapshot Homebrew")
        out = await _check()
        listed = _would_uninstall(out)
        assert _MIGRATED in listed, out
        assert _STAYS not in listed
        assert OTEL_FORMULA not in listed
        assert _would_uninstall(out, "Would untap:") == [], out  # every tap is pinned
        assert _would_uninstall(out, "Would uninstall casks:") == [], out
        assert set(listed) <= {_MIGRATED, "oniguruma"}, out  # jq and the dependency only it needed
        assert state_before == await _must(f"{_BREW_ENV}; {_HOMEBREW_STATE}", "snapshot Homebrew"), (
            "the check changed Homebrew"
        )

        # --- 4. Resolve /etc files: exactly what the guide lists, and nothing else ---
        step4 = _runbook_blocks("4. Resolve")[0]
        ok, out, err = await _sh(step4, timeout=300)
        assert ok, out + err
        etc_listed = out.splitlines()
        assert "/etc/nix/nix.custom.conf" in etc_listed, out
        for path in etc_listed:
            await _must(f"sudo -n mv {path} {path}.before-nix-darwin", f"rename {path}")

        # --- 5. Uninstall what the check listed ---
        dry_run = _runbook_line("5. Uninstall", "brew uninstall --dry-run").replace("<names>", " ".join(listed))
        uninstall = _runbook_line("5. Uninstall", "brew uninstall --formula <names>").replace(
            "<names>", " ".join(listed)
        )
        await _must(f"{_BREW_ENV}; {dry_run}", "uninstall dry run")
        await _must(f"{_BREW_ENV}; {uninstall}", "uninstall")
        remaining = await _must(f"{_BREW_ENV}; brew list --formula -1 --full-name", "brew list")
        assert set(remaining.split()) == {_STAYS, OTEL_FORMULA}, remaining

        # --- 6. Check again: nothing is left that the Brewfile does not list ---
        _assert_nothing_listed(await _check())

        # --- no cleanup check for the first switch: otel-cli exists in homebrew/core too, and with Library/Taps
        # moved aside brew knows the tap's formula only by its short name, so the check would list it ---
        policy = f"{flake_dir}/modules/darwin/homebrew.nix"
        await _must(f"sed -i '' 's/cleanup = \"check\";/cleanup = \"none\";/' {policy}", "cleanup none")
        await _must(f"grep -c 'cleanup = \"none\";' {policy}", "cleanup none applied")

        # --- 7. Move Library/Taps aside, as on a Mac whose Homebrew has taps ---
        move_taps = _runbook_line("7. Turn the check off", "mv /opt/homebrew/Library/Taps").split("#")[0].strip()
        await _must(move_taps, "move Library/Taps")

        # --- 9. Switch ---
        switch = _runbook_blocks("9. Switch")[0].splitlines()[0].replace("<host>", _HOSTNAME)
        assert switch.startswith("sudo nix run nix-darwin/master#darwin-rebuild -- switch")
        ok, switch_out = await _in_flake(switch, timeout=1800)
        if not ok:
            raise VMError(f"the switch failed:\n{switch_out}")

        # --- as on a new Mac: nothing listed is installed, uninstalling took back the trust in the tap formula,
        # and no cleanup check runs, so the switch has to trust and install both ---
        survived = await _must(f"{_VM_BREW} list --formula -1 --full-name", "brew list after the first switch")
        assert set(survived.split()) == {_STAYS, OTEL_FORMULA}, survived
        await _must(f"{_BREW_ENV}; brew uninstall --formula {_STAYS} {OTEL_FORMULA}", "uninstall listed formulae")
        emptied = await _must(f"{_VM_BREW} list --formula -1 --full-name", "brew list before the second switch")
        assert emptied.split() == [], emptied
        later = _runbook_inline_command("sudo /run/current-system/sw/bin/darwin-rebuild switch").replace(
            "<host>", _HOSTNAME
        )
        ok, install_out = await _in_flake(later)
        if not ok:
            raise VMError(f"the switch that installs the listed formulae failed:\n{install_out}")
        installed = await _must(f"{_VM_BREW} list --formula -1 --full-name", "brew list after the install")
        assert set(installed.split()) == {_STAYS, OTEL_FORMULA}, installed

        # --- cleanup = "check" again: with nix-homebrew's brew and linked taps the check lists nothing, and
        # the switch every later run does goes through ---
        await _must(f"sed -i '' 's/cleanup = \"none\";/cleanup = \"check\";/' {policy}", "cleanup check")
        _assert_nothing_listed(await _check())
        ok, later_out = await _in_flake(later)
        if not ok:
            raise VMError(f"the switch with cleanup = check failed:\n{later_out}")

        # --- after the switch ---
        ok, _out, err_mkdir = await _exec_with_retry(nix_darwin_vm, ["mkdir", "-p", _VM_BIN_DIR])
        if not ok:
            raise VMError(f"Failed to create {_VM_BIN_DIR}: {err_mkdir.strip()}")
        fish_run = await _exec_with_retry(nix_darwin_vm, _LOGIN_FISH_COMMAND, timeout=60)
        shells_run = await _exec_with_retry(nix_darwin_vm, ["cat", "/etc/shells"])

        jq_path = await _must(f"readlink -f /etc/profiles/per-user/{_VM_USERNAME}/bin/{_MIGRATED}", "resolve jq")
        jq_version = await _must(f"/etc/profiles/per-user/{_VM_USERNAME}/bin/{_MIGRATED} --version", "run jq")
        brew_formulae = await _must(f"{_VM_BREW} list --formula -1 --full-name", "brew list after the switch")
        brew_taps = await _must(f"{_VM_BREW} tap", "brew tap after the switch")
        taps_link = await _must("readlink /opt/homebrew/Library/Taps", "Library/Taps after the switch")
        otel_version = await _must(
            f"{_VM_BREW} list --formula {OTEL_FORMULA} >/dev/null && /opt/homebrew/bin/otel-cli help",
            "run otel-cli",
        )
        moved_aside = await _must("ls -d /opt/homebrew/Library/Taps.before-mac2nix", "moved Library/Taps")

        # --- the check keeps guarding the list: an unlisted formula is listed and stops a switch early ---
        _assert_nothing_listed(await _check())
        await _must(f"{_BREW_ENV}; brew install {_UNLISTED_FORMULA}", "install an unlisted formula", timeout=600)
        out = await _check()
        assert _would_uninstall(out) == [_UNLISTED_FORMULA], out
        generation = await _must("readlink /run/current-system", "current system")
        ok, stopped = await _in_flake(later)
        assert not ok, f"a switch with {_UNLISTED_FORMULA} installed went through:\n{stopped}"
        assert "found Homebrew packages not listed in the Brewfile" in stopped, stopped
        assert _UNLISTED_FORMULA in stopped, stopped
        for activation_step in ("setting up /Applications/Nix Apps", "user defaults...", "Homebrew bundle..."):
            assert activation_step not in stopped, f"the switch got past its checks: {activation_step!r}\n{stopped}"
        assert generation == await _must("readlink /run/current-system", "current system")
        await _must(f"{_BREW_ENV}; brew uninstall --formula {_UNLISTED_FORMULA}", "uninstall the unlisted formula")
        _assert_nothing_listed(await _check())

        # --- scan again: the formula that moved is gone from Homebrew, and the taps have no remote ---
        rescanned = await _retry_transient(validator._scan_vm)
        return (
            rescanned,
            switch_out,
            fish_run,
            shells_run,
            {
                "jq_path": jq_path,
                "jq_version": jq_version,
                "brew_formulae": brew_formulae,
                "brew_taps": brew_taps,
                "taps_link": taps_link,
                "otel_version": otel_version,
                "moved_aside": moved_aside,
            },
        )

    try:
        vm_state, switch_err, fish_run, shells_run, after_switch = asyncio.run(_run())
    finally:
        (tmp_path / "transcript.log").write_text("\n\n".join(transcript))
        print("\n\n".join(transcript))  # noqa: T201 -- shown by `pytest -rP`; the literal output of the run

    # Step 14 regression test: this PR's own UAT already found once, for
    # real, that nix-darwin's native `power.restartAfterPowerFailure`
    # option aborts the ENTIRE `darwin-rebuild switch` on hardware (this
    # same Tart VM) that reports the feature as unsupported -- that's
    # exactly why this task originally downgraded it to a manual-report
    # comment. The switch above already completed successfully (or this
    # test would have raised VMError before reaching this point) -- the
    # self-guarding activation script's own probe-then-skip message must
    # be what actually fired, not a lucky coincidence, since restart-
    # after-power-failure is confirmed unsupported on this VM. Written to
    # a file rather than relying on pytest's own truncated assertion diff
    # for a multi-KB string -- a real prior run's failure message elided
    # the middle of this exact string, which cost real debugging time.
    (tmp_path / "switch_stderr.log").write_text(switch_err)
    assert "mac2nix: restart-after-power-failure not supported on this hardware, skipped" in switch_err, (
        f"full stderr written to {tmp_path / 'switch_stderr.log'}"
    )

    # The migrated tool comes from the Nix profile; a switch installed the other two with Homebrew,
    # one of them from a pinned tap.
    assert after_switch["jq_path"].strip().startswith("/nix/store/"), after_switch["jq_path"]
    assert after_switch["jq_version"].startswith("jq-"), after_switch["jq_version"]
    assert set(after_switch["brew_formulae"].split()) == {_STAYS, OTEL_FORMULA}, after_switch["brew_formulae"]
    assert OTEL_TAP in after_switch["brew_taps"].split(), after_switch["brew_taps"]
    assert after_switch["taps_link"].strip().startswith("/nix/store/"), after_switch["taps_link"]
    assert "otel-cli" in after_switch["otel_version"], after_switch["otel_version"]

    # compute_fidelity() scores PreferencesResult.domains as a single list --
    # unhashable PreferencesDomain items fall back to a whole-list string
    # comparison (see Validator._score_domain()/_compare_values()), which
    # only matches if the target has *exactly* the source's domain set. That
    # holds for a generator meant to reproduce an entire scanned domain, but
    # this curated generator (and this test's fixture) intentionally covers
    # only a narrow subset of com.apple.dock/symbolichotkeys/etc, while the
    # VM's real re-scan naturally also reports dozens of real domains/keys
    # this generator never touched. A low aggregate score here is expected,
    # not evidence of a bug -- verify the *specific* curated values this
    # generator actually claims to set, per Task 5 Step 8's own note to
    # investigate a partial score before assuming the generator is wrong.
    report = compute_fidelity(source_state, vm_state)
    assert "system" in report.domain_scores
    assert "preferences" in report.domain_scores

    # The login shell of the VM user is not fish, so the re-scan says nothing about the generated
    # configuration; the shell is judged by running the system's fish below.
    assert vm_state.shell is not None

    fish_ok, fish_out, fish_err = fish_run
    assert fish_ok, f"fish failed:\nstdout:\n{fish_out}\nstderr:\n{fish_err}"
    fish_lines = fish_out.splitlines()
    for expected in _EXPECTED_FISH_LINES:
        assert expected in fish_lines, f"{expected!r} missing from fish output:\n{fish_out}\nstderr:\n{fish_err}"

    shells_ok, shells_out, _shells_err = shells_run
    assert shells_ok
    assert _VM_FISH in shells_out.splitlines()

    assert vm_state.preferences is not None
    vm_dock = next((d for d in vm_state.preferences.domains if d.domain_name == "com.apple.dock"), None)
    assert vm_dock is not None, "com.apple.dock domain missing from the VM's post-switch re-scan"
    assert vm_dock.keys.get("tilesize") == 48, f"dock tilesize was not applied: {vm_dock.keys.get('tilesize')!r}"

    # Generating again from the scan made after the switch keeps what moved and what is pinned, although
    # the scan no longer lists jq and nix-homebrew's taps have no remote.
    assert vm_state.homebrew is not None
    assert _MIGRATED not in {f.name for f in vm_state.homebrew.formulae}
    regenerated = generate_all(
        source_state.model_copy(update={"homebrew": vm_state.homebrew}), output_dir, _HOSTNAME, {"homebrew"}
    )
    assert regenerated.ran == {"homebrew"}, regenerated.skipped
    assert f"pkgs.{_MIGRATED}" in (output_dir / "hosts" / "darwin" / _HOSTNAME / "packages.nix").read_text()
    assert regenerated.homebrew_taps[OTEL_TAP] == "github:equinix-labs/homebrew-otel-cli"
    assert set(regenerated.homebrew_taps) >= {*_UNUSED_TAPS, OTEL_TAP}, regenerated.homebrew_taps
    meta = json.loads((output_dir / "hosts" / "darwin" / _HOSTNAME / ".mac2nix-meta.json").read_text())
    assert _MIGRATED in meta["homebrew_migrated"]
