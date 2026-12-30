"""Scaffold generation — init_framework() (host-less framework) and add_host() (per-host registration)."""

from __future__ import annotations

import importlib.resources
import json
import logging
import os
import re
import shutil
import stat
import subprocess
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

import yaml

from mac2nix.generators import Mac2NixError
from mac2nix.generators._flake_blocks import META_FILENAME as _META_FILENAME
from mac2nix.generators._flake_blocks import (
    STATE_FILENAME,
    flake_hosts_block,
    inner_span,
    is_host_listed,
    refuse_symlinks,
    splice_block,
    write_atomic,
)
from mac2nix.generators._nix_render import nix_string

logger = logging.getLogger(__name__)

_HOSTS_BEGIN = "# MAC2NIX:HOSTS:BEGIN"
_HOSTS_END = "# MAC2NIX:HOSTS:END"


def has_hosts_sentinels(flake_content: str) -> bool:
    """Return whether *flake_content* contains both MAC2NIX:HOSTS sentinel markers.

    Public accessor so callers outside this module (the CLI) can check
    whether a `flake.nix` looks like a mac2nix-scaffolded framework without
    importing this module's private `_HOSTS_BEGIN`/`_HOSTS_END` sentinel
    constants directly -- mirrors `age_key_path()`'s "public wrapper" pattern.
    """
    return _HOSTS_BEGIN in flake_content and _HOSTS_END in flake_content


_META_KEYS = ("hostname", "username", "system", "age_public_key")

# The files add_host() rewrites for all hosts.
_SHARED_FILES = ("flake.nix", ".sops.yaml", STATE_FILENAME)

_TEMPLATES_ROOT = ("templates", "scaffold")


class ScaffoldError(Mac2NixError):
    """Raised for scaffold-generation failures — init_framework(), add_host()."""


def init_framework(output_dir: Path) -> None:
    """Scaffold a host-less nix-darwin + home-manager + sops-nix framework at *output_dir*.

    Copies the static framework templates byte-for-byte — no hostname,
    username, or system is bound yet; registering a host is `add_host()`'s job.

    `templates/scaffold/hosts/` and `templates/scaffold/users/` hold
    `add_host()`'s own per-host/per-user templates (with unsubstituted
    `__HOSTNAME__`/`__USERNAME__` placeholders) — they share the same
    template root as the framework-level files but must never be copied by
    `init`, which is host-less by design.

    Raises :exc:`ScaffoldError` if *output_dir* already exists and is non-empty.
    """
    if output_dir.exists() and any(output_dir.iterdir()):
        msg = f"{output_dir} already exists and is not empty — init never overwrites an existing repo"
        raise ScaffoldError(msg)

    output_dir.mkdir(parents=True, exist_ok=True)

    scaffold_root = importlib.resources.files("mac2nix").joinpath("templates", "scaffold")
    with importlib.resources.as_file(scaffold_root) as real_scaffold_root:
        shutil.copytree(
            real_scaffold_root,
            output_dir,
            dirs_exist_ok=True,
            ignore=shutil.ignore_patterns("hosts", "users"),
        )

    gitignore_path = output_dir / "gitignore"
    if gitignore_path.is_file():
        gitignore_path.rename(output_dir / ".gitignore")


# ---------------------------------------------------------------------------
# add_host() and its Step 4-6 helpers
# ---------------------------------------------------------------------------


def _read_template(*parts: str) -> str:
    return importlib.resources.files("mac2nix").joinpath(*_TEMPLATES_ROOT, *parts).read_text()


def _render_placeholders(text: str, hostname: str, username: str) -> str:
    return text.replace("__HOSTNAME__", hostname).replace("__USERNAME__", username)


def _age_key_path(username: str, key_dir: Path | None = None) -> Path:
    return (key_dir or Path(f"/Users/{username}") / ".config" / "sops" / "age") / "keys.txt"


def age_key_path(username: str) -> Path:
    """Public accessor for *username*'s real sops-nix age key path.

    Exists so callers outside this module (the CLI, `mac2nix.onepassword`)
    share this exact construction instead of independently duplicating the
    `/Users/<username>/.config/sops/age/keys.txt` literal and risking the
    two silently drifting apart.
    """
    return _age_key_path(username)


def _write_new_file(path: Path, text: str, created: list[Path]) -> None:
    """Write *text* to *path* and record it in *created*; raises FileExistsError if *path* already exists."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x") as handle:
        created.append(path)
        handle.write(text)


def generate_age_key(username: str, *, key_dir: Path | None = None) -> str:
    """Generate a new sops-nix age key for *username* and return its public fingerprint.

    `key_dir` is a keyword-only test seam — real callers always leave it
    `None`, which resolves the key's parent directory from `username` itself
    (never `Path.home()`), matching the path `lib/helpers.nix` interpolates
    for `sops.age.keyFile`.

    Raises :exc:`ScaffoldError` if `age-keygen` or `sops` is unavailable (without
    sops, add_host() would fail only after the key was backed up), or if a key
    already exists at the target path — an existing key is never regenerated
    or overwritten, since doing so orphans every secret already encrypted to it.
    """
    for tool, package in (("age-keygen", "age"), ("sops", "sops")):
        if shutil.which(tool) is None:
            msg = f"{tool} is not available — install {package} (e.g. `nix shell nixpkgs#{package}`) to use add-host"
            raise ScaffoldError(msg)

    key_path = _age_key_path(username, key_dir)

    if key_path.exists():
        msg = (
            f"age key already exists at {key_path} — add-host will not regenerate or overwrite it, "
            "since doing so orphans every secret already encrypted to the old key"
        )
        raise ScaffoldError(msg)

    key_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.parent.chmod(0o700)
    actual_dir_mode = stat.S_IMODE(key_path.parent.stat().st_mode)
    if actual_dir_mode != 0o700:
        raise ScaffoldError(f"failed to set age key directory permissions to 0700 (got {oct(actual_dir_mode)})")

    # The key reaches key_path only when it is complete, so a failed or interrupted age-keygen leaves none.
    with tempfile.TemporaryDirectory(dir=key_path.parent, prefix=".mac2nix-") as tmp:
        new_key = Path(tmp) / key_path.name
        result = subprocess.run(  # noqa: S603
            ["age-keygen", "-o", str(new_key)],  # noqa: S607
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode != 0:
            raise ScaffoldError(f"age-keygen failed: {result.stderr.strip()}")

        new_key.chmod(0o600)
        actual_mode = stat.S_IMODE(new_key.stat().st_mode)
        if actual_mode != 0o600:
            raise ScaffoldError(f"failed to set age key file permissions to 0600 (got {oct(actual_mode)})")
        fingerprint = _parse_age_public_key(new_key)
        os.link(new_key, key_path)  # unlike a rename, fails if a key has appeared there meanwhile
    return fingerprint


def _parse_age_public_key(key_path: Path) -> str:
    for line in key_path.read_text().splitlines():
        if line.startswith("# public key:"):
            return line.removeprefix("# public key:").strip()
    raise ScaffoldError(f"could not find a '# public key:' comment line in {key_path}")


def _load_all_host_metadata(output_dir: Path) -> list[dict[str, Any]]:
    """Read every host's sidecar.

    Raises ScaffoldError for an unusable one, and for a host that flake.nix lists and that
    has a directory but no sidecar: regenerating without it would drop the host.
    """
    flake_content = (output_dir / "flake.nix").read_text()
    try:
        hosts_block = flake_hosts_block(flake_content)
    except ValueError as exc:
        raise ScaffoldError(str(exc)) from exc
    for host_dir in sorted((output_dir / "hosts" / "darwin").glob("*/")):
        if is_host_listed(hosts_block, host_dir.name) and not (host_dir / _META_FILENAME).exists():
            msg = (
                f"host {host_dir.name!r} is registered in flake.nix, but {host_dir / _META_FILENAME} is missing — "
                "restore it (from git, say), or delete the host's directory if the host is gone"
            )
            raise ScaffoldError(msg)

    meta_paths = sorted((output_dir / "hosts" / "darwin").glob(f"*/{_META_FILENAME}"))
    metas = []
    for path in meta_paths:
        try:
            meta = json.loads(path.read_text())
        except ValueError as exc:
            raise ScaffoldError(f"cannot read {path}: {exc}") from exc
        if not isinstance(meta, dict) or not all(isinstance(meta.get(key), str) for key in _META_KEYS):
            raise ScaffoldError(f"{path} must be an object with the strings {', '.join(_META_KEYS)}")
        metas.append(meta)
    return metas


def _regenerate_flake_hosts_block(output_dir: Path, metas: list[dict[str, Any]]) -> None:
    """Wholesale-regenerate flake.nix's sentinel-bounded darwinConfigurations block.

    Rebuilds from *metas* (every `.mac2nix-meta.json` sidecar currently on
    disk, sorted — see `_load_all_host_metadata()`), never by patching the
    file in place — correct regardless of call order or prior state.
    """
    host_lines = [
        f"    {nix_string(m['hostname'])} = mkDarwinSystem {{ hostname = {nix_string(m['hostname'])}; "
        f"system = {nix_string(m['system'])}; users = [ {nix_string(m['username'])} ]; "
        f"primaryUser = {nix_string(m['username'])}; }};"
        for m in metas
    ]
    new_inner = "".join(f"{line}\n" for line in host_lines) + "        "

    try:
        splice_block(output_dir, "HOSTS", new_inner, written_by="add-host")
    except ValueError as exc:
        raise ScaffoldError(str(exc)) from exc


def _regenerate_sops_yaml(output_dir: Path, metas: list[dict[str, Any]]) -> None:
    """Fully rewrite .sops.yaml from *metas* (every host's `.mac2nix-meta.json` sidecar), then verify it.

    Writes first, then reads the result back and verifies it structurally —
    a real, load-bearing check, not just a test hook: raises `ScaffoldError`
    (aborting the whole `add_host()` call, which triggers rollback) if two
    hosts share an age key, or if any rule's `path_regex`/`key_groups` don't
    scope correctly to their own host.
    """
    creation_rules = [
        {
            "path_regex": f"secrets/{re.escape(m['hostname'])}\\.yaml$",
            "key_groups": [{"age": [m["age_public_key"]]}],
        }
        for m in metas
    ]

    sops_path = output_dir / ".sops.yaml"
    try:
        write_atomic(sops_path, yaml.safe_dump({"creation_rules": creation_rules}, sort_keys=False))
    except ValueError as exc:
        raise ScaffoldError(str(exc)) from exc

    _verify_sops_yaml(sops_path, metas)


def _verify_sops_yaml(sops_path: Path, metas: list[dict[str, Any]]) -> None:
    try:
        parsed = yaml.safe_load(sops_path.read_text())
    except yaml.YAMLError as exc:
        raise ScaffoldError(f"regenerated .sops.yaml is not valid YAML: {exc}") from exc

    rules = parsed.get("creation_rules", []) if parsed else []
    if len(rules) != len(metas):
        msg = f".sops.yaml verification failed: expected {len(metas)} creation_rules, found {len(rules)}"
        raise ScaffoldError(msg)

    fingerprints = [m["age_public_key"] for m in metas]
    if len(set(fingerprints)) != len(fingerprints):
        msg = "two or more hosts share the same age public key — aborting .sops.yaml regeneration"
        raise ScaffoldError(msg)

    by_hostname = {m["hostname"]: m for m in metas}
    for rule in rules:
        key_groups = rule.get("key_groups", [])
        if len(key_groups) != 1 or set(key_groups[0].keys()) != {"age"} or len(key_groups[0]["age"]) != 1:
            raise ScaffoldError(f".sops.yaml verification failed: malformed key_groups shape in rule {rule!r}")
        fingerprint = key_groups[0]["age"][0]

        path_regex = rule.get("path_regex", "")
        matched_hosts = [m["hostname"] for m in metas if re.search(path_regex, f"secrets/{m['hostname']}.yaml")]
        if len(matched_hosts) != 1:
            msg = (
                f".sops.yaml verification failed: path_regex {path_regex!r} matches "
                f"{matched_hosts}, expected exactly one host"
            )
            raise ScaffoldError(msg)

        expected_fingerprint = by_hostname[matched_hosts[0]]["age_public_key"]
        if fingerprint != expected_fingerprint:
            msg = f".sops.yaml verification failed: rule for {matched_hosts[0]!r} has a mismatched fingerprint"
            raise ScaffoldError(msg)


def _run_sops(cmd: list[str], cwd: Path, env: dict[str, str], step: str) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, check=False)  # noqa: S603
    if result.returncode != 0:
        raise ScaffoldError(f"sops {step} failed: {result.stderr.strip()}")
    return result


def _create_host_secrets_file(output_dir: Path, hostname: str, age_key_path: Path, created: list[Path]) -> None:
    """Create+smoke-test `secrets/{hostname}.yaml`, then overwrite it with an empty document.

    Uses SOPS_AGE_KEY_FILE (never argv) to scope the sops subprocess to this
    host's own key, exercising the `path_regex` entry `_regenerate_sops_yaml()`
    just wrote. The file is recorded in *created*; an existing one is never
    overwritten (FileExistsError).
    """
    secrets_path = output_dir / "secrets" / f"{hostname}.yaml"
    try:
        refuse_symlinks(output_dir / "secrets", secrets_path)
    except ValueError as exc:
        raise ScaffoldError(str(exc)) from exc
    env = {**os.environ, "SOPS_AGE_KEY_FILE": str(age_key_path)}

    _write_new_file(secrets_path, yaml.safe_dump({"_mac2nix_smoke_test": "placeholder"}), created)
    _run_sops(["sops", "--encrypt", "--in-place", str(secrets_path)], output_dir, env, "smoke-test encrypt")

    decrypted = _run_sops(["sops", "--decrypt", str(secrets_path)], output_dir, env, "smoke-test decrypt")
    if "_mac2nix_smoke_test" not in decrypted.stdout:
        msg = f"sops decrypt round-trip for {secrets_path} did not return the expected smoke-test key"
        raise ScaffoldError(msg)

    try:
        write_atomic(secrets_path, yaml.safe_dump({}))
    except ValueError as exc:
        raise ScaffoldError(str(exc)) from exc
    _run_sops(["sops", "--encrypt", "--in-place", str(secrets_path)], output_dir, env, "final empty-document encrypt")


def _is_own_key(key_path: Path, fingerprint: str) -> bool:
    """Whether the key at *key_path* is the one this call generated; if not, it is not ours to delete."""
    try:
        return _parse_age_public_key(key_path) == fingerprint
    except (OSError, ValueError, ScaffoldError):
        return False


def _roll_back(created: list[Path], shared_before: dict[Path, str | None]) -> None:
    """Undo a failed `add_host()` call: remove what it *created*, then restore the shared files it rewrites.

    *created* holds only paths the call itself brought into existence, in order. A
    directory is removed only when empty, so anything else placed in it survives.
    *shared_before* maps each shared file to its earlier text (None: it did not
    exist). A failure here is logged, never raised, so that the original exception
    is what propagates.
    """
    for path in reversed(created):
        try:
            if path.is_dir():
                path.rmdir()
            else:
                path.unlink(missing_ok=True)
        except OSError as exc:
            logger.warning("Cleanup after failed add-host could not remove %s: %s", path, exc)

    for path, before in shared_before.items():
        try:
            if before is None:
                path.unlink(missing_ok=True)
            elif path.read_text() != before:
                write_atomic(path, before)
        except Exception as exc:
            logger.warning(
                "Cleanup after failed add-host could not restore %s (%s) — "
                "it may still reference the removed host and requires manual inspection.",
                path,
                exc,
            )


def _check_framework(output_dir: Path) -> None:
    """Raise ScaffoldError unless *output_dir* is a scaffolded framework that can take another host.

    The markers and the other hosts' metadata are needed only after the backup
    prompt; a failure then would delete the key that was just backed up.
    """
    flake_path = output_dir / "flake.nix"
    flake_content = flake_path.read_text() if flake_path.is_file() else ""
    if not has_hosts_sentinels(flake_content):
        msg = f"{output_dir} is not a mac2nix-scaffolded framework — run `mac2nix init` first"
        raise ScaffoldError(msg)
    try:
        inner_span(flake_content, "HOSTS")
        refuse_symlinks(
            *(output_dir / name for name in _SHARED_FILES),
            output_dir / "hosts",
            output_dir / "hosts" / "darwin",
            output_dir / "users",
            output_dir / "secrets",
        )
    except ValueError as exc:
        raise ScaffoldError(str(exc)) from exc
    _load_all_host_metadata(output_dir)


def add_host(
    output_dir: Path,
    hostname: str,
    username: str,
    system: str = "aarch64-darwin",
    *,
    confirm_backup: Callable[[str], bool],
) -> str:
    """Register a host with the framework at *output_dir*.

    Generates this host's own sops-nix age key, writes its per-host
    configuration/user files, and wholesale-regenerates flake.nix's host
    block and .sops.yaml from every registered host's metadata.

    `confirm_backup` is invoked once the new age key exists, receiving its
    public fingerprint; returning `False` aborts before flake/sops
    regeneration ever runs.

    Trust boundary: *hostname*/*username* are used directly in path
    construction (`output_dir / "hosts" / "darwin" / hostname`) and are
    **not** validated against a character allowlist here — that check is the
    CLI layer's job (`^[a-z][a-z0-9-]*$`/`^[a-z_][a-z0-9_-]*$`), applied
    before this function is ever called. A hostname like `"../../evil"`
    passed directly to this function would escape `output_dir`. `nix_string()`
    escaping in `_regenerate_flake_hosts_block()` is a separate, independent
    layer guarding against Nix-syntax corruption — it does not substitute for
    the CLI's own path-traversal check.

    Returns the new host's age key public fingerprint.
    Raises :exc:`ScaffoldError` if *hostname* is registered or already has a
    `secrets/<hostname>.yaml`, before anything is written. On any later failure,
    only what this specific call created is removed, and flake.nix, .sops.yaml and
    the state file get their earlier content back.

    Not safe for concurrent invocations against the same *output_dir* —
    its read-glob-write cycle on flake.nix/.sops.yaml assumes single-operator,
    sequential use, matching this tool's actual CLI-driven usage pattern.
    """
    # Resolve to absolute up front: _create_host_secrets_file() runs sops
    # with cwd=output_dir *and* a secrets-file argument derived from
    # output_dir — if output_dir were relative, sops would resolve that
    # argument a second time against its own (already output_dir-rooted)
    # cwd, doubling the path and failing with "non-existent file". Verified
    # empirically: `mac2nix add-host some/relative/path ...` hit exactly
    # this before this fix.
    output_dir = output_dir.resolve()

    _check_framework(output_dir)

    host_dir = output_dir / "hosts" / "darwin" / hostname
    if (host_dir / _META_FILENAME).exists():
        raise ScaffoldError(f"host {hostname!r} is already registered")
    if os.path.lexists(host_dir):
        msg = f"{host_dir} exists, but {hostname!r} is not registered — move it out of the way, then run add-host again"
        raise ScaffoldError(msg)
    secrets_path = output_dir / "secrets" / f"{hostname}.yaml"
    if os.path.lexists(secrets_path):
        msg = (
            f"{secrets_path} already exists — add-host will not overwrite it, and the new host's key could not "
            "decrypt it. Move it out of the way, then run add-host again"
        )
        raise ScaffoldError(msg)

    user_file = output_dir / "users" / f"{username}.nix"
    created: list[Path] = []
    shared_before: dict[Path, str | None] = {}
    key_path = _age_key_path(username)
    fingerprint: str | None = None

    try:
        host_dir.mkdir(parents=True)
        created.append(host_dir)
        config = _render_placeholders(_read_template("hosts", "darwin", "configuration.nix"), hostname, username)
        _write_new_file(host_dir / "configuration.nix", config, created)

        if not user_file.exists():
            user_config = _render_placeholders(_read_template("users", "user.nix"), hostname, username)
            _write_new_file(user_file, user_config, created)

        if key_path.resolve().is_relative_to(output_dir.resolve()):
            msg = f"refusing to generate an age key inside {output_dir} — keys must live outside the framework repo"
            raise ScaffoldError(msg)

        fingerprint = generate_age_key(username)

        if not confirm_backup(fingerprint):
            msg = "age key backup not confirmed — aborting before flake/sops regeneration"
            raise ScaffoldError(msg)

        meta = {"hostname": hostname, "username": username, "system": system, "age_public_key": fingerprint}
        _write_new_file(host_dir / _META_FILENAME, json.dumps(meta, indent=2), created)

        for name in _SHARED_FILES:
            path = output_dir / name
            shared_before[path] = path.read_text() if path.exists() else None
        metas = _load_all_host_metadata(output_dir)
        _regenerate_flake_hosts_block(output_dir, metas)
        _regenerate_sops_yaml(output_dir, metas)
        _create_host_secrets_file(output_dir, hostname, key_path, created)
    except BaseException:  # Ctrl-C too, or the next run would find a half-registered host
        if fingerprint is not None and _is_own_key(key_path, fingerprint):
            created.append(key_path)
        _roll_back(created, shared_before)
        raise

    return fingerprint
