"""Validator — nix-darwin config validation with fidelity scoring."""

from __future__ import annotations

import logging
import re
import shlex
import tempfile
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from mac2nix.models.system_state import SystemState
from mac2nix.vm._utils import VMError, async_run_command
from mac2nix.vm.manager import TartVMManager

logger = logging.getLogger(__name__)

# Sourcing the Nix profile script is required before any non-interactive SSH
# command can see Nix binaries — a bare command has no guarantee that a login
# shell (and its profile.d sourcing) ran first.
_NIX_PROFILE_SOURCE = ". /nix/var/nix/profiles/default/etc/profile.d/nix-daemon.sh"

_FLAKE_REF_SCHEME = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*):")

# Shared with scripts/prewarm_vm.py so the two Nix-install invocations can't drift apart.
NIX_INSTALLER_URL = "https://install.determinate.systems/nix"

# ---------------------------------------------------------------------------
# Models (co-located per architect decision)
# ---------------------------------------------------------------------------


class Mismatch(BaseModel):
    domain: str
    field: str


class DomainScore(BaseModel):
    domain: str
    score: float
    total_fields: int
    matching_fields: int
    mismatches: list[str]


class FidelityReport(BaseModel):
    overall_score: float
    domain_scores: dict[str, DomainScore]
    mismatches: list[Mismatch]


class ValidationResult(BaseModel):
    success: bool
    fidelity: FidelityReport | None
    build_output: str
    errors: list[str]


# ---------------------------------------------------------------------------
# Fidelity comparison (pure function, no I/O)
# ---------------------------------------------------------------------------

# SystemState fields that are metadata, not scanner domains — skip comparison.
_META_FIELDS = frozenset({"hostname", "scan_timestamp", "macos_version", "architecture"})

# Domain fields on SystemState that hold optional scanner results.
_DOMAIN_FIELDS: list[str] = [f for f in SystemState.model_fields if f not in _META_FIELDS]


def _compare_values(source: Any, target: Any) -> bool:
    """Compare two values order-independently where possible."""
    if isinstance(source, list) and isinstance(target, list):
        # Order-independent set comparison for flat lists of hashable items.
        try:
            return set(source) == set(target)
        except TypeError:
            # Unhashable elements — fall back to sorted repr comparison.
            return sorted(str(x) for x in source) == sorted(str(x) for x in target)
    return source == target


def _score_domain(domain: str, source_obj: BaseModel, target_obj: BaseModel | None) -> DomainScore:
    """Compute a fidelity score for one domain."""
    if target_obj is None:
        return DomainScore(
            domain=domain,
            score=0.0,
            total_fields=sum(1 for f in type(source_obj).model_fields if getattr(source_obj, f) is not None),
            matching_fields=0,
            mismatches=[f"{domain}: entire domain missing in target"],
        )

    total = 0
    matching = 0
    mismatches: list[str] = []

    for field_name in type(source_obj).model_fields:
        src_val = getattr(source_obj, field_name)
        tgt_val = getattr(target_obj, field_name, None)

        if src_val is None:
            # Source has no data for this field — skip (not a mismatch).
            continue

        total += 1

        if isinstance(src_val, BaseModel):
            # Recurse into nested models.
            sub = _score_domain(f"{domain}.{field_name}", src_val, tgt_val if isinstance(tgt_val, BaseModel) else None)
            matching += sub.matching_fields
            total = total - 1 + sub.total_fields  # replace 1 field with sub-field count
            mismatches.extend(sub.mismatches)
        elif _compare_values(src_val, tgt_val):
            matching += 1
        else:
            mismatches.append(f"{domain}.{field_name}")

    score = (matching / total) if total > 0 else 1.0
    return DomainScore(
        domain=domain,
        score=round(score, 4),
        total_fields=total,
        matching_fields=matching,
        mismatches=mismatches,
    )


def compute_fidelity(source: SystemState, target: SystemState) -> FidelityReport:
    """Compare *target* against *source* and return a fidelity report.

    For each non-None domain in *source*, fields are compared field-by-field.
    Lists are compared as sets (order-independent). Nested Pydantic models are
    compared recursively. A domain absent in *target* when present in *source*
    scores 0.0.

    Returns a :class:`FidelityReport` with per-domain scores and an overall
    weighted average.
    """
    domain_scores: dict[str, DomainScore] = {}
    all_mismatches: list[Mismatch] = []

    for field_name in _DOMAIN_FIELDS:
        src_domain = getattr(source, field_name)
        if src_domain is None:
            continue  # Source has no data for this domain — skip.

        tgt_domain = getattr(target, field_name, None)
        ds = _score_domain(field_name, src_domain, tgt_domain)
        domain_scores[field_name] = ds

        for mismatch_desc in ds.mismatches:
            # mismatch_desc is a full dot-path like "domain.field" or "domain.sub.field".
            # Store the full path — nested paths make getattr lookups fragile.
            all_mismatches.append(Mismatch(domain=field_name, field=mismatch_desc))

    # Overall score: weighted by total_fields per domain.
    total_weight = sum(ds.total_fields for ds in domain_scores.values())
    if total_weight > 0:
        overall = sum(ds.score * ds.total_fields for ds in domain_scores.values()) / total_weight
    else:
        overall = 1.0

    return FidelityReport(
        overall_score=round(overall, 4),
        domain_scores=domain_scores,
        mismatches=all_mismatches,
    )


# ---------------------------------------------------------------------------
# Validator
# ---------------------------------------------------------------------------


def _local_checkout(source: str) -> Path | None:
    """The local directory *source* names, or None if it is a flake ref that the VM can fetch itself.

    A flake ref has a scheme (`github:`, `git+https:`); anything else is a path.
    Raises :exc:`VMError` for a path that is not a directory, and for a ref to a
    local file (`path:`, `git+file:`), which the VM would look up on its own disk.
    """
    scheme = _FLAKE_REF_SCHEME.match(source)
    if scheme is None:
        path = Path(source)
        if not path.is_dir():
            msg = f"mac2nix source {source!r} is not a directory (a flake ref needs a scheme, such as github:)"
            raise VMError(msg)
        return path
    if scheme[1].split("+")[-1].lower() in {"path", "file"}:
        msg = f"mac2nix source {source!r} is not reachable from the VM: give the checkout's directory without a scheme"
        raise VMError(msg)
    return None


class Validator:
    """Validates a generated nix-darwin config by deploying it into a Tart VM.

    Steps performed by :meth:`validate`:
    1. Copy the flake directory into the VM via SCP.
    2. Bootstrap Nix + nix-darwin in the VM.
    3. Run ``darwin-rebuild switch --flake .``.
    4. Install mac2nix in the VM, run a scan, SCP the result back.
    5. Compare the VM's :class:`SystemState` against the source using
       :func:`compute_fidelity`.

    :param vm: :class:`TartVMManager` whose clone is running by the time :meth:`validate` is called.
    :param mac2nix_source: What the VM scans with: a flake ref with a scheme, or a local checkout's directory.
    :raises VMError: if *mac2nix_source* is neither a directory nor a ref that the VM can reach.
    """

    # Remote paths inside the VM.
    _REMOTE_FLAKE_DIR = "/tmp/mac2nix-flake"  # noqa: S108
    _REMOTE_SCAN_PATH = "/tmp/mac2nix-state.json"  # noqa: S108
    _REMOTE_SOURCE_DIR = "/tmp/mac2nix-source"  # noqa: S108

    # SECURITY: intentionally unpinned (no ?ref=/?rev=). `nix run` resolves this
    # to whatever upstream/main's HEAD is at call time and executes it inside the
    # Tart VM. This is a known, deliberate gap, not an oversight — it cannot be
    # fixed by hardcoding a commit SHA here: `upstream/main` has no flake.nix at
    # all today (this PR's own root flake.nix is the first commit that will ever
    # add one), so pinning to any commit that exists right now would make
    # `nix run` fail immediately with "not part of a flake". There are also no
    # tags/releases on gordon-code/mac2nix yet to pin to instead.
    #
    # This is NOT fully mitigated. The VM is not network-isolated (see
    # TartVMManager's DNS setup) and, for a real `validate()` call,
    # `_copy_flake_to_vm(flake_path, exclude=_USER_FLAKE_EXCLUDE)` already
    # copies the caller's real flake into the same VM *before* this unpinned
    # source ever runs there — so a compromised upstream `main` would have
    # both read access to that flake and outbound network access to
    # exfiltrate it. "The user owns the upstream repo" only holds for the
    # mac2nix maintainer; for any other user of `mac2nix validate` (this
    # tool is designed to be generic, portable boilerplate, not
    # maintainer-only), the default trusts a third-party repository they do
    # not control. Sandboxing the VM limits the blast radius to that VM's
    # own lifetime — it does not prevent exfiltration during that lifetime.
    # POST-MERGE TODO (decided, not optional — do this immediately after this
    # PR merges, do not wait for a tagged release): pin this default to the
    # merge commit's own SHA, not a future tag. Run:
    #   git log -1 --format=%H origin/main   # (or the actual merge commit)
    # and update the line below to:
    #   _DEFAULT_MAC2NIX_SOURCE = "github:gordon-code/mac2nix?rev=<merge-sha>"
    # This eliminates the floating-`main`-HEAD trust window addressed by the
    # SECURITY comment above without waiting for a formal release tag. The SHA
    # cannot be known while this PR is still open (it is only assigned once
    # the merge commit itself is created), which is why it is not set here.
    # Meanwhile, the only real mitigation is `--mac2nix-source` (a local
    # checkout, or any other flake ref/rev/tag) to opt out of the default.
    _DEFAULT_MAC2NIX_SOURCE = "github:gordon-code/mac2nix"

    # Directories excluded when SCPing a local mac2nix checkout into the VM —
    # dev-machine-only content (VCS history, secrets, scan data, project memory,
    # a local dev venv/cache that can be tens to hundreds of MB) that has no
    # bearing on the package being scanned from inside the VM. Scoped to
    # *this project's own* directory conventions ("data", "hack") -- do not
    # reuse for an arbitrary caller-owned flake (see _USER_FLAKE_EXCLUDE
    # below), since a real nix-darwin flake could legitimately have a
    # top-level directory with either of those names that nix-darwin
    # actually needs to build/switch.
    _LOCAL_SOURCE_EXCLUDE = frozenset({".git", ".env", "data", "hack", ".cache"})

    # Directories excluded when SCPing the *caller's* flake into the VM for
    # `validate()` -- deliberately narrower than _LOCAL_SOURCE_EXCLUDE above.
    # Only VCS history and secrets are universally unsafe/unneeded regardless
    # of what any given nix-darwin flake is structured like; "data"/"hack"
    # are this project's own conventions, not a general flake convention, so
    # excluding them here could silently drop content nix-darwin actually
    # needs from someone else's real flake.
    _USER_FLAKE_EXCLUDE = frozenset({".git", ".env"})

    def __init__(self, vm: TartVMManager, mac2nix_source: str = _DEFAULT_MAC2NIX_SOURCE) -> None:
        self._vm = vm
        self._mac2nix_source = mac2nix_source
        self._local_source = _local_checkout(mac2nix_source)

    async def validate(self, flake_path: Path, source_state: SystemState) -> ValidationResult:
        """Run the full validation pipeline.

        Returns a :class:`ValidationResult` with fidelity scores if successful,
        or error details if any step fails.
        """
        errors: list[str] = []
        build_output = ""

        try:
            # Exclude VCS history/secrets -- the caller's real flake directory
            # can contain .git (full history, sometimes with secrets
            # committed before later encryption) and .env, neither of which
            # nix-darwin needs to build/switch. Without this, a compromised
            # unpinned _scan_vm() re-scan (see the SECURITY comment on
            # _DEFAULT_MAC2NIX_SOURCE below) would have both read access to
            # this content inside the VM and outbound network access (see
            # TartVMManager's DNS setup) to exfiltrate it. Uses the narrower
            # _USER_FLAKE_EXCLUDE, not _LOCAL_SOURCE_EXCLUDE -- this is an
            # arbitrary caller-owned flake, not mac2nix's own dev tree, so
            # only universally-unsafe names are excluded here.
            await self._copy_flake_to_vm(flake_path, exclude=self._USER_FLAKE_EXCLUDE)
        except VMError as exc:
            errors.append(f"copy_flake failed: {exc}")
            return ValidationResult(success=False, fidelity=None, build_output="", errors=errors)

        try:
            await self._bootstrap_nix_darwin()
        except VMError as exc:
            errors.append(f"bootstrap_nix_darwin failed: {exc}")
            return ValidationResult(success=False, fidelity=None, build_output="", errors=errors)

        try:
            build_output = await self._rebuild_switch()
        except VMError as exc:
            errors.append(f"darwin-rebuild switch failed: {exc}")
            return ValidationResult(success=False, fidelity=None, build_output=build_output, errors=errors)

        try:
            vm_state = await self._scan_vm()
        except VMError as exc:
            errors.append(f"vm scan failed: {exc}")
            return ValidationResult(success=False, fidelity=None, build_output=build_output, errors=errors)

        report = compute_fidelity(source_state, vm_state)
        return ValidationResult(
            success=True,
            fidelity=report,
            build_output=build_output,
            errors=[],
        )

    async def _copy_flake_to_vm(
        self,
        local_path: Path,
        remote_dir: str | None = None,
        exclude: frozenset[str] = frozenset(),
        what: str = "flake",
    ) -> None:
        """SCP *local_path* into the VM at *remote_dir* (default :attr:`_REMOTE_FLAKE_DIR`).

        When *exclude* is non-empty, only *local_path*'s top-level entries not
        named in *exclude* are copied — used by :meth:`_scan_vm`'s local-source
        override to scope the copy to package content, never dev-machine-only
        directories.

        Uses sshpass + scp with argument lists (no shell=True).
        Raises :exc:`VMError` if scp fails or the VM has no IP.
        """
        remote_dir = remote_dir or self._REMOTE_FLAKE_DIR
        # Absolute, or scp would read a file named "-oProxyCommand=..." in "." as an option.
        local_path = local_path.resolve()
        ip = await self._vm.get_ip()
        if not ip:
            raise VMError(f"Cannot copy {what} — VM has no IP address")

        # Ensure remote destination exists.
        ok, _out, err = await self._vm.exec_command(["mkdir", "-p", remote_dir])
        if not ok:
            raise VMError(f"mkdir {remote_dir!r} failed: {err.strip()}")

        if exclude:
            sources = [str(p) for p in sorted(local_path.iterdir()) if p.name not in exclude]
        else:
            sources = [str(local_path) + "/."]

        # scp -r <local> user@ip:<remote>  — uses sshpass -e for password auth.
        # Password passed via SSHPASS env var to avoid exposure in ps aux.
        # PreferredAuthentications/PubkeyAuthentication: see async_ssh_exec()'s
        # own comment in _utils.py — same "Too many authentication failures"
        # footgun applies here since scp shares ssh's auth negotiation.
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
            "-r",
            *sources,
            f"{self._vm.vm_user}@{ip}:{remote_dir}",
        ]

        returncode, _stdout, stderr = await async_run_command(
            scp_cmd, timeout=120, env={"SSHPASS": self._vm.vm_password}
        )
        if returncode != 0:
            raise VMError(f"scp {what} to VM failed (exit {returncode}): {stderr.strip()}")

        logger.debug("%s copied to VM at %s", what, remote_dir)

    async def _bootstrap_nix_darwin(self) -> None:
        """Install Nix inside the VM, skipping the install if Nix is already present.

        The idempotency check sources the Nix profile script first, matching
        :meth:`_rebuild_switch`/:meth:`_scan_vm`'s own pattern — a bare
        ``which nix`` over a non-interactive SSH session has no guarantee that
        profile.d was sourced, and would report "not found" even against a
        pre-warmed, Nix-already-installed image (see ``scripts/prewarm_vm.py``).

        Raises :exc:`VMError` if any bootstrap step fails.
        """
        check_cmd = f"{_NIX_PROFILE_SOURCE} && which nix"
        already_installed, _out, _err = await self._vm.exec_command(["bash", "-c", check_cmd])
        if already_installed:
            logger.debug("Nix already present in VM — skipping install")
            return

        logger.debug("Bootstrapping Nix in VM")

        installer_path = "/tmp/nix-installer.sh"  # noqa: S108

        # Step 1: Download the Determinate Systems nix installer to a file.
        # Two things collide here, verified empirically against a real VM:
        # (1) curl on this VM's own build rejects the combined "--proto=https"
        # form outright ("option --proto=https: is unknown"); (2) the
        # separate-argv form ["--proto", "=https"] hits the VM's remote login
        # shell (zsh), which treats a bare leading-"=" word as its own
        # command-path-expansion syntax and fails with "https not found"
        # before curl ever runs. Wrapping in `bash -c` with `=https`
        # single-quoted sidesteps both: bash has no equals-expansion, and
        # curl accepts the quoted, space-separated two-word form.
        download_cmd = f"curl --proto '=https' --tlsv1.2 -sSf -L {NIX_INSTALLER_URL} -o {installer_path}"
        ok, _out, err = await self._vm.exec_command(["bash", "-c", download_cmd], timeout=60)
        if not ok:
            raise VMError(f"Failed to download Nix installer: {err.strip()}")

        # Step 2: Make it executable.
        ok, _out, err = await self._vm.exec_command(["chmod", "+x", installer_path])
        if not ok:
            raise VMError(f"chmod +x nix-installer.sh failed: {err.strip()}")

        # Step 3: Run the installer.
        ok, _out, err = await self._vm.exec_command(
            [installer_path, "install", "--no-confirm"],
            timeout=300,
        )
        if not ok:
            raise VMError(f"Nix installation failed: {err.strip()}")

        # Source nix profile so subsequent commands can find nix binaries.
        # Note: nix-darwin is applied via _rebuild_switch(), not here.
        # The bootstrap only installs Nix itself.
        logger.debug("Nix installed successfully")

    async def _rebuild_switch(self) -> str:
        """Bootstrap nix-darwin and apply the flake configuration.

        On a fresh VM (no nix-darwin yet), uses ``nix run nix-darwin -- switch``
        to install nix-darwin and apply the flake in a single step. On subsequent
        calls, ``darwin-rebuild switch`` would suffice, but the ``nix run``
        approach works in both cases.

        Returns the combined stdout+stderr output.
        Raises :exc:`VMError` if the rebuild fails.
        """
        logger.debug("Running nix-darwin switch")
        cmd = f"cd {self._REMOTE_FLAKE_DIR} && {_NIX_PROFILE_SOURCE} && nix run nix-darwin -- switch --flake ."
        ok, out, err = await self._vm.exec_command(["bash", "-c", cmd], timeout=600)
        combined = (out + "\n" + err).strip()
        if not ok:
            raise VMError(f"darwin-rebuild switch failed: {err.strip()}")

        logger.debug("darwin-rebuild switch succeeded")
        return combined

    async def _scan_vm(self) -> SystemState:
        """Run mac2nix inside the VM via nix run, SCP the result back, parse it.

        A flake ref in :attr:`_mac2nix_source` (the default is one) is run as
        it is. A local checkout is SCPed into the VM (scoped via
        :attr:`_LOCAL_SOURCE_EXCLUDE`) and run from there instead.

        Raises :exc:`VMError` if any step fails or the result cannot be parsed.
        """
        logger.debug("Running mac2nix scan in VM via nix run")

        run_target = self._mac2nix_source
        if self._mac2nix_source == self._DEFAULT_MAC2NIX_SOURCE:
            # WARNING (not debug): this is a real supply-chain disclosure the
            # caller should see by default, not only under verbose logging --
            # see the SECURITY comment on _DEFAULT_MAC2NIX_SOURCE.
            logger.warning(
                "Using unpinned default mac2nix source %r — resolves to "
                "upstream main's current HEAD at nix-run time and has already "
                "received the caller's flake contents in this same VM; "
                "override with --mac2nix-source to pin a specific rev/tag "
                "once one exists",
                run_target,
            )
        elif self._local_source is not None:
            await self._copy_flake_to_vm(
                self._local_source,
                remote_dir=self._REMOTE_SOURCE_DIR,
                exclude=self._LOCAL_SOURCE_EXCLUDE,
                what="mac2nix source",
            )
            run_target = self._REMOTE_SOURCE_DIR

        # Quoted: a ref can hold `?` and `&`.
        nix_run = f"nix run {shlex.quote(run_target)} -- scan -o {self._REMOTE_SCAN_PATH}"
        nix_run_cmd = f"{_NIX_PROFILE_SOURCE} && {nix_run}"
        ok, _out, err = await self._vm.exec_command(["bash", "-c", nix_run_cmd], timeout=300)
        if not ok:
            raise VMError(f"mac2nix scan failed: {err.strip()}")

        # SCP the result back to a local temp file.
        ip = await self._vm.get_ip()
        if not ip:
            raise VMError("Cannot SCP scan result — VM has no IP")

        local_path: Path | None = None
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
            local_path = Path(tmp.name)

        try:
            # PreferredAuthentications/PubkeyAuthentication: see
            # async_ssh_exec()'s comment in _utils.py.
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
                f"{self._vm.vm_user}@{ip}:{self._REMOTE_SCAN_PATH}",
                str(local_path),
            ]

            returncode, _stdout, stderr = await async_run_command(
                scp_cmd, timeout=60, env={"SSHPASS": self._vm.vm_password}
            )
            if returncode != 0:
                raise VMError(f"scp scan result from VM failed (exit {returncode}): {stderr.strip()}")

            try:
                return SystemState.from_json(local_path)
            except Exception as exc:
                raise VMError(f"Failed to parse VM scan result: {exc}") from exc
        finally:
            if local_path is not None:
                local_path.unlink(missing_ok=True)
