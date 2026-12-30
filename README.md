# mac2nix

Generate nix-darwin configurations from macOS system scans.

## Install

```sh
uv sync
```

mac2nix also ships a minimal `flake.nix`, so it can be run via Nix without a
local `uv` install (used internally to re-scan a VM during `mac2nix validate`):

```sh
nix run github:gordon-code/mac2nix -- --help
```

## Usage

```sh
uv run mac2nix --help
```

### Migrating a Mac

Scaffold a reusable, host-less nix-darwin + home-manager + sops-nix framework,
register a machine, scan it, and generate that host's configuration:

```sh
uv run mac2nix init ~/my-nix-config
uv run mac2nix add-host ~/my-nix-config --hostname my-mac --username myuser
uv run mac2nix generate ~/my-nix-config --hostname my-mac
```

`init` runs once per framework (it scaffolds `flake.nix`, shared `modules/`,
and sops-nix wiring with zero hosts registered). `add-host` registers one
machine at a time — including the first — generating that host's own
sops-nix age key behind a mandatory backup-confirmation prompt. `generate`
scans the current machine (or replays a `mac2nix scan` JSON file via
`--scan-file`) and writes that host's curated `preferences.nix` — bundling a
personal desktop wallpaper image under that host's `assets/` directory when
one is set — and, for a fish login shell, `shell.nix` (your `config.fish` and
functions carried over as fish, with anything that looks like a secret replaced
by a comment; review it before committing or pushing it) — updating
`configuration.nix`'s generated-imports section. It's safely re-runnable (a
repeated run with the same scan gives the same files; for Homebrew, see below
for what a later scan keeps) and
supports `--domains` to select which domains to generate. The default is
`preferences,shell,homebrew`; use `--domains shell` for the shell only. A
default run writes `preferences.nix`, `shell.nix`, `homebrew-packages.nix`,
`packages.nix`, `homebrew-migration-report.json` and `.mac2nix-meta.json` in the
host's directory, rewrites the generated parts of its `configuration.nix`, and
also changes `flake.nix` (the `MAC2NIX:TAPS` block, for all hosts) and
`.mac2nix-state.json`. Run `git add` on new files before you build, or Nix
ignores them.

Anything `generate` can't apply automatically shows up as a comment in the
generated file. In `preferences.nix` it is a `# not automated:` comment
prefixed with why: `[sensitive]` (a value
that's deliberately never captured), `[coverage gap]` (no nix-darwin option
exists yet), `[hardware-dependent]` (the target machine's support for the
setting can't be known until activation time), `[unsupported value]` (the
scanned value can't be written to the nix-darwin option), or `[out of scope]` (outside
this generator's current scope). Review these and apply them manually where
needed. Before the first switch with a generated `shell.nix`, follow
[docs/runbooks/shell-verification.md](docs/runbooks/shell-verification.md),
which also explains the comments in that file.

### Homebrew

The `homebrew` domain splits your Homebrew packages between nixpkgs and
Homebrew. Formulae whose nixpkgs package is known to be the same program go
into `packages.nix` (`home.packages`). Some of these can be an older major
version than the one Homebrew gave you, for example `node` or `openjdk`; the
`note` field in the report says so. Everything else stays in
`homebrew-packages.nix`: the other formulae, your casks and your App Store apps.
A cask whose scan showed no checksum gets a comment saying so, and is exempted
from the scaffold's `require_sha` rule. If the scan could not tell, the comment
says that, and the cask is not exempted: without a checksum, a new install
fails. A formula is not moved when a service
of it is registered, when a cask has the same name, when it is pinned, when it
was installed with `--HEAD` or build options (these are kept), when you unlinked
it with `brew unlink` or its link step failed (it stays unlinked), when its
mapping is only a guess, when it needs an unfree licence or is a different
program under the same name, or when you installed more than one version of the
same runtime, even if the other one stays in Homebrew for another reason. The
scan does not see a version that Homebrew only installed as a dependency.
Formulae that Homebrew never links by default (`node@22` or `openjdk`, say) do
move when no other version is installed, and their commands are then on your
`PATH`.

Once a formula has moved to nixpkgs, you will uninstall it from Homebrew, and
your next scan no longer contains it. `generate` therefore records the moved
formulae in `homebrew_migrated` in the host's `.mac2nix-meta.json` and carries
them over in `packages.nix` on later runs, as long as they still qualify (the
report marks them `"moved_earlier": true`). If you no longer want one of them,
delete its name from `homebrew_migrated` before you run `generate` again. A moved
formula that you only unlink in Homebrew (`brew unlink`) also stays in
`packages.nix`, but its Homebrew copy still has to be uninstalled before the
switch. One
that no longer qualifies (a cask of the same name appeared, say) is dropped
from `packages.nix`; `generate` and the report say which, why, and what to do
(add it to `homebrew.brews` in `configuration.nix`, or install it another way).
A scan with no packages at all changes nothing, because a failed dump looks the
same: to drop a tool in that case, edit `packages.nix` and also delete its name
from `homebrew_migrated`. If the scan could not read Homebrew's taps, services or
pins, `generate` skips the homebrew domain and asks you to scan again, so that
no tap is dropped and no formula with a running service is moved by mistake. For a new or renamed
host generated from the scan of a Mac that has already switched, copy
`homebrew_taps` and `homebrew_migrated` from the old host's
`.mac2nix-meta.json` first: that scan holds neither.

`generate` writes `homebrew-migration-report.json` into the host's directory.
It lists every formula with the decision and the reason, and every cask, tap or
App Store app that was left out, with the reason. A package whose name does not
look like a Homebrew name, or that comes from a tap that cannot be pinned, is
left out, and so is an App Store app with an invalid ID. The `exclude_reason`
codes, which the report also gives for formulae that stay in Homebrew:

| Code | Meaning |
| --- | --- |
| `active_launchd_service` | A service of the formula is registered with launchd. |
| `cask_pairing` | A cask with the same name is installed. |
| `pinned` | The formula is pinned in Homebrew. |
| `build_options` | The formula was installed with `--HEAD` or a build option. |
| `unlinked` | Homebrew normally links the formula, but it is not linked now (`link: false`). |
| `unfree` | The nixpkgs package needs an unfree licence. |
| `not_equivalent` | The nixpkgs package of that name is a different program. |
| `third_party_tap` | The formula comes from a third-party tap. |
| `not_in_nixpkgs` | A versioned name (such as `python@3.8`) that nixpkgs has no package for. |
| `identity_guess` | The only match is the same name; it is not known to be the same program. |
| `version_manager` | A version manager (`nvm`, `pyenv`); nixpkgs has no use for it. |
| `no_nixpkgs_equivalent` | No known nixpkgs package. |
| `multiple_versions` | More than one version of the same runtime is installed. |
| `invalid_name` | The name, or a build option, does not look like a Homebrew one. |
| `tap_not_pinnable` | The tap cannot be pinned as a flake input, or is not pinned. |
| `invalid_app_id` | An App Store app with an ID below 1. |

Each tap in the scan becomes a flake input in the `MAC2NIX:TAPS` block of
`flake.nix`. That block is generated from every host's last `generate` run: do
not edit it, and expect it to change for all hosts. `generate` prints each
pinned tap with its source. The switch installs from these repositories as
trusted, so check the list, above all for a scan taken on another machine. A
tap with a custom remote that mac2nix cannot store safely (for example one
with credentials in the URL) is not pinned. A tap with no git remote at all
(the copy that nix-homebrew places on a machine it manages) carries over the
reference an earlier run recorded. Locking the flake fails if a pinned tap no
longer exists or is private. After the first switch, taps are changed in the
flake, not with `brew tap`; the runbook says how.

The scaffold sets `homebrew.onActivation.cleanup = "check"`. A switch does not
uninstall anything: it stops while Homebrew has formulae, casks or taps that
the flake does not list. **The Homebrew copies of the moved formulae that the
check lists must be uninstalled before the first switch**, as must everything
the report lists as left out (or you add it to the flake yourself). A moved
formula that another installed formula needs is not listed and cannot be
uninstalled: leave it. mac2nix never uninstalls anything. A package you install
with `brew install` later makes the next switch stop in the same way. The steps
are in [docs/runbooks/homebrew-switch.md](docs/runbooks/homebrew-switch.md). A
flake created by an older mac2nix has no `TAPS` block, and its
`modules/darwin/homebrew.nix` may still say `cleanup = "zap"`, which would make
a switch uninstall every Homebrew package the flake does not list. `generate`
skips the homebrew domain for a flake without the block and warns on every run
while `zap` is set; the runbook explains how to update it.

## License

MIT
