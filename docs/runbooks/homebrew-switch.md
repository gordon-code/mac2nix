# Switching a Mac's Homebrew packages to the flake

For someone who ran `mac2nix generate` (with the `homebrew` domain) and is about to run the first
switch on the target Mac. Run the steps in order and stop at the first failure. Run them in the flake
directory you passed to `generate`, and replace `<host>` with the hostname you registered. The commands
work in fish and in bash. If you also generated `shell.nix`, do gates 1 to 4 of
[shell-verification.md](shell-verification.md) first.

1. Build.
2. Save the package lists.
3. Check.
4. Resolve `/etc` files.
5. Uninstall.
6. Check again.
7. Set `cleanup = "none"` and move `Library/Taps`.
8. Move the fish config, if there is one.
9. Switch.

Nothing is uninstalled for you; you do that in step 5.

A Mac without Homebrew has nothing to uninstall: do steps 1, 4, 8 and 9. nix-homebrew installs Homebrew
during the switch.

If Homebrew is installed but you did not generate the `homebrew` domain, generate it first: the check
lists every formula and cask on this Mac, and the generated files are what let the migrated tools
arrive with the switch.

## 1. Build

Nix ignores files that git does not know, and `users/<user>.nix` imports `packages.nix` only if Nix can
see it. Without it the build and the check still pass, you uninstall the formulae, and the switch does
not bring the tools. So add the generated files first:

```sh
git add flake.nix .mac2nix-state.json hosts/darwin/<host>
```

Before you build, read the `MAC2NIX:TAPS` block in `flake.nix`. Every repository in it is one whose
formulae and casks the switch installs as trusted. Check each URL, above all when the scan came from
another machine.

Then build as in gate 2 of [shell-verification.md](shell-verification.md). The build fetches every tap
that `generate` pinned, used or not, and writes `flake.lock`: run `git add flake.lock` and commit it.
All hosts in one flake share one `flake.lock`, so one deleted or private tap stops the build for every
host.

- The error names the tap input. A "not found" or HTTP 404 message means the repository is gone or
  private.
- A private GitHub tap needs `access-tokens = github.com=<token>` in `~/.config/nix/nix.conf`, not in
  a file inside the flake directory. Run this build as yourself before any `sudo` command: root cannot
  read your `nix.conf`, but it reuses what you fetched.
- An error about a missing attribute `tap_...` means `flake.nix` lacks an input that a host's file
  uses, for example after a merge or after reverting only `flake.nix`. Run `generate --domains
  homebrew` for any host: it rebuilds the block from all hosts.
- To drop a dead tap that nothing installed uses, before the first switch: run `brew untap <user>/<repo>`
  on the source Mac, then scan and generate again. `brew untap` refuses while something from that tap is
  installed. Do not edit the `MAC2NIX:TAPS` block; `generate` rewrites it. Other hosts in the same flake
  keep the tap until you do the same on them. After the switch, see
  [Changing taps after the switch](#changing-taps-after-the-switch).

  ```sh
  mac2nix scan -o ~/mac2nix-verify/scan.json
  mac2nix generate <flake directory> --hostname <host> --domains homebrew --scan-file ~/mac2nix-verify/scan.json
  ```

## 2. Save the package lists

```sh
mkdir -p ~/mac2nix-homebrew-before
brew list --formula --versions > ~/mac2nix-homebrew-before/formulae.txt
brew list --cask > ~/mac2nix-homebrew-before/casks.txt
```

Keep them. The first switch replaces the Homebrew program, and neither a rollback nor the nix-darwin
uninstaller brings it back or reinstalls what you uninstalled (see "If the switch stops").

## 3. Check

With `cleanup = "check"`, every switch first compares what Homebrew has installed with the flake, and
stops before it changes anything if something is not listed. Run the same comparison by hand, as
yourself and without `sudo`:

```sh
mkdir -p ~/mac2nix-verify
nix eval --raw .#darwinConfigurations.<host>.config.homebrew.brewfile > ~/mac2nix-verify/Brewfile && \
env HOMEBREW_NO_AUTO_UPDATE=1 brew bundle cleanup --file=$HOME/mac2nix-verify/Brewfile </dev/null 2>&1 | cat
```

If `nix eval` prints an error, fix that first: the check runs only if it succeeded.

Do not add `--force`, and do not drop `| cat`: with the output piped, `brew` cannot ask a question, so it
only lists. Its last line suggests running `brew bundle cleanup --force` with the same options. That
really would uninstall everything listed. Without `--file` it is worse: it reads `./Brewfile` in the
current directory (or `HOMEBREW_BUNDLE_FILE`) and removes everything that file does not list.

Do not use `darwin-rebuild check`: despite its name, it activates the system once the checks pass.

Expected when nothing installed is missing from the flake: no `Would uninstall`, no `Would untap` and no
`Error:` lines. Other lines, such as `Would untrust`, `Would trust` or one about `brew cleanup`, are harmless.
Otherwise it lists `Would uninstall formulae:`, `Would uninstall casks:` or `Would untap:`. The last one
names a tap that `generate` could not pin (the generated file has a comment line for it) or that you
added after the scan. On a Mac that has switched, it can also name a tap you removed: see
[Changing taps after the switch](#changing-taps-after-the-switch), not `brew untap`. On a Mac without
Homebrew there is nothing to check.

- `hosts/darwin/<host>/homebrew-migration-report.json` says what `generate` decided. `"migrated": true`
  is a formula that now comes from nixpkgs (the version can differ from Homebrew's). `"carried": false`
  is in neither generated file. `exclude_reason` says why, also for formulae that stay in Homebrew; the
  codes are in the [README](../../README.md#homebrew).
- `Refusing to load formula ... from untrusted tap`: run the `brew trust` command it prints, only if you
  trust that tap. If the flake lists the formula, that is all: it happens when the formula is not
  installed here yet, or was uninstalled, which also takes back the trust. If the flake does not list it,
  scan and generate again: `brew bundle dump` leaves such packages out without a message, so the scan
  missed them too.

## 4. Resolve `/etc` files

nix-darwin refuses to overwrite an `/etc` file whose content it does not recognize, or a link that does
not point into `/etc/static`. The check does not report these; the switch does, so settle them now,
before you uninstall anything. This prints the files from the build whose current content nix-darwin
would not accept. It reads the build result from gate 2 and changes nothing. It runs in fish and in bash:

```sh
bash -c 'r=$HOME/mac2nix-verify/result
find -H "$r/etc" -type l | while read -r f; do
  s=${f#"$r"/etc/}; p=/etc/$s
  [ -e "$p" ] || continue
  [ "$(readlink "$p")" = "/etc/static/$s" ] && continue
  if [ -f "$p" ]; then
    h=$(shasum -a 256 "$p"); h=${h%% *}
    [ -n "$h" ] && grep -F "  [$s]=" "$r/activate" | grep -qF "$h" && continue
  fi
  echo "$p"
done'
```

For each file it prints, read it. If nothing in it matters, rename it:
`sudo mv /etc/shells /etc/shells.before-nix-darwin`.

`/etc/nix/nix.custom.conf` is on the list on a Determinate Nix install: the switch stops on it. Copy
the settings you need into the flake's configuration, then rename it the same way
(`sudo mv /etc/nix/nix.custom.conf /etc/nix/nix.custom.conf.before-nix-darwin`).

## 5. Uninstall

For each package the check listed, either keep it in Homebrew or uninstall it.

- To keep it, add it to `homebrew.brews` or `homebrew.casks` in `hosts/darwin/<host>/configuration.nix`,
  not in the generated files (`generate` rewrites those). Build again. If the formula's line in
  `brew bundle dump --file=-` has a `link:` value, copy it, as in `{ name = "node@22"; link = true; }`:
  without `link`, the switch goes back to Homebrew's default. It unlinks a formula that Homebrew does
  not link by default, and links one that you had unlinked.
- To uninstall it, do so right before the switch: the tool is missing until the switch succeeds. First
  look for the moved tools in the build result; if one is missing, the switch will not bring it:

  ```sh
  ls ~/mac2nix-verify/result/etc/profiles/per-user/$USER/bin
  ```

  Then make sure `nix`, `git` and the shell you use do not come from a formula you are about to
  uninstall:

  ```sh
  command -v nix git fish
  dscl . -read /Users/$USER UserShell
  ```

  A path under `/opt/homebrew` (Apple Silicon), or under `/usr/local` that `brew list --formula`
  confirms (Intel), means Homebrew provides it. Keep that formula, or install the tool another way
  first.

  Configuration that names a Homebrew path stops working when its formula goes. Look for such paths:

  ```sh
  grep -rnsE '/(opt/homebrew|usr/local)/(s?bin|opt|Cellar)/|brew --prefix|HOMEBREW_PREFIX' hosts/darwin/<host>/shell.nix ~/.zshrc ~/.zprofile ~/.bash_profile ~/.bashrc ~/.gitconfig ~/.config/git ~/Library/LaunchAgents
  ```

  Ignore the `brew shellenv` lines. Where a line names a formula you are about to uninstall, use the
  bare command name. In a LaunchAgent, which does not read your shell's `PATH`, use the full path
  `/etc/profiles/per-user/<user>/bin/<command>`; it exists after the switch. Fix `shell.nix` at its source (`~/.config/fish`), then scan and generate
  again: `generate` rewrites it. Gate 3 of the shell guide cannot show this, because the Homebrew copy
  is still there. The search does not cover everything: look at editor settings and your own scripts too.

  A moved runtime does not bring what was installed into it. Before you uninstall:

  - Python: virtual environments made from Homebrew's Python break. Recreate them after the switch.
  - Global npm packages, pip packages and PHP extensions stay behind. List them first (for example
    `npm ls -g`).
  - PostgreSQL and PHP: `brew services` cannot run the nixpkgs copy. Database files under
    `var/` in the Homebrew directory are not moved.

  If that matters to you, keep the formula in Homebrew as described above. The nixpkgs copy is then an
  extra one.

  If a formula has a running service, stop it first: `brew services stop <name>`. Then uninstall all
  the listed formulae in one command; it also removes dependencies that nothing else needs. The dry run
  shows what would go:

  ```sh
  brew uninstall --dry-run --formula <names>
  brew uninstall --formula <names>
  ```

  For casks use `brew uninstall --cask <names>`. That keeps the app's data; `--zap` deletes it too. For
  a listed tap, `brew untap <user>/<repo>` (only before the first switch).

  A moved formula that another installed formula needs (`brew uses --installed <name>`) is neither
  listed by the check nor removable: leave it installed. The nixpkgs copy is then an extra one.

  `generate` remembers the formulae that moved, so you can scan and generate again after uninstalling,
  but not between step 7 and a finished switch: without `Library/Taps`, the scan misses the taps.

## 6. Check again

Run the step 3 commands again. If they list something, go back to step 5. Do this before step 7: it is
the last time anything checks what is unlisted, because step 7 turns the switch's own check off.

## 7. Turn the check off and move `Library/Taps`

Set `cleanup = "none";` in `modules/darwin/homebrew.nix` for the first switch. With the taps moved aside,
brew takes a tap formula for the core formula of the same name, and the switch's own check would stop.
Step 6 has just shown that nothing is unlisted, and `"none"` uninstalls nothing.

nix-homebrew replaces `Library/Taps` with a link into `/nix/store` and refuses when a real directory is
there, even an empty one. Move it aside whether or not it holds anything, and switch right afterwards:

```sh
mv /opt/homebrew/Library/Taps /opt/homebrew/Library/Taps.before-mac2nix                # Apple Silicon
mv /usr/local/Homebrew/Library/Taps /usr/local/Homebrew/Library/Taps.before-mac2nix    # Intel
```

Every tap `generate` pinned is a flake input, and the switch installs it. While you wait, `brew` may not
find tap formulae: move the directory back before you use `brew` again.

## 8. Move the fish config

If this Mac has a `~/.config/fish`, move it aside (gate 5 of [shell-verification.md](shell-verification.md)
says what to copy back afterwards):

```sh
mv ~/.config/fish ~/.config/fish.before-mac2nix
```

## 9. Switch

Before you run it: `upgrade = true` upgrades every outdated listed package. If the generated file says
`restart_service` for a formula, its service is restarted after an upgrade, and started if it is not
running.

First time on this Mac (nix-darwin is not installed yet):

```sh
sudo nix run nix-darwin/master#darwin-rebuild -- switch --flake .#<host>
```

Afterwards: `sudo /run/current-system/sw/bin/darwin-rebuild switch --flake .#<host>`.

With Homebrew installed, this first switch does not run the check, because `cleanup` is `"none"`. When it
succeeds, set `cleanup = "check";` again in `modules/darwin/homebrew.nix` and run the step 3 commands to
confirm. The next switch checks again.

## If the switch stops

A stopped switch has already made the new generation the current one in the profile. Fix the cause and
switch again before you restart the Mac: at start-up nix-darwin runs that generation's checks, and if
they fail it skips its `/etc` and keyboard steps.

- **It said `Refusing to load formula ... from untrusted tap`.** See the end of step 3.
- **It listed `Would untap:` on a Mac that has switched.** Step 5 cannot fix it; see
  [Changing taps after the switch](#changing-taps-after-the-switch).
- **It listed Homebrew packages.** `cleanup` is still `"check"`. If step 6 passed, set it to `"none"`
  for this switch (step 7). Otherwise go back to step 5.
- **It printed `setting up Homebrew` and then stopped.** The first switch replaces the Homebrew program
  and keeps its packages: nix-homebrew deletes the old Homebrew's tracked files, including `bin/brew`,
  before it looks at `Library/Taps`. Do not move `Library/Taps` back. Fix the cause (for example, a
  `Library/Taps` that is still in the way) and switch again. Move it back only if the switch stopped
  before that line.
- **It failed after `Homebrew bundle...`.** One formula, cask or App Store app that cannot be installed
  stops the rest of the switch. The moved tools are already in `/etc/profiles/per-user/$USER/bin`, but
  home-manager has not run and `/run/current-system` is not updated. On a first switch it does not
  exist yet, so `darwin-rebuild` is missing: use the first-time command of step 9 again. The usual cause is a package Homebrew has disabled
  (`brew info <name>` says so) or an app your Apple account does not own. Delete its line from
  `hosts/darwin/<host>/homebrew-packages.nix`, or from `configuration.nix` if you added it there, and
  switch again. The next `generate` brings the line back while the scanned Mac still has the package:
  uninstall it there, or delete the line again.
- **It listed `/etc` files.** Rename them as in step 4 and switch again.
- **Going back.** Gate 4 of [shell-verification.md](shell-verification.md) removes nix-darwin or rolls
  back, but neither restores the old Homebrew program or the formulae you uninstalled. Untested: install
  Homebrew again with its official installer, then `brew install` the names in
  `~/mac2nix-homebrew-before/formulae.txt` (versions can differ).

## After the switch

- Any formula or cask you install with `brew` that the flake does not list makes the next switch stop,
  and the check at start-up too. Add it to `configuration.nix` (`homebrew.brews`, `homebrew.casks`)
  first, or uninstall it before you switch.
- To stop getting a moved tool from nixpkgs, delete its name from `homebrew_migrated` in
  `hosts/darwin/<host>/.mac2nix-meta.json` and run `mac2nix generate` again with `--domains homebrew`.
- The `brew` that nix-homebrew pins does not update itself, so upgrades follow the `homebrew-core` and
  `homebrew-cask` revisions in `flake.lock`.

## Changing taps after the switch

After the first switch, `Library/Taps` is a link into the read-only `/nix/store`. `brew tap` cannot
write there, and `brew untap` fails with "Permission denied". Use neither: taps are changed in the flake. The scan of
a switched Mac reports every tap as having no git remote, so `generate` keeps the ref that is recorded
under `homebrew_taps` in `hosts/darwin/<host>/.mac2nix-meta.json`. That is why scanning again does not
remove a tap.

**Remove a tap.**

1. Uninstall what came from it: `brew list --full-name | grep '^<user>/<repo>/'`, then
   `brew uninstall --formula <names>` (casks: `--cask`).
2. In `.mac2nix-meta.json`, delete the `"<user>/<repo>"` line from `homebrew_taps`.
3. Scan again and run `generate --domains homebrew`. The tap leaves the `MAC2NIX:TAPS` block, unless
   another host records it too. A host whose `hosts/darwin/<host>` directory still exists counts, even
   if that Mac is gone: delete the directory or edit its `homebrew_taps`. The tap is still installed, so
   `generate` counts it as left out, says that the first switch stops, and writes a "is not pinned"
   comment into `homebrew-packages.nix`. Ignore that for this tap; a scan and `generate` after step 6
   clear it.
4. `git add` the changed files and run the step 3 commands. They must list no `Would uninstall` line
   and only `Would untap: <user>/<repo>`; `Would untrust` and `Would trust` lines are harmless. The
   installed `Library/Taps` still holds the tap, and the check runs before the switch replaces it. If
   they list anything else, resolve that first: the next step hides it.
5. Set `cleanup = "none";` in `modules/darwin/homebrew.nix` and switch. nix-homebrew links `Library/Taps`
   to a directory without the tap.
6. Set `cleanup = "check";` again and run the step 3 commands: no `Would uninstall` or `Would untap`
   lines.

**Add a tap.** Untested: this is read from the nix-homebrew and nix-darwin sources. `generate` only pins
taps it finds in a scan, and a scan of a switched Mac gives no remote. Declare the tap by hand, outside
the generated blocks:

1. In `flake.nix`, inside `inputs`, outside the `MAC2NIX:TAPS` block, add an input whose name does not
   start with `tap_`:

   ```nix
   acme-tools = { url = "github:acme/homebrew-tools"; flake = false; };
   ```

2. In `hosts/darwin/<host>/configuration.nix`, outside the `MAC2NIX:GENERATE` block, add `inputs` to the
   argument list (`{ config, lib, pkgs, inputs, ... }:`) and declare the tap and its packages. The tap
   name must be `<user>/homebrew-<repo>`. The scaffold adds it to `homebrew.taps` for you, and packages
   given by full name are trusted:

   ```nix
   nix-homebrew.taps."acme/homebrew-tools" = inputs.acme-tools;
   homebrew.brews = [ "acme/tools/mytool" ];
   ```

3. Do not also put the tap in `homebrew_taps`: that would define it twice. Its packages stay out of the
   generated files (`tap_not_pinnable`), so keep them in `configuration.nix`.
4. `git add`, build (this locks the new input; see step 1 for private taps), run the step 3 commands,
   and switch.

## A new or renamed host

The scan of a Mac that has switched no longer holds the formulae that moved, and reports its taps
without a remote. Before the first `generate` for a new or renamed host fed by such a scan, copy
`homebrew_taps` and `homebrew_migrated` from the old host's `.mac2nix-meta.json` into the new host's,
creating the keys if they are missing.

## Updating a flake from an older mac2nix

Do this if `flake.nix` has no `MAC2NIX:TAPS` lines, or if `modules/darwin/homebrew.nix` says
`cleanup = "zap"`. `mac2nix generate` adds neither the markers nor the new `cleanup` value to an
existing flake.

1. In `flake.nix`, add these two lines inside `inputs = { ... };`, after the last input:

   ```nix
       # MAC2NIX:TAPS:BEGIN -- generated by `mac2nix generate`; do not edit by hand
       # MAC2NIX:TAPS:END
   ```

2. In `modules/darwin/homebrew.nix`, change `cleanup = "zap";` to `cleanup = "check";`. Find the line
   with `grep -n cleanup modules/darwin/homebrew.nix`. **Do this before any switch.** With `"zap"` the
   switch uninstalls every Homebrew formula and cask the flake does not list, and deletes the casks'
   data.
3. Scan again, run `mac2nix generate <flake directory> --hostname <host> --domains homebrew
   --scan-file <scan file>`, and start at step 1.
