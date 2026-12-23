# Verifying a generated `shell.nix` before the first switch

For someone who ran `mac2nix generate` on a fish machine and is about to switch the target Mac.
Run the gates in order and stop at the first failure. Commands are POSIX (bash/zsh); from fish,
start `bash` first. Run them in the flake directory you passed to `generate`. Replace `<host>`
with the hostname you registered. Nothing before gate 5 changes the system, and only gate 7 changes
your login shell.

If Homebrew is installed on this Mac, gate 5 is part of [homebrew-switch.md](homebrew-switch.md), which
lists the steps before the switch. If `generate` skipped that domain because `flake.nix` has no
`MAC2NIX:TAPS` markers, see "Updating a flake from an older mac2nix" there first.

## What `shell.nix` does

- It ports your fish configuration **as fish**. There is no zsh translation.
- `programs.fish.shellInit` (non-root users only) loads Homebrew's environment if Homebrew is
  installed, puts `/etc/fish/functions` on the function path and sources `/etc/fish/mac2nix.fish`.
  That file is your `config.fish` as scanned: conditionals, abbreviations, key bindings, repeated
  `PATH` lines and local variables stay as written, and it runs on every shell start. Functions
  defined in it travel with it. A function file in `~/.config/fish/functions` is written to
  `/etc/fish/functions/`, unless `config.fish` always defines a function of that name.
- `nix-homebrew.enableFishIntegration` defaults to false: it would load Homebrew after your config,
  in interactive shells only.
- Anything that looked like a secret is replaced in `mac2nix.fish` by a `# mac2nix: ... withheld`
  comment, together with the code that depended on it: a line, a function, the statement around it, or
  the rest of the file when the part left out could have ended it early (`exit`, `return`, `exec`). Set
  those values yourself.
- It only runs for a fish scan. A zsh or bash scan, a scan without the fish source in it, or one that
  found no fish configuration is skipped and `generate` says so; scan again. A `shell.nix` from an
  earlier run stays imported.
- `generate` never changes your login shell.

## What is not carried over

`conf.d/` snippets and their contents, files that `config.fish` sources (see below), universal variables
(`set -U`, kept in `fish_variables`), plugin managers (fisher, oh-my-fish) and their plugins, and
completions. The scan lists the `conf.d` files, sourced files and frameworks it found as comments.
Autoload functions that use names outside `[A-Za-z0-9_.+?=-]`, case-only name collisions, and
functions that hold a redacted value or call something withheld are listed as comments instead.

One part of a sourced file does travel: a function that the file defines unconditionally is written to
`/etc/fish/functions/`, unless `config.fish` always defines one of that name or there is a function file of
that name. It is then available even where `config.fish` would not have sourced the file.

`mac2nix validate` reads `~/.config/fish` and the VM account's login shell, so its shell score
says little about `/etc/fish`. Use the gates here instead.

## 1. Read all of `shell.nix`

Do this before building, committing or pushing. Building copies the file into `/nix/store`, which every
account on the Mac can read, and gate 3 runs what is in it.

```sh
grep -nE '^\s*#\s*not (ported|automated)' hosts/darwin/<host>/shell.nix
grep -n 'mac2nix: ' hosts/darwin/<host>/shell.nix
grep -nE 'status (filename|dirname)|source |^\s*\. |; *\. ' hosts/darwin/<host>/shell.nix
grep -n '/Users/' hosts/darwin/<host>/shell.nix
grep -nEi 'token|secret|passw|bearer|authorization|credential|api[_-]?key|pwd|session|cookie| login | -u | -p| -a |//[^ ]*:[^ ]*@' hosts/darwin/<host>/shell.nix
```

Then read the whole file. Check:

- Every `not ported` and `not automated` comment: each is something you must handle yourself.
  `[not captured]` means the scan saw it but did not keep its source: a file over 256 KiB, a `functions`
  directory without read permission, or a function that a sourced file defines only under a condition.
- Every `# mac2nix: ... withheld` comment: supply the value another way (for example from your password
  manager at shell start). `(sensitive)` marks the secret itself, `(depends on a withheld part)` code that
  used it and went with it; put that back once the value is available. A function that only reads a withheld
  variable stays, though calls to it in `config.fish` after that variable are withheld: check what it does
  when the variable is empty, above all with paths (`rm -rf "$dir"/*`). Dependencies are found
  by the names of functions, aliases and variables. Not checked: sourced files, `conf.d`, event handlers,
  `complete` conditions, commands built at run time (`$cmd`), and effects other than names: a directory a
  withheld command changed to, a file it wrote, or an exported variable that a tool reads by itself
  (`DOCKER_HOST`).
- `source` and `.` lines, and paths built from `(status filename)` or `(status dirname)`:
  `mac2nix.fish` is read from `/etc/fish`, so those paths no longer point into `~/.config/fish`, and
  sourced files are not carried over, apart from their functions. The comments list only sourced files
  with a literal path; one computed at run time (`source $dir/x.fish`, `for f in *.fish; . $f; end`) is
  not listed. Copy what you need, or change the line.
- Functions that came with a plugin: they travel without the plugin's `conf.d` part, so they may miss
  the variables and event handlers it sets up. Reinstall the plugin instead.
- Commands that need a tool the target does not have (`starship init fish | source`).
- `/Users/<old name>` paths: the target account may have a different name.
- Anything that looks like a credential. Redaction goes by names and known shapes. It does not catch:
  - a password passed by a short flag to a tool other than `curl`, `wget`, `mysql`, `sshpass`,
    `docker login`, `podman login`, `redis-cli` and `htpasswd` (`http -a`, `openssl -k`,
    `sqlcmd -P`, `security ... -w`);
  - a secret passed by position to a tool other than `vault login`, `ngrok authtoken`,
    `ngrok config add-authtoken`, `networksetup -setairportnetwork` and `htpasswd`. Inside quotes, as in
    `alias vl 'vault login SECRET'`, those are caught only when the value looks like a token;
  - a short token used as the user name of a URL, without a password: `https://TOKEN@host` with fewer
    than 20 characters;
  - the value of a name whose only hint is `session`, `cookie`, `private` or a bare `pat`, when it does not
    look like a token (16 or more characters with a digit, no spaces or slashes); for lower-case names
    ending in `_pwd` or `_pat`, fewer than 8 characters or no digit; an unquoted `PWD=SECRET` argument;
  - a secret that reaches a sensitive name through an innocent one:
    `for t in SECRET; set -gx API_TOKEN $t; end`, or a value kept in an innocently named variable;
  - a secret compared or piped: `test "$API_TOKEN" = SECRET`,
    `echo SECRET | gh auth login --with-token`, or filled in by `printf "API_TOKEN=%s" SECRET`;
  - a function that prints one: `function get_token; echo SECRET; end`;
  - prose without `:` or `=`: `# the password is SECRET`, netrc lines;
  - passwords containing `/` inside a URL, and `$PREFIXsecret` (read as a variable reference).

  The reverse also happens, so expect some missing values. These parts of a name hide any literal value,
  also a harmless one: `token`, `secret`, `password`, `passwd`, `pswd`, `passphrase`, `passcode`, `credential`,
  `auth` and `apikey` anywhere; `key` and `pass` at the end of a word (`SORT_KEY`, but not `KEYMAP`); the words
  `cred`, `creds`, `bearer`, `jwt` and `pw`; and `PWD` or `PAT` as the last word of a longer name that is not
  all lower case (`MYSQL_PWD`). Everyday words such as `AUTHOR`, `HOTKEY` and `BYPASS` are exempt.

There are two ways to fix a problem, here and in every later gate. Repeat this gate after either:

- Edit `hosts/darwin/<host>/shell.nix`. Do **not** rerun `generate` afterwards: it rewrites `shell.nix`
  and drops your edits.
- Edit the fish config on the source Mac, then scan and generate again. Run mac2nix the way you did before
  (`uv run mac2nix` from its checkout), and keep the scan outside the flake directory:

  ```sh
  mkdir -p ~/mac2nix-verify
  mac2nix scan -o ~/mac2nix-verify/scan.json
  mac2nix generate <flake directory> --hostname <host> --domains shell --scan-file ~/mac2nix-verify/scan.json
  ```

  Keep that file: once `~/.config/fish` is moved aside (gate 5), a scan of this Mac no longer finds
  your config.

If you find a credential after building, committing or pushing, rotate it. It stays in `/nix/store` and in
git history after you delete the line.

## 2. Build without switching

Keep everything these checks create outside the flake directory: Nix copies that directory into
`/nix/store`. If it is a git repository, `git add` new files such as `shell.nix` first, because Nix ignores
untracked files.

```sh
mkdir -p ~/mac2nix-verify/home
nix build .#darwinConfigurations.<host>.system --out-link ~/mac2nix-verify/result
find -L ~/mac2nix-verify/result/etc/fish -name '*.fish' \
  -exec ~/mac2nix-verify/result/sw/bin/fish --no-config --no-execute {} \;
grep fish ~/mac2nix-verify/result/etc/shells
```

Expected: the build succeeds, `find` prints **nothing**, and `grep` prints
`/run/current-system/sw/bin/fish`. `find` exits 0 even when a file is broken, so any output at all is the
failure.

On failure: output names the file and line. Fix it as in gate 1 and rebuild. If the build fails while
fetching something from the network, rerun it.

If the build fails on a `tap_...` input, a Homebrew tap that `generate` pinned cannot be fetched: see
step 1 of [homebrew-switch.md](homebrew-switch.md).

## 3. Source the built file in a scratch shell

This runs your `config.fish` for real, with an empty home directory. Commands with absolute paths still act
on this Mac.

Create `~/mac2nix-verify/verify.fish`. Edit the names on the last lines to ones you know exist:

```fish
for brew in /opt/homebrew/bin/brew /usr/local/bin/brew
    test -x $brew; and $brew shellenv fish | source; and break
end
set -g fish_function_path $fish_function_path[1] (pwd)/result/etc/fish/functions $fish_function_path[2..-1]
source result/etc/fish/mac2nix.fish
echo reached the end
alias
abbr --show
string join \n -- $PATH
echo user paths: $fish_user_paths
functions -q <a function you have>; and echo function-found
```

Run it with the environment a new terminal gets after the switch, not with the one of your current
shell. `PATH` below is nix-darwin's default with `result/sw` in place of `/run/current-system/sw`:

```sh
cd ~/mac2nix-verify
clean() {
  env -i HOME="$PWD/home" USER="$USER" TERM="$TERM" EDITOR=nano PAGER='less -R' \
    PATH="$PWD/home/.nix-profile/bin:/etc/profiles/per-user/$USER/bin:$PWD/result/sw/bin:/nix/var/nix/profiles/default/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin" \
    "$PWD/result/sw/bin/fish" --no-config "$@" verify.fish </dev/null >/dev/null
}
clean
clean -i
clean -l
```

Expected: all three print **nothing**; what you see here is standard error. Judge by that, not by the
exit status, which is only that of the last command. Then drop `>/dev/null` and read the output:
`reached the end`, your aliases, abbreviations and paths, and `function-found`. If `reached the end`
is missing, your config left early with `exit` or `return`.

- `--no-config` leaves `fish_add_path` entries out of `PATH`; read them from `$fish_user_paths`.
  `fish_add_path` skips directories that do not exist, so they can differ from the old machine.
- nix-darwin sets `EDITOR` to `nano` and `PAGER` to `less -R` before your config runs. A line such as
  `set -q EDITOR; or set -gx EDITOR vim` therefore does nothing on the target; set the variable
  without the test, or set `environment.variables.EDITOR` in the flake.
- `PATH` starts from nix-darwin's list. Other entries in `/etc/paths.d` are not loaded.
- `command not found` or `Unknown command` means a tool your config uses (`starship`, `zoxide`, `direnv`)
  is not installed on this Mac. Add it to the flake or remove the line. Do not install it with `brew` by
  hand: a Homebrew package the flake does not list stops the switch ([homebrew-switch.md](homebrew-switch.md)).
- `Error encountered while sourcing file` means `config.fish` sources a file that is not carried over. Copy
  the file to the same place under `~/mac2nix-verify/home` to test with it, and plan to put it in the real
  place too (gate 5), or remove the line.

On failure: read the first error; it points at a line in `mac2nix.fish` or names the missing file. Go back
to the flake directory for the next gate. `~/mac2nix-verify` can hold copies of secrets: delete it when you
are done with gate 7.

## 4. Know the way back before switching

Keep two terminal windows open that do not depend on this configuration:

```sh
/bin/zsh -f
~/mac2nix-verify/result/sw/bin/fish --no-config
```

Both start without reading any config. To undo a switch:

- After the **first** switch there is no earlier generation to roll back to. Remove nix-darwin (this
  does not restore the Homebrew program the first switch replaced, nor formulae you uninstalled before
  it; see "If the switch stops" in [homebrew-switch.md](homebrew-switch.md)):

  ```sh
  sudo nix --extra-experimental-features "nix-command flakes" run nix-darwin#darwin-uninstaller
  ```

  If that cannot be fetched, use the installed copy: `sudo /run/current-system/sw/bin/darwin-uninstaller`.
  If fish is your login shell by then, run `chsh -s /bin/zsh` first: its path disappears.
- After any **later** switch: `sudo /run/current-system/sw/bin/darwin-rebuild --rollback`. A rollback
  activates the older generation, including its Homebrew step. Do not roll back to a generation built
  with `cleanup = "zap"`: it uninstalls every Homebrew package that generation does not list.

Then move `~/.config/fish` back if you moved it aside in gate 5.

## 5. Switch (you run this)

If Homebrew is installed on this Mac, do all of [homebrew-switch.md](homebrew-switch.md) first, even if
you did not generate the `homebrew` domain: its last step is this switch. Never switch while
`modules/darwin/homebrew.nix` says `cleanup = "zap"`: that switch uninstalls every Homebrew package the
flake does not list. Without Homebrew, only what follows applies.

If this Mac already has a `~/.config/fish`, move it aside right before switching:

```sh
mv ~/.config/fish ~/.config/fish.before-mac2nix
```

fish reads it after `/etc/fish`. Left in place, your config runs twice and the old functions hide the
ported ones. The parts listed under "What is not carried over" exist only in the moved directory: copy
back the `conf.d` snippets, `completions`, `fish_variables` and sourced files you still want, but
not `config.fish` or `functions`.

First time on this Mac (nix-darwin is not installed yet):

```sh
sudo nix run nix-darwin/master#darwin-rebuild -- switch --flake .#<host>
```

Afterwards: `sudo /run/current-system/sw/bin/darwin-rebuild switch --flake .#<host>`.

nix-darwin refuses to overwrite an `/etc` file whose content it does not recognize (typically
`/etc/shells` if you edited it). It prints `Unexpected files in /etc, aborting activation` and
lists the files. Read each one, and if nothing in it matters, rename it as the message
instructs (`sudo mv /etc/shells /etc/shells.before-nix-darwin`), then run the switch again.
On other failures, go back as described in gate 4. A switch that stops has already made the new
generation the current one: see "If the switch stops" in [homebrew-switch.md](homebrew-switch.md).

## 6. Try the new fish without making it your login shell

Start it the way a new terminal does, without the variables of your current shell:

```sh
env -i HOME="$HOME" USER="$USER" TERM="$TERM" /run/current-system/sw/bin/fish -l
```

Check, inside it: `alias` shows your aliases, `echo $<one of your variables>`,
`functions -q <name>`, and `string join \n $PATH` has your directories in the order you expect.
On failure: `exit`, fix it as in gate 1, rebuild and switch again.

## 7. Make fish your login shell

mac2nix never does this. The scaffold's `users.users.<name>.shell` has no effect unless the user
is in `users.knownUsers`, and you should not add your own account there.

```sh
grep fish /etc/shells
chsh -s /run/current-system/sw/bin/fish
dscl . -read /Users/$USER UserShell
```

Expected: the first prints `/run/current-system/sw/bin/fish`; only if it does, run `chsh`;
the last prints `UserShell: /run/current-system/sw/bin/fish`. Keep the gate 4 windows open
and log in fresh in a new window before closing them. To undo: `chsh -s /bin/zsh`.
