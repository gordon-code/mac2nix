{ config, lib, pkgs, ... }:

{
  # Shared Homebrew activation policy — not scanned cask/brew data, which is
  # per-host and lives under hosts/darwin/<hostname>/ once `mac2nix generate`
  # has run.
  homebrew = {
    enable = true;
    # nix-homebrew links its taps read-only from /nix/store. Listing them here
    # keeps the cleanup check below from reporting them as unlisted taps.
    taps = builtins.attrNames config.nix-homebrew.taps;
    onActivation = {
      # With mutableTaps = false, nix-homebrew's brew never auto-updates, so
      # upgrades follow the homebrew-core and homebrew-cask revisions locked
      # in flake.lock.
      autoUpdate = true;
      # Upgrades every listed Homebrew package on each switch.
      upgrade = true;
      # "check" never uninstalls anything. Before changing the system, the
      # switch stops while Homebrew has formulae, casks or taps that the
      # Brewfile generated from this configuration does not list (and App Store
      # apps, once the configuration lists any). `mac2nix generate --domains
      # homebrew` writes the per-host list. Uninstall what the check names, or
      # add it to homebrew.brews / homebrew.casks.
      cleanup = "check";
    };
    caskArgs = {
      # Applies when a cask is installed, not when an installed cask is
      # upgraded. `mac2nix generate` sets `args.require_sha = false` on each
      # cask whose scan showed no checksum.
      require_sha = true;
    };
  };
}
