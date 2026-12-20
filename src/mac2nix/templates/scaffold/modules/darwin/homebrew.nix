{ config, lib, pkgs, ... }:

{
  # Shared Homebrew activation policy — not scanned cask/brew data, which is
  # per-host and lives under hosts/darwin/<hostname>/ once `mac2nix generate`
  # has run.
  homebrew = {
    enable = true;
    # Keep brew bundle cleanup aligned with nix-homebrew's immutable taps;
    # otherwise `cleanup = "zap"` tries to untap read-only /nix/store symlinks.
    taps = builtins.attrNames config.nix-homebrew.taps;
    onActivation = {
      autoUpdate = true;
      upgrade = true;
      cleanup = "zap";
    };
    caskArgs = {
      require_sha = true;
    };
  };
}
