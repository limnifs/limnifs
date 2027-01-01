{ lib, rustPlatform, stdenv, ... }:

# LimniFS CLI derivation, callPackage-compatible (used by ../flake.nix and
# usable from nixpkgs: `pkgs.callPackage ./packaging/nix/limnifs.nix { }`).
#
# Builds the same feature set as the GitHub release binaries:
# tar, sparse-index, xattr and mount-windows (a no-op off Windows).
rustPlatform.buildRustPackage {
  pname = "limni";
  version = "0.4.17";

  src = ../..;

  cargoLock.lockFile = ../../Cargo.lock;

  # Build only the CLI binary from the workspace.
  buildAndTestSubdir = "limni";
  cargoBuildFlags = [
    "--bin"
    "limni"
    "--features"
    "tar,sparse-index,xattr,mount-windows"
  ];

  # The workspace test suite needs network-capable loopback fixtures and
  # runs from CI; packaging builds skip it (the release workflow runs it).
  doCheck = false;

  meta = with lib; {
    description = "LimniFS CLI — content-addressed, compressed, immutable filesystem image format";
    homepage = "https://limnifs.org";
    license = with licenses; [ asl20 mit ];
    maintainers = [ ];
    mainProgram = "limni";
    platforms = platforms.linux ++ platforms.darwin;
  };
}
