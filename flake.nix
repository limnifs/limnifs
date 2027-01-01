{
  description = "LimniFS — content-addressed, compressed, immutable filesystem image format";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin" ];
      forAllSystems = f:
        nixpkgs.lib.genAttrs systems
          (system: f (import nixpkgs { inherit system; }));
    in
    {
      packages = forAllSystems (pkgs:
        let
          limni = pkgs.callPackage ./packaging/nix/limnifs.nix { };
        in
        {
          inherit limni;
          default = limni;
        });

      apps = forAllSystems (pkgs:
        let
          limni = pkgs.callPackage ./packaging/nix/limnifs.nix { };
        in
        {
          default = {
            type = "app";
            program = "${limni}/bin/limni";
          };
        });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [
            cargo
            clippy
            rustc
            rustfmt
          ];
        };
      });
    };
}
