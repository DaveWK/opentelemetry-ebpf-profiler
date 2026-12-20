{
  description = "OpenTelemetry Collector with the eBPF profiler, riscv64 packages";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";

  outputs =
    { self, nixpkgs }:
    let
      lastModified = self.lastModifiedDate or "19700101000000";
      date = builtins.concatStringsSep "-" [
        (builtins.substring 0 4 lastModified)
        (builtins.substring 4 2 lastModified)
        (builtins.substring 6 2 lastModified)
      ];
      version = "0.166.0-unstable-${date}";
      profiler =
        pkgs: rvv:
        pkgs.callPackage ./packaging/nix/package.nix {
          src = self;
          inherit version rvv;
        };
      variants = pkgs: {
        otelcol-ebpf-profiler = profiler pkgs false;
        otelcol-ebpf-profiler-rvv = profiler pkgs true;
      };
      cross = variants nixpkgs.legacyPackages.x86_64-linux.pkgsCross.riscv64;
    in
    {
      overlays.default = final: _prev: variants final;

      # Native builds on riscv64.
      packages.riscv64-linux =
        let
          native = variants nixpkgs.legacyPackages.riscv64-linux;
        in
        native // { default = native.otelcol-ebpf-profiler; };

      # Cross builds of the riscv64 packages from x86_64. They are not x86_64
      # packages, so they live outside packages.x86_64-linux.
      legacyPackages.x86_64-linux.cross-riscv64 = cross;

      # nix flake check builds both variants: natively on riscv64, cross on
      # x86_64.
      checks = {
        riscv64-linux = variants nixpkgs.legacyPackages.riscv64-linux;
        x86_64-linux = cross;
      };
    };
}
