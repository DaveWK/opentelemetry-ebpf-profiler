# otelcol-ebpf-profiler for riscv64: the OpenTelemetry Collector built with
# this tree's eBPF profiler from packaging/collector (see packaging/README.md).
#
# rvv = false builds for RVA20U64 (RV64GC, e.g. StarFive VisionFive 2);
# rvv = true builds with GORISCV64=rva23u64, which with Go 1.27 needs RVV 1.0,
# Zba, Zbb, Zbs and Zicond (e.g. SpacemiT K1, Orange Pi R2S).
{
  lib,
  stdenv,
  buildGoModule,
  src,
  version,
  rvv ? false,
}:

buildGoModule {
  pname = "otelcol-ebpf-profiler" + lib.optionalString rvv "-rvv";
  inherit version src;

  modRoot = "packaging/collector";
  # The module replaces go.opentelemetry.io/ebpf-profiler with ../../, so
  # vendor through the module cache: the hash then covers the external
  # modules only and not this tree.
  proxyVendor = true;
  vendorHash = "sha256-3ctDASoGZVxIpVUF9Gdtmmf5YQZ8vCxy3Dt4xRJnabs=";

  env = {
    CGO_ENABLED = "0";
    GORISCV64 = if rvv then "rva23u64" else "rva20u64";
  };
  tags = [ "grpcnotrace" ];
  ldflags = [
    "-s"
    "-w"
  ];

  # The generated collector module has no tests; the profiler's own tests
  # need a kernel with eBPF and run in the upstream CI.
  doCheck = false;

  postInstall = ''
    mv $out/bin/collector $out/bin/otelcol-ebpf-profiler
    install -Dm644 ../files/otelcol-ebpf-profiler.service \
      $out/lib/systemd/system/otelcol-ebpf-profiler.service
    substituteInPlace $out/lib/systemd/system/otelcol-ebpf-profiler.service \
      --replace-fail /usr/bin/otelcol-ebpf-profiler $out/bin/otelcol-ebpf-profiler
    install -Dm644 ../files/config.yaml $out/share/otelcol-ebpf-profiler/config.yaml

    licenses=$out/share/licenses/otelcol-ebpf-profiler
    install -Dm644 ../../LICENSE $licenses/LICENSE
    install -Dm644 ../../support/ebpf/LICENSE $licenses/LICENSE.eBPF-GPL-2.0
    # The tree's LICENSES directory, without hidden directories that came along.
    tar -C ../.. -cf - --exclude='.*' LICENSES | tar -C $licenses -xf -
    # The license files of the Go modules linked into the binary, whose names
    # vary in case (LICENSE, License.md, license).
    shopt -s nocaseglob
    go list -tags grpcnotrace -deps \
      -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Dir}}{{end}}{{end}}' . |
      sort -u |
      while read -r path dir; do
        [[ $path == go.opentelemetry.io/ebpf-profiler ]] && continue
        for f in "$dir"/licen[cs]e* "$dir"/copying* "$dir"/notice*; do
          [[ -f $f ]] || continue
          install -Dm644 "$f" "$licenses/modules/$path/''${f##*/}"
        done
      done
    shopt -u nocaseglob
  '';

  doInstallCheck = stdenv.buildPlatform.canExecute stdenv.hostPlatform;
  # The rvv build runs only where the CPU has the vector extension.
  installCheckPhase = ''
    runHook preInstallCheck
    isa=$(sed -n 's/^isa[[:space:]]*: rv64\([a-z]*\).*/\1/p' /proc/cpuinfo | head -n 1)
    if ${lib.boolToString rvv} && [[ $isa != *v* ]]; then
      echo "No vector extension on this CPU: skipping the run test"
    else
      $out/bin/otelcol-ebpf-profiler --version
      $out/bin/otelcol-ebpf-profiler validate \
        --config $out/share/otelcol-ebpf-profiler/config.yaml \
        --feature-gates=+service.profilesSupport
    fi
    runHook postInstallCheck
  '';

  meta = {
    description =
      "OpenTelemetry Collector with the eBPF profiler for riscv64"
      + lib.optionalString rvv " with RVV 1.0 (GORISCV64=rva23u64)";
    homepage = "https://github.com/DaveWK/opentelemetry-ebpf-profiler";
    # The collector and profiler, the eBPF programs, and the Go modules.
    license = with lib.licenses; [
      asl20
      gpl2Only
      bsd2
      bsd3
      isc
      mit
      mpl20
    ];
    platforms = [ "riscv64-linux" ];
    mainProgram = "otelcol-ebpf-profiler";
  };
}
