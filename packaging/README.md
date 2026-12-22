# riscv64 packages of otelcol-ebpf-profiler

This directory packages the OpenTelemetry Collector with this tree's eBPF
profiler (`otelcol-ebpf-profiler`) for riscv64 Linux:

| Format | Files | Packages |
|---|---|---|
| Fedora 45 RPM | [`fedora/otelcol-ebpf-profiler.spec`](fedora/otelcol-ebpf-profiler.spec), [`fedora/otelcol-ebpf-profiler-rvv.spec`](fedora/otelcol-ebpf-profiler-rvv.spec) | `otelcol-ebpf-profiler`, `otelcol-ebpf-profiler-rvv` |
| Nix | [`../flake.nix`](../flake.nix), [`nix/package.nix`](nix/package.nix) | `otelcol-ebpf-profiler`, `otelcol-ebpf-profiler-rvv` |
| Arch Linux RISC-V | [`arch/PKGBUILD`](arch/PKGBUILD), [`arch/.SRCINFO`](arch/.SRCINFO) | split package: `otelcol-ebpf-profiler`, `otelcol-ebpf-profiler-rvv` |

Every package installs the same files:

| Path | Content |
|---|---|
| `/usr/bin/otelcol-ebpf-profiler` | the collector |
| `/usr/lib/systemd/system/otelcol-ebpf-profiler.service` | systemd unit, disabled by default |
| `/etc/otelcol-ebpf-profiler/config.yaml` | example configuration, kept on upgrade |
| `/usr/share/licenses/<package>/` | `LICENSE` (Apache-2.0), the eBPF programs' GPL-2.0 license, the tree's `LICENSES/` directory and the license files of the Go modules in the binary |

Nix installs the same files under its store path; the example configuration is
in `share/otelcol-ebpf-profiler/config.yaml` there.

## The two variants

| Package | `GORISCV64` | Needs | Example board |
|---|---|---|---|
| `otelcol-ebpf-profiler` | `rva20u64` | RV64GC | StarFive VisionFive 2 (JH7110) |
| `otelcol-ebpf-profiler-rvv` | `rva23u64` | RV64GC, V (RVV 1.0), Zba, Zbb, Zbs, Zicond | Orange Pi R2S (SpacemiT K1) |

The two packages install the same paths, so each conflicts with the other, and
the RVV package also provides `otelcol-ebpf-profiler`.

### What the RVV variant changes

Not much, and almost none of it is vector code. Go 1.27 uses the vector
extension in five hand-written assembly routines only: `internal/bytealg`
(`Compare`, `Equal`, `IndexByte`), `internal/chacha8rand` (the runtime's
random number generator) and `crypto/internal/fips140/subtle` (`XORBytes`).
In a `rva20u64` build these routines check `internal/cpu.RISCV64.HasV`, which
the runtime fills from the `riscv_hwprobe` system call, and take the vector
path when the CPU has V. In a `rva23u64` build `runtime/asm_riscv64.h` defines
`hasV` and the routines use the vector path without the check. The Go
compiler itself emits no vector instructions at any level.

What `GORISCV64` does in Go 1.27 (`src/internal/buildcfg/cfg.go`,
`src/runtime/asm_riscv64.h`, `src/cmd/compile/internal/ssagen/intrinsics.go`,
`src/cmd/compile/internal/ssa/_gen/RISCV64.rules`,
`src/cmd/internal/obj/riscv/obj.go`):

- `rva22u64` and up: the compiler and assembler use Zba (`sh1add`, `sh2add`,
  `sh3add`, `add.uw`), Zbb (`andn`, `orn`, `xnor`, `rol`, `ror`, `rev8`,
  `sext.b`, `sext.h`, `zext.h`, `min`, `max`, `clz`, `ctz`, `cpop`) without
  run-time checks. The level also allows Zbs, but neither the compiler nor
  any assembly in Go 1.27 uses it. At `rva20u64` the `math/bits` population
  count uses `cpop` behind a run-time Zbb check.
- `rva23u64` adds: V without run-time checks in the five routines above, and
  Zicond (`czero.eqz`, `czero.nez`) for `crypto/internal/constanttime.Select`.
  `asm_riscv64.h` also defines `hasZfa`, but nothing uses it.

`rva23u64` is the RVA23 profile, which the SpacemiT K1 does not implement in
full: the K1's device tree lists `i m a f d c b v zic64b zicbom zicbop zicboz
zicntr zicond zicsr zifencei zihintpause zihpm zfh zba zbb zbc zbs zkt zvfh
zvkt` and no Zfa, Zcb, Zimop, Zcmop, Zawrs or Zvbb. What matters is the code
Go emits, and [`check-isa.py`](check-isa.py) shows that it stays inside the
K1's list. Counts for the collector built with Go 1.27.5 (instructions that
need an extension beyond RV64GC). The Zba and Zbb counts of the `rva23u64`
build differ by a few dozen between the Fedora, Arch and Nix builds, which
link differently:

| Extension | `rva20u64` build | `rva23u64` build |
|---|---|---|
| V | 213, in the 5 routines, behind the run-time check | 213, the same instructions, no check |
| Zba | 0 | about 13,700 |
| Zbb | 43 (`cpop` behind the run-time check) | about 14,500 |
| Zbs | 0 | 0 |
| Zicond | 0 | 26, in RSA and ML-DSA code |
| anything else | 0 | 0 |

So on an Orange Pi R2S the generic package already runs the same vector code.
The RVV package saves a load and a branch per call of those routines and uses
Zba and Zbb throughout (about 28,000 instructions, mostly address arithmetic,
zero extension and rotations in hashing and compression code). Nobody has
measured the difference on hardware yet; expect it to be small. The package is
named `-rvv` because it needs the vector extension: it dies with SIGILL on
CPUs without V (checked with QEMU), so install the generic package there.

A newer Go may emit more at `rva23u64` (Zfa or Zcb, say), which the K1 lacks.
After changing the Go version, run the check on the new binary:

```sh
packaging/check-isa.py \
    --allow zba,zbb,zbs,zbc,v,zicond,zicbom,zicbop,zicboz,zihintpause,zfh,zvfh \
    /usr/bin/otelcol-ebpf-profiler
```

It needs `llvm-objdump` and exits with status 1 if any instruction falls
outside RV64GC and the allowed extensions.

## How the collector is built

[`collector/manifest.yaml`](collector/manifest.yaml) is an OpenTelemetry
Collector Builder manifest with the components of the upstream
[otelcol-ebpf-profiler distribution](https://github.com/open-telemetry/opentelemetry-collector-releases/tree/main/distributions/otelcol-ebpf-profiler)
of collector 0.166.0, the collector version this tree's `go.mod` uses. It
replaces `go.opentelemetry.io/ebpf-profiler` with this source tree (`../../`),
so the binary carries this tree's riscv64 code. `otelcol-ebpf-profiler
components` still reports the profiler module as `v0.0.202645`, the version
the manifest names; the code is this tree's.

The Go sources the builder generates (`main.go`, `components.go`, `go.mod`,
`go.sum`) are committed next to the manifest, so the package builds do not
run the builder. Regenerate them after changing the manifest or the root
`go.mod` (needs network access):

```sh
packaging/generate-collector.sh
```

The eBPF programs are not compiled by the package builds: the binary embeds
the committed blob `support/ebpf/tracer.ebpf.riscv64`, as the upstream
releases embed the committed amd64 and arm64 blobs. Rebuild the blob with
`make ebpf` (clang) and commit it when the eBPF code changes.

Linking differs by format, following each distribution's Go rules: the Fedora
and Arch packages build with cgo and the external linker, because Go on
riscv64 can only make position-independent executables that way, and the Nix
package builds with `CGO_ENABLED=0`, like the upstream releases.

## Fedora 45 RPM

Two specs, one per package: `otelcol-ebpf-profiler.spec` makes
`otelcol-ebpf-profiler` and `otelcol-ebpf-profiler-rvv.spec` makes
`otelcol-ebpf-profiler-rvv` (one RPM build cannot install two different files
at the same path). The rvv spec is the main spec with `%bcond rvv 1`, written
by [`fedora/make-rvv-spec.py`](fedora/make-rvv-spec.py). Edit the main spec
only, then regenerate the rvv spec and check that the two agree:

```sh
packaging/fedora/make-rvv-spec.py
packaging/fedora/make-rvv-spec.py --check
```

The build is offline. Source0 is GitHub's archive of the pinned commit,
Source1 a tarball of the vendored Go modules made from the same commit by
[`make-vendor-tarball.sh`](make-vendor-tarball.sh) and attached to the GitHub
release `riscv64-<first 7 of commit>`, and Source2
[`fedora/go-vendor-tools.toml`](fedora/go-vendor-tools.toml). To make the
sources locally and build:

```sh
# Source0, byte for byte as GitHub serves it (spectool -g also fetches it):
git -C <checkout> archive --format=tar \
    --prefix=opentelemetry-ebpf-profiler-<commit>/ <commit> |
    gzip -cn >opentelemetry-ebpf-profiler-<first 12 of commit>.tar.gz
# Source1:
packaging/make-vendor-tarball.sh <commit>
cp packaging/fedora/go-vendor-tools.toml .
for spec in otelcol-ebpf-profiler otelcol-ebpf-profiler-rvv; do
    rpmbuild -bs --define "_sourcedir $PWD" --define "_srcrpmdir $PWD" \
        "packaging/fedora/${spec}.spec"
    mock -r fedora-45-riscv64 --resultdir "results/${spec}" \
        --rebuild "${spec}"-0.166.0^*.src.rpm
done
rpmlint -r packaging/fedora/otelcol-ebpf-profiler.rpmlintrc \
    packaging/fedora/*.spec results/*/*.rpm
```

The Forgejo workflow `.forgejo/workflows/riscv64-packages-emulated.yml`
builds both packages this way, with `rpmbuild --rebuild` instead of mock,
under user-mode emulation in Fedora's riscv64 container image
(`alt/risc-v/release/45/Container`, checked by SHA-256). The build
requirements come from Fedora's riscv64 Koji, whose packages are not signed:
only HTTPS authenticates them.

Licenses follow the Fedora Go guidelines with go-vendor-tools: the build
installs the license files of the tree and of every vendored module,
`%go_vendor_license_check` checks the `License:` tag against them with the
askalono detector, and `go-vendor-tools.toml` names the licenses of the four
files askalono cannot identify. The tree's `LICENSES/` directory is installed
as well, and so is `vendor/modules.txt`, which gives the package
`bundled(golang(...))` provides for every vendored module.

Each variant has its own debuginfo package; the rvv binary's debug file has an
`-rvv` suffix so the two can be installed together.

Install: `sudo dnf install ./otelcol-ebpf-profiler-0.166.0^*.riscv64.rpm`

### Switching between the variants

The two packages conflict, so swap one for the other in one transaction.
Removing the old package disables the service; enable it again:

```sh
sudo dnf swap otelcol-ebpf-profiler otelcol-ebpf-profiler-rvv
sudo systemctl enable --now otelcol-ebpf-profiler.service
```

and back with `sudo dnf swap otelcol-ebpf-profiler-rvv otelcol-ebpf-profiler`
followed by the same `systemctl` command. The configuration in
`/etc/otelcol-ebpf-profiler/` is kept.

### COPR

A COPR project builds the two packages from this repository with two COPR
packages of source type SCM (build method rpkg), one per spec:

| COPR package | Clone URL | Committish | Subdirectory | Spec file |
|---|---|---|---|---|
| `otelcol-ebpf-profiler` | `https://github.com/DaveWK/opentelemetry-ebpf-profiler.git` | `riscv64` | `packaging/fedora` | `otelcol-ebpf-profiler.spec` |
| `otelcol-ebpf-profiler-rvv` | `https://github.com/DaveWK/opentelemetry-ebpf-profiler.git` | `riscv64` | `packaging/fedora` | `otelcol-ebpf-profiler-rvv.spec` |

Source0 and Source1 are fetched by URL, so the release with the vendor tarball
must exist before the build, and Source2 comes from the subdirectory. Choose
the `fedora-45-riscv64` chroot. None of this has been tried on COPR, and
whether COPR offers riscv64 chroots at all is unverified.

## Nix

The flake at the repository root builds both packages for `riscv64-linux`:
natively on riscv64 as `packages.riscv64-linux`, and cross from x86_64-linux
as `legacyPackages.x86_64-linux.cross-riscv64`, which are riscv64 packages
and so not in `packages.x86_64-linux`:

```sh
nix build .#otelcol-ebpf-profiler                    # on riscv64
nix build .#cross-riscv64.otelcol-ebpf-profiler-rvv  # cross from x86_64
nix flake check                                      # both variants
```

`nix flake check` builds the two variants as `checks.<system>`: natively on
riscv64, cross on x86_64. A native build runs the binary after installing it,
the rvv variant only where the CPU has the vector extension.

`overlays.default` adds both packages to a nixpkgs package set. There is no
NixOS module; on NixOS add the package to `systemd.packages` and provide
`/etc/otelcol-ebpf-profiler/config.yaml` with `environment.etc`.

Install on riscv64:

```sh
nix profile add \
    github:DaveWK/opentelemetry-ebpf-profiler/riscv64#otelcol-ebpf-profiler
```

The two packages install the same files, so a profile holds one of them. To
switch, remove one by name and add the other:

```sh
nix profile remove otelcol-ebpf-profiler
nix profile add \
    github:DaveWK/opentelemetry-ebpf-profiler/riscv64#otelcol-ebpf-profiler-rvv
```

On NixOS, put the other package in `systemd.packages` and rebuild.

## Arch Linux RISC-V

`arch/PKGBUILD` builds both packages in one run (`arch=('riscv64')`). The
build downloads the Go modules in `prepare()`. It makes no debug package
(`!debug`): one debug package for the two variants would hold two debug files
at the same path.

```sh
cd packaging/arch
makepkg --syncdeps
namcap PKGBUILD *.pkg.tar.zst
makepkg --printsrcinfo > .SRCINFO
```

Install: `sudo pacman -U otelcol-ebpf-profiler-0.166.0.*-riscv64.pkg.tar.zst`

### Switching between the variants on Arch

Each package conflicts with the other, so installing one with `pacman -U` (or
`pacman -S` from a repository) offers to remove the other; answer `y`. The
service stays enabled, but pacman saves an edited configuration as
`config.yaml.pacsave` and installs the example; put yours back and restart:

```sh
sudo pacman -U otelcol-ebpf-profiler-rvv-0.166.0.*-riscv64.pkg.tar.zst
sudo mv /etc/otelcol-ebpf-profiler/config.yaml.pacsave \
    /etc/otelcol-ebpf-profiler/config.yaml
sudo systemctl restart otelcol-ebpf-profiler.service
```

## Running

Edit `/etc/otelcol-ebpf-profiler/config.yaml` (it sends profiles over OTLP
gRPC to `localhost:4317`, and leaves the collector's own metrics off, whose
default port 8888 a local collector already uses), then:

```sh
sudo systemctl enable --now otelcol-ebpf-profiler.service
```

The service runs as root: the profiler needs `CAP_BPF`, `CAP_PERFMON`,
`CAP_SYS_ADMIN`, `CAP_SYS_PTRACE` and `CAP_SYS_RESOURCE`, and `CAP_SYSLOG` to
read kernel symbol addresses from `/proc/kallsyms`, so the unit narrows the
file system and kernel interfaces instead of the capabilities; each
setting in [`files/otelcol-ebpf-profiler.service`](files/otelcol-ebpf-profiler.service)
says why it is safe. Profiles need the collector feature gate
`service.profilesSupport`, which the unit enables.

## Moving to a newer snapshot

The specs and the PKGBUILD pin a commit of the `riscv64` branch of
<https://github.com/DaveWK/opentelemetry-ebpf-profiler>. A package cannot pin
the commit that holds its own pin, so the pin moves in a commit of its own on
top of the commit it names. To move it:

1. If the root `go.mod` changed, run `generate-collector.sh`, and update
   `vendorHash` in `nix/package.nix` (build once; Nix prints the new hash).
   Commit, and push the commit to the `riscv64` branch.
2. Set `%global commit` and `%global commitdate` in
   `fedora/otelcol-ebpf-profiler.spec`, add a `%changelog` entry, and run
   `fedora/make-rvv-spec.py`.
3. Make the vendor tarball for the new commit with `make-vendor-tarball.sh`
   and attach it to a GitHub release tagged `riscv64-<first 7 of commit>`.
4. Set `_commit` and `pkgver` (`<collector version>.r<git rev-list --count
   <commit>>.g<first 7 of commit>`) in the PKGBUILD, set its `sha256sums` to
   the SHA-256 of the Source0 archive made as above (or run `updpkgsums`, which
   downloads it), and regenerate `.SRCINFO`.
5. Replace `ci/vendor.sha256` with the `sha256sum` line of the new vendor
   tarball; both Forgejo workflows check Source1 against it.
