# Generated from otelcol-ebpf-profiler.spec by make-rvv-spec.py; edit that
# spec instead. The two differ only in this header and the rvv bcond.
# Snapshot of the riscv64 branch of the fork. Update commit and commitdate
# together, then make the vendor tarball for the new commit with
# packaging/make-vendor-tarball.sh (see packaging/README.md).
%global commit 6f91d3d026ded32d02c836d9f9bb2ffaf5b41ca3
%global commitdate 20261220
%global shortcommit %{sub %{commit} 1 7}
%global archivecommit %{sub %{commit} 1 12}
# Collector version of packaging/collector/manifest.yaml.
%global collector_version 0.166.0

# rvv 1 makes the otelcol-ebpf-profiler-rvv package. Both packages install
# the same paths, which one RPM build cannot hold twice, so each variant is its
# own build. otelcol-ebpf-profiler-rvv.spec is this spec with rvv 1, written by
# packaging/fedora/make-rvv-spec.py: edit this spec, then run the script.
%bcond rvv 1

# The rvv package is built for RVA23U64. With Go 1.27 that emits RV64GC plus
# Zba, Zbb, Zbs, Zicond and V only: see packaging/README.md.
%if %{with rvv}
%global goriscv64 rva23u64
%else
%global goriscv64 rva20u64
%endif

%global common_description %{expand:The OpenTelemetry Collector built with the OpenTelemetry eBPF profiler: a
whole-system, low-overhead sampling profiler that exports profiles over OTLP.
This build comes from a fork of the profiler that adds riscv64 support, and
carries the components of the upstream otelcol-ebpf-profiler distribution.}

%if %{with rvv}
%global variant_description %{expand:This package is built with GORISCV64=rva23u64 and needs the vector extension
(RVV 1.0) and Zba, Zbb, Zbs and Zicond, such as the SpacemiT K1 of the Orange
Pi R2S. It does not run on CPUs without the vector extension; install
otelcol-ebpf-profiler there.}
%else
%global variant_description %{expand:This package is built for the RVA20U64 profile (RV64GC) and runs on every
riscv64 Linux system, such as the StarFive VisionFive 2. The Go runtime still
uses vector and Zbb instructions on the few paths where it checks for them at
run time.}
%endif

%global pkgbase otelcol-ebpf-profiler
Name:           %{pkgbase}%{?with_rvv:-rvv}
Version:        %{collector_version}^%{commitdate}git%{shortcommit}
Release:        1%{?dist}
%if %{with rvv}
Summary:        OpenTelemetry Collector with the eBPF profiler for riscv64 with RVV 1.0
%else
Summary:        OpenTelemetry Collector with the eBPF profiler for riscv64
%endif

# The collector and profiler are Apache-2.0, the eBPF programs embedded in
# the binary are GPL-2.0-only, and the rest are the vendored Go modules;
# %%go_vendor_license_check in %%check verifies the expression.
License:        Apache-2.0 AND GPL-2.0-only AND BSD-2-Clause AND BSD-3-Clause AND ISC AND MIT AND MPL-2.0
URL:            https://github.com/DaveWK/opentelemetry-ebpf-profiler
Source0:        %{url}/archive/%{commit}/opentelemetry-ebpf-profiler-%{archivecommit}.tar.gz
# Made by packaging/make-vendor-tarball.sh from the same commit and attached
# to the GitHub release of the snapshot, tagged riscv64-<shortcommit>.
Source1:        %{url}/releases/download/riscv64-%{shortcommit}/otelcol-ebpf-profiler-vendor-%{archivecommit}.tar.xz
# License detection settings for go-vendor-tools.
Source2:        go-vendor-tools.toml

# The profiler and its prebuilt eBPF blob in this tree target riscv64; the
# upstream project already packages amd64 and arm64.
ExclusiveArch:  riscv64

# The binary is built with -trimpath so that it carries no build paths;
# debugedit then finds no sources to put in a debugsource package.
%undefine _debugsource_packages
%if %{with rvv}
# Both variants install /usr/bin/otelcol-ebpf-profiler. A distinct name for
# the rvv binary's debug file keeps the two debuginfo packages from
# conflicting. The suffix replaces the default one of _unique_debug_names,
# which is turned off so that find-debuginfo gets one suffix only.
# Per-subpackage debuginfo matches debug files by the default name only, and
# this spec has no subpackages, so do without it.
%undefine _unique_debug_names
%global _find_debuginfo_opts --unique-debug-suffix "-rvv-%{VERSION}-%{RELEASE}.%{_arch}"
%undefine _debuginfo_subpackages
%endif

BuildRequires:  golang >= 1.26.9
BuildRequires:  go-rpm-macros
BuildRequires:  go-vendor-tools
BuildRequires:  systemd-rpm-macros

%if %{with rvv}
Provides:       %{pkgbase} = %{version}-%{release}
Conflicts:      %{pkgbase}-generic
%else
Provides:       %{pkgbase}-generic = %{version}-%{release}
Conflicts:      %{pkgbase}-rvv
%endif

%description
%{common_description}

%{variant_description}

%prep
%autosetup -n opentelemetry-ebpf-profiler-%{commit} -a 1
# The vendor tarball leaves out this module itself; build it from this tree.
ln -s ../../../.. packaging/collector/vendor/go.opentelemetry.io/ebpf-profiler
cp -p packaging/README.md README.packaging.md
# modules.txt is installed as a license file and yields the bundled()
# provides. Leave out the block of this tree's own module, which is not
# bundled: its header, a local replacement the provides generator cannot
# parse, and its package lines up to the next module header. go build needs
# the unchanged file in vendor/, so this is a copy.
mkdir -p _build
sed '/^# go\.opentelemetry\.io\/ebpf-profiler /,/^# /{/^# /!d;/^# go\.opentelemetry\.io\/ebpf-profiler /d}' \
    packaging/collector/vendor/modules.txt > _build/modules.txt

%generate_buildrequires
%go_vendor_license_buildrequires -c %{S:2}

%build
%global gomodulesmode GO111MODULE=on
export GOTOOLCHAIN=local GOPROXY=off GOFLAGS="-mod=vendor -trimpath"
export GO_BUILDTAGS="grpcnotrace netgo osusergo"
export GORISCV64=%{goriscv64}
cd packaging/collector
%gobuild -o ../../_build/otelcol-ebpf-profiler .

%install
# The license files of this tree and of the vendored modules, the copy of
# modules.txt from %%prep, and the tree's LICENSES directory without the
# hidden directories that came along with some modules' license files.
%go_vendor_license_install -c %{S:2} -M
licensedir=%{_defaultlicensedir}/%{name}
install -pm 0644 _build/modules.txt %{buildroot}${licensedir}/modules.txt
tar -cf - --exclude='.*' LICENSES | tar -C %{buildroot}${licensedir} -xf -
echo "%%license ${licensedir}/modules.txt" >>%{go_vendor_license_filelist}
echo "%%license ${licensedir}/LICENSES" >>%{go_vendor_license_filelist}
install -Dpm 0755 _build/otelcol-ebpf-profiler %{buildroot}%{_bindir}/otelcol-ebpf-profiler
install -Dpm 0644 packaging/files/otelcol-ebpf-profiler.service %{buildroot}%{_unitdir}/otelcol-ebpf-profiler.service
install -Dpm 0644 packaging/files/config.yaml %{buildroot}%{_sysconfdir}/otelcol-ebpf-profiler/config.yaml

%check
%go_vendor_license_check -c %{S:2}
run=1
%if %{with rvv}
# Run the RVV build only where the CPU has the vector extension.
isa=$(sed -n 's/^isa[[:space:]]*: rv64\([a-z]*\).*/\1/p' /proc/cpuinfo | head -n 1)
case "$isa" in
*v*) ;;
*) echo "No vector extension on this CPU: skipping the run test"; run=0 ;;
esac
%endif
if [ "$run" = 1 ]; then
    _build/otelcol-ebpf-profiler --version
    _build/otelcol-ebpf-profiler validate \
        --config packaging/files/config.yaml --feature-gates=+service.profilesSupport
fi

%post
%systemd_post otelcol-ebpf-profiler.service

%preun
%systemd_preun otelcol-ebpf-profiler.service

%postun
%systemd_postun_with_restart otelcol-ebpf-profiler.service

%files -f %{go_vendor_license_filelist}
%doc README.md README.packaging.md
%{_bindir}/otelcol-ebpf-profiler
%{_unitdir}/otelcol-ebpf-profiler.service
%dir %{_sysconfdir}/otelcol-ebpf-profiler
%config(noreplace) %{_sysconfdir}/otelcol-ebpf-profiler/config.yaml

%changelog
* Sun Dec 20 2026 DaveWK <DaveWK225@protonmail.com> - 0.166.0^20261220git6f91d3d-1
- Initial package
