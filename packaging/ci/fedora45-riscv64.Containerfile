# Fedora 45 riscv64 build root for the binary RPM job of
# .forgejo/workflows/riscv64-packaging.yml. Fedora publishes no riscv64
# container image, so an x86_64 Fedora 45 container installs the root from
# Fedora's riscv64 repository (fedora-riscv64.repo). The riscv64 scriptlets,
# and everything in the final stage, run through the host's qemu-riscv64
# binfmt registration. Build with --platform linux/riscv64 and this directory
# as the context.
#
# The root holds the specs' build requirements, including the dynamic ones of
# %go_vendor_license_buildrequires (askalono-cli), so the RPMs build offline.
FROM --platform=linux/amd64 registry.fedoraproject.org/fedora:45@sha256:dc0bbd41d6b4dd39a4e82d24c562976e80c5f9bd0a15ea80f3f649fc6cea824d AS bootstrap
COPY fedora-riscv64.repo /riscv64.repos.d/fedora-riscv64.repo
RUN dnf -y --use-host-config --setopt=reposdir=/riscv64.repos.d \
        --forcearch=riscv64 --releasever=45 --installroot=/sysroot \
        --setopt=install_weak_deps=False --nodocs \
        install @buildsys-build askalono-cli golang go-rpm-macros \
        go-vendor-tools rpmlint shadow-utils systemd-rpm-macros \
    && dnf --installroot=/sysroot clean all

FROM scratch
COPY --from=bootstrap /sysroot/ /
RUN useradd -m builder && rpm -q golang go-vendor-tools askalono-cli rpmlint
