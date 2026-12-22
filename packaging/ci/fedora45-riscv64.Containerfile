# Fedora 45 riscv64 build root for the binary RPM job of
# .forgejo/workflows/riscv64-packages-emulated.yml. BASE is Fedora's riscv64
# container image, Fedora-Container-Base-Generic from alt/risc-v/release/45,
# which the workflow loads after checking its SHA-256. The build requirements
# come from Fedora's riscv64 Koji (fedora-riscv64.repo) alone: --repo leaves
# out the image's own enabled repositories, fedora-staging (priority 98,
# which outranks ours at the default 99) and fedora (99). The Koji packages
# are not signed, so only HTTPS authenticates them. Everything here runs through
# the host's qemu-riscv64 binfmt registration. Build with
# --platform linux/riscv64 and this directory as the context.
#
# The root holds the specs' build requirements, including the dynamic ones of
# %go_vendor_license_buildrequires (askalono-cli), so the RPMs build offline.
#
# A cancelled CI job does not stop a podman-remote build on the host, so the
# long install has a time limit (25 minutes; under 4 minutes in a local
# emulated build).
ARG BASE
FROM ${BASE}
COPY fedora-riscv64.repo /etc/yum.repos.d/fedora-riscv64.repo
RUN timeout -k 60 1500 dnf -y --repo=fedora-riscv64 \
        --setopt=install_weak_deps=False --nodocs \
        install @buildsys-build askalono-cli golang go-rpm-macros \
        go-vendor-tools rpmlint shadow-utils systemd-rpm-macros \
    && dnf clean all \
    && useradd -m builder \
    && rpm -q golang go-vendor-tools askalono-cli rpmlint
