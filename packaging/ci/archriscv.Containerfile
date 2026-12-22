# Arch Linux RISC-V build root for the Arch package job of
# .forgejo/workflows/riscv64-packages-emulated.yml. BASE is the archriscv
# root file system image the workflow imports after checking its SHA-256;
# everything here runs through the host's qemu-riscv64 binfmt registration.
# pacman's sandbox does not work under user-mode emulation, so it is turned
# off. The package cache is removed by hand: pacman -Scc --noconfirm keeps
# it, as its prompt defaults to no.
# A cancelled CI job does not stop a podman-remote build on the host, so the
# long install has a time limit (25 minutes; 6 minutes on the CI runner).
ARG BASE
FROM ${BASE}
RUN set -e; \
    sed -i 's/^#\?DisableSandbox.*/DisableSandbox/' /etc/pacman.conf; \
    grep -q '^DisableSandbox' /etc/pacman.conf || \
        sed -i '/^\[options\]/a DisableSandbox' /etc/pacman.conf; \
    pacman-key --init; \
    pacman-key --populate; \
    timeout -k 60 1500 \
        pacman -Syu --noconfirm --needed base-devel git go namcap; \
    rm -rf /var/cache/pacman/pkg/*; \
    test -z "$(ls -A /var/cache/pacman/pkg)"; \
    useradd -m builder; \
    pacman -Q go namcap pacman
