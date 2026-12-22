#!/bin/bash
# Run in the Arch Linux RISC-V build root (archriscv.Containerfile), started
# as root with the PKGBUILD and its Source0 in /build. Builds the split
# package as the user builder, puts it in /build/out, and runs namcap, which
# fails the build on an error; namcap's report goes in out/namcap.txt.
set -euo pipefail
if [ "$(id -u)" = 0 ]; then
  chown -R builder:builder /build
  # Drop to builder with setpriv, which needs no PAM setup.
  exec setpriv --reuid=builder --regid=builder --init-groups \
    env HOME=/home/builder USER=builder LOGNAME=builder bash "$0" "$@"
fi
cd /build
uname -m
pacman -Q go namcap pacman
makepkg --noconfirm --cleanbuild
mkdir out
mv ./*.pkg.tar.zst out/
namcap PKGBUILD out/*.pkg.tar.zst | tee out/namcap.txt
if grep -q ' E: ' out/namcap.txt; then
  exit 1
fi
