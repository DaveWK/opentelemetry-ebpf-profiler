#!/bin/bash
# Run in the Fedora 45 riscv64 build root (fedora45-riscv64.Containerfile),
# started as root with the source RPMs in /build/srpms and their specs and
# the rpmlintrc in /build/specs. Rebuilds the source RPMs as the user builder,
# puts the binary and source RPMs in /build/out, and runs rpmlint on them.
set -euo pipefail
if [ "$(id -u)" = 0 ]; then
  chown -R builder:builder /build
  # setpriv rather than runuser, which needs a PAM setup this root lacks.
  exec setpriv --reuid=builder --regid=builder --init-groups \
    env HOME=/home/builder USER=builder LOGNAME=builder bash "$0" "$@"
fi
cd /build
uname -m
rpm -q golang go-rpm-macros go-vendor-tools askalono-cli rpmlint
for srpm in srpms/*.src.rpm; do
  rpmbuild --rebuild --define "_topdir $HOME/rpmbuild" "$srpm"
done
mkdir out
cp -p "$HOME"/rpmbuild/RPMS/*/*.rpm srpms/*.src.rpm out/
rpmlint --version
rpmlint -r specs/otelcol-ebpf-profiler.rpmlintrc out/*.rpm specs/*.spec
