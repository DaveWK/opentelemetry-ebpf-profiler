#!/usr/bin/env bash
# Builds the Go module vendor tarball the Fedora RPM builds from, so that the
# package build needs no network access.
#
#   packaging/make-vendor-tarball.sh [COMMIT [OUTDIR]]
#
# COMMIT defaults to HEAD and OUTDIR to the current directory. The tarball is
# made from `git archive COMMIT`, so it matches the source archive of that
# commit, and holds packaging/collector/vendor/ without the vendored copy of
# go.opentelemetry.io/ebpf-profiler itself: the spec links that path to the
# source tree, so the package builds this tree's code and not a copy.
# Output: OUTDIR/otelcol-ebpf-profiler-vendor-<first 12 hex digits>.tar.xz
# Needs git, go, tar and xz, and network access to the Go module proxy.
set -euo pipefail

commit="$(git rev-parse --verify "${1:-HEAD}^{commit}")"
outdir="$(cd "${2:-.}" && pwd)"
short="${commit:0:12}"
mtime="$(git log -1 --format=%ct "${commit}")"
out="${outdir}/otelcol-ebpf-profiler-vendor-${short}.tar.xz"

work="$(mktemp -d)"
trap 'chmod -R u+w "${work}"; rm -rf "${work}"' EXIT

git archive --format=tar "${commit}" | tar -C "${work}" -xf -
(
	cd "${work}/packaging/collector"
	GOFLAGS=-modcacherw GOTOOLCHAIN=local go mod vendor
	rm -rf vendor/go.opentelemetry.io/ebpf-profiler
)

tar -C "${work}" --sort=name --mtime="@${mtime}" --owner=0 --group=0 \
	--numeric-owner --format=gnu -cf - packaging/collector/vendor |
	xz -T1 -9 >"${out}"
echo "${out}"
