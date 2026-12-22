#!/bin/bash
# Build containers of the emulated jobs in
# .forgejo/workflows/riscv64-packages-emulated.yml, run through podman-remote
# on the runner host. A cancelled job leaves its container running on the
# host, so each container carries the label
# otelcol-ebpf-profiler-ci=REPOSITORY.JOB (GITHUB_REPOSITORY with every
# character other than letters, digits, '.', '_' and '-' made '-'), a name
# with the run id, and a hard time limit, and the job's first step removes
# the stopped containers that earlier runs of the same job left.
#
#   ci-container.sh clean JOB
#       Remove JOB's exited and never-started containers; list any still
#       running (they stop at their time limit).
#   ci-container.sh run JOB IMAGE_ID IN_DIR OUT_DIR [OPTION...] -- COMMAND...
#       Create a riscv64 container of IMAGE_ID with the podman create
#       options OPTION, copy IN_DIR to /build in it, run COMMAND attached,
#       require a clean exit, and copy /build/out to OUT_DIR. The container
#       is removed on exit.
#
# CI_CONTAINER_TIMEOUT is the time limit in seconds (default 10800, 180
# minutes: below the jobs' 210 timeout-minutes less the steps before it).
set -euo pipefail
label=otelcol-ebpf-profiler-ci
repo=${GITHUB_REPOSITORY:?}
repo=${repo//[^A-Za-z0-9._-]/-}

usage() {
  sed -n '/^#   ci-container.sh clean/,/is removed on exit/p' "$0" >&2
  exit 2
}

clean() {
  local job=$1 ids running
  ids=$(podman-remote ps -a --filter "label=$label=$repo.$job" \
    --filter status=exited --filter status=created --format '{{.ID}}')
  for id in $ids; do
    podman-remote rm "$id"
  done
  running=$(podman-remote ps --filter "label=$label=$repo.$job" \
    --format '{{.Names}} started {{.RunningFor}}')
  if [ -n "$running" ]; then
    echo "still running, until its time limit:" >&2
    echo "$running" >&2
  fi
}

run() {
  local job=$1 image=$2 in=$3 out=$4 name state status=0
  shift 4
  local opts=()
  while [ "$#" -gt 0 ] && [ "$1" != -- ]; do
    opts+=("$1")
    shift
  done
  [ "$#" -gt 1 ] || usage
  shift
  name="otelcol-ci-$job-${GITHUB_RUN_ID:?}-${GITHUB_RUN_ATTEMPT:-1}"
  cid=$(podman-remote create --platform linux/riscv64 --pull=never \
    --timeout "${CI_CONTAINER_TIMEOUT:-10800}" --name "$name" \
    --label "$label=$repo.$job" "${opts[@]}" "$image" "$@")
  trap 'podman-remote rm -f "$cid" >/dev/null' EXIT
  podman-remote cp "$in" "$cid:/build"
  podman-remote start --attach "$cid" || status=$?
  # The attached stream can end before the container does; the container
  # still stops at its time limit.
  podman-remote wait "$cid" >/dev/null
  state=$(podman-remote inspect "$cid" \
    --format '{{.State.Status}} {{.State.ExitCode}} {{.State.OOMKilled}}')
  echo "start --attach exit status $status; container status, exit" \
    "code, OOM-killed: $state"
  [ "$state" = "exited 0 false" ]
  podman-remote cp "$cid:/build/out" "$out"
}

[ "$#" -ge 2 ] || usage
case $1 in
  clean) [ "$#" = 2 ] || usage; clean "$2" ;;
  run) [ "$#" -ge 7 ] || usage; shift; run "$@" ;;
  *) usage ;;
esac
