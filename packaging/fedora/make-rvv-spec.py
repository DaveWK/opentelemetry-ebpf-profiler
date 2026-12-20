#!/usr/bin/env python3
"""Write otelcol-ebpf-profiler-rvv.spec from otelcol-ebpf-profiler.spec.

The rvv spec is the main spec with "%bcond rvv 1" in place of "%bcond rvv 0"
and a header that says so; COPR and other builders that take a spec file and
no --with option build it as is. Edit the main spec only, then run

    packaging/fedora/make-rvv-spec.py

With --check, write nothing and exit with status 1 if the committed rvv spec
differs from what the script would write.
"""

from __future__ import annotations

import argparse
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
MAIN = HERE / "otelcol-ebpf-profiler.spec"
RVV = HERE / "otelcol-ebpf-profiler-rvv.spec"
HEADER = (
    "# Generated from otelcol-ebpf-profiler.spec by make-rvv-spec.py; edit that\n"
    "# spec instead. The two differ only in this header and the rvv bcond.\n"
)


def rvv_spec(main: str) -> str:
    lines = main.splitlines(keepends=True)
    hits = [i for i, line in enumerate(lines) if line == "%bcond rvv 0\n"]
    if len(hits) != 1:
        sys.exit(f"{MAIN.name}: expected one '%bcond rvv 0' line, found {len(hits)}")
    lines[hits[0]] = "%bcond rvv 1\n"
    return HEADER + "".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--check",
        action="store_true",
        help="compare with the committed rvv spec instead of writing it",
    )
    args = parser.parse_args()
    want = rvv_spec(MAIN.read_text())
    if args.check:
        have = RVV.read_text() if RVV.exists() else ""
        if have != want:
            sys.exit(f"{RVV.name} is out of date: run {pathlib.Path(__file__).name}")
        print(f"{RVV.name} matches {MAIN.name}")
        return
    RVV.write_text(want)
    print(f"wrote {RVV}")


if __name__ == "__main__":
    main()
