#!/usr/bin/env python3
"""Report which RISC-V extensions a riscv64 binary's code uses.

The script disassembles the executable sections with llvm-objdump several
times. The base pass enables RV64GC only; every instruction it cannot decode
needs an extension. Each further pass enables RV64GC plus one extension, and
the instructions that pass decodes are counted for that extension. Finally a
pass with the extensions given in --allow finds instructions outside that set,
and the script exits with status 1 if there are any.

Counts are static: an instruction in a code path that the Go runtime only
takes after detecting the extension at run time is still counted. The report
names the functions holding each extension's instructions so such paths can
be told apart.

Usage: check-isa.py [--allow EXT,...] [--top N] BINARY
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import re
import shutil
import subprocess
import sys

BASE = ["m", "a", "f", "d", "c", "zicsr", "zifencei"]

# Extensions the attribution passes look for, beyond RV64GC, each with the
# extensions it builds on: llvm-objdump enables those implicitly (Zvbb implies
# Zve32x), so an extension is credited only with instructions the pass decodes
# beyond its context (Zbkb beyond Zbb, vector crypto beyond V).
CANDIDATES: dict[str, list[str]] = {
    "v": [],
    "zba": [],
    "zbb": [],
    "zbs": [],
    "zbc": [],
    "zbkb": ["zbb"],
    "zicond": [],
    "zfa": [],
    "zfh": [],
    "zcb": [],
    "zcmop": [],
    "zimop": [],
    "zawrs": [],
    "zacas": [],
    "zabha": [],
    "zihintntl": [],
    "zihintpause": [],
    "zicbom": [],
    "zicbop": [],
    "zicboz": [],
    "zvbb": ["v"],
    "zvbc": ["v"],
    "zvkned": ["v"],
    "zvknhb": ["v"],
}

SYMBOL = re.compile(r"^[0-9a-f]+ <(.*)>:$")
INSN = re.compile(r"^\s*([0-9a-f]+):\s+(\S+)")


def undecoded(objdump: str, binary: str, extensions: list[str]) -> dict[int, str]:
    """Return {address: function} for every instruction llvm-objdump cannot
    decode with RV64GC plus the given extensions enabled."""
    mattr = ",".join("+" + e for e in BASE + extensions)
    cmd = [objdump, "-d", "--no-show-raw-insn", "--mattr=" + mattr, binary]
    result: dict[int, str] = {}
    function = "?"
    with subprocess.Popen(
        cmd, stdout=subprocess.PIPE, text=True, bufsize=1 << 20
    ) as proc:
        assert proc.stdout is not None
        for line in proc.stdout:
            m = SYMBOL.match(line)
            if m:
                function = m.group(1)
                continue
            m = INSN.match(line)
            if m and m.group(2) == "<unknown>":
                result[int(m.group(1), 16)] = function
    if proc.returncode != 0:
        sys.exit(f"{' '.join(cmd)} failed with status {proc.returncode}")
    return result


def has_symtab(objdump: str, binary: str) -> bool:
    """Whether the binary has a symbol table to name functions with."""
    headers = subprocess.run(
        [objdump, "-h", binary], check=True, capture_output=True, text=True
    )
    return ".symtab" in headers.stdout


def summarize(addresses: dict[int, str], top: int) -> str:
    if top == 0:
        return "no symbol table, functions unknown"
    functions = collections.Counter(addresses.values())
    parts = [f"{name} ({count})" for name, count in functions.most_common(top)]
    if len(functions) > top:
        parts.append(f"... {len(functions) - top} more")
    return "; ".join(parts)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("binary")
    parser.add_argument(
        "--allow", default="", help="comma-separated extensions allowed beyond RV64GC"
    )
    parser.add_argument(
        "--top", type=int, default=6, help="functions listed per extension"
    )
    parser.add_argument(
        "--objdump", default=shutil.which("llvm-objdump") or "llvm-objdump"
    )
    args = parser.parse_args()
    allowed = [e for e in args.allow.split(",") if e]
    if not has_symtab(args.objdump, args.binary):
        args.top = 0

    passes = {"": []} | {e: [*ctx, e] for e, ctx in CANDIDATES.items()}
    if allowed:
        passes["allowed"] = allowed
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futures = {
            k: pool.submit(undecoded, args.objdump, args.binary, v)
            for k, v in passes.items()
        }
        results = {k: f.result() for k, f in futures.items()}

    base = results[""]
    print(f"{args.binary}")
    print(f"  instructions outside RV64GC: {len(base)}")
    explained: set[int] = set()
    for ext, ctx in CANDIDATES.items():
        before = results[ctx[0]] if ctx else base
        decoded = {a: f for a, f in before.items() if a not in results[ext]}
        if not decoded:
            continue
        explained.update(decoded)
        print(f"  {ext}: {len(decoded)}: {summarize(decoded, args.top)}")
    rest = {a: f for a, f in base.items() if a not in explained}
    if rest:
        print(
            f"  not decoded by any checked extension: {len(rest)}: {summarize(rest, args.top)}"
        )
    if not allowed:
        return 0
    outside = results["allowed"]
    print(f"  outside RV64GC + {','.join(allowed)}: {len(outside)}")
    if outside:
        print(f"    {summarize(outside, args.top)}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
