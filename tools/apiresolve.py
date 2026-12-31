#!/usr/bin/env python3
"""apiresolve - resolve API/symbol names to runtime addresses in a process.

Works like a tiny 'address of kernel32!CreateFileW' for Linux shared objects:
given a process and a library, resolve exported symbols to the VA they occupy
in that process's address space.

Usage:
  apiresolve.py --pid 1234 --module libc.so.6 --symbol malloc
  apiresolve.py --pid 1234 --module libc.so.6 --list       # export table
  apiresolve.py --pid 1234 --module libc.so.6 --address 0x7f...  # reverse
"""

from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lowlevel import maps, elfsym
from lowlevel.output import emit, emit_csv


def cmd_resolve(args) -> int:
    try:
        ranges = maps.module_ranges(args.pid, strict=True)
    except OSError as e:
        print(f"cannot read /proc/{args.pid}/maps: {e}", file=sys.stderr)
        return 2
    path, candidates = maps.find_module(ranges, args.module)
    if path is None:
        if candidates:
            print(f"ambiguous module '{args.module}' in pid {args.pid}; "
                  f"candidates: {', '.join(candidates)}", file=sys.stderr)
        else:
            print(f"module not found in pid {args.pid}: {args.module}",
                  file=sys.stderr)
        return 2
    rng = ranges[path]
    start, end = rng
    try:
        elf = elfsym.ElfFile(path)
    except (elfsym.ElfError, FileNotFoundError, OSError) as e:
        print(f"cannot parse {path}: {e}", file=sys.stderr)
        return 2
    all_syms = elf.read_symbols()
    if args.list:
        rows = []
        bias = elf.load_bias(start)
        for s in all_syms:
            if not elfsym.is_defined(s):
                continue
            if s.stype not in (elfsym.STT_FUNC, elfsym.STT_OBJECT, elfsym.STT_NOTYPE):
                continue
            rows.append({
                "name": s.name,
                "addr": hex(bias + s.value),
                "value": hex(s.value),
                "size": s.size,
                "type": s.stype,
            })
        if args.filter:
            rows = [r for r in rows if args.filter in r["name"]]
        emit(rows, ["name", "addr", "value", "size", "type"], fmt=args.format)
        return 0
    if args.symbol:
        sym = elfsym.resolve_symbol(elf, args.symbol)
        if sym is None:
            print(f"symbol not found: {args.symbol}", file=sys.stderr)
            return 2
        addr = elf.load_bias(start) + sym.value
        row = {
            "pid": args.pid, "module": path, "symbol": args.symbol,
            "address": hex(addr), "module_base": hex(start),
        }
        if args.format == "csv":
            emit_csv([row], ["pid", "module", "symbol", "address",
                             "module_base"])
        else:
            print(json_out(row))
        if sym.stype == elfsym.STT_GNU_IFUNC:
            print(f"note: {args.symbol} is an IFUNC; {hex(addr)} is the "
                  f"resolver, not the final implementation", file=sys.stderr)
        return 0
    if args.address is not None:
        # Reverse: find symbol whose biased value is closest <= address.
        bias = elf.load_bias(start)
        target = args.address
        best = None
        for s in all_syms:
            if not elfsym.is_defined(s):
                continue
            va = bias + s.value
            if va <= target:
                if best is None or va > best[0]:
                    best = (va, s)
        if best is None:
            print("no symbol at or before address", file=sys.stderr)
            return 2
        va, s = best
        row = {
            "address": hex(target), "symbol": s.name,
            "symbol_addr": hex(va), "offset": hex(target - va),
            "module": path,
        }
        if args.format == "csv":
            emit_csv([row], ["address", "symbol", "symbol_addr", "offset",
                             "module"])
        else:
            print(json_out(row))
        return 0
    return 2


def json_out(d: dict) -> str:
    import json
    return json.dumps(d, indent=2)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="apiresolve",
                                 description="Resolve symbols to runtime addresses")
    ap.add_argument("--pid", type=int, required=True)
    ap.add_argument("--module", required=True, help="module path or basename")
    ap.add_argument("--symbol", help="symbol name to resolve")
    ap.add_argument("--address", type=lambda s: int(s, 0),
                    help="reverse lookup: address -> symbol")
    ap.add_argument("--list", action="store_true", help="list exports")
    ap.add_argument("--filter", help="filter --list by name substring")
    ap.add_argument("--format", choices=["table", "json", "csv"], default="table")
    args = ap.parse_args(argv)
    return cmd_resolve(args)


if __name__ == "__main__":
    raise SystemExit(main())
