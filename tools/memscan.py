#!/usr/bin/env python3
"""memscan - analyze a process's virtual memory map.

Usage:
  memscan.py --pid 1234                 # all mappings
  memscan.py --pid 1234 --rwx           # only RWX regions
  memscan.py --pid 1234 --anon-exec     # anonymous executable regions
  memscan.py --pid 1234 --scan-hex "7f454c46"  # search all readable memory
"""

from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lowlevel import maps
from lowlevel.output import emit

FIELDS = ["base", "end", "size", "perms", "pathname"]


def _row(m: maps.Mapping) -> dict:
    return {
        "base": hex(m.start),
        "end": hex(m.end),
        "size": m.size,
        "perms": m.perms,
        "pathname": m.pathname,
    }


def cmd_map(args) -> int:
    try:
        ms = maps.read_maps(args.pid, strict=True)
    except OSError as e:
        print(f"cannot read /proc/{args.pid}/maps: {e}", file=sys.stderr)
        return 2
    if args.rwx:
        ms = [m for m in ms if m.readable and m.writable and m.executable]
    if args.anon_exec:
        ms = [m for m in ms if m.executable and m.is_anonymous]
    rows = [_row(m) for m in ms]
    emit(rows, FIELDS, fmt=args.format)
    return 0


CHUNK = 256 * 1024   # read /proc/<pid>/mem in 256 KB chunks


def scan_mapping(f, m: maps.Mapping, needle: bytes, hits: list, limit: int) -> bool:
    """Search one readable mapping for `needle`, reading 256 KB chunks with a
    len(needle)-1 byte overlap so matches straddling a chunk boundary are
    found. Appends hits (dicts) and returns True if the mapping ended up with
    a short read (incomplete)."""
    nlen = len(needle)
    carry_max = nlen - 1 if nlen else 0
    carry = b""
    pos = m.start
    incomplete = False
    while pos < m.end:
        want = min(CHUNK, m.end - pos)
        try:
            f.seek(pos)
            chunk = f.read(want)
        except (OSError, ValueError) as e:
            print(f"skipping region {m.start:#x}-{m.end:#x} ({m.pathname}): {e}",
                  file=sys.stderr)
            return True
        if not chunk:
            print(f"short read at {pos:#x} ({m.pathname}): got 0 of "
                  f"{m.size} bytes", file=sys.stderr)
            return True
        if len(chunk) < want:
            print(f"short read at {pos:#x} ({m.pathname}): got {len(chunk)} "
                  f"of {want} bytes", file=sys.stderr)
            incomplete = True
        window = carry + chunk
        cz = len(carry)
        idx = 0
        while idx + nlen <= len(window):
            hit = window.find(needle, idx)
            if hit < 0:
                break
            # Only report hits that touch the new chunk data: a hit wholly
            # inside the carry was already reported on the previous round.
            if hit + nlen > cz:
                va = pos - cz + hit
                hits.append({"address": hex(va), "perms": m.perms,
                             "pathname": m.pathname})
                if limit and len(hits) >= limit:
                    break
            idx = hit + 1
        if carry_max:
            carry = window[-carry_max:]
        else:
            carry = b""
        if limit and len(hits) >= limit:
            break
        pos += len(chunk)
        if len(chunk) < want:
            break
    return incomplete


def cmd_scan(args) -> int:
    try:
        needle = bytes.fromhex(args.scan_hex)
    except ValueError as e:
        print(f"invalid hex pattern '{args.scan_hex}': {e}", file=sys.stderr)
        return 2
    if not needle:
        print("empty hex pattern", file=sys.stderr)
        return 2
    try:
        ms = maps.read_maps(args.pid, strict=True)
    except OSError as e:
        print(f"cannot read /proc/{args.pid}/maps: {e}", file=sys.stderr)
        return 2
    hits: list[dict] = []
    incomplete = False
    try:
        f = open(f"/proc/{args.pid}/mem", "rb")
    except (FileNotFoundError, PermissionError, OSError) as e:
        print(f"cannot open /proc/{args.pid}/mem: {e}", file=sys.stderr)
        return 2
    with f:
        for m in ms:
            if not m.readable or m.size == 0:
                continue
            if args.max_size and m.size > args.max_size:
                continue
            if scan_mapping(f, m, needle, hits, args.limit):
                incomplete = True
            if args.limit and len(hits) >= args.limit:
                break
    emit(hits, ["address", "perms", "pathname"], fmt=args.format)
    if incomplete:
        return 2
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="memscan",
                                 description="Analyze process virtual memory")
    ap.add_argument("--pid", type=int, required=True)
    ap.add_argument("--rwx", action="store_true", help="only RWX regions")
    ap.add_argument("--anon-exec", action="store_true",
                    help="only anonymous executable regions")
    ap.add_argument("--scan-hex", help="search readable memory for a hex byte pattern")
    ap.add_argument("--limit", type=int, default=1000)
    ap.add_argument("--max-size", type=int, default=0)
    ap.add_argument("--format", choices=["table", "json", "csv"], default="table")
    args = ap.parse_args(argv)
    if args.scan_hex:
        return cmd_scan(args)
    return cmd_map(args)


if __name__ == "__main__":
    raise SystemExit(main())
