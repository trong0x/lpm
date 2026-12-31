#!/usr/bin/env python3
"""modscan - list loaded modules / shared libraries for a process.

Usage:
  modscan.py --pid 1234               # modules grouped by path
  modscan.py --pid 1234 --json
"""

from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lowlevel import maps
from lowlevel.output import emit


FIELDS = ["base", "end", "size", "perms", "pathname"]


def cmd_modules(args) -> int:
    try:
        m = maps.read_maps(args.pid, strict=True)
    except OSError as e:
        print(f"cannot read /proc/{args.pid}/maps: {e}", file=sys.stderr)
        return 2
    if args.mappings:
        rows = [x.as_dict() for x in m]
        if args.format != "json":
            # Table/CSV columns are keyed "base"; the JSON rows keep "start".
            rows = [dict(r, base=r["start"]) for r in rows]
        emit(rows, FIELDS, fmt=args.format)
        return 0

    ranges = maps.module_ranges(args.pid)
    rows = []
    for path, (start, end) in sorted(ranges.items(), key=lambda kv: kv[1][0]):
        rows.append(
            {
                "base": hex(start),
                "end": hex(end),
                "size": end - start,
                "perms": "",
                "pathname": path,
            }
        )
    emit(rows, ["base", "end", "size", "pathname"], fmt=args.format)
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="modscan",
                                 description="List loaded modules for a process")
    ap.add_argument("--pid", type=int, required=True)
    ap.add_argument("--mappings", action="store_true",
                    help="show every mapping, not just grouped modules")
    ap.add_argument("--format", choices=["table", "json", "csv"],
                    default="table")
    args = ap.parse_args(argv)
    return cmd_modules(args)


if __name__ == "__main__":
    raise SystemExit(main())
