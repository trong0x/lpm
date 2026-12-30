#!/usr/bin/env python3
"""pescan - static analysis of Windows PE files (exe/dll).

Usage:
  pescan.py foo.exe                  # headers + sections overview
  pescan.py foo.exe --imports        # imported DLL!function table (IAT)
  pescan.py foo.exe --exports        # export address table (EAT)
  pescan.py foo.exe --imports --json
"""

from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lowlevel import pe
from lowlevel.output import emit


def cmd_overview(args, p: pe.PeFile) -> int:
    print(f"file:        {p.path}")
    print(f"arch:        {'PE32+ (64-bit)' if p.is_64 else 'PE32 (32-bit)'}")
    print(f"machine:     0x{p.machine:04x}")
    print(f"image_base:  0x{p.image_base:x}")
    print(f"entry_point: 0x{p.entry_point_rva:x}  (VA 0x{p.image_base + p.entry_point_rva:x})")
    print("sections:")
    for s in p.sections:
        perm = s.as_dict()["permissions"]
        print(f"  {s.name:<8} va=0x{s.virtual_address:<8x} vsz=0x{s.virtual_size:<8x} "
              f"raw=0x{s.raw_ptr:<8x} rsz=0x{s.raw_size:<6x} {perm}")
    return 0


def cmd_imports(args, p: pe.PeFile) -> int:
    imps = p.imports()
    rows = [i.as_dict() for i in imps]
    emit(rows, ["dll", "name", "hint", "ordinal", "iat_rva"], fmt=args.format)
    return 0


def cmd_exports(args, p: pe.PeFile) -> int:
    exps = p.exports()
    rows = [e.as_dict() for e in exps]
    emit(rows, ["name", "rva", "ordinal"], fmt=args.format)
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="pescan",
                                 description="Static PE file analysis")
    ap.add_argument("path", help="path to .exe or .dll")
    ap.add_argument("--imports", action="store_true")
    ap.add_argument("--exports", action="store_true")
    ap.add_argument("--format", choices=["table", "json", "csv"], default="table")
    args = ap.parse_args(argv)

    try:
        p = pe.parse(args.path)
    except (pe.PeError, FileNotFoundError, OSError) as e:
        print(f"cannot parse {args.path}: {e}", file=sys.stderr)
        return 2

    if args.imports:
        return cmd_imports(args, p)
    if args.exports:
        return cmd_exports(args, p)
    return cmd_overview(args, p)


if __name__ == "__main__":
    raise SystemExit(main())
