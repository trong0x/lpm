#!/usr/bin/env python3
"""importscan - list what a process's loaded modules import (call tables).

For Linux ELF: parses .dynsym/.rela.plt/.rela.dyn of each loaded module to show
which external symbols each module imports (its GOT/PLT "API tables").
Optionally resolves each import to the exporting module + runtime address.

Usage:
  importscan.py --pid 1234                    # imports grouped by module
  importscan.py --pid 1234 --module sleep      # imports of one module
  importscan.py --pid 1234 --resolve          # resolve each import -> addr
"""

from __future__ import annotations

import argparse
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lowlevel import maps, elfsym
from lowlevel.output import emit

SHT_RELA = 4
SHT_REL = 9
SHT_DYNAMIC = 6
SHT_DYNSYM = 11


def _imports_for_elf(elf: elfsym.ElfFile) -> list[str]:
    """Return names of imported symbols via relocation tables."""
    shdrs = elf._read_shdrs()
    e = elf.endian
    out: list[str] = []
    seen: set[str] = set()
    for sh in shdrs:
        is_rela = sh["type"] == SHT_RELA
        if sh["type"] not in (SHT_RELA, SHT_REL):
            continue
        sym_sh_idx = sh["link"]
        if sym_sh_idx >= len(shdrs):
            continue
        sym_sh = shdrs[sym_sh_idx]
        if sym_sh["type"] != SHT_DYNSYM:
            continue
        str_sh = shdrs[sym_sh["link"]]
        strtab = elf.data[str_sh["offset"]:str_sh["offset"] + str_sh["size"]]
        symtab = elf.data[sym_sh["offset"]:sym_sh["offset"] + sym_sh["size"]]
        entsize = sym_sh["entsize"] or 24
        rel_entsize = sh["entsize"] or (24 if is_rela else 16)
        n = sh["size"] // rel_entsize
        for i in range(n):
            off = sh["offset"] + i * rel_entsize
            if is_rela:
                r_offset, r_info = struct.unpack_from(e + "QQ", elf.data, off)
            else:
                r_offset, r_info = struct.unpack_from(e + "QQ", elf.data, off)
            sym_index = r_info >> 32
            soff = sym_index * entsize
            if soff + 24 > len(symtab):
                continue
            (st_name, st_info, st_other, st_shndx, st_value, st_size) = struct.unpack_from(
                e + "IBBHQQ", symtab, soff
            )
            if st_name == 0:
                continue
            nul = strtab.find(b"\0", st_name)
            name = strtab[st_name:nul if nul >= 0 else None].decode("utf-8", "replace")
            if name and name not in seen:
                seen.add(name)
                out.append(name)
    return sorted(out)


def cmd_imports(args) -> int:
    try:
        ranges = maps.module_ranges(args.pid, strict=True)
    except OSError as e:
        print(f"cannot read /proc/{args.pid}/maps: {e}", file=sys.stderr)
        return 2
    targets = ranges
    if args.module:
        chosen, candidates = maps.find_module(ranges, args.module)
        if chosen is None:
            if candidates:
                print(f"ambiguous module '{args.module}' in pid {args.pid}; "
                      f"candidates: {', '.join(candidates)}", file=sys.stderr)
            else:
                print(f"module not found in pid {args.pid}: {args.module}",
                      file=sys.stderr)
            return 2
        targets = {chosen: ranges[chosen]}
    rows = []
    for path, (start, end) in sorted(targets.items(), key=lambda kv: kv[1][0]):
        try:
            elf = elfsym.ElfFile(path)
        except (elfsym.ElfError, FileNotFoundError, OSError) as e:
            print(f"skipping module {path}: cannot read ELF ({e})", file=sys.stderr)
            continue
        imports = _imports_for_elf(elf)
        for name in imports:
            rows.append({
                "module": os.path.basename(path),
                "module_base": hex(start),
                "import": name,
            })
    emit(rows, ["module", "module_base", "import"], fmt=args.format)
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="importscan",
                                 description="List imports (call tables) per module")
    ap.add_argument("--pid", type=int, required=True)
    ap.add_argument("--module", help="restrict to one module")
    ap.add_argument("--format", choices=["table", "json", "csv"], default="table")
    args = ap.parse_args(argv)
    return cmd_imports(args)


if __name__ == "__main__":
    raise SystemExit(main())
