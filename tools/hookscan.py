#!/usr/bin/env python3
"""hookscan - disk-vs-memory integrity & hook detection for ELF64 modules.

For a target process, compares the on-disk .text section (and the prologues of
exported functions) of each mapped shared object against the live bytes in
/proc/<pid>/mem. Any difference is reported as a row describing the modified
region: inline hooks / patches show up as mismatched bytes.

Usage:
  hookscan.py --pid 1234                     # scan all modules
  hookscan.py --pid 1234 --module libc.so.6  # restrict to one module
  hookscan.py --pid 1234 --format json
"""

from __future__ import annotations

import argparse
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lowlevel import maps, elfsym
from lowlevel.output import emit

PROLOGUE_N = 16          # exported function prologue bytes compared
CHUNK = 256 * 1024       # read /proc/<pid>/mem in 256 KB chunks


def _map_files_for(pid: int, path: str, start: int) -> list[str]:
    """Return /proc/<pid>/map_files paths belonging to a mapped module.

    map_files entries are per-mapping, so we scan the module's mappings from
    /proc/<pid>/maps and build `<start>-<end>` names for those whose start
    matches the module's lowest mapping (the ELF header is there).
    """
    out = []
    try:
        for m in maps.read_maps(pid):
            if m.pathname == path and (m.start == start or m.offset == 0):
                out.append(f"/proc/{pid}/map_files/{m.start:x}-{m.end:x}")
    except OSError:
        pass
    return out


def _open_elf(pid: int, path: str, start: int, end: int) -> tuple[elfsym.ElfFile | None, str]:
    """Open the ELF for a mapped module; return (elf, "") or (None, reason).

    For deleted files ("(deleted)" in maps) the on-disk path is gone; fall
    back to /proc/<pid>/map_files/<start>-<end> (or /proc/<pid>/exe for the
    main binary, which reads the file even after unlink).
    """
    candidates = [path]
    if path.endswith(" (deleted)"):
        real = path[:-len(" (deleted)")]
        try:
            exe = os.readlink(f"/proc/{pid}/exe")
        except OSError:
            exe = ""
        if exe == real or exe.startswith(real):
            candidates.append(f"/proc/{pid}/exe")
        candidates.extend(_map_files_for(pid, path, start))
        if len(candidates) == 1:
            candidates.append(f"/proc/{pid}/map_files/{start:x}-{end:x}")
    last_err = ""
    for cand in candidates:
        try:
            return elfsym.ElfFile(cand), ""
        except (elfsym.ElfError, OSError) as e:
            last_err = str(e)
    return None, last_err


def _text_section(elf: elfsym.ElfFile) -> dict | None:
    """Return the .text section header (or first executable section)."""
    try:
        return _find_text_section(elf)
    except (struct.error, IndexError):
        return None


def _find_text_section(elf: elfsym.ElfFile) -> dict | None:
    shdrs = elf._read_shdrs()
    e = elf.endian
    e_shstrndx = struct.unpack_from(e + "H", elf.data, 62)[0]
    if e_shstrndx < len(shdrs):
        s = shdrs[e_shstrndx]
        shstrtab = elf.data[s["offset"]:s["offset"] + s["size"]]
    else:
        shstrtab = b""

    def sec_name(sh):
        n = sh["name"]
        if n >= len(shstrtab):
            return ""
        nul = shstrtab.find(b"\0", n)
        return shstrtab[n:nul if nul >= 0 else None].decode("ascii", "replace")

    fallback = None
    for sh in shdrs:
        name = sec_name(sh)
        if name == ".text":
            return sh
        if fallback is None and (sh["flags"] & 0x4):  # SHF_EXECINSTR
            fallback = sh
    return fallback


def _read_mem(pid: int, va: int, length: int) -> tuple[bytes | None, bool]:
    """Read `length` bytes at `va` from /proc/<pid>/mem, chunked.

    Returns (data, complete). data is None if /proc/<pid>/mem could not be
    opened. complete is False if the read was short (incomplete).
    """
    try:
        f = open(f"/proc/{pid}/mem", "rb")
    except OSError:
        return None, False
    out = bytearray()
    complete = True
    with f:
        pos = va
        remaining = length
        while remaining > 0:
            want = min(CHUNK, remaining)
            try:
                f.seek(pos)
                chunk = f.read(want)
            except (OSError, ValueError):
                complete = False
                break
            if not chunk:
                complete = False
                break
            out += chunk
            pos += len(chunk)
            remaining -= len(chunk)
            if len(chunk) < want:
                complete = False
                break
    return bytes(out), complete


def _dynsym_functions(elf: elfsym.ElfFile) -> list[elfsym.Symbol]:
    """Exported functions from .dynsym (STT_FUNC with a name and size)."""
    out = []
    for s in elf.read_symbols(want_dynsym_only=True):
        if s.stype == elfsym.STT_FUNC and s.name and s.size > 0:
            out.append(s)
    return out


def _rows_for_module(pid: int, path: str, lowest_start: int,
                     lowest_end: int | None = None) -> tuple[list[dict], bool]:
    """Return (rows, incomplete). `incomplete` is True if the module could not
    be fully compared (with the reason printed to stderr)."""
    rows: list[dict] = []
    end = lowest_end if lowest_end is not None else lowest_start
    elf, reason = _open_elf(pid, path, lowest_start, end)
    if elf is None:
        print(f"skipping module {path}: cannot read ELF ({reason})", file=sys.stderr)
        return rows, True
    text = _text_section(elf)
    if text is None:
        print(f"skipping module {path}: no executable section", file=sys.stderr)
        return rows, True
    bias = elf.load_bias(lowest_start)
    sec_va = bias + text["addr"]
    sec_off = text["offset"]
    sec_size = text["size"]
    if sec_size == 0 or sec_off + sec_size > len(elf.data):
        print(f"skipping module {path}: .text section out of range", file=sys.stderr)
        return rows, True
    disk = elf.data[sec_off:sec_off + sec_size]
    mem, complete = _read_mem(pid, sec_va, sec_size)
    if mem is None:
        print(f"skipping module {path}: cannot open /proc/{pid}/mem",
              file=sys.stderr)
        return rows, True
    if not mem:
        print(f"incomplete read for module {path}: got 0 of "
              f"{sec_size} bytes", file=sys.stderr)
        return rows, True
    if not complete or len(mem) < sec_size:
        print(f"incomplete read for module {path}: got {len(mem)} of "
              f"{sec_size} bytes", file=sys.stderr)
        incomplete = True
    else:
        incomplete = False

    # 1) Whole-.text comparison: report contiguous mismatched byte runs.
    n = min(len(disk), len(mem))
    i = 0
    while i < n:
        if disk[i] != mem[i]:
            j = i
            while j < n and disk[j] != mem[j]:
                j += 1
            d = disk[i:j]
            m = mem[i:j]
            rows.append({
                "module": os.path.basename(path),
                "symbol": None,
                "va": hex(sec_va + i),
                "offset": hex(i),
                "disk_bytes": d.hex(),
                "mem_bytes": m.hex(),
            })
            i = j
        else:
            i += 1

    # 2) Exported function prologue checks (adds symbol names for hooks that
    #    only touch a few bytes at function entry). If a prologue mismatch
    #    starts at the same address as a .text diff row, merge: keep the .text
    #    row's byte range and attach a symbol name (the shortest name when
    #    several aliases share the prologue, e.g. malloc/__libc_malloc).
    by_va = {r["va"]: r for r in rows}
    for sym in _dynsym_functions(elf):
        if sym.value < text["addr"] or sym.value >= text["addr"] + sec_size:
            continue
        off = sym.value - text["addr"]
        if off < 0 or off >= len(disk):
            continue
        plen = min(PROLOGUE_N, len(disk) - off, sym.size)
        if plen <= 0:
            continue
        d = disk[off:off + plen]
        m = mem[off:off + plen]
        if len(m) < plen:
            continue
        if d != m:
            va = hex(sec_va + off)
            existing = by_va.get(va)
            if existing is not None and existing["symbol"] is None:
                existing["symbol"] = sym.name
                continue
            if existing is not None:
                # Alias of an already-reported symbol at the same address:
                # keep a single row per address, preferring the shortest name.
                cur = existing["symbol"]
                if (len(sym.name), sym.name) < (len(cur), cur):
                    existing["symbol"] = sym.name
                continue
            row = {
                "module": os.path.basename(path),
                "symbol": sym.name,
                "va": va,
                "offset": hex(off),
                "disk_bytes": d.hex(),
                "mem_bytes": m.hex(),
            }
            rows.append(row)
            by_va[va] = row
    return rows, incomplete


def cmd_scan(args) -> int:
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
    incomplete = False
    for path, (start, end) in sorted(targets.items(), key=lambda kv: kv[1][0]):
        sub, inc = _rows_for_module(args.pid, path, start, end)
        rows.extend(sub)
        if inc:
            incomplete = True
    emit(rows, ["module", "symbol", "va", "offset", "disk_bytes", "mem_bytes"],
         fmt=args.format)
    if incomplete:
        return 2
    return 1 if rows else 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="hookscan",
                                 description="Disk-vs-memory integrity & hook detection")
    ap.add_argument("--pid", type=int, required=True)
    ap.add_argument("--module", help="restrict to one module")
    ap.add_argument("--format", choices=["table", "json", "csv"], default="table")
    args = ap.parse_args(argv)
    return cmd_scan(args)


if __name__ == "__main__":
    raise SystemExit(main())
