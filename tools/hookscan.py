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
  hookscan.py --pid 1234 --ld-preload-file /tmp/ld.so.preload   # fixture

Besides the byte comparison, the scan reports `anon-exec` (an executable
mapping with no backing file) and `preload` (a library named by LD_PRELOAD in
/proc/<pid>/environ -- the *initial* environment only -- or by the
ld.so.preload file and mapped in the process).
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

# The "kind" column of every row. `text-patch` is a byte difference inside a
# mapped module's .text; the others describe the cases a pure .text comparison
# cannot see (see tests/targets/run_scope.py and the README).
KIND_TEXT = "text-patch"
KIND_ANON = "anon-exec"
KIND_PRELOAD = "preload"
KIND_GOT = "got"
KIND_REPLACED = "replaced-file"

FIELDS = ["module", "symbol", "va", "offset", "disk_bytes", "mem_bytes",
          "kind"]

# Kinds that make `lpm hook` exit 1. Measured on clean processes (python3,
# bash, node): neither `anon-exec` nor `preload` counts -- a clean `node`
# process has anonymous executable mappings (JIT code), and a shell with
# LD_PRELOAD exported (or an /etc/ld.so.preload entry) gives every child the
# preload row -- so both are reported as a warning on stderr and the exit
# code is kept (0 when nothing else was found). A text-patch only appears
# when bytes really were modified.
FINDING_KINDS = (KIND_TEXT,)

ANON_MODULE = "[anon]"   # label for an executable mapping with no file

# The system-wide preload list read by ld.so at startup. `--ld-preload-file`
# points the scan at a fixture instead (the real file is never edited).
LD_PRELOAD_FILE = "/etc/ld.so.preload"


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


def _symbol_for(addr: int, funcs: list[elfsym.Symbol]) -> str | None:
    """Name of the function whose [value, value+size) contains `addr`.

    When several symbols cover the address (aliases such as
    malloc/__libc_malloc), the shortest name wins (ties: lexicographic).
    """
    best: str | None = None
    for s in funcs:
        if s.value <= addr < s.value + s.size:
            if best is None or (len(s.name), s.name) < (len(best), best):
                best = s.name
    return best


def _split_run(start: int, end: int,
               funcs: list[elfsym.Symbol]) -> list[tuple[int, int, str | None]]:
    """Split the byte run [start, end) at function boundaries.

    A single contiguous diff run can straddle the boundary between two
    adjacent functions. Each function then gets its own row, with the bytes
    split at the function boundary (so the per-function byte ranges are
    contiguous and cover the whole run). A run that stays inside one function
    yields a single segment. Aliases covering the same address collapse to
    the shortest name, exactly like `_symbol_for`.
    """
    cuts = sorted({s.value for s in funcs
                   if s.value < end and start < s.value + s.size
                   and start < s.value < end})
    bounds = [start, *cuts, end]
    return [(a, b, _symbol_for(a, funcs)) for a, b in zip(bounds, bounds[1:])]


def _anon_exec_row(m: maps.Mapping) -> dict:
    """One row for an executable mapping that has no file behind it.

    An executable mapping with no file behind it is anonymous code (a JIT
    pool, a copied stub, a memfd, a MAP_SHARED|MAP_ANONYMOUS page). There is
    no on-disk twin to compare, so `disk_bytes`/`mem_bytes` are empty and only
    the address range is reported. The classification is made from the maps
    entry alone (see `_no_backing_file`) -- never from the process name.
    The kernel's pseudo-mappings (`[vdso]`, `[vsyscall]`, ...) are named, not
    backed by a path, and are skipped by the caller.
    """
    return {
        "module": ANON_MODULE,
        "symbol": None,
        "va": hex(m.start),
        "offset": "0x0",
        "disk_bytes": "",
        "mem_bytes": "",
        "kind": KIND_ANON,
    }


# Pathname prefixes the kernel gives to mappings that have no pathname on
# disk: a memfd (`/memfd:name`) and a MAP_SHARED|MAP_ANONYMOUS page, which is
# backed by the shared zero page and shows as `/dev/zero (deleted)` in maps.
_NO_BACKING_PREFIXES = ("/memfd:", "/dev/zero")


def _no_backing_file(pathname: str) -> bool:
    """True when a maps pathname is not a file on disk.

    Decided from the /proc/<pid>/maps entry only:

      * empty pathname           -- MAP_ANONYMOUS private mapping
      * `/memfd:<name>...`       -- memfd_create file (an fd, no path)
      * `/dev/zero (deleted)`    -- MAP_SHARED|MAP_ANONYMOUS (shmem)

    Never from the process name. `[...]` pseudo-mappings (vdso, vsyscall) are
    excluded: they are not anonymous code the process made.
    """
    if pathname.startswith("["):
        return False
    if pathname == "":
        return True
    return any(pathname.startswith(pre) for pre in _NO_BACKING_PREFIXES)


def _anon_exec_entries(pid: int) -> list[tuple[int, list[dict]]]:
    """(start, rows) entries for executable mappings with no backing file.

    Uses `_no_backing_file` (maps entry only) so a memfd and a shared
    anonymous mapping are reported like the empty-pathname case; `[vdso]`,
    `[vsyscall]` and the other kernel pseudo-regions carry a `[...]` name and
    are excluded.
    """
    out = []
    try:
        ms = maps.read_maps(pid)
    except OSError:
        return out
    for m in ms:
        if m.executable and _no_backing_file(m.pathname):
            out.append((m.start, [_anon_exec_row(m)]))
    return out


# ---- preload: LD_PRELOAD from /proc/<pid>/environ + the ld.so.preload file --

def _read_environ(pid: int) -> dict[str, str] | None:
    """Environment of `pid` from /proc/<pid>/environ -> {name: value}.

    /proc/<pid>/environ shows only the *initial* environment the process was
    started with: setenv/putenv changes and later exec-time edits (e.g. what
    the program itself putenv'd) are not reflected. A None return means the
    file could not be read (permission); an empty dict means no variables.
    """
    try:
        with open(f"/proc/{pid}/environ", "rb") as f:
            raw = f.read()
    except OSError:
        return None
    env: dict[str, str] = {}
    for entry in raw.split(b"\0"):
        if not entry:
            continue
        name, sep, value = entry.partition(b"=")
        if not sep:
            continue
        env[name.decode("utf-8", "replace")] = value.decode("utf-8", "replace")
    return env


def _split_preload(value: str) -> list[str]:
    """Split an LD_PRELOAD / ld.so.preload line into library entries.

    Both use whitespace (spaces, tabs, newlines) as the separator; the
    ld.so.preload file may contain `#` comments and blank lines.
    """
    out: list[str] = []
    for tok in value.replace("\t", " ").split():
        if tok.startswith("#"):
            break
        out.append(tok)
    return out


def _read_ld_so_preload(path: str) -> list[str]:
    """Libraries named in the ld.so.preload file at `path`.

    One or more whitespace-separated paths per line; `#` starts a comment;
    blank lines are ignored. Missing/unreadable file -> [] (there is no
    system-wide preload list then, which is the default on most hosts).
    """
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            text = f.read()
    except OSError:
        return []
    out: list[str] = []
    for line in text.splitlines():
        out.extend(_split_preload(line))
    return out


def _preload_names(pid: int, preload_file: str) -> list[tuple[str, str]]:
    """(name, source) for every library the process was told to preload.

    Sources: `LD_PRELOAD` in /proc/<pid>/environ, then the ld.so.preload file
    (`preload_file`, default /etc/ld.so.preload). Name order is kept, as
    given; duplicates collapse to the first source that named them.
    """
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    env = _read_environ(pid)
    if env and env.get("LD_PRELOAD"):
        for name in _split_preload(env["LD_PRELOAD"]):
            if name not in seen:
                seen.add(name)
                out.append((name, "LD_PRELOAD"))
    for name in _read_ld_so_preload(preload_file):
        if name not in seen:
            seen.add(name)
            out.append((name, os.path.basename(preload_file)))
    return out


def _same_library(name: str, mapped: str) -> bool:
    """True when a preload entry `name` refers to the mapped path `mapped`.

    ld.so accepts LD_PRELOAD entries as a path or as a soname. A path entry
    is compared as a path (resolved symlinks when possible); a bare soname is
    compared to the mapped file's basename.
    """
    if "/" in name:
        if name == mapped:
            return True
        try:
            return os.path.realpath(name) == os.path.realpath(mapped)
        except OSError:
            return False
    return os.path.basename(mapped) == name


def _preload_row(m: maps.Mapping, name: str, source: str) -> dict:
    """One row for a library the process was told to preload and has mapped.

    `module` is the mapped file's basename (like the text-patch rows),
    `va` the module's lowest mapping start, no bytes to compare (the row is
    about *what was loaded*, not a byte difference). `symbol` carries the
    preload source (the variable or file the entry came from) so the row says
    why it is a preload.
    """
    return {
        "module": os.path.basename(m.pathname),
        "symbol": f"{source}:{name}",
        "va": hex(m.start),
        "offset": "0x0",
        "disk_bytes": "",
        "mem_bytes": "",
        "kind": KIND_PRELOAD,
    }


def _preload_entries(pid: int, preload_file: str) -> list[tuple[int, list[dict]]]:
    """(start, rows) for every named preload library that is mapped in `pid`.

    A row is only produced when the library is actually mapped (the row says:
    "this library was named by LD_PRELOAD or ld.so.preload and is loaded in
    this process"). A named library that failed to load produces nothing.
    """
    names = _preload_names(pid, preload_file)
    if not names:
        return []
    try:
        ms = maps.read_maps(pid)
    except OSError:
        return []
    out = []
    for name, source in names:
        hits = [m for m in ms if m.pathname.startswith("/")
                and _same_library(name, m.pathname)]
        if not hits:
            continue
        # One row per preloaded library, at its lowest mapping.
        lowest = min(hits, key=lambda m: m.start)
        out.append((lowest.start, [_preload_row(lowest, name, source)]))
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
    #    Each run is split at function boundaries so a run that straddles two
    #    functions becomes one row per function, with the bytes split at the
    #    boundary; each row is attributed to the symbol whose
    #    [value, value+size) contains its start (shortest name for aliases).
    funcs = _dynsym_functions(elf)
    n = min(len(disk), len(mem))
    diff_ranges: list[tuple[int, int]] = []
    i = 0
    while i < n:
        if disk[i] != mem[i]:
            j = i
            while j < n and disk[j] != mem[j]:
                j += 1
            diff_ranges.append((i, j))
            for a, b, sym in _split_run(text["addr"] + i, text["addr"] + j,
                                        funcs):
                seg_lo = a - text["addr"]
                seg_hi = b - text["addr"]
                rows.append({
                    "module": os.path.basename(path),
                    "symbol": sym,
                    "va": hex(sec_va + seg_lo),
                    "offset": hex(seg_lo),
                    "disk_bytes": disk[seg_lo:seg_hi].hex(),
                    "mem_bytes": mem[seg_lo:seg_hi].hex(),
                    "kind": KIND_TEXT,
                })
            i = j
        else:
            i += 1

    # 2) Exported function prologue checks (adds symbol names for hooks that
    #    only touch a few bytes at function entry). If a prologue mismatch
    #    starts at the same address as a .text diff row, merge: keep the .text
    #    row's byte range and attach a symbol name (the shortest name when
    #    several aliases share the prologue, e.g. malloc/__libc_malloc).
    #    A prologue mismatch already covered by a .text diff run (e.g. a patch
    #    in the middle of a function) is not reported again: the run was
    #    already attributed to the symbol.
    by_va = {r["va"]: r for r in rows}
    for sym in funcs:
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
            if any(a < off + plen and off < b for a, b in diff_ranges):
                continue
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
                "kind": KIND_TEXT,
            }
            rows.append(row)
            by_va[va] = row
    return rows, incomplete


def cmd_scan(args) -> int:
    try:
        # Only files with at least one executable mapping are code modules;
        # mapped data files (locale archives, caches) are ignored up front.
        ranges = maps.module_ranges(args.pid, strict=True, executable_only=True)
    except OSError as e:
        print(f"cannot read /proc/{args.pid}/maps: {e}", file=sys.stderr)
        return 2
    # A memfd or a MAP_SHARED|MAP_ANONYMOUS mapping has a pathname in maps but
    # no file on disk: it is not a module to compare against a file, it is
    # anonymous executable code (reported as anon-exec below, decided from the
    # maps entry). Drop it so it is not read as an ELF.
    ranges = {p: r for p, r in ranges.items() if not _no_backing_file(p)}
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
    entries: list[tuple[int, list[dict]]] = []
    for path, (start, end) in sorted(targets.items(), key=lambda kv: kv[1][0]):
        sub, inc = _rows_for_module(args.pid, path, start, end)
        entries.append((start, sub))
        if inc:
            incomplete = True
    if not args.module:
        # Anonymous executable mappings are not modules (no file, no .text to
        # compare); they are only reported when the whole process is scanned.
        entries.extend(_anon_exec_entries(args.pid))
        # Preload: a library named by LD_PRELOAD (from /proc/<pid>/environ)
        # or by the ld.so.preload file and mapped in the process.
        entries.extend(_preload_entries(args.pid, args.ld_preload_file))
    # Rows follow address order: modules by their lowest mapping, anonymous
    # executable mappings by their own start address.
    entries.sort(key=lambda e: e[0])
    for _, sub in entries:
        rows.extend(sub)
    emit(rows, FIELDS, fmt=args.format)
    # Findings take precedence over an incomplete scan: exit 1 when hooks were
    # found (the warning about the incomplete scan is already on stderr), and
    # exit 2 only when the scan was incomplete and nothing was found.
    findings = [r for r in rows if r["kind"] in FINDING_KINDS]
    for row in rows:
        if row["kind"] not in FINDING_KINDS:
            print(_warning(row), file=sys.stderr)
    if findings:
        return 1
    return 2 if incomplete else 0


def _warning(row: dict) -> str:
    """stderr line for a row whose kind does not set the exit code.

    The row is still emitted on stdout; this says that it was seen and that
    it does not count, and why.
    """
    kind = row["kind"]
    if kind == KIND_ANON:
        return (f"warning: {kind}: {row['module']} {row['va']} "
                "(not counted: clean processes map anonymous executable memory)")
    if kind == KIND_PRELOAD:
        return (f"warning: {kind}: {row['module']} {row['va']} "
                f"({row['symbol']}) (not counted)")
    return f"warning: {kind}: {row['module']} {row['va']} (not counted)"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="hookscan",
                                 description="Disk-vs-memory integrity & hook detection")
    ap.add_argument("--pid", type=int, required=True)
    ap.add_argument("--module", help="restrict to one module")
    ap.add_argument("--ld-preload-file", dest="ld_preload_file",
                    default=LD_PRELOAD_FILE,
                    help="file listing libraries to preload "
                         "(default /etc/ld.so.preload)")
    ap.add_argument("--format", choices=["table", "json", "csv"], default="table")
    args = ap.parse_args(argv)
    return cmd_scan(args)


if __name__ == "__main__":
    raise SystemExit(main())
