"""Minimal PE/PE32+ parser (stdlib only).

Parses headers, sections, imports (module!function tables) and exports
(module export address table). Lets us statically analyze Windows binaries
(kernel32.dll, foo.exe) on Linux.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

DOS_MAGIC = b"MZ"
PE_MAGIC = b"PE\0\0"

IMAGE_DIRECTORY_EXPORT = 0
IMAGE_DIRECTORY_IMPORT = 1

# Memory-safety limits: a corrupt/hostile PE can make the import tables look
# cyclic or enormous (single 8-byte thunks stretching to EOF, thousands of
# descriptors whose name RVA lands in junk). Without caps a `--imports` run
# allocates tens of millions of Import objects and exhausts RAM. Every limit
# is far above what real binaries (Windows DLLs/EXEs) need; exceeding one is
# reported as a PeError so pescan exits 2 with a clear message.
MAX_IMPORT_DESCRIPTORS = 4096      # import descriptors per file
MAX_THUNKS_PER_DLL = 65536         # lookup thunks (IAT entries) per DLL
MAX_IMPORTS = 200000               # total imports per file
MAX_STRING_LEN = 4096              # bytes of any single C string (DLL/fn name)


class PeError(Exception):
    pass


@dataclass
class Section:
    name: str
    virtual_address: int
    virtual_size: int
    raw_size: int
    raw_ptr: int
    characteristics: int

    @property
    def executable(self) -> bool:
        return bool(self.characteristics & 0x20000000)

    @property
    def writable(self) -> bool:
        return bool(self.characteristics & 0x80000000)

    @property
    def readable(self) -> bool:
        return bool(self.characteristics & 0x40000000)

    def as_dict(self) -> dict:
        return {
            "name": self.name,
            "virtual_address": hex(self.virtual_address),
            "virtual_size": self.virtual_size,
            "raw_size": self.raw_size,
            "permissions": ("r" if self.readable else "-")
            + ("w" if self.writable else "-")
            + ("x" if self.executable else "-"),
        }


@dataclass
class Import:
    dll: str
    name: str
    hint: int
    ordinal: int | None = None
    iat_rva: int = 0

    def as_dict(self) -> dict:
        return {
            "dll": self.dll,
            "name": self.name,
            "hint": self.hint,
            "ordinal": self.ordinal,
            "iat_rva": hex(self.iat_rva),
        }


@dataclass
class Export:
    name: str
    rva: int
    ordinal: int

    def as_dict(self) -> dict:
        return {"name": self.name, "rva": hex(self.rva), "ordinal": self.ordinal}


@dataclass
class PeFile:
    path: str
    data: bytes
    is_64: bool = False
    image_base: int = 0
    entry_point_rva: int = 0
    sections: list[Section] = field(default_factory=list)
    machine: int = 0

    def rva_to_offset(self, rva: int) -> int | None:
        for s in self.sections:
            if s.virtual_address <= rva < s.virtual_address + max(
                s.virtual_size, s.raw_size
            ):
                off = rva - s.virtual_address + s.raw_ptr
                if 0 <= off < len(self.data):
                    return off
        return None

    def _read_cstr(self, offset: int) -> str:
        """Read a NUL-terminated string, capped at MAX_STRING_LEN bytes.

        A corrupt table can point at bytes without a NUL for megabytes; the
        cap keeps each read bounded (and short enough to render)."""
        if offset < 0 or offset >= len(self.data):
            return ""
        end = self.data.find(b"\0", offset, offset + MAX_STRING_LEN)
        if end < 0:
            end = min(offset + MAX_STRING_LEN, len(self.data))
        return self.data[offset:end].decode("ascii", "replace")

    def _u16(self, off: int) -> int:
        return struct.unpack_from("<H", self.data, off)[0]

    def _u32(self, off: int) -> int:
        return struct.unpack_from("<I", self.data, off)[0]

    def _u64(self, off: int) -> int:
        return struct.unpack_from("<Q", self.data, off)[0]

    def data_directory(self, index: int) -> tuple[int, int]:
        """Return (rva, size) of a data directory entry."""
        off = self._dd_base + index * 8
        if off + 8 > len(self.data):
            return (0, 0)
        return (self._u32(off), self._u32(off + 4))

    def imports(self) -> list[Import]:
        rva, size = self.data_directory(IMAGE_DIRECTORY_IMPORT)
        if rva == 0:
            return []
        off = self.rva_to_offset(rva)
        if off is None:
            return []
        result: list[Import] = []
        thunk_size = 8 if self.is_64 else 4
        ord_flag = (1 << 63) if self.is_64 else (1 << 31)
        idx = 0
        while True:
            if idx >= MAX_IMPORT_DESCRIPTORS:
                raise PeError(
                    f"too many import descriptors (> {MAX_IMPORT_DESCRIPTORS}); "
                    "corrupt import table"
                )
            entry_off = off + idx * 20
            if entry_off + 20 > len(self.data):
                break
            orig_first_thunk = self._u32(entry_off)
            name_rva = self._u32(entry_off + 12)
            first_thunk = self._u32(entry_off + 16)
            if name_rva == 0 and first_thunk == 0:
                break
            name_off = self.rva_to_offset(name_rva)
            dll = self._read_cstr(name_off) if name_off is not None else "?"
            thunk_rva = orig_first_thunk or first_thunk
            thunk_off = self.rva_to_offset(thunk_rva) if thunk_rva else None
            iat_base = first_thunk
            t = 0
            if thunk_off is not None:
                while True:
                    if t >= MAX_THUNKS_PER_DLL:
                        raise PeError(
                            f"too many thunks for {dll!r} "
                            f"(> {MAX_THUNKS_PER_DLL}); corrupt import table"
                        )
                    if len(result) >= MAX_IMPORTS:
                        raise PeError(
                            f"too many imports (> {MAX_IMPORTS}); "
                            "corrupt import table"
                        )
                    t_off = thunk_off + t * thunk_size
                    if t_off + thunk_size > len(self.data):
                        break
                    val = self._u64(t_off) if self.is_64 else self._u32(t_off)
                    if val == 0:
                        break
                    if val & ord_flag:
                        ordinal = val & 0xFFFF
                        result.append(Import(
                            dll=dll, name=f"ord_{ordinal}", hint=0,
                            ordinal=ordinal, iat_rva=iat_base + t * thunk_size,
                        ))
                    else:
                        hint_off = self.rva_to_offset(val & 0x7FFFFFFF)
                        if hint_off is not None and hint_off + 2 < len(self.data):
                            hint = self._u16(hint_off)
                            fname = self._read_cstr(hint_off + 2)
                        else:
                            hint, fname = 0, "?"
                        result.append(Import(
                            dll=dll, name=fname, hint=hint,
                            iat_rva=iat_base + t * thunk_size,
                        ))
                    t += 1
            idx += 1
        return result

    def exports(self) -> list[Export]:
        rva, size = self.data_directory(IMAGE_DIRECTORY_EXPORT)
        if rva == 0:
            return []
        off = self.rva_to_offset(rva)
        if off is None or off + 40 > len(self.data):
            return []
        (number_of_functions, number_of_names, addr_of_functions,
         addr_of_names, addr_of_ordinals) = struct.unpack_from(
            "<IIIII", self.data, off + 20
        )
        ordinal_base = self._u32(off + 16)
        funcs_off = self.rva_to_offset(addr_of_functions)
        names_off = self.rva_to_offset(addr_of_names)
        ords_off = self.rva_to_offset(addr_of_ordinals)
        if funcs_off is None:
            return []
        # Map function index -> name (from the name/ordinal tables).
        names_by_index: dict[int, str] = {}
        if names_off is not None and ords_off is not None:
            for i in range(number_of_names):
                name_rva = self._u32(names_off + i * 4)
                ord_index_off = ords_off + i * 2
                if ord_index_off + 2 > len(self.data):
                    break
                ord_index = self._u16(ord_index_off)
                name_off = self.rva_to_offset(name_rva)
                if name_off is None:
                    continue
                if ord_index not in names_by_index:
                    names_by_index[ord_index] = self._read_cstr(name_off)
        result: list[Export] = []
        for idx in range(number_of_functions):
            func_off = funcs_off + idx * 4
            if func_off + 4 > len(self.data):
                break
            func_rva = self._u32(func_off)
            if func_rva == 0:
                continue  # unused EAT slot
            result.append(Export(
                name=names_by_index.get(idx, ""),
                rva=func_rva,
                ordinal=ordinal_base + idx,
            ))
        return result


def parse(path: str) -> PeFile:
    """Parse a PE file. Any malformed/truncated input raises `PeError`
    (never struct.error), so callers can report it and exit 2."""
    with open(path, "rb") as f:
        data = f.read()
    if data[:2] != DOS_MAGIC:
        raise PeError("not a PE file (missing MZ)")
    if len(data) < 0x40:
        raise PeError("truncated DOS header (missing e_lfanew)")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 4 > len(data):
        raise PeError("e_lfanew past end of file")
    if data[e_lfanew:e_lfanew + 4] != PE_MAGIC:
        raise PeError("missing PE signature")
    coff = e_lfanew + 4
    if coff + 20 > len(data):
        raise PeError("truncated COFF header")
    machine, num_sections, _ts, _sym, _nsym, opt_size, _chars = struct.unpack_from(
        "<HHIIIHH", data, coff
    )
    opt_off = coff + 20
    if opt_off + 2 > len(data):
        raise PeError("truncated optional header")
    opt_magic = struct.unpack_from("<H", data, opt_off)[0]
    is_64 = opt_magic == 0x20B
    need = 24 + 8 if is_64 else 24 + 4
    if opt_off + need > len(data):
        raise PeError("truncated optional header")
    pe = PeFile(path=path, data=data, is_64=is_64, machine=machine)
    if is_64:
        pe.image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
        pe.entry_point_rva = struct.unpack_from("<I", data, opt_off + 16)[0]
        pe._dd_base = opt_off + 112
    else:
        pe.image_base = struct.unpack_from("<I", data, opt_off + 28)[0]
        pe.entry_point_rva = struct.unpack_from("<I", data, opt_off + 16)[0]
        pe._dd_base = opt_off + 96
    sec_off = opt_off + opt_size
    for i in range(num_sections):
        so = sec_off + i * 40
        if so + 40 > len(data):
            break
        raw_name = data[so:so + 8].split(b"\0")[0].decode("ascii", "replace")
        vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", data, so + 8)
        chars = struct.unpack_from("<I", data, so + 36)[0]
        # Reject section file data that points outside the file: a corrupt
        # raw_size/raw_ptr (e.g. 0xFF written into the header) otherwise makes
        # rva_to_offset() land inside unrelated data, turning the import table
        # into millions of bogus entries.
        if rptr + rsize > len(data):
            raise PeError(
                f"section {raw_name!r} raw data past end of file "
                f"(offset 0x{rptr:x} + size 0x{rsize:x} > 0x{len(data):x})"
            )
        if vaddr + max(vsize, rsize) > 0xFFFFFFFF:
            raise PeError(
                f"section {raw_name!r} virtual range overflows 32-bit RVA space"
            )
        pe.sections.append(Section(
            name=raw_name, virtual_address=vaddr, virtual_size=vsize,
            raw_size=rsize, raw_ptr=rptr, characteristics=chars,
        ))
    return pe
