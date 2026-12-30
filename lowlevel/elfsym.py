"""Minimal ELF64 symbol-table reader (stdlib only).

Reads .symtab/.dynsym from a file on disk and lets us map a symbol to a runtime
address given the module's base (lowest mapping start for the file). Handles the
"ELF load base" convention: we compute the base from the first PT_LOAD or the
lowest mapping, and translate symbol virtual addresses accordingly.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

PT_LOAD = 1
SHT_SYMTAB = 2
SHT_DYNSYM = 11
SHT_GNU_VERSYM = 0x6FFFFFFF
SHN_UNDEF = 0

STT_NOTYPE = 0
STT_OBJECT = 1
STT_FUNC = 2
STT_GNU_IFUNC = 10


@dataclass
class Symbol:
    name: str
    value: int       # virtual address from the ELF
    size: int
    stype: int
    bind: int
    shndx: int
    version: int = 0     # raw .gnu.version entry (0 = no version info)
    has_version: bool = False

    @property
    def version_hidden(self) -> bool:
        """True for a non-default version (``name@VER`` instead of ``name@@VER``)."""
        return self.has_version and bool(self.version & 0x8000)

    @property
    def is_default_version(self) -> bool:
        """True if this entry is the unversioned/default (``@@``) export."""
        return not self.version_hidden

    def as_dict(self) -> dict:
        return {
            "name": self.name,
            "value": self.value,
            "size": self.size,
            "type": self.stype,
            "bind": self.bind,
            "shndx": self.shndx,
        }


class ElfError(Exception):
    pass


def _unpack(fmt: str, data: bytes, off: int):
    return struct.unpack_from(fmt, data, off)


class ElfFile:
    def __init__(self, path: str):
        self.path = path
        with open(path, "rb") as f:
            self.data = f.read()
        if len(self.data) < 16:
            raise ElfError("truncated ELF (file too small)")
        if self.data[:4] != b"\x7fELF":
            raise ElfError("not an ELF file")
        cls = self.data[4]  # 1=32,2=64
        endian = self.data[5]  # 1=LE,2=BE
        if cls != 2:
            raise ElfError(f"unsupported ELF class {cls} (only 64-bit supported)")
        self.endian = "<" if endian == 1 else ">"
        try:
            self._parse_header()
        except (struct.error, IndexError) as e:
            raise ElfError(f"malformed ELF header: {e}") from e

    def _parse_header(self) -> None:
        d = self.data
        e = self.endian
        (self.e_phoff, self.e_shoff) = _unpack(e + "QQ", d, 32)
        (self.e_phentsize, self.e_phnum, self.e_shentsize, self.e_shnum) = _unpack(
            e + "HHHH", d, 54
        )
        self.pt_loads = self._read_phdrs()

    def _read_phdrs(self) -> list[dict]:
        loads = []
        e = self.endian
        if self.e_phentsize < 56:
            return loads
        for i in range(self.e_phnum):
            off = self.e_phoff + i * self.e_phentsize
            if off + 56 > len(self.data):
                break
            p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = (
                _unpack(e + "IIQQQQQQ", self.data, off)
            )
            if p_type == PT_LOAD:
                loads.append(
                    {
                        "vaddr": p_vaddr,
                        "offset": p_offset,
                        "filesz": p_filesz,
                        "memsz": p_memsz,
                        "flags": p_flags,
                    }
                )
        return loads

    def load_bias(self, mapping_low: int) -> int:
        """Compute load bias (runtime_base - elf_vaddr) given lowest mapping."""
        if not self.pt_loads:
            return 0
        lowest_vaddr = min(l["vaddr"] for l in self.pt_loads)
        return mapping_low - (lowest_vaddr & ~0xFFF)

    def read_symbols(self, want_dynsym_only: bool = False) -> list[Symbol]:
        syms: list[Symbol] = []
        shdrs = self._read_shdrs()
        strtab_cache: dict[int, bytes] = {}
        for sh_idx, sh in enumerate(shdrs):
            if sh["type"] not in (SHT_SYMTAB, SHT_DYNSYM):
                continue
            if want_dynsym_only and sh["type"] != SHT_DYNSYM:
                continue
            if sh["link"] >= len(shdrs):
                continue
            str_sh = shdrs[sh["link"]]
            if str_sh["offset"] == 0:
                continue
            strtab = strtab_cache.get(sh["link"])
            if strtab is None:
                strtab = self.data[str_sh["offset"]:str_sh["offset"] + str_sh["size"]]
                strtab_cache[sh["link"]] = strtab
            versym = (self._versym_for(shdrs, sh_idx) if sh["type"] == SHT_DYNSYM
                      else None)
            syms.extend(self._read_symtab(sh, strtab, versym))
        return syms

    def _versym_for(self, shdrs: list[dict], dynsym_idx: int) -> list[int] | None:
        """Return the .gnu.version entries linked to dynsym[dynsym_idx], or None.

        Each entry is a 16-bit value: bit 15 set means the symbol is a
        non-default (hidden) version export (``name@VER``); clear means the
        default (``name@@VER`` / unversioned).
        """
        dynsym = shdrs[dynsym_idx]
        for sh in shdrs:
            if sh["type"] != SHT_GNU_VERSYM or sh["link"] != dynsym_idx:
                continue
            n = dynsym["size"] // (dynsym["entsize"] or 24)
            off = sh["offset"]
            available = (sh["size"] // 2)
            if off + available * 2 > len(self.data):
                available = max(0, (len(self.data) - off) // 2)
            count = min(n, available)
            if count <= 0:
                return None
            vals = list(struct.unpack_from(self.endian + f"{count}H", self.data, off))
            if count < n:
                vals.extend([0] * (n - count))
            return vals
        return None

    def _read_shdrs(self) -> list[dict]:
        e = self.endian
        out = []
        if self.e_shoff == 0 or self.e_shnum == 0 or self.e_shentsize < 64:
            return out
        for i in range(self.e_shnum):
            off = self.e_shoff + i * self.e_shentsize
            if off + 64 > len(self.data):
                break
            (
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size,
                sh_link, sh_info, sh_addralign, sh_entsize,
            ) = _unpack(e + "IIQQQQIIQQ", self.data, off)
            out.append(
                {
                    "name": sh_name, "type": sh_type, "flags": sh_flags,
                    "addr": sh_addr, "offset": sh_offset, "size": sh_size,
                    "link": sh_link, "info": sh_info, "entsize": sh_entsize,
                }
            )
        return out

    def _read_symtab(self, sh: dict, strtab: bytes,
                     versym: list[int] | None = None) -> list[Symbol]:
        e = self.endian
        out: list[Symbol] = []
        entsize = sh["entsize"] or 24
        base = sh["offset"]
        n = sh["size"] // entsize
        for i in range(n):
            off = base + i * entsize
            if off + 24 > len(self.data):
                break
            (
                st_name, st_info, st_other, st_shndx, st_value, st_size,
            ) = _unpack(e + "IBBHQQ", self.data, off)
            if st_name == 0:
                continue
            nul = strtab.find(b"\0", st_name)
            if nul < 0:
                name = strtab[st_name:].decode("utf-8", "replace")
            else:
                name = strtab[st_name:nul].decode("utf-8", "replace")
            stype = st_info & 0xF
            bind = st_info >> 4
            ver = 0
            has_ver = False
            if versym is not None and i < len(versym):
                ver = versym[i]
                has_ver = ver != 0
            out.append(Symbol(name=name, value=st_value, size=st_size,
                              stype=stype, bind=bind, shndx=st_shndx,
                              version=ver, has_version=has_ver))
        return out

    def find_symbol(self, name: str) -> Symbol | None:
        """Find a defined symbol, preferring the default (``@@``) version."""
        for dynsym_only in (False, True):
            candidates = [s for s in self.read_symbols(want_dynsym_only=dynsym_only)
                          if s.name == name and s.shndx != SHN_UNDEF]
            if not candidates:
                continue
            for s in candidates:
                if s.is_default_version:
                    return s
            return candidates[0]
        return None


def is_defined(sym: Symbol) -> bool:
    """True if the symbol is defined in this file (not an import)."""
    return sym.shndx != SHN_UNDEF


def resolve_symbol(elf: ElfFile, symbol_name: str) -> Symbol | None:
    """Return the defined Symbol to use for `symbol_name` (default version)."""
    return elf.find_symbol(symbol_name)


def resolve_runtime_address(elf: ElfFile, mapping_low: int, symbol_name: str) -> int | None:
    """Resolve a symbol to its runtime VA given the lowest mapping of the file."""
    sym = elf.find_symbol(symbol_name)
    if sym is None:
        return None
    bias = elf.load_bias(mapping_low)
    return bias + sym.value
