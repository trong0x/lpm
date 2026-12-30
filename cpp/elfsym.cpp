// elfsym.cpp - ELF64 symbol/import reader (C++ port of lowlevel/elfsym.py).
#include "ll.hpp"

#include <algorithm>
#include <cstring>

namespace ll {

static uint16_t rd_u16(const std::string& d, uint64_t off, bool le) {
    if (off + 2 > d.size()) return 0;
    uint16_t v;
    std::memcpy(&v, d.data() + off, 2);
    if (!le) v = __builtin_bswap16(v);
    return v;
}
static uint32_t rd_u32(const std::string& d, uint64_t off, bool le) {
    if (off + 4 > d.size()) return 0;
    uint32_t v;
    std::memcpy(&v, d.data() + off, 4);
    if (!le) v = __builtin_bswap32(v);
    return v;
}
static uint64_t rd_u64(const std::string& d, uint64_t off, bool le) {
    if (off + 8 > d.size()) return 0;
    uint64_t v;
    std::memcpy(&v, d.data() + off, 8);
    if (!le) v = __builtin_bswap64(v);
    return v;
}

struct Shdr {
    uint32_t name = 0, type = 0;
    uint64_t flags = 0, addr = 0, offset = 0, size = 0;
    uint32_t link = 0, info = 0, addralign = 0, entsize = 0;
};

static std::vector<Shdr> read_shdrs(const ElfFile& e) {
    std::vector<Shdr> out;
    if (e.e_shoff == 0 || e.e_shnum == 0 || e.e_shentsize == 0) return out;
    for (uint64_t i = 0; i < e.e_shnum; ++i) {
        uint64_t off = e.e_shoff + i * e.e_shentsize;
        if (off + e.e_shentsize > e.data.size()) break;
        Shdr s;
        s.name = rd_u32(e.data, off + 0, e.is_le);
        s.type = rd_u32(e.data, off + 4, e.is_le);
        s.flags = rd_u64(e.data, off + 8, e.is_le);
        s.addr = rd_u64(e.data, off + 16, e.is_le);
        s.offset = rd_u64(e.data, off + 24, e.is_le);
        s.size = rd_u64(e.data, off + 32, e.is_le);
        s.link = rd_u32(e.data, off + 40, e.is_le);
        s.info = rd_u32(e.data, off + 44, e.is_le);
        s.addralign = rd_u64(e.data, off + 48, e.is_le);
        s.entsize = rd_u32(e.data, off + 56, e.is_le);
        out.push_back(s);
    }
    return out;
}

bool ElfFile::load(const std::string& p) {
    path = p;
    if (sys_read_file(p, data) < 0) return false;
    if (data.size() < 64) return false;
    if (data.compare(0, 4, "\x7f" "ELF") != 0) return false;
    uint8_t cls = (uint8_t)data[4];
    uint8_t endian = (uint8_t)data[5];
    if (cls != 2) return false;  // 64-bit only, like Python
    is_le = (endian == 1);
    e_phoff = rd_u64(data, 32, is_le);
    e_shoff = rd_u64(data, 40, is_le);
    e_phentsize = rd_u16(data, 54, is_le);
    e_phnum = rd_u16(data, 56, is_le);
    e_shentsize = rd_u16(data, 58, is_le);
    e_shnum = rd_u16(data, 60, is_le);
    pt_loads.clear();
    for (uint64_t i = 0; i < e_phnum; ++i) {
        uint64_t off = e_phoff + i * e_phentsize;
        if (off + e_phentsize > data.size()) break;
        uint32_t p_type = rd_u32(data, off, is_le);
        if (p_type != 1) continue;  // PT_LOAD
        PTLoad l;
        l.flags = rd_u32(data, off + 4, is_le);
        l.offset = rd_u64(data, off + 8, is_le);
        l.vaddr = rd_u64(data, off + 16, is_le);
        l.filesz = rd_u64(data, off + 32, is_le);
        l.memsz = rd_u64(data, off + 40, is_le);
        pt_loads.push_back(l);
    }
    return true;
}

uint64_t ElfFile::load_bias(uint64_t mapping_low) const {
    if (pt_loads.empty()) return 0;
    uint64_t lowest = pt_loads[0].vaddr;
    for (const auto& l : pt_loads)
        if (l.vaddr < lowest) lowest = l.vaddr;
    return mapping_low - (lowest & ~0xFFFULL);
}

static std::vector<Symbol> read_symtab(const ElfFile& e, const Shdr& sh,
                                       const std::string& strtab,
                                       const std::vector<uint16_t>* versym) {
    std::vector<Symbol> out;
    uint64_t entsize = sh.entsize ? sh.entsize : 24;
    uint64_t n = sh.size / entsize;
    for (uint64_t i = 0; i < n; ++i) {
        uint64_t off = sh.offset + i * entsize;
        if (off + 24 > e.data.size()) break;
        uint32_t st_name = rd_u32(e.data, off + 0, e.is_le);
        uint8_t st_info = (uint8_t)e.data[off + 4];
        uint16_t st_shndx = rd_u16(e.data, off + 6, e.is_le);
        uint64_t st_value = rd_u64(e.data, off + 8, e.is_le);
        uint64_t st_size = rd_u64(e.data, off + 16, e.is_le);
        if (st_name == 0) continue;
        if (st_name >= strtab.size()) continue;
        size_t nul = strtab.find('\0', st_name);
        std::string name = (nul == std::string::npos)
                               ? strtab.substr(st_name)
                               : strtab.substr(st_name, nul - st_name);
        Symbol s;
        s.name = name;
        s.value = st_value;
        s.size = st_size;
        s.stype = st_info & 0xF;
        s.bind = st_info >> 4;
        s.shndx = st_shndx;
        if (versym && i < versym->size() && (*versym)[i] != 0) {
            s.version = (*versym)[i];
            s.has_version = true;
        }
        out.push_back(std::move(s));
    }
    return out;
}

// .gnu.version entries linked to dynsym[dynsym_idx], if any.
static bool read_versym(const ElfFile& e, const std::vector<Shdr>& shdrs,
                        size_t dynsym_idx, size_t dynsym_count,
                        std::vector<uint16_t>& out) {
    for (const auto& sh : shdrs) {
        if (sh.type != 0x6FFFFFFF || sh.link != dynsym_idx) continue;  // SHT_GNU_versym
        if (sh.offset > e.data.size()) return false;
        size_t available = std::min<size_t>(sh.size / 2,
                                            (e.data.size() - sh.offset) / 2);
        size_t count = std::min<size_t>(dynsym_count, available);
        if (count == 0) return false;
        out.assign(count, 0);
        for (size_t i = 0; i < count; ++i)
            out[i] = rd_u16(e.data, sh.offset + i * 2, e.is_le);
        if (count < dynsym_count) out.resize(dynsym_count, 0);
        return true;
    }
    return false;
}

std::vector<Symbol> ElfFile::read_symbols(bool dynsym_only) const {
    std::vector<Symbol> syms;
    auto shdrs = read_shdrs(*this);
    std::vector<std::string> strtabs(shdrs.size());
    std::vector<char> have_str(shdrs.size(), 0);
    for (size_t sh_idx = 0; sh_idx < shdrs.size(); ++sh_idx) {
        const auto& sh = shdrs[sh_idx];
        if (sh.type != 2 && sh.type != 11) continue;  // SYMTAB / DYNSYM
        if (dynsym_only && sh.type != 11) continue;
        if (sh.link >= shdrs.size()) continue;
        const Shdr& sstr = shdrs[sh.link];
        if (sstr.offset == 0) continue;
        if (!have_str[sh.link]) {
            if (sstr.offset <= data.size() && sstr.offset + sstr.size <= data.size())
                strtabs[sh.link] = data.substr(sstr.offset, sstr.size);
            have_str[sh.link] = 1;
        }
        std::vector<uint16_t> versym;
        const std::vector<uint16_t>* vp = nullptr;
        if (sh.type == 11) {
            uint64_t estride = sh.entsize ? sh.entsize : 24;
            if (read_versym(*this, shdrs, sh_idx, (size_t)(sh.size / estride),
                            versym))
                vp = &versym;
        }
        auto part = read_symtab(*this, sh, strtabs[sh.link], vp);
        syms.insert(syms.end(), part.begin(), part.end());
    }
    return syms;
}

bool ElfFile::find_symbol(const std::string& name, Symbol& out) const {
    // Prefer a defined symbol; among duplicates prefer the default version.
    for (int pass = 0; pass < 2; ++pass) {
        bool dynsym_only = (pass == 1);
        bool have = false;
        Symbol first;
        for (const auto& s : read_symbols(dynsym_only)) {
            if (s.name != name || s.shndx == 0) continue;
            if (!have) { first = s; have = true; }
            if (s.is_default_version()) { out = s; return true; }
        }
        if (have) { out = first; return true; }
    }
    return false;
}

bool elf_resolve_address(const ElfFile& elf, uint64_t mapping_low,
                         const std::string& symbol, uint64_t& out) {
    Symbol s;
    if (!elf.find_symbol(symbol, s)) return false;
    out = elf.load_bias(mapping_low) + s.value;
    return true;
}

// Imports derived from relocation tables (.rela/.rel): for each relocation
// entry whose symbol table is .dynsym, record the symbol name. Sorted unique,
// mirroring importscan.py _imports_for_elf (which dedups then sorts).
bool ElfFile::text_section(uint64_t& addr, uint64_t& offset, uint64_t& size) const {
    auto shdrs = read_shdrs(*this);
    uint16_t e_shstrndx = rd_u16(data, 62, is_le);
    std::string shstrtab;
    if (e_shstrndx < shdrs.size()) {
        const Shdr& s = shdrs[e_shstrndx];
        if (s.offset + s.size <= data.size())
            shstrtab = data.substr(s.offset, s.size);
    }
    auto sec_name = [&](const Shdr& sh) -> std::string {
        uint32_t n = sh.name;
        if (n >= shstrtab.size()) return "";
        size_t nul = shstrtab.find('\0', n);
        if (nul == std::string::npos) return shstrtab.substr(n);
        return shstrtab.substr(n, nul - n);
    };
    bool have_fallback = false;
    uint64_t fb_addr = 0, fb_off = 0, fb_size = 0;
    for (const auto& sh : shdrs) {
        std::string name = sec_name(sh);
        if (name == ".text") {
            addr = sh.addr; offset = sh.offset; size = sh.size;
            return true;
        }
        if (!have_fallback && (sh.flags & 0x4)) {  // SHF_EXECINSTR
            have_fallback = true;
            fb_addr = sh.addr; fb_off = sh.offset; fb_size = sh.size;
        }
    }
    if (have_fallback) { addr = fb_addr; offset = fb_off; size = fb_size; return true; }
    return false;
}

std::vector<std::string> ElfFile::imports() const {
    std::vector<std::string> out;
    std::vector<std::string> seen;  // dedup (names sorted at end)
    auto shdrs = read_shdrs(*this);
    // SHT_RELA=4, SHT_REL=9
    for (const auto& sh : shdrs) {
        bool is_rela = (sh.type == 4);
        if (sh.type != 4 && sh.type != 9) continue;
        if (sh.link >= shdrs.size()) continue;
        const Shdr& sym_sh = shdrs[sh.link];
        if (sym_sh.type != 11) continue;  // must be .dynsym
        if (sym_sh.link >= shdrs.size()) continue;
        const Shdr& sstr = shdrs[sym_sh.link];
        std::string strtab, symtab;
        if (sstr.offset + sstr.size <= data.size())
            strtab = data.substr(sstr.offset, sstr.size);
        if (sym_sh.offset + sym_sh.size <= data.size())
            symtab = data.substr(sym_sh.offset, sym_sh.size);
        uint64_t sym_entsize = sym_sh.entsize ? sym_sh.entsize : 24;
        uint64_t rel_entsize = sh.entsize ? sh.entsize : (is_rela ? 24 : 16);
        uint64_t n = sh.size / rel_entsize;
        for (uint64_t i = 0; i < n; ++i) {
            uint64_t off = sh.offset + i * rel_entsize;
            if (off + 24 > data.size()) break;
            uint64_t r_info = rd_u64(data, off + 8, is_le);
            uint64_t sym_index = r_info >> 32;
            uint64_t soff = sym_index * sym_entsize;
            if (soff + 24 > symtab.size()) continue;
            uint32_t st_name = rd_u32(symtab, soff + 0, is_le);
            if (st_name == 0) continue;
            if (st_name >= strtab.size()) continue;
            size_t nul = strtab.find('\0', st_name);
            std::string name = (nul == std::string::npos)
                                   ? strtab.substr(st_name)
                                   : strtab.substr(st_name, nul - st_name);
            if (name.empty()) continue;
            if (std::find(seen.begin(), seen.end(), name) == seen.end()) {
                seen.push_back(name);
                out.push_back(name);
            }
        }
    }
    std::sort(out.begin(), out.end());
    return out;
}

}  // namespace ll
