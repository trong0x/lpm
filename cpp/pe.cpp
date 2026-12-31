// pe.cpp - PE/PE32+ parser (C++ port of lowlevel/pe.py).
#include "ll.hpp"

#include <cstdio>
#include <cstring>
#include <map>

namespace ll {

static uint16_t pe_u16(const std::string& d, uint64_t off) {
    if (off + 2 > d.size()) return 0;
    uint16_t v;
    std::memcpy(&v, d.data() + off, 2);
    return v;
}
static uint32_t pe_u32(const std::string& d, uint64_t off) {
    if (off + 4 > d.size()) return 0;
    uint32_t v;
    std::memcpy(&v, d.data() + off, 4);
    return v;
}
static uint64_t pe_u64(const std::string& d, uint64_t off) {
    if (off + 8 > d.size()) return 0;
    uint64_t v;
    std::memcpy(&v, d.data() + off, 8);
    return v;
}

bool Section::executable() const { return (characteristics & 0x20000000u) != 0; }
bool Section::writable() const { return (characteristics & 0x80000000u) != 0; }
bool Section::readable() const { return (characteristics & 0x40000000u) != 0; }
std::string Section::perms() const {
    std::string p;
    p += readable() ? 'r' : '-';
    p += writable() ? 'w' : '-';
    p += executable() ? 'x' : '-';
    return p;
}

static std::string read_cstr(const std::string& d, uint64_t off) {
    if (off >= d.size()) return "";
    size_t end = d.find('\0', off);
    if (end == std::string::npos) end = d.size();
    // Cap the read: a corrupt table can point at bytes without a NUL for
    // megabytes; the cap keeps each read bounded.
    if (end - off > MAX_STRING_LEN) end = off + MAX_STRING_LEN;
    return d.substr(off, end - off);
}

bool PeFile::rva_to_offset(uint64_t rva, uint64_t& out) const {
    for (const auto& s : sections) {
        uint64_t vsz = s.virtual_size > s.raw_size ? s.virtual_size : s.raw_size;
        if (rva >= s.virtual_address && rva < s.virtual_address + vsz) {
            uint64_t off = rva - s.virtual_address + s.raw_ptr;
            if (off < data.size()) { out = off; return true; }
        }
    }
    return false;
}

std::pair<uint32_t, uint32_t> PeFile::data_directory(int index) const {
    uint64_t off = dd_base + (uint64_t)index * 8;
    if (off + 8 > data.size()) return {0, 0};
    return {pe_u32(data, off), pe_u32(data, off + 4)};
}

bool PeFile::parse(const std::string& p) {
    path = p;
    error.clear();
    if (sys_read_file(p, data) < 0) { error = "cannot read file"; return false; }
    if (data.compare(0, 2, "MZ") != 0) {
        error = "not a PE file (missing MZ)";
        return false;
    }
    if (data.size() < 0x40) {
        error = "truncated DOS header (missing e_lfanew)";
        return false;
    }
    uint32_t e_lfanew = pe_u32(data, 0x3C);
    if ((uint64_t)e_lfanew + 4 > data.size()) {
        error = "e_lfanew past end of file";
        return false;
    }
    if (data.compare(e_lfanew, 4, "PE\0\0", 4) != 0) {
        error = "missing PE signature";
        return false;
    }
    uint64_t coff = e_lfanew + 4;
    if (coff + 20 > data.size()) {
        error = "truncated COFF header";
        return false;
    }
    machine = pe_u16(data, coff);
    uint16_t num_sections = pe_u16(data, coff + 2);
    uint16_t opt_size = pe_u16(data, coff + 16);
    uint64_t opt_off = coff + 20;
    if (opt_off + 2 > data.size()) {
        error = "truncated optional header";
        return false;
    }
    uint16_t opt_magic = pe_u16(data, opt_off);
    is_64 = (opt_magic == 0x20B);
    uint64_t need = is_64 ? (24 + 8) : (24 + 4);
    if (opt_off + need > data.size()) {
        error = "truncated optional header";
        return false;
    }
    if (is_64) {
        image_base = pe_u64(data, opt_off + 24);
        entry_point_rva = pe_u32(data, opt_off + 16);
        dd_base = opt_off + 112;
    } else {
        image_base = pe_u32(data, opt_off + 28);
        entry_point_rva = pe_u32(data, opt_off + 16);
        dd_base = opt_off + 96;
    }
    uint64_t sec_off = opt_off + opt_size;
    sections.clear();
    for (uint16_t i = 0; i < num_sections; ++i) {
        uint64_t so = sec_off + (uint64_t)i * 40;
        if (so + 40 > data.size()) break;
        Section s;
        size_t nul = 8;
        for (size_t k = 0; k < 8; ++k)
            if (data[so + k] == '\0') { nul = k; break; }
        s.name = data.substr(so, nul);
        s.virtual_size = pe_u32(data, so + 8);
        s.virtual_address = pe_u32(data, so + 12);
        s.raw_size = pe_u32(data, so + 16);
        s.raw_ptr = pe_u32(data, so + 20);
        s.characteristics = pe_u32(data, so + 36);
        // Reject section file data that points outside the file: a corrupt
        // raw_size/raw_ptr otherwise makes rva_to_offset() land inside
        // unrelated data, turning the import table into millions of entries.
        if (s.raw_ptr + s.raw_size > data.size()) {
            char b[256];
            std::snprintf(b, sizeof(b),
                          "section '%s' raw data past end of file "
                          "(offset 0x%llx + size 0x%llx > 0x%llx)",
                          s.name.c_str(), (unsigned long long)s.raw_ptr,
                          (unsigned long long)s.raw_size,
                          (unsigned long long)data.size());
            error = b;
            return false;
        }
        uint64_t span = s.virtual_size > s.raw_size ? s.virtual_size : s.raw_size;
        if (s.virtual_address + span > 0xFFFFFFFFULL) {
            char b[256];
            std::snprintf(b, sizeof(b),
                          "section '%s' virtual range overflows 32-bit RVA space",
                          s.name.c_str());
            error = b;
            return false;
        }
        sections.push_back(std::move(s));
    }
    return true;
}

std::vector<PEImport> PeFile::imports() const {
    std::vector<PEImport> result;
    error.clear();
    auto dd = data_directory(IMAGE_DIRECTORY_IMPORT);
    uint32_t rva = dd.first;
    if (rva == 0) return result;
    uint64_t off = 0;
    if (!rva_to_offset(rva, off)) return result;
    uint64_t thunk_size = is_64 ? 8 : 4;
    uint64_t ord_flag = is_64 ? (1ULL << 63) : (1ULL << 31);
    for (uint64_t idx = 0;; ++idx) {
        if (idx >= MAX_IMPORT_DESCRIPTORS) {
            error = "too many import descriptors (> " +
                    std::to_string(MAX_IMPORT_DESCRIPTORS) +
                    "); corrupt import table";
            return result;
        }
        uint64_t entry_off = off + idx * 20;
        if (entry_off + 20 > data.size()) break;
        uint32_t orig_first_thunk = pe_u32(data, entry_off + 0);
        uint32_t name_rva = pe_u32(data, entry_off + 12);
        uint32_t first_thunk = pe_u32(data, entry_off + 16);
        if (name_rva == 0 && first_thunk == 0) break;
        uint64_t name_off = 0;
        std::string dll = "?";
        if (rva_to_offset(name_rva, name_off)) dll = read_cstr(data, name_off);
        uint32_t thunk_rva = orig_first_thunk ? orig_first_thunk : first_thunk;
        uint64_t thunk_off = 0;
        bool have_thunk = thunk_rva && rva_to_offset(thunk_rva, thunk_off);
        uint32_t iat_base = first_thunk;
        uint64_t t = 0;
        if (have_thunk) {
            for (;; ++t) {
                if (t >= MAX_THUNKS_PER_DLL) {
                    error = "too many thunks for '" + dll + "' (> " +
                            std::to_string(MAX_THUNKS_PER_DLL) +
                            "); corrupt import table";
                    return result;
                }
                if (result.size() >= MAX_IMPORTS) {
                    error = "too many imports (> " +
                            std::to_string(MAX_IMPORTS) +
                            "); corrupt import table";
                    return result;
                }
                uint64_t t_off = thunk_off + t * thunk_size;
                if (t_off + thunk_size > data.size()) break;
                uint64_t val = is_64 ? pe_u64(data, t_off) : pe_u32(data, t_off);
                if (val == 0) break;
                if (val & ord_flag) {
                    PEImport imp;
                    imp.dll = dll;
                    imp.has_ordinal = true;
                    imp.ordinal = (uint16_t)(val & 0xFFFF);
                    imp.name = "ord_" + std::to_string(imp.ordinal);
                    imp.hint = 0;
                    imp.iat_rva = iat_base + t * thunk_size;
                    result.push_back(std::move(imp));
                } else {
                    uint64_t hint_off = 0;
                    uint16_t hint = 0;
                    std::string fname = "?";
                    if (rva_to_offset(val & 0x7FFFFFFF, hint_off) &&
                        hint_off + 2 < data.size()) {
                        hint = pe_u16(data, hint_off);
                        fname = read_cstr(data, hint_off + 2);
                    }
                    PEImport imp;
                    imp.dll = dll;
                    imp.name = fname;
                    imp.hint = hint;
                    imp.has_ordinal = false;
                    imp.iat_rva = iat_base + t * thunk_size;
                    result.push_back(std::move(imp));
                }
            }
        }
    }
    return result;
}

std::vector<PEExport> PeFile::exports() const {
    std::vector<PEExport> result;
    auto dd = data_directory(IMAGE_DIRECTORY_EXPORT);
    uint32_t rva = dd.first;
    if (rva == 0) return result;
    uint64_t off = 0;
    if (!rva_to_offset(rva, off)) return result;
    if (off + 40 > data.size()) return result;
    uint32_t number_of_functions = pe_u32(data, off + 20);
    uint32_t number_of_names = pe_u32(data, off + 24);
    uint32_t addr_of_functions = pe_u32(data, off + 28);
    uint32_t addr_of_names = pe_u32(data, off + 32);
    uint32_t addr_of_ordinals = pe_u32(data, off + 36);
    uint32_t ordinal_base = pe_u32(data, off + 16);
    uint64_t funcs_off = 0, names_off = 0, ords_off = 0;
    if (!rva_to_offset(addr_of_functions, funcs_off)) return result;
    bool have_names = rva_to_offset(addr_of_names, names_off) &&
                      rva_to_offset(addr_of_ordinals, ords_off);
    // Map function index -> name (from the name/ordinal tables).
    std::map<uint32_t, std::string> names_by_index;
    if (have_names) {
        for (uint32_t i = 0; i < number_of_names; ++i) {
            uint32_t name_rva = pe_u32(data, names_off + i * 4);
            uint64_t ord_index_off = ords_off + i * 2;
            if (ord_index_off + 2 > data.size()) break;
            uint16_t ord_index = pe_u16(data, ord_index_off);
            uint64_t name_off = 0;
            if (!rva_to_offset(name_rva, name_off)) continue;
            if (names_by_index.find(ord_index) == names_by_index.end())
                names_by_index[ord_index] = read_cstr(data, name_off);
        }
    }
    for (uint32_t idx = 0; idx < number_of_functions; ++idx) {
        uint64_t func_off = funcs_off + (uint64_t)idx * 4;
        if (func_off + 4 > data.size()) break;
        uint32_t func_rva = pe_u32(data, func_off);
        if (func_rva == 0) continue;  // unused EAT slot
        auto it = names_by_index.find(idx);
        std::string name = (it != names_by_index.end()) ? it->second : "";
        result.push_back(PEExport{name, func_rva,
                                  (uint32_t)ordinal_base + idx});
    }
    return result;
}

}  // namespace ll
