// ll.hpp - shared types for the low-level analysis toolkit (C++ port).
// Semantics mirror the Python reference in lowlevel/*.py exactly.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace ll {

// ---- assembly-backed low-level I/O (syscall_io.cpp) ----------------------
// Direct Linux syscalls; no libc buffering, no errno side effects.
ssize_t sys_read_file(const std::string& path, std::string& out);
bool    sys_readlink(const std::string& path, std::string& out);
ssize_t sys_pread(int fd, void* buf, size_t count, uint64_t offset);
int     sys_open_readonly(const std::string& path);
void    sys_close(int fd);

// ---- assembly-backed parsers (parse_asm.cpp) -----------------------------
// Strict hex (no 0x prefix) and decimal uppers. Return true on full success.
bool parse_hex(const char* s, size_t n, uint64_t& out);
bool parse_u64_dec(const char* s, size_t n, uint64_t& out);
int64_t parse_i64_dec(const char* s, size_t n);

std::string hex_lower(uint64_t v);   // "0x..." like Python hex()

// ---- process info (proc.cpp) --------------------------------------------
struct ThreadInfo {
    int tid = 0;
    std::string name, state;
};

struct ProcessInfo {
    int pid = 0;
    int ppid = 0;
    std::string name;
    std::string state;
    int uid = -1;
    std::string user;
    int threads = 0;
    int tracer = 0;
    std::string exe, cwd;
    std::vector<std::string> cmdline;
    std::string cmdline_str() const;
    uint64_t starttime = 0;
};

std::vector<int> list_pids();
bool read_process(int pid, ProcessInfo& out);
std::vector<ProcessInfo> all_processes();
std::vector<int> ancestors(int pid, const std::vector<ProcessInfo>& procs);
std::vector<int> children(int pid, const std::vector<ProcessInfo>& procs);
std::vector<ThreadInfo> read_threads(int pid);
std::string uid_to_name(int uid);

// ---- maps (maps.cpp) ----------------------------------------------------
struct Mapping {
    uint64_t start = 0, end = 0;
    std::string perms;  // e.g. "r-xp"
    uint64_t offset = 0;
    std::string dev;
    uint64_t inode = 0;
    std::string pathname;
    uint64_t size() const { return end - start; }
    bool readable() const;
    bool writable() const;
    bool executable() const;
    bool is_anonymous() const;
};

std::vector<Mapping> read_maps(int pid);
std::vector<Mapping> read_maps_checked(int pid, bool& ok);
// Group file-backed mappings (pathname starting '/') -> (min start, max end).
// Preserves first-seen order of the pathname key. With executable_only=true a
// file is only included when at least one of its mappings is executable.
std::vector<std::pair<std::string, std::pair<uint64_t, uint64_t>>>
module_ranges(int pid, bool executable_only = false);
std::vector<std::pair<std::string, std::pair<uint64_t, uint64_t>>>
module_ranges_checked(int pid, bool& ok, bool executable_only = false);
std::string basename_of(const std::string& path);

// ---- elf symbol table (elfsym.cpp) --------------------------------------
constexpr uint8_t STT_NOTYPE = 0;
constexpr uint8_t STT_OBJECT = 1;
constexpr uint8_t STT_FUNC = 2;
constexpr uint8_t STT_GNU_IFUNC = 10;

struct Symbol {
    std::string name;
    uint64_t value = 0;
    uint64_t size = 0;
    uint8_t stype = 0, bind = 0;
    uint16_t shndx = 0;
    uint16_t version = 0;        // raw .gnu.version entry (0 = none)
    bool has_version = false;
    bool version_hidden() const { return has_version && (version & 0x8000); }
    bool is_default_version() const { return !version_hidden(); }
};

struct ElfFile {
    std::string path;
    std::string data;
    bool is_le = true;
    uint64_t e_phoff = 0, e_shoff = 0;
    uint16_t e_phentsize = 0, e_phnum = 0, e_shentsize = 0, e_shnum = 0;
    struct PTLoad { uint64_t vaddr, offset, filesz, memsz; uint32_t flags; };
    std::vector<PTLoad> pt_loads;
    bool load(const std::string& path);
    uint64_t load_bias(uint64_t mapping_low) const;
    std::vector<Symbol> read_symbols(bool dynsym_only) const;
    bool find_symbol(const std::string& name, Symbol& out) const;
    std::vector<std::string> imports() const;  // relocation-derived import names
    // .text section (or first SHF_EXECINSTR section): addr/offset/size.
    bool text_section(uint64_t& addr, uint64_t& offset, uint64_t& size) const;
};

bool elf_resolve_address(const ElfFile& elf, uint64_t mapping_low,
                         const std::string& symbol, uint64_t& out);

// ---- PE (pe.cpp) --------------------------------------------------------
constexpr int IMAGE_DIRECTORY_EXPORT = 0;
constexpr int IMAGE_DIRECTORY_IMPORT = 1;

// Memory-safety limits (keep in sync with lowlevel/pe.py): a corrupt PE can
// make the import tables look cyclic or enormous; exceeding a limit is
// reported through PeFile::error so pescan exits 2 with a clear message.
constexpr uint32_t MAX_IMPORT_DESCRIPTORS = 4096;   // import descriptors/file
constexpr uint64_t MAX_THUNKS_PER_DLL = 65536;      // lookup thunks per DLL
constexpr uint64_t MAX_IMPORTS = 200000;            // total imports per file
constexpr uint64_t MAX_STRING_LEN = 4096;           // bytes of a single cstr

struct Section {
    std::string name;
    uint64_t virtual_address = 0, virtual_size = 0, raw_size = 0, raw_ptr = 0;
    uint32_t characteristics = 0;
    bool executable() const;
    bool writable() const;
    bool readable() const;
    std::string perms() const;  // "r-x" / "rw-" ...
};

struct PEImport {
    std::string dll, name;
    uint16_t hint = 0;
    bool has_ordinal = false;
    uint16_t ordinal = 0;
    uint64_t iat_rva = 0;
};

struct PEExport {
    std::string name;
    uint64_t rva = 0;
    uint32_t ordinal = 0;
};

struct PeFile {
    std::string path;
    std::string data;
    // Reason the last parse()/imports()/exports() call failed ("" = ok).
    // `mutable` so the const table readers can report a limit violation.
    mutable std::string error;
    bool is_64 = false;
    uint64_t image_base = 0;
    uint32_t entry_point_rva = 0;
    uint32_t machine = 0;
    uint64_t dd_base = 0;
    std::vector<Section> sections;

    bool parse(const std::string& path);
    bool rva_to_offset(uint64_t rva, uint64_t& out) const;
    std::pair<uint32_t, uint32_t> data_directory(int index) const;
    std::vector<PEImport> imports() const;
    std::vector<PEExport> exports() const;
};

// ---- output (output.cpp) ------------------------------------------------
// The Python emits JSON via json.dump(indent=2) and tables via emit_table.
// We reproduce the JSON exactly; table is best-effort human-readable.
std::string json_escape(const std::string& s);

}  // namespace ll
