// main.cpp - unified CLI + exact JSON/table emitters.
// Reproduces the Python reference output byte-for-byte for `--format json`.
#include "ll.hpp"

#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <cctype>
#include <algorithm>
#include <tuple>

using namespace ll;

// ---- ordered JSON value model ------------------------------------------
// Value is either a string, integer, null, or raw. We keep keys in insertion
// order (vector of pairs) to match Python dict order exactly.
struct JVal {
    enum Kind { STR, INT, NULLV, BOOL, ARR, OBJ } kind = NULLV;
    std::string s;
    long long i = 0;
    unsigned long long u = 0;
    bool b = false;
    std::vector<JVal> arr;                          // ARR
    std::vector<std::pair<std::string, JVal>> obj;  // OBJ
    static JVal str(const std::string& v) { JVal j; j.kind = STR; j.s = v; return j; }
    static JVal num(long long v) { JVal j; j.kind = INT; j.i = v; return j; }
    static JVal unum(unsigned long long v) {
        JVal j; j.kind = INT; j.i = (long long)v; j.u = v;
        j.unsigned_val = true; return j;
    }
    static JVal null() { JVal j; j.kind = NULLV; return j; }
    static JVal boolean(bool v) { JVal j; j.kind = BOOL; j.b = v; return j; }
    static JVal array(std::vector<JVal> v) { JVal j; j.kind = ARR; j.arr = std::move(v); return j; }
    static JVal object(std::vector<std::pair<std::string, JVal>> v) {
        JVal j; j.kind = OBJ; j.obj = std::move(v); return j;
    }
    bool unsigned_val = false;
};

using Row = std::vector<std::pair<std::string, JVal>>;

static void emit_json_val(std::string& out, const JVal& v) {
    switch (v.kind) {
        case JVal::STR: out += "\""; out += json_escape(v.s); out += "\""; break;
        case JVal::INT:
            if (v.unsigned_val) out += std::to_string(v.u);
            else out += std::to_string(v.i);
            break;
        case JVal::NULLV: out += "null"; break;
        case JVal::BOOL: out += v.b ? "true" : "false"; break;
        default: break;  // ARR/OBJ are emitted by emit_pp, not here
    }
}

// Emit array of objects with indent=2 exactly like json.dump(rows, indent=2).
static std::string dump_rows(const std::vector<Row>& rows) {
    std::string out;
    if (rows.empty()) return "[]";
    out += "[\n";
    for (size_t r = 0; r < rows.size(); ++r) {
        out += "  {\n";
        for (size_t k = 0; k < rows[r].size(); ++k) {
            out += "    \"" + json_escape(rows[r][k].first) + "\": ";
            emit_json_val(out, rows[r][k].second);
            if (k + 1 < rows[r].size()) out += ",";
            out += "\n";
        }
        out += "  }";
        if (r + 1 < rows.size()) out += ",";
        out += "\n";
    }
    out += "]";
    return out;
}

// Emit a single object (used by apiresolve --symbol/--address).
static std::string dump_object(const Row& row) {
    std::string out = "{\n";
    for (size_t k = 0; k < row.size(); ++k) {
        out += "  \"" + json_escape(row[k].first) + "\": ";
        emit_json_val(out, row[k].second);
        if (k + 1 < row.size()) out += ",";
        out += "\n";
    }
    out += "}";
    return out;
}

// js function name; Python emits f"0x{p.machine:04x}" for the PE machine.
static std::string hex_lower_4(uint64_t v) {
    static const char* digits = "0123456789abcdef";
    std::string out = "0x";
    for (int shift = 12; shift >= 0; shift -= 4)
        out += digits[(v >> shift) & 0xF];
    return out;
}

// Recursive pretty-printer mirroring Python json.dump(indent=2) for nested
// dicts/lists (used by procscan --tree and pescan overview JSON).
static void emit_pp(std::string& out, const JVal& v, int lvl) {
    std::string ind((size_t)lvl * 2, ' ');
    std::string ind1((size_t)(lvl + 1) * 2, ' ');
    switch (v.kind) {
        case JVal::ARR: {
            if (v.arr.empty()) { out += "[]"; return; }
            out += "[\n";
            for (size_t i = 0; i < v.arr.size(); ++i) {
                out += ind1;
                emit_pp(out, v.arr[i], lvl + 1);
                if (i + 1 < v.arr.size()) out += ",";
                out += "\n";
            }
            out += ind + "]";
            return;
        }
        case JVal::OBJ: {
            if (v.obj.empty()) { out += "{}"; return; }
            out += "{\n";
            for (size_t i = 0; i < v.obj.size(); ++i) {
                out += ind1 + "\"" + json_escape(v.obj[i].first) + "\": ";
                emit_pp(out, v.obj[i].second, lvl + 1);
                if (i + 1 < v.obj.size()) out += ",";
                out += "\n";
            }
            out += ind + "}";
            return;
        }
        default:
            emit_json_val(out, v);
    }
}

static std::string dump_pp(const JVal& v) {
    std::string out;
    emit_pp(out, v, 0);
    return out;
}

// Table emitter: two-space column separation, "-" underline. Best-effort
// human layout (the JSON path is the byte-exact one). Matches Python's widths.
static void emit_table(const std::vector<Row>& rows,
                       const std::vector<std::string>& fields) {
    if (rows.empty()) return;
    std::vector<size_t> w(fields.size());
    for (size_t f = 0; f < fields.size(); ++f) w[f] = fields[f].size();
    auto cell = [](const Row& r, const std::string& key) -> std::string {
        for (const auto& kv : r)
            if (kv.first == key) {
                switch (kv.second.kind) {
                    case JVal::STR: return kv.second.s;
                    case JVal::INT:
                        return kv.second.unsigned_val ? std::to_string(kv.second.u)
                                                      : std::to_string(kv.second.i);
                    case JVal::NULLV: return "None";
                    case JVal::BOOL: return kv.second.b ? "True" : "False";
                    default: return "";
                }
            }
        return "";
    };
    for (const auto& r : rows)
        for (size_t f = 0; f < fields.size(); ++f)
            w[f] = std::max(w[f], cell(r, fields[f]).size());
    auto pad = [](const std::string& s, size_t width) {
        std::string out = s;
        if (out.size() < width) out.append(width - out.size(), ' ');
        return out;
    };
    printf("%s", pad(fields[0], w[0]).c_str());
    for (size_t f = 1; f < fields.size(); ++f) printf("  %s", pad(fields[f], w[f]).c_str());
    printf("\n");
    printf("%s", std::string(w[0], '-').c_str());
    for (size_t f = 1; f < fields.size(); ++f) {
        printf("  ");
        printf("%s", std::string(w[f], '-').c_str());
    }
    printf("\n");
    for (const auto& r : rows) {
        // Python emit_table does line.rstrip() per row, so trailing pad removed.
        std::string line = pad(cell(r, fields[0]), w[0]);
        for (size_t f = 1; f < fields.size(); ++f)
            line += "  " + pad(cell(r, fields[f]), w[f]);
        while (!line.empty() && line.back() == ' ') line.pop_back();
        printf("%s\n", line.c_str());
    }
}

static bool want_json(const std::string& fmt) { return fmt == "json"; }
static bool want_csv(const std::string& fmt) { return fmt == "csv"; }

// CSV cell text matching Python's csv.DictWriter on emit_csv values:
// strings as-is, ints in decimal, None as "", bool as True/False.
static std::string csv_cell(const Row& r, const std::string& key) {
    for (const auto& kv : r)
        if (kv.first == key) {
            switch (kv.second.kind) {
                case JVal::STR: return kv.second.s;
                case JVal::INT:
                    return kv.second.unsigned_val ? std::to_string(kv.second.u)
                                                  : std::to_string(kv.second.i);
                case JVal::NULLV: return "";
                case JVal::BOOL: return kv.second.b ? "True" : "False";
                default: return "";
            }
        }
    return "";
}

// Minimal quoting like Python's csv QUOTE_MINIMAL: quote when the field
// contains the delimiter, a quote, CR or LF (doubling embedded quotes).
static std::string csv_quote(const std::string& s) {
    bool need = false;
    for (char c : s)
        if (c == ',' || c == '"' || c == '\r' || c == '\n') { need = true; break; }
    if (!need) return s;
    std::string out = "\"";
    for (char c : s) {
        if (c == '"') out += "\"\"";
        else out += c;
    }
    out += "\"";
    return out;
}

// CSV emitter: header + rows, CRLF line endings (Python csv default).
static void emit_csv(const std::vector<Row>& rows,
                     const std::vector<std::string>& fields) {
    std::string line;
    for (size_t f = 0; f < fields.size(); ++f) {
        if (f) line += ",";
        line += csv_quote(fields[f]);
    }
    printf("%s\r\n", line.c_str());
    for (const auto& r : rows) {
        line.clear();
        for (size_t f = 0; f < fields.size(); ++f) {
            if (f) line += ",";
            line += csv_quote(csv_cell(r, fields[f]));
        }
        printf("%s\r\n", line.c_str());
    }
}

// Dispatch on --format: json / csv / table.
static void emit_rows(const std::string& fmt, const std::vector<Row>& rows,
                      const std::vector<std::string>& fields) {
    if (want_json(fmt)) { printf("%s\n", dump_rows(rows).c_str()); return; }
    if (want_csv(fmt)) { emit_csv(rows, fields); return; }
    emit_table(rows, fields);
}

// ---- procscan -----------------------------------------------------------
static Row proc_row(const ProcessInfo& p) {
    Row r;
    r.push_back({"pid", JVal::num(p.pid)});
    r.push_back({"ppid", JVal::num(p.ppid)});
    r.push_back({"name", JVal::str(p.name)});
    r.push_back({"state", JVal::str(p.state)});
    r.push_back({"uid", JVal::num(p.uid)});
    r.push_back({"user", JVal::str(p.user)});
    r.push_back({"threads", JVal::num(p.threads)});
    r.push_back({"tracer", JVal::num(p.tracer)});
    r.push_back({"exe", JVal::str(p.exe)});
    r.push_back({"cwd", JVal::str(p.cwd)});
    r.push_back({"cmdline", JVal::str(p.cmdline_str())});
    r.push_back({"starttime", JVal::num((long long)p.starttime)});
    return r;
}

static int cmd_procscan(const std::string& fmt, int pid, const std::string& name) {
    std::vector<Row> rows;
    if (!name.empty()) {
        std::string lname = name;
        for (auto& c : lname) c = (char)tolower((unsigned char)c);
        for (const auto& p : all_processes()) {
            std::string pn = p.name;
            for (auto& c : pn) c = (char)tolower((unsigned char)c);
            if (pn.find(lname) != std::string::npos) rows.push_back(proc_row(p));
        }
    } else if (pid > 0) {
        ProcessInfo p;
        if (read_process(pid, p)) rows.push_back(proc_row(p));
        else {
            fprintf(stderr, "no such process: %d\n", pid);
            return 2;
        }
    } else {
        for (const auto& p : all_processes()) rows.push_back(proc_row(p));
    }
    emit_rows(fmt, rows, {"pid", "ppid", "name", "user", "state",
                          "threads", "exe", "cmdline"});
    return 0;
}

// ---- modscan ------------------------------------------------------------
static int cmd_modscan(const std::string& fmt, int pid, bool mappings) {
    std::vector<Row> rows;
    bool ok = false;
    auto maps = read_maps_checked(pid, ok);
    if (!ok) {
        fprintf(stderr, "cannot read /proc/%d/maps\n", pid);
        return 2;
    }
    if (mappings) {
        for (const auto& m : maps) {
            Row r;
            r.push_back({"start", JVal::unum(m.start)});
            r.push_back({"end", JVal::unum(m.end)});
            r.push_back({"size", JVal::unum(m.size())});
            r.push_back({"perms", JVal::str(m.perms)});
            r.push_back({"offset", JVal::unum(m.offset)});
            r.push_back({"dev", JVal::str(m.dev)});
            r.push_back({"inode", JVal::unum(m.inode)});
            r.push_back({"pathname", JVal::str(m.pathname)});
            r.push_back({"anonymous", JVal::boolean(m.is_anonymous())});
            // Table/CSV columns are keyed "base"; JSON rows keep "start".
            if (!want_json(fmt)) r.push_back({"base", JVal::unum(m.start)});
            rows.push_back(r);
        }
        emit_rows(fmt, rows, {"base", "end", "size", "perms", "pathname"});
        return 0;
    }
    auto ranges = module_ranges(pid);
    for (const auto& kv : ranges) {
        Row r;
        r.push_back({"base", JVal::str(hex_lower(kv.second.first))});
        r.push_back({"end", JVal::str(hex_lower(kv.second.second))});
        r.push_back({"size", JVal::unum(kv.second.second - kv.second.first)});
        r.push_back({"perms", JVal::str("")});
        r.push_back({"pathname", JVal::str(kv.first)});
        rows.push_back(r);
    }
    emit_rows(fmt, rows, {"base", "end", "size", "pathname"});
    return 0;
}

// ---- memscan ------------------------------------------------------------
static int cmd_memscan(const std::string& fmt, int pid, bool rwx, bool anon_exec) {
    std::vector<Row> rows;
    bool ok = false;
    auto ms = read_maps_checked(pid, ok);
    if (!ok) {
        fprintf(stderr, "cannot read /proc/%d/maps\n", pid);
        return 2;
    }
    for (const auto& m : ms) {
        if (rwx && !(m.readable() && m.writable() && m.executable())) continue;
        if (anon_exec && !(m.executable() && m.is_anonymous())) continue;
        Row r;
        r.push_back({"base", JVal::str(hex_lower(m.start))});
        r.push_back({"end", JVal::str(hex_lower(m.end))});
        r.push_back({"size", JVal::unum(m.size())});
        r.push_back({"perms", JVal::str(m.perms)});
        r.push_back({"pathname", JVal::str(m.pathname)});
        rows.push_back(r);
    }
    emit_rows(fmt, rows, {"base", "end", "size", "perms", "pathname"});
    return 0;
}

// ---- memscan --scan-hex (chunked, parity with Python cmd_scan) ----------
// Reads /proc/<pid>/mem in fixed 256 KB chunks via the direct pread64 syscall
// wrapper, with a (needle.size()-1)-byte carry between chunks so a match that
// straddles a chunk boundary is never missed. Emits the same rows the Python
// reference does, in the same order, with the same limit/max-size semantics.
static bool decode_hex_pattern(const std::string& hex_pattern,
                               std::vector<unsigned char>& needle) {
    auto hexval = [](char c, int& out) -> bool {
        if (c >= '0' && c <= '9') { out = c - '0'; return true; }
        if (c >= 'a' && c <= 'f') { out = c - 'a' + 10; return true; }
        if (c >= 'A' && c <= 'F') { out = c - 'A' + 10; return true; }
        return false;
    };
    int hi = -1;
    for (char c : hex_pattern) {
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') continue;
        int v = 0;
        if (!hexval(c, v)) return false;
        if (hi < 0) hi = v;
        else { needle.push_back((unsigned char)((hi << 4) | v)); hi = -1; }
    }
    return hi < 0;  // even number of hex digits
}

static std::vector<Row> scan_hex_rows(int pid, const std::string& hex_pattern,
                                      long long limit, long long max_size,
                                      bool& fatal, bool& incomplete) {
    std::vector<Row> rows;
    fatal = false;
    incomplete = false;
    std::vector<unsigned char> needle;
    if (!decode_hex_pattern(hex_pattern, needle) || needle.empty()) {
        fprintf(stderr, "cannot parse hex pattern: %s\n", hex_pattern.c_str());
        fatal = true;
        return rows;
    }
    const size_t needle_len = needle.size();
    const size_t CHUNK = 256 * 1024;  // 256 KB fixed-size chunks
    const size_t carry_max = needle_len ? needle_len - 1 : 0;

    bool maps_ok = false;
    auto maps = read_maps_checked(pid, maps_ok);
    if (!maps_ok) {
        fprintf(stderr, "cannot read /proc/%d/maps\n", pid);
        fatal = true;
        return rows;
    }
    std::string mem_path = "/proc/" + std::to_string(pid) + "/mem";
    int fd = sys_open_readonly(mem_path);
    if (fd < 0) {
        // Mirror Python: "cannot open <path>: [Errno N] <message> '<path>'"
        int err = -fd;
        fprintf(stderr, "cannot open %s: [Errno %d] %s: '%s'\n",
                mem_path.c_str(), err, strerror(err), mem_path.c_str());
        fatal = true;
        return rows;
    }
    bool limit_on = (limit != 0);
    auto push_hit = [&](uint64_t va, const Mapping& m) {
        Row r;
        r.push_back({"address", JVal::str(hex_lower(va))});
        r.push_back({"perms", JVal::str(m.perms)});
        r.push_back({"pathname", JVal::str(m.pathname)});
        rows.push_back(std::move(r));
    };

    for (const auto& m : maps) {
        if (!m.readable() || m.size() == 0) continue;
        if (max_size && (long long)m.size() > max_size) continue;

        std::string carry;
        uint64_t pos = m.start;
        while (pos < m.end) {
            size_t want = (size_t)std::min<uint64_t>(CHUNK, m.end - pos);
            std::string chunk(want, '\0');
            size_t got = 0;
            bool read_err = false;
            while (got < want) {  // pread64 may return partial reads
                ssize_t n = sys_pread(fd, &chunk[got], want - got, pos + got);
                if (n < 0) { read_err = true; break; }
                if (n == 0) break;  // EOF within region
                got += (size_t)n;
            }
            chunk.resize(got);
            if (read_err && got == 0) {
                fprintf(stderr, "skipping region %s-%s (%s)\n",
                        hex_lower(m.start).c_str(), hex_lower(m.end).c_str(),
                        m.pathname.c_str());
                incomplete = true;
                break;
            }
            if (got == 0) {
                fprintf(stderr, "short read at %s (%s): got 0 of %llu bytes\n",
                        hex_lower(m.start).c_str(), m.pathname.c_str(),
                        (unsigned long long)m.size());
                incomplete = true;
                break;
            }
            if (got < want) {
                fprintf(stderr, "short read at %s (%s)\n",
                        hex_lower(pos).c_str(), m.pathname.c_str());
                incomplete = true;
            }

            if (needle_len > 0) {
                std::string window;
                window.reserve(carry.size() + chunk.size());
                window += carry;
                window += chunk;
                const size_t cz = carry.size();
                size_t idx = 0;
                while (idx + needle_len <= window.size()) {
                    size_t hit = window.find(
                        reinterpret_cast<const char*>(needle.data()), idx,
                        needle_len);
                    if (hit == std::string::npos) break;
                    // Accept iff the hit touches the new chunk data; a hit
                    // wholly inside `carry` was already reported last round.
                    if (hit + needle_len > cz) {
                        uint64_t va = (uint64_t)((int64_t)(pos - cz) +
                                                 (int64_t)hit);
                        push_hit(va, m);
                        if (limit_on && (long long)rows.size() >= limit) break;
                    }
                    idx = hit + 1;  // overlapping matches (Python idx = pos+1)
                }
                if (carry_max > 0) {
                    size_t wlen = window.size();
                    size_t from = (wlen > carry_max) ? wlen - carry_max : 0;
                    carry.assign(window, from, wlen - from);
                } else {
                    carry.clear();
                }
            } else {
                for (size_t b = 0; b < chunk.size(); ++b) {
                    push_hit(pos + b, m);
                    if (limit_on && (long long)rows.size() >= limit) break;
                }
            }
            if (limit_on && (long long)rows.size() >= limit) break;
            pos += got;
            if (got < want) break;  // short read -> region ended early
        }
        if (limit_on && (long long)rows.size() >= limit) break;
    }
    sys_close(fd);
    return rows;
}

static int cmd_memscan_scan(const std::string& fmt, int pid,
                            const std::string& hex_pattern,
                            long long limit, long long max_size) {
    bool fatal = false, incomplete = false;
    std::vector<Row> rows = scan_hex_rows(pid, hex_pattern, limit, max_size,
                                          fatal, incomplete);
    if (fatal) return 2;
    emit_rows(fmt, rows, {"address", "perms", "pathname"});
    return incomplete ? 2 : 0;
}

// ---- hookscan (disk-vs-memory integrity & hook detection) ---------------
// Mirrors Python tools/hookscan.py: compare the on-disk .text section (and the
// prologues of exported .dynsym functions, STT_FUNC) of each mapped ELF64
// module against the live bytes in /proc/<pid>/mem (read via pread64 chunks).
// Every row carries a `kind`: "text-patch" for a .text byte difference, and
// the same non-.text kinds the Python reference reports (anon-exec, ...).
static const char* KIND_TEXT = "text-patch";
static const char* KIND_ANON = "anon-exec";
static const char* ANON_MODULE = "[anon]";

static std::string bytes_hex(const char* p, size_t n) {
    static const char* d = "0123456789abcdef";
    std::string out;
    out.resize(n * 2);
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)p[i];
        out[i * 2] = d[c >> 4];
        out[i * 2 + 1] = d[c & 0xF];
    }
    return out;
}

// Read `length` bytes at `va` from /proc/<pid>/mem (fd already open) in 256 KB
// chunks. Returns whatever was readable (may be short) — mirrors Python.
static std::string read_mem_chunked(int fd, uint64_t va, uint64_t length) {
    const size_t CHUNK = 256 * 1024;
    std::string out;
    uint64_t pos = va, remaining = length;
    while (remaining > 0) {
        size_t want = (size_t)std::min<uint64_t>(CHUNK, remaining);
        std::string chunk(want, '\0');
        size_t got = 0;
        while (got < want) {
            ssize_t n = sys_pread(fd, &chunk[got], want - got, pos + got);
            if (n <= 0) break;  // error or EOF
            got += (size_t)n;
        }
        if (got == 0) break;
        out.append(chunk, 0, got);
        pos += got;
        remaining -= got;
        if (got < want) break;
    }
    return out;
}

// Open the ELF for a mapped module; for deleted files ("(deleted)" in maps)
// fall back to /proc/<pid>/map_files/<start>-<end> (per mapping, so consult
// /proc/<pid>/maps to find one that holds the ELF header) or /proc/<pid>/exe.
static bool open_module_elf(ElfFile& elf, int pid, const std::string& path,
                            uint64_t start, uint64_t end) {
    if (elf.load(path)) return true;
    const std::string del = " (deleted)";
    if (path.size() > del.size() &&
        path.compare(path.size() - del.size(), del.size(), del) == 0) {
        std::string real = path.substr(0, path.size() - del.size());
        std::string exe;
        if (sys_readlink("/proc/" + std::to_string(pid) + "/exe", exe) &&
            (exe == real || exe.compare(0, real.size(), real) == 0)) {
            if (elf.load("/proc/" + std::to_string(pid) + "/exe")) return true;
        }
        bool tried = false;
        for (const auto& m : read_maps(pid)) {
            if (m.pathname != path) continue;
            if (m.start != start && m.offset != 0) continue;
            tried = true;
            std::string mf = "/proc/" + std::to_string(pid) + "/map_files/" +
                             hex_lower(m.start).substr(2) + "-" +
                             hex_lower(m.end).substr(2);
            if (elf.load(mf)) return true;
        }
        if (!tried) {
            std::string mf = "/proc/" + std::to_string(pid) + "/map_files/" +
                             hex_lower(start).substr(2) + "-" +
                             hex_lower(end).substr(2);
            if (elf.load(mf)) return true;
        }
    }
    return false;
}

static std::vector<Row> hookscan_rows_for_module(int pid, const std::string& path,
                                                 uint64_t lowest_start,
                                                 uint64_t lowest_end,
                                                 bool& incomplete) {
    std::vector<Row> rows;
    incomplete = false;
    ElfFile elf;
    if (!open_module_elf(elf, pid, path, lowest_start, lowest_end)) {
        fprintf(stderr, "skipping module %s: cannot read ELF\n", path.c_str());
        incomplete = true;
        return rows;
    }
    uint64_t taddr = 0, toff = 0, tsize = 0;
    if (!elf.text_section(taddr, toff, tsize)) {
        fprintf(stderr, "skipping module %s: no executable section\n", path.c_str());
        incomplete = true;
        return rows;
    }
    if (tsize == 0 || toff + tsize > elf.data.size()) {
        fprintf(stderr, "skipping module %s: .text section out of range\n",
                path.c_str());
        incomplete = true;
        return rows;
    }

    uint64_t bias = elf.load_bias(lowest_start);
    uint64_t sec_va = bias + taddr;
    std::string disk = elf.data.substr(toff, tsize);

    std::string mem_path = "/proc/" + std::to_string(pid) + "/mem";
    int fd = sys_open_readonly(mem_path);
    if (fd < 0) {
        fprintf(stderr, "skipping module %s: cannot open %s\n", path.c_str(),
                mem_path.c_str());
        incomplete = true;
        return rows;
    }
    std::string mem = read_mem_chunked(fd, sec_va, tsize);
    if (mem.empty()) {
        fprintf(stderr, "incomplete read for module %s: got 0 of %llu bytes\n",
                path.c_str(), (unsigned long long)tsize);
        sys_close(fd);
        incomplete = true;
        return rows;
    }
    if (mem.size() < tsize) {
        fprintf(stderr, "incomplete read for module %s: got %llu of %llu bytes\n",
                path.c_str(), (unsigned long long)mem.size(),
                (unsigned long long)tsize);
        incomplete = true;
    }

    auto add_row = [&](const std::string& symbol, uint64_t off,
                       size_t len, bool has_symbol) {
        Row r;
        r.push_back({"module", JVal::str(basename_of(path))});
        r.push_back({"symbol", has_symbol ? JVal::str(symbol) : JVal::null()});
        r.push_back({"va", JVal::str(hex_lower(sec_va + off))});
        r.push_back({"offset", JVal::str(hex_lower(off))});
        r.push_back({"disk_bytes", JVal::str(bytes_hex(disk.data() + off, len))});
        r.push_back({"mem_bytes", JVal::str(bytes_hex(mem.data() + off, len))});
        r.push_back({"kind", JVal::str(KIND_TEXT)});
        rows.push_back(std::move(r));
    };
    // Row index by offset, for merging prologue rows into .text diff rows.
    std::vector<std::pair<uint64_t, size_t>> row_by_off;
    // Ranges of the .text diff runs (offsets within the section), for
    // deciding whether a prologue mismatch is already covered by a diff row.
    std::vector<std::pair<uint64_t, uint64_t>> diff_ranges;

    // Exported functions (STT_FUNC, name + size > 0), collected once; a
    // .text diff run is split at function boundaries so a run straddling two
    // adjacent functions becomes one row per function, with the bytes split
    // at the boundary. Each row is attributed to the symbol whose
    // [value, value+size) contains its start (shortest name among aliases).
    std::vector<Symbol> funcs;
    for (const auto& s : elf.read_symbols(true)) {
        if (s.stype != STT_FUNC || s.name.empty() || s.size == 0) continue;
        funcs.push_back(s);
    }
    auto symbol_for = [&](uint64_t addr) -> const Symbol* {
        const Symbol* best = nullptr;
        for (const auto& s : funcs) {
            if (addr < s.value || addr >= s.value + s.size) continue;
            if (!best ||
                std::make_pair(s.name.size(), s.name) <
                    std::make_pair(best->name.size(), best->name))
                best = &s;
        }
        return best;
    };
    // Split the VA run [start, end) at function boundaries: one
    // (seg_start, seg_end, symbol) per function touched by the run.
    auto split_run = [&](uint64_t start, uint64_t end) {
        std::vector<uint64_t> cuts;
        for (const auto& s : funcs) {
            if (s.value <= start || s.value >= end) continue;
            if (start < s.value + s.size) cuts.push_back(s.value);
        }
        std::sort(cuts.begin(), cuts.end());
        cuts.erase(std::unique(cuts.begin(), cuts.end()), cuts.end());
        std::vector<std::pair<uint64_t, uint64_t>> bounds;
        uint64_t prev = start;
        for (uint64_t c : cuts) {
            if (c <= prev) continue;
            bounds.emplace_back(prev, c);
            prev = c;
        }
        bounds.emplace_back(prev, end);
        std::vector<std::tuple<uint64_t, uint64_t, std::string>> out;
        for (const auto& bnd : bounds) {
            const Symbol* sym = symbol_for(bnd.first);
            out.emplace_back(bnd.first, bnd.second,
                             sym ? sym->name : std::string());
        }
        return out;
    };

    size_t n = std::min(disk.size(), mem.size());
    size_t i = 0;
    while (i < n) {
        if (disk[i] != mem[i]) {
            size_t j = i;
            while (j < n && disk[j] != mem[j]) j++;
            diff_ranges.emplace_back((uint64_t)i, (uint64_t)j);
            for (const auto& seg : split_run(taddr + i, taddr + j)) {
                uint64_t lo = std::get<0>(seg) - taddr;
                uint64_t hi = std::get<1>(seg) - taddr;
                if (lo == i) row_by_off.emplace_back((uint64_t)i, rows.size());
                const std::string& sym = std::get<2>(seg);
                if (!sym.empty()) add_row(sym, lo, (size_t)(hi - lo), true);
                else add_row("", lo, (size_t)(hi - lo), false);
            }
            i = j;
        } else {
            i++;
        }
    }
    // Exported function prologue checks (.dynsym STT_FUNC, name + size > 0).
    // A prologue mismatch starting at an already-reported .text row is merged
    // into that row, attaching the symbol name (shortest name wins among
    // aliases at the same address). A prologue mismatch already covered by a
    // .text diff run (e.g. a patch in the middle of a function) is not
    // reported again: the run was already attributed to the symbol.
    const uint64_t PROLOGUE_N = 16;
    auto set_symbol = [](Row& r, const std::string& name) {
        for (auto& kv : r) {
            if (kv.first != "symbol") continue;
            if (kv.second.kind == JVal::NULLV) {
                kv.second = JVal::str(name);
            } else if (kv.second.kind == JVal::STR &&
                       std::make_pair(name.size(), name) <
                           std::make_pair(kv.second.s.size(), kv.second.s)) {
                kv.second = JVal::str(name);
            }
            return;
        }
    };
    for (const auto& sym : funcs) {
        if (sym.value < taddr || sym.value >= taddr + tsize) continue;
        uint64_t off = sym.value - taddr;
        if (off >= disk.size()) continue;
        uint64_t plen = std::min<uint64_t>(
            PROLOGUE_N, std::min<uint64_t>(disk.size() - off, sym.size));
        if (plen == 0) continue;
        if (mem.size() < off + plen) continue;
        if (disk.compare(off, plen, mem, off, plen) != 0) {
            bool covered = false;
            for (const auto& r : diff_ranges) {
                if (r.first < off + plen && off < r.second) covered = true;
            }
            if (covered) continue;
            bool merged = false;
            for (const auto& e : row_by_off) {
                if (e.first == off) {
                    set_symbol(rows[e.second], sym.name);
                    merged = true;
                    break;
                }
            }
            if (!merged) add_row(sym.name, off, (size_t)plen, true);
        }
    }
    sys_close(fd);
    return rows;
}

// Forward declaration: defined with the apiresolve section below.
static bool find_module_in(
    const std::vector<std::pair<std::string, std::pair<uint64_t, uint64_t>>>& ranges,
    const std::string& module, std::string& out_path,
    std::vector<std::string>& candidates);

// ---- preload: LD_PRELOAD from /proc/<pid>/environ + the ld.so.preload file
// Mirrors Python hookscan._read_environ etc. /proc/<pid>/environ shows only
// the *initial* environment the process was started with.
static const char* KIND_PRELOAD = "preload";
static const char* LD_PRELOAD_FILE = "/etc/ld.so.preload";

// Read a whole file into `out`; returns false when it cannot be opened.
static bool read_whole_file(const std::string& path, std::string& out) {
    int fd = sys_open_readonly(path);
    if (fd < 0) return false;
    out.clear();
    char buf[4096];
    for (;;) {
        ssize_t n = sys_pread(fd, buf, sizeof buf, out.size());
        if (n <= 0) break;
        out.append(buf, (size_t)n);
    }
    sys_close(fd);
    return true;
}

// Environment of `pid` from /proc/<pid>/environ: false when unreadable.
static bool read_environ(int pid, std::vector<std::pair<std::string, std::string>>& env) {
    std::string raw;
    if (!read_whole_file("/proc/" + std::to_string(pid) + "/environ", raw)) return false;
    size_t i = 0;
    while (i < raw.size()) {
        size_t j = raw.find('\0', i);
        if (j == std::string::npos) j = raw.size();
        std::string entry = raw.substr(i, j - i);
        size_t eq = entry.find('=');
        if (!entry.empty() && eq != std::string::npos)
            env.emplace_back(entry.substr(0, eq), entry.substr(eq + 1));
        i = j + 1;
    }
    return true;
}

// Split an LD_PRELOAD / ld.so.preload line into library entries: whitespace
// separated; `#` starts a comment; blank lines ignored.
static void split_preload(const std::string& s, std::vector<std::string>& out) {
    size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' ||
                                s[i] == '\r' || s[i] == '\v' || s[i] == '\f'))
            ++i;
        if (i >= s.size()) break;
        size_t j = i;
        while (j < s.size() && !(s[j] == ' ' || s[j] == '\t' || s[j] == '\n' ||
                                 s[j] == '\r' || s[j] == '\v' || s[j] == '\f'))
            ++j;
        std::string tok = s.substr(i, j - i);
        if (!tok.empty() && tok[0] == '#') break;
        out.push_back(tok);
        i = j;
    }
}

// Libraries named in the ld.so.preload file at `path` (missing file -> []).
static std::vector<std::string> read_ld_so_preload(const std::string& path) {
    std::vector<std::string> out;
    std::string text;
    if (!read_whole_file(path, text)) return out;
    size_t i = 0;
    while (i <= text.size()) {
        size_t j = text.find('\n', i);
        if (j == std::string::npos) j = text.size();
        split_preload(text.substr(i, j - i), out);
        i = j + 1;
    }
    return out;
}

// (name, source) for every library the process was told to preload.
static std::vector<std::pair<std::string, std::string>> preload_names(
    int pid, const std::string& preload_file) {
    std::vector<std::pair<std::string, std::string>> out;
    std::vector<std::string> seen;
    std::vector<std::pair<std::string, std::string>> env;
    if (read_environ(pid, env)) {
        for (const auto& kv : env) {
            if (kv.first != "LD_PRELOAD" || kv.second.empty()) continue;
            std::vector<std::string> names;
            split_preload(kv.second, names);
            for (const auto& n : names) {
                if (std::find(seen.begin(), seen.end(), n) == seen.end()) {
                    seen.push_back(n);
                    out.emplace_back(n, "LD_PRELOAD");
                }
            }
        }
    }
    for (const auto& n : read_ld_so_preload(preload_file)) {
        if (std::find(seen.begin(), seen.end(), n) == seen.end()) {
            seen.push_back(n);
            out.emplace_back(n, basename_of(preload_file));
        }
    }
    return out;
}

// Python os.path.realpath-lite: resolve symlinks when the path exists.
static std::string real_path(const std::string& p) {
    char buf[4096];
    const char* r = realpath(p.c_str(), buf);
    return r ? std::string(r) : std::string();
}

// True when a preload entry `name` refers to the mapped path `mapped`.
static bool same_library(const std::string& name, const std::string& mapped) {
    if (name.find('/') != std::string::npos) {
        if (name == mapped) return true;
        std::string a = real_path(name), b = real_path(mapped);
        return !a.empty() && a == b;
    }
    return basename_of(mapped) == name;
}

static Row preload_row(const Mapping& m, const std::string& name,
                       const std::string& source) {
    Row r;
    r.push_back({"module", JVal::str(basename_of(m.pathname))});
    r.push_back({"symbol", JVal::str(source + ":" + name)});
    r.push_back({"va", JVal::str(hex_lower(m.start))});
    r.push_back({"offset", JVal::str("0x0")});
    r.push_back({"disk_bytes", JVal::str("")});
    r.push_back({"mem_bytes", JVal::str("")});
    r.push_back({"kind", JVal::str(KIND_PRELOAD)});
    return r;
}

// (start, rows) for every named preload library that is mapped in `pid`.
static std::vector<std::pair<uint64_t, std::vector<Row>>> preload_entries(
    int pid, const std::string& preload_file) {
    std::vector<std::pair<uint64_t, std::vector<Row>>> out;
    auto names = preload_names(pid, preload_file);
    if (names.empty()) return out;
    auto ms = read_maps(pid);
    for (const auto& ns : names) {
        const Mapping* lowest = nullptr;
        for (const auto& m : ms) {
            if (m.pathname.empty() || m.pathname[0] != '/') continue;
            if (!same_library(ns.first, m.pathname)) continue;
            if (!lowest || m.start < lowest->start) lowest = &m;
        }
        if (!lowest) continue;
        out.emplace_back(lowest->start,
                         std::vector<Row>{preload_row(*lowest, ns.first, ns.second)});
    }
    return out;
}

// Python hookscan._no_backing_file: a maps pathname that is not a file on
// disk (empty, memfd, shared anonymous /dev/zero) -- decided from the maps
// entry only, never from the process name. "[...]" pseudo-mappings excluded.
static bool no_backing_file(const std::string& p) {
    if (!p.empty() && p[0] == '[') return false;
    if (p.empty()) return true;
    return p.compare(0, 7, "/memfd:") == 0 ||
           p.compare(0, 9, "/dev/zero") == 0;
}

// One row for an executable mapping that has no file behind it (same as
// Python hookscan._anon_exec_row).
static Row anon_exec_row(const Mapping& m) {
    Row r;
    r.push_back({"module", JVal::str(ANON_MODULE)});
    r.push_back({"symbol", JVal::null()});
    r.push_back({"va", JVal::str(hex_lower(m.start))});
    r.push_back({"offset", JVal::str("0x0")});
    r.push_back({"disk_bytes", JVal::str("")});
    r.push_back({"mem_bytes", JVal::str("")});
    r.push_back({"kind", JVal::str(KIND_ANON)});
    return r;
}

// stderr line for a row whose kind does not set the exit code (mirrors
// Python hookscan._warning).
static void warn_row(const Row& r) {
    auto get = [&](const std::string& key) -> std::string {
        for (const auto& kv : r)
            if (kv.first == key) return kv.second.s;
        return "";
    };
    const std::string kind = get("kind");
    if (kind == KIND_ANON) {
        fprintf(stderr,
                "warning: %s: %s %s (not counted: clean processes map "
                "anonymous executable memory)\n",
                kind.c_str(), get("module").c_str(), get("va").c_str());
        return;
    }
    if (kind == KIND_PRELOAD) {
        fprintf(stderr, "warning: %s: %s %s (%s) (not counted)\n",
                kind.c_str(), get("module").c_str(), get("va").c_str(),
                get("symbol").c_str());
        return;
    }
    fprintf(stderr, "warning: %s: %s %s (not counted)\n", kind.c_str(),
            get("module").c_str(), get("va").c_str());
}

static int cmd_hookscan(const std::string& fmt, int pid,
                        const std::string& module,
                        const std::string& ld_preload_file) {
    bool ok = false;
    // Only files with at least one executable mapping are code modules;
    // mapped data files (locale archives, caches) are ignored up front.
    auto ranges = module_ranges_checked(pid, ok, true);
    if (!ok) {
        fprintf(stderr, "cannot read /proc/%d/maps\n", pid);
        return 2;
    }
    // A memfd or a MAP_SHARED|MAP_ANONYMOUS mapping has a pathname in maps but
    // no file on disk: it is not a module to compare against a file, it is
    // anonymous executable code (reported as anon-exec below). Drop it so it
    // is not read as an ELF.
    {
        decltype(ranges) kept;
        for (const auto& kv : ranges)
            if (!no_backing_file(kv.first)) kept.push_back(kv);
        ranges = kept;
    }
    if (!module.empty()) {
        std::string chosen;
        std::vector<std::string> candidates;
        if (!find_module_in(ranges, module, chosen, candidates)) {
            if (!candidates.empty()) {
                std::string joined;
                for (const auto& c : candidates) {
                    if (!joined.empty()) joined += ", ";
                    joined += c;
                }
                fprintf(stderr, "ambiguous module '%s' in pid %d; candidates: %s\n",
                        module.c_str(), pid, joined.c_str());
            } else {
                fprintf(stderr, "module not found in pid %d: %s\n", pid,
                        module.c_str());
            }
            return 2;
        }
        std::vector<std::pair<std::string, std::pair<uint64_t, uint64_t>>> only;
        for (const auto& kv : ranges)
            if (kv.first == chosen) only.push_back(kv);
        ranges = only;
    }
    // Preserve Python's sorted-by-start order.
    std::vector<std::pair<uint64_t, std::pair<std::string, uint64_t>>> ordered;
    for (const auto& kv : ranges) {
        ordered.emplace_back(kv.second.first,
                             std::make_pair(kv.first, kv.second.second));
    }
    std::sort(ordered.begin(), ordered.end());
    // (start, rows) entries: modules by their lowest mapping, then anonymous
    // executable mappings by their own start address (same order as Python).
    std::vector<std::pair<uint64_t, std::vector<Row>>> entries;
    bool incomplete = false;
    for (const auto& e : ordered) {
        bool inc = false;
        auto sub = hookscan_rows_for_module(pid, e.second.first, e.first,
                                            e.second.second, inc);
        entries.emplace_back(e.first, std::move(sub));
        if (inc) incomplete = true;
    }
    if (module.empty()) {
        // Anonymous executable mappings are not modules (no file, no .text to
        // compare); they are only reported when the whole process is scanned.
        // A memfd and a MAP_SHARED|MAP_ANONYMOUS mapping are in this group
        // too, decided from the maps entry (no_backing_file).
        for (const auto& m : read_maps(pid)) {
            if (m.executable() && no_backing_file(m.pathname)) {
                entries.emplace_back(m.start,
                                     std::vector<Row>{anon_exec_row(m)});
            }
        }
        // Preload: a library named by LD_PRELOAD (from /proc/<pid>/environ)
        // or by the ld.so.preload file and mapped in the process.
        for (auto& e : preload_entries(pid, ld_preload_file))
            entries.push_back(std::move(e));
    }
    std::stable_sort(entries.begin(), entries.end(),
                     [](const std::pair<uint64_t, std::vector<Row>>& a,
                        const std::pair<uint64_t, std::vector<Row>>& b) {
                         return a.first < b.first;
                     });
    std::vector<Row> rows;
    for (auto& e : entries)
        rows.insert(rows.end(), e.second.begin(), e.second.end());
    emit_rows(fmt, rows, {"module", "symbol", "va", "offset",
                          "disk_bytes", "mem_bytes", "kind"});
    // Findings take precedence over an incomplete scan: exit 1 when a
    // text-patch was found, 2 only when the scan was incomplete and nothing
    // was found. Kinds that do not count as findings (anon-exec) are warned
    // about on stderr and leave the exit code alone.
    size_t findings = 0;
    for (const auto& r : rows) {
        std::string kind;
        for (const auto& kv : r)
            if (kv.first == "kind") kind = kv.second.s;
        if (kind == KIND_TEXT) findings++;
        else warn_row(r);
    }
    if (findings) return 1;
    return incomplete ? 2 : 0;
}
// ---- apiresolve ---------------------------------------------------------
// Find a module in module_ranges: exact path, then exact basename, then a
// unique substring. On ambiguity `candidates` is filled and false returned.
static bool find_module_in(
    const std::vector<std::pair<std::string, std::pair<uint64_t, uint64_t>>>& ranges,
    const std::string& module, std::string& out_path,
    std::vector<std::string>& candidates) {
    std::vector<std::string> exact, base, partial;
    for (const auto& kv : ranges) {
        const std::string& path = kv.first;
        if (path == module) exact.push_back(path);
        if (basename_of(path) == module) base.push_back(path);
        if (path.find(module) != std::string::npos) partial.push_back(path);
    }
    if (exact.size() == 1) { out_path = exact[0]; return true; }
    if (base.size() == 1) { out_path = base[0]; return true; }
    if (exact.size() > 1) { candidates = exact; return false; }
    if (base.size() > 1) { candidates = base; return false; }
    if (partial.size() == 1) { out_path = partial[0]; return true; }
    candidates = partial;
    return false;
}

static int cmd_apiresolve(const std::string& fmt, int pid, const std::string& module,
                          const std::string& symbol, bool has_addr, uint64_t addr,
                          bool list, const std::string& filter) {
    bool maps_ok = false;
    auto ranges = module_ranges_checked(pid, maps_ok);
    if (!maps_ok) {
        fprintf(stderr, "cannot read /proc/%d/maps\n", pid);
        return 2;
    }
    std::string path;
    std::vector<std::string> candidates;
    if (!find_module_in(ranges, module, path, candidates)) {
        if (!candidates.empty()) {
            std::string joined;
            for (const auto& c : candidates) {
                if (!joined.empty()) joined += ", ";
                joined += c;
            }
            fprintf(stderr, "ambiguous module '%s' in pid %d; candidates: %s\n",
                    module.c_str(), pid, joined.c_str());
        } else {
            fprintf(stderr, "module not found in pid %d: %s\n", pid, module.c_str());
        }
        return 2;
    }
    uint64_t start = 0;
    for (const auto& kv : ranges)
        if (kv.first == path) { start = kv.second.first; break; }
    ElfFile elf;
    if (!elf.load(path)) {
        fprintf(stderr, "cannot parse %s\n", path.c_str());
        return 2;
    }
    auto syms = elf.read_symbols(false);
    if (list) {
        std::vector<Row> rows;
        uint64_t bias = elf.load_bias(start);
        for (const auto& s : syms) {
            if (s.shndx == 0) continue;  // imported (undefined) symbol
            if (s.stype != STT_FUNC && s.stype != STT_OBJECT && s.stype != STT_NOTYPE)
                continue;
            if (!filter.empty() && s.name.find(filter) == std::string::npos) continue;
            Row r;
            r.push_back({"name", JVal::str(s.name)});
            r.push_back({"addr", JVal::str(hex_lower(bias + s.value))});
            r.push_back({"value", JVal::str(hex_lower(s.value))});
            r.push_back({"size", JVal::num((long long)s.size)});
            r.push_back({"type", JVal::num(s.stype)});
            rows.push_back(r);
        }
        emit_rows(fmt, rows, {"name", "addr", "value", "size", "type"});
        return 0;
    }
    if (!symbol.empty()) {
        Symbol found;
        if (!elf.find_symbol(symbol, found) || found.shndx == 0) {
            fprintf(stderr, "symbol not found: %s\n", symbol.c_str());
            return 2;
        }
        uint64_t resolved = elf.load_bias(start) + found.value;
        Row r;
        r.push_back({"pid", JVal::num(pid)});
        r.push_back({"module", JVal::str(path)});
        r.push_back({"symbol", JVal::str(symbol)});
        r.push_back({"address", JVal::str(hex_lower(resolved))});
        r.push_back({"module_base", JVal::str(hex_lower(start))});
        if (want_csv(fmt))
            emit_csv({r}, {"pid", "module", "symbol", "address",
                           "module_base"});
        else
            printf("%s\n", dump_object(r).c_str());
        if (found.stype == STT_GNU_IFUNC) {
            fprintf(stderr, "note: %s is an IFUNC; %s is the resolver, not the "
                            "final implementation\n",
                    symbol.c_str(), hex_lower(resolved).c_str());
        }
        return 0;
    }
    if (has_addr) {
        uint64_t bias = elf.load_bias(start);
        bool have = false;
        uint64_t best_va = 0;
        const Symbol* best = nullptr;
        for (const auto& s : syms) {
            if (s.shndx == 0) continue;  // imported (undefined) symbol
            uint64_t va = bias + s.value;
            if (va <= addr && (!have || va > best_va)) {
                have = true;
                best_va = va;
                best = &s;
            }
        }
        if (!have) {
            fprintf(stderr, "no symbol at or before address\n");
            return 2;
        }
        Row r;
        r.push_back({"address", JVal::str(hex_lower(addr))});
        r.push_back({"symbol", JVal::str(best->name)});
        r.push_back({"symbol_addr", JVal::str(hex_lower(best_va))});
        r.push_back({"offset", JVal::str(hex_lower(addr - best_va))});
        r.push_back({"module", JVal::str(path)});
        if (want_csv(fmt))
            emit_csv({r}, {"address", "symbol", "symbol_addr", "offset",
                           "module"});
        else
            printf("%s\n", dump_object(r).c_str());
        return 0;
    }
    return 2;
}

// ---- importscan ---------------------------------------------------------
static int cmd_importscan(const std::string& fmt, int pid, const std::string& module) {
    bool ok = false;
    auto ranges = module_ranges_checked(pid, ok);
    if (!ok) {
        fprintf(stderr, "cannot read /proc/%d/maps\n", pid);
        return 2;
    }
    if (!module.empty()) {
        std::string chosen;
        std::vector<std::string> candidates;
        if (!find_module_in(ranges, module, chosen, candidates)) {
            if (!candidates.empty()) {
                std::string joined;
                for (const auto& c : candidates) {
                    if (!joined.empty()) joined += ", ";
                    joined += c;
                }
                fprintf(stderr, "ambiguous module '%s' in pid %d; candidates: %s\n",
                        module.c_str(), pid, joined.c_str());
            } else {
                fprintf(stderr, "module not found in pid %d: %s\n", pid,
                        module.c_str());
            }
            return 2;
        }
        std::vector<std::pair<std::string, std::pair<uint64_t, uint64_t>>> only;
        for (const auto& kv : ranges)
            if (kv.first == chosen) only.push_back(kv);
        ranges = only;
    }
    std::vector<Row> rows;
    for (const auto& kv : ranges) {
        const std::string& path = kv.first;
        ElfFile elf;
        if (!elf.load(path)) continue;
        auto imports = elf.imports();
        for (const auto& name : imports) {
            Row r;
            r.push_back({"module", JVal::str(basename_of(path))});
            r.push_back({"module_base", JVal::str(hex_lower(kv.second.first))});
            r.push_back({"import", JVal::str(name)});
            rows.push_back(r);
        }
    }
    emit_rows(fmt, rows, {"module", "module_base", "import"});
    return 0;
}

// ---- pescan -------------------------------------------------------------
static int cmd_pescan(const std::string& fmt, const std::string& path,
                      bool imports, bool exports) {
    PeFile p;
    if (!p.parse(path)) {
        fprintf(stderr, "cannot parse %s: %s\n", path.c_str(),
                p.error.empty() ? "not a PE file" : p.error.c_str());
        return 2;
    }
    if (imports) {
        std::vector<Row> rows;
        auto imps = p.imports();
        if (!p.error.empty()) {
            fprintf(stderr, "cannot parse %s: %s\n", path.c_str(),
                    p.error.c_str());
            return 2;
        }
        for (const auto& i : imps) {
            Row r;
            r.push_back({"dll", JVal::str(i.dll)});
            r.push_back({"name", JVal::str(i.name)});
            r.push_back({"hint", JVal::num(i.hint)});
            r.push_back({"ordinal", i.has_ordinal ? JVal::num(i.ordinal) : JVal::null()});
            r.push_back({"iat_rva", JVal::str(hex_lower(i.iat_rva))});
            rows.push_back(r);
        }
        emit_rows(fmt, rows, {"dll", "name", "hint", "ordinal", "iat_rva"});
        return 0;
    }
    if (exports) {
        std::vector<Row> rows;
        for (const auto& e : p.exports()) {
            Row r;
            r.push_back({"name", JVal::str(e.name)});
            r.push_back({"rva", JVal::str(hex_lower(e.rva))});
            r.push_back({"ordinal", JVal::num(e.ordinal)});
            rows.push_back(r);
        }
        emit_rows(fmt, rows, {"name", "rva", "ordinal"});
        return 0;
    }
    std::string arch = p.is_64 ? "PE32+ (64-bit)" : "PE32 (32-bit)";
    if (want_json(fmt)) {
        std::vector<JVal> secs;
        for (const auto& s : p.sections) {
            std::vector<std::pair<std::string, JVal>> so;
            so.emplace_back("name", JVal::str(s.name));
            so.emplace_back("virtual_address", JVal::str(hex_lower(s.virtual_address)));
            so.emplace_back("virtual_size", JVal::unum(s.virtual_size));
            so.emplace_back("raw_size", JVal::unum(s.raw_size));
            so.emplace_back("permissions", JVal::str(s.perms()));
            secs.push_back(JVal::object(std::move(so)));
        }
        std::vector<std::pair<std::string, JVal>> o;
        o.emplace_back("file", JVal::str(p.path));
        o.emplace_back("arch", JVal::str(arch));
        o.emplace_back("machine", JVal::str(hex_lower_4(p.machine)));
        o.emplace_back("image_base", JVal::str(hex_lower(p.image_base)));
        o.emplace_back("entry_point", JVal::str(hex_lower(p.entry_point_rva)));
        o.emplace_back("entry_point_va",
                       JVal::str(hex_lower(p.image_base + p.entry_point_rva)));
        o.emplace_back("sections", JVal::array(std::move(secs)));
        printf("%s\n", dump_pp(JVal::object(std::move(o))).c_str());
        return 0;
    }
    if (want_csv(fmt)) {
        std::vector<Row> rows;
        for (const auto& s : p.sections) {
            Row r;
            r.push_back({"file", JVal::str(p.path)});
            r.push_back({"arch", JVal::str(arch)});
            r.push_back({"machine", JVal::str(hex_lower_4(p.machine))});
            r.push_back({"image_base", JVal::str(hex_lower(p.image_base))});
            r.push_back({"entry_point", JVal::str(hex_lower(p.entry_point_rva))});
            r.push_back({"entry_point_va",
                         JVal::str(hex_lower(p.image_base + p.entry_point_rva))});
            r.push_back({"name", JVal::str(s.name)});
            r.push_back({"va", JVal::str(hex_lower(s.virtual_address))});
            r.push_back({"vsz", JVal::unum(s.virtual_size)});
            r.push_back({"raw", JVal::str(hex_lower(s.raw_ptr))});
            r.push_back({"rsz", JVal::unum(s.raw_size)});
            r.push_back({"perms", JVal::str(s.perms())});
            rows.push_back(r);
        }
        emit_csv(rows, {"file", "arch", "machine", "image_base", "entry_point",
                        "entry_point_va", "name", "va", "vsz", "raw", "rsz",
                        "perms"});
        return 0;
    }
    printf("file:        %s\n", p.path.c_str());
    printf("arch:        %s\n", arch.c_str());
    printf("machine:     0x%04x\n", p.machine);
    printf("image_base:  0x%llx\n", (unsigned long long)p.image_base);
    printf("entry_point: 0x%x  (VA 0x%llx)\n", p.entry_point_rva,
           (unsigned long long)(p.image_base + p.entry_point_rva));
    printf("sections:\n");
    for (const auto& s : p.sections) {
        printf("  %-8s va=0x%-8llx vsz=0x%-8llx raw=0x%-8llx rsz=0x%-6llx %s\n",
               s.name.c_str(), (unsigned long long)s.virtual_address,
               (unsigned long long)s.virtual_size, (unsigned long long)s.raw_ptr,
               (unsigned long long)s.raw_size, s.perms().c_str());
    }
    return 0;
}

// ---- argument plumbing --------------------------------------------------
int main(int argc, char** argv) {
    if (argc < 2) {
        printf("lowlevel-cpp <tool> [args]\n");
        printf("tools: procscan, modscan, apiresolve, memscan, importscan, hookscan, pescan\n");
        return 0;
    }
    std::string tool = argv[1];
    if (tool == "-h" || tool == "--help") {
        printf("lowlevel-cpp <tool> [args]\n");
        printf("tools: procscan, modscan, apiresolve, memscan, importscan, hookscan, pescan\n");
        return 0;
    }
    std::vector<std::string> a;
    for (int i = 2; i < argc; ++i) a.push_back(argv[i]);

    std::string fmt = "table";
    int pid = 0;
    std::string name, module, symbol, filter, path, scan_hex;
    std::string ld_preload_file = LD_PRELOAD_FILE;
    long long limit = 1000;      // Python default --limit 1000
    long long max_size = 0;      // Python default --max-size 0 (0 = unlimited)
    bool tree = false, threads = false, mappings = false, rwx = false,
         anon_exec = false, list = false, imports = false, exports = false,
         has_addr = false;
    uint64_t addr = 0;

    for (size_t i = 0; i < a.size(); ++i) {
        const std::string& s = a[i];
        auto next = [&]() -> std::string {
            return (i + 1 < a.size()) ? a[++i] : std::string();
        };
        if (s == "--format") fmt = next();
        else if (s == "--pid") pid = atoi(next().c_str());
        else if (s == "--name") name = next();
        else if (s == "--module") module = next();
        else if (s == "--ld-preload-file") ld_preload_file = next();
        else if (s == "--symbol") symbol = next();
        else if (s == "--filter") filter = next();
        else if (s == "--address") { addr = strtoull(next().c_str(), nullptr, 0); has_addr = true; }
        else if (s == "--tree") tree = true;
        else if (s == "--threads") threads = true;
        else if (s == "--mappings") mappings = true;
        else if (s == "--rwx") rwx = true;
        else if (s == "--anon-exec") anon_exec = true;
        else if (s == "--list") list = true;
        else if (s == "--imports") imports = true;
        else if (s == "--exports") exports = true;
        else if (s == "--scan-hex") scan_hex = next();
        else if (s == "--limit") limit = atoll(next().c_str());
        else if (s == "--max-size") max_size = atoll(next().c_str());
        else if (!s.empty() && s[0] != '-') path = s;
    }

    if (tool == "procscan") {
        if (tree && pid > 0) {
            auto procs = all_processes();
            auto find_proc = [&](int id) -> const ProcessInfo* {
                for (const auto& p : procs) if (p.pid == id) return &p;
                return nullptr;
            };
            if (find_proc(pid) == nullptr) {
                fprintf(stderr, "no such process: %d\n", pid);
                return 2;
            }
            auto chain = ancestors(pid, procs);
            auto kids = children(pid, procs);
            if (want_json(fmt)) {
                auto node = [](int id, const ProcessInfo* pp) -> JVal {
                    std::vector<std::pair<std::string, JVal>> o;
                    o.emplace_back("pid", JVal::num(id));
                    o.emplace_back("name", JVal::str(pp ? pp->name : ""));
                    o.emplace_back("exe", JVal::str(pp ? pp->exe : ""));
                    return JVal::object(std::move(o));
                };
                std::vector<JVal> arr_chain, arr_kids;
                for (int id : chain) arr_chain.push_back(node(id, find_proc(id)));
                for (int k : kids) arr_kids.push_back(node(k, find_proc(k)));
                std::vector<std::pair<std::string, JVal>> o;
                o.emplace_back("pid", JVal::num(pid));
                o.emplace_back("chain", JVal::array(std::move(arr_chain)));
                o.emplace_back("children", JVal::array(std::move(arr_kids)));
                printf("%s\n", dump_pp(JVal::object(std::move(o))).c_str());
                return 0;
            }
            if (want_csv(fmt)) {
                std::vector<Row> rows;
                for (int id : chain) {
                    const ProcessInfo* pp = find_proc(id);
                    Row r;
                    r.push_back({"role", JVal::str("chain")});
                    r.push_back({"pid", JVal::num(id)});
                    r.push_back({"name", JVal::str(pp ? pp->name : "")});
                    r.push_back({"exe", JVal::str(pp ? pp->exe : "")});
                    rows.push_back(r);
                }
                for (int k : kids) {
                    const ProcessInfo* pp = find_proc(k);
                    Row r;
                    r.push_back({"role", JVal::str("child")});
                    r.push_back({"pid", JVal::num(k)});
                    r.push_back({"name", JVal::str(pp ? pp->name : "")});
                    r.push_back({"exe", JVal::str(pp ? pp->exe : "")});
                    rows.push_back(r);
                }
                emit_csv(rows, {"role", "pid", "name", "exe"});
                return 0;
            }
            printf("Parent chain (leaf -> root):\n");
            for (size_t d = 0; d < chain.size(); ++d) {
                const ProcessInfo* pp = find_proc(chain[d]);
                std::string indent(d * 2, ' ');
                printf("%s%d %s  [%s]\n", indent.c_str(), chain[d],
                       pp ? pp->name.c_str() : "",
                       pp ? (pp->exe.empty() ? "?" : pp->exe.c_str()) : "?");
            }
            if (!kids.empty()) {
                printf("\nChildren:\n");
                for (int k : kids) {
                    const ProcessInfo* pp = find_proc(k);
                    printf("  %d %s  [%s]\n", k, pp ? pp->name.c_str() : "",
                           pp ? (pp->exe.empty() ? "?" : pp->exe.c_str()) : "?");
                }
            }
            return 0;
        }
        if (threads && pid > 0) {
            ProcessInfo self;
            if (!read_process(pid, self)) {
                fprintf(stderr, "no such process: %d\n", pid);
                return 2;
            }
            std::vector<Row> rows;
            for (const auto& t : read_threads(pid)) {
                Row r;
                r.push_back({"tid", JVal::num(t.tid)});
                r.push_back({"name", JVal::str(t.name)});
                r.push_back({"state", JVal::str(t.state)});
                r.push_back({"start_addr", JVal::null()});
                rows.push_back(r);
            }
            emit_rows(fmt, rows, {"tid", "name", "state", "start_addr"});
            return 0;
        }
        return cmd_procscan(fmt, pid, name);
    }
    if (tool == "modscan") return cmd_modscan(fmt, pid, mappings);
    if (tool == "memscan") {
        if (!scan_hex.empty())
            return cmd_memscan_scan(fmt, pid, scan_hex, limit, max_size);
        return cmd_memscan(fmt, pid, rwx, anon_exec);
    }
    if (tool == "apiresolve")
        return cmd_apiresolve(fmt, pid, module, symbol, has_addr, addr, list, filter);
    if (tool == "importscan") return cmd_importscan(fmt, pid, module);
    if (tool == "hookscan") return cmd_hookscan(fmt, pid, module, ld_preload_file);
    if (tool == "pescan") return cmd_pescan(fmt, path, imports, exports);

    fprintf(stderr, "unknown tool: %s\n", tool.c_str());
    // Same exit code as `lpm` (unknown command) and `python -m lowlevel`: 2.
    return 2;
}
