// maps.cpp - /proc/<pid>/maps parser (C++ port of lowlevel/maps.py).
#include "ll.hpp"

namespace ll {

bool Mapping::readable() const { return perms.find('r') != std::string::npos; }
bool Mapping::writable() const { return perms.find('w') != std::string::npos; }
bool Mapping::executable() const { return perms.find('x') != std::string::npos; }

bool Mapping::is_anonymous() const {
    return pathname.empty() || (!pathname.empty() && pathname[0] == '[');
}

std::string basename_of(const std::string& path) {
    size_t i = path.find_last_of('/');
    return i == std::string::npos ? path : path.substr(i + 1);
}

// Parse one line. Mirrors Python _parse_line: split on spaces, tolerate
// missing fields (start=end=0 on a bad address token).
static Mapping parse_line(const std::string& line) {
    Mapping m;
    // Python: addr, perms, offset, dev, inode, pathname via partition(' ').
    // partition behavior: splits on first space; missing -> "".
    auto partition = [](const std::string& s, size_t pos, std::string& left,
                        std::string& right) -> size_t {
        size_t sp = s.find(' ', pos);
        if (sp == std::string::npos) {
            left = s.substr(pos);
            right = "";
            return s.size();
        }
        left = s.substr(pos, sp - pos);
        right = s.substr(sp + 1);
        return sp + 1;
    };
    std::string addr, rest, tmp;
    size_t pos = partition(line, 0, addr, rest);
    (void)pos;
    std::string perms, offset_s, dev, inode_s, pathname;
    partition(rest, 0, perms, tmp);
    rest = tmp;
    partition(rest, 0, offset_s, tmp);
    rest = tmp;
    partition(rest, 0, dev, tmp);
    rest = tmp;
    partition(rest, 0, inode_s, tmp);
    pathname = tmp;
    m.perms = perms;
    m.dev = dev;

    // start-end
    size_t dash = addr.find('-');
    if (dash != std::string::npos) {
        uint64_t s = 0, e = 0;
        if (parse_hex(addr.data(), dash, s)) m.start = s;
        if (parse_hex(addr.data() + dash + 1, addr.size() - dash - 1, e))
            m.end = e;
    }
    uint64_t off = 0;
    if (parse_hex(offset_s.data(), offset_s.size(), off)) m.offset = off;
    uint64_t ino = 0;
    if (parse_u64_dec(inode_s.data(), inode_s.size(), ino)) m.inode = ino;

    // Python strips the trailing pathname field. Here `tmp` holds the remainder
    // after the inode partition, and Python did rest.strip(). Emulate with
    // trailing-whitespace strip (no leading strip needed as partition already
    // consumed the separator; but strip() removes both ends).
    {
        // strip trailing \n\r\t already handled by line parsing; strip() both ends
        size_t a = 0, b = pathname.size();
        while (a < b && (pathname[a] == ' ' || pathname[a] == '\t' ||
                         pathname[a] == '\r' || pathname[a] == '\n')) a++;
        while (b > a && (pathname[b - 1] == ' ' || pathname[b - 1] == '\t' ||
                         pathname[b - 1] == '\r' || pathname[b - 1] == '\n')) b--;
        m.pathname = pathname.substr(a, b - a);
    }
    return m;
}

std::vector<Mapping> read_maps_checked(int pid, bool& ok) {
    std::vector<Mapping> out;
    ok = false;
    std::string raw;
    std::string path = "/proc/" + std::to_string(pid) + "/maps";
    if (sys_read_file(path, raw) < 0) return out;
    ok = true;
    size_t pos = 0;
    while (pos < raw.size()) {
        size_t nl = raw.find('\n', pos);
        if (nl == std::string::npos) nl = raw.size();
        if (nl > pos) out.push_back(parse_line(raw.substr(pos, nl - pos)));
        pos = nl + 1;
    }
    return out;
}

std::vector<Mapping> read_maps(int pid) {
    bool ok = false;
    return read_maps_checked(pid, ok);
}

// module_ranges: group pathname starting '/' -> (min start, max end).
// Preserve first-seen order like Python's dict. With executable_only=true,
// only files with at least one executable mapping are kept.
std::vector<std::pair<std::string, std::pair<uint64_t, uint64_t>>>
module_ranges_checked(int pid, bool& ok, bool executable_only) {
    std::vector<std::pair<std::string, std::pair<uint64_t, uint64_t>>> ranges;
    auto maps = read_maps_checked(pid, ok);
    if (!ok) return ranges;
    std::vector<std::string> exec_paths;
    // linear lookup; number of modules is small, keeps exact Python order.
    for (const auto& m : maps) {
        if (m.pathname.empty() || m.pathname[0] != '/') continue;
        if (m.executable()) exec_paths.push_back(m.pathname);
        size_t idx = 0;
        bool found = false;
        for (; idx < ranges.size(); ++idx) {
            if (ranges[idx].first == m.pathname) { found = true; break; }
        }
        if (!found) {
            ranges.emplace_back(m.pathname, std::make_pair(m.start, m.end));
        } else {
            auto& pr = ranges[idx].second;
            if (m.start < pr.first) pr.first = m.start;
            if (m.end > pr.second) pr.second = m.end;
        }
    }
    if (executable_only) {
        std::vector<std::pair<std::string, std::pair<uint64_t, uint64_t>>> kept;
        for (const auto& kv : ranges) {
            for (const auto& p : exec_paths) {
                if (p == kv.first) { kept.push_back(kv); break; }
            }
        }
        ranges.swap(kept);
    }
    return ranges;
}

std::vector<std::pair<std::string, std::pair<uint64_t, uint64_t>>>
module_ranges(int pid, bool executable_only) {
    bool ok = false;
    return module_ranges_checked(pid, ok, executable_only);
}

}  // namespace ll
