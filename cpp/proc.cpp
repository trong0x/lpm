// proc.cpp - /proc process + thread reader (C++ port of lowlevel/proc.py).
#include "ll.hpp"

#include <dirent.h>
#include <pwd.h>
#include <algorithm>
#include <cstring>
#include <charconv>

namespace ll {

std::string ProcessInfo::cmdline_str() const {
    std::string s;
    for (size_t i = 0; i < cmdline.size(); ++i) {
        if (i) s.push_back(' ');
        s += cmdline[i];
    }
    return s;
}

std::string uid_to_name(int uid) {
    if (uid < 0) return "";
    struct passwd* pw = getpwuid(uid);
    if (pw && pw->pw_name) return pw->pw_name;
    return std::to_string(uid);
}

std::vector<int> list_pids() {
    std::vector<int> pids;
    DIR* d = opendir("/proc");
    if (!d) return pids;
    struct dirent* e;
    while ((e = readdir(d)) != nullptr) {
        if (!e->d_name[0]) continue;
        bool digits = true;
        for (const char* p = e->d_name; *p; ++p)
            if (*p < '0' || *p > '9') { digits = false; break; }
        if (!digits) continue;
        uint64_t v = 0;
        if (parse_u64_dec(e->d_name, strlen(e->d_name), v))
            pids.push_back((int)v);
    }
    closedir(d);
    std::sort(pids.begin(), pids.end());
    return pids;
}

bool read_process(int pid, ProcessInfo& info) {
    info = ProcessInfo{};
    info.pid = pid;
    std::string status;
    std::string status_path = "/proc/" + std::to_string(pid) + "/status";
    if (sys_read_file(status_path, status) < 0) return false;
    if (status.empty()) return false;

    // Parse status lines like Python: split on first ':', strip trailing ws.
    auto get_field = [&](const std::string& key) -> std::string {
        size_t pos = 0;
        while (pos < status.size()) {
            size_t nl = status.find('\n', pos);
            if (nl == std::string::npos) nl = status.size();
            size_t colon = status.find(':', pos);
            if (colon != std::string::npos && colon < nl) {
                std::string k = status.substr(pos, colon - pos);
                while (!k.empty() && (k.back() == ' ' || k.back() == '\t'))
                    k.pop_back();
                if (k == key) {
                    size_t vs = colon + 1;
                    while (vs < nl && (status[vs] == ' ' || status[vs] == '\t')) vs++;
                    size_t ve = nl;
                    while (ve > vs && (status[ve - 1] == ' ' || status[ve - 1] == '\t'
                                       || status[ve - 1] == '\r')) ve--;
                    return status.substr(vs, ve - vs);
                }
            }
            pos = nl + 1;
        }
        return "";
    };

    info.name = get_field("Name");
    std::string state = get_field("State");
    {
        size_t sp = state.find(' ');
        info.state = sp == std::string::npos ? state : state.substr(0, sp);
    }
    auto parse_int = [](const std::string& s, int def) -> int {
        if (s.empty()) return def;
        size_t sp = s.find_first_of(" \t");
        std::string tok = (sp == std::string::npos) ? s : s.substr(0, sp);
        uint64_t v = 0;
        if (!parse_u64_dec(tok.data(), tok.size(), v)) return def;
        return (int)v;
    };
    info.ppid = parse_int(get_field("PPid"), 0);
    info.threads = parse_int(get_field("Threads"), 0);
    info.tracer = parse_int(get_field("TracerPid"), 0);
    info.uid = parse_int(get_field("Uid"), -1);
    if (info.uid >= 0) info.user = uid_to_name(info.uid);

    std::string exe, cwd;
    if (sys_readlink("/proc/" + std::to_string(pid) + "/exe", exe)) info.exe = exe;
    if (sys_readlink("/proc/" + std::to_string(pid) + "/cwd", cwd)) info.cwd = cwd;

    std::string raw_cmd;
    if (sys_read_file("/proc/" + std::to_string(pid) + "/cmdline", raw_cmd) >= 0) {
        if (!raw_cmd.empty()) {
            size_t start = 0;
            for (size_t i = 0; i < raw_cmd.size(); ++i) {
                if (raw_cmd[i] == '\0') {
                    info.cmdline.push_back(raw_cmd.substr(start, i - start));
                    start = i + 1;
                }
            }
            if (start < raw_cmd.size()) info.cmdline.push_back(raw_cmd.substr(start));
            if (!info.cmdline.empty() && info.cmdline.back().empty())
                info.cmdline.pop_back();
        }
    }

    std::string stat;
    if (sys_read_file("/proc/" + std::to_string(pid) + "/stat", stat) > 0) {
        size_t rparen = stat.rfind(')');
        if (rparen != std::string::npos) {
            size_t p = rparen + 1;
            while (p < stat.size() && stat[p] == ' ') p++;
            std::vector<std::string> rest;
            while (p < stat.size()) {
                if (stat[p] == '\n') break;
                size_t q = p;
                while (q < stat.size() && stat[q] != ' ' && stat[q] != '\n') q++;
                rest.push_back(stat.substr(p, q - p));
                p = q;
                while (p < stat.size() && stat[p] == ' ') p++;
            }
            if (rest.size() > 19) {
                uint64_t v = 0;
                if (parse_u64_dec(rest[19].data(), rest[19].size(), v))
                    info.starttime = v;
            }
        }
    }
    return true;
}

std::vector<ProcessInfo> all_processes() {
    std::vector<ProcessInfo> procs;
    for (int pid : list_pids()) {
        ProcessInfo pi;
        if (read_process(pid, pi)) procs.push_back(std::move(pi));
    }
    return procs;
}

std::vector<int> ancestors(int pid, const std::vector<ProcessInfo>& procs) {
    std::vector<int> chain, seen;
    int cur = pid;
    while (cur) {
        if (std::find(seen.begin(), seen.end(), cur) != seen.end()) break;
        seen.push_back(cur);
        const ProcessInfo* found = nullptr;
        for (const auto& p : procs)
            if (p.pid == cur) { found = &p; break; }
        if (!found) break;
        chain.push_back(cur);
        if (cur == 1) break;
        cur = found->ppid;
    }
    return chain;
}

std::vector<int> children(int pid, const std::vector<ProcessInfo>& procs) {
    std::vector<int> out;
    for (const auto& p : procs)
        if (p.ppid == pid) out.push_back(p.pid);
    return out;
}

std::vector<ThreadInfo> read_threads(int pid) {
    std::vector<ThreadInfo> out;
    std::string task_dir = "/proc/" + std::to_string(pid) + "/task";
    DIR* d = opendir(task_dir.c_str());
    if (!d) return out;
    struct dirent* e;
    std::vector<int> tids;
    while ((e = readdir(d)) != nullptr) {
        bool digits = e->d_name[0] != 0;
        for (const char* p = e->d_name; *p; ++p)
            if (*p < '0' || *p > '9') { digits = false; break; }
        if (!digits) continue;
        uint64_t v = 0;
        if (parse_u64_dec(e->d_name, strlen(e->d_name), v)) tids.push_back((int)v);
    }
    closedir(d);
    std::sort(tids.begin(), tids.end());
    for (int tid : tids) {
        ThreadInfo ti;
        ti.tid = tid;
        std::string comm;
        std::string base = task_dir + "/" + std::to_string(tid);
        if (sys_read_file(base + "/comm", comm) >= 0) {
            while (!comm.empty() && (comm.back() == '\n' || comm.back() == '\r'))
                comm.pop_back();
            ti.name = comm;
        }
        std::string stat;
        if (sys_read_file(base + "/stat", stat) > 0) {
            size_t rp = stat.rfind(')');
            if (rp != std::string::npos) {
                size_t p = rp + 1;
                while (p < stat.size() && stat[p] == ' ') p++;
                if (p < stat.size()) ti.state = std::string(1, stat[p]);
            }
        }
        out.push_back(std::move(ti));
    }
    return out;
}

}  // namespace ll
