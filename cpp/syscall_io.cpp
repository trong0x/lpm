// syscall_io.cpp - direct Linux syscalls via inline asm (x86_64), no libc
// buffering / no errno. These are the "assembly where applicable" seam for
// /proc reads: file opens/reads/readlinks are the hot path of every scan.
#include "ll.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace ll {

// Linux x86_64 syscall numbers
static constexpr long SYS_openat = 257;
static constexpr long SYS_read = 0;
static constexpr long SYS_close = 3;
static constexpr long SYS_pread64 = 17;
static constexpr long SYS_readlinkat = 267;

static inline long raw_syscall3(long nr, long a1, long a2, long a3) {
    long ret;
    register long r10 __asm__("r10") = a3;
    (void)r10;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a1), "S"(a2), "d"(a3)
                     : "rcx", "r11", "memory");
    return ret;
}

static inline long raw_syscall4(long nr, long a1, long a2, long a3, long a4) {
    long ret;
    register long r10 __asm__("r10") = a4;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10)
                     : "rcx", "r11", "memory");
    return ret;
}

int sys_open_readonly(const std::string& path) {
    // openat(AT_FDCWD, path, O_RDONLY | O_CLOEXEC)
    long r = raw_syscall4(SYS_openat, AT_FDCWD, (long)path.c_str(),
                          O_RDONLY | O_CLOEXEC, 0);
    return (int)r;  // <0 on error
}

void sys_close(int fd) {
    raw_syscall3(SYS_close, fd, 0, 0);
}

ssize_t sys_read(int fd, void* buf, size_t count) {
    return (ssize_t)raw_syscall3(SYS_read, fd, (long)buf, (long)count);
}

ssize_t sys_pread(int fd, void* buf, size_t count, uint64_t offset) {
    return (ssize_t)raw_syscall4(SYS_pread64, fd, (long)buf, (long)count,
                                 (long)offset);
}

// Read a whole small file (e.g. /proc/<pid>/status, maps) into out.
// Returns bytes read, or -1 on open error. Never throws.
ssize_t sys_read_file(const std::string& path, std::string& out) {
    int fd = sys_open_readonly(path);
    if (fd < 0) return -1;
    char buf[4096];
    ssize_t total = 0;
    for (;;) {
        ssize_t n = sys_read(fd, buf, sizeof(buf));
        if (n < 0) break;
        if (n == 0) break;
        out.append(buf, (size_t)n);
        total += n;
        if (n < (ssize_t)sizeof(buf)) {
            // short read: for /proc, usually EOF
        }
    }
    sys_close(fd);
    return total;
}

// readlinkat(AT_FDCWD, path, buf, size).
bool sys_readlink(const std::string& path, std::string& out) {
    char buf[4096];
    long n = raw_syscall4(SYS_readlinkat, AT_FDCWD, (long)path.c_str(),
                          (long)buf, (long)sizeof(buf));
    if (n <= 0) return false;
    out.assign(buf, (size_t)n);
    return true;
}

}  // namespace ll
