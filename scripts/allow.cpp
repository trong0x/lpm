// allow.cpp - tiny sleeper target that permits any process to read its
// /proc/<pid>/mem (PR_SET_PTRACER_ANY). Used by difftest.sh so both the
// Python and C++ --scan-hex tools can read the same target's memory even
// under yama ptrace_scope=1 (where a sibling would otherwise be denied).
//
// With a file argument it also mmaps that file read-only (not executable):
// a mapped data file that hookscan must ignore (exit 0, no rows).
#include <sys/prctl.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <unistd.h>

int main(int argc, char** argv) {
    prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
    if (argc > 1) {
        int fd = open(argv[1], O_RDONLY);
        if (fd >= 0) {
            void* m = mmap(0, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
            (void)m;
            close(fd);
        }
    }
    pause();
    return 0;
}
