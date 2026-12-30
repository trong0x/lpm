// allow.cpp - tiny sleeper target that permits any process to read its
// /proc/<pid>/mem (PR_SET_PTRACER_ANY). Used by difftest.sh so both the
// Python and C++ --scan-hex tools can read the same target's memory even
// under yama ptrace_scope=1 (where a sibling would otherwise be denied).
#include <sys/prctl.h>
#include <unistd.h>

int main() {
    prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
    pause();
    return 0;
}
