// patched.cpp - test target for hookscan: deliberately patches the first bytes
// of an exported libc function's prologue in memory (a classic inline hook),
// then sleeps so a scanner can compare disk vs memory.
// Sets PR_SET_PTRACER_ANY so /proc/<pid>/mem is readable even under
// yama ptrace_scope=1.
#include <sys/prctl.h>
#include <sys/mman.h>
#include <unistd.h>
#include <cstdio>
#include <cstring>
#include <cstdlib>

int main() {
    prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);

    // Take the resolved address of libc's exported `malloc` and patch its
    // prologue in memory (5-byte JMP-rel32-like stub), then restore perms.
    void* p = (void*)&malloc;
    long pagesz = sysconf(_SC_PAGESIZE);
    void* page = (void*)((unsigned long)p & ~(unsigned long)(pagesz - 1));
    if (mprotect(page, pagesz, PROT_READ | PROT_WRITE | PROT_EXEC) == 0) {
        unsigned char* fn = (unsigned char*)p;
        fn[0] = 0xE9;
        fn[1] = 0x11; fn[2] = 0x22; fn[3] = 0x33; fn[4] = 0x44;
        mprotect(page, pagesz, PROT_READ | PROT_EXEC);
    }
    pause();
    return 0;
}
