// patch_text.cpp - case (a): inline .text patch.
//
// The process rewrites the first 5 bytes of an exported libc function
// (`getuid`) in *its own* address space while the page is RWX, then restores
// RX. Nothing on disk changes and no other process is touched -> "modifies
// only itself". hookscan compares /proc/<pid>/mem against the on-disk .text.
#include <sys/prctl.h>
#include <sys/mman.h>
#include <unistd.h>
#include <cstdio>

int main(int argc, char** argv) {
    prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);

    void* p = (void*)&getuid;
    long pagesz = sysconf(_SC_PAGESIZE);
    void* page = (void*)((unsigned long)p & ~(unsigned long)(pagesz - 1));
    if (mprotect(page, pagesz, PROT_READ | PROT_WRITE | PROT_EXEC) == 0) {
        unsigned char* fn = (unsigned char*)p;
        // E9 <rel32> = jmp; not a valid jump target but bytes differ from disk
        fn[0] = 0xE9;
        fn[1] = 0x11; fn[2] = 0x22; fn[3] = 0x33; fn[4] = 0x44;
        mprotect(page, pagesz, PROT_READ | PROT_EXEC);
    }
    printf("ready\n");
    fflush(stdout);
    pause();
    return 0;
}
