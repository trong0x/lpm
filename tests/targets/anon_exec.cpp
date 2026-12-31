// anon_exec.cpp - case (c): anonymous executable mapping.
//
// Copies a small code stub into an anonymous RWX mapping (no file backs it,
// so /proc/<pid>/maps shows an empty pathname) and calls it. hookscan only
// compares file-backed modules' .text, so there is no on-disk twin to diff:
// this is the classic "no module on disk" blind spot. Modifies only itself.
#include <sys/prctl.h>
#include <sys/mman.h>
#include <unistd.h>
#include <cstdio>
#include <cstring>

int main(int argc, char** argv) {
    prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
    void* m = mmap(0, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED) return 2;
    // mov eax, 0x11223344; ret
    unsigned char stub[] = { 0xB8, 0x44, 0x33, 0x22, 0x11, 0xC3 };
    memcpy(m, stub, sizeof(stub));
    int v = ((int(*)(void))m)();
    printf("ready\n");
    printf("anon=%p v=0x%x\n", m, v);
    fflush(stdout);
    pause();
    return 0;
}
