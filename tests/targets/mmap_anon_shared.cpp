// mmap_anon_shared.cpp - executable code in a MAP_SHARED|MAP_ANONYMOUS mapping.
//
// A shared anonymous mapping has no backing file either: /proc/<pid>/maps
// shows an empty pathname (the shared page lives in the kernel's shmem). Like
// case (c) the mapping is anonymous executable code and must be reported with
// kind "anon-exec", decided from the maps entry (empty pathname, executable),
// never from the process name. Modifies only itself.
#include <sys/prctl.h>
#include <sys/mman.h>
#include <unistd.h>
#include <cstdio>
#include <cstring>

int main(int argc, char** argv) {
    prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0) page = 4096;
    void* m = mmap(0, (size_t)page, PROT_READ | PROT_WRITE | PROT_EXEC,
                   MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED) { perror("mmap"); return 2; }
    // mov eax, 0x11223344; ret
    unsigned char stub[] = { 0xB8, 0x44, 0x33, 0x22, 0x11, 0xC3 };
    memcpy(m, stub, sizeof(stub));
    int v = ((int(*)(void))m)();
    printf("ready\n");
    printf("anon-shared=%p v=0x%x\n", m, v);
    fflush(stdout);
    pause();
    return 0;
}
