// memfd_exec.cpp - executable code mapped from memfd_create.
//
// A memfd is a file with no path: /proc/<pid>/maps shows it as
// "/memfd:<name> (deleted)" (an fd, not a pathname on disk), so there is no
// file at that path to compare against. hookscan compares every mapped module
// whose name starts with "/" and reads the ELF at that path; a memfd must
// instead be recognised from the maps entry (never from the process name) and
// reported as anon-exec. Modifies only itself.
#include <sys/prctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <cstdio>
#include <cstring>

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

static int memfd_create_raw(const char* name, unsigned int flags) {
    return (int)syscall(SYS_memfd_create, name, flags);
}

int main(int argc, char** argv) {
    prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
    int fd = memfd_create_raw("lpm_exec", MFD_CLOEXEC);
    if (fd < 0) { perror("memfd_create"); return 2; }
    if (ftruncate(fd, 4096) != 0) { perror("ftruncate"); return 2; }
    void* m = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (m == MAP_FAILED) { perror("mmap"); return 2; }
    // mov eax, 0x11223344; ret
    unsigned char stub[] = { 0xB8, 0x44, 0x33, 0x22, 0x11, 0xC3 };
    memcpy(m, stub, sizeof(stub));
    if (mprotect(m, 4096, PROT_READ | PROT_EXEC) != 0) { perror("mprotect"); return 2; }
    int v = ((int(*)(void))m)();
    printf("ready\n");
    printf("memfd=%p v=0x%x\n", m, v);
    fflush(stdout);
    pause();
    return 0;
}
