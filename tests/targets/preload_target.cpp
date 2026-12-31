// preload_target.cpp - case (d): LD_PRELOAD override.
//
// The process is launched with LD_PRELOAD=<libpreload.so>, which overrides
// `getuid` for it. The override is done by the dynamic loader at startup:
// no byte of any mapped .text differs from the file on disk, so hookscan has
// nothing to report (it compares .text bytes, not which symbol won).
//
// With a path argument the target also dlopen()s that library: the library is
// then mapped without LD_PRELOAD in its environment, which is how the
// tests/targets scan measures an ld.so.preload-named library that the process
// has loaded (the loader reads /etc/ld.so.preload at exec, so a fixture is
// scanned against a process that maps the same library).
#include <sys/prctl.h>
#include <unistd.h>
#include <dlfcn.h>
#include <cstdio>

int main(int argc, char** argv) {
    prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
    int uid = (int)getuid();        // resolved to the preloaded library
    if (argc > 1) dlopen(argv[1], RTLD_NOW);
    printf("ready\n");
    printf("uid=%d\n", uid);
    fflush(stdout);
    pause();
    return 0;
}
