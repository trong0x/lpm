// rpld_target.cpp - case (e): on-disk library replaced after load.
//
// Links against libxor.so; starts, maps libxor.so, prints "ready" and then
// replaces the on-disk file it mapped with the build given as argv[1]:
//   argv[1]=<new-lib>  argv[2]="rename" (default) | "inplace"
// "rename"   copies <new-lib> to a temp file and rename()s it over the mapped
//            path (a new inode; /proc/<pid>/maps then shows "(deleted)").
// "inplace"  truncates and rewrites the mapped file itself (same inode; the
//            mapped pages now show the new bytes).
// The process keeps executing the image it mapped; nothing in its own memory
// is written -- only the file at the mapped path changes.
#include <sys/prctl.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <unistd.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" int xor_value(void);

static bool copy_file(const char* from, const char* to, int oflags) {
    int in = open(from, O_RDONLY);
    if (in < 0) return false;
    int out = open(to, O_WRONLY | oflags, 0755);
    if (out < 0) { close(in); return false; }
    char buf[65536];
    ssize_t n;
    while ((n = read(in, buf, sizeof(buf))) > 0) {
        char* p = buf;
        while (n > 0) {
            ssize_t w = write(out, p, (size_t)n);
            if (w <= 0) break;
            p += w; n -= w;
        }
    }
    close(in);
    close(out);
    return n == 0;
}

int main(int argc, char** argv) {
    prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
    printf("ready xor=0x%x\n", xor_value());
    fflush(stdout);
    if (argc >= 2) {
        Dl_info info;
        const char* self = "";
        if (dladdr((void*)&xor_value, &info) && info.dli_fname)
            self = info.dli_fname;
        bool inplace = (argc >= 3 && strcmp(argv[2], "inplace") == 0);
        bool ok = false;
        if (inplace) {
            ok = copy_file(argv[1], self, O_TRUNC);
        } else {
            char tmp[4096];
            snprintf(tmp, sizeof(tmp), "%s.new", self);
            ok = copy_file(argv[1], tmp, O_CREAT | O_TRUNC) &&
                 rename(tmp, self) == 0;
        }
        printf(ok ? "replaced %s\n" : "replace-failed %s\n",
               inplace ? "inplace" : "rename");
        fflush(stdout);
    }
    pause();
    return 0;
}
