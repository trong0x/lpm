// preload_lib.c - the LD_PRELOAD override library for case (d).
//
// Defines `getuid()` so the loader resolves the target's call to it to this
// shared object instead of libc's `getuid` (the loader's symbol resolution,
// not a memory patch). The target's own .text and the preloaded library's
// .text keep their on-disk bytes; the library is simply mapped in and used.
#include <unistd.h>

uid_t getuid(void) { return 4242; }
