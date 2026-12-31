// xor_lib.c - the library for case (e), built twice from this same source.
//
// Build 1 (loaded by the target) = `-DVARIANT=1`; build 2 (copied over the
// on-disk path after the target is up) = `-DVARIANT=2`. The variant changes
// the function body, so the two builds have different `.text` bytes at the
// same section offsets; no code in the running process was written to, only
// the file at the mapped path was replaced.
#include <stdint.h>

#ifndef VARIANT
#define VARIANT 1
#endif

int xor_value(void) {
#if VARIANT == 1
    return 0x1234;
#else
    return 0x5678;
#endif
}

int xor_sizeof(void) { return (int)sizeof(uint64_t); }
