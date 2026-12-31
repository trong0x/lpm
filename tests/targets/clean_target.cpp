// clean_target.cpp - a clean baseline: does nothing to its own memory.
//
// Prints "ready" and pauses so the scanner can attach. hookscan must report
// nothing (exit 0) for this and for every other untouched process.
#include <sys/prctl.h>
#include <unistd.h>
#include <cstdio>

int main(int argc, char** argv) {
    prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
    printf("ready\n");
    fflush(stdout);
    pause();
    return 0;
}
