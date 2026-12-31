// got_lib.c - a tiny shared library for the GOT-overwrite case.
//
// `cell` is an exported data object. `read_cell()` loads its address from a
// GOT slot (R_X86_64_GLOB_DAT: the object is preemptible), then dereferences
// it. The target overwrites that slot in its own address space, so
// `read_cell()` returns a different value while no code byte in `.text`
// differs from disk -- nothing for a .text disk-vs-memory scan to report.
int cell = 7;

int read_cell(void) { return cell; }
