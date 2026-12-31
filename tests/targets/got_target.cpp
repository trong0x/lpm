// got_target.cpp - case (b): GOT entry overwrite.
//
// Loads libgot.so, finds the `cell` symbol (an exported data object whose
// address libgot loads from a GOT slot) and rewrites that slot in its own
// address space to point at a different int. `read_cell()` then returns the
// fake value, but no code bytes changed -- so the .text disk-vs-memory scan
// has nothing to report. Modifies only itself.
#include <sys/prctl.h>
#include <sys/mman.h>
#include <dlfcn.h>
#include <elf.h>
#include <link.h>
#include <unistd.h>
#include <cstdio>
#include <cstring>

int fake_cell = 0;          // target of the overwritten slot

struct GotQuery { const char* lib; const char* sym; Elf64_Addr* out; };

// Walk the loaded object's program headers to find the GOT slot of `cell`
// from its dynamic relocations (R_X86_64_GLOB_DAT with symbol `cell`).
static int got_slot_of(struct dl_phdr_info* info, size_t, void* data) {
    GotQuery* d = (GotQuery*)data;
    Elf64_Dyn* dyn = nullptr;
    for (int i = 0; i < info->dlpi_phnum; ++i) {
        if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) {
            dyn = (Elf64_Dyn*)(info->dlpi_addr + info->dlpi_phdr[i].p_vaddr);
            break;
        }
    }
    if (!dyn) return 0;
    Elf64_Sym* symtab = nullptr; const char* strtab = nullptr;
    Elf64_Rela* rela = nullptr; unsigned long relasz = 0, relaent = sizeof(Elf64_Rela);
    for (Elf64_Dyn* p = dyn; p->d_tag != DT_NULL; ++p) {
        switch (p->d_tag) {
            case DT_SYMTAB: symtab = (Elf64_Sym*)p->d_un.d_ptr; break;
            case DT_STRTAB: strtab = (const char*)p->d_un.d_ptr; break;
            case DT_RELA:   rela = (Elf64_Rela*)p->d_un.d_ptr; break;
            case DT_RELASZ: relasz = p->d_un.d_val; break;
            case DT_RELAENT: relaent = p->d_un.d_val; break;
        }
    }
    if (!symtab || !strtab || !rela) return 0;
    for (unsigned long off = 0; off + relaent <= relasz; off += relaent) {
        Elf64_Rela* r = (Elf64_Rela*)((char*)rela + off);
        if (ELF64_R_TYPE(r->r_info) != R_X86_64_GLOB_DAT) continue;
        unsigned long symi = ELF64_R_SYM(r->r_info);
        if (strcmp(strtab + symtab[symi].st_name, d->sym) == 0) {
            *d->out = info->dlpi_addr + r->r_offset;
            return 1;
        }
    }
    return 0;
}

int main(int argc, char** argv) {
    prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
    if (argc < 2) return 2;
    void* h = dlopen(argv[1], RTLD_NOW);
    if (!h) { fprintf(stderr, "%s\n", dlerror()); return 2; }
    void* fn = dlsym(h, "read_cell");
    if (!fn) return 2;

    Elf64_Addr slot = 0;
    GotQuery d = { argv[1], "cell", &slot };
    dl_iterate_phdr(got_slot_of, &d);
    int patched = 0;
    if (slot) {
        // The slot sits in the read-only RELRO page: make it writable for
        // the store, then restore the mapping's protection.
        long pagesz = sysconf(_SC_PAGESIZE);
        void* page = (void*)((unsigned long)slot & ~(unsigned long)(pagesz - 1));
        if (mprotect(page, pagesz, PROT_READ | PROT_WRITE) == 0) {
            void* fake = (void*)&fake_cell;
            memcpy((void*)slot, &fake, sizeof(fake));
            patched = 1;
            mprotect(page, pagesz, PROT_READ);
        }
    }
    printf("ready\n");
    printf("patched=%d read=%d\n", patched, ((int(*)(void))fn)());
    fflush(stdout);
    pause();
    return 0;
}
