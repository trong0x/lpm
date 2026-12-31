# lowlevel — low-level target analysis toolkit

[![CI](https://github.com/trong0x/lpm/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/trong0x/lpm/actions/workflows/ci.yml)

Zero-dependency (Python 3.11+ stdlib only) CLI tools for low-level process,
memory, module and API analysis. Linux tools work live via `/proc`; the PE tool
statically analyzes Windows `.exe`/`.dll` binaries on any host.

## Install (one command)

```bash
./install.sh            # builds the C++ port + helpers, puts `lpm` on PATH
```

Then use the short `lpm` command (`lpm <cmd> <flag> <target>`):

```bash
lpm ps                   # processes
lpm ps bash              # processes matching a name
lpm ps $$ -T             # parent chain of a pid
lpm ps $$ -t             # threads of a pid
lpm mod $$               # loaded modules
lpm mod $$ -m            # raw memory mappings
lpm mem $$ -w            # RWX regions
lpm mem $$ -x            # anonymous executable regions
lpm mem $$ -s 7f454c46   # search memory for a byte pattern
lpm api $$ libc.so.6 -s malloc   # resolve module!symbol
lpm api $$ libc.so.6 -l -f malloc # list exports (filter)
lpm api $$ libc.so.6 -a 0x7f...   # reverse lookup
lpm imp $$ -c sleep      # imports of one module
lpm hook $$              # disk-vs-memory hook detection
lpm hook $$ --ld-preload-file /tmp/ld.so.preload   # scan against a fixture
lpm pe app.exe -i        # PE imports (IAT) / -e exports (EAT)
```

Global flags (any position): `-j` JSON, `--csv` CSV, `-C` use the C++ port
(`LPM_IMPL=cpp` also works), `-h` help.
Exit codes: `0` clean/ok, `1` findings (`lpm hook`), `2` could not scan/incomplete.
For `lpm hook`, findings win: `1` when any hook is reported (even if the scan was
also incomplete, which is still warned on stderr), and `2` only when the scan was
incomplete and nothing was found.

`./install.sh --no-path` builds without touching `PATH`; `./install.sh --uninstall`
removes the symlink. It is idempotent; `make -C cpp` is still available directly.
A pre-existing `~/.local/bin/lpm` that is *not* a link to this repo is never
overwritten (and `--uninstall` leaves it alone); set `LPM_BIN_DIR` to install
somewhere else.

A `pip install .` ships only the Python package (`lowlevel/`, `tools/`, `lpm`) —
it has no C++ port, so `lpm -C` (`LPM_IMPL=cpp`) needs `./install.sh` (or
`make -C cpp`) to build `cpp/lowlevel-cpp`.

## Run (long form)

```bash
python3 -m lowlevel <tool> [args]     # unified entry point
# or directly:
python3 tools/<tool>.py [args]

python3 tools/<tool>.py --help        # per-tool options
```

## Tools

| Tool         | Feature |
|--------------|---------|
| `lpm`        | Short front-end: `lpm <cmd> <flag> <target>` (see above) |
| `procscan`   | Enumerate processes, parent chain (`--tree`), threads (`--threads`), cmdline, exe, user |
| `modscan`    | Loaded modules / shared libraries with base addresses (`--mappings` for raw maps) |
| `apiresolve` | Resolve `module!symbol` → runtime VA, reverse lookup (address → symbol), list exports |
| `memscan`    | Virtual memory map with protections, `--rwx`, `--anon-exec`, `--scan-hex` pattern search |
| `importscan` | Per-module import/call tables (GOT/PLT) — the API tables a module calls |
| `hookscan`   | Disk-vs-memory integrity & hook detection: compares on-disk `.text` / exported prologues against live `/proc/<pid>/mem`, and reports the non-`.text` cases too. Every row has a `kind`: `text-patch`, `anon-exec`, `preload`, `got` or `replaced-file` (reports `module`, `symbol`, `va`, `offset`, `disk_bytes`, `mem_bytes`, `kind`) |
| `pescan`     | Static PE analysis: sections, image base, import table (IAT), export table (EAT) |

All tools support `--format table|json|csv`.

## Examples

```bash
# parent-process chain of the current shell
python3 tools/procscan.py --pid $$ --tree

# address of libc!malloc in a live process (+ reverse lookup)
python3 tools/apiresolve.py --pid $PID --module libc.so.6 --symbol malloc
python3 tools/apiresolve.py --pid $PID --module libc.so.6 --address 0x7f...

# RWX regions + anonymous executable memory
python3 tools/memscan.py --pid $PID --rwx
python3 tools/memscan.py --pid $PID --anon-exec

# Windows binary: kernel32.dll import table
python3 tools/pescan.py app.exe --imports
```

## Detection scope (measured)

`lpm hook` compares each mapped module's on-disk `.text` section (and the
prologues of exported `.dynsym` functions) against the live bytes in
`/proc/<pid>/mem`, and reports what a pure byte comparison cannot see
(`anon-exec` and `preload` today; `got` and `replaced-file` below). Every row
carries a `kind`:

| kind | what the row says |
|------|-------------------|
| `text-patch` | bytes of a mapped module's `.text` differ from the file at its path |
| `anon-exec` | an executable mapping with no backing file: empty pathname, a memfd (`/memfd:<name>`) or a shared anonymous mapping (`/dev/zero (deleted)`); `[vdso]` and `[vsyscall]` excluded |
| `preload` | a library named by `LD_PRELOAD` (from `/proc/<pid>/environ`) or by the `ld.so.preload` file is mapped in the process |
| `got` | a GOT/PLT slot points at a module that does not define that symbol |
| `replaced-file` | a mapped executable file no longer matches the file at its path |

Both `anon-exec` and `preload` are decided from the `/proc/<pid>/maps` entry
(or the environ / preload list for `preload`), never from the process name.
`LD_PRELOAD` is read from `/proc/<pid>/environ`, which shows only the
**initial** environment the process was started with: `setenv`/`putenv`
changes and later edits the program made to its own environment are not
visible there. The `ld.so.preload` file is `/etc/ld.so.preload` by default and
`--ld-preload-file <path>` points the scan at another file (the tests use a
fixture path; the real file is never edited). The option works through the
front-end too: `lpm hook <pid> --ld-preload-file <path>` and
`lpm -C hook <pid> --ld-preload-file <path>` pass it straight through to
`hookscan` / the C++ port.

**Exit codes per kind.** `text-patch` is a finding (exit 1). A new kind is
only made a finding if it has *no false positive* on clean processes
(`python3`, `bash`, `node`/`java` if installed); otherwise its rows are
reported on stdout as usual, a `warning: <kind>: ...` line is printed on
stderr, and the exit code is left as it would be without them. Measured on
this host: `anon-exec` has false positives — a clean `node` process maps two
anonymous RWX regions (its JIT) — and `preload` has false positives too — a
host with `LD_PRELOAD` exported (or a `/etc/ld.so.preload` entry) has every
child process carry the row, measured with `LD_PRELOAD=<lib> sleep` — so
neither `anon-exec` nor `preload` rows set the exit code. `node` prints
`warning: anon-exec: ...` and still exits 0 (or 2 when the scan was
incomplete); a preloaded process prints `warning: preload: ...` and likewise
keeps its exit code. Nothing is filtered by process or library name.

What the tool actually reports was measured with small self-modifying targets
(`tests/targets/`) on Ubuntu 24.04 / glibc 2.43 with yama `ptrace_scope=1`:

```bash
python3 tests/targets/run_scope.py          # Python implementation
python3 tests/targets/run_scope.py --cpp    # C++ port: same numbers
```

```
case                                          expected  actual  detected/missed  ok   note
--------------------------------------------  --------  ------  ---------------  ---  ------------------------------------------------------------------
clean: clean_target #1                        0         0       missed           yes
clean: clean_target #2                        0         0       missed           yes
clean: clean_target #3                        0         0       missed           yes
clean: sleep                                  0         2       missed           NO   no PR_SET_PTRACER (ptrace_scope)
clean: python3                                0         2       missed           NO   no PR_SET_PTRACER (ptrace_scope)
clean: bash                                   0         2       missed           NO   no PR_SET_PTRACER (ptrace_scope)
clean: node                                   0         2       detected         NO   no PR_SET_PTRACER (ptrace_scope)
(a) .text patch (inline, libc!getuid)         1         1       detected         yes  text-patch:libc.so.6!getuid
(b) GOT entry overwrite (libgot.so!cell)      0         0       missed           yes
(c) anonymous executable mapping (anon-exec)  0         0       detected         yes  anon-exec:[anon]!?
(c2) memfd_create executable code             0         0       detected         yes  anon-exec:[anon]!?
(c3) mmap MAP_SHARED|MAP_ANON exec            0         0       detected         yes  anon-exec:[anon]!?
(d) LD_PRELOAD override (getuid)              0         0       detected         yes  preload:libpreload.so!LD_PRELOAD:<lib>
(e) on-disk library replaced (rename)         1         2       missed           NO   incomplete: cannot read ELF (module is (deleted), map_files EPERM)
(e) on-disk library replaced (in place)       0         0       missed           yes
```

`expected` is the exit code `lpm hook` should return for the case: `1` when
the case is a finding, `0` when it is reported as a row but does not set the
exit code. `ok` is `yes` when the measured exit code equals `expected`; the
`NO` rows are the gaps (an incomplete scan, and plain processes the scanner
was not allowed to read).

Measured detection scope, and nothing more:

- **Detected, exit 1:** bytes of a mapped module's `.text` changed in memory
  (a) — the patch of `libc!getuid`'s first five bytes is reported once as
  `kind: text-patch`, `libc.so.6!getuid`, `disk_bytes` `f30f1efab8` →
  `mem_bytes` `e911223344`.
- **Reported, exit 0 (`anon-exec`):** an executable mapping with no backing
  file (c, c2, c3) — one row per mapping, `module: [anon]`, `symbol: null`,
  `va` = the mapping start, empty `disk_bytes`/`mem_bytes` (there is no file
  to compare against). The decision is made from the maps entry only: an
  empty pathname (c), a memfd `memfd_create` mmap (`/memfd:<name> (deleted)`,
  c2) and a `MAP_SHARED|MAP_ANONYMOUS` mmap (`/dev/zero (deleted)`, c3) all
  qualify; a backing file is anything else, and `[vdso]`/`[vsyscall]` are
  excluded. The row does not set the exit code: a clean `node` process has
  two anonymous RWX mappings, i.e. the kind has false positives (see the
  clean `node` row).
- **Reported, exit 0 (`preload`):** a library named by `LD_PRELOAD` in
  `/proc/<pid>/environ` or by an entry of the `ld.so.preload` file and
  actually mapped in the process (d) — one row per preloaded library,
  `module` = the mapped file's basename, `symbol` = the source
  (`LD_PRELOAD:<name>` or `ld.so.preload:<name>`), `va` = the module's lowest
  mapping. Not a finding: `LD_PRELOAD` exported in a shell (or a
  `/etc/ld.so.preload` entry) is inherited by every child, so the row would
  fire for all of them — a false positive on clean processes (measured with
  `LD_PRELOAD=<lib> sleep`). A name in the preload list that the process did
  not load produces no row.
- **Missed (exit 0, no rows):** a GOT slot overwritten in `libgot.so` (b) —
  the `.text` bytes of every mapped module still match the file they came
  from. `LD_PRELOAD` overriding a function (d) is now reported as `preload`
  (the override itself is still not visible in any `.text` byte).
- **Replaced on-disk library (e), exit 2, no rows:** after the mapped file is
  atomically replaced the module shows as `... (deleted)` in
  `/proc/<pid>/maps`; the `(deleted)` fallback goes through
  `/proc/<pid>/map_files/`, which is `EPERM` for a sibling scanner under
  `ptrace_scope=1`, so the scan is reported as incomplete (exit 2) instead of
  compared. Rewriting the same file in place (same inode) instead gives exit 0
  with no rows — the mapped pages already show the new bytes.
- **Clean processes:** three `PR_SET_PTRACER_ANY` targets scan completely and
  exit 0 with no rows. `sleep`, `python3`, `bash` and `node` never opted into
  ptrace, so they exit 2 (incomplete) under `ptrace_scope=1` because
  `/proc/<pid>/mem` cannot be opened by a sibling scanner; that is a permission
  limit, not a finding. `node` additionally shows the `anon-exec` false
  positive (two mappings), which is why `anon-exec` does not set the exit code.

## Layout

```
lpm              short front-end (`lpm <cmd> <flag> <target>`)
install.sh       one-command setup (build + PATH symlink)
lowlevel/        shared library
  proc.py        /proc process + thread reader
  maps.py        /proc/<pid>/maps parser
  elfsym.py      ELF64 symbol/PT_LOAD reader + runtime address resolution
  pe.py          PE/PE32+ parser (headers, sections, imports, exports)
  output.py      table/json/csv emitters
  __main__.py    unified dispatcher
tools/           CLI entry points (one per tool)
tests/           unittest suite
  targets/       self-modifying targets + run_scope.py (measured detection scope)
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## CI/CD

The pipeline lives in `.github/workflows/ci.yml` (GitHub Actions, `ubuntu-24.04`):

| Job      | What it does |
|----------|--------------|
| `lint`   | `bash -n` on the shell scripts, `py_compile` on all Python, then `ruff check .` and `flake8 .` |
| `build`  | `make -C cpp` + builds the `scripts/allow` / `scripts/patched` helpers, smoke-tests the C++ binary, uploads it as an artifact |
| `test`   | `python -m unittest discover -s tests` on Python 3.11 / 3.12 / 3.14 |
| `parity` | `scripts/difftest.sh` — the Python↔C++ byte-identical gate (needs `build` + `test`) |
| `install`| `./install.sh --no-path` end-to-end, then `lpm --help`, `lpm ps`, `lpm mod`, `lpm pe` smoke tests |
| `release`| on a `v*` tag: rebuilds and publishes a GitHub Release with `lowlevel-cpp` + `lowlevel-src.tar.gz` |

Lint config lives in `pyproject.toml` (`[tool.ruff]`, `[tool.flake8]`) and
`.flake8` (flake8 does not read `pyproject.toml`). Triggers: push and PR on
`master`/`main`, plus `workflow_dispatch`.

The public entry points are `lpm`, `install.sh`, `lowlevel/`, `tools/`,
`tests/`, `scripts/` and `pyproject.toml`.

## C++ port (`cpp/`)

A C++17 port of the same toolkit lives in `cpp/`, built for accuracy and speed:

```bash
cd cpp && make                 # produces ./lowlevel-cpp
./lowlevel-cpp procscan --pid $$ --tree
./lowlevel-cpp pescan ../ref/hello.exe --imports --format json
```

**Parity:** the C++ `--format json` output is **byte-identical** to the Python
reference (verified via `scripts/difftest.sh` on a live `sleep` target and on a
real Go-cross-compiled PE). Differences are not permitted; the diff test is the
gate.

**Assembly where applicable:** hot paths are hand-written x86-64 asm

- `cpp/syscall_io.cpp` — direct Linux `openat`/`read`/`pread64`/`readlinkat`/
  `close` syscalls via `syscall` (no libc buffering/errno) for all `/proc` I/O.
- `cpp/parse_asm.cpp` — the hex and decimal parsers (the `/proc/<pid>/maps`
  address/offset/inode hot path) are inline-assembly loops returning the parsed
  value in `rax` and an ok/error flag in `rdx`.

Everything else (structs, PE/ELF logic, JSON emitter) is plain C++17 with
`-O2`. JSON emission is modelled on Python's
`json.dump(indent=2)` (key ordinals, 2-space indent, `null`, `\uXXXX` escaping)
to guarantee exact reproduction.

**`memscan --scan-hex` (C++):** reads `/proc/<pid>/mem` in fixed 256 KB chunks
via the `pread64` wrapper, carrying `pattern.size()-1` bytes between chunks so
matches straddling a chunk boundary are never missed; a mapping is never loaded
whole. Matches Python's `--limit` (0 = unlimited, default 1000), `--max-size`,
readable-region filtering, JSON schema/key order, and error exit codes.

**`hookscan` (C++):** mirrors `tools/hookscan.py` — uses the `ElfFile` load bias
(`PT_LOAD`), the `.text` section (via `ElfFile::text_section`) and `.dynsym`
`STT_FUNC` export prologues, comparing against live memory read with the
`pread64` wrapper in 256 KB chunks. Emits the same `module, symbol, va, offset,
disk_bytes, mem_bytes, kind` JSON rows byte-for-byte, and the same `anon-exec`
(maps-entry based: empty pathname, `/memfd:`, `/dev/zero`) and `preload`
(`LD_PRELOAD` from `/proc/<pid>/environ` + the `--ld-preload-file` list)
rows, warnings and exit codes.

### Modules (mirror of the Python layout)

| File | Role |
|------|------|
| `cpp/ll.hpp` | shared types + declarations |
| `cpp/syscall_io.cpp` | asm Linux syscalls for `/proc` I/O |
| `cpp/parse_asm.cpp` | asm hex / decimal parsers, `hex_lower` |
| `cpp/proc.cpp` | process + thread reader |
| `cpp/maps.cpp` | `/proc/<pid>/maps` parser + module grouping |
| `cpp/elfsym.cpp` | ELF64 symbols + relocation-derived imports |
| `cpp/pe.cpp` | PE/PE32+ headers, sections, IAT, EAT |
| `cpp/output.cpp` | Python-compatible JSON escaping |
| `cpp/main.cpp` | CLI + exact JSON/table emitters |
