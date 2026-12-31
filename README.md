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
| `hookscan`   | Disk-vs-memory integrity & hook detection: compares on-disk `.text` / exported prologues against live `/proc/<pid>/mem` (reports `module`, `symbol`, `va`, `offset`, `disk_bytes`, `mem_bytes`) |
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
