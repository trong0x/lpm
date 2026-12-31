#!/usr/bin/env bash
# Differential test: Python reference vs C++ port must be byte-identical
# (stdout AND exit code).
# Memory-light: single tiny target, strictly sequential, no big in-memory holds.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PY="${PY:-$ROOT/.venv/bin/python}"
[ -x "$PY" ] || PY=python3
B="$ROOT/cpp/lowlevel-cpp"
OUT=${DIFFTEST_OUT:-/tmp/difftest_result.txt}
FAIL=0
SKIP=0
: > "$OUT"

if [ ! -x "$B" ]; then
  echo "FAIL   cpp binary missing: $B (run make -C cpp)" >> "$OUT"
  echo "difftest: missing $B" >&2
  exit 1
fi

sleep 300 &
PID=$!
sleep 0.3
echo "target PID=$PID" >> "$OUT"

TMPDIR_DT=$(mktemp -d "${TMPDIR:-/tmp}/difftest.XXXXXX")
trap 'rm -rf "$TMPDIR_DT"' EXIT

# A second target that allows any process to read its /proc/<pid>/mem
# (PR_SET_PTRACER_ANY) so --scan-hex works under yama ptrace_scope=1.
# It also maps a non-ELF data file read-only (not executable): hookscan must
# ignore such files (a clean scan stays exit 0 with no rows).
NOTELF="$TMPDIR_DT/not_an_elf.dat"
printf 'plain text, not an ELF file\n' > "$NOTELF"
ALLOW="$ROOT/scripts/allow"
[ -x "$ALLOW" ] || g++ -O2 -o "$ALLOW" "$ROOT/scripts/allow.cpp"
"$ALLOW" "$NOTELF" &
SPID=$!
sleep 0.3
echo "scan target PID=$SPID" >> "$OUT"

# A third target that deliberately patches an exported libc function prologue
# in memory (inline hook) for hookscan detection tests.
PATCHED="$ROOT/scripts/patched"
[ -x "$PATCHED" ] || g++ -O2 -fno-builtin -o "$PATCHED" "$ROOT/scripts/patched.cpp"
"$PATCHED" &
HPID=$!
sleep 0.3
echo "hook target PID=$HPID" >> "$OUT"

# pair <label> <expected-rc> <tool> [args...]
# Runs the Python reference and the C++ port, compares raw stdout bytes
# (cmp) and exit codes, and requires both to equal the expected exit code
# (so an identical failure in both does not count as a pass).
pair() {
  local label="$1"; local expect="$2"; local tool="$3"; shift 3
  local pyout="$TMPDIR_DT/py.out" cppout="$TMPDIR_DT/cpp.out"
  local pyrc cpprc
  "$PY" "$ROOT/tools/$tool.py" "$@" >"$pyout" 2>/dev/null; pyrc=$?
  "$B" "$tool" "$@" >"$cppout" 2>/dev/null; cpprc=$?
  if [ "$pyrc" != "$expect" ] || [ "$cpprc" != "$expect" ]; then
    FAIL=$((FAIL+1))
    echo "FAIL   $label  (expected rc=$expect, py rc=$pyrc cpp rc=$cpprc)" >> "$OUT"
  elif ! cmp -s "$pyout" "$cppout"; then
    FAIL=$((FAIL+1))
    echo "DIFF   $label  (stdout differs; py=$(wc -c < "$pyout")B cpp=$(wc -c < "$cppout")B, rc=$expect)" >> "$OUT"
  else
    echo "MATCH  $label  (rc=$expect)" >> "$OUT"
  fi
}

skip() {
  SKIP=$((SKIP+1))
  echo "SKIP   $1: $2" >> "$OUT"
}

pair "procscan-json"    0 procscan    --pid "$PID" --format json
pair "modscan-json"     0 modscan     --pid "$PID" --format json
pair "modscan-mappings" 0 modscan     --pid "$PID" --mappings --format json
pair "memscan-json"     0 memscan     --pid "$PID" --format json
pair "importscan-json"  0 importscan  --pid "$PID" --module sleep --format json
pair "apiresolve-malloc" 0 apiresolve --pid "$PID" --module libc.so.6 --symbol malloc
pair "apiresolve-list"  0 apiresolve  --pid "$PID" --module libc.so.6 --list --format json
pair "pescan-imports-json" 0 pescan "$ROOT/ref/hello.exe" --imports --format json
pair "pescan-exports-json" 0 pescan "$ROOT/ref/hello.exe" --exports --format json
pair "pescan-overview-json" 0 pescan "$ROOT/ref/hello.exe" --format json
pair "pescan-overview-csv"  0 pescan "$ROOT/ref/hello.exe" --format csv

# Error paths: nonexistent pid and bad hex must agree on exit code (2).
pair "hookscan-nopid"   2 hookscan --pid 2147000000 --format json
pair "memscan-nopid"    2 memscan  --pid 2147000000 --format json
pair "memscan-badhex"   2 memscan  --pid "$SPID" --scan-hex zz --format json
pair "procscan-nopid-threads" 2 procscan --pid 2147000000 --threads
pair "procscan-nopid-tree"    2 procscan --pid 2147000000 --tree
pair "procscan-nopid-tree-json" 2 procscan --pid 2147000000 --tree --format json

# --scan-hex parity against the ptracer-accessible target.
# 7f454c46 = ELF magic (hits in mapped libs); 554889e5 = common prologue
# (exercises the multi-chunk libc mapping, ~1500 hits with --limit 0).
# Expected rc 2: a readable-but-unreadable-backing region ([vvar] on x86-64)
# makes the scan incomplete, and both implementations must agree on that.
pair "memscan-scanhex-json"     2 memscan --pid "$SPID" --scan-hex 7f454c46 --limit 30 --format json
pair "memscan-scanhex-limit0"   2 memscan --pid "$SPID" --scan-hex 7f454c46 --limit 0  --format json
pair "memscan-scanhex-maxsize"  2 memscan --pid "$SPID" --scan-hex 7f454c46 --limit 0  --max-size 65536 --format json
pair "memscan-scanhex-multichunk" 2 memscan --pid "$SPID" --scan-hex 554889e5 --limit 0 --format json

# Deterministic chunk-boundary test: a 4-byte pattern taken 2 bytes before the
# first 256 KB boundary inside the libc r-x mapping (must be found via overlap).
PAT=$("$PY" "$ROOT/scripts/boundary_pattern.py" "$SPID" 2>/dev/null | sed -n 's/.*pattern=//p')
if [ -n "$PAT" ]; then
  pair "memscan-scanhex-boundary" 2 memscan --pid "$SPID" --scan-hex "$PAT" --limit 0 --format json
else
  skip "memscan-scanhex-boundary" "no suitable large mapping / pattern (boundary_pattern.py failed)"
fi

# hookscan parity: clean target (no mismatches) + patched target (detects the
# inline hook on the patched function's prologue), one-module and all-modules.
pair "hookscan-clean-json"    0 hookscan --pid "$SPID"  --format json
pair "hookscan-patched-all"   1 hookscan --pid "$HPID"  --format json

# Do not assume malloc lives in libc: /etc/ld.so.preload may replace it.
# Find the module that actually carries the patched prologue (mem_bytes
# contains e911223344) from the all-modules scan, then restrict to it.
patch_mod_of() {
  local bin="$1"
  "$bin" hookscan --pid "$HPID" --format json 2>/dev/null \
    | "$PY" -c 'import json,sys
try:
    rows = json.load(sys.stdin)
except Exception:
    rows = []
for r in rows:
    if "e911223344" in r.get("mem_bytes", "") and r.get("module"):
        print(r["module"]); break'
}
PATCH_MOD="$(patch_mod_of "$B")"
if [ -n "$PATCH_MOD" ]; then
  pair "hookscan-patched-one" 1 hookscan --pid "$HPID" --module "$PATCH_MOD" --format json
else
  echo "FAIL   hookscan-patched-detection: patched target not detected (mem_bytes e911223344 missing)" >> "$OUT"
  FAIL=$((FAIL+1))
fi
# Assert the Python reference also detects the patched prologue.
if ! "$PY" "$ROOT/tools/hookscan.py" --pid "$HPID" --format json 2>/dev/null \
    | grep -q e911223344; then
  echo "FAIL   hookscan-patched-detection: python hookscan did not report mem_bytes e911223344" >> "$OUT"
  FAIL=$((FAIL+1))
fi

kill "$PID" "$SPID" "$HPID" 2>/dev/null
if [ "$FAIL" -eq 0 ]; then
  echo "done ($SKIP skipped)" >> "$OUT"
  echo "difftest: all cases match ($SKIP skipped)"
else
  echo "done ($FAIL failed, $SKIP skipped)" >> "$OUT"
  echo "difftest: $FAIL case(s) failed"
fi
exit "$FAIL"

