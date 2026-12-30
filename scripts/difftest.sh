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

# A second target that allows any process to read its /proc/<pid>/mem
# (PR_SET_PTRACER_ANY) so --scan-hex works under yama ptrace_scope=1.
ALLOW="$ROOT/scripts/allow"
[ -x "$ALLOW" ] || g++ -O2 -o "$ALLOW" "$ROOT/scripts/allow.cpp"
"$ALLOW" &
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

pair() {
  local label="$1"; local tool="$2"; shift 2
  local pyout cppout pyrc cpprc
  pyout=$("$PY" "$ROOT/tools/$tool.py" "$@" 2>/dev/null); pyrc=$?
  cppout=$("$B" "$tool" "$@" 2>/dev/null); cpprc=$?
  if [ "$pyout" = "$cppout" ] && [ "$pyrc" = "$cpprc" ]; then
    echo "MATCH  $label" >> "$OUT"
  else
    FAIL=$((FAIL+1))
    echo "DIFF   $label  (rc py=$pyrc cpp=$cpprc; py=$(printf %s "$pyout" | wc -c)B cpp=$(printf %s "$cppout" | wc -c)B)" >> "$OUT"
  fi
}

skip() {
  SKIP=$((SKIP+1))
  echo "SKIP   $1: $2" >> "$OUT"
}

pair "procscan-json"    procscan    --pid "$PID" --format json
pair "modscan-json"     modscan     --pid "$PID" --format json
pair "modscan-mappings" modscan     --pid "$PID" --mappings --format json
pair "memscan-json"     memscan     --pid "$PID" --format json
pair "importscan-json"  importscan  --pid "$PID" --module sleep --format json
pair "apiresolve-malloc" apiresolve --pid "$PID" --module libc.so.6 --symbol malloc
pair "apiresolve-list"  apiresolve  --pid "$PID" --module libc.so.6 --list --format json
pair "pescan-imports-json" pescan "$ROOT/ref/hello.exe" --imports --format json
pair "pescan-exports-json" pescan "$ROOT/ref/hello.exe" --exports --format json

# Error paths: nonexistent pid and bad hex must agree on exit code (2).
pair "hookscan-nopid"   hookscan --pid 2147000000 --format json
pair "memscan-nopid"    memscan  --pid 2147000000 --format json
pair "memscan-badhex"   memscan  --pid "$SPID" --scan-hex zz --format json

# --scan-hex parity against the ptracer-accessible target.
# 7f454c46 = ELF magic (hits in mapped libs); 554889e5 = common prologue
# (exercises the multi-chunk libc mapping, ~1500 hits with --limit 0).
pair "memscan-scanhex-json"     memscan --pid "$SPID" --scan-hex 7f454c46 --limit 30 --format json
pair "memscan-scanhex-limit0"   memscan --pid "$SPID" --scan-hex 7f454c46 --limit 0  --format json
pair "memscan-scanhex-maxsize"  memscan --pid "$SPID" --scan-hex 7f454c46 --limit 0  --max-size 65536 --format json
pair "memscan-scanhex-multichunk" memscan --pid "$SPID" --scan-hex 554889e5 --limit 0 --format json

# Deterministic chunk-boundary test: a 4-byte pattern taken 2 bytes before the
# first 256 KB boundary inside the libc r-x mapping (must be found via overlap).
PAT=$("$PY" "$ROOT/scripts/boundary_pattern.py" "$SPID" 2>/dev/null | sed -n 's/.*pattern=//p')
if [ -n "$PAT" ]; then
  pair "memscan-scanhex-boundary" memscan --pid "$SPID" --scan-hex "$PAT" --limit 0 --format json
else
  skip "memscan-scanhex-boundary" "no suitable large mapping / pattern (boundary_pattern.py failed)"
fi

# hookscan parity: clean target (no mismatches) + patched target (detects the
# inline hook on the patched function's prologue), one-module and all-modules.
pair "hookscan-clean-json"     hookscan --pid "$SPID"  --format json
pair "hookscan-patched-all"    hookscan --pid "$HPID"  --format json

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
  pair "hookscan-patched-one" hookscan --pid "$HPID" --module "$PATCH_MOD" --format json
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

