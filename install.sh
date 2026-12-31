#!/usr/bin/env bash
# install.sh - one-command setup for the `lpm` toolkit.
#
#   ./install.sh            # build everything + put `lpm` on your PATH
#   ./install.sh --no-path  # build only (no symlink into ~/.local/bin)
#   ./install.sh --uninstall
#
# Safe to re-run: it only creates/refreshes build outputs and one symlink.
set -eu

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="${LPM_BIN_DIR:-$HOME/.local/bin}"
LINK="$BIN_DIR/lpm"
DO_PATH=1
DO_UNINSTALL=0
for a in "$@"; do
  case "$a" in
    --no-path) DO_PATH=0 ;;
    --uninstall) DO_UNINSTALL=1 ;;
    -h|--help) sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "install.sh: unknown option $a" >&2; exit 2 ;;
  esac
done

say() { printf '  %s\n' "$*"; }
die() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }

# True when $LINK is a symlink that resolves to this repo's lpm script.
link_is_ours() {
  [ -L "$LINK" ] || return 1
  [ "$(readlink -f "$LINK")" = "$(readlink -f "$ROOT/lpm")" ]
}

if [ "$DO_UNINSTALL" -eq 1 ]; then
  if link_is_ours; then
    rm -f "$LINK"; say "removed $LINK"
  elif [ -e "$LINK" ] || [ -L "$LINK" ]; then
    say "leaving $LINK alone (not a link to this repo)"
  fi
  say "done (build outputs kept; remove them with: make -C cpp clean)"
  exit 0
fi

echo "lpm install: root=$ROOT"

# 1) Python (reference implementation, stdlib only)
PY="$(command -v python3 || true)"
[ -n "$PY" ] || die "python3 not found in PATH"
"$PY" - <<'EOF'
import sys
if sys.version_info < (3, 11):
    sys.exit("python3 >= 3.11 required, found %s" % sys.version.split()[0])
EOF
say "python3: $($PY --version 2>&1)"

# 2) C++ port (optional at runtime, but built here so `lpm -C` always works)
LOG="${TMPDIR:-/tmp}/lpm-build.log"
if command -v g++ >/dev/null 2>&1; then
  if make -C "$ROOT/cpp" >/dev/null 2>"$LOG"; then
    say "cpp: built $ROOT/cpp/lowlevel-cpp"
  else
    say "cpp: build FAILED (see $LOG) -- 'lpm -C' will not work"
  fi
else
  say "cpp: g++ not found -- skipping C++ port ('lpm -C' will not work)"
fi

# 3) Helper targets used by the tests / hookscan demos
for pair in "allow:allow.cpp:-O2" "patched:patched.cpp:-O2 -fno-builtin"; do
  name="${pair%%:*}"; rest="${pair#*:}"; src="${rest%%:*}"; flags="${rest#*:}"
  if [ -f "$ROOT/scripts/$src" ] && [ ! -x "$ROOT/scripts/$name" ] && command -v g++ >/dev/null 2>&1; then
    g++ $flags -o "$ROOT/scripts/$name" "$ROOT/scripts/$src" 2>/dev/null \
      && say "helpers: built scripts/$name"
  fi
done

# 4) Make `lpm` runnable from anywhere
chmod +x "$ROOT/lpm"
if [ "$DO_PATH" -eq 1 ]; then
  mkdir -p "$BIN_DIR"
  if [ ! -e "$LINK" ] && [ ! -L "$LINK" ]; then
    ln -sfn "$ROOT/lpm" "$LINK"
    say "installed: $LINK -> $ROOT/lpm"
    case ":$PATH:" in
      *":$BIN_DIR:"*) ;;
      *) say "NOTE: add $BIN_DIR to your PATH:  export PATH=\"$BIN_DIR:\$PATH\"" ;;
    esac
  elif link_is_ours; then
    ln -sfn "$ROOT/lpm" "$LINK"
    say "installed: $LINK -> $ROOT/lpm"
  else
    say "leaving $LINK alone (exists and is not a link to this repo)"
  fi
fi

# 5) Self-check: the tool must actually work
if "$ROOT/lpm" --help >/dev/null 2>&1 && "$ROOT/lpm" ps >/dev/null 2>&1; then
  say "self-check: OK"
else
  die "self-check failed: run '$ROOT/lpm ps' to see what went wrong"
fi

echo "lpm install: done. Try:  lpm ps | lpm mod \$\$ | lpm api \$\$ libc.so.6 -s malloc"
