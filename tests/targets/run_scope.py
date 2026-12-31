#!/usr/bin/env python3
"""run_scope.py - measure what `lpm hook` detects, with self-modifying targets.

Builds the small targets in this directory into a scratch directory, runs
each one, scans it with `lpm hook <pid>`, and prints a table:

  case      what was run
  expected  the exit code `lpm hook` should return for the case: 1 when the
            case is a finding (a text-patch: bytes of a mapped .text differ
            from the file at its path), 0 when it is reported as a row but
            does not set the exit code (anon-exec and preload: clean processes
            have anonymous executable mappings too, and LD_PRELOAD inherited
            by every child of a shell is not a hook -- see the README)
  actual    the exit code `lpm hook` returned (0 clean, 1 findings, 2 could
            not scan / incomplete)
  detected/missed  "detected" when hookscan reported at least one row, else
            "missed"
  ok        "yes" when actual == expected
  note      the reported kind/module/symbol, or why the scan was incomplete

Every target changes only itself (its own address space or its own mapped
library file); nothing outside the process is touched.

Usage:
  python3 tests/targets/run_scope.py            # Python implementation
  python3 tests/targets/run_scope.py --cpp      # `lpm -C hook` (C++ port)
  python3 tests/targets/run_scope.py --keep     # keep the build dir
"""
from __future__ import annotations

import argparse
import json
import os
import select
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
LPM = os.environ.get("LPM", os.path.join(ROOT, "lpm"))

READY_TIMEOUT = 10.0          # seconds to wait for a target's ready line
SCAN_TIMEOUT = 120.0          # seconds to allow one `lpm hook` scan


class Target:
    """One measured case: a target command, an expectation, and a label."""

    def __init__(self, case, expect, argv, env=None, ready="ready",
                 note=""):
        self.case = case            # row label
        self.expect = expect        # expected `lpm hook` exit code
        self.argv = argv            # command to start the target
        self.env = env              # extra environment, or None
        self.ready = ready          # stdout line to wait for before scanning
        self.note = note            # free-form annotation for the table
        self.proc = None

    def start(self, timeout=READY_TIMEOUT):
        env = dict(os.environ)
        if self.env:
            env.update(self.env)
        try:
            self.proc = subprocess.Popen(
                self.argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                env=env, text=False)
        except OSError:
            # e.g. `node` is not installed: the row is reported as not run
            self.proc = None
            return False
        if self.ready is None:
            # A process that does not announce itself: give it a moment to
            # finish exec + dynamic linking before it is scanned.
            time.sleep(0.4)
            return self.proc.poll() is None
        return _wait_line(self.proc, self.ready, timeout)

    def stop(self):
        if self.proc is None:
            return
        if self.proc.poll() is None:
            self.proc.kill()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        for stream in (self.proc.stdout, self.proc.stderr):
            if stream is not None:
                stream.close()
        self.proc = None


def _wait_line(proc, needle, timeout):
    """Wait until `needle` appears on the process's stdout (or timeout)."""
    end = time.monotonic() + timeout
    buf = b""
    fd = proc.stdout.fileno()
    while time.monotonic() < end:
        r, _, _ = select.select([fd], [], [], max(0.0, end - time.monotonic()))
        if not r:
            break
        chunk = os.read(fd, 4096)
        if not chunk:
            break
        buf += chunk
        if needle.encode() in buf:
            return True
    return False


def run_hook(pid, cpp=False):
    """Run `lpm hook <pid> --json`; return (exit code, rows, stderr)."""
    cmd = [sys.executable, LPM, "hook", str(pid), "--json"]
    if cpp:
        # `-C` is a global flag of the lpm front-end (any position).
        cmd = [sys.executable, LPM, "-C", "hook", str(pid), "--json"]
    r = subprocess.run(cmd, capture_output=True, text=True,
                       timeout=SCAN_TIMEOUT)
    try:
        rows = json.loads(r.stdout) if r.stdout.strip() else []
    except json.JSONDecodeError:
        rows = []
    return r.returncode, rows, r.stderr.strip()


def build(d):
    """Compile the targets into directory `d`; return a dict of paths."""
    def run(argv):
        r = subprocess.run(argv, capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(
                f"build failed: {' '.join(argv)}\n{r.stderr.strip()}")
        return r

    def src(name):
        return os.path.join(HERE, name)

    def out(name):
        return os.path.join(d, name)

    shared = ["gcc", "-O2", "-fPIC", "-shared"]
    run(shared + ["-o", out("libgot.so"), src("got_lib.c")])
    run(["g++", "-O2", "-o", out("got_target"), src("got_target.cpp"),
         "-ldl"])
    run(["g++", "-O2", "-o", out("patch_text"), src("patch_text.cpp")])
    run(["g++", "-O2", "-o", out("anon_exec"), src("anon_exec.cpp")])
    run(["g++", "-O2", "-o", out("memfd_exec"), src("memfd_exec.cpp")])
    run(["g++", "-O2", "-o", out("mmap_anon_shared"),
         src("mmap_anon_shared.cpp")])
    run(shared + ["-o", out("libpreload.so"), src("preload_lib.c")])
    run(["g++", "-O2", "-o", out("preload_target"),
         src("preload_target.cpp"), "-ldl"])
    run(shared + ["-DVARIANT=1", "-o", out("libxor.so"), src("xor_lib.c")])
    run(shared + ["-DVARIANT=2", "-o", out("libxor_new.so"),
                  src("xor_lib.c")])
    run(["g++", "-O2", "-o", out("rpld_target"), src("rpld_target.cpp"),
         "-L" + d, "-lxor", "-Wl,-rpath,$ORIGIN", "-ldl"])
    run(["g++", "-O2", "-o", out("clean_target"), src("clean_target.cpp")])
    return {k: out(k) for k in (
        "libgot.so", "got_target", "patch_text", "anon_exec",
        "memfd_exec", "mmap_anon_shared",
        "libpreload.so", "preload_target", "libxor.so", "libxor_new.so",
        "rpld_target", "clean_target")}


def make_cases(b):
    """The five self-modifying cases plus clean baselines."""
    cases = []
    # Clean baselines: processes that modify nothing. They publish
    # PR_SET_PTRACER_ANY so the scan can read their memory under yama
    # ptrace_scope=1.
    clean = b["clean_target"]
    for i in range(3):
        cases.append(Target(f"clean: clean_target #{i + 1}", 0, [clean]))
    # Ordinary processes that did not opt into ptrace: the scanner is a
    # sibling, so /proc/<pid>/mem is denied under ptrace_scope=1. Their
    # anonymous executable mappings are still visible (they need no memory
    # read), which is how clean processes show anon-exec false positives.
    for name, argv in (("sleep", ["sleep", "300"]),
                       ("python3", [sys.executable, "-c",
                                    "import time; time.sleep(300)"]),
                       ("bash", ["bash", "-c", "sleep 300 & wait"]),
                       ("node", ["node", "-e",
                                 "setTimeout(() => {}, 300000)"])):
        cases.append(Target(f"clean: {name}", 0, argv, ready=None,
                            note="no PR_SET_PTRACER (ptrace_scope)"))

    cases.append(Target("(a) .text patch (inline, libc!getuid)", 1,
                        [b["patch_text"]]))
    cases.append(Target("(b) GOT entry overwrite (libgot.so!cell)", 0,
                        [b["got_target"], b["libgot.so"]]))
    cases.append(Target("(c) anonymous executable mapping (anon-exec)", 0,
                        [b["anon_exec"]]))
    cases.append(Target("(c2) memfd_create executable code (anon-exec)", 0,
                        [b["memfd_exec"]]))
    cases.append(Target("(c3) mmap MAP_SHARED|MAP_ANON exec (anon-exec)", 0,
                        [b["mmap_anon_shared"]]))
    cases.append(Target("(d) LD_PRELOAD override (getuid)", 0,
                        [b["preload_target"]],
                        env={"LD_PRELOAD": b["libpreload.so"]}))
    cases.append(Target("(e) on-disk library replaced (rename)", 1,
                        [b["rpld_target"], b["libxor_new.so"], "rename"],
                        ready="replaced"))
    cases.append(Target("(e) on-disk library replaced (in place)", 0,
                        [b["rpld_target"], b["libxor_new.so"], "inplace"],
                        ready="replaced"))
    return cases


def measure(cases, cpp=False):
    """Run every case and return a list of result dicts."""
    out = []
    for c in cases:
        res = {"case": c.case, "expected": c.expect, "actual": None,
               "rows": 0, "note": c.note, "error": ""}
        try:
            ok = c.start()
            if not ok or c.proc is None:
                res["error"] = "target did not become ready"
            else:
                rc, rows, err = run_hook(c.proc.pid, cpp=cpp)
                res["actual"] = rc
                res["rows"] = len(rows)
                if not res["note"]:
                    if rows:
                        res["note"] = " ".join(sorted({
                            f"{r['kind']}:{r['module']}"
                            f"!{r['symbol'] or '?'}"
                            for r in rows[:4]}))
                    elif err:
                        res["note"] = _first_reason(err)
        except Exception as e:  # keep the table going on a broken case
            res["error"] = f"{type(e).__name__}: {e}"
        finally:
            c.stop()
        out.append(res)
    return out


def _first_reason(stderr):
    """Shorten a scanner warning into a one-line note."""
    line = stderr.strip().splitlines()[0] if stderr.strip() else ""
    if "cannot read ELF" in line:
        deleted = " (deleted)" in line
        mf = "map_files" in line or "Operation not permitted" in line
        why = []
        if deleted:
            why.append("module is (deleted)")
        if mf:
            why.append("map_files EPERM")
        return "incomplete: cannot read ELF" + (
            " (" + ", ".join(why) + ")" if why else "")
    if "cannot open /proc/" in line:
        return "incomplete: cannot open /proc/<pid>/mem"
    if "got " in line and " bytes" in line:
        return "incomplete: short read of .text"
    return line[:80]


def render(results):
    """Print the case/expected/actual/detected table; return ok count."""
    cols = ("case", "expected", "actual", "detected/missed", "ok", "note")
    cells = []
    for res in results:
        actual = res["actual"]
        detected = "detected" if res["rows"] > 0 else "missed"
        ok = actual == res["expected"]
        cells.append({
            "case": res["case"],
            "expected": str(res["expected"]),
            "actual": "?" if actual is None else str(actual),
            "detected/missed": detected,
            "ok": "yes" if ok else "NO",
            "note": res["note"] or res["error"],
        })
    widths = {c: len(c) for c in cols}
    for row in cells:
        for c in cols:
            widths[c] = max(widths[c], len(row[c]))
    print("  ".join(c.ljust(widths[c]) for c in cols).rstrip())
    print("  ".join("-" * widths[c] for c in cols))
    for row in cells:
        print("  ".join(row[c].ljust(widths[c]) for c in cols).rstrip())
    return sum(1 for row in cells if row["ok"] == "yes")


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="run_scope.py",
        description="Measure what `lpm hook` detects (self-modifying targets)")
    ap.add_argument("--cpp", action="store_true",
                    help="run `lpm -C hook` (the C++ port) instead")
    ap.add_argument("--keep", action="store_true",
                    help="keep the scratch build directory")
    ap.add_argument("--build-dir", help="build into this directory")
    args = ap.parse_args(argv)

    d = args.build_dir or tempfile.mkdtemp(prefix="lpm_scope")
    os.makedirs(d, exist_ok=True)
    try:
        try:
            b = build(d)
        except RuntimeError as e:
            print(f"run_scope: {e}", file=sys.stderr)
            return 2
        results = measure(make_cases(b), cpp=args.cpp)
    finally:
        if args.build_dir is None and not args.keep:
            shutil.rmtree(d, ignore_errors=True)
    good = render(results)
    print(f"\n{good}/{len(results)} rows matched the expectation "
          f"({'C++ port' if args.cpp else 'Python implementation'})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
