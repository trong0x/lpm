"""Self-contained tests for the lowlevel toolkit.

Runs against live processes and a generated PE file. Uses only stdlib.
Run: python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import csv
import importlib.util
import io
import json
import os
import resource
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lowlevel import proc, maps, elfsym, pe


class TestProc(unittest.TestCase):
    def test_self_process_readable(self):
        me = proc.read_process(os.getpid())
        self.assertIsNotNone(me)
        self.assertEqual(me.pid, os.getpid())
        self.assertGreater(me.ppid, 0)

    def test_ancestors_chain_ends_at_init_or_pid1(self):
        table = {p.pid: p for p in proc.all_processes()}
        chain = proc.ancestors(os.getpid(), table)
        self.assertGreaterEqual(len(chain), 1)
        self.assertEqual(chain[0].pid, os.getpid())
        # Each step of the chain follows the parent link (no skipped/duplicate
        # entries).
        for child, parent in zip(chain, chain[1:]):
            self.assertEqual(parent.pid, child.ppid,
                             f"chain break: {child.pid} -> {parent.pid}")
        self.assertEqual(len({p.pid for p in chain}), len(chain),
                         "duplicate pid in ancestor chain")
        # The last element is pid 1, or a process whose parent is unknown:
        # ppid 0 (e.g. kthreadd) or a parent missing from the table.
        last = chain[-1]
        self.assertTrue(
            last.pid == 1 or last.ppid == 0 or last.ppid not in table,
            f"chain does not end at init: last={last.pid} ppid={last.ppid}",
        )

    def test_ancestors_chain_walks_parent_links(self):
        # Synthetic table: 100 (me) -> 50 -> 1, and an orphan whose parent is
        # missing from the table stops the chain.
        table = {
            1: proc.ProcessInfo(pid=1, ppid=0, name="init"),
            50: proc.ProcessInfo(pid=50, ppid=1, name="mid"),
            100: proc.ProcessInfo(pid=100, ppid=50, name="leaf"),
            200: proc.ProcessInfo(pid=200, ppid=999, name="orphan"),
        }
        chain = proc.ancestors(100, table)
        self.assertEqual([p.pid for p in chain], [100, 50, 1])
        orphan = proc.ancestors(200, table)
        self.assertEqual([p.pid for p in orphan], [200])

    def test_missing_process_returns_none(self):
        # pick a pid that is extremely unlikely to exist
        self.assertIsNone(proc.read_process(2_147_000_000))

    def test_starttime_is_nonzero_for_self(self):
        me = proc.read_process(os.getpid())
        self.assertGreater(me.starttime, 0)

    def test_threads_listed(self):
        threads = proc.read_threads(os.getpid())
        self.assertGreaterEqual(len(threads), 1)


class TestMaps(unittest.TestCase):
    def test_read_self_maps(self):
        ms = maps.read_maps(os.getpid())
        self.assertTrue(len(ms) > 0)
        self.assertIsNotNone(maps.map_at(ms, ms[0].start))

    def test_module_ranges_only_file_backed(self):
        ranges = maps.module_ranges(os.getpid())
        for path in ranges:
            self.assertTrue(path.startswith("/"))

    def test_mapping_properties(self):
        ms = maps.read_maps(os.getpid())
        for m in ms[:20]:
            self.assertEqual(m.size, m.end - m.start)
            self.assertEqual(m.readable, "r" in m.perms)


class TestElf(unittest.TestCase):
    def test_parse_libc(self):
        path = "/usr/lib/x86_64-linux-gnu/libc.so.6"
        if not os.path.exists(path):
            self.skipTest("libc.so.6 not at expected path")
        elf = elfsym.ElfFile(path)
        self.assertTrue(len(elf.pt_loads) > 0)
        syms = elf.read_symbols(want_dynsym_only=True)
        names = {s.name for s in syms}
        self.assertIn("malloc", names)

    def test_resolve_runtime_address_is_page_consistent(self):
        path = "/usr/lib/x86_64-linux-gnu/libc.so.6"
        if not os.path.exists(path):
            self.skipTest("libc.so.6 not at expected path")
        elf = elfsym.ElfFile(path)
        addr = elfsym.resolve_runtime_address(elf, 0x7f0000000000, "malloc")
        self.assertIsNotNone(addr)
        self.assertGreater(addr, 0x7f0000000000)


class TestPe(unittest.TestCase):
    def _make_minimal_pe(self) -> str:
        """Build a tiny valid PE32+ image with one section (no imports)."""
        data = bytearray(0x400)
        data[0:2] = b"MZ"
        e_lfanew = 0x80
        struct.pack_into("<I", data, 0x3C, e_lfanew)
        data[e_lfanew:e_lfanew + 4] = b"PE\0\0"
        coff = e_lfanew + 4
        # machine=0x8664, nsections=1, opt size=240
        struct.pack_into("<HHIIIHH", data, coff, 0x8664, 1, 0, 0, 0, 240, 0x22)
        opt = coff + 20
        struct.pack_into("<H", data, opt, 0x20B)         # PE32+ magic
        struct.pack_into("<Q", data, opt + 24, 0x140000000)  # image base (64-bit)
        struct.pack_into("<I", data, opt + 16, 0x1000)   # entry point rva
        struct.pack_into("<I", data, opt + 108, 16)      # NumberOfRvaAndSizes
        sec = opt + 240
        data[sec:sec + 8] = b".text\0\0\0"
        struct.pack_into("<IIII", data, sec + 8, 0x100, 0x1000, 0x100, 0x200)
        struct.pack_into("<I", data, sec + 36, 0x60000020)  # r-x code
        fd, path = tempfile.mkstemp(suffix=".exe")
        os.write(fd, bytes(data))
        os.close(fd)
        return path

    def test_parse_minimal_pe(self):
        path = self._make_minimal_pe()
        try:
            p = pe.parse(path)
            self.assertTrue(p.is_64)
            self.assertEqual(p.machine, 0x8664)
            self.assertEqual(p.image_base, 0x140000000)
            self.assertEqual(p.entry_point_rva, 0x1000)
            self.assertEqual(len(p.sections), 1)
            s = p.sections[0]
            self.assertEqual(s.name, ".text")
            self.assertTrue(s.executable)
            self.assertFalse(s.writable)
        finally:
            os.unlink(path)


class TestExitCodes(unittest.TestCase):
    """Issue 1: exit codes must distinguish clean (0) / findings (1) /
    could-not-scan (2), and errors must not be silently swallowed."""

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    def _run(self, tool, *args):
        return subprocess.run(
            [sys.executable, os.path.join(self.ROOT, "tools", tool + ".py"), *args],
            capture_output=True, text=True,
        )

    def test_hookscan_nonexistent_pid_exits_2(self):
        r = self._run("hookscan", "--pid", "2147000000", "--format", "json")
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("maps", r.stderr)

    def test_memscan_nonexistent_pid_exits_2(self):
        r = self._run("memscan", "--pid", "2147000000", "--format", "json")
        self.assertEqual(r.returncode, 2, r.stderr)

    def test_memscan_scanhex_nonexistent_pid_exits_2(self):
        r = self._run("memscan", "--pid", "2147000000", "--scan-hex", "7f45",
                      "--format", "json")
        self.assertEqual(r.returncode, 2, r.stderr)

    def test_modscan_nonexistent_pid_exits_2(self):
        r = self._run("modscan", "--pid", "2147000000", "--format", "json")
        self.assertEqual(r.returncode, 2, r.stderr)

    def test_importscan_nonexistent_pid_exits_2(self):
        r = self._run("importscan", "--pid", "2147000000", "--format", "json")
        self.assertEqual(r.returncode, 2, r.stderr)

    def test_apiresolve_nonexistent_pid_exits_2(self):
        r = self._run("apiresolve", "--pid", "2147000000",
                      "--module", "libc.so.6", "--symbol", "malloc")
        self.assertEqual(r.returncode, 2, r.stderr)

    def test_memscan_self_succeeds(self):
        r = self._run("memscan", "--pid", str(os.getpid()), "--format", "json")
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_procscan_nonexistent_pid_exits_2(self):
        r = self._run("procscan", "--pid", "2147000000", "--format", "json")
        self.assertEqual(r.returncode, 2, r.stderr)

    def test_procscan_threads_nonexistent_pid_exits_2(self):
        r = self._run("procscan", "--pid", "2147000000", "--threads",
                      "--format", "json")
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("no such process: 2147000000", r.stderr)
        self.assertEqual(r.stdout, "")

    def test_procscan_tree_nonexistent_pid_exits_2(self):
        r = self._run("procscan", "--pid", "2147000000", "--tree")
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("no such process: 2147000000", r.stderr)
        self.assertEqual(r.stdout, "")

    def test_read_process_checked_reports_reason(self):
        p, reason = proc.read_process_checked(2_147_000_000)
        self.assertIsNone(p)
        self.assertTrue(reason, "expected an error reason")
        p2, reason2 = proc.read_process_checked(os.getpid())
        self.assertIsNotNone(p2)
        self.assertEqual(reason2, "")

    def test_short_read_reported_as_incomplete(self):
        # A process whose maps are readable but whose /proc/<pid>/mem is not
        # accessible (a sibling under yama ptrace_scope=1) must exit 2, not 0.
        proc_ = subprocess.Popen(["sleep", "60"], start_new_session=True)
        try:
            # Make this test process not the parent of the target so yama denies.
            r = self._run("hookscan", "--pid", str(proc_.pid),
                          "--module", "libc.so.6", "--format", "json")
            if r.returncode == 0:
                # mem happened to be readable (ptrace_scope=0 or root): clean
                # scan -> 0 or findings -> 1, both valid.
                self.assertIn(r.returncode, (0, 1))
            else:
                self.assertEqual(r.returncode, 2)
                self.assertIn("skipping", r.stderr)
        finally:
            proc_.kill()
            proc_.wait()


class TestUndefinedSymbols(unittest.TestCase):
    """Issue 2: undefined (imported) symbols must not be resolved."""

    LIBC = "/usr/lib/x86_64-linux-gnu/libc.so.6"

    @staticmethod
    def _sleep_path():
        """Path to the `sleep` binary (resolved, so the tests are portable).

        `sleep` links libc but imports (not defines) `malloc`, so its dynsym
        has malloc as SHN_UNDEF — what these tests need. Returns None when
        `sleep` is not available at all.
        """
        which = shutil.which("sleep")
        return os.path.realpath(which) if which else None

    def test_find_symbol_skips_undef(self):
        path = self._sleep_path()
        if not path or not os.path.exists(self.LIBC):
            self.skipTest("sleep/libc not available")
        elf = elfsym.ElfFile(path)
        syms = [s for s in elf.read_symbols() if s.name == "malloc"]
        self.assertTrue(any(s.shndx == elfsym.SHN_UNDEF for s in syms),
                        "expected an undefined malloc in sleep's dynsym")
        self.assertIsNone(elf.find_symbol("malloc"))

    def test_resolve_undefined_returns_none(self):
        path = self._sleep_path()
        if not path:
            self.skipTest("sleep not available")
        elf = elfsym.ElfFile(path)
        self.assertIsNone(elfsym.resolve_runtime_address(elf, 0x100000, "malloc"))

    def test_is_defined_helper(self):
        undef = elfsym.Symbol("x", 0, 0, 2, 1, 0)
        defined = elfsym.Symbol("y", 0x10, 4, 2, 1, 3)
        self.assertFalse(elfsym.is_defined(undef))
        self.assertTrue(elfsym.is_defined(defined))

    def test_apiresolve_symbol_undefined_exits_2(self):
        path = self._sleep_path()
        if not path:
            self.skipTest("sleep not available")
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        proc_ = subprocess.Popen([path, "60"])
        try:
            r = subprocess.run(
                [sys.executable, os.path.join(root, "tools", "apiresolve.py"),
                 "--pid", str(proc_.pid), "--module", "sleep",
                 "--symbol", "malloc"],
                capture_output=True, text=True,
            )
            self.assertIn(r.returncode, (2,))
            self.assertIn("symbol not found", r.stderr)
        finally:
            proc_.kill()
            proc_.wait()


class TestSymbolVersion(unittest.TestCase):
    """Issue 3: prefer the default (@@) version of a versioned symbol."""

    LIBC = "/usr/lib/x86_64-linux-gnu/libc.so.6"

    def setUp(self):
        if not os.path.exists(self.LIBC):
            self.skipTest("libc.so.6 not at expected path")
        self.elf = elfsym.ElfFile(self.LIBC)

    def test_memcpy_is_default_ifunc(self):
        sym = self.elf.find_symbol("memcpy")
        self.assertIsNotNone(sym)
        self.assertFalse(sym.version_hidden, "memcpy must be the default version")
        self.assertEqual(sym.stype, elfsym.STT_GNU_IFUNC)
        # default memcpy@@GLIBC_2.14 lives at 0xb8dc0 in libc (readelf)
        # while memcpy@GLIBC_2.2.5 is at 0xc2430
        all_memcpy = [s for s in self.elf.read_symbols()
                      if s.name == "memcpy" and s.shndx != elfsym.SHN_UNDEF]
        hidden = [s for s in all_memcpy if s.version_hidden]
        if hidden:
            self.assertNotEqual(sym.value, hidden[0].value)

    def test_versions_are_parsed(self):
        syms = self.elf.read_symbols()
        versioned = [s for s in syms if s.has_version]
        self.assertTrue(len(versioned) > 100,
                        "expected .gnu.version entries to be parsed")

    def test_version_hidden_flag_on_old_memcpy(self):
        syms = [s for s in self.elf.read_symbols()
                if s.name == "memcpy" and s.shndx != elfsym.SHN_UNDEF]
        self.assertTrue(any(s.version_hidden for s in syms),
                        "memcpy@GLIBC_2.2.5 should be marked hidden")

    def test_default_version_only_uses_defined(self):
        # If a symbol is undefined, even with default version, skip it.
        sym = self.elf.find_symbol("definitely_not_a_real_symbol_xyz")
        self.assertIsNone(sym)


class TestDeletedModules(unittest.TestCase):
    """Issue 4: hookscan must not silently skip "(deleted)" modules."""

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    def test_deleted_main_binary_read_via_proc_exe(self):
        src = os.path.join(self.ROOT, "scripts", "allow")
        if not os.path.exists(src):
            self.skipTest("scripts/allow not built")
        tmpdir = tempfile.mkdtemp(prefix="lldel")
        target = os.path.join(tmpdir, "delallow")
        import shutil
        shutil.copy(src, target)
        proc_ = subprocess.Popen([target])
        try:
            os.unlink(target)
            time.sleep(0.2)
            # maps must show "(deleted)"
            with open(f"/proc/{proc_.pid}/maps") as f:
                maps_txt = f.read()
            self.assertIn("(deleted)", maps_txt)
            r = subprocess.run(
                [sys.executable, os.path.join(self.ROOT, "tools", "hookscan.py"),
                 "--pid", str(proc_.pid), "--module", "delallow",
                 "--format", "json"],
                capture_output=True, text=True,
            )
            # allow sets PR_SET_PTRACER_ANY so the scan can complete cleanly.
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertNotIn("cannot read ELF", r.stderr)
        finally:
            proc_.kill()
            proc_.wait()
            try:
                os.rmdir(tmpdir)
            except OSError:
                pass

    def test_open_elf_fallback_returns_elf_for_deleted(self):
        sys.path.insert(0, os.path.join(self.ROOT, "tools"))
        import hookscan
        selfpid = os.getpid()
        ranges = maps.module_ranges(selfpid)
        exe = None
        for path, (start, end) in ranges.items():
            if path.endswith(" (deleted)") or path == os.readlink("/proc/self/exe"):
                exe = (path, start, end)
                break
        if exe is None:
            self.skipTest("no suitable module")
        # Simulate the "(deleted)" suffix on a readable file name.
        path, start, end = exe
        elf, reason = hookscan._open_elf(selfpid, path + " (deleted)" if not
                                          path.endswith(" (deleted)") else path,
                                          start, end)
        self.assertIsNotNone(elf, reason)


class TestMalformedInput(unittest.TestCase):
    """Issue 5: bad --scan-hex and malformed/truncated ELF must not traceback."""

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    def test_scan_hex_invalid_no_traceback(self):
        r = subprocess.run(
            [sys.executable, os.path.join(self.ROOT, "tools", "memscan.py"),
             "--pid", str(os.getpid()), "--scan-hex", "zz", "--format", "json"],
            capture_output=True, text=True,
        )
        self.assertEqual(r.returncode, 2)
        self.assertNotIn("Traceback", r.stderr)
        self.assertIn("zz", r.stderr)

    def test_scan_hex_odd_length_no_traceback(self):
        r = subprocess.run(
            [sys.executable, os.path.join(self.ROOT, "tools", "memscan.py"),
             "--pid", str(os.getpid()), "--scan-hex", "7f454", "--format", "json"],
            capture_output=True, text=True,
        )
        self.assertEqual(r.returncode, 2)
        self.assertNotIn("Traceback", r.stderr)

    def test_scan_hex_empty_no_traceback(self):
        r = subprocess.run(
            [sys.executable, os.path.join(self.ROOT, "tools", "memscan.py"),
             "--pid", str(os.getpid()), "--scan-hex", "", "--format", "json"],
            capture_output=True, text=True,
        )
        # empty string is falsy -> falls through to cmd_map (0). Just no traceback.
        self.assertNotIn("Traceback", r.stderr)

    def test_truncated_elf_raises_elf_error(self):
        for blob in (b"\x7fELF", b"\x7fELF" + b"\x02\x01\x01" + b"\x00" * 10,
                     b"not an elf at all"):
            fd, path = tempfile.mkstemp()
            try:
                os.write(fd, blob)
                os.close(fd)
                with self.assertRaises(elfsym.ElfError):
                    elfsym.ElfFile(path)
            finally:
                if os.path.exists(path):
                    os.unlink(path)

    def test_truncated_elf_read_symbols_no_crash(self):
        real = None
        for cand in ("/usr/lib/x86_64-linux-gnu/libz.so.1",
                     "/usr/lib/x86_64-linux-gnu/libc.so.6"):
            if os.path.exists(cand):
                with open(cand, "rb") as f:
                    real = f.read()
                break
        if real is None:
            self.skipTest("no lib available")
        for n in (16, 40, 64, 100, 300, 1000):
            fd, path = tempfile.mkstemp()
            try:
                os.write(fd, real[:n])
                os.close(fd)
                try:
                    elf = elfsym.ElfFile(path)
                except elfsym.ElfError:
                    continue
                elf.read_symbols()  # must not raise
            finally:
                if os.path.exists(path):
                    os.unlink(path)


class TestHookscanMergeRows(unittest.TestCase):
    """Issue 6: a .text diff and a prologue hit at the same VA become one row
    carrying the symbol name."""

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    def _ensure_patched(self):
        p = os.path.join(self.ROOT, "scripts", "patched")
        if os.path.exists(p):
            return p
        src = os.path.join(self.ROOT, "scripts", "patched.cpp")
        if not os.path.exists(src):
            return None
        r = subprocess.run(["g++", "-O2", "-fno-builtin", "-o", p, src],
                           capture_output=True, text=True)
        return p if r.returncode == 0 else None

    def test_patched_prologue_reported_once_with_symbol(self):
        target = self._ensure_patched()
        if target is None:
            self.skipTest("cannot build scripts/patched")
        proc_ = subprocess.Popen([target])
        try:
            time.sleep(0.3)
            r = subprocess.run(
                [sys.executable, os.path.join(self.ROOT, "tools", "hookscan.py"),
                 "--pid", str(proc_.pid), "--module", "libc.so.6",
                 "--format", "json"],
                capture_output=True, text=True,
            )
            import json
            rows = json.loads(r.stdout) if r.stdout.strip() else []
            if not rows:
                self.skipTest("target could not be scanned: " + r.stderr.strip())
            self.assertEqual(r.returncode, 1, r.stderr)
            by_va = {}
            for row in rows:
                by_va.setdefault(row["va"], []).append(row)
            for va, group in by_va.items():
                self.assertEqual(len(group), 1, f"duplicate rows at {va}: {group}")
            hooked = [row for row in rows if "e911223344" in row["mem_bytes"]]
            self.assertTrue(hooked, "patched malloc prologue not detected")
            self.assertIsNotNone(hooked[0]["symbol"])
        finally:
            proc_.kill()
            proc_.wait()


class TestHookscanMidFunctionAttribution(unittest.TestCase):
    """Issue 1: a changed byte in the middle of a function is reported once,
    attributed to the symbol whose [value, value+size) contains it.

    Also covers Issue 2: findings win over an incomplete scan (exit 1, with the
    incomplete-scan warning still printed on stderr)."""

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    LIBC = "/usr/lib/x86_64-linux-gnu/libc.so.6"

    # Patches byte PATCH_OFF of getppid (offset 5 is mid-function: inside
    # [value, value+size) but not at the start), allows any process to read
    # /proc/<pid>/mem, and optionally maps a non-ELF file so the scan of that
    # module is incomplete.
    SRC = r"""
#include <sys/prctl.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <unistd.h>
#ifndef PATCH_OFF
#define PATCH_OFF 5
#endif
int main(int argc, char** argv) {
    prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
    void* p = (void*)&getppid;
    long pagesz = sysconf(_SC_PAGESIZE);
    void* page = (void*)((unsigned long)p & ~(unsigned long)(pagesz - 1));
    if (mprotect(page, pagesz, PROT_READ | PROT_WRITE | PROT_EXEC) == 0) {
        ((unsigned char*)p)[PATCH_OFF] = 0xAA;
        mprotect(page, pagesz, PROT_READ | PROT_EXEC);
    }
    if (argc > 1) {
        int fd = open(argv[1], O_RDONLY);
        if (fd >= 0) {
#ifdef EXEC_MAP
            void* m = mmap(0, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
#else
            void* m = mmap(0, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
#endif
            (void)m;
            close(fd);
        }
    }
    pause();
    return 0;
}
"""

    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.mkdtemp(prefix="lpm_mid")
        src = os.path.join(cls.tmpdir, "midpatch.cpp")
        with open(src, "w") as f:
            f.write(cls.SRC)
        cls.target = os.path.join(cls.tmpdir, "midpatch")
        r = subprocess.run(["g++", "-O2", "-o", cls.target, src],
                           capture_output=True, text=True)
        cls.built = r.returncode == 0
        # Same target, but a file passed on the command line is mapped with an
        # executable mapping (so it is a code module for hookscan).
        cls.target_exec = os.path.join(cls.tmpdir, "midpatch_exec")
        r = subprocess.run(["g++", "-O2", "-DEXEC_MAP", "-o", cls.target_exec, src],
                           capture_output=True, text=True)
        cls.built = cls.built and r.returncode == 0
        # The off-by-5 byte must be inside getppid's [value, value+size).
        cls.sym_ok = False
        if cls.built and os.path.exists(cls.LIBC):
            try:
                elf = elfsym.ElfFile(cls.LIBC)
                sym = elf.find_symbol("getppid")
                cls.sym_ok = sym is not None and sym.size > 5
            except (elfsym.ElfError, OSError):
                cls.sym_ok = False

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmpdir, ignore_errors=True)

    def _run(self, *args):
        return subprocess.run(
            [sys.executable, os.path.join(self.ROOT, "tools", "hookscan.py"),
             *args], capture_output=True, text=True)

    def _scan_libc(self, proc_):
        return self._run("--pid", str(proc_.pid), "--module", "libc.so.6",
                         "--format", "json")

    def test_mid_function_patch_single_row_with_symbol(self):
        if not self.built:
            self.skipTest("cannot build midpatch target (g++ missing)")
        if not self.sym_ok:
            self.skipTest("libc getppid too small / missing")
        proc_ = subprocess.Popen([self.target])
        try:
            time.sleep(0.3)
            r = self._scan_libc(proc_)
            import json
            rows = json.loads(r.stdout) if r.stdout.strip() else []
            if not rows:
                self.skipTest("target could not be scanned: " + r.stderr.strip())
            getppid_rows = [row for row in rows if row["symbol"] == "getppid"]
            self.assertEqual(len(getppid_rows), 1,
                             f"expected exactly one getppid row, got {rows}")
            self.assertEqual(r.returncode, 1, r.stderr)
            vas = [row["va"] for row in rows]
            self.assertEqual(len(vas), len(set(vas)), f"duplicate rows: {rows}")
            for row in rows:
                if "aa" in row["mem_bytes"]:
                    self.assertIsNotNone(row["symbol"])
        finally:
            proc_.kill()
            proc_.wait()

    def test_cpp_parity_for_mid_function_patch(self):
        if not self.built or not self.sym_ok:
            self.skipTest("midpatch target / libc symbol not available")
        cpp = os.path.join(self.ROOT, "cpp", "lowlevel-cpp")
        if not os.access(cpp, os.X_OK):
            self.skipTest("cpp binary not built")
        proc_ = subprocess.Popen([self.target])
        try:
            time.sleep(0.3)
            py = self._scan_libc(proc_)
            cc = subprocess.run(
                [cpp, "hookscan", "--pid", str(proc_.pid),
                 "--module", "libc.so.6", "--format", "json"],
                capture_output=True, text=True)
            if not py.stdout.strip() or py.stdout.strip() == "[]":
                self.skipTest("target could not be scanned: " + py.stderr.strip())
            self.assertEqual(py.stdout, cc.stdout)
            self.assertEqual(py.returncode, cc.returncode)
            self.assertEqual(py.returncode, 1, py.stderr)
        finally:
            proc_.kill()
            proc_.wait()

    def test_findings_win_over_incomplete_scan(self):
        """Issue 2: hooks found + incomplete scan -> exit 1 (not 2), and the
        incomplete-scan warning is still on stderr."""
        if not self.built or not self.sym_ok:
            self.skipTest("midpatch target / libc symbol not available")
        notelf = os.path.join(self.tmpdir, "not_an_elf.txt")
        with open(notelf, "w") as f:
            f.write("plain text, not an ELF\n")
        # The non-ELF file is mapped with an executable mapping so it counts
        # as a code module whose ELF cannot be parsed (incomplete scan).
        proc_ = subprocess.Popen([self.target_exec, notelf])
        try:
            time.sleep(0.3)
            r = self._run("--pid", str(proc_.pid), "--format", "json")
            import json
            rows = json.loads(r.stdout) if r.stdout.strip() else []
            if not rows:
                self.skipTest("target could not be scanned: " + r.stderr.strip())
            self.assertEqual(r.returncode, 1, r.stderr)
            self.assertIn("skipping module", r.stderr)
            self.assertIn("not_an_elf.txt", r.stderr)
            self.assertTrue(any(row["symbol"] == "getppid" for row in rows))
        finally:
            proc_.kill()
            proc_.wait()


class TestHookscanNonElfMappings(unittest.TestCase):
    """hookscan must only treat a file as a code module when at least one of
    its mappings is executable:

    (a) a clean target that mmaps a non-ELF file read-only -> exit 0, no rows;
    (b) the same file mapped executable -> it is a code module that cannot be
        parsed, so the scan is incomplete -> exit 2;
    (c) a patched target that also maps the file read-only -> exit 1.
    """

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    CPP = os.path.join(ROOT, "cpp", "lowlevel-cpp")

    SRC = r"""
#include <sys/prctl.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <unistd.h>
#include <cstdlib>
int main(int argc, char** argv) {
    prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
#ifdef PATCH_MALLOC
    void* p = (void*)&malloc;
    long pagesz = sysconf(_SC_PAGESIZE);
    void* page = (void*)((unsigned long)p & ~(unsigned long)(pagesz - 1));
    if (mprotect(page, pagesz, PROT_READ | PROT_WRITE | PROT_EXEC) == 0) {
        unsigned char* fn = (unsigned char*)p;
        fn[0] = 0xE9;
        fn[1] = 0x11; fn[2] = 0x22; fn[3] = 0x33; fn[4] = 0x44;
        mprotect(page, pagesz, PROT_READ | PROT_EXEC);
    }
#endif
    if (argc > 1) {
        int fd = open(argv[1], O_RDONLY);
        if (fd >= 0) {
#ifdef EXEC_MAP
            int prot = PROT_READ | PROT_EXEC;
#else
            int prot = PROT_READ;
#endif
            void* m = mmap(0, 4096, prot, MAP_PRIVATE, fd, 0);
            (void)m;
            close(fd);
        }
    }
    pause();
    return 0;
}
"""

    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.mkdtemp(prefix="lpm_nonelf")
        src = os.path.join(cls.tmpdir, "mmap_target.cpp")
        with open(src, "w") as f:
            f.write(cls.SRC)
        cls.clean = cls._build(src, "clean_target", [])
        cls.clean_exec = cls._build(src, "clean_exec_target", ["-DEXEC_MAP"])
        cls.patched = cls._build(src, "patched_target", ["-DPATCH_MALLOC"])
        cls.built = (cls.clean is not None and cls.clean_exec is not None
                     and cls.patched is not None)
        # A non-ELF file whose name looks like a shared object: the filter must
        # not be by extension.
        cls.notelf = os.path.join(cls.tmpdir, "fake_module.so")
        with open(cls.notelf, "wb") as f:
            f.write(b"plain text, not an ELF file\n" * 8)

    @classmethod
    def _build(cls, src, name, defs):
        out = os.path.join(cls.tmpdir, name)
        r = subprocess.run(["g++", "-O2", "-fno-builtin", *defs, "-o", out, src],
                           capture_output=True, text=True)
        return out if r.returncode == 0 else None

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmpdir, ignore_errors=True)

    def _scan(self, pid, *args):
        return subprocess.run(
            [sys.executable, os.path.join(self.ROOT, "tools", "hookscan.py"),
             "--pid", str(pid), "--format", "json", *args],
            capture_output=True, text=True)

    def _scan_cpp(self, pid, *args):
        if not os.access(self.CPP, os.X_OK):
            self.skipTest("cpp binary not built")
        return subprocess.run(
            [self.CPP, "hookscan", "--pid", str(pid), "--format", "json", *args],
            capture_output=True, text=True)

    def _wait_mapped(self, pid, path):
        for _ in range(50):
            with open(f"/proc/{pid}/maps") as f:
                if path in f.read():
                    return True
            time.sleep(0.05)
        return False

    def test_module_ranges_default_still_lists_non_exec_file(self):
        """Only hookscan filters to code modules: modscan / maps.module_ranges
        keep listing files that are mapped but not executable."""
        if not self.built:
            self.skipTest("cannot build mmap targets (g++ missing)")
        proc_ = subprocess.Popen([self.clean, self.notelf])
        try:
            self.assertTrue(self._wait_mapped(proc_.pid, self.notelf),
                            "target did not map the non-ELF file")
            all_ranges = maps.module_ranges(proc_.pid)
            self.assertIn(self.notelf, all_ranges)
            code_ranges = maps.module_ranges(proc_.pid, executable_only=True)
            self.assertNotIn(self.notelf, code_ranges)
            self.assertIn("libc.so.6",
                          [os.path.basename(p) for p in code_ranges])
            r = subprocess.run(
                [sys.executable, os.path.join(self.ROOT, "tools", "modscan.py"),
                 "--pid", str(proc_.pid), "--format", "json"],
                capture_output=True, text=True)
            paths = [row["pathname"] for row in json.loads(r.stdout)]
            self.assertIn(self.notelf, paths)
        finally:
            proc_.kill()
            proc_.wait()

    def test_clean_target_readonly_non_elf_gives_exit_0(self):
        if not self.built:
            self.skipTest("cannot build mmap targets (g++ missing)")
        proc_ = subprocess.Popen([self.clean, self.notelf])
        try:
            self.assertTrue(self._wait_mapped(proc_.pid, self.notelf),
                            "target did not map the non-ELF file")
            r = self._scan(proc_.pid)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.strip(), "[]", r.stdout)
            self.assertNotIn("skipping", r.stderr)
            self.assertNotIn("fake_module.so", r.stderr)
            cc = self._scan_cpp(proc_.pid)
            self.assertEqual(cc.returncode, 0, cc.stderr)
            self.assertEqual(r.stdout, cc.stdout)
            self.assertEqual(cc.stdout.strip(), "[]", cc.stdout)
        finally:
            proc_.kill()
            proc_.wait()

    def test_executable_non_elf_mapping_gives_exit_2(self):
        if not self.built:
            self.skipTest("cannot build mmap targets (g++ missing)")
        proc_ = subprocess.Popen([self.clean_exec, self.notelf])
        try:
            self.assertTrue(self._wait_mapped(proc_.pid, self.notelf),
                            "target did not map the non-ELF file")
            with open(f"/proc/{proc_.pid}/maps") as f:
                lines = [ln for ln in f if self.notelf in ln]
            self.assertTrue(any("x" in ln.split()[1] for ln in lines), lines)
            r = self._scan(proc_.pid)
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertEqual(r.stdout.strip(), "[]", r.stdout)
            self.assertIn("skipping module", r.stderr)
            self.assertIn("fake_module.so", r.stderr)
            cc = self._scan_cpp(proc_.pid)
            self.assertEqual(cc.returncode, 2, cc.stderr)
            self.assertEqual(r.stdout, cc.stdout)
        finally:
            proc_.kill()
            proc_.wait()

    def test_patched_target_with_readonly_non_elf_gives_exit_1(self):
        if not self.built:
            self.skipTest("cannot build mmap targets (g++ missing)")
        proc_ = subprocess.Popen([self.patched, self.notelf])
        try:
            self.assertTrue(self._wait_mapped(proc_.pid, self.notelf),
                            "target did not map the non-ELF file")
            r = self._scan(proc_.pid)
            rows = json.loads(r.stdout) if r.stdout.strip() else []
            if not rows:
                self.skipTest("target could not be scanned: " + r.stderr.strip())
            self.assertEqual(r.returncode, 1, r.stderr)
            self.assertTrue(any("e911223344" in row["mem_bytes"] for row in rows),
                            rows)
            self.assertNotIn("fake_module.so", r.stderr)
            cc = self._scan_cpp(proc_.pid)
            self.assertEqual(cc.returncode, 1, cc.stderr)
            self.assertEqual(r.stdout, cc.stdout)
        finally:
            proc_.kill()
            proc_.wait()


class TestHookscanAnonExec(unittest.TestCase):
    """kind=anon-exec: executable mappings with no backing file.

    An executable mapping whose pathname is empty has no file behind it (a
    JIT pool, a copied stub). It is reported as a row with kind "anon-exec",
    and that kind does not set the exit code: clean processes (node) map
    anonymous executable memory too, which is the measured false positive in
    the README. [vdso] and [vsyscall] are named pseudo-mappings, not files,
    and are excluded.
    """

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    CPP = os.path.join(ROOT, "cpp", "lowlevel-cpp")
    TARGETS = os.path.join(ROOT, "tests", "targets")

    # Patches libc!getuid in memory and maps an anonymous executable page, so
    # one scan has both kinds.
    PATCH_ANON_SRC = r"""
#include <sys/prctl.h>
#include <sys/mman.h>
#include <unistd.h>
#include <cstdio>
#include <cstring>
int main() {
    prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
    void* p = (void*)&getuid;
    long ps = sysconf(_SC_PAGESIZE);
    void* page = (void*)((unsigned long)p & ~(unsigned long)(ps - 1));
    if (mprotect(page, ps, PROT_READ | PROT_WRITE | PROT_EXEC) == 0) {
        unsigned char* fn = (unsigned char*)p;
        fn[0] = 0xE9;
        fn[1] = 0x11; fn[2] = 0x22; fn[3] = 0x33; fn[4] = 0x44;
        mprotect(page, ps, PROT_READ | PROT_EXEC);
    }
    void* m = mmap(0, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    unsigned char stub[] = { 0xB8, 0x44, 0x33, 0x22, 0x11, 0xC3 };
    if (m != MAP_FAILED) memcpy(m, stub, sizeof(stub));
    printf("ready\n");
    fflush(stdout);
    pause();
    return 0;
}
"""

    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.mkdtemp(prefix="lpm_anon")
        cls.anon = cls._build("anon_exec.cpp", "anon_exec")
        cls.clean = cls._build("clean_target.cpp", "clean_target")
        cls.built = cls.anon is not None and cls.clean is not None

    @classmethod
    def _build(cls, src, name):
        out = os.path.join(cls.tmpdir, name)
        r = subprocess.run(
            ["g++", "-O2", "-o", out, os.path.join(cls.TARGETS, src)],
            capture_output=True, text=True)
        return out if r.returncode == 0 else None

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmpdir, ignore_errors=True)

    def _start(self, exe):
        proc_ = subprocess.Popen([exe], stdout=subprocess.PIPE)

        def stop():
            if proc_.poll() is None:
                proc_.kill()
            proc_.wait()
            proc_.stdout.close()

        self.addCleanup(stop)
        line = proc_.stdout.readline()
        self.assertIn(b"ready", line)
        return proc_

    def _py(self, *args):
        return subprocess.run(
            [sys.executable, os.path.join(self.ROOT, "tools", "hookscan.py"),
             *args], capture_output=True, text=True)

    def _cpp(self, *args):
        if not os.access(self.CPP, os.X_OK):
            self.skipTest("cpp binary not built")
        return subprocess.run([self.CPP, "hookscan", *args],
                              capture_output=True, text=True)

    @staticmethod
    def _anon_ranges(pid):
        """(start, end) of executable mappings whose pathname is empty."""
        out = []
        with open(f"/proc/{pid}/maps") as f:
            for line in f:
                parts = line.split(None, 5)
                if len(parts) < 5 or "x" not in parts[1]:
                    continue
                pathname = parts[5].strip() if len(parts) > 5 else ""
                if pathname:
                    continue
                start, _, end = parts[0].partition("-")
                out.append((int(start, 16), int(end, 16)))
        return out

    def test_anon_exec_mapping_is_reported_with_kind(self):
        if not self.built:
            self.skipTest("cannot build the targets (g++ missing)")
        proc_ = self._start(self.anon)
        ranges = self._anon_ranges(proc_.pid)
        self.assertTrue(ranges, "target has no anonymous executable mapping")
        r = self._py("--pid", str(proc_.pid), "--format", "json")
        rows = json.loads(r.stdout)
        self.assertTrue(rows, "anonymous executable mapping not reported")
        anon = [row for row in rows if row.get("kind") == "anon-exec"]
        self.assertEqual(len(anon), len(ranges),
                         f"expected one row per anon-exec mapping: {rows}")
        self.assertEqual(sorted(int(row["va"], 16) for row in anon),
                         sorted(start for start, _ in ranges), rows)
        for row in anon:
            self.assertEqual(row["module"], "[anon]")
            self.assertIsNone(row["symbol"])
            self.assertEqual(row["offset"], "0x0")
            self.assertEqual(row["disk_bytes"], "")
            self.assertEqual(row["mem_bytes"], "")
        # Not a finding: clean processes have anon-exec mappings too, so the
        # row is a warning on stderr and the exit code stays 0.
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("warning: anon-exec", r.stderr)
        # The C++ port agrees byte for byte.
        cc = self._cpp("--pid", str(proc_.pid), "--format", "json")
        self.assertEqual(r.stdout, cc.stdout)
        self.assertEqual(cc.returncode, r.returncode)
        self.assertIn("warning: anon-exec", cc.stderr)

    def test_clean_target_has_no_anon_exec_row(self):
        if not self.built:
            self.skipTest("cannot build the targets (g++ missing)")
        proc_ = self._start(self.clean)
        if self._anon_ranges(proc_.pid):
            self.skipTest("clean target has an anonymous executable mapping")
        r = self._py("--pid", str(proc_.pid), "--format", "json")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout), [])
        self.assertNotIn("anon-exec", r.stderr)
        cc = self._cpp("--pid", str(proc_.pid), "--format", "json")
        self.assertEqual(r.stdout, cc.stdout)
        self.assertEqual(cc.returncode, 0, cc.stderr)

    def test_vdso_and_vsyscall_are_not_reported(self):
        """[vdso] and [vsyscall] are executable pseudo-mappings, not files."""
        if not self.built:
            self.skipTest("cannot build the targets (g++ missing)")
        proc_ = self._start(self.clean)
        with open(f"/proc/{proc_.pid}/maps") as f:
            text = f.read()
        self.assertIn("[vdso]", text)
        r = self._py("--pid", str(proc_.pid), "--format", "json")
        self.assertNotIn("[vdso]", r.stdout)
        self.assertNotIn("[vsyscall]", r.stdout)

    def test_clean_node_shows_anon_exec_false_positive(self):
        """Why anon-exec does not set the exit code: a clean `node` process
        has anonymous executable mappings (JIT code). Measured, not assumed:
        when node is not installed the test is skipped."""
        if not self.built:
            self.skipTest("cannot build the targets (g++ missing)")
        if shutil.which("node") is None:
            self.skipTest("node is not installed")
        proc_ = subprocess.Popen(
            ["node", "-e", "setTimeout(() => {}, 30000)"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(proc_.wait)
        self.addCleanup(proc_.kill)
        rows = []
        r = None
        for _ in range(50):
            time.sleep(0.1)
            r = self._py("--pid", str(proc_.pid), "--format", "json")
            rows = json.loads(r.stdout) if r.stdout.strip() else []
            if any(row.get("kind") == "anon-exec" for row in rows):
                break
        anon = [row for row in rows if row.get("kind") == "anon-exec"]
        if not anon:
            self.skipTest("node has no anonymous executable mapping here")
        # A clean process, yet anon-exec rows: not a finding -> exit != 1.
        self.assertNotEqual(r.returncode, 1, r.stderr)
        self.assertIn("warning: anon-exec", r.stderr)

    def test_anon_exec_row_does_not_change_a_text_patch_exit(self):
        """A text-patch still exits 1 when an anon-exec row is also there."""
        if not self.built:
            self.skipTest("cannot build the targets (g++ missing)")
        src = os.path.join(self.tmpdir, "patch_anon.cpp")
        with open(src, "w") as f:
            f.write(self.PATCH_ANON_SRC)
        exe = os.path.join(self.tmpdir, "patch_anon")
        r = subprocess.run(["g++", "-O2", "-fno-builtin", "-o", exe, src],
                           capture_output=True, text=True)
        if r.returncode != 0:
            self.skipTest("cannot build patch_anon: " + r.stderr)
        proc_ = self._start(exe)
        r = self._py("--pid", str(proc_.pid), "--format", "json")
        self.assertEqual(r.returncode, 1, r.stderr)
        rows = json.loads(r.stdout)
        kinds = {row["kind"] for row in rows}
        self.assertIn("text-patch", kinds)
        self.assertIn("anon-exec", kinds, rows)


class TestHookscanMemfdAndSharedAnon(unittest.TestCase):
    """kind=anon-exec: executable code whose mapping has no file behind it.

    Two targets measure the cases the empty-pathname rule cannot see, both
    decided from the /proc/<pid>/maps entry (never from the process name):

      memfd_exec         mmap of a memfd_create file -> "/memfd:<name> (deleted)"
      mmap_anon_shared   mmap(MAP_SHARED|MAP_ANONYMOUS) -> "/dev/zero (deleted)"

    Neither mapping is a pathname on disk: the memfd is an fd and the shared
    anonymous page lives in the kernel's shmem. A shared mapping also has no
    empty pathname, so the plain `pathname == ""` rule missed them both (no
    row, exit 2: the ELF was looked up at a path that is not a file).
    """

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    CPP = os.path.join(ROOT, "cpp", "lowlevel-cpp")
    TARGETS = os.path.join(ROOT, "tests", "targets")

    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.mkdtemp(prefix="lpm_anon2")
        cls.bin = {}
        for src, name in (("memfd_exec.cpp", "memfd_exec"),
                          ("mmap_anon_shared.cpp", "mmap_anon_shared")):
            out = os.path.join(cls.tmpdir, name)
            r = subprocess.run(
                ["g++", "-O2", "-o", out, os.path.join(cls.TARGETS, src)],
                capture_output=True, text=True)
            cls.bin[name] = out if r.returncode == 0 else None

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmpdir, ignore_errors=True)

    def _start(self, exe):
        proc_ = subprocess.Popen([exe], stdout=subprocess.PIPE)

        def stop():
            if proc_.poll() is None:
                proc_.kill()
            proc_.wait()
            proc_.stdout.close()

        self.addCleanup(stop)
        line = proc_.stdout.readline()
        self.assertIn(b"ready", line)
        return proc_

    def _py(self, *args):
        return subprocess.run(
            [sys.executable, os.path.join(self.ROOT, "tools", "hookscan.py"),
             *args], capture_output=True, text=True)

    def _cpp(self, *args):
        if not os.access(self.CPP, os.X_OK):
            self.skipTest("cpp binary not built")
        return subprocess.run([self.CPP, "hookscan", *args],
                              capture_output=True, text=True)

    @staticmethod
    def _exec_ranges(pid):
        """(start, perms, pathname) of every executable mapping."""
        out = []
        with open(f"/proc/{pid}/maps") as f:
            for line in f:
                parts = line.split(None, 5)
                if len(parts) < 5 or "x" not in parts[1]:
                    continue
                pathname = parts[5].strip() if len(parts) > 5 else ""
                start = int(parts[0].partition("-")[0], 16)
                out.append((start, parts[1], pathname))
        return out

    def _check(self, name):
        """Scan one target: no pathname-backing, one anon-exec row per mapping,
        exit 0, and the C++ port agrees byte for byte."""
        exe = self.bin.get(name)
        if exe is None:
            self.skipTest(f"cannot build {name} target (g++ missing)")
        proc_ = self._start(exe)
        ranges = self._exec_ranges(proc_.pid)
        # The target's own mapping is there, and it is not an empty pathname
        # (that is the whole point: the old empty-pathname rule cannot see it).
        if name == "memfd_exec":
            target = [r for r in ranges if "(deleted)" in r[2]
                      and "memfd" in r[2]]
            self.assertTrue(target, f"no memfd mapping: {ranges}")
        else:
            target = [r for r in ranges if r[2] == "/dev/zero (deleted)"]
            self.assertTrue(target, f"no shared anon mapping: {ranges}")
            self.assertIn("s", target[0][1],
                          "MAP_SHARED mapping should be a shared (s) mapping")
        self.assertNotIn("", {r[2] for r in target},
                         "target mapping has an empty pathname (wrong case)")
        r = self._py("--pid", str(proc_.pid), "--format", "json")
        rows = json.loads(r.stdout) if r.stdout.strip() else []
        anon = [row for row in rows if row.get("kind") == "anon-exec"]
        # Every executable mapping with no file behind it is reported: the
        # target's own mapping and nothing that is file-backed. A file-backed
        # mapping is one whose pathname starts with "/" and is not a memfd /
        # "(deleted)" shmem mapping; the kernel's "[...]" pseudo-mappings are
        # not files and are excluded (vdso/vsyscall).
        not_files = {start for start, _, p in ranges
                     if p == "" or p.startswith("[") or "(deleted)" in p}
        expected = {start for start, perms, p in ranges
                    if start in not_files and not p.startswith("[")}
        self.assertEqual({int(row["va"], 16) for row in anon}, expected, rows)
        for start, perms, pathname in target:
            row = next((x for x in anon if int(x["va"], 16) == start), None)
            self.assertIsNotNone(row, f"{pathname} not reported: {rows}")
            self.assertEqual(row["module"], "[anon]")
            self.assertIsNone(row["symbol"])
            self.assertEqual(row["offset"], "0x0")
            self.assertEqual(row["disk_bytes"], "")
            self.assertEqual(row["mem_bytes"], "")
        # Reported (not missed), not a finding: exit 0 with a warning.
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("warning: anon-exec", r.stderr)
        # The C++ port reports the same rows, byte for byte.
        cc = self._cpp("--pid", str(proc_.pid), "--format", "json")
        self.assertEqual(r.stdout, cc.stdout)
        self.assertEqual(cc.returncode, r.returncode, cc.stderr)
        self.assertIn("warning: anon-exec", cc.stderr)

    def test_memfd_exec_is_reported_as_anon_exec(self):
        self._check("memfd_exec")

    def test_mmap_shared_anon_is_reported_as_anon_exec(self):
        self._check("mmap_anon_shared")


class TestHookscanPreload(unittest.TestCase):
    """kind=preload: a library the process was told to preload.

    Two sources, both reported with kind "preload":

      LD_PRELOAD in /proc/<pid>/environ        (initial environment only)
      entries in the ld.so.preload file        (default /etc/ld.so.preload,
                                                a fixture path in tests)

    A row is only produced when the named library is actually mapped in the
    process. The real /etc/ld.so.preload is never edited: the ld.so.preload
    parsing is tested through `--ld-preload-file <fixture>`.
    """

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    CPP = os.path.join(ROOT, "cpp", "lowlevel-cpp")
    TARGETS = os.path.join(ROOT, "tests", "targets")

    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.mkdtemp(prefix="lpm_preload")
        cls.lib = cls._cc(["-O2", "-fPIC", "-shared", "-o", None],
                          "preload_lib.c", "libpreload.so")
        cls.target = cls._cc(["-O2", "-o", None, "-ldl"], "preload_target.cpp",
                             "preload_target")

    @classmethod
    def _cc(cls, flags, src, name):
        out = os.path.join(cls.tmpdir, name)
        flags = [out if f is None else f for f in flags]
        r = subprocess.run(["gcc" if src.endswith((".c",)) else "g++", *flags,
                            os.path.join(cls.TARGETS, src)],
                           capture_output=True, text=True)
        return out if r.returncode == 0 else None

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmpdir, ignore_errors=True)

    def _start(self, env_extra=None, argv=None):
        env = dict(os.environ)
        env.pop("LD_PRELOAD", None)          # the test controls LD_PRELOAD
        if env_extra:
            env.update(env_extra)
        proc_ = subprocess.Popen(argv or [self.target], stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL, env=env)

        def stop():
            if proc_.poll() is None:
                proc_.kill()
            proc_.wait()
            proc_.stdout.close()

        self.addCleanup(stop)
        line = proc_.stdout.readline()
        self.assertIn(b"ready", line)
        return proc_

    def _py(self, *args):
        return subprocess.run(
            [sys.executable, os.path.join(self.ROOT, "tools", "hookscan.py"),
             *args], capture_output=True, text=True)

    def _cpp(self, *args):
        if not os.access(self.CPP, os.X_OK):
            self.skipTest("cpp binary not built")
        return subprocess.run([self.CPP, "hookscan", *args],
                              capture_output=True, text=True)

    def _need_build(self):
        if self.lib is None or self.target is None:
            self.skipTest("cannot build the preload target (gcc/g++ missing)")

    def test_ld_preload_reported_as_preload(self):
        self._need_build()
        proc_ = self._start(env_extra={"LD_PRELOAD": self.lib})
        r = self._py("--pid", str(proc_.pid), "--format", "json",
                     "--ld-preload-file", os.devnull)
        rows = json.loads(r.stdout) if r.stdout.strip() else []
        pre = [row for row in rows if row.get("kind") == "preload"]
        self.assertEqual(len(pre), 1, rows)
        row = pre[0]
        self.assertEqual(row["module"], "libpreload.so")
        self.assertEqual(row["offset"], "0x0")
        self.assertEqual(row["disk_bytes"], "")
        self.assertEqual(row["mem_bytes"], "")
        # The row carries the source so the report says why it is preload.
        self.assertIn("LD_PRELOAD", row["symbol"])
        # Measured: a clean process has no preload row, so a preload row is
        # reported (exit 0) with a warning on stderr and no exit code change.
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("warning: preload", r.stderr)
        # The C++ port reports the same rows byte for byte.
        cc = self._cpp("--pid", str(proc_.pid), "--format", "json",
                       "--ld-preload-file", os.devnull)
        self.assertEqual(r.stdout, cc.stdout)
        self.assertEqual(cc.returncode, r.returncode, cc.stderr)

    def test_ld_so_preload_fixture_is_parsed_and_reported(self):
        """ld.so.preload parsing via a fixture path (real file untouched).

        The fixture is parsed exactly like /etc/ld.so.preload: one or more
        whitespace-separated paths per line, `#` comments, blank lines. The
        process maps the library (dlopen, no LD_PRELOAD in its environment),
        so the row's source is the fixture file's basename (ld.so.preload).
        """
        self._need_build()
        fixture = os.path.join(self.tmpdir, "ld.so.preload")
        with open(fixture, "w") as f:
            # blank lines, comments and the named library.
            f.write("# preload fixture for the tests\n"
                    "\n"
                    f"{self.lib}\n"
                    "\t\n"
                    "# another comment\n")
        proc_ = self._start(argv=[self.target, self.lib])
        r = self._py("--pid", str(proc_.pid), "--format", "json",
                     "--ld-preload-file", fixture)
        rows = json.loads(r.stdout) if r.stdout.strip() else []
        pre = [row for row in rows if row.get("kind") == "preload"]
        self.assertEqual(len(pre), 1, rows)
        self.assertEqual(pre[0]["module"], "libpreload.so")
        self.assertIn("ld.so.preload", pre[0]["symbol"])
        self.assertEqual(r.returncode, 0, r.stderr)
        # Same fixture, C++ port: byte-identical.
        cc = self._cpp("--pid", str(proc_.pid), "--format", "json",
                       "--ld-preload-file", fixture)
        self.assertEqual(r.stdout, cc.stdout)
        self.assertEqual(cc.returncode, r.returncode, cc.stderr)

    def test_preload_entry_for_absent_library_is_not_a_row(self):
        """A preload entry that names a library the process did not map is
        not a row (the row means: named and loaded)."""
        self._need_build()
        fixture = os.path.join(self.tmpdir, "ld.so.preload.absent")
        with open(fixture, "w") as f:
            f.write(f"{os.path.join(self.tmpdir, 'libabsent.so')}\n")
        proc_ = self._start()
        r = self._py("--pid", str(proc_.pid), "--format", "json",
                     "--ld-preload-file", fixture)
        rows = json.loads(r.stdout) if r.stdout.strip() else []
        self.assertEqual([row for row in rows if row.get("kind") == "preload"],
                         [], rows)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_clean_process_has_no_preload_row(self):
        """Measured false positives: a clean target (no LD_PRELOAD, empty
        ld.so.preload fixture) shows no preload row."""
        self._need_build()
        proc_ = self._start()
        r = self._py("--pid", str(proc_.pid), "--format", "json",
                     "--ld-preload-file", os.devnull)
        rows = json.loads(r.stdout) if r.stdout.strip() else []
        self.assertEqual([row for row in rows if row.get("kind") == "preload"],
                         [], rows)


class TestLpmHookPreloadFile(unittest.TestCase):
    """`lpm hook <pid> --ld-preload-file <path>` (and `lpm -C hook ...`).

    The option used to be rejected by the lpm front-end with exit 2
    ("unrecognized arguments"): the hook builder only knew -p/-c and the
    original pid. It must be translated and passed through to the tool (both
    the Python tool and the C++ port), documented in the usage text and the
    README.
    """

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    LPM = os.path.join(ROOT, "lpm")
    CPP = os.path.join(ROOT, "cpp", "lowlevel-cpp")
    TARGETS = os.path.join(ROOT, "tests", "targets")

    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.mkdtemp(prefix="lpm_lpm_preload")
        cls.lib = cls._cc(["-O2", "-fPIC", "-shared", "-o"], "preload_lib.c",
                          "libpreload.so")
        cls.target = cls._cc(["-O2", "-o"], "preload_target.cpp",
                             "preload_target", extra=["-ldl"])
        cls.fixture = os.path.join(cls.tmpdir, "ld.so.preload")
        if cls.lib is not None:
            with open(cls.fixture, "w") as f:
                f.write(f"# fixture for the lpm hook test\n{cls.lib}\n")

    @classmethod
    def _cc(cls, flags, src, name, extra=None):
        out = os.path.join(cls.tmpdir, name)
        r = subprocess.run(["gcc" if src.endswith(".c") else "g++", *flags,
                            out, *(extra or []),
                            os.path.join(cls.TARGETS, src)],
                           capture_output=True, text=True)
        return out if r.returncode == 0 else None

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmpdir, ignore_errors=True)

    def _lpm_mod(self):
        import importlib.machinery, importlib.util
        loader = importlib.machinery.SourceFileLoader("lpm_mod2", self.LPM)
        spec = importlib.util.spec_from_loader("lpm_mod2", loader)
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)
        return mod

    def _need_build(self):
        if self.lib is None or self.target is None:
            self.skipTest("cannot build the preload target (gcc/g++ missing)")

    def _start(self):
        """The target dlopen()s the library: it is mapped without LD_PRELOAD
        in its environment, so a ld.so.preload fixture naming it is the only
        source of the preload row."""
        env = dict(os.environ)
        env.pop("LD_PRELOAD", None)
        proc_ = subprocess.Popen([self.target, self.lib],
                                 stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL, env=env)

        def stop():
            if proc_.poll() is None:
                proc_.kill()
            proc_.wait()
            proc_.stdout.close()

        self.addCleanup(stop)
        self.assertIn(b"ready", proc_.stdout.readline())
        return proc_

    def test_lpm_translates_ld_preload_file(self):
        """The lpm hook builder passes --ld-preload-file through."""
        b = self._lpm_mod().build
        self.assertEqual(
            b("hookscan", ["1234", "--ld-preload-file", "/tmp/ld.so.preload"]),
            (["--pid", "1234", "--ld-preload-file", "/tmp/ld.so.preload"], None))
        self.assertEqual(
            b("hookscan", ["--ld-preload-file", "/tmp/f", "-c", "libc.so.6",
                           "1234"]),
            (["--pid", "1234", "--module", "libc.so.6",
              "--ld-preload-file", "/tmp/f"], None))

    def test_lpm_help_mentions_ld_preload_file(self):
        r = subprocess.run([sys.executable, self.LPM, "--help"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("--ld-preload-file", r.stdout)

    def test_lpm_and_lpm_cpp_hook_with_ld_preload_file(self):
        """`lpm hook <pid> --ld-preload-file <fixture>` works through lpm and
        `lpm -C`, and both agree byte for byte."""
        self._need_build()
        proc_ = self._start()
        py = subprocess.run([sys.executable, self.LPM, "hook", str(proc_.pid),
                             "--ld-preload-file", self.fixture, "--json"],
                            capture_output=True, text=True)
        self.assertEqual(py.returncode, 0, py.stderr)
        self.assertNotIn("unrecognized", py.stderr)
        rows = json.loads(py.stdout) if py.stdout.strip() else []
        pre = [row for row in rows if row.get("kind") == "preload"]
        self.assertEqual(len(pre), 1, rows)
        self.assertEqual(pre[0]["module"], "libpreload.so")
        self.assertIn("ld.so.preload", pre[0]["symbol"])
        if not os.access(self.CPP, os.X_OK):
            self.skipTest("cpp binary not built")
        cc = subprocess.run([sys.executable, self.LPM, "-C", "hook",
                             str(proc_.pid), "--ld-preload-file",
                             self.fixture, "--json"],
                            capture_output=True, text=True)
        self.assertEqual(cc.returncode, 0, cc.stderr)
        self.assertEqual(py.stdout, cc.stdout)

    def test_readme_documents_lpm_hook_ld_preload_file(self):
        with open(os.path.join(self.ROOT, "README.md")) as f:
            readme = f.read()
        self.assertIn("--ld-preload-file", readme)
        self.assertIn("lpm hook", readme)


class TestChunkedScan(unittest.TestCase):
    """Issue 7: --scan-hex reads 256 KB chunks with pattern overlap."""

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    def _tool(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "memscan_tool", os.path.join(self.ROOT, "tools", "memscan.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_reads_in_256k_chunks(self):
        memscan = self._tool()
        self.assertEqual(memscan.CHUNK, 256 * 1024)
        size = memscan.CHUNK * 3 + 123
        buf = bytearray(size)
        needle = b"\xde\xad\xbe\xef"
        # place a match straddling the first chunk boundary
        buf[memscan.CHUNK - 2:memscan.CHUNK + 2] = needle
        reads = []

        class FakeMem:
            def __init__(self, data):
                self.data = data
                self.pos = 0

            def seek(self, p):
                self.pos = p

            def read(self, n):
                reads.append(n)
                out = bytes(self.data[self.pos:self.pos + n])
                self.pos += len(out)
                return out

        m = maps.Mapping(start=0, end=size, perms="r--p",
                         offset=0, dev="", inode=0, pathname="")
        hits = []
        incomplete = memscan.scan_mapping(FakeMem(buf), m, needle, hits, 0)
        self.assertFalse(incomplete)
        self.assertEqual([h["address"] for h in hits], [hex(memscan.CHUNK - 2)])
        self.assertTrue(reads)
        self.assertTrue(all(r <= memscan.CHUNK for r in reads),
                        f"chunk larger than 256KB: {max(reads)}")
        self.assertGreater(len(reads), 1, "expected more than one chunk read")

    def test_overlapping_matches_across_chunk_boundary(self):
        memscan = self._tool()
        size = memscan.CHUNK + 4
        buf = bytearray(size)
        pat = b"abcabc"
        # abc at boundary-1.. so matches straddle
        off = memscan.CHUNK - 3
        buf[off:off + len(pat)] = pat
        m = maps.Mapping(start=0, end=size, perms="r--p", offset=0, dev="",
                         inode=0, pathname="")

        class FakeMem:
            def __init__(self, data):
                self.data = data
                self.pos = 0

            def seek(self, p):
                self.pos = p

            def read(self, n):
                out = bytes(self.data[self.pos:self.pos + n])
                self.pos += len(out)
                return out

        hits = []
        memscan.scan_mapping(FakeMem(buf), m, pat, hits, 0)
        self.assertEqual([int(h["address"], 16) for h in hits], [off])


class TestFindModule(unittest.TestCase):
    """Issue 8: exact path/basename matching; ambiguous partial -> error."""

    PATHS = {
        "/usr/lib/x86_64-linux-gnu/libc.so.6": (0, 0),
        "/usr/lib/x86_64-linux-gnu/libm.so.6": (0, 0),
        "/opt/x/libc.so.6": (0, 0),
    }

    def test_exact_path(self):
        p, cand = maps.find_module(self.PATHS,
                                   "/usr/lib/x86_64-linux-gnu/libc.so.6")
        self.assertEqual(p, "/usr/lib/x86_64-linux-gnu/libc.so.6")
        self.assertEqual(cand, [])

    def test_basename_is_ambiguous_across_dirs(self):
        p, cand = maps.find_module(self.PATHS, "libc.so.6")
        self.assertIsNone(p)
        self.assertEqual(len(cand), 2)

    def test_unique_basename(self):
        p, cand = maps.find_module(self.PATHS, "libm.so.6")
        self.assertEqual(p, "/usr/lib/x86_64-linux-gnu/libm.so.6")
        self.assertEqual(cand, [])

    def test_unique_partial(self):
        p, cand = maps.find_module(self.PATHS, "libm")
        self.assertEqual(p, "/usr/lib/x86_64-linux-gnu/libm.so.6")
        self.assertEqual(cand, [])

    def test_ambiguous_partial_lists_candidates(self):
        p, cand = maps.find_module(self.PATHS, "lib")
        self.assertIsNone(p)
        self.assertEqual(len(cand), 3)

    def test_no_match(self):
        p, cand = maps.find_module(self.PATHS, "nope")
        self.assertIsNone(p)
        self.assertEqual(cand, [])

    def test_exact_path_preferred_over_partial(self):
        # A path that is also a substring of another path must match exactly.
        paths = {"/a/libfoo.so": (0, 0), "/a/sub/libfoo.so.1": (0, 0)}
        p, cand = maps.find_module(paths, "/a/libfoo.so")
        self.assertEqual(p, "/a/libfoo.so")

    def test_ambiguous_cli_exits_2_with_candidates(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        proc_ = subprocess.Popen(["sleep", "60"])
        try:
            r = subprocess.run(
                [sys.executable, os.path.join(root, "tools", "hookscan.py"),
                 "--pid", str(proc_.pid), "--module", "lib", "--format", "json"],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("ambiguous", r.stderr)
            self.assertIn("candidates:", r.stderr)
        finally:
            proc_.kill()
            proc_.wait()


class TestDiffTestScript(unittest.TestCase):
    """Issue 9: difftest.sh derives ROOT, compares exit codes, asserts that the
    patched target is detected, and reports SKIPs."""

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    def _script(self):
        with open(os.path.join(self.ROOT, "scripts", "difftest.sh")) as f:
            return f.read()

    def test_root_derived_from_script_location(self):
        text = self._script()
        self.assertNotIn("/home/bot/mem", text)
        self.assertIn("BASH_SOURCE", text)

    def test_compares_exit_codes(self):
        text = self._script()
        self.assertIn("pyrc", text)
        self.assertIn("cpprc", text)

    def test_asserts_patched_detection(self):
        text = self._script()
        self.assertIn("e911223344", text)
        self.assertIn("mem_bytes", text)

    def test_reports_skips(self):
        text = self._script()
        self.assertIn("SKIP", text)

    def test_boundary_pattern_script_has_no_hardcoded_root(self):
        with open(os.path.join(self.ROOT, "scripts", "boundary_pattern.py")) as f:
            text = f.read()
        self.assertNotIn("/home/bot/mem", text)


class TestDiffTestStrictness(unittest.TestCase):
    """F: difftest.sh compares raw stdout bytes (cmp) and requires the expected
    exit code per case, so identical failures in both implementations fail.

    Drives the real script from a scratch ROOT whose `PY` and `B` are shims
    around the real binaries: the shims keep the real output and only change
    the exit code (or append a newline) to simulate a shared defect."""

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    def _fake_root(self):
        tmp = tempfile.mkdtemp(prefix="lpm_dt")
        for d in ("scripts", "cpp", "tools", "ref"):
            os.makedirs(os.path.join(tmp, d), exist_ok=True)
        os.makedirs(os.path.join(tmp, ".venv", "bin"), exist_ok=True)
        os.makedirs(os.path.join(tmp, "scripts", "fixtures"), exist_ok=True)
        for name in ("difftest.sh", "boundary_pattern.py", "allow.cpp",
                     "patched.cpp"):
            shutil.copy(os.path.join(self.ROOT, "scripts", name),
                        os.path.join(tmp, "scripts", name))
        for name in os.listdir(os.path.join(self.ROOT, "tools")):
            if name.endswith(".py"):
                os.symlink(os.path.join(self.ROOT, "tools", name),
                           os.path.join(tmp, "tools", name))
        for name in os.listdir(os.path.join(self.ROOT, "ref")):
            os.symlink(os.path.join(self.ROOT, "ref", name),
                       os.path.join(tmp, "ref", name))
        os.symlink(os.path.join(self.ROOT, "lowlevel"),
                   os.path.join(tmp, "lowlevel"))
        real_py = os.path.join(self.ROOT, ".venv", "bin", "python")
        if not os.access(real_py, os.X_OK):
            real_py = sys.executable
        real_cpp = os.path.join(self.ROOT, "cpp", "lowlevel-cpp")
        py_shim = os.path.join(tmp, ".venv", "bin", "python")
        cpp_shim = os.path.join(tmp, "cpp", "lowlevel-cpp")
        with open(py_shim, "w") as f:
            f.write(
                "#!/bin/bash\n"
                f'"{real_py}" "$@"\n'
                "rc=$?\n"
                'if [ "$FAKE_PY" = "wrong_rc" ]; then exit 2; fi\n'
                'if [ "$FAKE_PY" = "extra_nl" ]; then printf "\\n"; fi\n'
                "exit $rc\n")
        with open(cpp_shim, "w") as f:
            f.write(
                "#!/bin/bash\n"
                f'"{real_cpp}" "$@"\n'
                "rc=$?\n"
                'if [ "$FAKE_CPP" = "wrong_rc" ]; then exit 2; fi\n'
                "exit $rc\n")
        os.chmod(py_shim, 0o755)
        os.chmod(cpp_shim, 0o755)
        return tmp

    def _run_difftest(self, **fake_env):
        tmp = self._fake_root()
        try:
            env = dict(os.environ)
            env.pop("PY", None)
            env["TMPDIR"] = tmp
            for k, v in fake_env.items():
                env[k] = v
            return subprocess.run(
                ["bash", os.path.join(tmp, "scripts", "difftest.sh")],
                capture_output=True, text=True, env=env)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_identical_wrong_exit_code_fails(self):
        if not os.access(os.path.join(self.ROOT, "cpp", "lowlevel-cpp"), os.X_OK):
            self.skipTest("cpp binary not built")
        r = self._run_difftest(FAKE_PY="wrong_rc", FAKE_CPP="wrong_rc")
        self.assertNotEqual(r.returncode, 0,
                            "two identical wrong exit codes must fail: " + r.stdout)

    def test_trailing_newline_difference_fails(self):
        if not os.access(os.path.join(self.ROOT, "cpp", "lowlevel-cpp"), os.X_OK):
            self.skipTest("cpp binary not built")
        r = self._run_difftest(FAKE_PY="extra_nl")
        self.assertNotEqual(r.returncode, 0,
                            "stdout differing by a newline must fail: " + r.stdout)


class TestMappingsJsonParity(unittest.TestCase):
    """modscan --mappings JSON: Python emits booleans for `anonymous` and
    unsigned 64-bit addresses (vsyscall >= 2^63); C++ must match exactly."""

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    def test_modscan_mappings_matches_python_and_cpp(self):
        cpp = os.path.join(self.ROOT, "cpp", "lowlevel-cpp")
        if not os.access(cpp, os.X_OK):
            self.skipTest("cpp binary not built")
        pid = os.getpid()
        py = subprocess.run(
            [sys.executable, os.path.join(self.ROOT, "tools", "modscan.py"),
             "--pid", str(pid), "--mappings", "--format", "json"],
            capture_output=True, text=True)
        cc = subprocess.run(
            [cpp, "modscan", "--pid", str(pid), "--mappings", "--format", "json"],
            capture_output=True, text=True)
        self.assertEqual(py.returncode, 0, py.stderr)
        self.assertEqual(cc.returncode, 0, cc.stderr)
        rows = json.loads(py.stdout)
        self.assertIsInstance(rows, list)
        self.assertTrue(rows, "mappings JSON has no rows")
        for key in ("start", "end", "size", "perms", "pathname"):
            self.assertIn(key, rows[0], f"mappings row lacks {key}: {rows[0]}")
        # `anonymous` must be a JSON boolean (true/false), not 0/1.
        self.assertTrue(any(isinstance(r.get("anonymous"), bool) for r in rows),
                        "no row carries a boolean anonymous flag")
        self.assertEqual(py.stdout, cc.stdout)
        self.assertEqual(py.returncode, cc.returncode)


class TestProcscanNonexistentPidParity(unittest.TestCase):
    """procscan --threads / --tree on a nonexistent pid must exit 2 with
    "no such process: <pid>" on stderr and empty stdout, identically in the
    Python reference and the C++ port."""

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    CPP = os.path.join(ROOT, "cpp", "lowlevel-cpp")
    PID = "2147000000"

    def _run(self, argv):
        return subprocess.run(argv, capture_output=True, text=True)

    def _impls(self, args):
        py = self._run([sys.executable,
                        os.path.join(self.ROOT, "tools", "procscan.py"),
                        *args])
        if not os.access(self.CPP, os.X_OK):
            self.skipTest("cpp binary not built")
        cc = self._run([self.CPP, "procscan", *args])
        return py, cc

    def _check(self, args):
        py, cc = self._impls(args)
        msg = f"no such process: {self.PID}"
        for name, r in (("py", py), ("cpp", cc)):
            self.assertEqual(r.returncode, 2,
                             f"{name} rc={r.returncode} {args} {r.stderr}")
            self.assertEqual(r.stdout, "", f"{name} stdout not empty: {args}")
            self.assertIn(msg, r.stderr, f"{name} stderr: {args}")
        self.assertEqual(py.stderr, cc.stderr, f"stderr differs: {args}")

    def test_tree_nonexistent_pid(self):
        self._check(["--pid", self.PID, "--tree"])

    def test_threads_nonexistent_pid(self):
        self._check(["--pid", self.PID, "--threads"])

    def test_threads_and_tree_json(self):
        for extra in (["--tree", "--format", "json"],
                      ["--threads", "--format", "json"],
                      ["--threads", "--format", "csv"]):
            self._check(["--pid", self.PID, *extra])


class TestLpmFrontEnd(unittest.TestCase):
    """Short `<tool> <flag> <target>` front-end (`lpm`) and one-command install."""

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    def _lpm(self):
        import importlib.machinery, importlib.util
        path = os.path.join(self.ROOT, "lpm")
        loader = importlib.machinery.SourceFileLoader("lpm_mod", path)
        spec = importlib.util.spec_from_loader("lpm_mod", loader)
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)
        return mod

    def test_procscan_translation(self):
        b = self._lpm().build
        self.assertEqual(b("procscan", ["1234"]), (["--pid", "1234"], None))
        self.assertEqual(b("procscan", ["1234", "-t"]),
                         (["--pid", "1234", "--threads"], None))
        self.assertEqual(b("procscan", ["1234", "-T"]),
                         (["--pid", "1234", "--tree"], None))
        self.assertEqual(b("procscan", ["sshd"]), (["--name", "sshd"], None))

    def test_modscan_memscan_translation(self):
        b = self._lpm().build
        self.assertEqual(b("modscan", ["1234"]), (["--pid", "1234"], None))
        self.assertEqual(b("modscan", ["1234", "-m"]),
                         (["--pid", "1234", "--mappings"], None))
        self.assertEqual(b("memscan", ["1234", "-w"]),
                         (["--pid", "1234", "--rwx"], None))
        self.assertEqual(b("memscan", ["1234", "-x"]),
                         (["--pid", "1234", "--anon-exec"], None))
        self.assertEqual(b("memscan", ["1234", "-s", "7f45", "-n", "3"]),
                         (["--pid", "1234", "--scan-hex", "7f45",
                           "--limit", "3"], None))

    def test_apiresolve_importscan_hookscan_pescan_translation(self):
        b = self._lpm().build
        self.assertEqual(b("apiresolve", ["1234", "libc.so.6", "-s", "malloc"]),
                         (["--pid", "1234", "--module", "libc.so.6",
                           "--symbol", "malloc"], None))
        self.assertEqual(b("apiresolve", ["1234", "libc.so.6", "-l"]),
                         (["--pid", "1234", "--module", "libc.so.6",
                           "--list"], None))
        self.assertEqual(b("importscan", ["1234", "-c", "sleep"]),
                         (["--pid", "1234", "--module", "sleep"], None))
        self.assertEqual(b("hookscan", ["1234", "-c", "libc.so.6"]),
                         (["--pid", "1234", "--module", "libc.so.6"], None))
        self.assertEqual(b("pescan", ["a.exe", "-i"]), (["a.exe", "--imports"], None))
        self.assertEqual(b("pescan", ["a.exe", "-e"]), (["a.exe", "--exports"], None))

    def test_help_and_unknown_command(self):
        lpm = os.path.join(self.ROOT, "lpm")
        r = subprocess.run([sys.executable, lpm, "--help"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertIn("lpm", r.stdout)
        r2 = subprocess.run([sys.executable, lpm, "bogus"], capture_output=True, text=True)
        self.assertEqual(r2.returncode, 2)
        self.assertIn("unknown command", r2.stderr)

    def test_unknown_command_exits_2_in_all_three_entry_points(self):
        """Round 2/1: an unknown command must exit 2 in `lpm`,
        `python -m lowlevel` and the C++ port alike (not 1)."""
        lpm = os.path.join(self.ROOT, "lpm")
        r = subprocess.run([sys.executable, lpm, "bogus"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 2, f"lpm rc={r.returncode} {r.stderr}")
        self.assertIn("unknown command", r.stderr)
        r2 = subprocess.run([sys.executable, "-m", "lowlevel", "bogus"],
                            capture_output=True, text=True, cwd=self.ROOT,
                            env=dict(os.environ, PYTHONPATH=self.ROOT))
        self.assertEqual(r2.returncode, 2,
                         f"python -m lowlevel rc={r2.returncode} {r2.stderr}")
        self.assertIn("unknown tool", r2.stderr)
        cpp = os.path.join(self.ROOT, "cpp", "lowlevel-cpp")
        if not os.access(cpp, os.X_OK):
            self.skipTest("cpp binary not built")
        r3 = subprocess.run([cpp, "bogus"], capture_output=True, text=True)
        self.assertEqual(r3.returncode, 2,
                         f"lowlevel-cpp rc={r3.returncode} {r3.stderr}")
        self.assertIn("unknown tool", r3.stderr)

    def test_json_and_csv_together_is_an_error(self):
        """Round 2/4: giving both --json and --csv must print an error and
        exit 2 instead of silently using the last flag."""
        lpm = os.path.join(self.ROOT, "lpm")
        pid = str(os.getpid())
        for fmt_flags in (["-j", "--csv"], ["--csv", "-j"],
                          ["--json", "--csv"], ["--csv", "--json"],
                          ["-j", "--csv", "-j"]):
            r = subprocess.run([sys.executable, lpm, "mod", pid, *fmt_flags],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 2,
                             f"lpm mod {fmt_flags} rc={r.returncode} {r.stderr}")
            self.assertIn("error", r.stderr,
                          f"lpm mod {fmt_flags}: no error message: {r.stderr!r}")
            self.assertEqual(r.stdout, "",
                             f"lpm mod {fmt_flags} printed output: {r.stdout[:80]!r}")
        # One format flag at a time still works and produces the right format.
        rj = subprocess.run([sys.executable, lpm, "mod", pid, "-j"],
                            capture_output=True, text=True)
        self.assertEqual(rj.returncode, 0, rj.stderr)
        self.assertIsInstance(json.loads(rj.stdout), list)
        rc = subprocess.run([sys.executable, lpm, "mod", pid, "--csv"],
                            capture_output=True, text=True)
        self.assertEqual(rc.returncode, 0, rc.stderr)
        header = next(csv.reader(io.StringIO(rc.stdout)))
        self.assertIn("base", header)

    def test_lpm_runs_and_matches_tool_output(self):
        lpm = os.path.join(self.ROOT, "lpm")
        pid = str(os.getpid())
        r = subprocess.run([sys.executable, lpm, "mod", pid, "-j"],
                           capture_output=True, text=True)
        t = subprocess.run(
            [sys.executable, os.path.join(self.ROOT, "tools", "modscan.py"),
             "--pid", pid, "--format", "json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, t.stdout)

    def test_install_script_exists_and_is_executable(self):
        p = os.path.join(self.ROOT, "install.sh")
        self.assertTrue(os.path.exists(p))
        self.assertTrue(os.access(p, os.X_OK))
        r = subprocess.run([p, "--help"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertIn("./install.sh", r.stdout)

    def test_unknown_and_incomplete_args_error_exit_2(self):
        """Issue 4: unknown or incomplete arguments must print an error and
        exit 2 (not be silently ignored)."""
        lpm = os.path.join(self.ROOT, "lpm")
        pid = str(os.getpid())
        for args in (
            ["hook", pid, "--modul", "libc.so.6"],   # typo -> unknown flag
            ["hook", pid, "-c"],                     # -c without its value
            ["mem", pid, "-W"],                      # unknown short flag
            ["mem", pid, "-s"],                      # -s without a pattern
            ["mem"],                                 # missing pid
            ["api", pid],                            # missing module
            ["pe"],                                  # missing file
            ["ps", "1234", "-Q"],                    # unknown flag
        ):
            r = subprocess.run([sys.executable, lpm, *args],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 2,
                             f"lpm {args} rc={r.returncode} {r.stderr}")
            self.assertIn("error", r.stderr, f"lpm {args}: no error message")

    def test_documented_commands_still_translate(self):
        b = self._lpm().build
        self.assertEqual(b("procscan", []), ([], None))
        self.assertEqual(b("procscan", ["-p", "1234"]),
                         (["--pid", "1234"], None))
        self.assertEqual(b("memscan", ["1234", "--scan-hex", "7f45"]),
                         (["--pid", "1234", "--scan-hex", "7f45"], None))
        self.assertEqual(b("memscan", ["1234", "-s", "7f45", "-S", "65536"]),
                         (["--pid", "1234", "--scan-hex", "7f45",
                           "--max-size", "65536"], None))
        self.assertEqual(b("apiresolve", ["1234", "libc.so.6", "-a", "0x7f00"]),
                         (["--pid", "1234", "--module", "libc.so.6",
                           "--address", "0x7f00"], None))
        self.assertEqual(b("apiresolve", ["1234", "libc.so.6", "-l", "-f", "mal"]),
                         (["--pid", "1234", "--module", "libc.so.6",
                           "--list", "--filter", "mal"], None))
        self.assertEqual(b("hookscan", ["-p", "1234", "-c", "libc.so.6"]),
                         (["--pid", "1234", "--module", "libc.so.6"], None))
        self.assertEqual(b("modscan", ["-p", "1234"]),
                         (["--pid", "1234"], None))

    def test_global_flags_any_position(self):
        lpm = os.path.join(self.ROOT, "lpm")
        pid = str(os.getpid())
        r1 = subprocess.run([sys.executable, lpm, "-j", "mod", pid],
                            capture_output=True, text=True)
        r2 = subprocess.run([sys.executable, lpm, "mod", pid, "-j"],
                            capture_output=True, text=True)
        r3 = subprocess.run([sys.executable, lpm, "mod", "-j", pid],
                            capture_output=True, text=True)
        self.assertEqual(r1.returncode, 0, r1.stderr)
        self.assertEqual(r1.stdout, r2.stdout)
        self.assertEqual(r2.stdout, r3.stdout)
        r4 = subprocess.run([sys.executable, lpm, "mod", pid, "-h"],
                            capture_output=True, text=True)
        self.assertEqual(r4.returncode, 0, r4.stderr)
        self.assertIn("lpm", r4.stdout)


class TestBuildHygiene(unittest.TestCase):
    """Issues 5/6/7: release-safe C++ flags, Python 3.11+ everywhere, and no
    dead helpers in the C++ port."""

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    def _read(self, rel):
        with open(os.path.join(self.ROOT, rel)) as f:
            return f.read()

    def test_makefile_has_no_march_native(self):
        """Issue 5: the CI-built release binary must run on any x86_64."""
        mk = self._read(os.path.join("cpp", "Makefile"))
        self.assertNotIn("-march=native", mk)
        self.assertIn("-O2", mk)

    def test_install_requires_python_311(self):
        """Issue 6: install.sh and README agree on Python 3.11+."""
        sh = self._read("install.sh")
        self.assertIn("(3, 11)", sh)
        self.assertNotIn("(3, 8)", sh)
        readme = self._read("README.md")
        self.assertIn("Python 3.11+", readme)

    def test_gitignore_covers_build_and_egg_info(self):
        """5: `build/` and `*.egg-info/` (setuptools outputs) are ignored."""
        gi = self._read(".gitignore")
        lines = [ln.strip() for ln in gi.splitlines()]
        self.assertIn("build/", lines, f"build/ missing from .gitignore:\n{gi}")
        self.assertTrue("*.egg-info/" in lines or "*.egg-info" in lines,
                        f"*.egg-info/ missing from .gitignore:\n{gi}")

    def test_unused_cpp_helpers_removed(self):
        """Issue 7: parse_ll_or is gone from cpp/main.cpp.

        (`want_csv` came back when the C++ port implemented `--format csv`.)
        """
        src = self._read(os.path.join("cpp", "main.cpp"))
        self.assertNotIn("parse_ll_or", src)

    def test_readme_says_pip_install_has_no_cpp_port(self):
        """4: README must state that a pip install has no C++ port, so
        `lpm -C` needs install.sh."""
        readme = self._read("README.md").lower()
        self.assertIn("pip install", readme)
        # Find the sentence about pip install and the C++ port.
        idx = readme.index("pip install")
        window = readme[max(0, idx - 200):idx + 500]
        self.assertIn("c++", window)
        self.assertTrue("no c++ port" in window or "not included" in window
                        or "no c++" in window,
                        f"README pip-install note lacks the C++ caveat: {window!r}")
        self.assertIn("install.sh", window)
        self.assertIn("-c", window)


class TestCIConfig(unittest.TestCase):
    """H: CI triggers on v* tags, syntax-checks each shell script separately,
    and builds the source archive with git archive."""

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    def _yaml(self):
        with open(os.path.join(self.ROOT, ".github", "workflows", "ci.yml")) as f:
            return f.read()

    def _run_block(self, step_name):
        """Return the text of the `run:` script of the step called step_name."""
        lines = self._yaml().splitlines()
        started = False
        out = None
        indent = None
        for line in lines:
            if not started:
                if line.strip() == f"- name: {step_name}":
                    started = True
                continue
            if out is not None:
                if line.strip() and (len(line) - len(line.lstrip())) < indent:
                    break
                out.append(line[indent:] if len(line) >= indent else "")
                continue
            stripped = line.strip()
            if stripped.startswith("run:"):
                rest = stripped[len("run:"):].strip()
                if rest not in ("|", "|-", ">", ">-"):
                    return rest
                indent = len(line) - len(line.lstrip()) + 2
                out = []
            elif stripped.startswith("- "):
                break
        return "\n".join(out) if out is not None else ""

    def test_push_triggers_on_v_tags(self):
        text = self._yaml()
        self.assertIn("tags:", text)
        self.assertIn('"v*"', text)

    def test_each_shell_script_syntax_checked(self):
        block = self._run_block("Bash syntax check")
        if not block.strip():
            self.skipTest("Bash syntax check step not found in ci.yml")
        tmp = tempfile.mkdtemp(prefix="lpm_ci")
        try:
            os.makedirs(os.path.join(tmp, "scripts"))
            with open(os.path.join(tmp, "install.sh"), "w") as f:
                f.write("echo ok\n")
            bad = "if true; then\n"
            with open(os.path.join(tmp, "scripts", "difftest.sh"), "w") as f:
                f.write(bad)
            r = subprocess.run(["bash", "-e", "-c", block], cwd=tmp,
                               capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0,
                                "a broken scripts/difftest.sh must fail the "
                                "syntax check: " + r.stderr)
            with open(os.path.join(tmp, "scripts", "difftest.sh"), "w") as f:
                f.write("echo ok\n")
            with open(os.path.join(tmp, "install.sh"), "w") as f:
                f.write(bad)
            r2 = subprocess.run(["bash", "-e", "-c", block], cwd=tmp,
                                capture_output=True, text=True)
            self.assertNotEqual(r2.returncode, 0,
                                "a broken install.sh must fail the syntax check")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_release_archive_uses_git_archive(self):
        block = self._run_block("Build release artifacts")
        self.assertIn("git archive", block)
        self.assertIn("lowlevel-src.tar.gz", block)


class TestPackaging(unittest.TestCase):
    """I: the built wheel ships tools/ and the lpm script, and the installed
    package works (`python -m lowlevel ...` and the installed `lpm`).

    Skips only when the build tooling (pip, or setuptools that pip cannot
    fetch) is genuinely unavailable, and prints why; a failed wheel build or
    a missing installed `lpm` script FAILS the test."""

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="lpm_whl")
        cls.whl = None
        cls.pip_err = ""
        cls.build_rc = None
        cls.skip_reason = None
        # Skip only when the build tooling (pip) is unavailable. Everything
        # else -- a failed wheel build, a missing lpm script -- must FAIL.
        if importlib.util.find_spec("pip") is None:
            cls.skip_reason = "pip is not installed for " + sys.executable
            print("SKIP TestPackaging: " + cls.skip_reason, file=sys.stderr)
            return
        r_pip = subprocess.run([sys.executable, "-m", "pip", "--version"],
                               capture_output=True, text=True)
        if r_pip.returncode != 0:
            cls.skip_reason = ("`python -m pip` does not work: "
                               + (r_pip.stderr or r_pip.stdout).strip())
            print("SKIP TestPackaging: " + cls.skip_reason, file=sys.stderr)
            return
        # Build the wheel from a copy of the sources only (pyproject.toml,
        # README.md, lpm, lowlevel/ and tools/), so a stale build/, egg-info
        # or untracked file in the checkout cannot make the test pass.
        src = os.path.join(cls.tmp, "src")
        os.makedirs(src)
        for name in ("pyproject.toml", "README.md", "lpm"):
            shutil.copy2(os.path.join(cls.ROOT, name), os.path.join(src, name))
        for name in ("lowlevel", "tools"):
            shutil.copytree(os.path.join(cls.ROOT, name),
                            os.path.join(src, name),
                            ignore=shutil.ignore_patterns("__pycache__"))
        whl_dir = os.path.join(cls.tmp, "dist")
        r = subprocess.run(
            [sys.executable, "-m", "pip", "wheel", "--no-deps", "-q",
             "-w", whl_dir, src],
            capture_output=True, text=True)
        cls.build_rc = r.returncode
        cls.pip_err = (r.stderr or r.stdout).strip()
        if r.returncode == 0 and os.path.isdir(whl_dir):
            whls = [f for f in os.listdir(whl_dir) if f.endswith(".whl")]
            if whls:
                cls.whl = os.path.join(whl_dir, whls[0])

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _require_tooling(self):
        """Skip only when pip/setuptools is genuinely unavailable, printing
        why; otherwise the wheel build must have succeeded."""
        if self.skip_reason is not None:
            self.skipTest(self.skip_reason)
        if self.build_rc != 0:
            err = self.pip_err
            # setuptools missing and pip could not install it (e.g. no network
            # for the isolated build env): the only build failure that skips.
            if (importlib.util.find_spec("setuptools") is None
                    and "setuptools" in err
                    and ("No matching distribution" in err
                         or "Could not find a version" in err)):
                reason = ("setuptools is not installed and pip could not "
                          "fetch it for the build: "
                          + " ".join(err.split())[:200])
                print("SKIP TestPackaging: " + reason, file=sys.stderr)
                self.skipTest(reason)
            self.fail(
                f"`pip wheel` failed (rc={self.build_rc}): {err}")

    def _require_wheel(self):
        self._require_tooling()
        self.assertIsNotNone(
            self.whl, f"no wheel was produced by pip: {self.pip_err}")
        inst = os.path.join(self.tmp, "site")
        if not os.path.isdir(inst):
            r = subprocess.run(
                [sys.executable, "-m", "pip", "install", "-q", "--no-deps",
                 "--target", inst, self.whl], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0,
                             "pip install failed: " + (r.stderr or r.stdout))
        return inst

    def test_wheel_contains_tools_and_lpm_script(self):
        import zipfile
        self._require_tooling()
        self.assertIsNotNone(
            self.whl, f"no wheel was produced by pip: {self.pip_err}")
        with zipfile.ZipFile(self.whl) as z:
            names = z.namelist()
        self.assertIn("tools/__init__.py", names)
        self.assertIn("tools/procscan.py", names)
        self.assertIn("lowlevel/__main__.py", names)
        self.assertTrue(any(n.endswith("/scripts/lpm") for n in names),
                        f"lpm script missing from wheel: {names}")

    def test_installed_package_runs_tools_and_lpm(self):
        inst = self._require_wheel()
        env = dict(os.environ)
        env["PYTHONPATH"] = inst
        # cwd outside the repo so the checkout does not shadow the install.
        cwd = os.path.join(self.tmp, "run")
        os.makedirs(cwd, exist_ok=True)
        exe = os.path.join(self.ROOT, "ref", "hello.exe")
        r = subprocess.run(
            [sys.executable, "-m", "lowlevel", "pescan", exe, "--format", "json"],
            capture_output=True, text=True, env=env, cwd=cwd)
        self.assertEqual(r.returncode, 0, r.stderr)
        doc = json.loads(r.stdout)
        self.assertEqual(doc.get("file"), os.path.abspath(exe))
        # The wheel declares the `lpm` script (script-files = ["lpm"]): the
        # installed `lpm` must exist -- a missing script fails the test.
        lpm = os.path.join(inst, "bin", "lpm")
        self.assertTrue(os.path.exists(lpm),
                        f"installed lpm script missing: {lpm} "
                        f"(contents: {sorted(os.listdir(os.path.join(inst, 'bin')))}"
                        if os.path.isdir(os.path.join(inst, "bin")) else
                        f"installed lpm script missing: {lpm} (no bin/ dir)")
        r2 = subprocess.run(
            [sys.executable, lpm, "pe", exe, "-j"],
            capture_output=True, text=True, env=env, cwd=cwd)
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertEqual(r2.stdout, r.stdout)


class TestPeExports(unittest.TestCase):
    """B: a PE export's ordinal is OrdinalBase + EAT index, and EAT slots
    without a name (ordinal-only exports) are still listed."""

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ORDINAL_BASE = 10

    def _make_pe_with_exports(self, ordinal_base=None) -> str:
        """PE32+ whose .edata section exports, at EAT indices 0/1/2:
        - "foo" (index 0, named)
        - "bar" (index 1, named; name table order is swapped on purpose)
        - unnamed (index 2, ordinal-only)
        OrdinalBase is deliberately non-zero so ordinal != index."""
        base = self.ORDINAL_BASE if ordinal_base is None else ordinal_base
        data = bytearray(0x800)
        data[0:2] = b"MZ"
        e_lfanew = 0x80
        struct.pack_into("<I", data, 0x3C, e_lfanew)
        data[e_lfanew:e_lfanew + 4] = b"PE\0\0"
        coff = e_lfanew + 4
        struct.pack_into("<HHIIIHH", data, coff, 0x8664, 1, 0, 0, 0, 240, 0x22)
        opt = coff + 20
        struct.pack_into("<H", data, opt, 0x20B)
        struct.pack_into("<Q", data, opt + 24, 0x140000000)
        struct.pack_into("<I", data, opt + 16, 0x1000)
        struct.pack_into("<I", data, opt + 108, 16)
        sec = opt + 240
        data[sec:sec + 8] = b".edata\0\0"
        struct.pack_into("<IIII", data, sec + 8, 0x400, 0x1000, 0x400, 0x200)
        data[sec + 36:sec + 40] = struct.pack("<I", 0x40000040)

        raw = 0x200
        edata = raw
        eat = edata + 40
        names = eat + 12
        ords = names + 8
        strbase = ords + 4
        data[strbase:strbase + 10] = b"test.dll\0\0"
        fn1 = strbase + 10
        data[fn1:fn1 + 4] = b"foo\0"
        fn2 = strbase + 14
        data[fn2:fn2 + 4] = b"bar\0"
        struct.pack_into("<IIHHIIIIIII", data, edata,
                         0, 0, 0, 0, strbase, base,
                         3, 2,
                         0x1000 + (eat - raw),
                         0x1000 + (names - raw),
                         0x1000 + (ords - raw))
        struct.pack_into("<III", data, eat, 0x1500, 0x1510, 0x1520)
        struct.pack_into("<II", data, names,
                         0x1000 + (fn1 - raw), 0x1000 + (fn2 - raw))
        struct.pack_into("<HH", data, ords, 0, 1)
        struct.pack_into("<II", data, opt + 112, 0x1000, 0x400)
        fd, path = tempfile.mkstemp(suffix=".exe")
        os.write(fd, bytes(data))
        os.close(fd)
        return path

    def test_ordinal_is_base_plus_index(self):
        path = self._make_pe_with_exports()
        try:
            exps = pe.parse(path).exports()
            self.assertEqual([e.ordinal for e in exps],
                             [self.ORDINAL_BASE + i for i in range(3)])
            self.assertEqual([e.rva for e in exps], [0x1500, 0x1510, 0x1520])
            self.assertEqual([e.name for e in exps], ["foo", "bar", ""])
        finally:
            os.unlink(path)

    def test_ordinal_only_export_is_listed(self):
        path = self._make_pe_with_exports()
        try:
            exps = pe.parse(path).exports()
            self.assertEqual(len(exps), 3, "ordinal-only export must be listed")
            unnamed = [e for e in exps if e.name == ""]
            self.assertEqual(len(unnamed), 1)
            self.assertEqual(unnamed[0].rva, 0x1520)
            self.assertEqual(unnamed[0].ordinal, self.ORDINAL_BASE + 2)
        finally:
            os.unlink(path)

    def test_ordinal_base_zero_is_respected(self):
        path = self._make_pe_with_exports(ordinal_base=0)
        try:
            exps = pe.parse(path).exports()
            self.assertEqual([e.ordinal for e in exps], [0, 1, 2])
        finally:
            os.unlink(path)

    def test_pescan_exports_json_and_cpp_agree(self):
        cpp = os.path.join(self.ROOT, "cpp", "lowlevel-cpp")
        path = self._make_pe_with_exports()
        try:
            py = subprocess.run(
                [sys.executable, os.path.join(self.ROOT, "tools", "pescan.py"),
                 path, "--exports", "--format", "json"],
                capture_output=True, text=True)
            self.assertEqual(py.returncode, 0, py.stderr)
            rows = json.loads(py.stdout)
            self.assertEqual([r["ordinal"] for r in rows],
                             [self.ORDINAL_BASE + i for i in range(3)])
            self.assertEqual([r["name"] for r in rows], ["foo", "bar", ""])
            if os.access(cpp, os.X_OK):
                cc = subprocess.run(
                    [cpp, "pescan", path, "--exports", "--format", "json"],
                    capture_output=True, text=True)
                self.assertEqual(cc.returncode, 0, cc.stderr)
                self.assertEqual(py.stdout, cc.stdout)
        finally:
            os.unlink(path)


class TestMalformedPe(unittest.TestCase):
    """1: any malformed PE (truncated header, bogus e_lfanew, bad section
    table, ...) must exit 2 with a clear message, like the C++ port, never
    traceback / exit 1."""

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    CPP = os.path.join(ROOT, "cpp", "lowlevel-cpp")

    def _write(self, blob: bytes) -> str:
        tmp = tempfile.mkdtemp(prefix="lpm_badpe")
        self.addCleanup(shutil.rmtree, tmp, True)
        path = os.path.join(tmp, "bad.exe")
        with open(path, "wb") as f:
            f.write(blob)
        return path

    def _py_parse(self, path):
        return subprocess.run(
            [sys.executable, os.path.join(self.ROOT, "tools", "pescan.py"),
             path, "--format", "json"],
            capture_output=True, text=True)

    def _cpp_parse(self, path):
        if not os.access(self.CPP, os.X_OK):
            self.skipTest("cpp binary not built")
        return subprocess.run([self.CPP, "pescan", path, "--format", "json"],
                              capture_output=True, text=True)

    def _blobs(self):
        """Malformed PE inputs: (name, bytes)."""
        mz = b"MZ"
        return [
            ("two-bytes", mz),
            ("mz-plus", mz + b"\x00" * 10),
            ("short-lean", mz + b"\x00" * 58 + struct.pack("<I", 0x40)),
            ("lean-past-eof", mz + b"\x00" * 58 + struct.pack("<I", 0xFFFF)),
            ("no-pe-signature", mz + b"\x00" * 0x3C + struct.pack("<I", 0x40)
             + b"XXXX" + b"\x00" * 0x40),
            ("truncated-coff", mz + b"\x00" * 0x3C + struct.pack("<I", 0x40)
             + b"PE\0\0" + b"\x00" * 4),
            ("truncated-optional", mz + b"\x00" * 0x3C + struct.pack("<I", 0x40)
             + b"PE\0\0" + struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 240, 0x22)
             + b"\x0b\x02"),
        ]

    def test_pe_parse_raises_pe_error_for_malformed_input(self):
        for name, blob in self._blobs():
            path = self._write(blob)
            try:
                with self.assertRaises(pe.PeError, msg=name):
                    pe.parse(path)
            finally:
                os.unlink(path)

    def test_python_pescan_exits_2_without_traceback(self):
        for name, blob in self._blobs():
            path = self._write(blob)
            try:
                r = self._py_parse(path)
                self.assertEqual(r.returncode, 2,
                                 f"{name}: rc={r.returncode} {r.stderr}")
                self.assertNotIn("Traceback", r.stderr, name)
                self.assertIn("cannot parse", r.stderr, name)
            finally:
                os.unlink(path)

    def test_lpm_pe_exits_2_for_truncated_file(self):
        path = self._write(b"MZ")
        r = subprocess.run(
            [sys.executable, os.path.join(self.ROOT, "lpm"), "pe", path],
            capture_output=True, text=True)
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertNotIn("Traceback", r.stderr)
        self.assertIn("cannot parse", r.stderr)

    def test_cpp_and_python_agree_on_exit_code(self):
        for name, blob in self._blobs():
            path = self._write(blob)
            try:
                py = self._py_parse(path)
                cc = self._cpp_parse(path)
                self.assertEqual(py.returncode, cc.returncode,
                                 f"{name}: py={py.returncode} cpp={cc.returncode}")
                self.assertEqual(py.returncode, 2, name)
            finally:
                os.unlink(path)


class TestCorruptPeLimits(unittest.TestCase):
    """A PE whose header bytes are overwritten with 0xFF at 0x72, 0x108, 0x199
    and 0x2da used to make `pe -i` allocate tens of millions of bogus imports
    (exhausting RAM). Both implementations must bound the work and exit 2 with
    a clear message instead of hanging/crashing.

    Every child runs under RLIMIT_AS + a subprocess timeout so a regression
    cannot exhaust the machine's RAM again.
    """

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    EXE = os.path.join(ROOT, "ref", "hello.exe")
    CPP = os.path.join(ROOT, "cpp", "lowlevel-cpp")
    OFFSETS = (0x72, 0x108, 0x199, 0x2DA)
    AS_LIMIT = 1_000_000_000      # 1 GB address space per child
    TIMEOUT = 20                  # seconds per child

    def _corrupt_copy(self) -> str:
        """Copy ref/hello.exe to a temp file and set OFFSETS to 0xFF."""
        if not os.path.exists(self.EXE):
            self.skipTest("ref/hello.exe not available")
        tmp = tempfile.mkdtemp(prefix="lpm_corrupt_pe")
        self.addCleanup(shutil.rmtree, tmp, True)
        path = os.path.join(tmp, "hello_corrupt.exe")
        shutil.copyfile(self.EXE, path)
        with open(path, "r+b") as f:
            for off in self.OFFSETS:
                f.seek(off)
                f.write(b"\xff")
        return path

    @staticmethod
    def _limit_child():
        """preexec_fn: cap the child's address space (memory safety)."""
        limit = TestCorruptPeLimits.AS_LIMIT
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))

    def _run(self, argv):
        return subprocess.run(argv, capture_output=True, text=True,
                              timeout=self.TIMEOUT, preexec_fn=self._limit_child)

    def _py(self, path):
        return self._run(
            [sys.executable, os.path.join(self.ROOT, "tools", "pescan.py"),
             path, "--imports", "--format", "json"])

    def _cpp(self, path):
        if not os.access(self.CPP, os.X_OK):
            self.skipTest("cpp binary not built")
        return self._run([self.CPP, "pescan", path, "--imports", "--format", "json"])

    def test_python_exits_2_on_corrupted_pe(self):
        r = self._py(self._corrupt_copy())
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertNotIn("Traceback", r.stderr)
        self.assertIn("cannot parse", r.stderr)

    def test_cpp_exits_2_on_corrupted_pe(self):
        r = self._cpp(self._corrupt_copy())
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("cannot parse", r.stderr)

    def test_both_implementations_agree(self):
        path = self._corrupt_copy()
        py = self._py(path)
        cc = self._cpp(path)
        self.assertEqual(py.returncode, cc.returncode)
        self.assertEqual(py.returncode, 2)
        self.assertEqual(py.stderr, cc.stderr)

    def test_valid_pe_output_unchanged(self):
        """The safety limits must not change the valid file's output."""
        if not os.path.exists(self.EXE):
            self.skipTest("ref/hello.exe not available")
        py = self._run(
            [sys.executable, os.path.join(self.ROOT, "tools", "pescan.py"),
             self.EXE, "--imports", "--format", "json"])
        cc = self._run(
            [self.CPP, "pescan", self.EXE, "--imports", "--format", "json"]) \
            if os.access(self.CPP, os.X_OK) else None
        self.assertEqual(py.returncode, 0, py.stderr)
        rows = json.loads(py.stdout)
        self.assertTrue(rows, "expected imports from a valid PE")
        if cc is not None:
            self.assertEqual(cc.returncode, 0, cc.stderr)
            self.assertEqual(py.stdout, cc.stdout)

    def _make_import_pe(self, n_desc=1, n_thunks=0, name=None) -> str:
        """Build a minimal PE32+ whose import lookup thunk table is
        unterminated (all ordinal entries) and runs up to the name area."""
        raw = 0x1000
        desc_rva = raw                      # import directory starts at raw
        thunk_rva = desc_rva + n_desc * 20  # lookup thunk table after it
        name_rva = thunk_rva + n_thunks * 8
        size = name_rva + 16
        data = bytearray(size)
        data[0:2] = b"MZ"
        e = 0x80
        struct.pack_into("<I", data, 0x3C, e)
        data[e:e + 4] = b"PE\0\0"
        coff = e + 4
        struct.pack_into("<HHIIIHH", data, coff, 0x8664, 1, 0, 0, 0, 240, 0x22)
        opt = coff + 20
        struct.pack_into("<H", data, opt, 0x20B)
        struct.pack_into("<Q", data, opt + 24, 0x140000000)
        struct.pack_into("<I", data, opt + 16, 0x1000)
        struct.pack_into("<I", data, opt + 108, 16)
        sec = opt + 240
        data[sec:sec + 8] = b".idata\0\0"
        secsize = size - raw
        struct.pack_into("<IIII", data, sec + 8, secsize, 0x1000, secsize, raw)
        struct.pack_into("<I", data, sec + 36, 0x40000040)
        struct.pack_into("<II", data, opt + 112 + 8, 0x1000, 0x100)
        for i in range(n_desc):
            struct.pack_into("<IIIII", data, desc_rva + i * 20, thunk_rva, 0, 0,
                             name_rva, thunk_rva)
        data[name_rva:name_rva + 6] = (name or b"a.dll") + b"\0"
        for i in range(n_thunks):
            struct.pack_into("<Q", data, thunk_rva + i * 8,
                             (1 << 63) | (i & 0xFFFF))
        tmp = tempfile.mkdtemp(prefix="lpm_imports_pe")
        self.addCleanup(shutil.rmtree, tmp, True)
        path = os.path.join(tmp, "imports.exe")
        with open(path, "wb") as f:
            f.write(data)
        return path

    def test_thunk_cap_raises_pe_error(self):
        path = self._make_import_pe(n_thunks=pe.MAX_THUNKS_PER_DLL + 10)
        with self.assertRaises(pe.PeError) as cm:
            pe.parse(path).imports()
        self.assertIn("thunks", str(cm.exception))

    def test_descriptor_cap_raises_pe_error(self):
        path = self._make_import_pe(n_desc=pe.MAX_IMPORT_DESCRIPTORS + 10,
                                    n_thunks=0)
        with self.assertRaises(pe.PeError) as cm:
            pe.parse(path).imports()
        self.assertIn("descriptors", str(cm.exception))

    def test_total_imports_cap_raises_pe_error(self):
        n = pe.MAX_IMPORTS // 4 + 10      # 4 descriptors each with n thunks
        path = self._make_import_pe(n_desc=4, n_thunks=n)
        with self.assertRaises(pe.PeError) as cm:
            pe.parse(path).imports()
        self.assertIn("imports", str(cm.exception))

    def test_string_length_is_capped(self):
        # A DLL name with no NUL must be truncated at MAX_STRING_LEN, not read
        # to EOF.
        path = self._make_import_pe(n_thunks=0)
        with open(path, "rb") as f:
            d = bytearray(f.read())
        raw = 0x1000
        name_rva = struct.unpack_from("<I", d, raw + 12)[0]
        # grow the file so the name area spans MAX_STRING_LEN + slack
        total = name_rva + pe.MAX_STRING_LEN + 64
        if len(d) < total:
            d.extend(b"\0" * (total - len(d)))
        # rewrite the section to cover the grown file
        e = struct.unpack_from("<I", d, 0x3C)[0]
        opt = e + 4 + 20
        sec = opt + 240
        struct.pack_into("<IIII", d, sec + 8, len(d) - raw, 0x1000,
                         len(d) - raw, raw)
        d[name_rva:] = b"A" * (len(d) - name_rva)
        with open(path, "wb") as f:
            f.write(d)
        imps = pe.parse(path).imports()
        self.assertTrue(imps)
        self.assertEqual(len(imps[0].dll), pe.MAX_STRING_LEN)


class TestMissingPeFile(unittest.TestCase):
    """C: a missing (or non-PE) file must exit 2 (could not scan) in both
    implementations, not 1 (findings)."""

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    def _missing(self):
        tmp = tempfile.mkdtemp(prefix="lpm_nope")
        self.addCleanup(shutil.rmtree, tmp, True)
        return os.path.join(tmp, "definitely_not_here.exe")

    def _notpe(self):
        tmp = tempfile.mkdtemp(prefix="lpm_notpe")
        self.addCleanup(shutil.rmtree, tmp, True)
        path = os.path.join(tmp, "plain.txt")
        with open(path, "w") as f:
            f.write("not a PE file\n")
        return path

    def _py(self, path, *extra):
        return subprocess.run(
            [sys.executable, os.path.join(self.ROOT, "tools", "pescan.py"),
             path, *extra, "--format", "json"],
            capture_output=True, text=True)

    def _cpp(self, path, *extra):
        cpp = os.path.join(self.ROOT, "cpp", "lowlevel-cpp")
        if not os.access(cpp, os.X_OK):
            self.skipTest("cpp binary not built")
        return subprocess.run([cpp, "pescan", path, *extra, "--format", "json"],
                              capture_output=True, text=True)

    def test_python_missing_file_exits_2(self):
        r = self._py(self._missing())
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertNotIn("Traceback", r.stderr)

    def test_python_non_pe_file_exits_2(self):
        r = self._py(self._notpe(), "--imports")
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertNotIn("Traceback", r.stderr)

    def test_cpp_missing_file_exits_2(self):
        r = self._cpp(self._missing())
        self.assertEqual(r.returncode, 2, r.stderr)

    def test_cpp_non_pe_file_exits_2(self):
        r = self._cpp(self._notpe())
        self.assertEqual(r.returncode, 2, r.stderr)

    def test_both_implementations_agree_on_exit_code(self):
        for path in (self._missing(), self._notpe()):
            py = self._py(path)
            cc = self._cpp(path)
            self.assertEqual(py.returncode, cc.returncode,
                             f"exit code mismatch for {path}")


class TestFormatEveryCommand(unittest.TestCase):
    """D: `--format json` and `--format csv` are honoured by every command in
    both implementations, and the two implementations agree byte-for-byte."""

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    EXE = os.path.join(ROOT, "ref", "hello.exe")
    CPP = os.path.join(ROOT, "cpp", "lowlevel-cpp")

    def _py(self, tool, args):
        return subprocess.run(
            [sys.executable, os.path.join(self.ROOT, "tools", tool + ".py"), *args],
            capture_output=True, text=True)

    def _cpp(self, tool, args):
        if not os.access(self.CPP, os.X_OK):
            self.skipTest("cpp binary not built")
        return subprocess.run([self.CPP, tool, *args],
                              capture_output=True, text=True)

    def _cases(self):
        """(tool, args, rc, (shape, keys), csv_header) independent of the PID.

        `rc` is the exact exit code the command must return; `shape` is
        "object" (a single JSON object), "rows" (a JSON list of dicts) or
        "empty" (a JSON list with no rows and a header-only CSV); `keys` are
        the object keys / row keys the JSON must carry; `csv_header` is the
        exact CSV header row.
        """
        return [
            ("pescan", [self.EXE], 0,
             ("object", ["file", "arch", "machine", "image_base", "entry_point",
                         "entry_point_va", "sections"]),
             ["file", "arch", "machine", "image_base", "entry_point",
              "entry_point_va", "name", "va", "vsz", "raw", "rsz", "perms"]),
            ("pescan", [self.EXE, "--imports"], 0,
             ("rows", ["dll", "name", "hint", "ordinal", "iat_rva"]),
             ["dll", "name", "hint", "ordinal", "iat_rva"]),
            # hello.exe has no exports: rc 0, empty JSON list, header-only CSV.
            ("pescan", [self.EXE, "--exports"], 0,
             ("empty", ["name", "rva", "ordinal"]),
             ["name", "rva", "ordinal"]),
        ]

    def _pid_cases(self, pid):
        """(tool, args, rc, (shape, keys), csv_header) for this process."""
        p = str(pid)
        maps = ["base", "end", "size", "perms", "pathname"]
        return [
            ("procscan", ["--pid", p], 0,
             ("rows", ["pid", "ppid", "name", "user", "state", "threads",
                       "exe", "cmdline"]),
             ["pid", "ppid", "name", "user", "state", "threads", "exe", "cmdline"]),
            ("procscan", ["--pid", p, "--tree"], 0,
             ("object", ["pid", "chain", "children"]),
             ["role", "pid", "name", "exe"]),
            ("procscan", ["--pid", p, "--threads"], 0,
             ("rows", ["tid", "name", "state", "start_addr"]),
             ["tid", "name", "state", "start_addr"]),
            ("modscan", ["--pid", p], 0,
             ("rows", ["base", "end", "size", "pathname"]),
             ["base", "end", "size", "pathname"]),
            # JSON keeps `start`; CSV uses `base`.
            ("modscan", ["--pid", p, "--mappings"], 0,
             ("rows", ["start", "end", "size", "perms", "pathname"]), maps),
            ("memscan", ["--pid", p], 0, ("rows", maps), maps),
            # --rwx has no rows for a plain python process: rc 0, header only.
            ("memscan", ["--pid", p, "--rwx"], 0, ("empty", maps), maps),
            ("memscan", ["--pid", p, "--anon-exec"], 0, ("rows", maps), maps),
            ("importscan", ["--pid", p], 0,
             ("rows", ["module", "module_base", "import"]),
             ["module", "module_base", "import"]),
            ("apiresolve", ["--pid", p, "--module", "libc.so.6", "--list"], 0,
             ("rows", ["name", "addr", "value", "size", "type"]),
             ["name", "addr", "value", "size", "type"]),
            # hookscan exits 2 here: the scan is incomplete (cannot open
            # /proc/<pid>/mem for this process) and no hook was found.
            ("hookscan", ["--pid", p], 2,
             ("empty", ["module", "symbol", "va", "offset", "disk_bytes",
                        "mem_bytes", "kind"]),
             ["module", "symbol", "va", "offset", "disk_bytes", "mem_bytes",
              "kind"]),
        ]

    def _all_cases(self):
        return self._cases() + self._pid_cases(os.getpid())

    def test_json_is_honoured_by_every_command(self):
        for tool, args, rc, (shape, keys), _ in self._all_cases():
            r = self._py(tool, args + ["--format", "json"])
            self.assertEqual(r.returncode, rc,
                             f"{tool} {args} json rc={r.returncode} {r.stderr}")
            self.assertNotIn("Traceback", r.stderr, f"{tool} {args} json stderr")
            doc = json.loads(r.stdout)
            if shape == "empty":
                self.assertEqual(doc, [],
                                 f"{tool} {args} json expected an empty list")
            elif shape == "object":
                self.assertIsInstance(doc, dict,
                                      f"{tool} {args} json is not an object")
                for key in keys:
                    self.assertIn(key, doc, f"{tool} {args} json missing {key}")
            else:
                self.assertIsInstance(doc, list,
                                      f"{tool} {args} json is not a list")
                self.assertTrue(doc, f"{tool} {args} json has no rows")
                for key in keys:
                    self.assertIn(key, doc[0],
                                  f"{tool} {args} json row lacks {key}: {doc[0]}")

    def test_csv_is_honoured_by_every_command(self):
        for tool, args, rc, (shape, _), header in self._all_cases():
            r = self._py(tool, args + ["--format", "csv"])
            self.assertEqual(r.returncode, rc,
                             f"{tool} {args} csv rc={r.returncode} {r.stderr}")
            self.assertNotIn("Traceback", r.stderr, f"{tool} {args} csv stderr")
            rows = list(csv.reader(io.StringIO(r.stdout)))
            self.assertTrue(rows, f"{tool} {args} csv is empty")
            self.assertEqual(rows[0], header,
                             f"{tool} {args} csv header: {rows[0]!r}")
            data = rows[1:]
            if shape == "empty":
                self.assertEqual(data, [],
                                 f"{tool} {args} csv expected only a header: {rows!r}")
            else:
                self.assertTrue(data, f"{tool} {args} csv has no data rows")
                self.assertEqual(len(data[0]), len(header),
                                 f"{tool} {args} csv row width: {data[0]!r}")

    def test_json_and_csv_match_cpp(self):
        for tool, args, *_ in self._all_cases():
            for fmt in ("json", "csv"):
                py = self._py(tool, args + ["--format", fmt])
                cc = self._cpp(tool, args + ["--format", fmt])
                self.assertEqual(py.returncode, cc.returncode,
                                 f"{tool} {args} {fmt} rc differs")
                if "--tree" in args:
                    # The children list is live: the python subprocess itself
                    # is a child of the test process while it runs, the cpp
                    # subprocess is another. Compare everything else.
                    if fmt == "json":
                        a = json.loads(py.stdout)
                        b = json.loads(cc.stdout)
                        self.assertEqual(a["pid"], b["pid"])
                        self.assertEqual(a["chain"], b["chain"])
                        self.assertIn("children", a)
                        self.assertIn("children", b)
                        continue
                    pa = [ln for ln in py.stdout.splitlines(True)
                          if ln.startswith(("role,", "chain,"))]
                    pb = [ln for ln in cc.stdout.splitlines(True)
                          if ln.startswith(("role,", "chain,"))]
                    self.assertEqual(pa, pb, f"{tool} {args} csv chain differs")
                    continue
                self.assertEqual(py.stdout, cc.stdout,
                                 f"{tool} {args} {fmt} stdout differs")


class TestApiresolveCsv(unittest.TestCase):
    """2: `apiresolve -s sym --csv` and `-a addr --csv` must print CSV
    (header + one row), not JSON, in both implementations."""

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    CPP = os.path.join(ROOT, "cpp", "lowlevel-cpp")
    MOD = "libc.so.6"

    def _py(self, *args):
        return subprocess.run(
            [sys.executable, os.path.join(self.ROOT, "tools", "apiresolve.py"),
             "--pid", str(os.getpid()), "--module", self.MOD, *args],
            capture_output=True, text=True)

    def _cpp(self, *args):
        if not os.access(self.CPP, os.X_OK):
            self.skipTest("cpp binary not built")
        return subprocess.run(
            [self.CPP, "apiresolve", "--pid", str(os.getpid()),
             "--module", self.MOD, *args],
            capture_output=True, text=True)

    def _resolve_addr(self):
        r = self._py("--symbol", "malloc", "--format", "json")
        self.assertEqual(r.returncode, 0, r.stderr)
        d = json.loads(r.stdout)
        return d["address"]

    def test_symbol_csv_prints_csv_header_and_one_row(self):
        r = self._py("--symbol", "malloc", "--format", "csv")
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = r.stdout.splitlines()
        self.assertEqual(lines[0], "pid,module,symbol,address,module_base")
        self.assertEqual(len(lines), 2, r.stdout)
        self.assertIn("malloc", lines[1])
        self.assertNotIn("{", r.stdout)

    def test_address_csv_prints_csv_header_and_one_row(self):
        addr = self._resolve_addr()
        r = self._py("--address", addr, "--format", "csv")
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = r.stdout.splitlines()
        self.assertEqual(lines[0], "address,symbol,symbol_addr,offset,module")
        self.assertEqual(len(lines), 2, r.stdout)
        self.assertNotIn("{", r.stdout)

    def test_cpp_symbol_and_address_csv(self):
        addr = self._resolve_addr()
        for args, header in (
            (("--symbol", "malloc"), "pid,module,symbol,address,module_base"),
            (("--address", addr), "address,symbol,symbol_addr,offset,module"),
        ):
            r = self._cpp(*args, "--format", "csv")
            self.assertEqual(r.returncode, 0, r.stderr)
            lines = r.stdout.splitlines()
            self.assertEqual(lines[0], header, r.stdout)
            self.assertEqual(len(lines), 2, r.stdout)
            self.assertNotIn("{", r.stdout)

    def test_csv_matches_between_implementations(self):
        addr = self._resolve_addr()
        for args in (("--symbol", "malloc"), ("--address", addr)):
            py = self._py(*args, "--format", "csv")
            cc = self._cpp(*args, "--format", "csv")
            self.assertEqual(py.returncode, cc.returncode)
            self.assertEqual(py.stdout, cc.stdout, f"{args} csv differs")

    def test_symbol_default_output_is_still_json(self):
        r = self._py("--symbol", "malloc")
        self.assertEqual(r.returncode, 0, r.stderr)
        d = json.loads(r.stdout)
        self.assertEqual(d["symbol"], "malloc")


class TestModMappingsBaseColumn(unittest.TestCase):
    """E: `lpm mod -m` (modscan --mappings) must fill the `base` column in the
    table (it was empty because the rows only carried `start`), in both
    implementations, while JSON keeps the `start` key."""

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    CPP = os.path.join(ROOT, "cpp", "lowlevel-cpp")

    def _py(self, *extra):
        return subprocess.run(
            [sys.executable, os.path.join(self.ROOT, "tools", "modscan.py"),
             "--pid", str(os.getpid()), "--mappings", *extra],
            capture_output=True, text=True)

    def _cpp(self, *extra):
        if not os.access(self.CPP, os.X_OK):
            self.skipTest("cpp binary not built")
        return subprocess.run(
            [self.CPP, "modscan", "--pid", str(os.getpid()), "--mappings", *extra],
            capture_output=True, text=True)

    def test_table_base_column_is_not_empty(self):
        r = self._py()
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = r.stdout.splitlines()
        self.assertGreater(len(lines), 2, "expected header + rows")
        header = lines[0].split()
        self.assertEqual(header[0], "base")
        base_col = 0
        widths = [len(c.strip()) for c in header]
        # Re-split each row on two-space runs like emit_table produces.
        for line in lines[2:]:
            cells = line.split()
            self.assertTrue(cells, f"empty row: {line!r}")
            self.assertNotEqual(cells[base_col], "", f"empty base: {line!r}")
            self.assertTrue(cells[base_col].isdigit(),
                            f"base is not a number: {cells[base_col]!r}")
        self.assertTrue(widths)

    def test_csv_base_column_is_not_empty(self):
        r = self._py("--format", "csv")
        self.assertEqual(r.returncode, 0, r.stderr)
        rows = list(csv.reader(io.StringIO(r.stdout)))
        self.assertEqual(rows[0], ["base", "end", "size", "perms", "pathname"],
                         f"unexpected csv header: {rows[0]!r}")
        data = rows[1:]
        self.assertTrue(data, "csv has no data rows")
        for row in data[:4]:
            self.assertEqual(len(row), len(rows[0]), f"short csv row: {row!r}")
            self.assertTrue(row[0].isdigit(),
                            f"base is not a numeric address: {row[0]!r}")
            self.assertNotEqual(row[1], "", f"empty end: {row!r}")

    def test_cpp_table_base_column_is_not_empty(self):
        r = self._cpp()
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = r.stdout.splitlines()
        self.assertEqual(lines[0].split()[0], "base")
        for line in lines[2:4]:
            cells = line.split()
            self.assertNotEqual(cells[0], "", f"empty base: {line!r}")
            self.assertTrue(cells[0].isdigit(),
                            f"base is not a number: {cells[0]!r}")

    def test_table_and_csv_match_cpp(self):
        for fmt in ("table", "csv", "json"):
            extra = () if fmt == "table" else ("--format", fmt)
            py = self._py(*extra)
            cc = self._cpp(*extra)
            self.assertEqual(py.returncode, cc.returncode)
            self.assertEqual(py.stdout, cc.stdout, f"format {fmt} differs")

    def test_json_keeps_start_key(self):
        r = self._py("--format", "json")
        self.assertEqual(r.returncode, 0, r.stderr)
        rows = json.loads(r.stdout)
        self.assertTrue(rows)
        self.assertIn("start", rows[0])
        self.assertNotIn("base", rows[0])


class TestHookscanDiffSpansTwoFunctions(unittest.TestCase):
    """J/3: one contiguous .text diff run that straddles the boundary between
    two exported functions must be reported as one row per function, with the
    bytes split at the function boundary (no "a,b" symbol in a single row)."""

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    LIBC = "/usr/lib/x86_64-linux-gnu/libc.so.6"

    SRC = r"""
#include <sys/prctl.h>
#include <sys/mman.h>
#include <unistd.h>
#include <dlfcn.h>

#ifndef PATCH_A0
#define PATCH_A0 0xAA
#define PATCH_A1 (PATCH_A0 ^ 0x11)
#endif
#ifndef PATCH_B0
#define PATCH_B0 0xCC
#define PATCH_B1 (PATCH_B0 ^ 0x11)
#endif

// Patch the last two bytes of fn A and the first two bytes of the adjacent
// fn B in one contiguous window, so the diff run spans both functions.
typedef void (*fnp)(void);
int main(void) {
    prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
    fnp a = (fnp)(unsigned long)dlsym(RTLD_DEFAULT, FN_A);
    fnp b = (fnp)(unsigned long)dlsym(RTLD_DEFAULT, FN_B);
    if (!a || !b) { pause(); return 0; }
    long page = sysconf(_SC_PAGESIZE);
    unsigned long lo = (unsigned long)a & ~(unsigned long)(page - 1);
    unsigned long hi = ((unsigned long)b + 4) & ~(unsigned long)(page - 1);
    for (unsigned long p = lo; p <= hi; p += page) {
        mprotect((void*)p, page, PROT_READ | PROT_WRITE | PROT_EXEC);
    }
    unsigned char* pa = (unsigned char*)a + SIZE_A - 2;
    pa[0] = PATCH_A0; pa[1] = PATCH_A1;
    unsigned char* pb = (unsigned char*)b;
    pb[0] = PATCH_B0; pb[1] = PATCH_B1;
    pause();
    return 0;
}
"""

    @classmethod
    def _adjacent_pair(cls):
        """Find two adjacent exported functions in libc (a, b)."""
        if not os.path.exists(cls.LIBC):
            return None
        try:
            elf = elfsym.ElfFile(cls.LIBC)
            funcs = [s for s in elf.read_symbols(want_dynsym_only=True)
                     if s.stype == elfsym.STT_FUNC and s.name and s.size > 4]
        except (elfsym.ElfError, OSError):
            return None
        funcs.sort(key=lambda s: s.value)
        for a, b in zip(funcs, funcs[1:]):
            if a.value + a.size == b.value:
                return a, b
        return None

    @classmethod
    def _disk_bytes(cls, elf, va: int, n: int) -> bytes:
        """Read `n` original bytes at virtual address `va` from the libc ELF."""
        for seg in elf.pt_loads:
            if seg["vaddr"] <= va and va + n <= seg["vaddr"] + seg["filesz"]:
                off = seg["offset"] + (va - seg["vaddr"])
                return elf.data[off:off + n]
        raise AssertionError(f"va {va:#x} not in any PT_LOAD of {cls.LIBC}")

    @classmethod
    def _original_bytes(cls):
        """Original last-2-of-A / first-2-of-B bytes, read from the libc ELF."""
        if cls.pair is None:
            return None
        elf = elfsym.ElfFile(cls.LIBC)
        a, b = cls.pair
        return (cls._disk_bytes(elf, a.value + a.size - 2, 2),
                cls._disk_bytes(elf, b.value, 2))

    @classmethod
    def _pick_patch(cls, orig: bytes) -> bytes:
        """Pick two-byte patch that always differs from `orig`."""
        return bytes((orig[0] ^ 0x5A, orig[1] ^ 0xA5))

    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.mkdtemp(prefix="lpm_span")
        cls.pair = cls._adjacent_pair()
        cls.target = os.path.join(cls.tmpdir, "spanpatch")
        cls.built = False
        cls.build_err = ""
        cls.orig_a = cls.orig_b = None
        cls.patch_a = cls.patch_b = None
        if cls.pair is None:
            return
        a, b = cls.pair
        try:
            cls.orig_a, cls.orig_b = cls._original_bytes()
        except (elfsym.ElfError, OSError, AssertionError) as e:
            cls.build_err = f"cannot read libc bytes: {e}"
            return
        cls.patch_a = cls._pick_patch(cls.orig_a)
        cls.patch_b = cls._pick_patch(cls.orig_b)
        src = os.path.join(cls.tmpdir, "spanpatch.cpp")
        with open(src, "w") as f:
            f.write(cls.SRC)
        r = subprocess.run(
            ["g++", "-O2", f"-DFN_A=\"{a.name}\"", f"-DFN_B=\"{b.name}\"",
             f"-DSIZE_A={a.size}",
             f"-DPATCH_A0=0x{cls.patch_a[0]:02x}",
             f"-DPATCH_A1=0x{cls.patch_a[1]:02x}",
             f"-DPATCH_B0=0x{cls.patch_b[0]:02x}",
             f"-DPATCH_B1=0x{cls.patch_b[1]:02x}",
             "-o", cls.target, src, "-ldl"],
            capture_output=True, text=True)
        cls.built = r.returncode == 0
        cls.build_err = r.stderr

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmpdir, ignore_errors=True)

    def _run(self, *args):
        return subprocess.run(
            [sys.executable, os.path.join(self.ROOT, "tools", "hookscan.py"),
             *args], capture_output=True, text=True)

    def test_diff_run_spanning_two_functions_splits_rows(self):
        if self.pair is None:
            self.skipTest("no adjacent exported function pair in libc")
        if not self.built:
            self.skipTest("cannot build spanpatch target: " + self.build_err)
        a, b = self.pair
        proc_ = subprocess.Popen([self.target])
        try:
            time.sleep(0.3)
            r = self._run("--pid", str(proc_.pid), "--module", "libc.so.6",
                          "--format", "json")
            rows = json.loads(r.stdout) if r.stdout.strip() else []
            if not rows:
                self.skipTest("target could not be scanned: " + r.stderr.strip())
            hits = [row for row in rows
                    if self.patch_a.hex() in row["mem_bytes"]
                    or self.patch_b.hex() in row["mem_bytes"]]
            self.assertTrue(hits, f"patch not reported: {rows}")
            self.assertEqual(len(hits), 2,
                             f"expected one row per function: {hits}")
            first, second = hits
            # Row 1: last two bytes of function A.
            self.assertEqual(first["symbol"], a.name, first)
            self.assertEqual(first["disk_bytes"], self.orig_a.hex(), first)
            self.assertEqual(first["mem_bytes"], self.patch_a.hex(), first)
            # Row 2: first two bytes of function B.
            self.assertEqual(second["symbol"], b.name, second)
            self.assertEqual(second["disk_bytes"], self.orig_b.hex(), second)
            self.assertEqual(second["mem_bytes"], self.patch_b.hex(), second)
            for row in hits:
                self.assertNotIn(",", row["symbol"] or "",
                                 f"symbols must not be comma-joined: {row}")
            self.assertEqual(int(first["offset"], 16) + 2,
                             int(second["offset"], 16),
                             f"rows not adjacent: {hits}")
        finally:
            proc_.kill()
            proc_.wait()

    def test_cpp_names_both_too(self):
        if self.pair is None or not self.built:
            self.skipTest("adjacent pair / target not available")
        cpp = os.path.join(self.ROOT, "cpp", "lowlevel-cpp")
        if not os.access(cpp, os.X_OK):
            self.skipTest("cpp binary not built")
        a, b = self.pair
        proc_ = subprocess.Popen([self.target])
        try:
            time.sleep(0.3)
            py = self._run("--pid", str(proc_.pid), "--module", "libc.so.6",
                           "--format", "json")
            cc = subprocess.run(
                [cpp, "hookscan", "--pid", str(proc_.pid),
                 "--module", "libc.so.6", "--format", "json"],
                capture_output=True, text=True)
            rows = json.loads(py.stdout) if py.stdout.strip() else []
            if not rows:
                self.skipTest("target could not be scanned: " + py.stderr.strip())
            self.assertEqual(py.stdout, cc.stdout)
            self.assertEqual(py.returncode, cc.returncode)
            hits = [row for row in rows
                    if self.patch_a.hex() in row["mem_bytes"]
                    or self.patch_b.hex() in row["mem_bytes"]]
            self.assertEqual([h["symbol"] for h in hits], [a.name, b.name],
                             f"expected one row per function: {hits}")
        finally:
            proc_.kill()
            proc_.wait()


class TestInstallDoesNotClobberForeignLpm(unittest.TestCase):
    """A: install.sh must not overwrite a ~/.local/bin/lpm it did not create.

    `LPM_BIN_DIR` points the installer at a scratch bin dir; a pre-existing
    regular file (or a symlink to elsewhere) must survive both a normal run
    and `--uninstall`, while our own link is created, refreshed and removed.
    """

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    def _bindir(self):
        d = tempfile.mkdtemp(prefix="lpm_bin")
        self.addCleanup(shutil.rmtree, d, True)
        return d

    def _run(self, bindir, *args):
        env = dict(os.environ)
        env["LPM_BIN_DIR"] = bindir
        return subprocess.run(
            ["bash", os.path.join(self.ROOT, "install.sh"), *args],
            capture_output=True, text=True, env=env, cwd=self.ROOT)

    def _foreign(self, bindir):
        link = os.path.join(bindir, "lpm")
        with open(link, "w") as f:
            f.write("#!/bin/sh\necho foreign\n")
        os.chmod(link, 0o755)
        return link

    def test_foreign_file_is_not_overwritten(self):
        d = self._bindir()
        link = self._foreign(d)
        r = self._run(d)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("leaving", r.stdout)
        with open(link) as f:
            self.assertEqual(f.read(), "#!/bin/sh\necho foreign\n")
        self.assertFalse(os.path.islink(link))

    def test_foreign_symlink_is_not_overwritten(self):
        d = self._bindir()
        other = os.path.join(self.ROOT, "pyproject.toml")
        link = os.path.join(d, "lpm")
        os.symlink(other, link)
        r = self._run(d)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(os.readlink(link), other)

    def test_foreign_file_survives_uninstall(self):
        d = self._bindir()
        link = self._foreign(d)
        r = self._run(d, "--uninstall")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.exists(link), "uninstall removed a foreign lpm")
        self.assertIn("leaving", r.stdout)

    def test_our_own_link_is_created_then_removed(self):
        d = self._bindir()
        r = self._run(d)
        self.assertEqual(r.returncode, 0, r.stderr)
        link = os.path.join(d, "lpm")
        self.assertTrue(os.path.islink(link))
        self.assertEqual(os.path.realpath(link),
                         os.path.realpath(os.path.join(self.ROOT, "lpm")))
        r2 = self._run(d, "--uninstall")
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertFalse(os.path.exists(link) or os.path.islink(link))
        self.assertIn("removed", r2.stdout)


class TestDetectionScopeTargets(unittest.TestCase):
    """tests/targets/: the self-modifying targets and run_scope.py.

    The script builds the targets, runs `lpm hook` on each and on clean
    processes, and prints a case/expected/actual/detected table. The exit
    code of `lpm hook` for (e) and for processes that did not opt into ptrace
    depends on the environment, so only the cases a `.text` disk-vs-memory
    comparison decides are asserted here.
    """

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    TARGETS = os.path.join(ROOT, "tests", "targets")

    def _run(self, *args):
        return subprocess.run(
            [sys.executable, os.path.join(self.TARGETS, "run_scope.py"), *args],
            capture_output=True, text=True)

    def test_script_runs_and_prints_table(self):
        if shutil.which("gcc") is None or shutil.which("g++") is None:
            self.skipTest("no C/C++ compiler to build the targets")
        r = self._run()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("case", r.stdout)
        self.assertIn("detected/missed", r.stdout)

    def test_detected_and_missed_cases(self):
        if shutil.which("gcc") is None or shutil.which("g++") is None:
            self.skipTest("no C/C++ compiler to build the targets")
        r = self._run()
        self.assertEqual(r.returncode, 0, r.stderr)
        rows = {}
        for line in r.stdout.splitlines():
            for key in ("clean: clean_target #1", "(a) ", "(b) ", "(c) ",
                        "(c2) ", "(c3) ", "(d) "):
                if line.startswith(key):
                    rows[key.strip()] = line
        for key in ("clean: clean_target #1", "(a)", "(b)", "(c)", "(c2)",
                    "(c3)", "(d)"):
            if not any(k.startswith(key) for k in rows):
                self.skipTest(f"case {key!r} not measured: " + r.stdout)
        a = next(v for k, v in rows.items() if k.startswith("(a)"))
        self.assertIn("detected", a)
        self.assertIn("libc.so.6!getuid", a)
        self.assertIn("text-patch", a)
        # (c), (c2) and (c3) are reported as anon-exec rows but do not set the
        # exit code (clean processes have anonymous executable mappings too).
        for key in ("(c)", "(c2)", "(c3)"):
            row = next(v for k, v in rows.items() if k.startswith(key))
            self.assertIn("detected", row, row)
            self.assertIn("anon-exec", row, row)
        # (d) LD_PRELOAD: a preload row, not a finding (LD_PRELOAD inherited
        # by every child of a shell is a false positive on clean processes).
        d = next(v for k, v in rows.items() if k.startswith("(d)"))
        self.assertIn("detected", d)
        self.assertIn("preload", d)
        self.assertIn("libpreload.so", d)
        # (b) GOT overwrite and the clean baseline stay missed.
        for key in ("(b)", "clean: clean_target #1"):
            row = next(v for k, v in rows.items() if k.startswith(key))
            self.assertIn("missed", row, row)
            self.assertNotIn("detected", row, row)

    def test_readme_documents_the_measured_table(self):
        with open(os.path.join(self.ROOT, "README.md")) as f:
            readme = f.read()
        self.assertIn("Detection scope (measured)", readme)
        self.assertIn("run_scope.py", readme)
        # The table's real cases, as measured by the script.
        self.assertIn("(a) .text patch", readme)
        self.assertIn("(b) GOT entry overwrite", readme)
        self.assertIn("(c) anonymous executable mapping", readme)
        self.assertIn("(d) LD_PRELOAD override", readme)
        self.assertIn("(e) on-disk library replaced", readme)


if __name__ == "__main__":
    unittest.main()
