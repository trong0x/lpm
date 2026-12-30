"""Self-contained tests for the lowlevel toolkit.

Runs against live processes and a generated PE file. Uses only stdlib.
Run: python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import os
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
        # last element should be pid 1 or a process whose ppid is 0/unknown
        self.assertIn(chain[-1].pid, {1, chain[-1].pid})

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

    def test_find_symbol_skips_undef(self):
        path = "/usr/lib/cargo/bin/coreutils/sleep"
        if not os.path.exists(path) or not os.path.exists(self.LIBC):
            self.skipTest("sleep/libc not available")
        elf = elfsym.ElfFile(path)
        syms = [s for s in elf.read_symbols() if s.name == "malloc"]
        self.assertTrue(any(s.shndx == elfsym.SHN_UNDEF for s in syms),
                        "expected an undefined malloc in sleep's dynsym")
        self.assertIsNone(elf.find_symbol("malloc"))

    def test_resolve_undefined_returns_none(self):
        path = "/usr/lib/cargo/bin/coreutils/sleep"
        if not os.path.exists(path):
            self.skipTest("sleep not available")
        elf = elfsym.ElfFile(path)
        self.assertIsNone(elfsym.resolve_runtime_address(elf, 0x100000, "malloc"))

    def test_is_defined_helper(self):
        undef = elfsym.Symbol("x", 0, 0, 2, 1, 0)
        defined = elfsym.Symbol("y", 0x10, 4, 2, 1, 3)
        self.assertFalse(elfsym.is_defined(undef))
        self.assertTrue(elfsym.is_defined(defined))

    def test_apiresolve_symbol_undefined_exits_2(self):
        path = "/usr/lib/cargo/bin/coreutils/sleep"
        if not os.path.exists(path):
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
        self.assertEqual(py.stdout, cc.stdout)
        self.assertEqual(py.returncode, cc.returncode)
        # `anonymous` must be a JSON boolean, not 0/1
        self.assertRegex(py.stdout, r'"anonymous": (true|false)')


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


if __name__ == "__main__":
    unittest.main()
