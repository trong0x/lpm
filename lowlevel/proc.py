"""Process discovery via /proc.

Everything here is read-only and defensive: processes can vanish at any moment
(race on /proc/<pid>), so every reader tolerates FileNotFoundError/PermissionError.
"""

from __future__ import annotations

import os
import pwd
from dataclasses import dataclass, field
from typing import Iterable

PROC = "/proc"


def _read_text(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except (FileNotFoundError, PermissionError, ProcessLookupError, OSError):
        return ""


def _read_text_checked(path: str) -> tuple[str | None, str]:
    """Read `path`; return (text, "") on success, or (None, reason) on error."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read(), ""
    except OSError as e:
        return None, str(e)


@dataclass
class ThreadInfo:
    tid: int
    name: str = ""
    state: str = ""
    start_addr: int | None = None

    def as_dict(self) -> dict:
        return {
            "tid": self.tid,
            "name": self.name,
            "state": self.state,
            "start_addr": self.start_addr,
        }


@dataclass
class ProcessInfo:
    pid: int
    ppid: int = 0
    name: str = ""
    state: str = ""
    uid: int = -1
    user: str = ""
    threads: int = 0
    tracer: int = 0
    exe: str = ""
    cwd: str = ""
    cmdline: list[str] = field(default_factory=list)
    starttime: int = 0

    @property
    def cmdline_str(self) -> str:
        return " ".join(self.cmdline)

    def as_dict(self) -> dict:
        return {
            "pid": self.pid,
            "ppid": self.ppid,
            "name": self.name,
            "state": self.state,
            "uid": self.uid,
            "user": self.user,
            "threads": self.threads,
            "tracer": self.tracer,
            "exe": self.exe,
            "cwd": self.cwd,
            "cmdline": self.cmdline,
            "starttime": self.starttime,
        }


def list_pids() -> list[int]:
    pids = []
    try:
        for entry in os.listdir(PROC):
            if entry.isdigit():
                pids.append(int(entry))
    except OSError:
        pass
    return sorted(pids)


def _parse_status_text(raw: str) -> dict:
    out: dict[str, str] = {}
    for line in raw.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            out[k.strip()] = v.strip()
    return out


def _parse_status(pid: int) -> dict:
    return _parse_status_text(_read_text(f"{PROC}/{pid}/status"))


def read_process_checked(pid: int) -> tuple[ProcessInfo | None, str]:
    """Like read_process, but returns (None, reason) if the process could not
    be read (missing or permission denied) so callers can report why."""
    status_text, reason = _read_text_checked(f"{PROC}/{pid}/status")
    if status_text is None:
        return None, reason
    return _read_process_from_status(pid, status_text), ""


def read_process(pid: int) -> ProcessInfo | None:
    """Read a single process. Returns None if it no longer exists."""
    return _read_process_from_status(pid, _read_text(f"{PROC}/{pid}/status"))


def _read_process_from_status(pid: int, status_text: str) -> ProcessInfo | None:
    status = _parse_status_text(status_text)
    if not status:
        return None
    info = ProcessInfo(pid=pid)
    info.name = status.get("Name", "")
    info.state = status.get("State", "").split()[0] if status.get("State") else ""
    try:
        info.ppid = int(status.get("PPid", "0"))
    except ValueError:
        info.ppid = 0
    try:
        info.threads = int(status.get("Threads", "0"))
    except ValueError:
        info.threads = 0
    try:
        info.tracer = int(status.get("TracerPid", "0"))
    except ValueError:
        info.tracer = 0
    try:
        info.uid = int(status.get("Uid", "-1").split()[0])
    except (ValueError, IndexError):
        info.uid = -1
    if info.uid >= 0:
        try:
            info.user = pwd.getpwuid(info.uid).pw_name
        except KeyError:
            info.user = str(info.uid)

    try:
        info.exe = os.readlink(f"{PROC}/{pid}/exe")
    except OSError:
        info.exe = ""
    try:
        info.cwd = os.readlink(f"{PROC}/{pid}/cwd")
    except OSError:
        info.cwd = ""

    raw_cmd = _read_text(f"{PROC}/{pid}/cmdline")
    if raw_cmd:
        parts = raw_cmd.split("\0")
        if parts and parts[-1] == "":
            parts.pop()
        info.cmdline = parts

    stat = _read_text(f"{PROC}/{pid}/stat")
    if stat:
        # stat format: pid (comm) state ppid ... ; comm may contain spaces, so
        # split on the LAST ')'.
        try:
            rparen = stat.rindex(")")
            rest = stat[rparen + 2:].split()
            # After removing "pid (comm) ", rest[0] is state (field 3) and
            # rest[19] is starttime (field 22), 0-based.
            if len(rest) > 19:
                info.starttime = int(rest[19])
        except (ValueError, IndexError):
            pass

    return info


def all_processes() -> list[ProcessInfo]:
    procs = []
    for pid in list_pids():
        p = read_process(pid)
        if p is not None:
            procs.append(p)
    return procs


def find_by_name(name: str) -> list[ProcessInfo]:
    lname = name.lower()
    return [p for p in all_processes() if lname in p.name.lower()]


def ancestors(pid: int, table: dict[int, ProcessInfo] | None = None) -> list[ProcessInfo]:
    """Return the chain [pid, parent, grandparent, ...] up to init."""
    table = table or {p.pid: p for p in all_processes()}
    chain: list[ProcessInfo] = []
    seen: set[int] = set()
    cur = pid
    while cur and cur not in seen:
        seen.add(cur)
        p = table.get(cur)
        if p is None:
            break
        chain.append(p)
        if cur == 1:
            break
        cur = p.ppid
    return chain


def children(pid: int, procs: Iterable[ProcessInfo]) -> list[ProcessInfo]:
    return [p for p in procs if p.ppid == pid]


def read_threads(pid: int) -> list[ThreadInfo]:
    out: list[ThreadInfo] = []
    task_dir = f"{PROC}/{pid}/task"
    try:
        tids = [e for e in os.listdir(task_dir) if e.isdigit()]
    except OSError:
        return out
    for tid in sorted(tids, key=int):
        ti = ThreadInfo(tid=int(tid))
        raw = _read_text(f"{task_dir}/{tid}/comm")
        ti.name = raw.strip()
        stat = _read_text(f"{task_dir}/{tid}/stat")
        if stat:
            try:
                rparen = stat.rindex(")")
                rest = stat[rparen + 2:].split()
                if rest:
                    ti.state = rest[0]
            except (ValueError, IndexError):
                pass
        out.append(ti)
    return out
