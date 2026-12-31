"""Parse /proc/<pid>/maps and /proc/<pid>/smaps_rollup-style mappings."""

from __future__ import annotations

from dataclasses import dataclass
import os

PROC = "/proc"

PERM_INDEX = {"r": 0, "w": 1, "x": 2}


@dataclass
class Mapping:
    start: int
    end: int
    perms: str          # e.g. "r-xp"
    offset: int         # file offset
    dev: str
    inode: int
    pathname: str       # empty for anonymous

    @property
    def size(self) -> int:
        return self.end - self.start

    @property
    def readable(self) -> bool:
        return "r" in self.perms

    @property
    def writable(self) -> bool:
        return "w" in self.perms

    @property
    def executable(self) -> bool:
        return "x" in self.perms

    @property
    def is_private(self) -> bool:
        return self.perms.endswith("p")

    @property
    def is_anonymous(self) -> bool:
        # Anonymous: empty pathname, or special kernel pseudo-regions.
        return self.pathname == "" or self.pathname.startswith("[")

    def as_dict(self) -> dict:
        return {
            "start": self.start,
            "end": self.end,
            "size": self.size,
            "perms": self.perms,
            "offset": self.offset,
            "dev": self.dev,
            "inode": self.inode,
            "pathname": self.pathname,
            "anonymous": self.is_anonymous,
        }


def read_maps(pid: int, strict: bool = False) -> list[Mapping]:
    """Parse /proc/<pid>/maps.

    With strict=True, errors (missing/permission) are raised instead of being
    swallowed and returned as an empty list.
    """
    out: list[Mapping] = []
    try:
        with open(f"{PROC}/{pid}/maps", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.rstrip("\n")
                if not line:
                    continue
                out.append(_parse_line(line))
    except (FileNotFoundError, PermissionError, ProcessLookupError, OSError):
        if strict:
            raise
        return []
    return out


def _parse_line(line: str) -> Mapping:
    # address           perms offset  dev   inode   pathname
    # 00400000-00452000 r-xp 00000000 08:02 173521  /usr/bin/foo
    rest = line
    addr, _, rest = rest.partition(" ")
    perms, _, rest = rest.partition(" ")
    offset, _, rest = rest.partition(" ")
    dev, _, rest = rest.partition(" ")
    inode, _, rest = rest.partition(" ")
    pathname = rest.strip()
    start_s, _, end_s = addr.partition("-")
    try:
        start = int(start_s, 16)
        end = int(end_s, 16)
    except ValueError:
        start = end = 0
    try:
        off = int(offset, 16)
    except ValueError:
        off = 0
    try:
        ino = int(inode)
    except ValueError:
        ino = 0
    return Mapping(
        start=start, end=end, perms=perms, offset=off, dev=dev, inode=ino,
        pathname=pathname,
    )


def map_at(maps: list[Mapping], addr: int) -> Mapping | None:
    """Return the mapping containing addr."""
    for m in maps:
        if m.start <= addr < m.end:
            return m
    return None


def find_module(paths, module: str) -> tuple[str | None, list[str]]:
    """Pick the module matching `module` from `paths` (dict keys or list).

    Precedence: exact path match, then exact basename match. Only if neither
    exists, fall back to substring matching -- and only when it is unambiguous.
    Returns (path, candidates) where candidates is the non-empty list of
    possible matches when no unique selection could be made, else [].
    """
    paths = list(paths)
    exact = [p for p in paths if p == module]
    if len(exact) == 1:
        return exact[0], []
    base = [p for p in paths if os.path.basename(p) == module]
    if len(base) == 1:
        return base[0], []
    if len(exact) > 1:
        return None, exact
    if len(base) > 1:
        return None, base
    partial = [p for p in paths if module in p]
    if len(partial) == 1:
        return partial[0], []
    return None, partial


def module_ranges(pid: int, strict: bool = False,
                  executable_only: bool = False) -> dict[str, tuple[int, int]]:
    """Group contiguous mappings by pathname -> overall (min_start, max_end).

    Only file-backed mappings (pathname starting with '/') are considered
    modules/libraries. With executable_only=True a file is only included when
    at least one of its mappings is executable (a code module); data files
    that are merely mapped (e.g. locale archives, gconv caches) are skipped.
    """
    ranges: dict[str, tuple[int, int]] = {}
    exec_paths: set[str] = set()
    for m in read_maps(pid, strict=strict):
        if not m.pathname.startswith("/"):
            continue
        if m.executable:
            exec_paths.add(m.pathname)
        cur = ranges.get(m.pathname)
        if cur is None:
            ranges[m.pathname] = (m.start, m.end)
        else:
            ranges[m.pathname] = (min(cur[0], m.start), max(cur[1], m.end))
    if executable_only:
        ranges = {p: r for p, r in ranges.items() if p in exec_paths}
    return ranges
