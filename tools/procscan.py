#!/usr/bin/env python3
"""procscan - enumerate processes, parent chains, threads.

Usage:
  procscan.py                      # list all processes (table)
  procscan.py --name sshd          # filter by name
  procscan.py --pid 1234 --tree    # show parent chain & children
  procscan.py --json               # machine-readable output
"""

from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lowlevel import proc
from lowlevel.output import emit


FIELDS = ["pid", "ppid", "name", "user", "state", "threads", "exe", "cmdline"]


def render_rows(procs) -> list[dict]:
    rows = []
    for p in procs:
        d = p.as_dict()
        d["cmdline"] = p.cmdline_str
        rows.append(d)
    return rows


def cmd_list(args) -> int:
    if args.name:
        procs = proc.find_by_name(args.name)
    elif args.pid:
        p = proc.read_process(args.pid)
        if p is None:
            print(f"no such process: {args.pid}", file=sys.stderr)
            return 2
        procs = [p]
    else:
        procs = proc.all_processes()
    rows = render_rows(procs)
    emit(rows, FIELDS, fmt=args.format)
    return 0


def cmd_tree(args) -> int:
    table = {p.pid: p for p in proc.all_processes()}
    root = table.get(args.pid)
    if root is None:
        print(f"no such process: {args.pid}", file=sys.stderr)
        return 2
    chain = proc.ancestors(args.pid, table)
    kids = proc.children(args.pid, table.values())
    if args.format == "json":
        emit({
            "pid": args.pid,
            "chain": [{"pid": p.pid, "name": p.name, "exe": p.exe} for p in chain],
            "children": [{"pid": c.pid, "name": c.name, "exe": c.exe} for c in kids],
        }, [], fmt="json")
        return 0
    if args.format == "csv":
        rows = [{"role": "chain", "pid": p.pid, "name": p.name, "exe": p.exe}
                for p in chain]
        rows += [{"role": "child", "pid": c.pid, "name": c.name, "exe": c.exe}
                 for c in kids]
        emit(rows, ["role", "pid", "name", "exe"], fmt="csv")
        return 0
    print("Parent chain (leaf -> root):")
    for depth, p in enumerate(chain):
        indent = "  " * depth
        print(f"{indent}{p.pid} {p.name}  [{p.exe or '?'}]")
    if kids:
        print("\nChildren:")
        for c in kids:
            print(f"  {c.pid} {c.name}  [{c.exe or '?'}]")
    return 0


def cmd_threads(args) -> int:
    if proc.read_process(args.pid) is None:
        print(f"no such process: {args.pid}", file=sys.stderr)
        return 2
    threads = proc.read_threads(args.pid)
    rows = [t.as_dict() for t in threads]
    emit(rows, ["tid", "name", "state", "start_addr"], fmt=args.format)
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="procscan",
                                 description="Low-level process enumeration")
    ap.add_argument("--pid", type=int, help="select a specific process")
    ap.add_argument("--name", help="filter by process name (substring)")
    ap.add_argument("--tree", action="store_true",
                    help="show parent chain + children for --pid")
    ap.add_argument("--threads", action="store_true",
                    help="list threads for --pid")
    ap.add_argument("--format", choices=["table", "json", "csv"],
                    default="table")
    args = ap.parse_args(argv)

    if args.tree:
        if args.pid is None:
            ap.error("--tree requires --pid")
        return cmd_tree(args)
    if args.threads:
        if args.pid is None:
            ap.error("--threads requires --pid")
        return cmd_threads(args)
    return cmd_list(args)


if __name__ == "__main__":
    raise SystemExit(main())
