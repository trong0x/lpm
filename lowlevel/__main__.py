"""Unified entry point: `python3 -m lowlevel <tool> [args]`.

Tools live in ./tools and share ./lowlevel. This dispatcher just forwards to the
right tool module so everything is reachable through one command.
"""

from __future__ import annotations

import importlib
import os
import sys

TOOLS = ["procscan", "modscan", "apiresolve", "memscan", "importscan", "hookscan", "pescan"]


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help"):
        print("lowlevel <tool> [args]")
        print("tools:", ", ".join(TOOLS))
        print("pass --help to any tool for its options")
        return 0
    tool = argv[0]
    if tool not in TOOLS:
        print(f"unknown tool: {tool}", file=sys.stderr)
        print("available:", ", ".join(TOOLS), file=sys.stderr)
        # Same exit code as `lpm` (unknown command) and the C++ port: 2.
        return 2
    tools_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools")
    sys.path.insert(0, tools_dir)
    mod = importlib.import_module(tool)
    return mod.main(argv[1:])


if __name__ == "__main__":
    raise SystemExit(main())
