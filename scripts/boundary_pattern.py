#!/usr/bin/env python3
"""Pick a 4-byte pattern that straddles the 256 KB chunk boundary inside a
large libc mapping of the target, then print its hex. Used to deterministically
exercise the chunked-overlap logic of --scan-hex."""
import sys, json, os

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

pid = sys.argv[1]
maps = json.loads(
    os.popen(f"{sys.executable} {os.path.join(ROOT, 'tools', 'memscan.py')} --pid {pid} --format json").read()
)
big = [m for m in maps if m["size"] > 262144 and m["pathname"].endswith("libc.so.6")]
if not big:
    # No libc with a large mapping (e.g. statically linked or different libc):
    # fall back to the largest readable file-backed mapping with room for the
    # boundary offset.
    candidates = [m for m in maps if m["size"] > 0x40000 and m["pathname"]]
    if not candidates:
        sys.exit(1)
    big = sorted(candidates, key=lambda m: -m["size"])
big = big[0]
base = int(big["base"], 16)
off = 0x40000 - 2  # 2 bytes before the 256 KB boundary -> 4-byte pattern crosses it
with open(f"/proc/{pid}/mem", "rb") as f:
    f.seek(base + off)
    pat = f.read(4)
print(f"base={big['base']} pattern={pat.hex()}")
