"""Output helpers: table, json, csv."""

from __future__ import annotations

import csv
import json
import sys
from typing import Iterable, Sequence


def emit_table(rows: Sequence[dict], fields: Sequence[str], out=None) -> None:
    out = out or sys.stdout
    if not rows:
        return
    widths = {f: len(f) for f in fields}
    for r in rows:
        for f in fields:
            val = str(r.get(f, ""))
            widths[f] = max(widths[f], len(val))
    sep = "  "
    header = sep.join(f.ljust(widths[f]) for f in fields)
    out.write(header + "\n")
    out.write(sep.join("-" * widths[f] for f in fields) + "\n")
    for r in rows:
        line = sep.join(
            str(r.get(f, "")).ljust(widths[f]) for f in fields
        )
        out.write(line.rstrip() + "\n")


def emit_json(rows: Iterable[dict] | dict, out=None) -> None:
    out = out or sys.stdout
    json.dump(rows, out, indent=2, default=str)
    out.write("\n")


def emit_csv(rows: Sequence[dict], fields: Sequence[str], out=None) -> None:
    out = out or sys.stdout
    w = csv.DictWriter(out, fieldnames=list(fields), extrasaction="ignore")
    w.writeheader()
    for r in rows:
        w.writerow({f: r.get(f, "") for f in fields})


def emit(rows, fields, fmt: str = "table", out=None) -> None:
    try:
        if fmt == "json":
            emit_json(rows, out=out)
        elif fmt == "csv":
            emit_csv(rows, fields, out=out)
        else:
            emit_table(rows, fields, out=out)
    except BrokenPipeError:
        # Downstream closed the pipe (e.g. `tool ... | head`): exit quietly
        # instead of printing a traceback at interpreter shutdown.
        try:
            import os
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
            os.close(devnull)
        except OSError:
            pass
        raise SystemExit(0)
