"""Measure rust_duet_claim_work payload size per function, before/after trimming.

Read-only: builds packets with library.packet() exactly like _claim_work does,
without leasing anything or touching readability_queue / duet_claims.

  PYTHONPATH=src .venv/bin/python scripts/measure_duet_payload.py --project .decomp-rust --polish 6 --convert 4
"""
from __future__ import annotations

import argparse
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from decomp_rust import library
from decomp_rust.cli import Project
from decomp_rust.duet_mcp import resolve_trim, trim_packet

VARIANTS = {
    "default": {},
    "asm=auto": {"asm": "auto"},
    "prior_pass=auto": {"prior_pass": "auto"},
    "rodata=short": {"rodata": "short"},
    "donors=auto": {"donors": "auto"},
    "lean": {"trim": "lean"},
}


def size(obj) -> int:
    # Same serialization the MCP server uses for tool results.
    return len(json.dumps(obj, separators=(",", ":")))


def field_sizes(pkt: dict) -> dict:
    return {k: size(v) for k, v in pkt.items()}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--project", default=".decomp-rust")
    ap.add_argument("--polish", type=int, default=6)
    ap.add_argument("--convert", type=int, default=4)
    ap.add_argument("--json", default="")
    a = ap.parse_args()
    root = Path(a.project).resolve()
    project = Project(root)

    sample: list[tuple[str, str]] = []
    with closing(sqlite3.connect(f"file:{root / 'assignments.sqlite'}?mode=ro", uri=True)) as db:
        if db.execute("SELECT 1 FROM sqlite_master WHERE name='readability_queue'").fetchone():
            for (fn,) in db.execute(
                "SELECT function FROM readability_queue ORDER BY priority DESC, score ASC, function ASC LIMIT ?",
                (a.polish,),
            ):
                sample.append((fn, "polish"))
    if a.convert:
        st = project.status()
        opens = [fn for fn, i in st.items() if i.get("status") == "open" and (root / "fixtures" / f"{fn}.json").is_file()]
        for fn in opens[: a.convert]:
            sample.append((fn, "convert"))

    rows = []
    totals = {k: 0 for k in VARIANTS}
    for fn, kind in sample:
        try:
            base = library.packet(project, fn, compact=True)
        except Exception as exc:  # noqa: BLE001
            print(f"skip {fn}: {exc}")
            continue
        base["duet_mode"] = kind
        row = {"function": fn, "kind": kind, "fields": field_sizes(base)}
        for name, kw in VARIANTS.items():
            pkt = json.loads(json.dumps(base))
            kw = dict(kw)
            trim_packet(pkt, resolve_trim(kw.pop("trim", "none"), **kw))
            row[name] = size(pkt)
            totals[name] += row[name]
        rows.append(row)

    rules_chars = 0
    try:
        from decomp_rust import duet_mcp
        import inspect
        src = inspect.getsource(duet_mcp.DuetMcpService._claim_work)
        rules_chars = len(src.split('"rules": (')[1].split("),")[0])
    except Exception:  # noqa: BLE001
        pass

    hdr = ["function", "kind"] + list(VARIANTS)
    print("| " + " | ".join(hdr) + " |")
    print("|" + "---|" * len(hdr))
    for r in rows:
        print("| " + " | ".join([r["function"], r["kind"]] + [f"{r[k]:,}" for k in VARIANTS]) + " |")
    print("| **total** | | " + " | ".join(f"**{totals[k]:,}**" for k in VARIANTS) + " |")
    if totals["default"]:
        print(f"\nlean saves {100 * (1 - totals['lean'] / totals['default']):.1f}% of packet chars "
              f"(+ ~{rules_chars} chars of rules text per claim call with include_rules=false)")
    agg: dict[str, int] = {}
    for r in rows:
        for k, v in r["fields"].items():
            agg[k] = agg.get(k, 0) + v
    print("\nLargest default fields across sample (chars):")
    for k, v in sorted(agg.items(), key=lambda kv: -kv[1])[:12]:
        print(f"  {k:24s} {v:>9,}")
    if a.json:
        Path(a.json).write_text(json.dumps({"rows": rows, "totals": totals, "fields": agg}, indent=2))


if __name__ == "__main__":
    main()
