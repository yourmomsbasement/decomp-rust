"""Fast Parallel Blocker Triage & Root-Cause Classifier.

Replaces the opaque "Insufficient CEGAR harness cases" bucket with structured,
actionable root-cause clusters across BOTH:
  1. Preflight-blocked functions (`assignments.sqlite:preflight` with `error IS NOT NULL`)
  2. Paused open holds (`project.sqlite:holds` with `reason='pause'`)

Saves `.decomp-rust/blocker_triage.json` and enriches legacy generic preflight
errors in place so the dashboard's **Overview -> Replay blockers** table shows
exact root-cause sub-buckets immediately (zero frozen-file edits, zero drift).
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import closing
from pathlib import Path
from typing import Callable

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

from . import cegar_harness, gen15_synth as g15, general_synth as gs, library


def _normalize_cluster(reason: str) -> tuple[str, str]:
    """Map a raw preflight/CEGAR error string into `(cluster_label, fixability_tag)`."""
    r = (reason or "").strip().splitlines()[-1] if reason else "Unknown"
    low = r.lower()
    if "unsupported vex" in low or "unsupported ymm" in low or "avx-512" in low or "segmented vector" in low:
        m = re.search(r"\(([a-z0-9_]+)\)", low)
        if not m:
            m = re.search(r"(?:instruction|store|compare)\s+([a-z0-9_]+)", low)
        op = m.group(1) if m else "vex"
        return f"Unsupported VEX op ({op})", "frozen_vex"
    if "no observable effect" in low:
        return "CEGAR: early-exit / no observable effect", "cegar_harness"
    if "partial cases" in low:
        return "CEGAR: partial cases (<8 deterministic)", "cegar_harness"
    if "poison divergence" in low:
        m = re.search(r"\(([^)]+)\)", r)
        tag = m.group(1) if m else "state"
        return f"CEGAR: poison divergence ({tag})", "cegar_harness"
    if "missing indirect trampoline parity" in low:
        return "CEGAR: missing indirect trampoline parity", "cegar_harness"
    if "instruction bound" in low:
        return "CEGAR: instruction bound / loop", "cegar_harness"
    if "uc_err_write_prot" in low:
        m = re.search(r"@\s*([a-z0-9_?]+)", low)
        return f"CEGAR: UC_ERR_WRITE_PROT @ {m.group(1) if m else '?'}", "cegar_harness"
    if "read_unmapped" in low or "write_unmapped" in low:
        m = re.search(r"(READ_UNMAPPED|WRITE_UNMAPPED)(?:\s*\(([^)]+)\))?(?:\s*@\s*([a-z0-9_?]+))?", r)
        if m:
            cls = f" ({m.group(2)})" if m.group(2) else ""
            op = f" @ {m.group(3)}" if m.group(3) else ""
            return f"CEGAR: {m.group(1)}{cls}{op}", "cegar_harness"
        return "CEGAR: unmapped memory fault", "cegar_harness"
    if "fetch_unmapped" in low:
        return "CEGAR: UC_ERR_FETCH_UNMAPPED (indirect target)", "cegar_harness"
    if "insn_invalid" in low or "incomplete instruction decode" in low:
        return "Incomplete / invalid instruction decode", "frozen_runner"
    if "too many mocked callees" in low:
        return "Too many mocked callees", "cegar_harness"
    if "unmodeled entry state" in low:
        return "Unmodeled entry state", "frozen_runner"
    if "insufficient cegar" in low:
        return "CEGAR: uncategorized (pending triage)", "cegar_harness"
    return r[:85], "other"


def _fast_diagnose_function(project, fn: str, size: int | None) -> tuple[str, dict]:
    """Run a fast (<0.5s) diagnostic probe on a single blocked function to identify its exact root cause."""
    # 1. <1ms static check for known unsupported VEX mnemonics
    fast_err = cegar_harness.static_fast_check(project.data, fn, size)
    if fast_err:
        return fast_err, {"fast_static": True}

    # 2. Plan & run a single bounded CegarDemandPager seed + poison check (matching synthesis._register_cegar force_mock!)
    try:
        direct_callees = cegar_harness._extract_direct_call_names(project.data, fn, size)
        use_fm = direct_callees if (direct_callees and ((size or 0) > 256 or len(direct_callees) >= 2)) else ()
        spec = cegar_harness.plan(project.data, fn, size, force_mock=use_fm)
    except Exception as exc:
        return f"CEGAR blocked: plan failed ({type(exc).__name__}: {str(exc)[:60]})", {}

    rinfo = spec["routines"][fn]
    addr = rinfo["address"]
    fsize = rinfo["size"]
    try:
        from . import elf_image
        elf = elf_image.ElfImage.cached(project.data)
        blob = elf.read(addr, fsize) or b""
        ops = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(blob, addr))
    except Exception:
        ops = []
    op_by_pc = {o.address: o for o in ops}

    try:
        ref = g15.Guest15(project.data, spec, None, op_by_pc=op_by_pc)
    except Exception as exc:
        return f"CEGAR blocked: guest init ({type(exc).__name__}: {str(exc)[:60]})", {}

    slots = []
    for mname, minfo in sorted(spec["contract"].get("mock_callees", {}).items()):
        k = len(slots)
        w = tuple(minfo.get("widths") or (64,) * 6)
        ref.install_mock(minfo["address"], k, w, is_import=minfo.get("is_import", False))
        slots.append(dict(kind="mock", name=mname, addr=minfo["address"], widths=w, is_import=minfo.get("is_import", False)))

    pager = cegar_harness.CegarDemandPager(ref, spec, slots, {}, 0)
    gp_types = [t for t in ref.sig["args"] if t not in gs.FLOAT_BITS]
    fl_types = [t for t in ref.sig["args"] if t in gs.FLOAT_BITS]
    cand = {
        "seed": 1,
        "zero_bg": True,
        "global_mode": 0,
        "args": [0x30000000 + i * 0x200000 if a == "ptr" else 1 for i, a in enumerate(gp_types)],
        "floats": [0 for _ in fl_types],
        "writes": [],
        "tramp_rets": {str(k): 0 for k in range(len(slots) + 6)},
    }
    out, tr = pager.play_and_repair(cand, max_hops=10)
    meta = {
        "returns": rinfo.get("returns"),
        "args": len(rinfo.get("args") or []),
        "mocks": len(slots),
        "steps": len(ref.trace_log),
        "last_pc": hex(ref.trace_log[-1]) if ref.trace_log else "",
    }
    if out is None or not tr:
        if pager.last_vex_error:
            return f"CEGAR blocked: {pager.last_vex_error}", meta
        if pager.last_val_error:
            return f"CEGAR blocked: {pager.last_val_error}", meta
        if pager.last_uc_error:
            return f"CEGAR blocked: {pager.last_uc_error}", meta
        return "CEGAR blocked: no deterministic seed", meta

    cand_ok, o1, tr1, obs1 = cegar_harness._verify_deterministic(ref, slots, cand, set(op_by_pc), set(), set())
    if cand_ok is None:
        pdiff = getattr(ref, "_last_poison_diff", None) or "state"
        return f"CEGAR blocked: poison divergence ({pdiff})", meta
    if not obs1:
        return "CEGAR blocked: no observable effect (early-exit on default seed)", meta
    return "CEGAR blocked: partial cases (solvable seed exists; needs more diverse cases)", meta


def _triage_paused_holds(project) -> dict:
    """Group all open paused `project.sqlite:holds` by failure root cause and fixture generation."""
    st = project.status()
    groups: dict[str, dict] = {}
    total_open_holds = 0
    if not (project.root / "project.sqlite").is_file():
        return {"total": 0, "clusters": []}

    with closing(library.connect(project.root)) as store:
        rel = project.tooler.active()
        paused = [
            r[0]
            for r in store.execute(
                "SELECT name FROM holds WHERE reason='pause' AND release IS ?", (rel,)
            ).fetchall()
        ]
        open_paused = [fn for fn in paused if st.get(fn, {}).get("status") == "open"]
        total_open_holds = len(open_paused)

        for fn in open_paused:
            fp = project.root / "fixtures" / f"{fn}.json"
            sp = {}
            if fp.is_file():
                try:
                    sp = json.loads(fp.read_text())
                except (OSError, ValueError):
                    pass
            gen = sp.get("generation") or sp.get("kind") or "?"
            sz = int(sp.get("size") or 0)
            rdir = project.root / "runs" / fn
            runs = sorted(rdir.glob("run-*/result.json"), key=lambda q: q.stat().st_mtime_ns) if rdir.is_dir() else []
            last_verdict = ""
            last_detail = ""
            if runs:
                try:
                    rd = json.loads(runs[-1].read_text())
                    last_verdict = str(rd.get("verdict") or "")
                    last_detail = str(rd.get("detail") or "")
                except (OSError, ValueError):
                    pass
            dl = last_detail.lower()
            if "stress mismatch" in dl:
                cat, fix = "Hold: stress fuzz mismatch", "fixture_replan"
            elif "uc_err_write_prot" in dl:
                cat, fix = "Hold: UC_ERR_WRITE_PROT", "fixture_replan"
            elif "instruction bound" in dl:
                cat, fix = "Hold: instruction bound / infinite loop", "solver_hard"
            elif "mismatch in calls" in dl:
                cat, fix = "Hold: mock call sequence / arg mismatch", "solver_hard"
            elif "mismatch in memory" in dl:
                cat, fix = "Hold: memory output mismatch", "solver_hard"
            elif "mismatch in return" in dl:
                cat, fix = "Hold: return value mismatch", "solver_hard"
            elif last_verdict == "compile_failed":
                cat, fix = "Hold: Rust compile_failed (ABI / SIMD FFI)", "solver_hard"
            elif "sigsegv" in dl:
                cat, fix = "Hold: native runner SIGSEGV", "fixture_replan"
            else:
                cat, fix = f"Hold: {last_verdict or 'no runs'} (gen={gen})", "solver_hard"

            g = groups.setdefault(cat, {"category": cat, "fixability": fix, "count": 0, "sizes": [], "examples": []})
            g["count"] += 1
            if sz:
                g["sizes"].append(sz)
            if len(g["examples"]) < 4:
                g["examples"].append(
                    {"function": fn, "size": sz, "gen": gen, "detail": last_detail.splitlines()[-1][:140] if last_detail else last_verdict}
                )

    clusters = []
    for g in sorted(groups.values(), key=lambda x: -x["count"]):
        szs = sorted(g["sizes"])
        med = szs[len(szs) // 2] if szs else 0
        clusters.append(
            {
                "category": g["category"],
                "fixability": g["fixability"],
                "count": g["count"],
                "median_size": med,
                "examples": g["examples"],
            }
        )
    return {"total": total_open_holds, "clusters": clusters}


def load_triage_report(root: Path) -> dict | None:
    p = Path(root) / "blocker_triage.json"
    if not p.is_file():
        return None
    try:
        return json.loads(p.read_text())
    except (OSError, ValueError):
        return None


def run_blocker_triage(
    project,
    board,
    *,
    max_probe: int = 400,
    workers: int = 6,
    update_preflight: bool = True,
    progress: Callable[[str], None] | None = None,
) -> dict:
    """Run a parallel root-cause triage across all preflight-blocked functions and paused holds."""
    t0 = time.monotonic()
    with closing(board.connect()) as db:
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "preflight" not in tables:
            return {"ok": True, "preflight_total": 0, "clusters": [], "holds": {"total": 0, "clusters": []}, "elapsed_s": 0.0}
        has_syn = "synthesis" in tables
        has_ic = "inventory_check" in tables
        sql = (
            "SELECT p.name, "
            + ("COALESCE(ic.size, 0), " if has_ic else "0, ")
            + ("COALESCE(s.reason, p.error) " if has_syn else "p.error ")
            + "FROM preflight p "
            + ("LEFT JOIN synthesis s USING(name) " if has_syn else "")
            + ("LEFT JOIN inventory_check ic USING(name) " if has_ic else "")
            + "WHERE p.error IS NOT NULL ORDER BY p.name"
        )
        raw_blocked = db.execute(sql).fetchall()

    # Identify generic legacy entries that need a fast diagnostic probe
    to_probe: list[tuple[str, int]] = []
    classified: dict[str, tuple[str, int, dict]] = {}
    for fn, sz, reason in raw_blocked:
        r_str = str(reason or "")
        if "Insufficient CEGAR" in r_str or not r_str.strip():
            to_probe.append((fn, int(sz or 0)))
        else:
            classified[fn] = (r_str, int(sz or 0), {})

    probed_updates: list[tuple[str, str]] = []
    if to_probe:
        probe_slice = to_probe[:max_probe]
        if progress:
            progress(f"Triaging {len(probe_slice)} generic CEGAR blockers across {workers} threads…")
        with ThreadPoolExecutor(max_workers=max(1, min(workers, 8))) as pool:
            futs = {pool.submit(_fast_diagnose_function, project, fn, sz or None): (fn, sz) for fn, sz in probe_slice}
            for fut in as_completed(futs):
                fn, sz = futs[fut]
                try:
                    diag, meta = fut.result()
                except Exception as exc:
                    diag, meta = f"CEGAR blocked: probe error ({type(exc).__name__})", {}
                classified[fn] = (diag, sz, meta)
                probed_updates.append((diag, fn))
        # Any unprobed tail keeps its raw reason
        for fn, sz in to_probe[max_probe:]:
            classified[fn] = ("ValueError: Insufficient CEGAR harness cases", sz, {})

    # Persist refined root-cause labels into preflight (so Overview -> Replay blockers immediately improves!)
    if update_preflight and probed_updates:
        try:
            with closing(board.connect()) as db, db:
                db.executemany(
                    "UPDATE preflight SET error=? WHERE name=? AND error IS NOT NULL",
                    probed_updates,
                )
                if db.execute("SELECT 1 FROM sqlite_master WHERE name='synthesis'").fetchone():
                    db.executemany(
                        "UPDATE synthesis SET reason=? WHERE name=? AND reason LIKE '%Insufficient CEGAR%'",
                        probed_updates,
                    )
        except sqlite3.Error:
            pass

    # Aggregate into clean clusters
    clusters_map: dict[str, dict] = {}
    for fn, (reason, sz, meta) in classified.items():
        cat, fix = _normalize_cluster(reason)
        g = clusters_map.setdefault(
            cat, {"category": cat, "fixability": fix, "count": 0, "sizes": [], "examples": []}
        )
        g["count"] += 1
        if sz:
            g["sizes"].append(sz)
        if len(g["examples"]) < 4:
            g["examples"].append({"function": fn, "size": sz, "detail": reason[:140], **meta})

    clusters = []
    for g in sorted(clusters_map.values(), key=lambda x: -x["count"]):
        szs = sorted(g["sizes"])
        med = szs[len(szs) // 2] if szs else 0
        clusters.append(
            {
                "category": g["category"],
                "fixability": g["fixability"],
                "count": g["count"],
                "median_size": med,
                "examples": g["examples"],
            }
        )

    holds_rep = _triage_paused_holds(project)
    report = {
        "ok": True,
        "updated_at": time.time(),
        "elapsed_s": round(time.monotonic() - t0, 2),
        "preflight_total": len(raw_blocked),
        "probed_count": len(probed_updates),
        "fixable_in_cegar": sum(c["count"] for c in clusters if c["fixability"] == "cegar_harness"),
        "frozen_vex_total": sum(c["count"] for c in clusters if c["fixability"] == "frozen_vex"),
        "clusters": clusters,
        "holds": holds_rep,
    }

    dest = project.root / "blocker_triage.json"
    with tempfile.NamedTemporaryFile(dir=project.root, mode="w", delete=False) as tf:
        json.dump(report, tf, indent=2)
        tmp_n = tf.name
    os.replace(tmp_n, dest)
    return report
