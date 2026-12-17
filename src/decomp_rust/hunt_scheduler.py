"""Risk-ranked, budgeted, resumable bug-hunt scheduler for verified functions (zero revision drift).

`accuracy_audit.hunt_partial_counterexamples` (fresh-seed stress on partial-coverage functions) and
`accuracy_audit.run_unmocked_integration_sweep` (Rust->Rust vs retail->retail with verified callees
un-mocked) are expensive, so historically they ran on a handful of functions (16 of 7,801 partials,
2 of 10,351 eligible callers). This module ranks every verified function by risk and spends a time
budget on the riskiest ones first, persisting progress so repeated runs continue where they left off.

Risk factors (each is recorded per function in the output):
  * `coverage.partial` of the replay fixture (untaken paths were never compared),
  * number of mocked callees (each mock hides callee behaviour),
  * footprint-diff findings from `footprint_audit.json` (Tool 2), weighted by confidence,
  * partially covered jump tables from `accuracy_audit.json` (`jump_tables.partial_switches`),
  * retail `cvtt*` truncations and scalar/packed float ops (IEEE edge cases),
  * retail body size.

A function+revision+verified-run is never hunted twice unless `force=True`; a new verified run of
the same function is hunted again. Counterexamples are re-run once to rule out flakes. Nothing is
enqueued and no fixture is modified. State/output: `.decomp-rust/hunt_schedule.json`.
"""
from __future__ import annotations

import json
import math
import os
import re
import sqlite3
import tempfile
import time
from contextlib import closing
from pathlib import Path

GENERATIONS = (6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16)
_CVTT_RE = re.compile(r"\bv?cvtt(?:s[sd]|p[sd])2(?:si|dq)\b")
_FLOAT_RE = re.compile(r"\bv?(?:add|sub|mul|div|sqrt|min|max|rcp|rsqrt|cvt[a-z0-9]*|u?comi|round|fmadd[0-9]*|fmsub[0-9]*)(?:s[sd]|p[sd])?\b")
_HARNESS_LIMIT_RE = re.compile(r"outside limit|No unmockable callees|requires deeper sub-callees")
_CONF_W = {"high": 30.0, "medium": 12.0, "low": 2.0}
STATE_NAME = "hunt_schedule.json"


def _load_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return {}


def _verified(root: Path) -> list[tuple[str, str, str, str]]:
    with closing(sqlite3.connect((root / "project.sqlite").resolve().as_uri() + "?mode=ro", uri=True)) as db:
        return db.execute(
            "SELECT name, run, revision, verdict FROM builds WHERE verdict IN ('replay_passed','binary_verified') "
            "GROUP BY name HAVING finished = MAX(finished)").fetchall()


def _asm_stats(root: Path) -> dict[str, tuple[int, int, int]]:
    out: dict[str, tuple[int, int, int]] = {}
    with closing(sqlite3.connect((root / "project.sqlite").resolve().as_uri() + "?mode=ro", uri=True)) as db:
        for name, size, asm in db.execute("SELECT name, size, assembly FROM symbols"):
            text = asm or ""
            out[str(name)] = (int(size or 0), len(_CVTT_RE.findall(text)), len(_FLOAT_RE.findall(text)))
    return out


def rank(project) -> list[dict]:
    """Return verified functions ordered by descending risk score with per-factor detail."""
    root = Path(project.root)
    rows = _verified(root)
    verified = {r[0] for r in rows}
    footprint = _load_json(root / "footprint_audit.json")
    fp_by_fn: dict[str, dict] = {}
    for item in footprint.get("flagged") or []:
        fp_by_fn[item["function"]] = item
    # Low-confidence findings are only in the per-function cache; read them if present.
    fp_cache = root / "cache" / "footprint"
    audit = _load_json(root / "accuracy_audit.json")
    jt = {j["function"]: j for j in ((audit.get("jump_tables") or {}).get("partial_switches") or [])}
    asm = _asm_stats(root)
    ranked: list[dict] = []
    for fn, run, revision, verdict in rows:
        try:
            spec = json.loads((root / "fixtures" / f"{fn}.json").read_text())
        except (OSError, ValueError):
            spec = {}
        cov = spec.get("coverage") or {}
        partial = bool(cov.get("partial"))
        mocks = (spec.get("contract") or {}).get("mock_callees") or {}
        internal_mocks = [m for m, mi in mocks.items() if not (mi or {}).get("is_import")]
        gen_ok = spec.get("kind") == "generated" and spec.get("generation") in GENERATIONS
        size, cvtt, flt = asm.get(fn, (int(spec.get("size") or 0), 0, 0))
        fp_score = 0.0
        fp_kinds: list[str] = []
        fp_item = fp_by_fn.get(fn)
        if fp_item is None and fp_cache.is_dir():
            rec = _load_json(fp_cache / f"{fn}.json")
            if rec.get("run") == run:
                fp_item = {"findings": [f for f in rec.get("findings") or [] if f.get("confidence") != "suppressed"]}
        for f in (fp_item or {}).get("findings") or []:
            fp_score += _CONF_W.get(f.get("confidence"), 0.0)
            fp_kinds.append(f"{f.get('kind')}:{f.get('confidence')}")
        fp_score = min(fp_score, 60.0)
        jt_item = jt.get(fn)
        factors = {
            "partial": 40.0 if partial else 0.0,
            "mocks": 4.0 * min(len(mocks), 12),
            "footprint": fp_score,
            "jump_table": (15.0 + min(10.0, math.log2(1 + int(jt_item.get("arms") or 0)))) if jt_item else 0.0,
            "cvtt": 6.0 * min(cvtt, 4),
            "float": min(10.0, 1.5 * math.log2(1 + flt)),
            "size": min(12.0, 2.0 * math.log2(1 + size / 64.0)),
        }
        ranked.append({
            "function": fn, "run": run, "revision": revision, "verdict": verdict,
            "score": round(sum(factors.values()), 2), "factors": {k: round(v, 2) for k, v in factors.items() if v},
            "partial": partial, "mocks": len(mocks), "size": size, "cvtt": cvtt,
            "footprint": fp_kinds[:6],
            "hunt_eligible": gen_ok and partial,
            "unmocked_eligible": gen_ok and bool(internal_mocks) and all(m in verified for m in internal_mocks),
        })
    ranked.sort(key=lambda r: (-r["score"], r["function"]))
    for i, r in enumerate(ranked, 1):
        r["rank"] = i
    return ranked


def _key(r: dict) -> str:
    return f"{r['function']}:{r['revision']}:{r['run']}"


def _save(path: Path, state: dict) -> None:
    state["updated"] = round(time.time(), 2)
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False, suffix=".tmp") as tf:
        json.dump(state, tf, indent=1)
    os.replace(tf.name, path)


def run_schedule(project, *, budget_minutes: float = 10.0, force: bool = False, hunt_share: float = 0.7,
                 stress_cases: int = 160, batch: int = 2, dry_run: bool = False, log=None) -> dict:
    from . import accuracy_audit

    root = Path(project.root)
    path = root / STATE_NAME
    state = _load_json(path)
    state.setdefault("version", 1)
    state.setdefault("done", {})
    state.setdefault("counterexamples", [])
    state.setdefault("unmocked_failures", [])
    state.setdefault("runs", [])
    started = time.time()
    ranked = rank(project)
    rank_s = round(time.time() - started, 1)
    state["ranking"] = {
        "ranked_at": round(started, 2), "rank_s": rank_s, "verified": len(ranked),
        "hunt_eligible": sum(r["hunt_eligible"] for r in ranked),
        "unmocked_eligible": sum(r["unmocked_eligible"] for r in ranked),
        "top": [{k: r[k] for k in ("rank", "function", "score", "factors", "partial", "mocks", "size",
                                   "footprint", "hunt_eligible", "unmocked_eligible")} for r in ranked[:200]],
    }
    done = state["done"]

    def pending(kind: str) -> list[dict]:
        flag = "hunt_eligible" if kind == "hunt" else "unmocked_eligible"
        return [r for r in ranked if r[flag] and (force or kind not in done.get(_key(r), {}))]

    queue = {"hunt": pending("hunt"), "unmocked": pending("unmocked")}
    run_rec = {"started": round(started, 2), "budget_minutes": budget_minutes, "force": force,
               "hunted": [], "unmocked": [], "counterexamples": [], "unmocked_failures": [],
               "queue_at_start": {k: len(v) for k, v in queue.items()}}
    if dry_run:
        run_rec["dry_run"] = True
        state["runs"].append(run_rec)
        _save(path, state)
        return {"state": str(path), "ranking": {k: v for k, v in state["ranking"].items() if k != "top"},
                "top": state["ranking"]["top"][:15], "queue": run_rec["queue_at_start"]}

    state["runs"].append(run_rec)
    state["runs"] = state["runs"][-50:]
    deadline = started + budget_minutes * 60.0
    spent = {"hunt": 0.0, "unmocked": 0.0}
    share = {"hunt": hunt_share, "unmocked": 1.0 - hunt_share}
    by_fn = {r["function"]: r for r in ranked}

    def note(msg):
        if log:
            log(msg)

    while time.time() < deadline and (queue["hunt"] or queue["unmocked"]):
        kinds = [k for k in ("hunt", "unmocked") if queue[k] and share[k] > 0]
        if not kinds:
            break
        kind = min(kinds, key=lambda k: spent[k] / share[k])
        picks = [queue[kind].pop(0) for _ in range(min(batch, len(queue[kind])))]
        names = [r["function"] for r in picks]
        t0 = time.time()
        if kind == "hunt":
            try:
                res = accuracy_audit.hunt_partial_counterexamples(
                    project, limit=len(names), stress_cases=stress_cases, functions=names)
            except Exception as exc:
                res = {"per_function": [{"function": n, "status": "error", "detail": str(exc)[-300:]} for n in names]}
            seen = set()
            for pf in res.get("per_function") or []:
                fn = pf["function"]
                seen.add(fn)
                status = pf["status"]
                entry = {"function": fn, "rank": by_fn[fn]["rank"], "score": by_fn[fn]["score"], "status": status}
                if status == "counterexample":
                    # Re-run once to rule out a flake before reporting it.
                    try:
                        again = accuracy_audit.hunt_partial_counterexamples(
                            project, limit=1, stress_cases=stress_cases, functions=[fn])
                        st2 = ((again.get("per_function") or [{}])[0]).get("status")
                    except Exception:
                        st2 = "error"
                    entry["confirmed"] = st2 == "counterexample"
                    entry["detail"] = pf.get("detail", "")
                    entry["kind"] = ("behaviour_mismatch" if "mismatch" in entry["detail"].lower()
                                     else "harness_error")  # e.g. Unicorn unmapped read: triage before blaming Rust
                    cx = {"function": fn, "run": by_fn[fn]["run"], "revision": by_fn[fn]["revision"],
                          "confirmed": entry["confirmed"], "kind": entry["kind"], "detail": entry["detail"], "found": round(time.time(), 2)}
                    run_rec["counterexamples"].append(cx)
                    state["counterexamples"].append(cx)
                elif pf.get("detail"):
                    entry["detail"] = pf["detail"][-200:]
                run_rec["hunted"].append(entry)
                if status in ("tested", "counterexample"):
                    done.setdefault(_key(by_fn[fn]), {})["hunt"] = {"status": status, "at": round(time.time(), 2)}
                else:
                    # errors/timeouts are recorded but not marked done, so a later run retries them
                    done.setdefault(_key(by_fn[fn]), {})["hunt_attempts"] = (
                        done.get(_key(by_fn[fn]), {}).get("hunt_attempts", 0) + 1)
                    if done[_key(by_fn[fn])]["hunt_attempts"] >= 2:
                        done[_key(by_fn[fn])]["hunt"] = {"status": status, "at": round(time.time(), 2)}
            for fn in names:
                if fn not in seen:  # filtered out by the hunt itself (no fixture / generation)
                    run_rec["hunted"].append({"function": fn, "status": "ineligible"})
                    done.setdefault(_key(by_fn[fn]), {})["hunt"] = {"status": "ineligible", "at": round(time.time(), 2)}
        else:
            try:
                res = accuracy_audit.run_unmocked_integration_sweep(project, limit=len(names), functions=names)
            except Exception as exc:
                res = {"per_function": {n: "error" for n in names}, "failed": [], "error": str(exc)[-300:]}
            per = res.get("per_function") or {}
            fails = {f.get("function"): f.get("detail", "") for f in res.get("failed") or []}
            for fn in names:
                status = per.get(fn, "ineligible")
                entry = {"function": fn, "rank": by_fn[fn]["rank"], "score": by_fn[fn]["score"], "status": status}
                if status == "failed" and _HARNESS_LIMIT_RE.search(fails.get(fn, "")):
                    status = entry["status"] = "unsupported"  # harness refused (e.g. callee > 4096 B), not a mismatch
                    entry["detail"] = fails.get(fn, "")[-200:]
                if status == "failed":
                    entry["detail"] = fails.get(fn, "")
                    fx = {"function": fn, "run": by_fn[fn]["run"], "detail": entry["detail"], "found": round(time.time(), 2)}
                    run_rec["unmocked_failures"].append(fx)
                    state["unmocked_failures"].append(fx)
                run_rec["unmocked"].append(entry)
                if status != "error":
                    done.setdefault(_key(by_fn[fn]), {})["unmocked"] = {"status": status, "at": round(time.time(), 2)}
        spent[kind] += time.time() - t0
        note(f"{kind}: {names} in {time.time() - t0:.1f}s (left {max(0, deadline - time.time()):.0f}s)")
        run_rec["elapsed_s"] = round(time.time() - started, 1)
        run_rec["spent_s"] = {k: round(v, 1) for k, v in spent.items()}
        _save(path, state)

    run_rec["elapsed_s"] = round(time.time() - started, 1)
    run_rec["spent_s"] = {k: round(v, 1) for k, v in spent.items()}
    run_rec["queue_left"] = {k: len(v) for k, v in queue.items()}
    state["totals"] = {
        "hunted": sum(1 for v in done.values() if "hunt" in v and v["hunt"]["status"] in ("tested", "counterexample")),
        "unmocked_tested": sum(1 for v in done.values() if v.get("unmocked", {}).get("status") in ("passed", "failed")),
        "counterexamples": len(state["counterexamples"]),
        "confirmed_counterexamples": sum(1 for c in state["counterexamples"] if c.get("confirmed")),
        "confirmed_behaviour_mismatches": sum(1 for c in state["counterexamples"]
                                              if c.get("confirmed") and c.get("kind") == "behaviour_mismatch"),
        "unmocked_failures": len(state["unmocked_failures"]),
    }
    _save(path, state)
    return {
        "state": str(path),
        "rank_s": rank_s,
        "elapsed_s": run_rec["elapsed_s"],
        "spent_s": run_rec["spent_s"],
        "queue_at_start": run_rec["queue_at_start"],
        "queue_left": run_rec["queue_left"],
        "hunted": run_rec["hunted"],
        "unmocked": run_rec["unmocked"],
        "counterexamples": run_rec["counterexamples"],
        "unmocked_failures": run_rec["unmocked_failures"],
        "totals": state["totals"],
        "top": state["ranking"]["top"][:10],
    }


# ---------------------------------------------------------------------------
# CLI (`decomp-rust hunt-schedule --budget-minutes N`)
# ---------------------------------------------------------------------------
def register_cli(subs) -> None:
    cmd = subs.add_parser("hunt-schedule", help="Rank verified functions by bug risk and spend a time budget "
                          "running partial-coverage counterexample hunts and un-mocked integration sweeps (resumable)")
    cmd.add_argument("--budget-minutes", type=float, default=10.0)
    cmd.add_argument("--force", action="store_true", help="Re-hunt functions already hunted at this revision/run")
    cmd.add_argument("--hunt-share", type=float, default=0.7, help="Fraction of the budget for partial hunts")
    cmd.add_argument("--stress-cases", type=int, default=160)
    cmd.add_argument("--batch", type=int, default=2)
    cmd.add_argument("--dry-run", action="store_true", help="Rank and write the schedule without running anything")


def cli_run(project, a) -> dict:
    import sys
    return run_schedule(project, budget_minutes=a.budget_minutes, force=a.force, hunt_share=a.hunt_share,
                        stress_cases=a.stress_cases, batch=a.batch, dry_run=a.dry_run,
                        log=lambda m: print("hunt-schedule: " + m, file=sys.stderr, flush=True))
