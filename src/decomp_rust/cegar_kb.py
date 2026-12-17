"""Layer-1 Self-Learning CEGAR Callee Knowledge Base ($0 tokens, zero revision drift).

Learns empirically proven mock-callee behaviors across all existing and newly
synthesized fixtures and persists them to `.decomp-rust/cegar_kb.json`:
  - `returns_ptr`: callees whose return values are dereferenced as heap/object pointers
  - `out_writes`: stack/struct out-parameter offsets initialized by constructors/getters
  - `widths`: consensus trimmed GP argument widths
  - `common_rets`: frequent non-zero scalar return values (`1`, `-1`, `-2`, etc.)

Used by `cegar_harness.py` on hop 0 so multi-callee functions pre-seed known
engine helpers immediately instead of exhausting their hop/time budget.
"""
from __future__ import annotations

from collections import Counter
import json
import os
from pathlib import Path
import tempfile
import threading
import time

if __package__:
    from . import replay_runtime as rrt
else:
    import replay_runtime as rrt

_LOCK = threading.Lock()
_CACHE_PATH: Path | None = None
_CACHE_MTIME: float = -1.0
_CACHE_DATA: dict = {"version": 1, "callees": {}, "stats": {}}
_DIRTY_UPDATES = 0
_LAST_FLUSH = 0.0

_REPO_ROOT = Path(__file__).resolve().parents[2]
FRESH_PTR_SENTINEL = "__FRESH_PTR__"


def kb_path(root: Path | None = None) -> Path:
    if root is not None:
        return Path(root) / "cegar_kb.json"
    env_r = os.environ.get("DECOMP_PROJECT_ROOT", "").strip()
    if env_r:
        return Path(env_r) / "cegar_kb.json"
    return _REPO_ROOT / ".decomp-rust" / "cegar_kb.json"


def _load(root: Path | None = None) -> dict:
    global _CACHE_PATH, _CACHE_MTIME, _CACHE_DATA
    path = kb_path(root)
    with _LOCK:
        try:
            st = path.stat()
            mtime = st.st_mtime
        except OSError:
            if _CACHE_PATH != path:
                _CACHE_PATH = path
                _CACHE_MTIME = -1.0
                _CACHE_DATA = {"version": 1, "callees": {}, "stats": {}}
            return _CACHE_DATA
        if _CACHE_PATH == path and _CACHE_MTIME == mtime:
            return _CACHE_DATA
        try:
            data = json.loads(path.read_text())
            if isinstance(data, dict) and isinstance(data.get("callees"), dict):
                _CACHE_PATH = path
                _CACHE_MTIME = mtime
                _CACHE_DATA = data
                return _CACHE_DATA
        except (OSError, ValueError):
            pass
        return _CACHE_DATA


def _save_atomic(path: Path, data: dict) -> None:
    global _CACHE_PATH, _CACHE_MTIME, _CACHE_DATA
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=path.parent, prefix=".cegar_kb.", suffix=".tmp", mode="w", delete=False
        ) as tf:
            json.dump(data, tf, separators=(",", ":"))
            tmp_path = tf.name
        os.replace(tmp_path, path)
        _CACHE_PATH = path
        _CACHE_MTIME = path.stat().st_mtime
        _CACHE_DATA = data
    except OSError:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def get_callee_hint(name: str, root: Path | None = None) -> dict | None:
    """Return high-confidence learned mock-behavior hints for `name`, or None."""
    data = _load(root)
    rec = data.get("callees", {}).get(name)
    if not isinstance(rec, dict):
        return None
    calls = int(rec.get("calls") or 0)
    if calls < 1:
        return None
    ptr_ret = int(rec.get("ptr_ret") or 0)
    # Require >=2 observations and >=60% pointer-return rate before pre-seeding a pointer return
    returns_ptr = (ptr_ret >= 2 and (ptr_ret / max(1, calls)) >= 0.60)
    # Out-writes observed in >=2 distinct fixtures (or >=1 when calls <= 2 and scalar zero init)
    out_writes = []
    for item in rec.get("out_writes") or ():
        if not isinstance(item, list) or len(item) < 5:
            continue
        ai, off, w, val, cnt = item[0], item[1], item[2], item[3], item[4]
        if cnt >= 2 or (cnt >= 1 and val == 0 and w in (1, 2, 4, 8)):
            out_writes.append([int(ai), int(off), int(w), val])
        if len(out_writes) >= 6:
            break
    widths = rec.get("widths")
    if isinstance(widths, list) and all(isinstance(x, int) for x in widths):
        widths_t = tuple(widths)
    else:
        widths_t = None
    common_rets = [int(v) for v in (rec.get("common_rets") or ()) if isinstance(v, int)][:4]
    if not returns_ptr and not out_writes and not common_rets:
        return None
    return {
        "returns_ptr": returns_ptr,
        "widths": widths_t,
        "out_writes": out_writes,
        "common_rets": common_rets,
        "calls": calls,
    }


def _extract_from_fixture_cases(mock_slots: list[dict], cases: list[dict]) -> dict[str, dict]:
    """Extract per-callee observed behaviors from a single fixture's `mock_slots` + `cases`."""
    per_callee: dict[str, dict] = {}
    if not mock_slots or not cases:
        return per_callee
    by_id = {}
    for idx, sl in enumerate(mock_slots):
        if sl.get("kind", "mock") != "mock":
            continue
        name = sl.get("name")
        if not name:
            continue
        sid = str(sl.get("id", idx))
        by_id[sid] = (name, sl.get("widths"))
    if not by_id:
        return per_callee

    for sid, (name, widths) in by_id.items():
        saw_ptr = False
        scalar_rets = Counter()
        mow_seen: dict[tuple, int] = {}
        for c in cases:
            tr = (c.get("tramp_rets") or {}).get(sid)
            vals = tr if isinstance(tr, list) else ([tr] if isinstance(tr, int) else [])
            for v in vals:
                if not isinstance(v, int):
                    continue
                if rrt.is_arena_addr(v):
                    saw_ptr = True
                elif v != 0 and not (rrt.TRAMPOLINE_BASE <= v < rrt.TRAMPOLINE_BASE + 0x200000):
                    scalar_rets[v] += 1
            mow_entries = (c.get("mock_out_writes") or {}).get(sid) or ()
            for e in mow_entries:
                if isinstance(e, list) and len(e) >= 4:
                    ai, off, w, val = int(e[0]), int(e[1]), int(e[2]), e[3]
                    if 0 <= ai <= 5 and 0 <= off < 0x400 and w in (1, 2, 4, 8):
                        norm_v = FRESH_PTR_SENTINEL if (isinstance(val, int) and rrt.is_arena_addr(val)) else int(val)
                        mow_seen[(ai, off, w, norm_v)] = 1
        per_callee[name] = {
            "saw_ptr": saw_ptr,
            "widths": list(widths) if isinstance(widths, (list, tuple)) else None,
            "scalar_rets": [v for v, _ in scalar_rets.most_common(3)],
            "out_writes": list(mow_seen.keys())[:8],
        }
    return per_callee


def _merge_callee_obs(callees: dict, obs: dict[str, dict]) -> bool:
    changed = False
    for name, o in obs.items():
        rec = callees.get(name)
        if not isinstance(rec, dict):
            rec = {"calls": 0, "ptr_ret": 0, "widths": None, "out_writes": [], "common_rets": []}
            callees[name] = rec
            changed = True
        rec["calls"] = int(rec.get("calls") or 0) + 1
        if o["saw_ptr"]:
            rec["ptr_ret"] = int(rec.get("ptr_ret") or 0) + 1
            changed = True
        if o["widths"] is not None:
            cur_w = rec.get("widths")
            if cur_w is None or len(o["widths"]) < len(cur_w):
                rec["widths"] = o["widths"]
                changed = True
        if o["out_writes"]:
            ow_map = {
                (e[0], e[1], e[2], e[3]): int(e[4])
                for e in (rec.get("out_writes") or ())
                if isinstance(e, list) and len(e) >= 5
            }
            for k in o["out_writes"]:
                ow_map[k] = ow_map.get(k, 0) + 1
                changed = True
            top_ow = sorted(ow_map.items(), key=lambda kv: (-kv[1], kv[0][0], kv[0][1]))[:8]
            rec["out_writes"] = [[k[0], k[1], k[2], k[3], cnt] for k, cnt in top_ow]
        if o["scalar_rets"]:
            cur_r = list(rec.get("common_rets") or ())
            for v in o["scalar_rets"]:
                if v not in cur_r:
                    cur_r.append(v)
                    changed = True
            rec["common_rets"] = cur_r[:4]
    return changed


def record_success(spec: dict, slots: list[dict], cases: list[dict], root: Path | None = None) -> None:
    """Incrementally learn callee mock profiles from a newly succeeded CEGAR discovery."""
    global _DIRTY_UPDATES, _LAST_FLUSH
    try:
        mock_slots = [
            {"id": k, "kind": "mock", "name": sl["name"], "widths": list(sl.get("widths") or ())}
            for k, sl in enumerate(slots)
            if sl.get("kind") == "mock" and sl.get("name")
        ]
        if not mock_slots:
            return
        obs = _extract_from_fixture_cases(mock_slots, cases)
        if not obs:
            return
        data = _load(root)
        with _LOCK:
            changed = _merge_callee_obs(data.setdefault("callees", {}), obs)
            if not changed:
                return
            _DIRTY_UPDATES += 1
            st = data.setdefault("stats", {})
            st["online_updates"] = int(st.get("online_updates") or 0) + 1
            st["updated_at"] = round(time.time(), 1)
            st["callee_count"] = len(data["callees"])
            now = time.monotonic()
            if _DIRTY_UPDATES >= 5 or (now - _LAST_FLUSH) >= 15.0:
                _DIRTY_UPDATES = 0
                _LAST_FLUSH = now
                _save_atomic(kb_path(root), data)
    except Exception:
        pass


def bootstrap_from_fixtures(root: Path) -> dict:
    """Scan all existing fixtures in `root/fixtures` to build/refresh `.decomp-rust/cegar_kb.json`."""
    t0 = time.monotonic()
    fdir = Path(root) / "fixtures"
    callees: dict[str, dict] = {}
    scanned = 0
    with_mocks = 0
    if fdir.is_dir():
        for fp in fdir.glob("func_*.json"):
            scanned += 1
            try:
                raw = fp.read_bytes()
                if b'"mock_slots"' not in raw:
                    continue
                sp = json.loads(raw)
            except (OSError, ValueError):
                continue
            cov = sp.get("coverage") or {}
            mslots = cov.get("mock_slots") or []
            cases = sp.get("cases") or []
            if not mslots or not cases:
                continue
            with_mocks += 1
            obs = _extract_from_fixture_cases(mslots, cases)
            if obs:
                _merge_callee_obs(callees, obs)

    ptr_callees = sum(
        1 for r in callees.values()
        if int(r.get("ptr_ret") or 0) >= 2 and (r["ptr_ret"] / max(1, r["calls"])) >= 0.60
    )
    ow_callees = sum(1 for r in callees.values() if r.get("out_writes"))
    elapsed = round(time.monotonic() - t0, 2)
    data = {
        "version": 1,
        "callees": callees,
        "stats": {
            "fixtures_scanned": scanned,
            "fixtures_with_mocks": with_mocks,
            "callee_count": len(callees),
            "ptr_return_callees": ptr_callees,
            "out_write_callees": ow_callees,
            "bootstrapped_s": elapsed,
            "updated_at": round(time.time(), 1),
        },
    }
    with _LOCK:
        _save_atomic(kb_path(root), data)
    return data["stats"]


def summary(root: Path | None = None) -> dict:
    data = _load(root)
    st = dict(data.get("stats") or {})
    callees = data.get("callees") or {}
    st.setdefault("callee_count", len(callees))
    st.setdefault(
        "ptr_return_callees",
        sum(1 for r in callees.values() if int(r.get("ptr_ret") or 0) >= 2 and (r["ptr_ret"] / max(1, r["calls"])) >= 0.60),
    )
    st.setdefault("out_write_callees", sum(1 for r in callees.values() if r.get("out_writes")))
    return st
