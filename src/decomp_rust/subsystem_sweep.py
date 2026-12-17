"""Per-subsystem un-mocked call-tree sweep & partial-branch CEGAR bug hunter.

Targets active runtime subsystems (boot/init/streaming, rendering/GNM/textures,
UI/logos/Scaleform, audio/Wwise/AJM) to expose mock-hidden cross-function bugs
and unvisited-branch / legacy-fixture bugs at zero LLM token cost before
shipping hybrid ELF passes to Windows.
"""
from __future__ import annotations

from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor, as_completed
import json
import os
from pathlib import Path
import tempfile
import time
from typing import Any

from . import accuracy_audit, cegar_harness, elf_image, replay_runtime, verifier

# Address-range + keyword classification tailored to CUSA00004 (inFAMOUS Second Son)
# active boot -> logos -> UI -> rendering -> audio runtime subsystems.
ACTIVE_SUBSYSTEMS: dict[str, dict[str, Any]] = {
    "boot_streaming": {
        "priority": 1,
        "description": "Boot/init, FIOS2 streaming, PlayGo, SaveData, UserService, TLS/threading/allocators",
        "vaddr_ranges": [
            (0x001B0000, 0x001E5000),  # FIOS2 / streaming / async IO
            (0x005B0000, 0x00620000),  # Core runtime / _start / allocators / engine init
            (0x00650000, 0x00675000),  # TLS / heap / threading / libc wrappers
        ],
        "keywords": ("fios", "playgo", "savedata", "userservice", "systemservice", "pthread", "mutex", "stream", "tls", "alloc", "jobworker"),
    },
    "rendering_gnm": {
        "priority": 2,
        "description": "GNM GPU driver, textures/tiling, shaders, command buffers, VideoOut",
        "vaddr_ranges": [
            (0x00010000, 0x00025000),  # Texture/surface helpers & render glue
            (0x00168000, 0x00180000),  # Texture streaming & compute dispatch
            (0x002E8000, 0x00310000),  # Render target & surface descriptors
            (0x0061C000, 0x00645000),  # GNM command buffers / shaders / texture tiling
            (0x007A0000, 0x007B8000),  # libSceGpuAddress / bank swizzle / subresource layout
        ],
        "keywords": ("gnm", "texture", "swizzle", "tile", "shader", "render", "videoout", "surface", "swapchain", "dcb", "ccb", "gpu"),
    },
    "ui_logos": {
        "priority": 3,
        "description": "Logos, splash, Scaleform/Flash UI, menus, MoviePlayer/VideoDec",
        "vaddr_ranges": [
            (0x00460000, 0x00520000),  # Frontend / logos / movie / UI controllers
            (0x00820000, 0x008A0000),  # Scaleform / Flash / UI widget & typography runtime
        ],
        "keywords": ("scaleform", "flash", "ui", "vshell", "logo", "splash", "movie", "videodec", "font", "hud", "menu", "widget"),
    },
    "audio_wwise": {
        "priority": 4,
        "description": "Wwise AK::BankManager / AK::EventManager, AudioOut, AJM ATRAC9/MP3",
        "vaddr_ranges": [
            (0x00675000, 0x007A0000),  # Wwise audio engine & AJM decoder wrappers
            (0x007B8000, 0x00820000),  # Audio DSP / mixers / banks
        ],
        "keywords": ("audio", "wwise", "bank", "atrac", "ajm", "sound", "voice", "mixer", "dsp", "pcm"),
    },
}


def _read_verified_source_fast(root: Path, ver_map: dict[str, str], fn: str) -> str | None:
    rid = ver_map.get(fn)
    if not rid:
        return None
    d = root / "runs" / fn / rid
    rs = d / "source.rs"
    if rs.is_file():
        return rs.read_text()
    cands = list(d.glob("*.rs"))
    return cands[0].read_text() if cands else None


def classify_active_subsystems(project) -> dict[str, list[str]]:
    """Assign verified functions to active runtime subsystems (ordered by priority)."""
    ver_map = accuracy_audit._latest_verified_map(project.root)
    syms = accuracy_audit._symbol_addr_size_map(project)
    buckets: dict[str, list[str]] = {name: [] for name in ACTIVE_SUBSYSTEMS}

    for fn in sorted(ver_map):
        info = syms.get(fn)
        if not info:
            continue
        va, _sz = info
        matched = None
        for sname, cfg in ACTIVE_SUBSYSTEMS.items():
            for lo, hi in cfg["vaddr_ranges"]:
                if lo <= va < hi:
                    matched = sname
                    break
            if matched:
                break
        if matched:
            buckets[matched].append(fn)
    return buckets


# Worker globals (initialized once per worker process for fast replay)
_W_PROJ: Any = None
_W_CACHE_DIR: Path | None = None
_W_VER_MAP: dict[str, str] | None = None


def _init_worker(project_root: str, cache_dir: str, ver_map: dict[str, str]) -> None:
    global _W_PROJ, _W_CACHE_DIR, _W_VER_MAP
    from .cli import Project
    _W_PROJ = Project(Path(project_root))
    _W_CACHE_DIR = Path(cache_dir)
    _W_VER_MAP = ver_map


def _get_or_compile_so(fn: str, spec: dict) -> Path:
    """Compile a verified function's Rust source to a cached .so (one compile per function)."""
    assert _W_PROJ is not None and _W_CACHE_DIR is not None and _W_VER_MAP is not None
    so_path = _W_CACHE_DIR / f"{fn}.so"
    if so_path.is_file():
        return so_path
    src = _read_verified_source_fast(_W_PROJ.root, _W_VER_MAP, fn)
    if not src:
        raise FileNotFoundError(f"Missing verified source for {fn}")
    # Compile to unique temp file then atomic rename so concurrent workers never collide
    tmp_dir = _W_CACHE_DIR / f"tmp_{fn}_{os.getpid()}"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    try:
        built = verifier._compile_so(_W_PROJ, tmp_dir, fn, src, spec, opt_level="O")
        os.replace(built, so_path)
    finally:
        for f in tmp_dir.glob("*"):
            try:
                f.unlink()
            except OSError:
                pass
        try:
            tmp_dir.rmdir()
        except OSError:
            pass
    return so_path


def _abi_class(ty: str | None) -> str:
    if not ty or ty == "void":
        return "void"
    if ty in ("f32", "f64", "__m128", "xmm", "vec"):
        return ty
    return "gp"


def _worker_unmock_one(fn: str, mock_callees: list[str]) -> dict[str, Any]:
    """Run un-mocked Retail->Retail vs Rust->Rust differential replay for one caller."""
    assert _W_PROJ is not None
    try:
        fx_path = _W_PROJ.root / "fixtures" / f"{fn}.json"
        spec = json.loads(fx_path.read_text())
        caller_so = _get_or_compile_so(fn, spec)
        unmock_map: dict[str, tuple[dict, Path]] = {}
        for cname in mock_callees:
            cfx = _W_PROJ.root / "fixtures" / f"{cname}.json"
            if not cfx.is_file():
                continue
            cspec = json.loads(cfx.read_text())
            if "address" not in cspec or "size" not in cspec or int(cspec["size"]) > 4096:
                continue
            try:
                cso = _get_or_compile_so(cname, cspec)
                unmock_map[cname] = (cspec, cso)
            except Exception:
                continue
        if not unmock_map:
            return {"function": fn, "status": "skipped", "reason": "no compilable callees"}
        res = verifier._run_unmocked_pair(_W_PROJ.data, spec, caller_so, unmock_map)
        return {
            "function": fn,
            "status": res["status"],
            "unmocked": sorted(unmock_map),
            "tested": res.get("tested", 0),
            "entries": res.get("entries", {}),
            "reason": res.get("reason", ""),
        }
    except Exception as exc:
        return {
            "function": fn,
            "status": "failed",
            "unmocked": sorted(mock_callees),
            "error": str(exc)[:600],
        }


def _worker_partial_hunt_one(fn: str) -> dict[str, Any]:
    """Synthesize a fresh Gen16 CEGAR fixture for a partial/legacy function and test existing Rust .so against it."""
    assert _W_PROJ is not None
    try:
        fx_path = _W_PROJ.root / "fixtures" / f"{fn}.json"
        old_spec = json.loads(fx_path.read_text())
        old_cov = old_spec.get("coverage") or {}
        old_gen = int(old_spec.get("generation") or 0)
        old_vis = int(old_cov.get("visited") or 0)
        old_edges = int(old_cov.get("branches") or 0)

        new_spec = cegar_harness.synthesize(_W_PROJ.data, fn)
        new_cov = new_spec.get("coverage") or {}
        new_vis = int(new_cov.get("visited") or 0)
        new_edges = int(new_cov.get("branches") or 0)
        old_rt = (old_spec.get("routines") or {}).get(fn) or {}
        new_rt = (new_spec.get("routines") or {}).get(fn) or {}

        old_args_c = [_abi_class(a) for a in (old_rt.get("args") or [])]
        new_args_c = [_abi_class(a) for a in (new_rt.get("args") or [])]
        old_ret_c = _abi_class(old_rt.get("returns"))
        new_ret_c = _abi_class(new_rt.get("returns"))

        # Flag real ABI drift (arg count/class change, or GP vs XMM return flip)
        if old_args_c != new_args_c or (
            old_ret_c != new_ret_c and not ({old_ret_c, new_ret_c} <= {"void", "gp"})
        ):
            return {
                "function": fn,
                "status": "abi_drift",
                "old_gen": old_gen,
                "old_abi": {"args": old_rt.get("args"), "returns": old_rt.get("returns")},
                "new_abi": {"args": new_rt.get("args"), "returns": new_rt.get("returns")},
                "old_cov": f"{old_vis}/{old_cov.get('instructions')} e={old_edges}/{old_cov.get('edges')}",
                "new_cov": f"{new_vis}/{new_cov.get('instructions')} e={new_edges}/{new_cov.get('edges')}",
            }

        # Skip replay if fresh synthesis didn't improve generation or coverage
        if old_gen >= 16 and new_vis <= old_vis and new_edges <= old_edges:
            return {"function": fn, "status": "unchanged", "old_gen": old_gen}

        new_spec["routines"][fn]["args"] = old_rt.get("args")
        new_spec["routines"][fn]["returns"] = old_rt.get("returns")
        so_path = _get_or_compile_so(fn, old_spec)
        try:
            replay_runtime.execute(_W_PROJ.data, new_spec, so_path)
            return {
                "function": fn,
                "status": "upgradable_pass",
                "old_gen": old_gen,
                "old_cov": f"{old_vis}/{old_cov.get('instructions')} e={old_edges}/{old_cov.get('edges')}",
                "new_cov": f"{new_vis}/{new_cov.get('instructions')} e={new_edges}/{new_cov.get('edges')}",
            }
        except Exception as exc:
            return {
                "function": fn,
                "status": "bug_found",
                "old_gen": old_gen,
                "old_cov": f"{old_vis}/{old_cov.get('instructions')} e={old_edges}/{old_cov.get('edges')}",
                "new_cov": f"{new_vis}/{new_cov.get('instructions')} e={new_edges}/{new_cov.get('edges')}",
                "error": str(exc)[:600],
            }
    except Exception as exc:
        return {"function": fn, "status": "synth_error", "error": str(exc)[:300]}


def run_subsystem_sweep(
    project,
    *,
    subsystems: list[str] | None = None,
    unmock_limit_per_subsys: int = 120,
    partial_limit_per_subsys: int = 40,
    workers: int = 6,
    report_path: Path | None = None,
) -> dict[str, Any]:
    """Run parallel un-mocked call-tree sweeps + partial-branch CEGAR hunts per active subsystem."""
    t0 = time.monotonic()
    ver_map = accuracy_audit._latest_verified_map(project.root)
    verified = set(ver_map)
    buckets = classify_active_subsystems(project)
    chosen = subsystems or sorted(ACTIVE_SUBSYSTEMS, key=lambda s: ACTIVE_SUBSYSTEMS[s]["priority"])

    report: dict[str, Any] = {
        "started_at": time.time(),
        "subsystems": {},
        "totals": {
            "unmock_passed": 0,
            "unmock_failed": 0,
            "unmock_skipped": 0,
            "partial_bugs_found": 0,
            "partial_abi_drift": 0,
            "partial_upgradable_pass": 0,
        },
        "all_unmock_failures": [],
        "all_partial_bugs": [],
        "all_abi_drifts": [],
    }

    cache_base = project.root / ".sweep_cache"
    cache_base.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="run_", dir=str(cache_base)) as cache_dir:
        with ProcessPoolExecutor(
            max_workers=workers,
            initializer=_init_worker,
            initargs=(str(project.root), cache_dir, ver_map),
        ) as pool:
            for sname in chosen:
                fns = buckets.get(sname) or []
                t_sub = time.monotonic()
                # Rank unmock candidates: prefer legacy gen<16, empty mock widths, or multiple verified mocked callees
                unmock_cands: list[tuple[int, str, list[str]]] = []
                partial_cands: list[tuple[int, str]] = []

                for fn in fns:
                    fx = project.root / "fixtures" / f"{fn}.json"
                    if not fx.is_file():
                        continue
                    try:
                        sp = json.loads(fx.read_text())
                    except Exception:
                        continue
                    if sp.get("kind") != "generated":
                        continue
                    gen = int(sp.get("generation") or 0)
                    cov = sp.get("coverage") or {}
                    mocks = [
                        mk["name"]
                        for mk in cov.get("mock_slots") or []
                        if mk.get("name") in verified and (project.root / "fixtures" / f"{mk['name']}.json").is_file()
                    ]
                    if mocks:
                        has_empty_w = any(not mk.get("widths") for mk in cov.get("mock_slots") or [] if mk.get("name") in mocks)
                        score = (0 if has_empty_w else 10) + (0 if gen < 16 else 5) - min(len(mocks), 4)
                        unmock_cands.append((score, fn, mocks))
                    if gen < 16 or cov.get("partial"):
                        # Prioritize smaller/medium functions with missing edges or legacy gen<16
                        sz = int(sp.get("size") or 0)
                        if 16 <= sz <= 1200:
                            pscore = (0 if gen < 16 else 10) + (0 if cov.get("partial") else 5) + sz // 100
                            partial_cands.append((pscore, fn))

                unmock_cands.sort(key=lambda x: (x[0], x[1]))
                partial_cands.sort(key=lambda x: (x[0], x[1]))
                sel_unmock = unmock_cands[:unmock_limit_per_subsys]
                sel_partial = partial_cands[:partial_limit_per_subsys]

                # Hunt A: Un-mocked call-tree sweep
                u_passed, u_failed, u_skipped = [], [], 0
                futs = {pool.submit(_worker_unmock_one, fn, mks): fn for _, fn, mks in sel_unmock}
                for fut in as_completed(futs):
                    r = fut.result()
                    st = r.get("status")
                    if st == "passed":
                        u_passed.append(r)
                    elif st == "failed":
                        u_failed.append(r)
                    else:
                        u_skipped += 1

                # Hunt B: Partial-branch & legacy CEGAR hunt
                p_bugs, p_drift, p_up, p_other = [], [], [], 0
                pfuts = {pool.submit(_worker_partial_hunt_one, fn): fn for _, fn in sel_partial}
                for fut in as_completed(pfuts):
                    r = fut.result()
                    st = r.get("status")
                    if st == "bug_found":
                        p_bugs.append(r)
                    elif st == "abi_drift":
                        p_drift.append(r)
                    elif st == "upgradable_pass":
                        p_up.append(r)
                    else:
                        p_other += 1

                sub_res = {
                    "description": ACTIVE_SUBSYSTEMS[sname]["description"],
                    "total_verified": len(fns),
                    "unmock_candidates": len(unmock_cands),
                    "unmock_tested": len(sel_unmock),
                    "unmock_passed": len(u_passed),
                    "unmock_failed": len(u_failed),
                    "unmock_skipped": u_skipped,
                    "unmock_failures": sorted(u_failed, key=lambda x: x["function"]),
                    "partial_candidates": len(partial_cands),
                    "partial_tested": len(sel_partial),
                    "partial_bugs_found": len(p_bugs),
                    "partial_abi_drift": len(p_drift),
                    "partial_upgradable_pass": len(p_up),
                    "partial_other": p_other,
                    "partial_bugs": sorted(p_bugs, key=lambda x: x["function"]),
                    "partial_abi_drifts": sorted(p_drift, key=lambda x: x["function"]),
                    "elapsed_s": round(time.monotonic() - t_sub, 2),
                }
                report["subsystems"][sname] = sub_res
                report["totals"]["unmock_passed"] += len(u_passed)
                report["totals"]["unmock_failed"] += len(u_failed)
                report["totals"]["unmock_skipped"] += u_skipped
                report["totals"]["partial_bugs_found"] += len(p_bugs)
                report["totals"]["partial_abi_drift"] += len(p_drift)
                report["totals"]["partial_upgradable_pass"] += len(p_up)
                for x in sub_res["unmock_failures"]:
                    report["all_unmock_failures"].append({"subsystem": sname, **x})
                for x in sub_res["partial_bugs"]:
                    report["all_partial_bugs"].append({"subsystem": sname, **x})
                for x in sub_res["partial_abi_drifts"]:
                    report["all_abi_drifts"].append({"subsystem": sname, **x})
                print(
                    f"[{sname}] unmock: {len(u_passed)} pass / {len(u_failed)} FAIL / {u_skipped} skip | "
                    f"partial/legacy: {len(p_bugs)} BUGS / {len(p_drift)} abi_drift / {len(p_up)} upgradable "
                    f"({sub_res['elapsed_s']}s)",
                    flush=True,
                )

    report["elapsed_s"] = round(time.monotonic() - t0, 2)
    out = report_path or (project.root / "linked-crate" / "subsystem_sweep_report.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2) + "\n")
    return report
