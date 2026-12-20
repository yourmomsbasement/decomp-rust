"""Hot-swappable tool reloader with frozen-runner drift guard and epoch-based worker recycling.

Allows updating native Rust/C accelerators, hot-swappable Python tool modules, and web UI
assets directly from the live dashboard without restarting the app or aborting in-flight
LLM solver turns.

Safety guarantees:
  1. Frozen replay runners (general_synth, gen7..15_synth, replay_runtime, elf_image, etc.)
     are SHA-256 pinned at startup. Any modification blocks the hot-swap with an explicit
     drift warning so existing verified fixtures can never experience revision drift.
  2. Native binaries compile into staging files (`*.new.<pid>`) and swap atomically via
     `os.replace()` only after compilation succeeds; failures leave live binaries untouched.
  3. Python tool modules pass `py_compile` syntax validation before `importlib.reload()`.
  4. Persistent worker pools (`replay_pool`, `rust_accel`, `c_convert_v2`) track `tool_epoch`:
     idle workers recycle immediately and busy workers finish their active job cleanly before
     respawning with the updated code and binaries.
"""
from __future__ import annotations

import hashlib
import importlib
import os
import py_compile
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

_PKG_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _PKG_DIR.parents[1]
_WEB_DIR = _PKG_DIR / "web"

# Frozen verification modules: NEVER hot-reloaded; any edit triggers the drift guard.
FROZEN_RUNNER_FILES = (
    "authored.py",
    "call_fixture.py",
    "elf_image.py",
    "family_runtime.py",
    "gen7_synth.py",
    "gen8_synth.py",
    "gen9_synth.py",
    "gen10_synth.py",
    "gen11_synth.py",
    "gen12_synth.py",
    "gen13_synth.py",
    "gen14_synth.py",
    "gen15_synth.py",
    "general_synth.py",
    "generated_runner.py",
    "internal_fixture.py",
    "ps4_nids.py",
    "replay_runtime.py",
    "scalar_fixture.py",
    "universal_binary.py",
    "universal_vex.py",
    "vex_emu.py",
)

# Hot-swappable Python tool modules (reloadable in-place + via worker-epoch recycle).
HOT_PY_MODULES = (
    "replay_pool",
    "rust_accel",
    "acceleration",
    "cegar_kb",
    "abi_oracle",
    "vtable_oracle",
    "global_map",
    "calltree_fuzzer",
    "cegar_rules",
    "cegar_harness",
    "gen17_runner",
    "cegar_architect",
    "blocker_triage",
    "synthesis",
    "preflight_queue",
    "c_convert_v2",
    "crate_export",
    "polish_linker",
    "readability_polish",
    "windows_vulkan_port",
    "verifier",
    "concurrency_audit",
    "accuracy_audit",
    "solver",
    "library",
    "budget",
    "routing",
    "efficiency",
    "work",
    "local_mcp",
    "native_hw_runner",
    "c_donor_diff",
    "native_diff_v2",
)

# Core server files whose edits require a full process restart (never half-reloaded).
CORE_SERVER_FILES = (
    "dashboard.py",
    "team.py",
    "cli.py",
    "desktop.py",
    "providers.py",
)

# Web UI assets (already served with Cache-Control: no-store; changing these flags UI refresh).
WEB_ASSET_FILES = (
    "index.html",
    "app.js",
    "style.css",
    "upstream.css",
    "tokens.css",
)

# Native Rust & C accelerators built into src/decomp_rust/.
NATIVE_TARGETS = (
    {
        "name": "decomp_cegar_rs",
        "kind": "rust",
        "source": _REPO_ROOT / "native" / "decomp-cegar-rs" / "main.rs",
        "output": _PKG_DIR / "decomp_cegar_rs",
        "extra_flags": ["-l", "dl"],
    },
    {
        "name": "decomp_status_rs",
        "kind": "rust",
        "source": _REPO_ROOT / "native" / "decomp-status-rs" / "main.rs",
        "output": _PKG_DIR / "decomp_status_rs",
        "extra_flags": [],
    },
    {
        "name": "decomp_export_rs",
        "kind": "rust",
        "source": _REPO_ROOT / "native" / "decomp-export-rs" / "main.rs",
        "output": _PKG_DIR / "decomp_export_rs",
        "extra_flags": [],
    },
    {
        "name": "decomp_mcp_rs",
        "kind": "rust",
        "source": _REPO_ROOT / "native" / "decomp-mcp-rs" / "main.rs",
        "output": _PKG_DIR / "decomp_mcp_rs",
        "extra_flags": [],
    },
    {
        "name": "libnative_runner.so",
        "kind": "c_shared",
        "source": _PKG_DIR / "native_runner.c",
        "output": _PKG_DIR / "libnative_runner.so",
        "extra_flags": [],
    },
    {
        "name": "libabi_canary.so",
        "kind": "c_shared",
        "source": _PKG_DIR / "abi_canary.c",
        "output": _PKG_DIR / "libabi_canary.so",
        "extra_flags": [],
    },
)

_LOCK = threading.RLock()
_EPOCH = 1
_INITIALIZED = False
_FROZEN_SHAS: dict[str, str] = {}
_LOADED_PY_MTIMES: dict[str, tuple[int, int]] = {}
_LOADED_NATIVE_SRC: dict[str, tuple[int, int]] = {}
_LOADED_CORE_MTIMES: dict[str, tuple[int, int]] = {}
_LOADED_WEB_MTIMES: dict[str, tuple[int, int]] = {}
_LAST_UPDATE: dict = {
    "epoch": 1,
    "updated_at": None,
    "status": "idle",
    "message": "",
    "rebuilt_native": [],
    "reloaded_py": [],
    "recycled_workers": {},
    "ui_changed": False,
    "errors": [],
}
_STATUS_CACHE: tuple[float, dict] | None = None


def _file_sig(path: Path) -> tuple[int, int] | None:
    try:
        st = path.stat()
        return (st.st_mtime_ns, st.st_size)
    except OSError:
        return None


def _file_sha(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def _find_rustc() -> str:
    env_rustc = os.environ.get("RUSTC")
    if env_rustc and Path(env_rustc).is_file():
        return env_rustc
    which = shutil.which("rustc")
    if which:
        return which
    return "rustc"


def init_baseline() -> None:
    """Capture baseline mtimes and frozen-runner SHAs at app startup."""
    global _INITIALIZED
    with _LOCK:
        if _INITIALIZED:
            return
        for fname in FROZEN_RUNNER_FILES:
            p = _PKG_DIR / fname
            h = _file_sha(p)
            if h is not None:
                _FROZEN_SHAS[fname] = h
        for mod in HOT_PY_MODULES:
            sig = _file_sig(_PKG_DIR / f"{mod}.py")
            if sig is not None:
                _LOADED_PY_MTIMES[mod] = sig
        for spec in NATIVE_TARGETS:
            src: Path = spec["source"]
            out: Path = spec["output"]
            ssig = _file_sig(src)
            osig = _file_sig(out)
            # If output is missing or older than source at startup, mark as pending update.
            if ssig is not None and osig is not None and osig[0] >= ssig[0]:
                _LOADED_NATIVE_SRC[spec["name"]] = ssig
            else:
                _LOADED_NATIVE_SRC[spec["name"]] = (-1, -1)
        for fname in CORE_SERVER_FILES:
            sig = _file_sig(_PKG_DIR / fname)
            if sig is not None:
                _LOADED_CORE_MTIMES[fname] = sig
        for fname in WEB_ASSET_FILES:
            sig = _file_sig(_WEB_DIR / fname)
            if sig is not None:
                _LOADED_WEB_MTIMES[fname] = sig
        _INITIALIZED = True


def current_epoch() -> int:
    """Return the monotonic tool generation epoch used by worker pools."""
    return _EPOCH


def check_frozen_drift() -> list[str]:
    """Return any frozen replay runner filenames whose SHA-256 changed since startup."""
    init_baseline()
    drifted = []
    for fname, expected in _FROZEN_SHAS.items():
        cur = _file_sha(_PKG_DIR / fname)
        if cur != expected:
            drifted.append(fname)
    return drifted


def scan_changes() -> dict:
    """Inspect on-disk files vs loaded baseline without modifying anything."""
    init_baseline()
    native_changed: list[str] = []
    for spec in NATIVE_TARGETS:
        src: Path = spec["source"]
        out: Path = spec["output"]
        if not src.is_file():
            continue
        ssig = _file_sig(src)
        osig = _file_sig(out)
        loaded = _LOADED_NATIVE_SRC.get(spec["name"])
        if osig is None or ssig != loaded or (ssig is not None and osig[0] < ssig[0]):
            native_changed.append(spec["name"])

    py_changed: list[str] = []
    for mod in HOT_PY_MODULES:
        p = _PKG_DIR / f"{mod}.py"
        sig = _file_sig(p)
        if sig is not None and sig != _LOADED_PY_MTIMES.get(mod):
            py_changed.append(f"{mod}.py")

    web_changed: list[str] = []
    for fname in WEB_ASSET_FILES:
        sig = _file_sig(_WEB_DIR / fname)
        if sig is not None and sig != _LOADED_WEB_MTIMES.get(fname):
            web_changed.append(fname)

    core_changed: list[str] = []
    for fname in CORE_SERVER_FILES:
        sig = _file_sig(_PKG_DIR / fname)
        if sig is not None and sig != _LOADED_CORE_MTIMES.get(fname):
            core_changed.append(fname)

    frozen_drifted = check_frozen_drift()
    pending_count = len(native_changed) + len(py_changed) + len(web_changed)
    return {
        "epoch": _EPOCH,
        "pending_count": pending_count,
        "native_changed": native_changed,
        "py_changed": py_changed,
        "web_changed": web_changed,
        "core_changed": core_changed,
        "frozen_drifted": frozen_drifted,
        "restart_required": bool(core_changed),
        "last_update": dict(_LAST_UPDATE),
    }


def status_summary(*, force: bool = False) -> dict:
    """Short-TTL cached change summary suitable for inclusion in `GET /state`."""
    global _STATUS_CACHE
    now = time.monotonic()
    if not force and _STATUS_CACHE and (now - _STATUS_CACHE[0]) < 2.5:
        return _STATUS_CACHE[1]
    snap = scan_changes()
    _STATUS_CACHE = (now, snap)
    return snap


def _build_native_atomic(spec: dict) -> tuple[bool, str, float]:
    """Compile a native Rust/C target to a staging file and atomically swap it into place."""
    src: Path = spec["source"]
    out: Path = spec["output"]
    t0 = time.monotonic()
    if not src.is_file():
        return False, f"Source not found: {src}", 0.0
    staging = out.with_name(f".{out.name}.new.{os.getpid()}")
    try:
        if spec["kind"] == "rust":
            rustc = _find_rustc()
            cmd = [
                rustc,
                "--edition=2021",
                "-C",
                "opt-level=3",
                "-A",
                "warnings",
                str(src),
                "-o",
                str(staging),
                *spec.get("extra_flags", []),
            ]
        elif spec["kind"] == "c_shared":
            cc = shutil.which("gcc") or shutil.which("cc") or "cc"
            cmd = [cc, "-O3", "-shared", "-fPIC", str(src), "-o", str(staging)]
        else:
            return False, f"Unknown native kind: {spec['kind']}", 0.0

        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
        elapsed = time.monotonic() - t0
        if proc.returncode != 0 or not staging.is_file():
            staging.unlink(missing_ok=True)
            err = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()[-1200:]
            return False, err, elapsed

        # Quick executable sanity check for CLI binaries before atomic swap.
        if spec["kind"] == "rust":
            os.chmod(staging, 0o755)
            probe = subprocess.run([str(staging), "--help"], capture_output=True, text=True, timeout=5)
            # Binaries exit 0 or 2 on --help/usage; signals (<0) mean broken binary.
            if probe.returncode < 0:
                staging.unlink(missing_ok=True)
                return False, f"Sanity probe crashed with signal {-probe.returncode}", elapsed

        os.replace(staging, out)
        return True, "", elapsed
    except Exception as exc:
        staging.unlink(missing_ok=True)
        return False, str(exc), time.monotonic() - t0


def _recycle_all_pools() -> dict:
    """Gracefully recycle idle workers across all persistent pools (never kills active LLM solvers)."""
    stats: dict[str, int] = {}
    try:
        from . import replay_pool
        stats["replay_pool"] = int(replay_pool.recycle_idle())
    except Exception:
        stats["replay_pool"] = 0
    try:
        from . import rust_accel
        stats["rust_accel"] = int(rust_accel.recycle_all())
    except Exception:
        stats["rust_accel"] = 0
    try:
        from . import c_convert_v2
        if hasattr(c_convert_v2, "recycle_donor_pools"):
            stats["donor_pool"] = int(c_convert_v2.recycle_donor_pools())
    except Exception:
        pass
    return stats


def update_tools(*, force_rebuild: bool = False) -> dict:
    """Validate, rebuild changed native binaries, reload hot Python modules, and recycle workers."""
    global _EPOCH, _STATUS_CACHE
    init_baseline()
    t0 = time.monotonic()
    with _LOCK:
        # 1. Strict Frozen-Runner Drift Guard
        drifted = check_frozen_drift()
        if drifted:
            msg = (
                "Blocked hot-swap: frozen replay module(s) modified ("
                + ", ".join(drifted)
                + "). Revert frozen runners to preserve zero revision drift."
            )
            res = {
                "ok": False,
                "epoch": _EPOCH,
                "status": "blocked_drift",
                "message": msg,
                "frozen_drifted": drifted,
                "rebuilt_native": [],
                "reloaded_py": [],
                "recycled_workers": {},
                "ui_changed": False,
                "errors": [msg],
                "elapsed_ms": round((time.monotonic() - t0) * 1000),
            }
            _LAST_UPDATE.update(res, updated_at=round(time.time(), 2))
            _STATUS_CACHE = None
            return res

        changes = scan_changes()
        errors: list[str] = []
        rebuilt_native: list[dict] = []
        reloaded_py: list[str] = []

        # 2. Validate ALL changed Python modules for syntax errors BEFORE touching live state
        #    (includes any newly added non-frozen, non-core decomp_rust.* modules already imported)
        frozen_set = set(FROZEN_RUNNER_FILES)
        core_set = set(CORE_SERVER_FILES)
        candidate_mods = list(HOT_PY_MODULES)
        for full_name, mod_obj in list(sys.modules.items()):
            if not full_name.startswith("decomp_rust.") or full_name.count(".") != 1:
                continue
            short = full_name.split(".", 1)[1]
            if short == "tool_reloader" or f"{short}.py" in frozen_set or f"{short}.py" in core_set:
                continue
            if short not in candidate_mods:
                candidate_mods.append(short)
        py_to_reload: list[str] = []
        for mod in candidate_mods:
            p = _PKG_DIR / f"{mod}.py"
            sig = _file_sig(p)
            if sig is not None and (force_rebuild or sig != _LOADED_PY_MTIMES.get(mod)):
                try:
                    py_compile.compile(str(p), doraise=True)
                    py_to_reload.append(mod)
                except py_compile.PyCompileError as exc:
                    errors.append(f"{mod}.py syntax error: {exc}")

        if errors:
            res = {
                "ok": False,
                "epoch": _EPOCH,
                "status": "syntax_error",
                "message": "Update aborted (rollback): " + errors[0],
                "rebuilt_native": [],
                "reloaded_py": [],
                "recycled_workers": {},
                "ui_changed": False,
                "errors": errors,
                "elapsed_ms": round((time.monotonic() - t0) * 1000),
            }
            _LAST_UPDATE.update(res, updated_at=round(time.time(), 2))
            _STATUS_CACHE = None
            return res

        # 3. Incrementally rebuild changed native Rust / C binaries atomically
        for spec in NATIVE_TARGETS:
            name = spec["name"]
            if not force_rebuild and name not in changes["native_changed"]:
                continue
            if not spec["source"].is_file():
                continue
            ok, err, dur = _build_native_atomic(spec)
            if ok:
                ssig = _file_sig(spec["source"])
                if ssig is not None:
                    _LOADED_NATIVE_SRC[name] = ssig
                rebuilt_native.append({"name": name, "elapsed_ms": round(dur * 1000)})
            else:
                errors.append(f"{name}: {err}")

        # 4. Reload validated Python tool modules
        for mod in py_to_reload:
            full_name = f"decomp_rust.{mod}"
            p = _PKG_DIR / f"{mod}.py"
            try:
                if full_name in sys.modules:
                    importlib.reload(sys.modules[full_name])
                sig = _file_sig(p)
                if sig is not None:
                    _LOADED_PY_MTIMES[mod] = sig
                reloaded_py.append(f"{mod}.py")
            except Exception as exc:
                errors.append(f"reload {mod}.py: {exc}")

        # 5. Update tracked web asset signatures
        ui_changed = bool(changes["web_changed"])
        for fname in WEB_ASSET_FILES:
            sig = _file_sig(_WEB_DIR / fname)
            if sig is not None:
                _LOADED_WEB_MTIMES[fname] = sig

        # 6. Bump tool epoch & gracefully recycle persistent worker pools
        _EPOCH += 1
        recycled = _recycle_all_pools()
        elapsed_ms = round((time.monotonic() - t0) * 1000)

        parts = []
        if rebuilt_native:
            parts.append("rebuilt " + ", ".join(f"{r['name']} ({r['elapsed_ms']}ms)" for r in rebuilt_native))
        if reloaded_py:
            parts.append("reloaded " + ", ".join(reloaded_py))
        if ui_changed:
            parts.append("UI refreshed")
        total_recycled = sum(recycled.values())
        if total_recycled:
            parts.append(f"recycled {total_recycled} idle worker(s)")
        if changes["core_changed"]:
            parts.append("core changed (" + ", ".join(changes["core_changed"]) + " — restart needed for server core)")
        if not parts:
            parts.append("all tools already up to date (workers recycled to epoch " + str(_EPOCH) + ")")

        ok_all = not errors
        msg = (
            f"Tools updated (epoch {_EPOCH}, {elapsed_ms}ms): " + " · ".join(parts)
            if ok_all
            else f"Partial update (epoch {_EPOCH}): " + "; ".join(errors[:2])
        )
        res = {
            "ok": ok_all,
            "epoch": _EPOCH,
            "status": "updated" if ok_all else "error",
            "message": msg,
            "rebuilt_native": rebuilt_native,
            "reloaded_py": reloaded_py,
            "recycled_workers": recycled,
            "ui_changed": ui_changed,
            "core_changed": changes["core_changed"],
            "errors": errors,
            "elapsed_ms": elapsed_ms,
        }
        _LAST_UPDATE.update(res, updated_at=round(time.time(), 2))
        _STATUS_CACHE = None
        return res
