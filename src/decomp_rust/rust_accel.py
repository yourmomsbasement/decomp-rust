"""Persistent Python client for the native Rust CEGAR accelerator binary (`decomp_cegar_rs`).

Runs demand-paged Unicorn discovery and edge-guided mutation fuzzing 10-40x faster inside a
single persistent Rust process (~20 MB RSS, zero Python/ctypes hook overhead). Every candidate
returned is still double-poison verified through frozen `replay_runtime.py` (`zero revision drift`).
"""
from __future__ import annotations

import atexit
import hashlib
import json
import os
import select
import subprocess
import tempfile
import threading
import time
from pathlib import Path

_PREFIX = "__RS_CEGAR__:"
_LOCK = threading.Lock()
_WORKERS: dict[str, "_RustWorker"] = {}
_TEMP_ELFS: list[Path] = []
_BINARY = Path(__file__).with_name("decomp_cegar_rs")


def _find_unicorn_lib() -> str | None:
    try:
        import unicorn
        udir = Path(unicorn.__file__).resolve().parent / "lib"
        for name in ("libunicorn.so.2", "libunicorn.so"):
            cand = udir / name
            if cand.is_file():
                return str(cand)
    except Exception:
        pass
    return None


def _image_to_elf_file(image: bytes) -> tuple[str, str]:
    """Return `(cache_key, elf_path)` for an ELF64 image buffer."""
    key = hashlib.sha256(image[:8192] + len(image).to_bytes(8, "little")).hexdigest()[:20]
    # Fast-path: check known cached temp file
    tpath = Path(tempfile.gettempdir()) / f"decomp_cegar_rs_{key}.elf"
    if not tpath.is_file() or tpath.stat().st_size != len(image):
        tmp = tpath.with_suffix(".tmp." + str(os.getpid()))
        tmp.write_bytes(image)
        os.replace(tmp, tpath)
        _TEMP_ELFS.append(tpath)
    return key, str(tpath)


def _cur_epoch() -> int:
    try:
        from . import tool_reloader
        return tool_reloader.current_epoch()
    except Exception:
        return 1


class _RustWorker:
    def __init__(self, elf_path: str, uc_lib: str):
        self.elf_path = elf_path
        self.uc_lib = uc_lib
        self.lock = threading.Lock()
        self.proc: subprocess.Popen | None = None
        self.epoch: int = 0

    def _ensure(self) -> subprocess.Popen:
        want = _cur_epoch()
        if self.proc is not None and self.proc.poll() is None and self.epoch >= want:
            return self.proc
        self.close()
        cmd = [str(_BINARY), "--elf", self.elf_path, "--unicorn", self.uc_lib]
        native_lib = Path(__file__).with_name("libnative_runner.so")
        if native_lib.is_file():
            cmd.extend(["--native-lib", str(native_lib)])
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1,
        )
        self.epoch = want
        return self.proc

    def query(self, payload: dict, timeout: float = 1.5) -> dict | None:
        with self.lock:
            try:
                proc = self._ensure()
                line_in = json.dumps(payload, separators=(",", ":")) + "\n"
                try:
                    proc.stdin.write(line_in)
                    proc.stdin.flush()
                except (BrokenPipeError, OSError):
                    self.close()
                    proc = self._ensure()
                    proc.stdin.write(line_in)
                    proc.stdin.flush()

                deadline = time.monotonic() + timeout
                while True:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        self.close()
                        return None
                    ready, _, _ = select.select([proc.stdout], [], [], rem)
                    if not ready:
                        self.close()
                        return None
                    raw = proc.stdout.readline()
                    if not raw:
                        self.close()
                        return None
                    raw = raw.strip()
                    if raw.startswith(_PREFIX):
                        return json.loads(raw[len(_PREFIX) :])
            except Exception:
                self.close()
                return None

    def close(self) -> None:
        proc = self.proc
        self.proc = None
        if proc is None:
            return
        try:
            if proc.stdin:
                proc.stdin.close()
        except Exception:
            pass
        try:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=1)
                except Exception:
                    proc.kill()
                    proc.wait(timeout=1)
        except Exception:
            pass
        try:
            if proc.stdout:
                proc.stdout.close()
        except Exception:
            pass


def recycle_all() -> int:
    """Close idle Rust CEGAR workers so they respawn with updated binaries on next call."""
    with _LOCK:
        workers = list(_WORKERS.values())
    recycled = 0
    for w in workers:
        if w.lock.acquire(blocking=False):
            try:
                if w.proc is not None:
                    w.close()
                    recycled += 1
            finally:
                w.lock.release()
    return recycled


def _shutdown_all() -> None:
    with _LOCK:
        workers = list(_WORKERS.values())
        _WORKERS.clear()
    for w in workers:
        w.close()


atexit.register(_shutdown_all)


def available() -> bool:
    if os.environ.get("DECOMP_NO_RUST_ACCEL") == "1":
        return False
    return _BINARY.is_file() and os.access(_BINARY, os.X_OK) and _find_unicorn_lib() is not None


def discover_fast(
    image: bytes,
    fn_addr: int,
    fn_size: int,
    gp_types: list[str],
    fl_count: int,
    slots: list[dict],
    pre_global_pages: list[int],
    hints: list[int],
    *,
    target_cases: int = 12,
    budget_ms: int = 150,
) -> dict | None:
    """Run native Rust CEGAR seed & edge-mutation discovery. Returns dict or None on fallback."""
    if not available():
        return None
    # Native Rust binary currently targets ELF64 binaries (Linux/PS4); PE64 falls back seamlessly
    if len(image) < 64 or image[:4] != b"\x7fELF" or image[4] != 2:
        return None
    uc_lib = _find_unicorn_lib()
    if not uc_lib:
        return None

    key, elf_path = _image_to_elf_file(image)
    with _LOCK:
        worker = _WORKERS.get(key)
        if worker is None:
            worker = _RustWorker(elf_path, uc_lib)
            _WORKERS[key] = worker

    mocks_payload = [
        {"id": k, "addr": int(sl["addr"])}
        for k, sl in enumerate(slots)
        if sl.get("kind") == "mock"
    ]
    clean_hints = [int(h) & 0xFFFFFFFFFFFFFFFF for h in hints[:32] if isinstance(h, int)]
    payload = {
        "addr": int(fn_addr),
        "size": int(fn_size),
        "gp_types": list(gp_types),
        "fl_count": int(fl_count),
        "mocks": mocks_payload,
        "pre_global_pages": [int(p) for p in pre_global_pages[:40]],
        "hints": clean_hints,
        "target_cases": int(target_cases),
        "budget_ms": int(budget_ms),
    }
    res = worker.query(payload, timeout=max(1.0, budget_ms / 1000.0 + 0.8))
    if not res or not res.get("ok"):
        return None
    return res


def native_leaf_fuzz(
    image: bytes,
    fn_addr: int,
    fn_size: int,
    *,
    lib_so: str = "",
    symbol: str = "",
    ret_kind: str = "u64",
    count: int = 2048,
) -> dict | None:
    """Run native hardware x86-64/AVX2/FMA3 differential fuzzing via decomp_cegar_rs + libnative_runner.so."""
    if not available():
        return None
    if len(image) < 64 or image[:4] != b"\x7fELF" or image[4] != 2:
        return None
    uc_lib = _find_unicorn_lib()
    if not uc_lib:
        return None
    key, elf_path = _image_to_elf_file(image)
    with _LOCK:
        worker = _WORKERS.get(key)
        if worker is None:
            worker = _RustWorker(elf_path, uc_lib)
            _WORKERS[key] = worker
    payload = {
        "mode": "native_leaf_fuzz",
        "addr": int(fn_addr),
        "size": int(fn_size),
        "lib_so": str(lib_so),
        "symbol": str(symbol),
        "ret_kind": str(ret_kind),
        "count": int(count),
    }
    return worker.query(payload, timeout=5.0)


_FLOAT_TYPES = frozenset({"f32", "f64"})
_SIMD_ARG_TYPES = frozenset({"__m128", "__m128i", "__m128d"})


def stress_diff(
    image: bytes,
    spec: dict,
    lib_path: str | Path,
    *,
    count: int = 128,
) -> dict | None:
    """Run native Rust differential stress replay (`stress=128`) inside `decomp_cegar_rs`.

    Returns:
      - `{"ok": True, "passed": True, "fallback": False, "tested": N, ...}` on clean pass
      - `{"ok": True, "passed": False, "fallback": False, "mismatch": "..."}` on caught divergence
      - `{"ok": True, "fallback": True, "reason": "..."}` or `None` when Python `replay_runtime.stress`
        should handle the fixture (multi-routine, TLS, indirects, intrinsics, VEX, libc relocs, or kill-switch).
    """
    if os.environ.get("DECOMP_NO_RUST_STRESS") == "1" or not available():
        return None
    if len(image) < 64 or image[:4] != b"\x7fELF" or image[4] != 2:
        return None
    if spec.get("kind") != "generated" or "cases" not in spec or "coverage" not in spec:
        return None
    routines = spec.get("routines") or {}
    if len(routines) != 1:
        return None
    fn_name = spec.get("function") or next(iter(routines))
    sig = routines.get(fn_name)
    if not isinstance(sig, dict):
        return None
    cov = spec.get("coverage") or {}
    con = spec.get("contract") or {}
    if cov.get("indirect_slots") or con.get("tls") or con.get("intrinsics"):
        return None
    cases = spec.get("cases") or []
    if not cases or any(c.get("mock_out_writes") for c in cases):
        return None
    raw_args = list(sig.get("args") or ())
    if any(t in _SIMD_ARG_TYPES for t in raw_args):
        return None
    arena_pages = [int(p) for p in (cov.get("arena_pages") or ())]
    global_pages = [int(p) for p in (cov.get("global_pages") or ())]
    if len(arena_pages) > 128 or len(global_pages) > 64:
        return None

    uc_lib = _find_unicorn_lib()
    if not uc_lib:
        return None
    key, elf_path = _image_to_elf_file(image)
    with _LOCK:
        worker = _WORKERS.get(key)
        if worker is None:
            worker = _RustWorker(elf_path, uc_lib)
            _WORKERS[key] = worker

    gp_types = [t for t in raw_args if t not in _FLOAT_TYPES]
    fl_types = [t for t in raw_args if t in _FLOAT_TYPES]
    mock_slots = [
        {
            "id": int(ms["id"]),
            "name": str(ms["name"]),
            "address": int(ms["address"]),
            "widths": [int(w) for w in (ms["widths"] if ms.get("widths") is not None else (64, 64, 64, 64, 64, 64))],
        }
        for ms in (cov.get("mock_slots") or ())
    ]
    got_raw = con.get("got_slots") or {}
    got_slots = [[int(k), int(v)] for k, v in got_raw.items()]
    compact_cases = [
        {
            "seed": int(c.get("seed", 16000)),
            "zero_bg": bool(c.get("zero_bg", False)),
            "global_mode": int(c.get("global_mode", 0)),
            "args": [int(a) & 0xFFFFFFFFFFFFFFFF for a in (c.get("args") or ())],
            "floats": [int(f) & 0xFFFFFFFFFFFFFFFF for f in (c.get("floats") or ())],
            "writes": [[int(w[0]), int(w[1]), int(w[2]) & 0xFFFFFFFFFFFFFFFF] for w in (c.get("writes") or ())],
            "tramp_rets": {
                str(k): ([int(x) & 0xFFFFFFFFFFFFFFFF for x in v] if isinstance(v, list) else (int(v) & 0xFFFFFFFFFFFFFFFF))
                for k, v in (c.get("tramp_rets") or {}).items()
            },
        }
        for c in cases[:32]
    ]
    payload = {
        "mode": "stress_diff",
        "addr": int(spec.get("address", sig.get("address", 0))),
        "size": int(spec.get("size", sig.get("size", 0))),
        "lib_so": str(Path(lib_path).resolve()),
        "symbol": str(fn_name),
        "ret_type": str(sig.get("returns", "u64")),
        "gp_types": gp_types,
        "fl_types": fl_types,
        "arena_pages": arena_pages,
        "global_pages": global_pages,
        "got_slots": got_slots,
        "mock_slots": mock_slots,
        "cases": compact_cases,
        "count": int(count),
    }
    res = worker.query(payload, timeout=10.0)
    if not res or not res.get("ok"):
        return None
    return res
