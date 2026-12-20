"""Persistent crash-isolated replay worker pool for generated replay runners.

Eliminates repeated cold Python + 17 MB ELF + Unicorn + Capstone + decomp_cegar_rs startups
across `register()`, `reject_control()`, `_verify()`, and `--stress` calls while keeping
100% process-level crash isolation and zero revision drift (executes the exact frozen
`replay_runtime` / `general_synth` / `gen7..15_synth` modules unchanged).
"""
from __future__ import annotations

import atexit
import io
import json
import os
import queue
import select
import subprocess
import sys
import threading
import time
import traceback
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace

_PREFIX = "__REPLAY_POOL__:"
_LOCK = threading.Lock()
_POOLS: dict[str, "ReplayWorkerPool"] = {}

_SUPPORTED_RUNNERS = {
    "replay_runtime.py": "decomp_rust.replay_runtime",
    "general_synth.py": "decomp_rust.general_synth",
    "gen7_synth.py": "decomp_rust.gen7_synth",
    "gen8_synth.py": "decomp_rust.gen8_synth",
    "gen9_synth.py": "decomp_rust.gen9_synth",
    "gen10_synth.py": "decomp_rust.gen10_synth",
    "gen11_synth.py": "decomp_rust.gen11_synth",
    "gen12_synth.py": "decomp_rust.gen12_synth",
    "gen13_synth.py": "decomp_rust.gen13_synth",
    "gen14_synth.py": "decomp_rust.gen14_synth",
    "gen15_synth.py": "decomp_rust.gen15_synth",
    "gen17_runner.py": "decomp_rust.gen17_runner",
    "c_donor_diff.py": "decomp_rust.c_donor_diff",
    "native_diff_v2.py": "decomp_rust.native_diff_v2",
}
_PKG_DIR = Path(__file__).resolve().parent


def _runner_module_for_file(runner_file: str) -> str | None:
    p = Path(runner_file).resolve()
    if p.parent != _PKG_DIR:
        return None
    return _SUPPORTED_RUNNERS.get(p.name)


def _cur_epoch() -> int:
    try:
        from . import tool_reloader
        return tool_reloader.current_epoch()
    except Exception:
        return 1


class ReplayWorkerPool:
    def __init__(self, image_path: str, size: int = 6):
        self.image_path = str(Path(image_path).resolve())
        self.size = max(1, int(size))
        self._slots: queue.LifoQueue = queue.LifoQueue()
        self._lock = threading.Lock()
        self._procs: set[subprocess.Popen] = set()
        self._epochs: dict[int, int] = {}
        self._closed = False
        for _ in range(self.size):
            self._slots.put(None)

    def _spawn(self) -> subprocess.Popen:
        env = os.environ.copy()
        src_root = str(_PKG_DIR.parent)
        cur_pp = env.get("PYTHONPATH", "")
        if src_root not in cur_pp.split(os.pathsep):
            env["PYTHONPATH"] = src_root + (os.pathsep + cur_pp if cur_pp else "")
        ep = _cur_epoch()
        proc = subprocess.Popen(
            [sys.executable, "-u", "-m", "decomp_rust.replay_pool", "--worker", self.image_path],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1,
            env=env,
        )
        with self._lock:
            self._procs.add(proc)
            self._epochs[id(proc)] = ep
        return proc

    def _kill(self, proc: subprocess.Popen | None) -> None:
        if proc is None:
            return
        with self._lock:
            self._procs.discard(proc)
            self._epochs.pop(id(proc), None)
        try:
            if proc.stdin:
                proc.stdin.close()
        except Exception:
            pass
        try:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=1.5)
                except Exception:
                    proc.kill()
                    proc.wait(timeout=1.5)
        except Exception:
            pass
        try:
            if proc.stdout:
                proc.stdout.close()
        except Exception:
            pass

    def execute(
        self,
        module_name: str,
        fixture_path: str,
        lib_path: str | None = None,
        stress: int | None = None,
        timeout: float = 30.0,
    ) -> SimpleNamespace:
        if self._closed:
            return SimpleNamespace(returncode=1, stdout="", stderr="replay pool closed")
        proc = self._slots.get()
        try:
            want_ep = _cur_epoch()
            with self._lock:
                proc_ep = self._epochs.get(id(proc), 0) if proc is not None else 0
            if proc is None or proc.poll() is not None or proc_ep < want_ep:
                self._kill(proc)
                proc = self._spawn()
            req = json.dumps(
                {
                    "module": module_name,
                    "fixture": str(fixture_path),
                    "lib": str(lib_path) if lib_path else None,
                    "stress": int(stress) if stress is not None else None,
                },
                separators=(",", ":"),
            ) + "\n"
            try:
                proc.stdin.write(req)
                proc.stdin.flush()
            except (BrokenPipeError, OSError):
                self._kill(proc)
                proc = self._spawn()
                proc.stdin.write(req)
                proc.stdin.flush()

            deadline = time.monotonic() + timeout
            while True:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    self._kill(proc)
                    proc = None
                    raise subprocess.TimeoutExpired(cmd=[module_name, fixture_path], timeout=timeout)
                ready, _, _ = select.select([proc.stdout], [], [], min(1.0, rem))
                if not ready:
                    continue
                line = proc.stdout.readline()
                if not line:
                    rc = proc.poll()
                    self._kill(proc)
                    proc = None
                    return SimpleNamespace(
                        returncode=rc if rc not in (None, 0) else 1,
                        stdout="",
                        stderr=f"replay worker exited unexpectedly (rc={rc})",
                    )
                line = line.strip()
                if line.startswith(_PREFIX):
                    data = json.loads(line[len(_PREFIX) :])
                    return SimpleNamespace(
                        returncode=int(data.get("rc", 1)),
                        stdout=str(data.get("stdout", "")),
                        stderr=str(data.get("stderr", "")),
                    )
        except subprocess.TimeoutExpired:
            raise
        except Exception as exc:
            self._kill(proc)
            proc = None
            return SimpleNamespace(returncode=1, stdout="", stderr=str(exc))
        finally:
            if proc is not None:
                with self._lock:
                    stale = self._epochs.get(id(proc), 0) < _cur_epoch()
                if self._closed or stale:
                    self._kill(proc)
                    proc = None
            self._slots.put(proc)

    def recycle_idle(self) -> int:
        """Immediately kill idle workers from older epochs without interrupting busy slots."""
        recycled = 0
        want_ep = _cur_epoch()
        pulled = []
        for _ in range(self.size):
            try:
                pulled.append(self._slots.get_nowait())
            except queue.Empty:
                break
        for proc in pulled:
            if proc is not None:
                with self._lock:
                    proc_ep = self._epochs.get(id(proc), 0)
                if proc_ep < want_ep or proc.poll() is not None:
                    self._kill(proc)
                    proc = None
                    recycled += 1
            self._slots.put(proc)
        return recycled

    def close(self) -> None:
        self._closed = True
        with self._lock:
            procs = list(self._procs)
        for p in procs:
            self._kill(p)


def recycle_idle() -> int:
    with _LOCK:
        pools = list(_POOLS.values())
    return sum(p.recycle_idle() for p in pools)


def _shutdown_all() -> None:
    with _LOCK:
        pools = list(_POOLS.values())
        _POOLS.clear()
    for pool in pools:
        pool.close()


atexit.register(_shutdown_all)


def run_runner(
    runner_file: str,
    fixture_path: str,
    image_path: str,
    *,
    lib_path: str | None = None,
    stress: int | None = None,
    timeout: float = 30.0,
    cwd: Path | None = None,
    check: bool = False,
):
    """Run a replay runner through the persistent worker pool when supported, else subprocess.run."""
    mod_name = None if os.environ.get("DECOMP_NO_REPLAY_POOL") == "1" else _runner_module_for_file(runner_file)
    if mod_name is None:
        cmd = [sys.executable, "-E", str(runner_file)]
        if stress is not None:
            cmd.extend(["--stress", str(int(stress))])
        cmd.extend([str(fixture_path), str(image_path)])
        if lib_path:
            cmd.append(str(lib_path))
        return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, check=check)

    img_key = str(Path(image_path).resolve())
    with _LOCK:
        pool = _POOLS.get(img_key)
        if pool is None:
            # Inside a single-threaded worker subprocess (like c_convert_v2), 1 slot is plenty;
            # inside the multi-threaded dashboard/CLI, 6 slots match acceleration.POOL.
            psize = 1 if os.environ.get("DECOMP_INPROCESS_REJECT") == "1" else 6
            pool = ReplayWorkerPool(img_key, size=psize)
            _POOLS[img_key] = pool

    res = pool.execute(mod_name, str(fixture_path), lib_path=lib_path, stress=stress, timeout=timeout)
    if check and res.returncode != 0:
        raise subprocess.CalledProcessError(res.returncode, [mod_name, str(fixture_path)], res.stdout, res.stderr)
    return res


def _worker_main(image_path: str) -> int:
    import gc
    import importlib

    image = Path(image_path).read_bytes()
    mod_cache: dict[str, object] = {}
    jobs = 0
    max_jobs = 120
    real_stdout = sys.stdout
    for raw_line in sys.stdin:
        raw_line = raw_line.strip()
        if not raw_line:
            continue
        rc = 0
        out_s = ""
        err_s = ""
        try:
            req = json.loads(raw_line)
            mname = str(req["module"])
            fpath = Path(req["fixture"])
            lpath = req.get("lib")
            stress_n = req.get("stress")
            mod = mod_cache.get(mname)
            if mod is None:
                mod = importlib.import_module(mname)
                mod_cache[mname] = mod
            spec = json.loads(fpath.read_text())
            buf = io.StringIO()
            with redirect_stdout(buf):
                if stress_n is not None:
                    res = mod.stress(image, spec, lpath, count=int(stress_n))
                    print(json.dumps(res))
                else:
                    res = mod.execute(image, spec, lpath) if lpath else mod.execute(image, spec)
                    if isinstance(res, dict):
                        if "cases" in spec and "cases" in res and "coverage" in res:
                            print(f"{len(res['cases'])} generated replays passed, {res['coverage']['calls']} traced calls")
                        else:
                            print(json.dumps(res))
                    elif isinstance(res, str):
                        print(res)
            out_s = buf.getvalue()
        except Exception:
            rc = 1
            err_s = traceback.format_exc()
        real_stdout.write(_PREFIX + json.dumps({"rc": rc, "stdout": out_s, "stderr": err_s}, separators=(",", ":")) + "\n")
        real_stdout.flush()
        jobs += 1
        if jobs % 20 == 0:
            gc.collect()
        if jobs >= max_jobs:
            break
    return 0


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "--worker":
        raise SystemExit(_worker_main(sys.argv[2]))
    raise SystemExit(2)
