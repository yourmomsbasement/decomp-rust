"""Memory address-trace audit: does the Rust touch the same memory as retail? (read-only, zero drift)

For each verified function with a generated fixture, the retail routine and the compiled Rust are
replayed on the same inputs (the fixture's cases plus deterministic fuzz variants) with Unicorn
memory hooks attached. Every byte each side reads or writes in *modelled* memory is recorded:

  * arena pages   (argument buffers / objects the fixture materialises),
  * writable global pages (retail .data/.bss the function touches).

Stack, the Rust image's own constants, trampolines and read-only retail data are not compared.
Bytes are compared as sets per case, so a Rust 8-byte store that replaces two 4-byte retail stores
(or a vectorised copy) is not a finding. Findings per function:

  extra_write    Rust writes a byte retail never writes          (wrong / out-of-bounds store)
  missing_write  retail writes a byte the Rust never writes       (dropped store, even if the value
                                                                  happened to be unchanged)
  extra_read     Rust reads a byte retail never touches, more than `widen` bytes away from anything
                 retail touched (wrong address / wrong offset load)
  widened_read   as extra_read but within `widen` bytes of retail-touched memory (wider vector
                 loads, struct copies): counted, not flagged
  missing_read   retail reads a byte the Rust never reads (redundant loads elided): counted only

A case is used only if retail is deterministic on it (same outputs and same trace under two stack
poisons). This is an independent audit: it never changes a verdict, fixture or verified run.
Output: `.decomp-rust/addr_trace_audit.json` (or `--out`).
"""
from __future__ import annotations

import json
import random
import tempfile
import time
from pathlib import Path

GENERATIONS = (6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16)
OUT_NAME = "addr_trace_audit.json"
_EDGE_INTS = (0, 1, 2, 3, 4, 7, 8, 15, 16, 32, 64, 0xFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF)


def _guest_class(spec: dict):
    """The guest class each generation's own `stress()` replays with (gen N -> genN_synth.GuestN)."""
    import importlib
    gen = spec.get("generation")
    if gen == 16:
        from . import replay_runtime
        return replay_runtime.ReplayGuest
    if gen in range(7, 16):
        return getattr(importlib.import_module(f"{__package__}.gen{gen}_synth"), f"Guest{gen}")
    from . import general_synth
    return general_synth.Guest


def fuzz_cases(spec: dict, count: int, *, gp_types: list[str], fl_types: list[str]) -> list[dict]:
    """Deterministic fuzz variants of the fixture cases (same shape as replay_runtime.stress, own seed)."""
    from . import general_synth as gs
    from .replay_runtime import INT_BITS, TRAMPOLINE_BASE, is_arena_addr
    base = spec["cases"]
    rng = random.Random(0xADD7ACE ^ int(spec.get("address") or 0))
    out = []
    for i in range(count):
        src = base[i % len(base)]
        args = list(src["args"])
        for j, t in enumerate(gp_types):
            if t != "ptr" and rng.random() < 0.72 and not is_arena_addr(args[j]):
                pick = rng.random()
                if pick < 0.30:
                    args[j] = (args[j] + rng.choice((-2, -1, 0, 1, 2, 4))) & ((1 << INT_BITS[t]) - 1)
                elif pick < 0.55:
                    args[j] = rng.choice(_EDGE_INTS) & ((1 << INT_BITS[t]) - 1)
                else:
                    args[j] = rng.getrandbits(INT_BITS[t])
        floats = list(src["floats"])
        for j, t in enumerate(fl_types):
            if rng.random() < 0.72:
                floats[j] = gs._float_bits(t, i + 300, j + rng.randrange(16))
        writes = []
        for addr, width, val in (tuple(w[:3]) for w in src["writes"]):
            if width == 8 and (is_arena_addr(val) or TRAMPOLINE_BASE <= val < TRAMPOLINE_BASE + 0x200000):
                writes.append([addr, width, val])
            elif rng.random() < 0.45:
                v = rng.choice(_EDGE_INTS) if rng.random() < 0.4 else rng.getrandbits(8 * width)
                writes.append([addr, width, v & ((1 << (8 * width)) - 1)])
            else:
                writes.append([addr, width, val])
        tramp = {}
        for k, v in (src.get("tramp_rets") or {}).items():
            if isinstance(v, list) or is_arena_addr(v) or rng.random() >= 0.45:
                tramp[k] = list(v) if isinstance(v, list) else v
            else:
                tramp[k] = rng.choice((0, 1, 2, 0xFFFFFFFF, rng.getrandbits(32)))
        case = dict(seed=260000 + i, zero_bg=(i % 3 == 0), global_mode=src.get("global_mode", 0),
                    args=args, floats=floats, writes=writes, tramp_rets=tramp)
        if src.get("mock_out_writes"):
            case["mock_out_writes"] = {k: [list(x) for x in v] for k, v in src["mock_out_writes"].items()}
        out.append(case)
    return out


class _VmProxy:
    """Unicorn stand-in that records host-side memory accesses made on the guest's behalf."""

    def __init__(self, vm, tracer: "_Tracer"):
        self._vm, self._t = vm, tracer

    def mem_read(self, address, size):
        self._t.record(address, size, False)
        return self._vm.mem_read(address, size)

    def mem_write(self, address, data):
        self._t.record(address, len(data), True)
        return self._vm.mem_write(address, data)

    def __getattr__(self, name):
        return getattr(self._vm, name)


class _Tracer:
    """Unicorn read/write hook recording bytes in arena and writable-global pages only."""

    def __init__(self, guest):
        from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
        self.guest = guest
        self.on = False
        self.reads: set[int] = set()
        self.writes: set[int] = set()
        guest.vm.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, self._hook)
        # AVX (VEX) instructions are not executed by Unicorn: vex_emu.VexEmulator.step() performs
        # their loads/stores with host-side vm.mem_read/mem_write, which bypass the hooks above.
        # Route this guest's emulator through a recording proxy (instance-level, nothing shared).
        vex = getattr(guest, "vex", None)
        if vex is not None and hasattr(vex, "step"):
            orig_step, proxy = vex.step, _VmProxy(guest.vm, self)
            vex.step = lambda vm, op: orig_step(proxy if vm is guest.vm else vm, op)

    def record(self, address: int, size: int, write: bool) -> None:
        if not self.on:
            return
        dst = self.writes if write else self.reads
        for b in range(address, address + size):
            if self._modelled(b & ~4095):
                dst.add(b)

    def _modelled(self, page: int) -> bool:
        g = self.guest
        if page in g.arena_pages:
            return True
        gp = g.global_pages.get(page)
        return bool(gp and gp[1])

    def _hook(self, uc, access, address, size, value, user_data):
        from unicorn import UC_MEM_WRITE
        self.record(address, size, access == UC_MEM_WRITE)

    def run(self, case: dict, **kw):
        self.reads, self.writes, self.on = set(), set(), True
        try:
            out, _ = self.guest.play(case, observe=False, **kw)
        finally:
            self.on = False
        return out, frozenset(self.reads), frozenset(self.writes)


def _ranges(bytes_: set[int], limit: int = 12) -> list[str]:
    out, start, prev = [], None, None
    for b in sorted(bytes_):
        if start is None:
            start = prev = b
        elif b == prev + 1:
            prev = b
        else:
            out.append((start, prev))
            start = prev = b
    if start is not None:
        out.append((start, prev))
    return [f"{a:#x}" if a == z else f"{a:#x}-{z:#x}" for a, z in out[:limit]] + (["..."] if len(out) > limit else [])


def trace_function(image: bytes, spec: dict, so_path: Path, *, fuzz: int = 32, widen: int = 16) -> dict:
    """Compare retail vs Rust memory footprints on the fixture cases plus `fuzz` variants."""
    from unicorn import UcError
    from . import general_synth as gs
    cls = _guest_class(spec)
    ref, rust = cls(image, spec, None), cls(image, spec, str(so_path))
    gs._setup_guest_from_spec(ref, spec)
    gs._setup_guest_from_spec(rust, spec)
    tref, trust = _Tracer(ref), _Tracer(rust)
    gp_types = [t for t in ref.sig["args"] if t not in gs.FLOAT_BITS]
    fl_types = [t for t in ref.sig["args"] if t in gs.FLOAT_BITS]
    cases = list(spec["cases"]) + fuzz_cases(spec, fuzz, gp_types=gp_types, fl_types=fl_types)

    agg = {k: set() for k in ("extra_write", "missing_write", "extra_read", "widened_read", "missing_read")}
    first_case = {}
    used = skipped = rust_errors = output_mismatch = 0
    for i, case in enumerate(cases):
        try:
            out1, r1, w1 = tref.run(case, poison=31)
            out2, r2, w2 = tref.run(case, poison=799, invert_stack=True)
        except (UcError, ValueError):
            skipped += 1
            continue
        if out1 != out2 or r1 != r2 or w1 != w2:
            skipped += 1  # retail not deterministic here: no reliable reference
            continue
        try:
            out3, r3, w3 = trust.run(case, poison=987)
        except (UcError, ValueError):
            rust_errors += 1
            continue
        used += 1
        if out3 != out1:
            output_mismatch += 1
        touched = r1 | w1
        cand = r3 - touched
        widened = {b for b in cand if any((b + d) in touched for d in range(-widen, widen + 1))} if widen else set()
        per = {
            "extra_write": w3 - w1,
            "missing_write": w1 - w3,
            "extra_read": cand - widened,
            "widened_read": widened,
            "missing_read": r1 - (r3 | w3),
        }
        for k, v in per.items():
            if v:
                agg[k] |= v
                first_case.setdefault(k, i)

    flagged = [k for k in ("extra_write", "missing_write", "extra_read") if agg[k]]
    return {
        "function": spec.get("function"),
        "verdict": ("flagged" if flagged else "clean") if used else "no_usable_cases",
        "flagged_kinds": flagged,
        "cases": {"total": len(cases), "used": used, "retail_skipped": skipped, "rust_errors": rust_errors,
                  "output_mismatch": output_mismatch},
        "bytes": {k: len(v) for k, v in agg.items()},
        "ranges": {k: _ranges(agg[k]) for k in flagged},
        "first_case": {k: first_case[k] for k in flagged},
    }


def audit_one(project, fn: str, *, fuzz: int = 32, widen: int = 16) -> dict:
    from . import verifier
    root = Path(project.root)
    t0 = time.time()
    rec: dict = {"function": fn}
    try:
        spec = json.loads((root / "fixtures" / f"{fn}.json").read_text())
        if spec.get("kind") != "generated" or spec.get("generation") not in GENERATIONS:
            rec["verdict"] = "unsupported_fixture"
        else:
            info = verifier._verified_source(project, fn)
            if not info:
                rec["verdict"] = "no_verified_source"
            else:
                rec["run"] = info[0]
                with tempfile.TemporaryDirectory() as tmp:
                    so = verifier._compile_so(project, Path(tmp), fn, info[1], spec, opt_level="O")
                    rec.update(trace_function(project.data, spec, so, fuzz=fuzz, widen=widen))
    except FileNotFoundError:
        rec["verdict"] = "no_fixture"
    except Exception as exc:  # noqa: BLE001 - audit keeps going
        rec["verdict"] = "error"
        rec["detail"] = f"{type(exc).__name__}: {exc}"[-300:]
    rec["seconds"] = round(time.time() - t0, 2)
    return rec


# Worker-process side of `workers > 1` (spawned interpreters; only the parent writes the report).
_W_PROJECT = None


def _worker_init(root: str, cache_root: str | None) -> None:
    global _W_PROJECT
    from .cli import Project
    _W_PROJECT = Project(Path(root))
    if cache_root:
        _W_PROJECT.cache_root = Path(cache_root)


def _worker_one(fn: str, fuzz: int, widen: int) -> dict:
    return audit_one(_W_PROJECT, fn, fuzz=fuzz, widen=widen)


def _report(results: list[dict], fuzz: int, widen: int, total: int, started: float, stopped: bool = False) -> dict:
    counts: dict[str, int] = {}
    for r in results:
        counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
    return {"tool": "addr_trace", "version": 1, "updated": round(time.time(), 2), "started": round(started, 2),
            "fuzz": fuzz, "widen": widen, "requested": total, "done": len(results), "stopped_early": stopped,
            "counts": counts, "results": results}


def _save(path: Path, report: dict) -> None:
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False, suffix=".tmp") as tf:
        json.dump(report, tf, indent=1)
    import os
    os.replace(tf.name, path)


def audit(project, functions: list[str], *, fuzz: int = 32, widen: int = 16, log=None, workers: int = 1,
          out: Path | None = None, stop_file: Path | None = None, save_every: int = 200) -> dict:
    """Audit `functions`. `workers > 1` uses spawned worker processes; `out` is saved periodically
    (atomic replace) so a long run can be followed and survives an early stop; `stop_file` ends the
    run at the next result once it exists (finished results are kept)."""
    started = time.time()
    results: list[dict] = []
    stopped = False

    def take(rec: dict) -> None:
        results.append(rec)
        if log:
            log(f"[{len(results)}/{len(functions)}] {rec['function']}: {rec.get('verdict')} "
                f"{rec.get('flagged_kinds', '')} ({rec['seconds']}s)")
        if out and len(results) % save_every == 0:
            _save(out, _report(results, fuzz, widen, len(functions), started))

    if max(1, int(workers)) == 1:
        for fn in functions:
            if stop_file and stop_file.exists():
                stopped = True
                break
            take(audit_one(project, fn, fuzz=fuzz, widen=widen))
    else:
        import multiprocessing as mp
        from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
        cache_root = getattr(project, "cache_root", None)
        pending = list(functions)
        with ProcessPoolExecutor(max_workers=int(workers), mp_context=mp.get_context("spawn"),
                                 initializer=_worker_init,
                                 initargs=(str(project.root), str(cache_root) if cache_root else None)) as ex:
            inflight = {}
            while pending or inflight:
                if stop_file and stop_file.exists():
                    stopped = True
                    pending.clear()
                while pending and len(inflight) < int(workers) * 2:
                    fn = pending.pop(0)
                    inflight[ex.submit(_worker_one, fn, fuzz, widen)] = fn
                if not inflight:
                    break
                done, _ = wait(inflight, return_when=FIRST_COMPLETED)
                for fut in done:
                    fn = inflight.pop(fut)
                    try:
                        rec = fut.result()
                    except Exception as exc:  # noqa: BLE001 - a dead worker loses only its function
                        rec = {"function": fn, "verdict": "error", "detail": f"{type(exc).__name__}: {exc}"[-300:],
                               "seconds": 0.0}
                    take(rec)
    report = _report(results, fuzz, widen, len(functions), started, stopped)
    if out:
        _save(out, report)
    return report


# ---------------------------------------------------------------------------
# CLI (`decomp-rust addr-trace --functions a,b | --sample N`)
# ---------------------------------------------------------------------------
def register_cli(subs) -> None:
    cmd = subs.add_parser("addr-trace", help="Audit verified functions for memory reads/writes at addresses retail "
                          "never touches (Unicorn byte traces, retail vs Rust on the same inputs; read-only)")
    cmd.add_argument("--functions", default="", help="Comma-separated function names")
    cmd.add_argument("--sample", type=int, default=0, help="Random sample of N verified generated fixtures")
    cmd.add_argument("--all", action="store_true", help="Every verified function that has a fixture")
    cmd.add_argument("--workers", type=int, default=1, help="Parallel worker processes (1 = serial)")
    cmd.add_argument("--stop-file", default="", help="End the run early once this file exists (results kept)")
    cmd.add_argument("--seed", type=int, default=1)
    cmd.add_argument("--fuzz", type=int, default=32, help="Fuzz variants per function on top of the fixture cases")
    cmd.add_argument("--widen", type=int, default=16, help="Bytes around retail-touched memory treated as a widened read")
    cmd.add_argument("--out", default="", help=f"Output JSON (default .decomp-rust/{OUT_NAME})")


def cli_run(project, a) -> dict:
    import sys
    root = Path(project.root)
    fns = [f for f in a.functions.split(",") if f]
    if a.sample or a.all:
        from .accuracy_audit import _latest_verified_map
        pool = sorted(fn for fn in _latest_verified_map(root) if (root / "fixtures" / f"{fn}.json").is_file())
        fns += pool if a.all else random.Random(a.seed).sample(pool, min(a.sample, len(pool)))
    fns = list(dict.fromkeys(fns))
    out = Path(a.out) if a.out else root / OUT_NAME
    res = audit(project, fns, fuzz=a.fuzz, widen=a.widen, workers=a.workers, out=out,
                stop_file=Path(a.stop_file) if a.stop_file else None,
                log=lambda m: print("addr-trace: " + m, file=sys.stderr, flush=True))
    res["output"] = str(out)
    return {k: v for k, v in res.items() if k != "results"} | {"flagged": [
        {k: r.get(k) for k in ("function", "flagged_kinds", "bytes", "ranges")} for r in res["results"]
        if r.get("verdict") == "flagged"][:200]}
