"""Whole-binary global memory producer/consumer and atomic-concurrency mapper.

Scans all retail functions in `eboot.elf` to map every `.data`/`.bss` global
`D_XXXXXXXX` to:
- `writers`: retail functions that write to it
- `readers`: retail functions that read from it
- `atomic_writers`: retail functions that modify it with a `lock` prefix / `xchg`
- `atomic_functions`: all retail functions that execute any `lock`-prefixed or
  `xchg` memory operation (including on heap structs like refcounts/queues)

Outputs `.decomp-rust/global_map.json` and provides `audit_rust_atomics(project)`
to catch multi-threaded race conditions where Rust replaced a retail `lock`
instruction with a non-atomic load/store. Zero frozen-runner edits, zero drift.
"""
from __future__ import annotations

import json
import os
import re
import time
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

GLOBAL_MAP_VERSION = 1
_GLOBAL_MAP_CACHE: dict[str, dict[str, Any]] = {}

_RIP_DISP_RE = re.compile(r"\[rip\s*([+-])\s*0x([0-9a-fA-F]+)\]")
_READ_ONLY_MNEMS = {
    "cmp", "test", "push", "ucomiss", "ucomisd", "comiss", "comisd",
    "vucomiss", "vucomisd", "vcomiss", "vcomisd", "bt", "lea",
    "prefetcht0", "prefetcht1", "prefetcht2", "prefetchnta",
}
_ATOMIC_MEM_MNEMS = {"xchg", "cmpxchg", "cmpxchg8b", "cmpxchg16b", "xadd"}


def _scan_batch(args: tuple[bytes, list[tuple[int, int, str, int]], list[tuple[int, int]]]) -> tuple[dict[int, dict[str, list[str]]], list[str]]:
    elf_bytes, batch, writable_ranges = args
    md = Cs(CS_ARCH_X86, CS_MODE_64)

    def is_writable(va: int) -> bool:
        for lo, hi in writable_ranges:
            if lo <= va < hi:
                return True
        return False

    # va -> {"r": set[fn], "w": set[fn], "a": set[fn]}
    gmap: dict[int, dict[str, set[str]]] = {}
    atomic_fns: list[str] = []

    for va, sz, name, foff in batch:
        if foff < 0 or sz <= 0 or foff + sz > len(elf_bytes):
            continue
        fn_has_atomic = False
        for ins in md.disasm(elf_bytes[foff:foff + sz], va):
            mn = ins.mnemonic
            op = ins.op_str
            is_lock = mn.startswith("lock ") or (mn in _ATOMIC_MEM_MNEMS and "[" in op)
            if is_lock:
                fn_has_atomic = True
            m = _RIP_DISP_RE.search(op)
            if not m:
                continue
            sign = 1 if m.group(1) == "+" else -1
            target = ins.address + ins.size + int(m.group(2), 16) * sign
            if not is_writable(target):
                continue
            ops = [p.strip() for p in op.split(",")]
            base_mn = mn.split()[-1]
            # Check if destination operand (op0) is the [rip+disp] memory write
            is_write = (
                base_mn not in _READ_ONLY_MNEMS
                and len(ops) >= 1
                and "[rip" in ops[0]
            )
            ent = gmap.get(target)
            if ent is None:
                ent = {"r": set(), "w": set(), "a": set()}
                gmap[target] = ent
            if is_write:
                ent["w"].add(name)
                if is_lock:
                    ent["a"].add(name)
            elif base_mn != "lea":
                ent["r"].add(name)
        if fn_has_atomic:
            atomic_fns.append(name)

    gmap_out = {
        va: {"r": sorted(v["r"]), "w": sorted(v["w"]), "a": sorted(v["a"])}
        for va, v in gmap.items()
    }
    return gmap_out, atomic_fns


def build_global_map(project, workers: int = 8) -> dict[str, Any]:
    """Build `.decomp-rust/global_map.json` from retail `eboot.elf`."""
    from . import elf_image

    t0 = time.monotonic()
    elf = elf_image.ElfImage.cached(project.data)
    known = elf.functions()
    # Writable segments: PF_W = 2
    writable_ranges = [
        (v_start, v_mend)
        for v_start, _v_fend, v_mend, _foff, flags in elf.segments
        if (flags & 2) and v_mend > v_start
    ]
    items: list[tuple[int, int, str, int]] = []
    for va, (sz, name, _fde) in known.items():
        foff = elf.vaddr_to_offset(va)
        if foff is not None and sz > 0:
            items.append((va, sz, name, foff))

    n_workers = max(1, min(workers, os.cpu_count() or 4))
    chunk = max(1, (len(items) + n_workers - 1) // n_workers)
    batches = [
        (project.data, items[i:i + chunk], writable_ranges)
        for i in range(0, len(items), chunk)
    ]

    merged: dict[int, dict[str, set[str]]] = {}
    atomic_fns: set[str] = set()

    if n_workers == 1 or len(batches) == 1:
        for b in batches:
            gm, af = _scan_batch(b)
            atomic_fns.update(af)
            for va, v in gm.items():
                cur = merged.setdefault(va, {"r": set(), "w": set(), "a": set()})
                cur["r"].update(v["r"])
                cur["w"].update(v["w"])
                cur["a"].update(v["a"])
    else:
        with ProcessPoolExecutor(max_workers=n_workers) as pool:
            for gm, af in pool.map(_scan_batch, batches):
                atomic_fns.update(af)
                for va, v in gm.items():
                    cur = merged.setdefault(va, {"r": set(), "w": set(), "a": set()})
                    cur["r"].update(v["r"])
                    cur["w"].update(v["w"])
                    cur["a"].update(v["a"])

    globals_out = {
        f"D_{va:08X}": {
            "r": sorted(v["r"])[:32],
            "r_n": len(v["r"]),
            "w": sorted(v["w"])[:32],
            "w_n": len(v["w"]),
            "a": sorted(v["a"]),
        }
        for va, v in sorted(merged.items())
    }
    elapsed = round(time.monotonic() - t0, 2)
    out = {
        "version": GLOBAL_MAP_VERSION,
        "elf_sha1": project.reference_sha1,
        "built_s": elapsed,
        "writable_global_count": len(globals_out),
        "atomic_function_count": len(atomic_fns),
        "atomic_functions": sorted(atomic_fns),
        "globals": globals_out,
    }
    out_path = project.root / "global_map.json"
    tmp_path = project.root / f"global_map.json.tmp.{os.getpid()}"
    tmp_path.write_text(json.dumps(out, separators=(",", ":")))
    os.replace(tmp_path, out_path)
    _GLOBAL_MAP_CACHE[str(project.root)] = out
    return out


def load_global_map(project, build_if_missing: bool = False) -> dict[str, Any] | None:
    key = str(project.root)
    cached = _GLOBAL_MAP_CACHE.get(key)
    if cached is not None:
        return cached
    path = project.root / "global_map.json"
    if path.is_file():
        try:
            data = json.loads(path.read_text())
            if (
                data.get("version") == GLOBAL_MAP_VERSION
                and data.get("elf_sha1") == getattr(project, "reference_sha1", None)
            ):
                _GLOBAL_MAP_CACHE[key] = data
                return data
        except Exception:
            pass
    if build_if_missing:
        return build_global_map(project)
    return None


def audit_rust_atomics(project) -> dict[str, Any]:
    """Flag verified Rust functions that have `lock`/`xchg` atomic memory ops in retail
    but lack `Atomic*` / `Ordering` / `lock` asm in their Rust implementation."""
    gm = load_global_map(project, build_if_missing=True)
    atomic_set = set(gm.get("atomic_functions") or [])
    mod_re = re.compile(r"^pub mod m_(func_[0-9A-Fa-f]+) \{", re.M)
    missing_atomics: list[str] = []
    checked = 0

    for rs in sorted((project.root / "linked-crate" / "src").glob("shard_*.rs")):
        txt = rs.read_text()
        matches = list(mod_re.finditer(txt))
        for i, m in enumerate(matches):
            fn = m.group(1)
            if fn not in atomic_set:
                continue
            checked += 1
            start = m.start()
            end = matches[i + 1].start() if i + 1 < len(matches) else len(txt)
            body = txt[start:end]
            has_atomic = (
                "Atomic" in body
                or "atomic::" in body
                or "lock " in body
                or "xchg" in body
                or "cmpxchg" in body
            )
            if not has_atomic:
                missing_atomics.append(fn)

    return {
        "retail_atomic_functions": len(atomic_set),
        "verified_atomic_checked": checked,
        "missing_atomics_count": len(missing_atomics),
        "missing_atomics": missing_atomics[:60],
    }
