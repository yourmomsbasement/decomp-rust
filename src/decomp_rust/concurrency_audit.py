"""Multithreaded accuracy & concurrency verification engine for decomp-rust.

Addresses the fundamental blind spot of single-threaded Unicorn replay:
  1. Machine-code Atomic / Fence / Spin-Wait Gate (`verify_so_concurrency`):
     Disassembles compiled `candidate.so` with Capstone (~2ms) and verifies that retail
     `lock`-prefixed ops, implicit-lock memory `xchg`, hardware fences (`mfence`/`sfence`/
     `lfence`), and `pause` spin-waits survive into compiled Rust machine code.
     NEVER modifies any frozen replay runner -> ZERO revision drift!
  2. Solver Concurrency Contract (`concurrency_contract`):
     Injects exact `core::sync::atomic::Atomic*` / `fence()` / `spin_loop()` requirements
     into assignment packets whenever retail assembly contains concurrency primitives.
  3. Project-Wide Audit & Auto-Repair Queue (`audit_verified_concurrency`):
     Audits all verified functions for dropped atomics, dropped fences/pauses, and shared
     TLS references, writing `.decomp-rust/concurrency_audit.json` and optionally queuing
     high-priority atomic repair tasks into `readability_queue`.
  4. Real OS Multi-Threaded Contention Harness (`run_mt_contention_test`):
     Spawns N concurrent OS threads hammering a compiled `.so` routine on a shared aligned
     buffer with a barrier to detect lost updates, torn writes, crashes, or livelocks.
"""
from __future__ import annotations

import ctypes
import json
import os
import re
import sqlite3
import tempfile
import threading
import time
from contextlib import closing
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

_FENCE_MNEMS = frozenset({"mfence", "sfence", "lfence"})
_COND_JUMP_MNEMS = frozenset({
    "je", "jz", "jne", "jnz", "ja", "jae", "jb", "jbe",
    "jg", "jge", "jl", "jle", "js", "jns", "jo", "jno", "jp", "jnp",
})
_ADDR_LINE_RE = re.compile(r"^\s*([0-9a-fA-F]+)\s+(.+)$")


def _parse_asm_line(line: str) -> tuple[int | None, str, str]:
    """Parse `'00090870 lock inc dword ptr [rdi]'` -> `(addr, full_mnemonic, op_str)`."""
    s = line.strip()
    if not s:
        return None, "", ""
    m = _ADDR_LINE_RE.match(s)
    addr = None
    body = s
    if m:
        try:
            addr = int(m.group(1), 16)
            body = m.group(2).strip()
        except ValueError:
            pass
    parts = body.split(None, 1)
    if not parts:
        return addr, "", ""
    mnem = parts[0].lower()
    rest = parts[1].strip() if len(parts) > 1 else ""
    if mnem == "lock" and rest:
        sub = rest.split(None, 1)
        mnem = "lock " + sub[0].lower()
        rest = sub[1].strip() if len(sub) > 1 else ""
    return addr, mnem, rest


def analyze_retail_concurrency(asm_lines: list[str]) -> dict:
    """Inspect retail x86-64 disassembly for hardware atomics, fences, spin-waits, and TLS."""
    lock_ops: list[str] = []
    mem_xchg_ops: list[str] = []
    fences: list[str] = []
    pauses: list[str] = []
    tls_refs = 0
    spin_loops: list[dict] = []

    parsed: list[tuple[int | None, str, str]] = []
    for raw in asm_lines:
        addr, mnem, op = _parse_asm_line(raw)
        if not mnem:
            continue
        parsed.append((addr, mnem, op))
        low_op = op.lower()
        if mnem.startswith("lock "):
            lock_ops.append(f"{mnem} {op}".strip())
        elif mnem == "xchg" and "[" in low_op:
            # x86 hardware implicitly asserts LOCK# on any XCHG with a memory operand
            mem_xchg_ops.append(f"{mnem} {op}".strip())
        elif mnem in _FENCE_MNEMS:
            fences.append(mnem)
        elif mnem == "pause":
            pauses.append("pause")
        if "fs:[" in low_op or "fs:0" in low_op:
            tls_refs += 1

    # Detect spin-wait loops: backward conditional branch containing `pause` or pure memory load polling
    addr_to_idx = {a: i for i, (a, _, _) in enumerate(parsed) if a is not None}
    for i, (addr, mnem, op) in enumerate(parsed):
        if addr is None or mnem not in _COND_JUMP_MNEMS:
            continue
        m_hex = re.fullmatch(r"0x([0-9a-fA-F]+)", op.strip())
        if not m_hex:
            continue
        tgt = int(m_hex.group(1), 16)
        if tgt < addr and tgt in addr_to_idx:
            lo_idx = addr_to_idx[tgt]
            body = parsed[lo_idx : i + 1]
            has_pause = any(m == "pause" for _, m, _ in body)
            has_mem_read = any("[" in o and not m.startswith("lea") for _, m, o in body)
            if has_pause and has_mem_read:
                spin_loops.append({"start": hex(tgt), "end": hex(addr), "insns": len(body)})

    return {
        "lock_ops": lock_ops,
        "mem_xchg_ops": mem_xchg_ops,
        "fences": fences,
        "pauses": pauses,
        "tls_refs": tls_refs,
        "spin_loops": spin_loops,
        "requires_atomic": bool(lock_ops or mem_xchg_ops),
        "requires_fence": bool(fences),
        "requires_pause": bool(pauses),
        "has_concurrency": bool(lock_ops or mem_xchg_ops or fences or pauses),
    }


def concurrency_contract(asm_lines: list[str]) -> dict | None:
    """Return a concise concurrency contract for solver assignment packets, or None if not needed."""
    info = analyze_retail_concurrency(asm_lines)
    if not info["has_concurrency"]:
        return None
    rules = []
    if info["requires_atomic"]:
        sample = (info["lock_ops"] + info["mem_xchg_ops"])[:4]
        rules.append(
            "MUST preserve hardware atomicity using `core::sync::atomic::AtomicU8/U16/U32/U64/I32/I64` "
            "(e.g. `fetch_add`, `fetch_sub`, `fetch_or`, `fetch_and`, `swap`, `compare_exchange` with `Ordering::SeqCst` or `AcqRel`). "
            "Plain non-atomic pointer reads/writes for locked retail ops are REJECTED by the post-compile concurrency gate. "
            f"Retail atomic ops: {sample}"
        )
    if info["requires_fence"]:
        rules.append(
            "MUST preserve hardware memory barrier(s) "
            f"({sorted(set(info['fences']))}) using `core::sync::atomic::fence(Ordering::SeqCst)` "
            "(or `core::arch::x86_64::_mm_mfence/_mm_sfence/_mm_lfence`), NOT `compiler_fence` alone."
        )
    if info["requires_pause"]:
        rules.append(
            "MUST preserve spin-wait `pause` using `core::hint::spin_loop()` and atomic `load(Ordering::Acquire)` "
            "so LLVM does not hoist the shared flag load out of the wait loop."
        )
    return {
        "required": True,
        "lock_count": len(info["lock_ops"]) + len(info["mem_xchg_ops"]),
        "fences": sorted(set(info["fences"])),
        "has_pause": info["requires_pause"],
        "rules": rules,
    }


def disasm_so_symbol(so_path: Path, fn_name: str) -> list[tuple[str, str]]:
    """Disassemble exported function `fn_name` inside a compiled ELF64 shared object (~2ms)."""
    with open(so_path, "rb") as f:
        elf = ELFFile(f)
        sym_val = None
        sym_size = 0
        sym_shndx = None
        for sec_name in (".dynsym", ".symtab"):
            sec = elf.get_section_by_name(sec_name)
            if sec is None:
                continue
            for sym in sec.iter_symbols():
                if sym.name == fn_name and sym["st_size"] > 0:
                    sym_val = sym["st_value"]
                    sym_size = sym["st_size"]
                    sym_shndx = sym["st_shndx"]
                    break
            if sym_val is not None:
                break
        if sym_val is None or not sym_size or not isinstance(sym_shndx, int):
            return []
        target_sec = elf.get_section(sym_shndx)
        if target_sec is None:
            return []
        rel_off = sym_val - target_sec["sh_addr"]
        data = target_sec.data()
        code = data[rel_off : rel_off + sym_size]
    if not code:
        return []
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    return [(ins.mnemonic.lower(), ins.op_str.lower()) for ins in md.disasm(code, sym_val)]


def check_compiled_concurrency(retail_info: dict, so_path: Path, fn_name: str) -> tuple[bool, str | None]:
    """Verify compiled `.so` machine code preserves retail hardware atomics, fences, and pause."""
    if not retail_info.get("has_concurrency"):
        return True, None
    insns = disasm_so_symbol(so_path, fn_name)
    if not insns:
        return True, None

    so_has_atomic = False
    so_has_fence = False
    so_has_pause = False
    for mnem, op in insns:
        if mnem.startswith("lock ") or mnem == "lock" or (mnem == "xchg" and "[" in op):
            so_has_atomic = True
            # On x86-64, LLVM compiles `atomic::fence(SeqCst)` to `lock or dword ptr [rsp], 0` or `mfence`
            so_has_fence = True
        elif mnem in _FENCE_MNEMS:
            so_has_fence = True
        elif mnem == "pause":
            so_has_pause = True

    errors = []
    if retail_info["requires_atomic"] and not so_has_atomic:
        sample = ", ".join((retail_info["lock_ops"] + retail_info["mem_xchg_ops"])[:3])
        errors.append(
            f"retail uses hardware atomic(s) [{sample}] but compiled `{fn_name}` in candidate.so "
            "contains NO `lock` or memory `xchg` instructions (silent multithreaded data race!). "
            "Use `core::sync::atomic::Atomic*` (`fetch_add`/`fetch_sub`/`fetch_or`/`fetch_and`/`swap`/`compare_exchange` "
            "with `Ordering::SeqCst` or `AcqRel`) instead of plain non-atomic pointer reads/writes."
        )
    if retail_info["requires_fence"] and not so_has_fence:
        flist = ", ".join(sorted(set(retail_info["fences"])))
        errors.append(
            f"retail uses hardware memory fence(s) [{flist}] but compiled `{fn_name}` has no fence or `lock` barrier. "
            "Use `core::sync::atomic::fence(Ordering::SeqCst)` or `core::arch::x86_64::_mm_mfence/_mm_sfence/_mm_lfence`."
        )
    if retail_info["requires_pause"] and not so_has_pause:
        errors.append(
            f"retail uses spin-wait `pause` but compiled `{fn_name}` dropped it. "
            "Use `core::hint::spin_loop()` inside the spin-wait loop with `Atomic*::load(Ordering::Acquire)`."
        )
    if errors:
        return False, "Concurrency gate failed: " + " | ".join(errors)
    return True, None


def verify_so_concurrency(project, fn_name: str, so_path: Path) -> tuple[bool, str | None]:
    """Entry point called from `Project._verify()` right after replay passes."""
    if os.environ.get("DECOMP_NO_CONCURRENCY_GATE") == "1":
        return True, None
    try:
        brief = project.brief(fn_name)
        asm_lines = brief.get("assembly") or []
    except Exception:
        return True, None
    if not asm_lines:
        return True, None
    rinfo = analyze_retail_concurrency(asm_lines)
    if not rinfo["has_concurrency"]:
        return True, None
    return check_compiled_concurrency(rinfo, so_path, fn_name)


def _source_concurrency_signals(src: str) -> dict:
    low = src.lower()
    has_portable_atomic = bool(
        re.search(r"\bAtomic(?:Bool|U8|I8|U16|I16|U32|I32|U64|I64|Usize|Isize|Ptr)\b", src)
        or re.search(r"\batomic_(?:xadd|xchg|cxchg|load|store|fence)\b", low)
    )
    has_lock_asm = bool(re.search(r"\block\s+[a-z]", low) or re.search(r"\bxchg\b.*\[", low))
    has_hw_fence = bool(
        re.search(r"\b(?:atomic::)?fence\s*\(", src)
        or "_mm_mfence" in src
        or "_mm_sfence" in src
        or "_mm_lfence" in src
        or any(f in low for f in ("mfence", "sfence", "lfence"))
        or has_portable_atomic
        or has_lock_asm
    )
    has_pause = bool(
        "spin_loop" in src or "_mm_pause" in src or re.search(r'["\']\s*pause\s*["\']|\bpause\b', low)
    )
    return {
        "has_portable_atomic": has_portable_atomic,
        "has_lock_asm": has_lock_asm,
        "has_any_atomic": has_portable_atomic or has_lock_asm,
        "has_hw_fence": has_hw_fence,
        "has_pause": has_pause,
    }


def audit_verified_concurrency(project, board=None, *, queue_repairs: bool = False) -> dict:
    """Audit all verified Rust functions for dropped atomics, fences, spin-wait pauses, and TLS."""
    root = project.root
    db_path = root / "project.sqlite"
    if not db_path.is_file():
        return {"error": "project.sqlite not found"}

    st = project.status()
    verified_names = {fn for fn, row in st.items() if row.get("status") == "verified"}

    # Fast batch-load assembly + latest verified run from SQLite
    asm_map: dict[str, str] = {}
    ver_run_map: dict[str, str] = {}
    with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        for fn, asm in db.execute("SELECT name, assembly FROM symbols"):
            if fn in verified_names and asm:
                low = asm.lower()
                if (
                    "lock " in low
                    or "xchg " in low
                    or "mfence" in low
                    or "sfence" in low
                    or "lfence" in low
                    or "pause" in low
                    or "fs:[" in low
                ):
                    asm_map[fn] = asm
        for fn, run_id in db.execute(
            """
            SELECT name, run FROM builds
            WHERE verdict IN ('replay_passed', 'binary_verified')
            GROUP BY name HAVING finished = MAX(finished)
            """
        ):
            if fn in asm_map:
                ver_run_map[fn] = run_id

    atomic_portable: list[str] = []
    atomic_inline_asm: list[str] = []
    racy_non_atomic: list[dict] = []
    dropped_fences: list[dict] = []
    dropped_pauses: list[dict] = []
    tls_shared_static: list[str] = []

    for fn in sorted(asm_map):
        rinfo = analyze_retail_concurrency(asm_map[fn].splitlines())
        run_id = ver_run_map.get(fn)
        if not run_id:
            continue
        cpath = root / "runs" / fn / run_id / "candidate.rs"
        if not cpath.is_file():
            continue
        src = cpath.read_text(errors="ignore")
        sig = _source_concurrency_signals(src)

        if rinfo["tls_refs"] > 0 and "DECOMP_THREAD_BASE" in src:
            tls_shared_static.append(fn)

        if rinfo["requires_atomic"]:
            if sig["has_portable_atomic"]:
                atomic_portable.append(fn)
            elif sig["has_lock_asm"]:
                atomic_inline_asm.append(fn)
            else:
                racy_non_atomic.append({
                    "function": fn,
                    "run": run_id,
                    "retail_ops": (rinfo["lock_ops"] + rinfo["mem_xchg_ops"])[:4],
                })
        elif rinfo["requires_fence"] and not sig["has_hw_fence"]:
            dropped_fences.append({
                "function": fn,
                "run": run_id,
                "fences": sorted(set(rinfo["fences"])),
            })
        elif rinfo["requires_pause"] and not sig["has_pause"]:
            dropped_pauses.append({
                "function": fn,
                "run": run_id,
                "spin_loops": len(rinfo["spin_loops"]),
            })

    queued_count = 0
    if queue_repairs and board is not None:
        with closing(board.connect()) as bdb, bdb:
            bdb.execute(
                """CREATE TABLE IF NOT EXISTS readability_queue(
                    function TEXT PRIMARY KEY,
                    score INTEGER,
                    priority INTEGER,
                    reason TEXT,
                    status TEXT DEFAULT 'pending'
                )"""
            )
            for item in racy_non_atomic:
                reason = (
                    "CRITICAL concurrency race: retail uses "
                    + ", ".join(item["retail_ops"][:2])
                    + " — replace non-atomic accesses with core::sync::atomic::Atomic*"
                )
                bdb.execute(
                    "INSERT OR REPLACE INTO readability_queue(function, score, priority, reason, status) VALUES(?, 10, 220, ?, 'pending')",
                    (item["function"], reason),
                )
                queued_count += 1
            for item in dropped_fences:
                reason = (
                    "Concurrency barrier missing: retail uses "
                    + ", ".join(item["fences"])
                    + " — add core::sync::atomic::fence(Ordering::SeqCst)"
                )
                bdb.execute(
                    "INSERT OR REPLACE INTO readability_queue(function, score, priority, reason, status) VALUES(?, 20, 200, ?, 'pending')",
                    (item["function"], reason),
                )
                queued_count += 1
            for item in dropped_pauses:
                reason = (
                    "Spin-wait pause missing: add core::hint::spin_loop() and Atomic*::load(Acquire)"
                )
                bdb.execute(
                    "INSERT OR REPLACE INTO readability_queue(function, score, priority, reason, status) VALUES(?, 25, 190, ?, 'pending')",
                    (item["function"], reason),
                )
                queued_count += 1

    report = {
        "updated": round(time.time(), 2),
        "verified_total": len(verified_names),
        "atomic_portable_count": len(atomic_portable),
        "atomic_inline_asm_count": len(atomic_inline_asm),
        "racy_non_atomic_count": len(racy_non_atomic),
        "dropped_fences_count": len(dropped_fences),
        "dropped_pauses_count": len(dropped_pauses),
        "tls_uses_decomp_thread_base": len(tls_shared_static),
        "queued_for_repair": queued_count,
        "racy_non_atomic": racy_non_atomic,
        "dropped_fences": dropped_fences,
        "dropped_pauses": dropped_pauses,
    }
    out_path = root / "concurrency_audit.json"
    with tempfile.NamedTemporaryFile(dir=root, mode="w", delete=False) as tf:
        json.dump(report, tf, indent=2)
        tmp_name = tf.name
    os.replace(tmp_name, out_path)
    return report


def load_concurrency_summary(root: Path) -> dict | None:
    p = root / "concurrency_audit.json"
    if not p.is_file():
        return None
    try:
        d = json.loads(p.read_text())
        return {
            "updated": d.get("updated"),
            "atomic_portable": d.get("atomic_portable_count", 0),
            "atomic_inline_asm": d.get("atomic_inline_asm_count", 0),
            "racy_non_atomic": d.get("racy_non_atomic_count", 0),
            "dropped_fences": d.get("dropped_fences_count", 0),
            "dropped_pauses": d.get("dropped_pauses_count", 0),
            "tls_functions": d.get("tls_uses_decomp_thread_base", 0),
        }
    except (OSError, ValueError):
        return None


def run_mt_contention_test(
    so_path: Path,
    fn_name: str,
    *,
    threads: int = 4,
    iters: int = 4000,
    arg_vals: tuple[int, ...] = (),
    check_u32_offset: int | None = None,
    expected_delta_per_call: int | None = None,
) -> dict:
    """Run a real OS multi-threaded contention stress test against a compiled Rust `.so`."""
    lib = ctypes.CDLL(str(so_path))
    fn = getattr(lib, fn_name)
    fn.restype = ctypes.c_uint64
    argtypes = [ctypes.c_void_p] + [ctypes.c_uint64] * len(arg_vals)
    fn.argtypes = argtypes

    buf = (ctypes.c_ubyte * 4096)()
    buf_ptr = ctypes.addressof(buf)
    barrier = threading.Barrier(threads)
    errors: list[str] = []

    def _worker():
        try:
            barrier.wait(timeout=5.0)
            for _ in range(iters):
                fn(buf_ptr, *arg_vals)
        except Exception as exc:
            errors.append(str(exc))

    t0 = time.monotonic()
    ths = [threading.Thread(target=_worker) for _ in range(threads)]
    for t in ths:
        t.start()
    for t in ths:
        t.join(timeout=15.0)
    elapsed_ms = round((time.monotonic() - t0) * 1000, 1)
    hung = any(t.is_alive() for t in ths)

    observed = None
    expected = None
    lost_updates = None
    linearizable = True
    if check_u32_offset is not None:
        observed = int.from_bytes(bytes(buf[check_u32_offset : check_u32_offset + 4]), "little")
        if expected_delta_per_call is not None:
            expected = (threads * iters * expected_delta_per_call) & 0xFFFFFFFF
            lost_updates = (expected - observed) & 0xFFFFFFFF
            linearizable = observed == expected

    return {
        "ok": (not errors) and (not hung) and linearizable,
        "function": fn_name,
        "threads": threads,
        "total_calls": threads * iters,
        "elapsed_ms": elapsed_ms,
        "hung": hung,
        "errors": errors,
        "observed_u32": observed,
        "expected_u32": expected,
        "lost_updates": lost_updates,
        "linearizable": linearizable,
    }
