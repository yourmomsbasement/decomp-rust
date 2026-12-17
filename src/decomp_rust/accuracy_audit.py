"""Deep translation accuracy auditing & verification suite (zero revision drift).

Covers 4 major accuracy dimensions beyond single-function happy-path replay:
  1. Inline-`asm!` Clobber & SysV ABI Canary Audit (`audit_inline_asm_clobbers`, `run_abi_canary_check`):
     - Static audit across all inline-`asm!` functions for `options(preserves_flags)` on
       flag-clobbering instructions, `options(nostack)` on stack-touching instructions, and
       undeclared writes to callee-saved registers (`rbx`/`r12`–`r15`).
     - Dynamic `libabi_canary.so` sentinel check verifying `rbx..r15`, `rsp`, `DF`, and `MXCSR`.
  2. IEEE-754 Corner-Case & `cvttss2si`/`cvttsd2si` Audit (`float_int_contract`, `audit_ieee754_cvtt`):
     - Flags verified functions where retail uses x86 `cvttss2si`/`cvttsd2si` (`0x80000000` on
       NaN/±Inf/OOB) while Rust uses saturating `as i32`/`as i64`, and runs differential IEEE-754
       boundary tests (`NaN`, `-0.0`, `±Inf`, subnormals, `±2^31`, `i32::MIN/-1`).
  3. Untaken-Branch Counterexample Hunt on Partial-Coverage Functions (`hunt_partial_counterexamples`):
     - Runs heavy fresh-seed differential stress (`replay_runtime.stress` / `general_synth.stress`)
       against already-verified `partial=True` functions to catch bugs on untaken paths without
       altering any fixture revision hash.
  4. Un-Mocked Whole-Call-Tree Integration Sweep (`run_unmocked_integration_sweep`):
     - Links verified callers with real compiled verified callees (`retail->retail` vs `Rust->Rust`)
       using `verifier.audit_unmocked()` to catch real cross-function ABI/side-effect mismatches.
"""
from __future__ import annotations

import ctypes
import json
import os
import re
import sqlite3
import subprocess
import tempfile
import time
from contextlib import closing
from pathlib import Path

_PKG_DIR = Path(__file__).resolve().parent
_CANARY_LIB_PATH = _PKG_DIR / "libabi_canary.so"
_CANARY_LIB = None

_FLAG_CLOBBER_RE = re.compile(
    r"\b(?:add|sub|adc|sbb|inc|dec|neg|cmp|test|and|or|xor|shl|shr|sar|sal|rol|ror|mul|imul|ucomis[sd]|comis[sd]|vucomis[sd]|vcomis[sd]|bt[src]?|bsf|bsr|popcnt|tzcnt|lzcnt)\b",
    re.IGNORECASE,
)
_STACK_TOUCH_RE = re.compile(
    r"\b(?:push|pop|pushf|popf|call)\b|(?:sub|add)\s+rsp\b|\[rsp\b",
    re.IGNORECASE,
)
_CALLEE_SAVED_RE = re.compile(r"\b(rbx|r12|r13|r14|r15)\b", re.IGNORECASE)
_CVTT_RE = re.compile(r"\bv?cvtt(s[sd]|p[sd])2(si|dq)\b", re.IGNORECASE)
_ADDR_LINE_RE = re.compile(r"^\s*([0-9a-fA-F]+)\s+")
_VIOLATION_BITS = (
    (0x01, "rbx_clobbered"),
    (0x02, "r12_clobbered"),
    (0x04, "r13_clobbered"),
    (0x08, "r14_clobbered"),
    (0x10, "r15_clobbered"),
    (0x20, "rsp_unbalanced"),
    (0x40, "df_flag_set"),
    (0x80, "mxcsr_corrupted"),
    (0x100, "signal_fault"),
)


def _load_canary():
    global _CANARY_LIB
    if _CANARY_LIB is not None:
        return _CANARY_LIB
    if not _CANARY_LIB_PATH.is_file():
        return None
    lib = ctypes.CDLL(str(_CANARY_LIB_PATH))
    fn = lib.abi_canary_call
    fn.restype = ctypes.c_uint64
    fn.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.POINTER(ctypes.c_uint32),
    ]
    _CANARY_LIB = lib
    return lib


def decode_canary_mask(mask: int) -> list[str]:
    return [name for bit, name in _VIOLATION_BITS if mask & bit]


def run_abi_canary_check(
    so_path: Path,
    fn_name: str,
    *,
    args: tuple[int, ...] = (),
) -> dict:
    """Invoke `fn_name` in `so_path` through `libabi_canary.so` to verify SysV callee-saved ABI."""
    canary = _load_canary()
    if canary is None:
        return {"ok": False, "error": "libabi_canary.so not built"}
    target_lib = ctypes.CDLL(str(so_path))
    sym = getattr(target_lib, fn_name)
    fn_ptr = ctypes.cast(sym, ctypes.c_void_p).value
    buf = (ctypes.c_ubyte * 4096)()
    buf_ptr = ctypes.addressof(buf)
    a = list(args[:6])
    if not a:
        a = [buf_ptr]
    while len(a) < 6:
        a.append(0)
    mask = ctypes.c_uint32(0)
    ret = canary.abi_canary_call(fn_ptr, a[0], a[1], a[2], a[3], a[4], a[5], ctypes.byref(mask))
    mval = int(mask.value)
    violations = decode_canary_mask(mval)
    return {
        "ok": mval == 0,
        "function": fn_name,
        "return_rax": int(ret),
        "violation_mask": mval,
        "violations": violations,
    }


def _extract_asm_blocks(src: str) -> list[str]:
    """Extract all `asm!(...)` / `core::arch::asm!(...)` invocations from Rust source."""
    blocks: list[str] = []
    for m in re.finditer(r"(?<![A-Za-z0-9_])(?:core::arch::|std::arch::)?asm!\s*\(", src):
        start = m.end() - 1
        depth = 0
        in_str = False
        esc = False
        end = -1
        for i in range(start, len(src)):
            ch = src[i]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
                continue
            if ch == '"':
                in_str = True
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    end = i
                    break
        if end > start:
            blocks.append(src[start + 1 : end])
    return blocks


def _asm_template_instructions(blk: str) -> list[str]:
    """Extract non-empty, non-comment assembly instruction statements from an `asm!(...)` body."""
    # Handle both normal `"..."` and raw `r#"..."#` string literals
    raw_lits = re.findall(r'r(#*)"(.*?)"\1', blk, flags=re.S)
    stripped_blk = re.sub(r'r(#*)"(.*?)"\1', ' ', blk, flags=re.S)
    norm_lits = re.findall(r'"((?:\\.|[^"\\])*)"', stripped_blk)
    chunks = [body for _, body in raw_lits] + norm_lits
    insns: list[str] = []
    for ch in chunks:
        # Skip single-word register names / constraints like "rax", "xmm0", "rdi"
        if re.fullmatch(r"[A-Za-z0-9_]{1,8}", ch.strip()):
            continue
        for part in re.split(r"[\n;]", ch.replace("\\n", "\n")):
            ln = part.split("#", 1)[0].split("//", 1)[0].strip()
            if not ln or ln.endswith(":"):
                continue
            insns.append(ln)
    return insns


def check_no_raw_asm(source: str) -> tuple[bool, str]:
    """Verify gate: forbid `naked_asm!`, `global_asm!`, `@GOTPCREL`, and multi-instruction
    raw assembly dumps so solvers always produce genuine portable Rust 2021."""
    if re.search(r"\b(?:core::arch::|std::arch::)?naked_asm!\s*\(", source) or "#[naked]" in source or "#[unsafe(naked)]" in source:
        return (
            False,
            "Raw assembly rejected: `naked_asm!` / `#[unsafe(naked)]` is forbidden. "
            "Translate the function into genuine Rust 2021 using `core::arch::x86_64` AVX/SSE intrinsics "
            "and `core::sync::atomic`.",
        )
    if re.search(r"\b(?:core::arch::|std::arch::)?global_asm!\s*\(", source):
        return (
            False,
            "Raw assembly rejected: `global_asm!` is forbidden. "
            "Write genuine Rust 2021 using `core::arch::x86_64` intrinsics.",
        )
    if "@GOTPCREL" in source or "@PLT" in source:
        return (
            False,
            "Raw assembly rejected: ELF-specific `@GOTPCREL`/`@PLT` assembly is non-portable and forbidden. "
            "Reference extern symbols directly in Rust 2021.",
        )
    if "asm!" in source:
        blocks = _extract_asm_blocks(source)
        total_insns = 0
        total_chars = 0
        for blk in blocks:
            insns = _asm_template_instructions(blk)
            total_insns += len(insns)
            total_chars += len(blk)
            if len(insns) > 3:
                return (
                    False,
                    f"Raw assembly rejected: inline `asm!` block contains {len(insns)} assembly instructions (max 3). "
                    "Replace assembly blocks with genuine Rust 2021, `core::arch::x86_64` SIMD intrinsics, "
                    "and `core::sync::atomic`.",
                )
        if total_insns > 6 or total_chars > 450:
            return (
                False,
                f"Raw assembly rejected: function contains excessive inline `asm!` ({total_insns} instructions, {total_chars} chars). "
                "Translate the logic into genuine Rust 2021 using `core::arch::x86_64` intrinsics.",
            )
    return True, ""


def audit_raw_asm_functions(project, board=None, *, queue_repairs: bool = True) -> dict:
    """Scan all verified functions for `naked_asm!`, `global_asm!`, or whole-body/heavy inline `asm!`
    and optionally queue them at the front of `readability_queue` (priority 195)."""
    root = project.root
    ver = _latest_verified_map(root)
    naked_list: list[dict] = []
    global_list: list[dict] = []
    whole_asm_list: list[dict] = []
    rs_done = False
    from . import crate_export as _ce
    rs_bin = _ce._export_rs_bin()
    if rs_bin is not None and ver:
        tmp_tsv = None
        try:
            with tempfile.NamedTemporaryFile("w", suffix=".tsv", delete=False) as tf:
                tmp_tsv = Path(tf.name)
                for fn, run_id in sorted(ver.items()):
                    tf.write(f"{fn}\t{run_id}\t{root / 'runs' / fn / run_id / 'candidate.rs'}\n")
            rproc = subprocess.run(
                [str(rs_bin), "--audit-scan", str(tmp_tsv)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if rproc.returncode == 0 and rproc.stdout:
                rd = json.loads(rproc.stdout)
                if rd.get("ok"):
                    naked_list = list(rd.get("naked_asm") or [])
                    global_list = list(rd.get("global_asm") or [])
                    whole_asm_list = list(rd.get("whole_body_asm") or [])
                    rs_done = True
        except Exception:
            rs_done = False
        finally:
            if tmp_tsv is not None:
                tmp_tsv.unlink(missing_ok=True)

    if not rs_done:
        for fn, run_id in sorted(ver.items()):
            cp = root / "runs" / fn / run_id / "candidate.rs"
            if not cp.is_file():
                continue
            src = cp.read_text(errors="ignore")
            if "naked_asm!" in src or "#[unsafe(naked)]" in src or "#[naked]" in src:
                naked_list.append({"function": fn, "run": run_id, "kind": "naked_asm", "bytes": len(src)})
            elif "global_asm!" in src:
                global_list.append({"function": fn, "run": run_id, "kind": "global_asm", "bytes": len(src)})
            elif re.search(r"(?<![A-Za-z0-9_])(?:core::arch::|std::arch::)?asm!", src):
                blocks = _extract_asm_blocks(src)
                asm_chars = sum(len(b) for b in blocks)
                if asm_chars > len(src) * 0.45 or asm_chars > 600:
                    whole_asm_list.append({"function": fn, "run": run_id, "kind": "whole_body_asm", "bytes": len(src)})

    flagged = naked_list + global_list + whole_asm_list
    queued = 0
    if queue_repairs and board is not None and flagged:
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
            for item in flagged:
                fn = item["function"]
                kind = item["kind"]
                # Preserve higher-priority concurrency/ABI bugs (200-225) if already pending
                existing = bdb.execute(
                    "SELECT priority, status FROM readability_queue WHERE function=?", (fn,)
                ).fetchone()
                if existing and existing[1] == "pending" and (existing[0] or 0) > 195:
                    continue
                if kind == "naked_asm":
                    reason = "Raw naked_asm! dump: rewrite entire function into genuine Rust 2021 (no naked_asm!/global_asm!/multi-line asm!)"
                    score = 0
                    prio = 198
                elif kind == "global_asm":
                    reason = "Raw global_asm! dump: rewrite entire function into genuine Rust 2021 (no naked_asm!/global_asm!/multi-line asm!)"
                    score = 0
                    prio = 198
                else:
                    reason = "Whole-body inline asm! dump: rewrite into genuine Rust 2021 using core::arch::x86_64 intrinsics (no multi-line asm!)"
                    score = 5
                    prio = 195
                bdb.execute(
                    "INSERT OR REPLACE INTO readability_queue(function, score, priority, reason, status) VALUES(?, ?, ?, ?, 'pending')",
                    (fn, score, prio, reason),
                )
                queued += 1
    return {
        "naked_asm_count": len(naked_list),
        "global_asm_count": len(global_list),
        "whole_body_asm_count": len(whole_asm_list),
        "flagged_count": len(flagged),
        "queued": queued,
        "flagged": flagged,
    }


def mark_audit_item_resolved(project_root: Path, function: str) -> None:
    """Called when a function passes verification: mark it done in `readability_queue` and
    live-prune it from `concurrency_audit.json` and `accuracy_audit.json` so dashboard counts stay accurate."""
    root = Path(project_root)
    q_db = root / "assignments.sqlite"
    if q_db.is_file():
        try:
            with closing(sqlite3.connect(q_db, timeout=15)) as db, db:
                if db.execute("SELECT 1 FROM sqlite_master WHERE name='readability_queue'").fetchone():
                    db.execute("UPDATE readability_queue SET status='done' WHERE function=?", (function,))
        except sqlite3.Error:
            pass

    # Prune from concurrency_audit.json if present (recompute all three category counts live!)
    cp = root / "concurrency_audit.json"
    if cp.is_file():
        try:
            d = json.loads(cp.read_text())
            c_changed = False
            for lst_k, cnt_k in (
                ("racy_non_atomic", "racy_non_atomic_count"),
                ("dropped_fences", "dropped_fences_count"),
                ("dropped_pauses", "dropped_pauses_count"),
            ):
                fl = d.get(lst_k)
                if isinstance(fl, list):
                    old_n = len(fl)
                    fl = [x for x in fl if not (isinstance(x, dict) and x.get("function") == function)]
                    if len(fl) != old_n:
                        d[lst_k] = fl
                        d[cnt_k] = len(fl)
                        c_changed = True
            if c_changed:
                d["updated"] = round(time.time(), 2)
                with tempfile.NamedTemporaryFile(dir=root, mode="w", delete=False) as tf:
                    json.dump(d, tf, indent=2)
                    tmp_n = tf.name
                os.replace(tmp_n, cp)
        except (OSError, ValueError):
            pass

    # Prune from accuracy_audit.json if present
    ap = root / "accuracy_audit.json"
    if ap.is_file():
        try:
            d = json.loads(ap.read_text())
            changed = False
            sections = (
                ("inline_asm", "flagged", "flagged_count"),
                ("raw_asm", "flagged", "flagged_count"),
                ("ieee754", "ieee_divergences", "ieee_divergences_count"),
                ("partial_hunt", "counterexamples", "counterexamples_count"),
                ("unmocked", "failed", "failed_count"),
                ("mxcsr", "missing_mxcsr", "missing_mxcsr_count"),
            )
            for sec, lst_k, cnt_k in sections:
                sub = d.get(sec)
                if isinstance(sub, dict) and isinstance(sub.get(lst_k), list):
                    old_len = len(sub[lst_k])
                    sub[lst_k] = [x for x in sub[lst_k] if not (isinstance(x, dict) and x.get("function") == function)]
                    if len(sub[lst_k]) != old_len:
                        sub[cnt_k] = len(sub[lst_k])
                        changed = True
            if changed:
                d["updated"] = round(time.time(), 2)
                with tempfile.NamedTemporaryFile(dir=root, mode="w", delete=False) as tf:
                    json.dump(d, tf, indent=2)
                    tmp_n = tf.name
                os.replace(tmp_n, ap)
        except (OSError, ValueError):
            pass


def check_inline_asm_source(src: str) -> list[str]:
    """Statically audit inline `asm!` blocks for inaccurate `options(...)` or undeclared clobbers."""
    if "asm!" not in src:
        return []
    # Naked functions manage their own prologue/epilogue completely
    if "#[naked]" in src or "#[unsafe(naked)]" in src:
        return []
    issues: list[str] = []
    for blk in _extract_asm_blocks(src):
        lits = re.findall(r'"((?:\\.|[^"\\])*)"', blk)
        asm_text = "\n".join(lits)
        if not asm_text.strip():
            continue
        opt_m = re.search(r"options\s*\(([^)]*)\)", blk)
        opts = {o.strip() for o in opt_m.group(1).split(",")} if opt_m else set()

        if "preserves_flags" in opts and _FLAG_CLOBBER_RE.search(asm_text):
            m_f = _FLAG_CLOBBER_RE.search(asm_text)
            issues.append(f"preserves_flags_violation:{m_f.group(0).lower()}")
        if "nostack" in opts and _STACK_TOUCH_RE.search(asm_text):
            m_s = _STACK_TOUCH_RE.search(asm_text)
            issues.append(f"nostack_violation:{m_s.group(0).lower()}")

        # Check callee-saved register writes inside asm template that aren't push/popped or bound
        for reg in ("rbx", "r12", "r13", "r14", "r15"):
            # Look for destination operand writes like `mov rbx, ...` or `xor r12d, ...`
            if re.search(rf"\b(?:mov|lea|xor|add|sub|and|or|pop|inc|dec|imul)\w*\s+{reg}\b", asm_text, re.IGNORECASE):
                pushed = bool(re.search(rf"\bpush\w*\s+{reg}\b", asm_text, re.IGNORECASE))
                declared = bool(re.search(rf'(?:in|out|inout|lateout|inlateout)\s*\(\s*"{reg}"', blk, re.IGNORECASE))
                if not pushed and not declared:
                    issues.append(f"undeclared_callee_saved_write:{reg}")
    return sorted(set(issues))


def float_int_contract(asm_lines: list[str]) -> dict | None:
    """Return a solver hint when retail uses x86 `cvttss2si`/`cvttsd2si` float-to-int truncation."""
    hits = []
    for line in asm_lines:
        m = _CVTT_RE.search(line)
        if m:
            hits.append(m.group(0).lower())
    if not hits:
        return None
    return {
        "cvtt_ops": sorted(set(hits)),
        "note": (
            "Retail uses x86 float-to-int truncation (`cvttss2si`/`cvttsd2si`), which returns "
            "`0x80000000` (`i32::MIN`) / `i64::MIN` on NaN, ±Inf, or out-of-range floats, whereas "
            "Rust `as i32`/`as i64` saturates. Prefer `core::arch::x86_64::_mm_cvttss_si32` / "
            "`_mm_cvttsd_si64` (or check NaN/bounds) for exact edge-case parity."
        ),
    }


def _latest_verified_map(root: Path) -> dict[str, str]:
    db_path = root / "project.sqlite"
    if not db_path.is_file():
        return {}
    with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        return dict(
            db.execute(
                """
                SELECT name, run FROM builds
                WHERE verdict IN ('replay_passed', 'binary_verified')
                GROUP BY name HAVING finished = MAX(finished)
                """
            ).fetchall()
        )


def audit_inline_asm_clobbers(project) -> dict:
    """Fast full-corpus static audit across all verified inline-`asm!` functions (~1s)."""
    root = project.root
    ver = _latest_verified_map(root)
    checked = 0
    flagged: list[dict] = []
    for fn, run_id in sorted(ver.items()):
        cp = root / "runs" / fn / run_id / "candidate.rs"
        if not cp.is_file():
            continue
        src = cp.read_text(errors="ignore")
        if "asm!" not in src:
            continue
        checked += 1
        issues = check_inline_asm_source(src)
        if issues:
            flagged.append({"function": fn, "run": run_id, "issues": issues})
    return {
        "inline_asm_checked": checked,
        "flagged_count": len(flagged),
        "flagged": flagged,
    }


def audit_ieee754_cvtt(project, *, stress_limit: int = 20) -> dict:
    """Identify verified functions using Rust saturating `as i32/i64` for retail `cvttss2si/cvttsd2si`
    and run live differential IEEE-754 adversarial checks via `verifier.audit_adversarial()`."""
    from . import verifier

    root = project.root
    db_path = root / "project.sqlite"
    ver = _latest_verified_map(root)
    cvtt_retail: set[str] = set()
    if db_path.is_file():
        with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
            for fn, asm in db.execute("SELECT name, assembly FROM symbols"):
                if fn in ver and asm and _CVTT_RE.search(asm):
                    cvtt_retail.add(fn)

    saturating_candidates: list[str] = []
    intrinsic_safe: list[str] = []
    for fn in sorted(cvtt_retail):
        cp = root / "runs" / fn / ver[fn] / "candidate.rs"
        if not cp.is_file():
            continue
        src = cp.read_text(errors="ignore")
        if "_mm_cvtt" in src or "cvttss2si" in src.lower() or "cvttsd2si" in src.lower():
            intrinsic_safe.append(fn)
        elif re.search(r"\bas\s+(?:i32|i64)\b", src):
            saturating_candidates.append(fn)

    divergences: list[dict] = []
    tested = 0
    for fn in saturating_candidates[:stress_limit]:
        try:
            res = verifier.verify_adversarial(project, fn, count=24, check_opt0=True)
            tested += 1
            if not res.get("passed", True):
                divergences.append({
                    "function": fn,
                    "detail": (res.get("error") or res.get("detail") or str(res))[:240],
                })
        except Exception:
            continue

    return {
        "retail_cvtt_verified": len(cvtt_retail),
        "intrinsic_safe_count": len(intrinsic_safe),
        "saturating_cast_count": len(saturating_candidates),
        "ieee_stress_tested": tested,
        "ieee_divergences_count": len(divergences),
        "ieee_divergences": divergences,
    }


def hunt_partial_counterexamples(project, *, limit: int = 20, stress_cases: int = 160,
                                 functions: list[str] | None = None, timeout: float = 30.0) -> dict:
    """Run fresh-seed differential stress on already-verified `partial=True` functions to catch
    logic bugs hiding on previously untaken branches (zero revision drift).

    `functions` (optional) restricts the hunt to those symbols, in the given order (used by
    `hunt_scheduler`); the default picks the largest partial functions as before. The result's
    `per_function` list records tested / counterexample / error / no_source per function."""
    from . import replay_pool, verifier

    root = project.root
    ver = _latest_verified_map(root)
    partials: list[tuple[int, str, Path]] = []
    order = {fn: i for i, fn in enumerate(dict.fromkeys(functions))} if functions is not None else None
    for fn in (order if order is not None else ver):
        if fn not in ver:
            continue
        fp = root / "fixtures" / f"{fn}.json"
        if not fp.is_file():
            continue
        try:
            sp = json.loads(fp.read_text())
        except (OSError, ValueError):
            continue
        cov = sp.get("coverage") or {}
        if cov.get("partial") and sp.get("kind") == "generated" and sp.get("generation") in (6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16):
            # Prioritize largest partial functions first (most untaken branches)
            partials.append((int(sp.get("size") or 0), fn, fp))
    if order is not None:
        partials.sort(key=lambda t: order[t[1]])
    else:
        partials.sort(reverse=True)

    tested = 0
    counterexamples: list[dict] = []
    per_function: list[dict] = []
    for _sz, fn, fp in partials[:limit]:
        info = verifier._verified_source(project, fn)
        if not info:
            per_function.append({"function": fn, "status": "no_source"})
            continue
        _, source, _, _ = info
        spec = project.custom(fn)
        engine = project.runner(spec)
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            try:
                so = verifier._compile_so(project, work, fn, source, spec, opt_level="O")
                proc = replay_pool.run_runner(
                    engine.__file__,
                    str(fp),
                    str(project.image),
                    lib_path=str(so),
                    stress=stress_cases,
                    timeout=timeout,
                    cwd=work,
                    check=False,
                )
                tested += 1
                if proc.returncode != 0:
                    detail = (proc.stderr or proc.stdout or "").strip()[-400:]
                    counterexamples.append({"function": fn, "detail": detail})
                    per_function.append({"function": fn, "status": "counterexample", "run": info[0], "detail": detail})
                else:
                    per_function.append({"function": fn, "status": "tested", "run": info[0]})
            except Exception as exc:
                per_function.append({"function": fn, "status": "timeout" if "Timeout" in type(exc).__name__ else "error",
                                     "run": info[0], "detail": f"{type(exc).__name__}: {exc}"[-300:]})
                continue

    return {
        "partial_total": len(partials),
        "partial_hunted": tested,
        "counterexamples_count": len(counterexamples),
        "counterexamples": counterexamples,
        "per_function": per_function,
    }


def run_unmocked_integration_sweep(project, *, limit: int = 24, functions: list[str] | None = None) -> dict:
    """Find verified callers whose direct mocked callees are all verified and run un-mocked
    `retail->retail` vs `Rust->Rust` integration verification via `verifier.audit_unmocked`.

    `functions` (optional) restricts the sweep to those callers, in the given order, and does not
    skip callers already recorded under `verification/` (the caller decides what to re-run)."""
    from . import verifier

    root = project.root
    ver = set(_latest_verified_map(root))
    candidates: list[str] = []
    for fn in (list(dict.fromkeys(functions)) if functions is not None else sorted(ver)):
        if fn not in ver:
            continue
        fp = root / "fixtures" / f"{fn}.json"
        if not fp.is_file():
            continue
        try:
            sp = json.loads(fp.read_text())
        except (OSError, ValueError):
            continue
        mocks = (sp.get("contract") or {}).get("mock_callees") or {}
        if not mocks:
            continue
        # Only eligible when every non-import mocked callee is already verified!
        internal_mocks = [m for m, mi in mocks.items() if not mi.get("is_import")]
        if internal_mocks and all(m in ver for m in internal_mocks):
            # Skip already audited if cached in verification/
            vfile = root / "verification" / f"{fn}.json"
            if functions is None and vfile.is_file():
                try:
                    vd = json.loads(vfile.read_text())
                    if "unmocked" in vd:
                        continue
                except (OSError, ValueError):
                    pass
            candidates.append(fn)

    tested = 0
    passed = 0
    failed: list[dict] = []
    batch = candidates[:limit]
    per_function: dict[str, str] = {fn: "skipped" for fn in batch}
    if batch:
        try:
            urep = verifier.verify_unmocked(project, functions=batch, limit=len(batch))
            passed_list = urep.get("passed") or []
            failed_list = urep.get("failed") or []
            for item in passed_list if isinstance(passed_list, list) else []:
                if isinstance(item, dict) and item.get("function") in per_function:
                    per_function[item["function"]] = "passed"
            for item in failed_list:
                fname = item.get("function", "") if isinstance(item, dict) else str(item)
                if fname in per_function:
                    per_function[fname] = "failed"
            passed = len(passed_list) if isinstance(passed_list, list) else int(passed_list)
            for item in failed_list:
                if isinstance(item, dict):
                    failed.append({
                        "function": item.get("function", ""),
                        "detail": (item.get("error") or item.get("detail") or str(item))[:300],
                    })
                elif isinstance(item, str):
                    failed.append({"function": item, "detail": "unmocked integration mismatch"})
            tested = passed + len(failed)
        except Exception:
            pass

    return {
        "eligible_unmocked_callers": len(candidates),
        "tested": tested,
        "passed": passed,
        "failed_count": len(failed),
        "failed": failed,
        "per_function": per_function,
    }


_VERIFIED_SIG_CACHE: dict[tuple[str, str], tuple[str, dict | None, str | None]] = {}


def _get_verified_callee_sig(project, callee: str) -> tuple[dict | None, str | None]:
    """Return `(parsed_exported_sig, exact_extern_decl_str)` for an already-verified callee."""
    from . import crate_export

    root = project.root
    db_path = root / "project.sqlite"
    if not db_path.is_file():
        return None, None
    try:
        with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
            row = db.execute(
                """
                SELECT run FROM builds
                WHERE name=? AND verdict IN ('replay_passed', 'binary_verified')
                ORDER BY finished DESC LIMIT 1
                """,
                (callee,),
            ).fetchone()
    except sqlite3.Error:
        return None, None
    if not row:
        return None, None
    run_id = row[0]
    ckey = (str(root), callee)
    cached = _VERIFIED_SIG_CACHE.get(ckey)
    if cached is not None and cached[0] == run_id:
        return cached[1], cached[2]
    cp = root / "runs" / callee / run_id / "candidate.rs"
    if not cp.is_file():
        return None, None
    src = cp.read_text(errors="ignore")
    parsed = crate_export.parse_candidate_signatures(callee, src)
    exp = parsed.get("exported")
    decl = None
    if exp is not None:
        params = ", ".join(f"a{i}: {ty}" for i, ty in enumerate(exp["raw_params"]))
        ret = "" if exp["abi_ret"] == "void" else f" -> {exp['raw_ret']}"
        decl = f"fn {callee}({params}){ret};"
    _VERIFIED_SIG_CACHE[ckey] = (run_id, exp, decl)
    return exp, decl


def verified_callee_signatures(project, helper_symbols: list[str], *, limit: int = 16) -> dict[str, str]:
    """Return exact verified `extern "C"` declarations for any already-verified callees in `helper_symbols`."""
    out: dict[str, str] = {}
    for sym in helper_symbols[:limit]:
        _, decl = _get_verified_callee_sig(project, sym)
        if decl:
            out[sym] = decl
    return out


_PIE_CONST_D_RE = re.compile(r"\bconst\s+D_[0-9A-Fa-f]{6,16}\s*:")
_PIE_CAST_PTR_RE = re.compile(r"\b0x0*[0-7][0-9a-fA-F]{5,6}(?:u64|usize)?\s+as\s+\*(?:const|mut)\b")
_PIE_RVA_ARITH_RE = re.compile(r"\b0x0*[0-7][0-9a-fA-F_]{5,8}(?:u64|usize)\s*\.\s*wrapping_(?:add|sub)\s*\(")
_PIE_TRANSMUTE_ADDR_RE = re.compile(r"transmute\s*\([^)]*0x0*[0-7][0-9a-fA-F]{5,6}")
_PIE_HELPER_ADDR_RE = re.compile(r"\b(?:image_address|data)\s*\(\s*0x0*[0-7][0-9a-fA-F]{5,6}")
_SENTINEL_5A_RE = re.compile(r"\b0x5a5a_?5a5a(?:_?5a5a_?5a5a)?(?:u64|usize|i64|u32)?\b", re.IGNORECASE)
_FN_ANCHOR_EXT_BLOCK_RE = re.compile(r'extern\s+"C"\s*\{([^}]*)\}')
_FN_ANCHOR_FN_DECL_RE = re.compile(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
_FN_ANCHOR_PUB_FN_RE = re.compile(r'pub\s+unsafe\s+extern\s+"C"\s+fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(')
_FN_ANCHOR_LET_RE = re.compile(r"\blet\s+(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)\b")
_FN_ANCHOR_CAST_TO = ("usize", "u64", "isize", "i64", "*const u8", "*mut u8", "*const ()")
_FN_ANCHOR_ARITH = ("wrapping_add(", "wrapping_sub(", ".add(", ".sub(", ".byte_add(", ".byte_sub(", ".offset(", " + ", " - ")


def check_source_function_anchor_safety(source: str) -> tuple[bool, str | None]:
    """Reject function-pointer anchor arithmetic (`(func_XXXXXXXX as usize).wrapping_add(offset)`
    or `let anchor = helper as *const () as u64; anchor.wrapping_add(...)`).

    In isolated replay, mocked callees live at their retail address (`0x00xxxxxx`), so
    `callee + (global - callee)` accidentally matches the retail global. In the linked hybrid
    ELF, verified callees move to Rust `.text` (`0x08xxxxxx`) while retail globals stay at
    `0x00xxxxxx`, causing function-anchor arithmetic to land inside `.rela.dyn` / `.rodata`."""
    clean = re.sub(r"//[^\n]*", "", source)
    clean = re.sub(r"/\*[\s\S]*?\*/", "", clean)
    if " as " not in clean:
        return True, None
    fn_ids: set[str] = set()
    for em in _FN_ANCHOR_EXT_BLOCK_RE.finditer(clean):
        for fm in _FN_ANCHOR_FN_DECL_RE.finditer(em.group(1)):
            fn_ids.add(fm.group(1))
    for fm in _FN_ANCHOR_PUB_FN_RE.finditer(clean):
        fn_ids.add(fm.group(1))
    if not fn_ids:
        return True, None
    for fn_id in sorted(fn_ids):
        # Case 1: direct `<fn_id> as ...` cast to int/ptr followed by arithmetic (inline or via assigned var)
        needle = fn_id + " as "
        pos = clean.find(needle)
        while pos != -1:
            if pos == 0 or not (clean[pos - 1].isalnum() or clean[pos - 1] == "_"):
                lstart = clean.rfind("\n", 0, pos) + 1
                send = clean.find(";", pos)
                if send == -1 or send - pos > 320:
                    send = min(len(clean), pos + 220)
                stmt = clean[lstart : send + 1]
                tail = stmt[pos - lstart :]
                # Restrict direct-arithmetic check to the cast expression itself (stop before `,` or `)(` separating call args)
                expr_end = len(tail)
                for sep in (",", ")("):
                    si = tail.find(sep)
                    if si != -1 and si < expr_end:
                        expr_end = si
                cast_expr = tail[:expr_end]
                if "transmute" not in stmt and any(ct in cast_expr for ct in _FN_ANCHOR_CAST_TO):
                    direct = any(op in cast_expr for op in _FN_ANCHOR_ARITH)
                    var_hit = False
                    lm = _FN_ANCHOR_LET_RE.search(stmt[: pos - lstart])
                    if lm:
                        vn = lm.group(1)
                        nxt = clean[send + 1 :]
                        if re.search(
                            r"(?:\b"
                            + re.escape(vn)
                            + r"\b(?:\s+as\s+(?:usize|u64|isize|i64))?\s*(?:\.\s*(?:wrapping_add|wrapping_sub|add|sub|byte_add|byte_sub|offset)\s*\(|[+\-]\s*(?:0x|[0-9A-Z]))|wrapping_(?:add|sub)\s*\(\s*"
                            + re.escape(vn)
                            + r"\s*\))",
                            nxt,
                        ):
                            var_hit = True
                    if direct or var_hit:
                        return (
                            False,
                            f"Hybrid-unsafe function-anchor pointer arithmetic on `{fn_id}` (`{stmt.strip()[:90]}`): "
                            "verified functions relocate to Rust `.text` (0x08xxxxxx) while retail globals stay at `0x00xxxxxx`. "
                            'Declare `extern "C" { static [mut] D_XXXXXXXX: u8; }` and use `core::ptr::addr_of!(D_XXXXXXXX)` instead.',
                        )
            pos = clean.find(needle, pos + len(needle))
        # Case 2: `let helper: ... = <fn_id>;` then `helper as usize` + arithmetic
        for lm in re.finditer(r"\blet\s+(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)\b[^;=\n]*=\s*" + re.escape(fn_id) + r"\s*;", clean):
            vn = lm.group(1)
            nxt = clean[lm.end() :]
            cm = re.search(r"\b" + re.escape(vn) + r"\s+as\s+(?:usize|u64|isize|i64|\*const)", nxt)
            if cm:
                after_cast = nxt[cm.start() : min(len(nxt), cm.start() + 300)]
                if any(op in after_cast for op in _FN_ANCHOR_ARITH):
                    return (
                        False,
                        f"Hybrid-unsafe function-anchor pointer arithmetic via alias `{vn}` of `{fn_id}`: "
                        "verified functions relocate to Rust `.text` (0x08xxxxxx) while retail globals stay at `0x00xxxxxx`. "
                        'Declare `extern "C" { static [mut] D_XXXXXXXX: u8; }` and use `core::ptr::addr_of!(D_XXXXXXXX)` instead.',
                    )
    return True, None


def check_source_pie_safety(
    source: str,
    *,
    fn_name: str | None = None,
    retail_bytes: bytes | None = None,
    vaddr: int | None = None,
    size: int | None = None,
) -> tuple[bool, str | None]:
    """Reject PIE-unsafe hardcoded retail RVA literals (`const D_...: u64 = 0x...`,
    `transmute(0x00640FD0usize)`, `0x00d9e010 as *const`, `let v = 0x00cd99c0u64;`,
    `const VTABLE: u64 = 0x00d6_8648;`) and function-anchor pointer arithmetic
    (`(func_XXXXXXXX as usize).wrapping_add(offset)`) that pass Unicorn replay but
    crash in the linked PIE hybrid ELF."""
    from . import crate_export

    ok_anchor, err_anchor = check_source_function_anchor_safety(source)
    if not ok_anchor:
        return False, err_anchor

    clean = re.sub(r"//[^\n]*", "", source)
    clean = re.sub(r"/\*[\s\S]*?\*/", "", clean)
    # Skip if source already anchors off an extern D_XXXXXXXX symbol via wrapping_sub/offset
    if crate_export._PIE_ANCHOR_HELPER_RE.search(clean):
        return True, None
    for label, rx in (
        ("hardcoded `const D_...` RVA", _PIE_CONST_D_RE),
        ("hardcoded RVA cast to pointer", _PIE_CAST_PTR_RE),
        ("hardcoded RVA pointer arithmetic", _PIE_RVA_ARITH_RE),
        ("hardcoded RVA transmuted to fn/ptr", _PIE_TRANSMUTE_ADDR_RE),
        ("hardcoded RVA helper call", _PIE_HELPER_ADDR_RE),
    ):
        m = rx.search(clean)
        if m:
            return (
                False,
                f"PIE-unsafe {label} (`{m.group(0)[:60]}`): declare `extern \"C\" {{ fn func_XXXXXXXX(...); static mut D_XXXXXXXX: u8; }}` and use `core::ptr::addr_of_mut!` so PIE relocations work at non-zero image_base.",
            )
    if retail_bytes is not None and vaddr is not None and size is not None and size > 0:
        probed = crate_export._rewrite_pie_rva_literals(
            clean, fn_name or "fn", retail_bytes, int(vaddr), int(size), "__PIE_PROBE__"
        )
        m_probe = re.search(r"__PIE_PROBE__\(([^)]+)\)", probed)
        if m_probe:
            lit = m_probe.group(1).strip()
            return (
                False,
                f"PIE-unsafe hardcoded retail RVA (`{lit}` matches a retail RIP-relative/vtable address): declare `extern \"C\" {{ static D_XXXXXXXX: u8; }}` and compute `core::ptr::addr_of!(D_XXXXXXXX).wrapping_add(offset) as u64` instead of hardcoding `{lit}`.",
            )
    return True, None


def _symbol_addr_size_map(project) -> dict[str, tuple[int, int]]:
    out: dict[str, tuple[int, int]] = {}
    db_p = project.root / "project.sqlite"
    if not db_p.is_file():
        return out
    try:
        with closing(sqlite3.connect(db_p, timeout=20)) as db:
            for nm, addr, sz in db.execute("SELECT name, address, size FROM symbols"):
                out[str(nm)] = (int(addr), int(sz))
    except sqlite3.Error:
        pass
    return out


def audit_pie_safety(project) -> dict:
    """Scan all verified Rust functions for PIE-unsafe hardcoded retail RVA literals
    (including vtable/global u64/usize literals matched against retail RIP-relative instructions)."""
    verified: dict[str, str] = {}
    with closing(sqlite3.connect(project.root / "project.sqlite", timeout=20)) as db:
        for fn, src in db.execute(
            "SELECT name, source FROM builds WHERE verdict IN ('replay_passed','binary_verified') ORDER BY finished ASC"
        ):
            verified[fn] = src
    syms = _symbol_addr_size_map(project)
    elf = getattr(project, "data", None)
    flagged = []
    for fn, src in sorted(verified.items()):
        va_sz = syms.get(fn)
        ok, err = check_source_pie_safety(
            src,
            fn_name=fn,
            retail_bytes=elf,
            vaddr=va_sz[0] if va_sz else None,
            size=va_sz[1] if va_sz else None,
        )
        if not ok:
            flagged.append({"function": fn, "reason": err})
    return {"checked": len(verified), "flagged_count": len(flagged), "flagged": flagged}


def audit_sentinel_returns(project) -> dict:
    """Flag verified functions returning Unicorn's `0x5a5a5a5a...` poison sentinel literal
    where retail assembly actually writes `rax`/`eax`."""
    verified: dict[str, str] = {}
    with closing(sqlite3.connect(project.root / "project.sqlite", timeout=20)) as db:
        for fn, src in db.execute(
            "SELECT name, source FROM builds WHERE verdict IN ('replay_passed','binary_verified') ORDER BY finished ASC"
        ):
            verified[fn] = src
    flagged = []
    for fn, src in sorted(verified.items()):
        if not _SENTINEL_5A_RE.search(src):
            continue
        if re.search(r"(?:return\s+|^\s*)0x5a5a_?5a5a", src, re.IGNORECASE | re.MULTILINE):
            flagged.append({"function": fn, "reason": "Returns literal 0x5a5a5a5a poison sentinel instead of genuine retail return value"})
    return {"checked": len(verified), "flagged_count": len(flagged), "flagged": flagged}


_GP_ARG_REG_SETS = (
    frozenset(("rdi", "edi", "di", "dil")),
    frozenset(("rsi", "esi", "si", "sil")),
    frozenset(("rdx", "edx", "dx", "dl", "dh")),
    frozenset(("rcx", "ecx", "cx", "cl", "ch")),
    frozenset(("r8", "r8d", "r8w", "r8b")),
    frozenset(("r9", "r9d", "r9w", "r9b")),
)
_XMM_ARG_REG_SETS = tuple(frozenset((f"xmm{i}", f"ymm{i}")) for i in range(8))

_KNOWN_PLT_ARITY = {
    0x9843A0: ("memcpy", 3), 0x9843B0: ("memset", 3), 0x984420: ("memcmp", 3),
    0x984450: ("strlen", 1), 0x9846B0: ("strcmp", 2), 0x9846D0: ("strcasecmp", 2),
    0x9847B0: ("strcpy", 2), 0x9847C0: ("strncmp", 3), 0x9848A0: ("strncasecmp", 3),
    0x9849D0: ("strrchr", 2), 0x984EC0: ("sceLibcMspaceFree", 2),
    0x984F00: ("sceLibcMspaceMemalign", 3), 0x984F10: ("sceLibcMspaceReallocalign", 4),
    0x985310: ("strncpy", 3), 0x985550: ("strstr", 2),
}


def _analyze_tail_jmp_insns(insns: list) -> dict | None:
    """Analyze a straight-line tail-jmp thunk (<=96B) for GP/XMM clobbers & reads-before-write."""
    trimmed = list(insns)
    while trimmed and trimmed[-1].mnemonic in ("nop", "int3"):
        trimmed.pop()
    if not trimmed:
        return None
    last = trimmed[-1]
    if last.mnemonic != "jmp" or not last.op_str.startswith("0x"):
        return None
    try:
        tgt = int(last.op_str, 16)
    except ValueError:
        return None
    if any(ins.mnemonic.startswith("j") or ins.mnemonic in ("call", "ret", "ud2") for ins in trimmed[:-1]):
        return None

    gp_clobbered: set[int] = set()
    gp_read_before_write: set[int] = set()
    xmm_clobbered: set[int] = set()
    xmm_read_before_write: set[int] = set()
    is_variadic_zero_al = False

    for ins in trimmed[:-1]:
        mn = ins.mnemonic
        op = ins.op_str
        parts = [x.strip().lower() for x in op.split(",")]
        zero_reg = None
        if mn in ("xor", "sub", "pxor", "xorps", "xorpd") and len(parts) == 2 and parts[0] == parts[1]:
            zero_reg = parts[0]
        elif mn in ("vpxor", "vxorps", "vxorpd") and len(parts) == 3 and parts[1] == parts[2]:
            zero_reg = parts[0]
        if zero_reg in ("al", "eax", "rax"):
            is_variadic_zero_al = True
        if zero_reg is not None:
            for k, names in enumerate(_GP_ARG_REG_SETS):
                if zero_reg in names and k not in gp_read_before_write:
                    gp_clobbered.add(k)
            for k, names in enumerate(_XMM_ARG_REG_SETS):
                if zero_reg in names and k not in xmm_read_before_write:
                    xmm_clobbered.add(k)
            continue
        regs_read, regs_write = ins.regs_access()
        read_names = {ins.reg_name(r) for r in regs_read}
        write_names = {ins.reg_name(r) for r in regs_write}
        for k, names in enumerate(_GP_ARG_REG_SETS):
            if read_names & names and k not in gp_clobbered:
                gp_read_before_write.add(k)
        for k, names in enumerate(_XMM_ARG_REG_SETS):
            if read_names & names and k not in xmm_clobbered:
                xmm_read_before_write.add(k)
        for k, names in enumerate(_GP_ARG_REG_SETS):
            if write_names & names and k not in gp_read_before_write:
                gp_clobbered.add(k)
        for k, names in enumerate(_XMM_ARG_REG_SETS):
            if write_names & names and k not in xmm_read_before_write:
                xmm_clobbered.add(k)

    return {
        "target_va": tgt,
        "n_insns": len(trimmed),
        "gp_clobbered": gp_clobbered,
        "gp_read_before_write": gp_read_before_write,
        "xmm_clobbered": xmm_clobbered,
        "xmm_read_before_write": xmm_read_before_write,
        "is_variadic_zero_al": is_variadic_zero_al,
    }


def check_source_tail_call_passthrough(
    project,
    fn_name: str,
    source: str,
    *,
    vaddr: int | None = None,
    size: int | None = None,
) -> tuple[bool, str | None]:
    """Single-function verify gate: reject straight-line tail-jmp thunks whose Rust signature
    drops pass-through GP/XMM arguments or return value required by the retail tail target."""
    if vaddr is None or size is None or size < 5 or size > 96:
        return True, None
    elf = getattr(project, "data", None)
    if not elf:
        return True, None
    from . import crate_export, elf_image
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64

    raw = elf_image.ElfImage.cached(elf).read(int(vaddr), int(size))
    if not raw:
        return True, None
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    info = _analyze_tail_jmp_insns(list(md.disasm(raw, int(vaddr))))
    if not info:
        return True, None
    tgt = info["target_va"]
    if tgt in _KNOWN_PLT_ARITY:
        target_label, tgt_gp = _KNOWN_PLT_ARITY[tgt]
        tgt_xmm = 0
        tgt_ret = "gp"
        target_kind = "plt"
    else:
        target_sym = None
        try:
            with closing(sqlite3.connect(project.root / "project.sqlite", timeout=10)) as db:
                row = db.execute("SELECT name FROM symbols WHERE address=?", (tgt,)).fetchone()
                if row:
                    target_sym = str(row[0])
        except sqlite3.Error:
            target_sym = None
        if not target_sym or target_sym == fn_name:
            return True, None
        tsig, _decl = _get_verified_callee_sig(project, target_sym)
        if not tsig:
            return True, None
        target_label = target_sym
        tgt_gp = min(6, int(tsig.get("gp_count", 0)))
        tgt_xmm = min(8, int(tsig.get("xmm_count", 0)))
        tgt_ret = str(tsig.get("abi_ret") or "void")
        target_kind = "internal"

    parsed = crate_export.parse_candidate_signatures(fn_name, source)
    exp = parsed.get("exported") or {}
    if not exp:
        return True, None
    my_gp = int(exp.get("gp_count", 0))
    my_xmm = int(exp.get("xmm_count", 0))
    my_ret = str(exp.get("abi_ret") or "void")

    if info["is_variadic_zero_al"]:
        live_gp = [k for k in range(6) if k in info["gp_read_before_write"]]
        live_xmm: list[int] = []
    else:
        live_gp = [k for k in range(6) if (k in info["gp_read_before_write"]) or (k < tgt_gp and k not in info["gp_clobbered"])]
        live_xmm = [k for k in range(8) if (k in info["xmm_read_before_write"]) or (k < tgt_xmm and k not in info["xmm_clobbered"])]

    needed_gp = (max(live_gp) + 1) if live_gp else 0
    needed_xmm = (max(live_xmm) + 1) if live_xmm else 0
    ret_mismatch = (
        info["n_insns"] == 1
        and target_kind == "internal"
        and tgt_ret != "void"
        and my_ret != tgt_ret
    )
    if my_gp < needed_gp or my_xmm < needed_xmm or ret_mismatch:
        return (
            False,
            f"Tail-call passthrough ABI gate failed: retail tail-jmps to `{target_label}` (0x{tgt:x}) "
            f"requiring {needed_gp} GP + {needed_xmm} XMM pass-through args (ret `{tgt_ret}`), "
            f"but `{fn_name}` defines {my_gp} GP + {my_xmm} XMM (ret `{my_ret}`). "
            f"Forward all pass-through arguments and return value to `{target_label}`.",
        )
    return True, None


def audit_tail_call_passthrough(project) -> dict:
    """Detect verified straight-line tail-jmp wrappers (`jmp <PLT/callee>`) whose Rust signature
    drops pass-through GP/XMM parameters or return values required by the PLT import or verified callee."""
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    from . import crate_export, elf_image

    verified: dict[str, str] = {}
    syms: dict[str, tuple[int, int]] = {}
    addr_to_name: dict[int, str] = {}
    with closing(sqlite3.connect(project.root / "project.sqlite", timeout=20)) as db:
        for fn, src in db.execute(
            "SELECT name, source FROM builds WHERE verdict IN ('replay_passed','binary_verified') ORDER BY finished ASC"
        ):
            verified[fn] = src
        for name, addr, sz in db.execute("SELECT name, address, size FROM symbols"):
            a_i, s_i = int(addr), int(sz)
            addr_to_name[a_i] = name
            if 5 <= s_i <= 96:
                syms[name] = (a_i, s_i)
    elf = elf_image.ElfImage.cached(project.data)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    sig_cache: dict[str, dict] = {}

    def _parsed_sig(name: str) -> dict:
        if name not in sig_cache:
            s = verified.get(name, "")
            sig_cache[name] = crate_export.parse_candidate_signatures(name, s) if s else {}
        return sig_cache[name]

    flagged = []
    for fn, (va, sz) in sorted(syms.items()):
        src = verified.get(fn)
        if not src:
            continue
        raw = elf.read(va, sz)
        if not raw:
            continue
        info = _analyze_tail_jmp_insns(list(md.disasm(raw, va)))
        if not info:
            continue
        tgt = info["target_va"]
        if tgt in _KNOWN_PLT_ARITY:
            target_label, tgt_gp = _KNOWN_PLT_ARITY[tgt]
            tgt_xmm = 0
            tgt_ret = "gp"
            target_kind = "plt"
            target_sym = target_label
        elif tgt in addr_to_name and addr_to_name[tgt] in verified and addr_to_name[tgt] != fn:
            target_sym = addr_to_name[tgt]
            tgt_exp = _parsed_sig(target_sym).get("exported") or {}
            tgt_gp = min(6, int(tgt_exp.get("gp_count", 0)))
            tgt_xmm = min(8, int(tgt_exp.get("xmm_count", 0)))
            tgt_ret = str(tgt_exp.get("abi_ret") or "void")
            target_label = target_sym
            target_kind = "internal"
        else:
            continue
        parsed = _parsed_sig(fn)
        exp = parsed.get("exported") or {}
        if not exp:
            continue
        got_gp = int(exp.get("gp_count", 0))
        got_xmm = int(exp.get("xmm_count", 0))
        got_ret = str(exp.get("abi_ret") or "void")
        ext_sig = (parsed.get("extern_fns") or {}).get(target_sym)
        is_transmuted = bool(
            ext_sig and (ext_sig.get("transmuted") or ("transmute" in src and int(ext_sig.get("gp_count", 0)) == 0 and int(ext_sig.get("xmm_count", 0)) == 0))
        )
        if ext_sig and not is_transmuted:
            passed_gp = int(ext_sig.get("gp_count", got_gp))
            dropped_written_arg = any(r_i < tgt_gp and r_i >= passed_gp for r_i in info["gp_clobbered"])
        else:
            passed_gp = got_gp
            dropped_written_arg = False

        if info["is_variadic_zero_al"]:
            live_gp = [k for k in range(6) if k in info["gp_read_before_write"]]
            live_xmm: list[int] = []
        else:
            live_gp = [k for k in range(6) if (k in info["gp_read_before_write"]) or (k < tgt_gp and k not in info["gp_clobbered"])]
            live_xmm = [k for k in range(8) if (k in info["xmm_read_before_write"]) or (k < tgt_xmm and k not in info["xmm_clobbered"])]
        needed_gp = (max(live_gp) + 1) if live_gp else 0
        needed_xmm = (max(live_xmm) + 1) if live_xmm else 0
        ret_mismatch = (
            info["n_insns"] == 1
            and target_kind == "internal"
            and tgt_ret != "void"
            and got_ret != tgt_ret
        )
        if dropped_written_arg or got_gp < needed_gp or got_xmm < needed_xmm or ret_mismatch:
            flagged.append({
                "function": fn,
                "target": f"0x{tgt:x} ({target_label})",
                "target_kind": target_kind,
                "rust_gp_args": got_gp,
                "rust_xmm_args": got_xmm,
                "passed_gp_args": passed_gp,
                "callee_gp_args": tgt_gp,
                "callee_xmm_args": tgt_xmm,
                "expected_min_passthrough_args": needed_gp,
                "expected_min_passthrough_xmm": needed_xmm,
                "ret_mismatch": ret_mismatch,
                "dropped_written_arg": dropped_written_arg,
                "reason": (
                    f"Tail-jmp wrapper to {target_label} (0x{tgt:x}) needs {needed_gp} GP + {needed_xmm} XMM "
                    f"(ret {tgt_ret}) but Rust defines {got_gp} GP + {got_xmm} XMM (ret {got_ret}, passes {passed_gp} GP)"
                ),
            })
    return {"checked": len(syms), "flagged_count": len(flagged), "flagged": flagged}


def audit_dropped_call_args(project, abi_report: dict | Path) -> dict:
    """Filter `abi_report.json` `CRITICAL under-passed GP args` entries down to provable bugs
    where retail machine code explicitly writes one or more dropped GP argument registers
    (`rsi, rdx, rcx, r8, r9`) right before `call <callee>` (eliminating over-wide callee noise)."""
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64

    if isinstance(abi_report, Path):
        if not abi_report.is_file():
            return {"checked": 0, "flagged_count": 0, "flagged": []}
        abi = json.loads(abi_report.read_text())
    else:
        abi = abi_report or {}

    mismatches = abi.get("mismatches") or []
    syms = _symbol_addr_size_map(project)
    elf = getattr(project, "data", None)
    if not elf or not mismatches:
        return {"checked": 0, "flagged_count": 0, "flagged": []}

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    arg_regs = {
        0: ("rdi", "edi", "di", "dil"),
        1: ("rsi", "esi", "si", "sil"),
        2: ("rdx", "edx", "dx", "dl"),
        3: ("rcx", "ecx", "cx", "cl"),
        4: ("r8", "r8d", "r8w", "r8b"),
        5: ("r9", "r9d", "r9w", "r9b"),
    }
    checked = 0
    flagged = []
    seen_pairs: set[tuple[str, str]] = set()
    for m in mismatches:
        reason = m.get("reason") or ""
        if not reason.startswith("CRITICAL under-passed GP"):
            continue
        caller = m.get("caller") or ""
        callee = m.get("callee") or ""
        if (caller, callee) in seen_pairs or caller not in syms or callee not in syms:
            continue
        seen_pairs.add((caller, callee))
        checked += 1
        va, sz = syms[caller]
        cva, _csz = syms[callee]
        if sz <= 0 or 0x4000 + va + sz > len(elf):
            continue
        c_params = len(m.get("caller_params") or [])
        e_params = min(6, len(m.get("callee_params") or []))
        if c_params >= e_params:
            continue
        insns = list(md.disasm(elf[0x4000 + va : 0x4000 + va + sz], va))
        target_str = f"0x{cva:x}"
        written_missing: list[str] = []
        for k, ins in enumerate(insns):
            if ins.mnemonic in ("call", "jmp") and ins.op_str == target_str:
                window = insns[max(0, k - 12) : k]
                for p_idx in range(c_params, e_params):
                    regs = arg_regs.get(p_idx, ())
                    for w in window:
                        dst = (w.op_str.split(",")[0] if w.op_str else "").strip().lower()
                        if dst in regs:
                            written_missing.append(f"arg{p_idx} ({w.mnemonic} {w.op_str})")
                            break
                if written_missing:
                    break
        if written_missing:
            flagged.append({
                "function": caller,
                "callee": callee,
                "caller_gp_args": c_params,
                "callee_gp_args": e_params,
                "dropped_writes": written_missing,
                "reason": (
                    f"Drops explicitly initialized GP args to {callee} (passes {c_params}, callee expects {e_params}): "
                    + ", ".join(written_missing[:4])
                ),
            })
    return {"checked": checked, "flagged_count": len(flagged), "flagged": flagged}


def audit_fake_xmm_returns(project) -> dict:
    """Detect verified functions whose Rust signature returns `__m128` even though retail
    assembly never touches `xmm0`/`ymm0` and explicitly writes `eax`/`rax` (e.g. Wwise AKRESULT
    functions like `func_008488B0` where an inlined callee's scratch `xmm0` fooled return detection)."""
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64

    verified: dict[str, str] = {}
    with closing(sqlite3.connect(project.root / "project.sqlite", timeout=20)) as db:
        for fn, src in db.execute(
            "SELECT name, source FROM builds WHERE verdict IN ('replay_passed','binary_verified') ORDER BY finished ASC"
        ):
            verified[fn] = src
    syms = _symbol_addr_size_map(project)
    elf = getattr(project, "data", None)
    if not elf:
        return {"checked": 0, "flagged_count": 0, "flagged": []}
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    flagged = []
    for fn, src in sorted(verified.items()):
        m_sig = re.search(
            r'pub\s+unsafe\s+extern\s+"C"\s+fn\s+[A-Za-z0-9_]+\s*\([^)]*\)\s*->\s*([^\s{]+)',
            src,
        )
        if not m_sig or "__m128" not in m_sig.group(1):
            continue
        va_sz = syms.get(fn)
        if not va_sz:
            continue
        va, sz = va_sz
        if sz <= 0 or 0x4000 + va + sz > len(elf):
            continue
        insns = list(md.disasm(elf[0x4000 + va : 0x4000 + va + sz], va))
        if any("xmm0" in ins.op_str or "ymm0" in ins.op_str for ins in insns):
            continue
        # Skip straight-line tail-jmp thunks (their return value in xmm0 comes from the tail target)
        trimmed = list(insns)
        while trimmed and trimmed[-1].mnemonic in ("nop", "int3"):
            trimmed.pop()
        if trimmed and trimmed[-1].mnemonic == "jmp" and trimmed[-1].op_str.startswith("0x"):
            continue
        writes_rax = any(
            (ins.op_str.split(",")[0].strip().lower() in ("eax", "rax", "al", "ax"))
            for ins in insns
        )
        # Skip ones that already set eax/rax via inline asm before returning
        if writes_rax and 'in("eax")' not in src and 'in("rax")' not in src:
            flagged.append({
                "function": fn,
                "size": sz,
                "reason": "Returns bogus `__m128` while retail never touches xmm0 and writes eax/rax (drops integer return value)",
            })
    return {"checked": len(verified), "flagged_count": len(flagged), "flagged": flagged}


_D_SYM_OFFSET_RE = re.compile(
    r"addr_of(?:_mut)?!\(\s*(D_([0-9A-Fa-f]{8}))\s*\)(?:\s*as\s*(?:\*(?:const|mut)\s*[ui]8|usize|u64))?\.(?:wrapping_add|add|wrapping_offset|offset)\(\s*(0x[0-9a-fA-F]+|\d+)(?:u64|usize|isize|i64|i32|u32)?\s*\)"
)
_RIP_DISP_RE = re.compile(r"\[rip\s*([+-])\s*(0x[0-9a-fA-F]+|\d+)\]")
_ASM_IMM_RE = re.compile(r"(?:[+-]\s*(0x[0-9a-fA-F]+|\d+)|,\s*(0x[0-9a-fA-F]+|\d+))")


def check_source_d_symbol_offsets(
    source: str,
    *,
    retail_bytes: bytes | None = None,
    vaddr: int | None = None,
    size: int | None = None,
) -> tuple[bool, str | None]:
    """Reject hallucinated unaligned byte offsets on `D_XXXXXXXX` globals (e.g. `D_07F771F0.wrapping_add(9)`)
    when neither `base + off` is a retail RIP-relative target nor `off` appears in retail assembly."""
    if "D_" not in source or not retail_bytes or vaddr is None or not size or size <= 0:
        return True, None
    matches = list(_D_SYM_OFFSET_RE.finditer(source))
    if not matches:
        return True, None
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    from . import elf_image

    raw = elf_image.ElfImage.cached(retail_bytes).read(int(vaddr), int(size))
    if not raw:
        return True, None
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    rip_targets: set[int] = set()
    all_imms: set[int] = set()
    for ins in md.disasm(raw, int(vaddr)):
        rm = _RIP_DISP_RE.search(ins.op_str)
        if rm:
            disp = int(rm.group(2), 0) * (-1 if rm.group(1) == "-" else 1)
            rip_targets.add(ins.address + ins.size + disp)
        for dm in _ASM_IMM_RE.finditer(ins.op_str):
            tok = dm.group(1) or dm.group(2)
            try:
                all_imms.add(int(tok, 0))
            except ValueError:
                pass
    for m in matches:
        dsym = m.group(1)
        base = int(m.group(2), 16)
        off = int(m.group(3), 0)
        if off <= 1 or (off & 3) == 0:
            continue
        tgt = base + off
        if tgt in rip_targets or off in all_imms or any(abs(tgt - rt) in all_imms for rt in rip_targets):
            continue
        if base in rip_targets:
            return (
                False,
                f"Suspicious unaligned global offset: `{m.group(0)}` computes 0x{tgt:08x}, "
                f"but retail references `{dsym}` (0x{base:08x}) directly without offset {off} (0x{off:x}). "
                f"Verify the RIP-relative address calculation against retail assembly.",
            )
    return True, None


def _split_top_level_args(s: str) -> list[str]:
    depth = 0
    out: list[str] = []
    cur: list[str] = []
    for ch in s:
        if ch in "([<":
            depth += 1
        elif ch in ")]>":
            depth -= 1
        elif ch == "," and depth == 0:
            out.append("".join(cur).strip())
            cur = []
            continue
        cur.append(ch)
    if cur or out:
        out.append("".join(cur).strip())
    return [x for x in out if x != ""]


_ORACLE_U8_READ_RE = re.compile(
    r"core::ptr::read_unaligned\([^;\n]*addr_of(?:_mut)?!\((D_[0-9A-Fa-f]+)\)[^;\n]*as\s+\*const\s+u8\)\s*(?!\.\s*(?:add|wrapping_add|offset|wrapping_offset))"
)
_ORACLE_BIG_SHR_RE = re.compile(r"wrapping_shr\(\(\s*([89]|[1-6]\d)i32")


def check_source_oracle_guards(project, fn_name: str, source: str) -> tuple[bool, str | None]:
    """Enforce whole-binary static ABI oracle invariants on a Rust candidate:
    1. Pass-through GP args must not be clobbered with `null_mut()` / `0` when
       retail passes the unmodified entry register straight to the callee.
    2. `D_XXXXXXXX` globals accessed exclusively as wide/float tables in retail
       must not be read with `*const u8` + `wrapping_offset` / `wrapping_shr(>=8)` / `as f32`.
    3. Return register class (`gp` vs `xmm`) must match caller-observed retail ABI.
    4. Jump-table `match` blocks on `D_XXXXXXXX` must not drop reachable retail offsets.
    """
    from . import abi_oracle, crate_export

    oracle = abi_oracle.load_oracle(project, build_if_missing=False)
    if not oracle:
        return True, None

    clean = crate_export._strip_comments(source)
    body = re.sub(r'extern\s+"C"\s*\{[^}]*\}', "", clean, flags=re.DOTALL)
    fn_info = (oracle.get("functions") or {}).get(fn_name)
    globals_map = oracle.get("globals") or {}

    # 1. Pass-through GP args clobbered with null_mut() / 0
    if fn_info:
        m_def = re.search(rf'pub\s+unsafe\s+extern\s+"C"\s+fn\s+{re.escape(fn_name)}\s*\(([^)]*)\)', clean)
        if m_def:
            params = _split_top_level_args(m_def.group(1))
            # Count GP params (non-float/SIMD)
            gp_params = sum(
                1 for p in params
                if not any(t in p for t in ("f32", "f64", "__m128", "__m256"))
            )
            for callee, cmeta in (fn_info.get("callees") or {}).items():
                pt_gp = int(cmeta.get("pt_gp", 0))
                if not pt_gp:
                    continue
                for line in body.splitlines():
                    if f"{callee}(" not in line:
                        continue
                    idx = line.find(f"{callee}(")
                    start = idx + len(callee) + 1
                    depth = 1
                    pos = start
                    while pos < len(line) and depth > 0:
                        if line[pos] == "(":
                            depth += 1
                        elif line[pos] == ")":
                            depth -= 1
                        pos += 1
                    if depth != 0:
                        continue
                    args = _split_top_level_args(line[start:pos - 1])
                    for i, a in enumerate(args):
                        if i < 6 and (pt_gp & (1 << i)) and i >= gp_params:
                            ae = a.strip()
                            if "null_mut" in ae or ae in ("0", "0u64", "0_u64", "0 as u64", "0usize", "0i64", "0u32", "0 as u32"):
                                return (
                                    False,
                                    f"Oracle pass-through arg violation: `{fn_name}` passes `{ae}` for arg{i} of "
                                    f"`{callee}`, but retail forwards unmodified entry GP arg{i} directly to `{callee}`. "
                                    f"Add parameter a{i} to `{fn_name}` and forward it.",
                                )

        # 3. Return register class check against caller-observed retail ABI
        parsed = crate_export.parse_candidate_signatures(fn_name, source)
        own = parsed.get("own") or {}
        abi_ret = own.get("abi_ret")
        o_ret = fn_info.get("ret")
        if o_ret == "gp" and abi_ret in ("xmm", "f32", "f64", "m128", "m256") and int(fn_info.get("cr_gp", 0)) >= 2:
            return (
                False,
                f"Oracle return-ABI violation: `{fn_name}` returns `{abi_ret}` (XMM), but {fn_info['cr_gp']} "
                f"retail callers read GP `rax`/`eax` (0 read `xmm0`). Return a GP integer/pointer type instead.",
            )
        if o_ret == "xmm" and abi_ret in ("gp", "u8", "u16", "u32", "u64", "i8", "i16", "i32", "i64", "ptr", "void") and int(fn_info.get("cr_xmm", 0)) >= 2:
            return (
                False,
                f"Oracle return-ABI violation: `{fn_name}` returns `{abi_ret}` (GP/void), but {fn_info['cr_xmm']} "
                f"retail callers read `xmm0` (0 read `rax`). Return `f32`/`f64`/`__m128` instead.",
            )

        # 4. Jump-table arm completeness check
        for jt in (fn_info.get("jts") or []):
            tsym = jt.get("table_sym", "")
            uniq = jt.get("unique_offsets") or []
            if tsym and len(uniq) >= 4 and tsym in clean and "match " in body:
                # Count negative hex/int match arms in body
                matched_neg = set(
                    int(m.group(0), 0)
                    for m in re.finditer(r"(?<![0-9A-Za-z_])-0x[0-9a-fA-F]+\b", body)
                )
                if matched_neg:
                    missing = [u for u in uniq if u < 0 and u not in matched_neg]
                    # Allow at most 1 default/fallback target handled by `_ =>`
                    if len(missing) > 1 and (len(uniq) - len(missing)) >= 2:
                        miss_hex = ", ".join(hex(x) for x in missing[:4])
                        return (
                            False,
                            f"Oracle jump-table arm omission: `{fn_name}` matches offsets from `{tsym}` "
                            f"({len(uniq)} retail targets) but is missing {len(missing)} offsets ({miss_hex}). "
                            f"Handle all retail jump-table targets explicitly.",
                        )

    # 2. u8-stride table-read guard against wide/float retail D_XXXXXXXX tables
    for line in body.splitlines():
        m = _ORACLE_U8_READ_RE.search(line)
        if not m:
            continue
        dsym = m.group(1)
        ginfo = globals_map.get(dsym)
        if not ginfo:
            continue
        widths = ginfo.get("w") or []
        scales = ginfo.get("s") or []
        is_flt = bool(ginfo.get("f"))
        if 1 not in widths and widths:
            min_w = min(widths)
            suspicious_ctx = (
                "wrapping_offset" in line
                or bool(_ORACLE_BIG_SHR_RE.search(line))
                or "as f32" in line
                or "as f64" in line
                or any(sc >= 2 for sc in scales)
            )
            if min_w >= 2 and suspicious_ctx:
                return (
                    False,
                    f"Oracle global-table width violation: `{dsym}` is read as `*const u8`, but retail "
                    f"exclusively accesses `{dsym}` at width {widths}B (scales={scales}, float={is_flt}). "
                    f"Cast `{dsym}` to the matching element pointer type (`*const u32`/`*const f32`/etc.) before indexing.",
                )

    # 5. Vtable-slot unified return-ABI guard + retail atomic-op guard
    from . import global_map, vtable_oracle

    vo = vtable_oracle.load_vtable_oracle(project, build_if_missing=False)
    if vo:
        vmeta = (vo.get("methods") or {}).get(fn_name)
        if vmeta:
            parsed_v = crate_export.parse_candidate_signatures(fn_name, source)
            abi_ret_v = (parsed_v.get("own") or {}).get("abi_ret")
            u_ret = vmeta.get("unified_ret")
            if u_ret == "gp" and abi_ret_v in ("xmm", "f32", "f64", "m128", "m256"):
                return (
                    False,
                    f"Vtable-slot return-ABI violation: `{fn_name}` (slot {vmeta['slot']}, {vmeta['peers']} peers) "
                    f"returns `{abi_ret_v}` (XMM), but its vtable hierarchy expects GP return.",
                )
            if u_ret == "xmm" and abi_ret_v in ("gp", "u8", "u16", "u32", "u64", "i8", "i16", "i32", "i64", "ptr", "void"):
                return (
                    False,
                    f"Vtable-slot return-ABI violation: `{fn_name}` (slot {vmeta['slot']}, {vmeta['peers']} peers) "
                    f"returns `{abi_ret_v}` (GP/void), but its vtable hierarchy expects XMM return.",
                )

    gm = global_map.load_global_map(project, build_if_missing=False)
    if gm and fn_name in set(gm.get("atomic_functions") or ()):
        if not any(tok in body for tok in ("Atomic", "atomic::", "lock ", "xchg", "cmpxchg")):
            return (
                False,
                f"Global-map atomic violation: retail `{fn_name}` executes `lock`/`xchg` atomic memory operations, "
                f"but Rust candidate lacks `core::sync::atomic::Atomic*` (or `lock` asm).",
            )

    return True, None


def verify_caller_abi_consistency(project, fn_name: str, source: str) -> tuple[bool, str | None]:
    """Post-replay cross-function ABI & PIE-safety gate: reject callers with PIE-unsafe hardcoded
    retail RVA literals or critical SysV x86-64 ABI mismatches against verified callees."""
    if os.environ.get("DECOMP_NO_ABI_GATE") == "1":
        return True, None
    va_sz = None
    try:
        prof = project.profile(fn_name)
        if prof and prof.get("address") is not None and prof.get("size"):
            va_sz = (int(prof["address"]), int(prof["size"]))
    except Exception:
        va_sz = None
    pie_ok, pie_err = check_source_pie_safety(
        source,
        fn_name=fn_name,
        retail_bytes=getattr(project, "data", None),
        vaddr=va_sz[0] if va_sz else None,
        size=va_sz[1] if va_sz else None,
    )
    if not pie_ok:
        return False, pie_err
    tail_ok, tail_err = check_source_tail_call_passthrough(
        project,
        fn_name,
        source,
        vaddr=va_sz[0] if va_sz else None,
        size=va_sz[1] if va_sz else None,
    )
    if not tail_ok:
        return False, tail_err
    doff_ok, doff_err = check_source_d_symbol_offsets(
        source,
        retail_bytes=getattr(project, "data", None),
        vaddr=va_sz[0] if va_sz else None,
        size=va_sz[1] if va_sz else None,
    )
    if not doff_ok:
        return False, doff_err
    oracle_ok, oracle_err = check_source_oracle_guards(project, fn_name, source)
    if not oracle_ok:
        return False, oracle_err
    from . import crate_export

    parsed = crate_export.parse_candidate_signatures(fn_name, source)
    extern_fns = parsed.get("extern_fns") or {}
    if not extern_fns:
        return True, None
    clean = crate_export._strip_comments(source)
    caller_body = re.sub(r'extern\s+"C"\s*\{[^}]*\}', "", clean, flags=re.DOTALL)
    errors: list[str] = []
    for callee, csig in extern_fns.items():
        if callee == fn_name or callee in crate_export.STANDARD_LIBC_FUNCS:
            continue
        if csig.get("transmuted"):
            continue
        if not re.search(r"\b" + re.escape(callee) + r"\s*\(", caller_body):
            continue
        tsig, decl = _get_verified_callee_sig(project, callee)
        if tsig is None:
            continue
        ok, note = crate_export._check_abi_pair(csig, tsig)
        if ok:
            continue
        # Ignore benign discarded return value calls
        if note and note.startswith("Return ABI mismatch"):
            if tsig["abi_ret"] == "void":
                continue
            calls = re.findall(r"[^\n;]*" + re.escape(callee) + r"\s*\([^\n;]*;", caller_body)
            if calls and all(
                re.match(r"^\s*(?:unsafe\s*\{\s*)?(?:let\s+_\s*=\s*)?" + re.escape(callee) + r"\s*\(", c)
                for c in calls
            ):
                continue
        errors.append(f"{callee}: {note} (verified callee signature: `{decl}`)")
    if errors:
        return (
            False,
            "Cross-function ABI gate failed: "
            + " | ".join(errors[:3])
            + ". Update your `extern \"C\"` declaration and call site to match the verified callee ABI.",
        )
    return True, None


def audit_jump_tables(project, *, limit: int = 300) -> dict:
    """Decode retail `.rodata` switch jump tables for verified functions containing indirect jumps
    and flag partial-coverage switch functions whose jump-table arms were not fully exercised."""
    from . import elf_image

    root = project.root
    db_path = root / "project.sqlite"
    if not db_path.is_file():
        return {"switch_verified": 0, "tables_decoded": 0, "partial_switch_count": 0, "partial_switches": []}
    elf = elf_image.ElfImage.cached(project.data)
    ver = set(_latest_verified_map(root))
    ind_re = re.compile(r"\bjmp\s+(?:qword|rax|rbx|rcx|rdx|rsi|rdi|r8|r9|r10|r11|r12|r13|r14|r15)\b", re.IGNORECASE)
    lea_rip_re = re.compile(r"^\s*([0-9a-fA-F]+)\s+lea\s+\w+,\s*\[rip\s*([+-])\s*(0x[0-9a-fA-F]+|\d+)\]", re.IGNORECASE)

    switch_verified = 0
    tables_decoded = 0
    total_arms = 0
    partial_switches: list[dict] = []

    with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        rows = db.execute("SELECT name, address, size, assembly FROM symbols WHERE assembly IS NOT NULL").fetchall()

    for fn, addr, size, asm in rows:
        if fn not in ver or not ind_re.search(asm):
            continue
        switch_verified += 1
        if switch_verified > limit and len(partial_switches) >= 40:
            continue
        # Decode PIC 32-bit relative jump tables (`lea rbase, [rip + disp]` -> consecutive i32 offsets)
        arms: set[int] = set()
        lines = asm.splitlines()
        for idx, ln in enumerate(lines):
            m = lea_rip_re.match(ln)
            if not m:
                continue
            pc = int(m.group(1), 16)
            # Estimate instruction size from next instruction PC (fallback 7 bytes for RIP-rel LEA)
            ins_sz = 7
            if idx + 1 < len(lines):
                m2 = _ADDR_LINE_RE.match(lines[idx + 1])
                if m2:
                    d = int(m2.group(1), 16) - pc
                    if 2 <= d <= 15:
                        ins_sz = d
            disp = int(m.group(3), 0) * (-1 if m.group(2) == "-" else 1)
            tbl = pc + ins_sz + disp
            raw = elf.read(tbl, 1024)
            if not raw or len(raw) < 16:
                continue
            local_arms = []
            for k in range(0, min(len(raw) - 3, 1024), 4):
                off = int.from_bytes(raw[k : k + 4], "little", signed=True)
                tgt = (tbl + off) & 0xFFFFFFFFFFFFFFFF
                if addr <= tgt < addr + size:
                    local_arms.append(tgt)
                else:
                    break
            if len(local_arms) >= 4:
                arms.update(local_arms)
        if len(arms) >= 4:
            tables_decoded += 1
            total_arms += len(arms)
            fp = root / "fixtures" / f"{fn}.json"
            is_partial = False
            cov_edges = 0
            tot_edges = 0
            if fp.is_file():
                try:
                    sp = json.loads(fp.read_text())
                    cov = sp.get("coverage") or {}
                    is_partial = bool(cov.get("partial"))
                    cov_edges = int(cov.get("edges_covered") or 0)
                    tot_edges = int(cov.get("edges_total") or 0)
                except (OSError, ValueError):
                    pass
            if is_partial:
                partial_switches.append({
                    "function": fn,
                    "arms": len(arms),
                    "edges_covered": cov_edges,
                    "edges_total": tot_edges,
                })

    partial_switches.sort(key=lambda r: -r["arms"])
    return {
        "switch_verified": switch_verified,
        "tables_decoded": tables_decoded,
        "total_arms_decoded": total_arms,
        "partial_switch_count": len(partial_switches),
        "partial_switches": partial_switches[:40],
    }


def audit_mxcsr_functions(project) -> dict:
    """Audit all retail functions referencing MXCSR (`stmxcsr`/`ldmxcsr`) to confirm Rust preserves them."""
    root = project.root
    db_path = root / "project.sqlite"
    if not db_path.is_file():
        return {"retail_mxcsr_total": 0, "verified_mxcsr": 0, "missing_mxcsr": []}
    ver = _latest_verified_map(root)
    retail_total = 0
    verified_cnt = 0
    missing: list[dict] = []
    with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        for fn, asm in db.execute("SELECT name, assembly FROM symbols WHERE assembly IS NOT NULL"):
            if "mxcsr" not in asm.lower():
                continue
            retail_total += 1
            if fn not in ver:
                continue
            verified_cnt += 1
            cp = root / "runs" / fn / ver[fn] / "candidate.rs"
            if not cp.is_file():
                continue
            src = cp.read_text(errors="ignore").lower()
            if not any(k in src for k in ("mxcsr", "_mm_getcsr", "_mm_setcsr")):
                missing.append({"function": fn, "run": ver[fn]})
    return {
        "retail_mxcsr_total": retail_total,
        "verified_mxcsr": verified_cnt,
        "missing_mxcsr_count": len(missing),
        "missing_mxcsr": missing,
    }


def run_full_accuracy_audit(
    project,
    board=None,
    *,
    queue_repairs: bool = True,
    ieee_limit: int = 16,
    partial_limit: int = 16,
    unmocked_limit: int = 16,
) -> dict:
    """Run all accuracy audit suites, persist `.decomp-rust/accuracy_audit.json`, and
    enqueue confirmed bugs at high priority into `readability_queue`."""
    t0 = time.monotonic()
    asm_rep = audit_inline_asm_clobbers(project)
    raw_asm_rep = audit_raw_asm_functions(project, board, queue_repairs=queue_repairs)
    ieee_rep = audit_ieee754_cvtt(project, stress_limit=ieee_limit)
    partial_rep = hunt_partial_counterexamples(project, limit=partial_limit)
    unmocked_rep = run_unmocked_integration_sweep(project, limit=unmocked_limit)
    jtbl_rep = audit_jump_tables(project)
    mxcsr_rep = audit_mxcsr_functions(project)
    pie_rep = audit_pie_safety(project)
    tail_rep = audit_tail_call_passthrough(project)
    sentinel_rep = audit_sentinel_returns(project)

    queued = raw_asm_rep.get("queued", 0)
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
            for item in asm_rep["flagged"]:
                reason = "Inline asm! ABI/options bug: " + ", ".join(item["issues"][:3])
                bdb.execute(
                    "INSERT OR REPLACE INTO readability_queue(function, score, priority, reason, status) VALUES(?, 15, 215, ?, 'pending')",
                    (item["function"], reason),
                )
                queued += 1
            for item in ieee_rep["ieee_divergences"]:
                reason = "IEEE-754 / cvttss2si edge-case divergence: " + item["detail"][:140]
                bdb.execute(
                    "INSERT OR REPLACE INTO readability_queue(function, score, priority, reason, status) VALUES(?, 15, 210, ?, 'pending')",
                    (item["function"], reason),
                )
                queued += 1
            for item in partial_rep["counterexamples"]:
                reason = "Untaken-branch CEGAR counterexample: " + item["detail"][:140]
                bdb.execute(
                    "INSERT OR REPLACE INTO readability_queue(function, score, priority, reason, status) VALUES(?, 10, 225, ?, 'pending')",
                    (item["function"], reason),
                )
                queued += 1
            for item in unmocked_rep["failed"]:
                reason = "Un-mocked call-tree integration mismatch: " + item["detail"][:140]
                bdb.execute(
                    "INSERT OR REPLACE INTO readability_queue(function, score, priority, reason, status) VALUES(?, 10, 225, ?, 'pending')",
                    (item["function"], reason),
                )
                queued += 1
            for item in mxcsr_rep["missing_mxcsr"]:
                reason = "MXCSR rounding/FTZ control missing: preserve _mm_getcsr/_mm_setcsr"
                bdb.execute(
                    "INSERT OR REPLACE INTO readability_queue(function, score, priority, reason, status) VALUES(?, 20, 205, ?, 'pending')",
                    (item["function"], reason),
                )
                queued += 1
            for item in pie_rep["flagged"]:
                bdb.execute(
                    "INSERT OR REPLACE INTO readability_queue(function, score, priority, reason, status) VALUES(?, 10, 220, ?, 'pending')",
                    (item["function"], item["reason"][:200]),
                )
                queued += 1
            for item in tail_rep["flagged"]:
                bdb.execute(
                    "INSERT OR REPLACE INTO readability_queue(function, score, priority, reason, status) VALUES(?, 10, 225, ?, 'pending')",
                    (item["function"], item["reason"][:200]),
                )
                queued += 1
            for item in sentinel_rep["flagged"]:
                bdb.execute(
                    "INSERT OR REPLACE INTO readability_queue(function, score, priority, reason, status) VALUES(?, 25, 192, ?, 'pending')",
                    (item["function"], item["reason"][:200]),
                )
                queued += 1

    report = {
        "updated": round(time.time(), 2),
        "elapsed_s": round(time.monotonic() - t0, 2),
        "inline_asm": asm_rep,
        "raw_asm": raw_asm_rep,
        "ieee754": ieee_rep,
        "partial_hunt": partial_rep,
        "unmocked": unmocked_rep,
        "jump_tables": jtbl_rep,
        "mxcsr": mxcsr_rep,
        "pie_safety": pie_rep,
        "tail_call_passthrough": tail_rep,
        "sentinel_returns": sentinel_rep,
        "queued_for_repair": queued,
    }
    out_path = project.root / "accuracy_audit.json"
    with tempfile.NamedTemporaryFile(dir=project.root, mode="w", delete=False) as tf:
        json.dump(report, tf, indent=2)
        tmp_name = tf.name
    os.replace(tmp_name, out_path)
    return report


def load_accuracy_summary(root: Path) -> dict | None:
    p = root / "accuracy_audit.json"
    if not p.is_file():
        return None
    try:
        d = json.loads(p.read_text())
        return {
            "updated": d.get("updated"),
            "asm_flagged": (d.get("inline_asm") or {}).get("flagged_count", 0),
            "asm_checked": (d.get("inline_asm") or {}).get("inline_asm_checked", 0),
            "raw_asm_flagged": (d.get("raw_asm") or {}).get("flagged_count", 0),
            "ieee_divergences": (d.get("ieee754") or {}).get("ieee_divergences_count", 0),
            "cvtt_saturating": (d.get("ieee754") or {}).get("saturating_cast_count", 0),
            "partial_counterexamples": (d.get("partial_hunt") or {}).get("counterexamples_count", 0),
            "unmocked_passed": (d.get("unmocked") or {}).get("passed", 0),
            "unmocked_failed": (d.get("unmocked") or {}).get("failed_count", 0),
            "jump_tables_decoded": (d.get("jump_tables") or {}).get("tables_decoded", 0),
            "partial_switches": (d.get("jump_tables") or {}).get("partial_switch_count", 0),
            "mxcsr_missing": (d.get("mxcsr") or {}).get("missing_mxcsr_count", 0),
            "pie_unsafe": (d.get("pie_safety") or {}).get("flagged_count", 0),
            "tail_call_dropped": (d.get("tail_call_passthrough") or {}).get("flagged_count", 0),
            "sentinel_returns": (d.get("sentinel_returns") or {}).get("flagged_count", 0),
            "queued_for_repair": d.get("queued_for_repair", 0),
        }
    except (OSError, ValueError):
        return None
