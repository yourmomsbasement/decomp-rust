"""Unit tests for the pre-compile lint gate (`decomp_rust.precheck`).

    PYTHONPATH=src .venv/bin/python tests/test_precheck.py

Uses real verified sources from `.decomp-rust/project.sqlite` (read-only) plus deliberately
broken variants. Nothing is compiled or replayed and no fixture revision is touched.
"""
from __future__ import annotations

import os
import sqlite3
import time
from contextlib import closing
from pathlib import Path

from decomp_rust import precheck
from decomp_rust.cli import Project

ROOT = Path(__file__).resolve().parent.parent
PROJ = ROOT / ".decomp-rust"

GOOD = ("func_00005B30", "func_0000B3F0", "func_00001420", "func_000CF670", "func_000D5B90")


def _latest_source(fn: str) -> str:
    with closing(sqlite3.connect((PROJ / "project.sqlite").resolve().as_uri() + "?mode=ro", uri=True)) as db:
        row = db.execute(
            "SELECT source FROM builds WHERE name=? AND verdict IN ('replay_passed','binary_verified') "
            "ORDER BY finished DESC LIMIT 1", (fn,)).fetchone()
    assert row, f"{fn} has no verified build"
    return row[0]


def _checks(rep: dict) -> set[str]:
    return {v["check"] for v in rep["violations"]}


def main() -> None:
    os.environ.pop("DECOMP_NO_ABI_GATE", None)
    project = Project(PROJ)
    timings = []

    # 1. Real verified sources pass.
    for fn in GOOD:
        rep = precheck.run_precheck(project, fn, _latest_source(fn))
        timings.append(rep["elapsed_ms"])
        assert rep["ok"], (fn, rep)
        assert not rep["internal_errors"], (fn, rep["internal_errors"])
        assert precheck.gate(project, fn, _latest_source(fn)) is None
    print(f"ok   verified sources pass ({len(GOOD)})")

    # 2. Dropped pass-through argument on a tail-jmp thunk (retail: jmp func_000060C0 with rdi live).
    dropped = (
        'extern "C" {\n    fn func_000060C0(a0: u64);\n}\n\n#[no_mangle]\n'
        'pub unsafe extern "C" fn func_00005B30() {\n    func_000060C0(0)\n}\n'
    )
    rep = precheck.run_precheck(project, "func_00005B30", dropped)
    assert not rep["ok"] and "tail_passthrough" in _checks(rep), rep
    print(f"ok   dropped passthrough arg rejected: {sorted(_checks(rep))}")

    # 3. Hallucinated unaligned D_ offset (retail reads D_009866D0 directly).
    bad_off = _latest_source("func_00001420").replace(
        "addr_of!(D_009866D0) as *const u128", "addr_of!(D_009866D0).add(9) as *const u128")
    assert bad_off != _latest_source("func_00001420")
    rep = precheck.run_precheck(project, "func_00001420", bad_off)
    assert not rep["ok"] and "d_symbol_offset" in _checks(rep), rep
    print(f"ok   bad D_ offset rejected: {sorted(_checks(rep))}")

    # 4. Hardcoded retail RVA literal cast to a pointer.
    rva = _latest_source("func_000CF670").replace(
        "    func_000ABA00(p);\n",
        "    func_000ABA00(p);\n    let _g = core::ptr::read_volatile(0x00d9e010 as *const u8);\n", 1)
    assert rva != _latest_source("func_000CF670")
    rep = precheck.run_precheck(project, "func_000CF670", rva)
    assert not rep["ok"] and "pie_safety" in _checks(rep), rep
    print(f"ok   hardcoded RVA literal rejected: {sorted(_checks(rep))}")

    # 5. Several defects at once are all reported (collect, not first-fail).
    combo = bad_off.replace("    core::ptr::write_unaligned(p as *mut u128, v);\n",
                            "    core::ptr::write_unaligned(p as *mut u128, v);\n"
                            "    let _g = core::ptr::read_volatile(0x00d9e010 as *const u8);\n", 1)
    rep = precheck.run_precheck(project, "func_00001420", combo)
    assert {"pie_safety", "d_symbol_offset"} <= _checks(rep), rep
    msg = precheck.gate(project, "func_00001420", combo)
    assert msg and msg.startswith("Precheck rejected before compile (2 violations)"), msg
    print(f"ok   multiple violations collected: {sorted(_checks(rep))}")

    # 6. Raw-asm rejection is reported by run_precheck (gate() leaves it to the existing check).
    raw = _latest_source("func_00005B30") + '\ncore::arch::global_asm!("nop");\n'
    rep = precheck.run_precheck(project, "func_00005B30", raw)
    assert not rep["ok"] and "raw_asm" in _checks(rep), rep
    assert precheck.gate(project, "func_00005B30", raw) is None  # _verify runs check_no_raw_asm itself
    print(f"ok   raw asm (global_asm!) rejected by run_precheck: {sorted(_checks(rep))}")

    # 7. DECOMP_NO_ABI_GATE=1 disables every ABI-family check, like verify_caller_abi_consistency.
    os.environ["DECOMP_NO_ABI_GATE"] = "1"
    try:
        rep = precheck.run_precheck(project, "func_00001420", combo)
        assert rep["ok"] and set(rep["skipped"]) == set(precheck.GATED_CHECKS), rep
    finally:
        os.environ.pop("DECOMP_NO_ABI_GATE", None)
    print("ok   DECOMP_NO_ABI_GATE=1 skips the ABI-family checks")

    # Latency (warm).
    src = _latest_source("func_000D5B90")
    t = time.perf_counter()
    for _ in range(50):
        precheck.run_precheck(project, "func_000D5B90", src)
    warm = (time.perf_counter() - t) * 1000 / 50
    print(f"latency: first calls {timings} ms, warm mean {warm:.2f} ms")
    print("PASS test_precheck")


if __name__ == "__main__":
    main()
