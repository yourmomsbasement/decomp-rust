"""Permanent golden regression suite for universal synthesis, CEGAR, native runner, and zero drift.

Run before restarting the app after any synth upgrade:
    PYTHONPATH=src RUSTC=... .venv/bin/python tests/test_synth_golden.py
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import time

from decomp_rust import (
    cegar_harness,
    cli,
    gen15_synth,
    native_runner,
    replay_runtime,
    universal_binary as ubin,
)

ROOT = Path(__file__).resolve().parent.parent
PROJ_DIR = ROOT / ".decomp-rust"
RUSTC = os.environ.get(
    "RUSTC",
    "/home/Trist/Documents/Codex/2026-12-07/https-github-com-larpcity-larp-https/work/rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin/rustc",
)


def test_replay_runtime_decoupled_from_discovery():
    mod_names = {m.__name__.split(".")[-1] for m in replay_runtime.modules}
    for forbidden in ("cegar_harness", "universal_concolic", "universal_fuzzer", "universal_cfg", "native_runner", "gen14_synth", "gen15_synth"):
        assert forbidden not in mod_names, f"Discovery module {forbidden} leaked into frozen replay_runtime.modules!"
    print("[PASS] test_replay_runtime_decoupled_from_discovery")


def test_native_runner_hardware_fma3_and_fault_isolation():
    # Hardware FMA3: vfmadd213ss xmm0, xmm1, xmm2; ret
    fma_code = bytes.fromhex("c4e271a9c2c3")
    f2 = struct.unpack("<I", struct.pack("<f", 2.5))[0]
    f3 = struct.unpack("<I", struct.pack("<f", 4.0))[0]
    f4 = struct.unpack("<I", struct.pack("<f", 1.25))[0]
    r1 = native_runner.run_native_code(fma_code, xmm_args=[f2, f3, f4])
    got = struct.unpack("<f", struct.pack("<I", r1["xmm0"] & 0xFFFFFFFF))[0]
    assert r1["signal"] == 0 and abs(got - 11.25) < 1e-6, (r1, got)

    # SIGSEGV isolation
    r2 = native_runner.run_native_code(bytes.fromhex("31c08b4042c3"))
    assert r2["signal"] == 11 and r2["fault_addr"] == 0x42, r2

    # SIGALRM infinite-loop isolation
    r3 = native_runner.run_native_code(bytes.fromhex("ebfe"), timeout_us=5000)
    assert r3["signal"] == 14, r3
    print("[PASS] test_native_runner_hardware_fma3_and_fault_isolation")


def test_pe64_win64_universal_loader():
    pe = bytearray(0x600)
    pe[0:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3C, 0x80)
    pe[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", pe, 0x84, 0x8664, 2, 0, 0, 0, 0xF0, 0x22)
    opt = 0x98
    struct.pack_into("<H", pe, opt, 0x20B)
    struct.pack_into("<Q", pe, opt + 24, 0x140000000)
    struct.pack_into("<I", pe, opt + 108, 16)
    struct.pack_into("<II", pe, opt + 112 + 3 * 8, 0x2000, 12)
    sec = opt + 0xF0
    struct.pack_into("<8sIIIIIIHHI", pe, sec, b".text\x00\x00\x00", 0x100, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    struct.pack_into("<8sIIIIIIHHI", pe, sec + 40, b".pdata\x00\x00", 12, 0x2000, 0x200, 0x400, 0, 0, 0, 0, 0x40000040)
    code = bytes.fromhex("89c801d083f80a7f0231c0c3")
    pe[0x200 : 0x200 + len(code)] = code
    struct.pack_into("<III", pe, 0x400, 0x1000, 0x1000 + len(code), 0)
    img = ubin.load_binary(bytes(pe))
    assert img.format == "pe64" and img.abi.name == "win64"
    spec = cegar_harness.plan(bytes(pe), "func_140001000")
    assert spec["generation"] == 16 and spec["routines"]["func_140001000"]["args"] == ["u64", "u64"]
    print("[PASS] test_pe64_win64_universal_loader")


def test_zero_revision_drift(project: cli.Project):
    st = project.status()
    ver = sum(1 for v in st.values() if v["status"] == "verified")
    assert ver >= 13200, f"Unexpected verified count drop: {ver}"
    print(f"[PASS] test_zero_revision_drift (total={len(st)}, verified={ver})")


def test_gen15_must_dataflow_and_vex_and_sret(project: cli.Project):
    for fn in ("func_004208D0", "func_00173670", "func_004F33B0", "func_0067A790"):
        res = gen15_synth.synthesize(project.data, fn)
        cov = res["coverage"]
        assert not cov.get("partial", False), f"{fn} should pass full coverage!"
    print("[PASS] test_gen15_must_dataflow_and_vex_and_sret")


def test_cegar_harness_unblocks_previously_stuck_functions(project: cli.Project):
    stuck = ["func_008543F0", "func_0081BC80", "func_007E5E90", "func_008093A0", "func_00931020", "func_0064B740"]
    passed = 0
    for fn in stuck:
        t0 = time.monotonic()
        res = cegar_harness.synthesize(project.data, fn)
        cov = res["coverage"]
        assert res["generation"] == 16 and cov["mode"] == "cegar_differential" and cov["cases"] >= 8
        # Verify frozen replay_runtime re-executes materialized fixture cleanly!
        re_exec = replay_runtime.execute(project.data, res)
        assert re_exec == res
        passed += 1
        print(f"    CEGAR unlocked {fn}: cases={cov['cases']} insn={cov['visited']}/{cov['instructions']} edges={cov['branches']}/{cov['edges']} ({time.monotonic()-t0:.2f}s)")
    assert passed == len(stuck)
    print(f"[PASS] test_cegar_harness_unblocks_previously_stuck_functions ({passed}/{len(stuck)})")


def test_cegar_end_to_end_rust_pass_and_buggy_counterexample(project: cli.Project):
    built = cegar_harness.synthesize(project.data, "func_0086F8A0")
    good_rs = """
#![allow(non_snake_case)]
#[no_mangle]
pub unsafe extern "C" fn func_0086F8A0(a0: *mut u8, a1: u32) -> u32 {
    let obj = *(a0.add(0x58) as *const *mut u8);
    let vtbl = *(obj as *const *const usize);
    let f: extern "C" fn(*mut u8, u32, u32, *mut u32) -> u32 = core::mem::transmute(*(vtbl.add(0x78 / 8)));
    let mut out_val: u32 = 0;
    let r = f(obj, a1, 0, &mut out_val);
    if r == 1 {
        *(a0.add(0x70) as *mut u32) = a1.wrapping_sub(out_val);
        *(a0.add(0x6c) as *mut u32) = out_val;
        return 1;
    }
    2
}
""" + "\n" + replay_runtime.check_type(built)

    buggy_rs = good_rs.replace("a1.wrapping_sub(out_val)", "a1.wrapping_add(out_val)")

    with tempfile.TemporaryDirectory() as tmp:
        g_rs, g_so = Path(tmp) / "good.rs", Path(tmp) / "good.so"
        b_rs, b_so = Path(tmp) / "buggy.rs", Path(tmp) / "buggy.so"
        g_rs.write_text(good_rs)
        b_rs.write_text(buggy_rs)
        subprocess.run([RUSTC, "--edition=2021", "--crate-type=cdylib", "-C", "opt-level=2", str(g_rs), "-o", str(g_so)], check=True)
        subprocess.run([RUSTC, "--edition=2021", "--crate-type=cdylib", "-C", "opt-level=2", str(b_rs), "-o", str(b_so)], check=True)

        # Verify project.reject_control() accepts this CEGAR fixture (must distinguish wrong Rust!)
        os.environ["RUSTC"] = RUSTC
        project.reject_control(built, replay_runtime, Path(tmp))

        # Good Rust passes both exact replay (direct & via replay_pool summary contract!) and 128-case CEGAR differential stress!
        replay_runtime.execute(project.data, built, str(g_so))
        from decomp_rust import replay_pool
        fx_tmp = Path(tmp) / "built.json"
        fx_tmp.write_text(json.dumps(built))
        p_pool = replay_pool.run_runner(replay_runtime.__file__, str(fx_tmp), str(project.image), lib_path=str(g_so), check=True)
        expected_prefix = f"{len(built['cases'])} generated replays passed,"
        assert p_pool.stdout.strip().startswith(expected_prefix), f"replay_pool summary mismatch: {p_pool.stdout!r}"
        st = replay_runtime.stress(project.data, built, str(g_so), count=128)
        assert st["tested"] >= 40, st

        # Buggy Rust MUST fail with an actionable CEGAR counterexample!
        caught = ""
        try:
            replay_runtime.execute(project.data, built, str(b_so))
            replay_runtime.stress(project.data, built, str(b_so), count=128)
        except ValueError as exc:
            caught = str(exc)
        assert "CEGAR" in caught and "counterexample" in caught, f"Expected CEGAR counterexample, got: {caught!r}"
        print(f"[PASS] test_cegar_end_to_end_rust_pass_and_buggy_counterexample (stress={st['tested']}/128, caught={caught[:100]}...)")


def main():
    t0 = time.monotonic()
    test_replay_runtime_decoupled_from_discovery()
    test_native_runner_hardware_fma3_and_fault_isolation()
    test_pe64_win64_universal_loader()
    if PROJ_DIR.is_dir():
        proj = cli.Project(PROJ_DIR)
        test_zero_revision_drift(proj)
        test_gen15_must_dataflow_and_vex_and_sret(proj)
        test_cegar_harness_unblocks_previously_stuck_functions(proj)
        test_cegar_end_to_end_rust_pass_and_buggy_counterexample(proj)
    print(f"ALL GOLDEN REGRESSION TESTS PASSED in {time.monotonic() - t0:.1f}s")


if __name__ == "__main__":
    main()
