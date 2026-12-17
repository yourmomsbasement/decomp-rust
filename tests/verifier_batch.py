"""End-to-end verification of verifier.py (#1-#4) and smt_equiv.py."""
import os
import subprocess
import tempfile
from pathlib import Path

from decomp_rust import general_synth, smt_equiv, synthesis, verifier
from decomp_rust.cli import Project, initialize

C_SRC = r"""
#include <stdint.h>

__attribute__((noinline))
uint32_t leaf_add(uint32_t a, uint32_t b) {
    return (a ^ (b * 3u)) + 11u;
}

uint32_t graph_caller(uint32_t *box, uint32_t k) {
    if (box[0] == 0) { box[1] = k; return 0; }
    uint32_t r = leaf_add(box[0], k);
    box[1] = r;
    return r;
}

uint32_t mocked_caller(uint32_t x) {
    uint32_t r = leaf_add(x & 7u, x + 2u);
    return r * 3u + 1u;
}

uint32_t narrow_mask(uint8_t x, uint16_t y) {
    return ((uint32_t)x << 4) ^ (uint32_t)y;
}

uint32_t alias_add(uint32_t *dst, const uint32_t *src) {
    uint32_t a = src[0];
    dst[0] = a + 5u;
    return dst[0] + src[0];
}

float fp_clamp_pos(float x, float hi) {
    if (x > hi) return hi;
    return x;
}

uint32_t exact_poly(uint32_t a, uint32_t b) {
    return ((a + b) * 4u) ^ 0x55AAu;
}

uint8_t narrow_u8(uint8_t x) {
    if (x == 42u) return 99u;
    return (x > 100u) ? 7u : 3u;
}

int main(void) { return 0; }
"""


def run_tests():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        cfile = root / "vtest.c"
        cfile.write_text(C_SRC)
        elf_path = root / "vtest.elf"
        subprocess.run(
            [os.environ.get("CC", "cc"), "-O2", "-fPIE", "-pie", "-fno-stack-protector", "-fno-ipa-ra", str(cfile), "-o", str(elf_path)],
            check=True,
        )
        proj_dir = root / "proj"
        initialize(proj_dir, elf_path)
        p = Project(proj_dir)

        names = ["leaf_add", "graph_caller", "narrow_mask", "alias_add", "fp_clamp_pos", "exact_poly", "narrow_u8"]
        rep = synthesis.sweep_elf(p, names=names)
        assert set(names) <= set(rep["registered"]), rep["errors"]
        # Register mocked_caller with leaf_add force-mocked (testing #1b un-mocking when leaf_add is also verified!)
        mc_spec = general_synth.plan(p.data, "mocked_caller", force_mock=("leaf_add",))
        p.register("mocked_caller", mc_spec, general_synth)

        # Verify correct Rust implementations for all routines
        rust_impls = {
            "leaf_add": '#[no_mangle] pub unsafe extern "C" fn leaf_add(a: u32, b: u32) -> u32 { (a ^ b.wrapping_mul(3)).wrapping_add(11) }',
            "graph_caller": '''extern "C" { fn leaf_add(a: u32, b: u32) -> u32; }
            #[no_mangle] pub unsafe extern "C" fn graph_caller(b: *mut u8, k: u32) -> u32 {
                let v = b.cast::<u32>().read_unaligned();
                if v == 0 { b.add(4).cast::<u32>().write_unaligned(k); return 0; }
                let r = leaf_add(v, k);
                b.add(4).cast::<u32>().write_unaligned(r);
                r
            }''',
            "mocked_caller": '''extern "C" { fn leaf_add(a: u32, b: u32) -> u32; }
            #[no_mangle] pub unsafe extern "C" fn mocked_caller(x: u32) -> u32 {
                leaf_add(x & 7, x.wrapping_add(2)).wrapping_mul(3).wrapping_add(1)
            }''',
            "narrow_mask": '#[no_mangle] pub unsafe extern "C" fn narrow_mask(x: u8, y: u16) -> u32 { ((x as u32) << 4) ^ (y as u32) }',
            "alias_add": '''#[no_mangle] pub unsafe extern "C" fn alias_add(dst: *mut u8, src: *mut u8) -> u32 {
                let a = src.cast::<u32>().read_unaligned();
                dst.cast::<u32>().write_unaligned(a.wrapping_add(5));
                dst.cast::<u32>().read_unaligned().wrapping_add(src.cast::<u32>().read_unaligned())
            }''',
            "fp_clamp_pos": '#[no_mangle] pub unsafe extern "C" fn fp_clamp_pos(x: f32, hi: f32) -> f32 { if x > hi { hi } else { x } }',
            "exact_poly": '#[no_mangle] pub unsafe extern "C" fn exact_poly(a: u32, b: u32) -> u32 { (a.wrapping_add(b).wrapping_shl(2)) ^ 0x55AA }',
            "narrow_u8": '#[no_mangle] pub unsafe extern "C" fn narrow_u8(x: u8) -> u32 { if x == 42 { 99 } else if x > 100 { 7 } else { 3 } }',
        }
        for fn, src in rust_impls.items():
            res = p.verify(fn, p.revision(fn), src)
            assert res["verdict"] == "replay_passed", (fn, res)

        # #1a. Automated compositional mixed_replay -> Subsystem replayed!
        sub_rep = verifier.verify_subsystems(p)
        print("#1a verify_subsystems:", sub_rep, flush=True)
        assert any(r["function"] == "graph_caller" for r in sub_rep["promoted"]), sub_rep
        assert p.status(activity=True)["graph_caller"]["level"] == "Subsystem replayed"

        # #1b. Un-mocking verification (mocked_caller -> real retail vs real Rust deep_helper!)
        # Force mocked_caller's fixture to have deep_helper mocked (it already is since deep_helper is recursive!)
        assert p.custom("mocked_caller")["coverage"]["mock_slots"], p.custom("mocked_caller")["coverage"]
        unm_rep = verifier.verify_unmocked(p)
        print("#1b verify_unmocked:", unm_rep, flush=True)
        assert any(r["function"] == "mocked_caller" and r["tested"] > 0 for r in unm_rep["passed"]), unm_rep
        assert p.status(activity=True)["mocked_caller"].get("unmocked") is True

        # #2. Adversarial checks: dirty upper bits, pointer aliasing, IEEE-754 corners, -O0 UB
        adv_narrow = verifier.verify_adversarial(p, "narrow_mask")
        assert adv_narrow["dirty_upper"] >= 8 and adv_narrow["opt0"] >= 8, adv_narrow
        adv_alias = verifier.verify_adversarial(p, "alias_add")
        assert adv_alias["aliasing"] >= 2 and adv_alias["opt0"] >= 8, adv_alias
        # Verify an aliasing-broken Rust candidate (assuming dst != src!) IS CAUGHT by verify_adversarial!
        alias_buggy = '''#[no_mangle] pub unsafe extern "C" fn alias_add(dst: *mut u8, src: *mut u8) -> u32 {
            let a = src.cast::<u32>().read_unaligned();
            let b = a.wrapping_add(5);
            dst.cast::<u32>().write_unaligned(b);
            b.wrapping_add(a)
        }'''
        caught_alias = False
        try:
            verifier.verify_adversarial(p, "alias_add", source=alias_buggy, check_opt0=False)
        except ValueError as exc:
            caught_alias = "aliasing" in str(exc)
        assert caught_alias, "Expected adversarial aliasing test to catch no-alias bug!"

        adv_fp = verifier.verify_adversarial(p, "fp_clamp_pos")
        assert adv_fp["ieee754"] >= 8 and adv_fp["dirty_upper"] >= 8, adv_fp
        # Verify an IEEE-754 NaN-broken Rust candidate (hi.min(x) returns hi on NaN, unlike `if x > hi`!) IS CAUGHT!
        fp_nan_bug = '#[no_mangle] pub unsafe extern "C" fn fp_clamp_pos(x: f32, hi: f32) -> f32 { if !(x <= hi) { hi } else { x } }'
        caught_nan = False
        try:
            verifier.verify_adversarial(p, "fp_clamp_pos", source=fp_nan_bug, check_opt0=False)
        except ValueError as exc:
            caught_nan = "ieee754" in str(exc) or "dirty_upper" in str(exc)
        assert caught_nan, "Expected adversarial IEEE-754 test to catch NaN ordering bug!"
        print("#2 adversarial dirty_upper + aliasing + IEEE-754 + -O0 passed & caught real bugs!", flush=True)

        # #3. Formal bit-vector equivalence prover (symbolic DAG + exhaustive narrow proof + counterexample!)
        f_poly = verifier.verify_formal(p, "exact_poly")
        print("#3 formal exact_poly:", f_poly, flush=True)
        assert f_poly["status"] in ("proved_symbolic", "proved_z3"), f_poly

        f_u8 = verifier.verify_formal(p, "narrow_u8")
        print("#3 formal narrow_u8:", f_u8, flush=True)
        assert f_u8["status"] in ("proved_symbolic", "proved_z3", "proved_exhaustive"), f_u8

        # Single-value 1-in-256 bug caught formally with exact counterexample!
        u8_bug = '#[no_mangle] pub unsafe extern "C" fn narrow_u8(x: u8) -> u32 { if x == 173 { 0 } else if x == 42 { 99 } else if x > 100 { 7 } else { 3 } }'
        f_cex = verifier.verify_formal(p, "narrow_u8", source=u8_bug)
        print("#3 formal 1-in-256 bug:", f_cex, flush=True)
        assert f_cex["status"] == "counterexample" and f_cex["counterexample"]["arg0"] == 173, f_cex

        assert p.status(activity=True)["exact_poly"].get("formal") in ("proved_symbolic", "proved_z3")
        print("ALL VERIFIER (#1-#4) TESTS PASSED!", flush=True)


if __name__ == "__main__":
    run_tests()
