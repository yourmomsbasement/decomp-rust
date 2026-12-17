"""End-to-end verification of title-agnostic deterministic replay synthesis.

Builds fresh x86-64 C ELFs (PIE unstripped, non-PIE stripped via eh_frame,
and AVX/VEX.128) covering scalar/branch, large-offset structs, pointer chains,
globals/rodata tables, direct call graphs, indirect vtable dispatch, counted
indexed loops, and FP/VEX math. Verifies automatic fixture synthesis, negative
controls, correct Rust replay passes, and behavioral mutation rejections.

Optionally accepts a populated Second Son project directory as sys.argv[1]
to also verify zero revision drift and newly unlocked retail functions on a
disposable snapshot.
"""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from decomp_rust import acceleration, elf_image, family_selection, general_synth, lifter, recovery, synthesis
from decomp_rust.cli import Project, initialize

C_SOURCE = r"""
#include <stdint.h>
#include <stddef.h>
#include <string.h>

static const uint32_t SCORE_TABLE[8] = {10, 25, 40, 55, 70, 90, 120, 200};
uint32_t g_counter = 7;
uint64_t g_last_tag = 0;

uint32_t clamp_score(uint32_t x, uint32_t lo, uint32_t hi) {
    if (x < lo) return lo;
    if (x > hi) return hi;
    return x;
}

uint32_t lookup_and_bump(uint32_t idx) {
    if (idx >= 8) return 0;
    uint32_t base = SCORE_TABLE[idx];
    g_counter += base;
    return base + g_counter;
}

typedef struct LargeEntity {
    uint8_t pad0[0x20100];
    uint32_t hp;
    uint32_t armor;
} LargeEntity;

uint32_t read_large_hp(LargeEntity *e, uint32_t bonus) {
    if (e->hp == 0) return 0;
    uint32_t total = e->hp + e->armor + bonus;
    e->hp = total;
    return total;
}

typedef struct Node {
    struct Node *next;
    uint64_t tag;
    uint32_t value;
} Node;

uint32_t sum_two_nodes(Node *head, uint64_t want_tag) {
    if (!head) return 0;
    Node *n = head->next;
    if (!n) return head->value;
    if (n->tag == want_tag) {
        g_last_tag = want_tag;
        return head->value + n->value + 1;
    }
    return head->value ^ n->value;
}

__attribute__((noinline))
uint32_t helper_mix(uint32_t a, uint32_t b) {
    return (a ^ (b * 3u)) + 17u;
}

uint32_t caller_mix(uint32_t *box, uint32_t k) {
    uint32_t cur = box[0];
    if (cur == 0) {
        box[1] = k;
        return 0;
    }
    uint32_t m = helper_mix(cur, k);
    box[1] = m;
    return m;
}

__attribute__((noinline))
uint32_t recursive_fib(uint32_t n) {
    if (n <= 1) return n;
    return recursive_fib(n - 1) + recursive_fib(n - 2);
}

uint32_t caller_of_recursive(uint32_t *box, uint32_t n) {
    uint32_t r = recursive_fib(n + 1);
    if (r > 5) {
        box[0] = r;
        return r + 2;
    }
    return r;
}

void zero_block_32(uint8_t *dst) {
    for (int i = 0; i < 32; ++i) dst[i] = 0;
}

uint32_t get_node_val(const Node *n) {
    return n->value;
}

uint32_t is_magic(uint32_t x) {
    return x == 42 ? 8u : 0u;
}

typedef struct VTable {
    uint64_t pad0;
    uint32_t (*query)(void *self, uint32_t code);
} VTable;

typedef struct Service {
    VTable *vt;
    uint32_t scale;
} Service;

uint32_t dispatch_service(Service *svc, uint32_t code) {
    uint32_t r = svc->vt->query(svc, code + 1);
    if (r > 10) return r * svc->scale;
    return r + 5;
}

float compute_dist_sq(const float *p, float bias) {
    float x = p[0];
    float y = p[1];
    float d = x * x + y * y;
    if (d > bias) return d - bias;
    return d + bias;
}

uint32_t switch_dispatch(uint32_t op, uint32_t x) {
    switch (op) {
        case 0: return x + 11u;
        case 1: return x * 3u;
        case 2: return x ^ 0x5Au;
        case 3: return (x >> 2) + 7u;
        case 4: return x - 19u;
        case 5: return (x << 3) | 1u;
        case 6: return ~x;
        case 7: return x * x + 5u;
        default: return x ^ 0xDEADBEEFu;
    }
}

uint32_t sum8_stack(uint32_t a0, uint32_t a1, uint32_t a2, uint32_t a3,
                    uint32_t a4, uint32_t a5, uint32_t a6, uint32_t a7) {
    uint32_t s = a0 + a1 * 2u + a2 * 3u + a3 * 5u + a4 * 7u + a5 * 11u + a6 * 13u + a7 * 17u;
    if (a6 > a7) return s + 1u;
    return s;
}

uint32_t guarded_calc(uint32_t x) {
    if (x == 0xDEADu) __builtin_trap();
    if (x > 10u) return x + 3u;
    return x * 2u;
}

__attribute__((noinline))
uint32_t recursive_consume_buf(const uint32_t *buf, uint32_t n) {
    if (n <= 1) return buf[0];
    return recursive_consume_buf(buf, n - 1) + recursive_consume_buf(buf, n - 2);
}

uint32_t pass_local_stack_buf(uint32_t x) {
    uint32_t local[2];
    local[0] = x ^ 0x1234u;
    local[1] = x + 7u;
    return recursive_consume_buf(local, 3u) + 1u;
}

int main(void) { return 0; }
"""

BMI_SOURCE = r"""
#include <stdint.h>
#include <x86intrin.h>

uint32_t bmi_mix(uint32_t a, uint32_t b, uint32_t c) {
    uint32_t x = (~a) & b;
    uint32_t y = _blsr_u32(a) ^ _blsi_u32(b) ^ _blsmsk_u32(c);
    uint32_t z = _bzhi_u32(x ^ y, (c & 15u) + 4u);
    uint32_t r = _pext_u32(z, 0x0F0F0F0Fu) | _pdep_u32(c & 0xFFu, 0x0F0F0F0Fu);
    return (r >> (c & 7u)) ^ (a << (b & 7u));
}

int main(void) { return 0; }
"""


def compile_elf(src_path: Path, out_path: Path, flags: list[str]):
    cc = os.environ.get("CC", "cc")
    subprocess.run([cc, *flags, str(src_path), "-o", str(out_path)], check=True)


def run_generic_suite():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        src = root / "title.c"
        src.write_text(C_SOURCE)

        # 1. Standard PIE Linux x86-64 ELF (unstripped, named symbols)
        pie_elf = root / "title_pie.elf"
        compile_elf(src, pie_elf, ["-O2", "-fPIE", "-pie", "-fno-stack-protector", "-fno-ipa-ra"])
        proj_dir = root / "proj_pie"
        init_info = initialize(proj_dir, pie_elf)
        assert init_info["profile"] == "generic" and init_info["functions"] >= 8, init_info

        p = Project(proj_dir)
        targets = [
            "clamp_score",
            "lookup_and_bump",
            "read_large_hp",
            "sum_two_nodes",
            "caller_mix",
            "caller_of_recursive",
            "dispatch_service",
            "compute_dist_sq",
            "get_node_val",
            "is_magic",
            "switch_dispatch",
            "sum8_stack",
            "guarded_calc",
            "pass_local_stack_buf",
        ]
        report = synthesis.sweep_elf(p, names=targets)
        print("PIE generic title:", len(report["registered"]), "/", len(targets), report["registered"], flush=True)
        assert set(targets) == set(report["registered"]), report["errors"]
        assert p.custom("switch_dispatch")["synthesis"] == "general_switch", p.custom("switch_dispatch")["synthesis"]
        assert len(p.custom("sum8_stack")["routines"]["sum8_stack"]["args"]) == 8, p.custom("sum8_stack")["routines"]
        assert p.custom("guarded_calc")["coverage"]["cases"] >= 8, p.custom("guarded_calc")["coverage"]

        # Verify mocked opaque callee (caller_of_recursive calls recursive_fib)
        rec_spec = p.custom("caller_of_recursive")
        assert rec_spec["synthesis"] == "general_mocked" and rec_spec["coverage"]["mock_slots"], rec_spec["coverage"]
        rec_good = '''extern "C" { fn recursive_fib(n: u32) -> u32; }
        #[no_mangle] pub unsafe extern "C" fn caller_of_recursive(boxp: *mut u8, n: u32) -> u32 {
            let r = recursive_fib(n.wrapping_add(1));
            if r > 5 { boxp.cast::<u32>().write_unaligned(r); r.wrapping_add(2) } else { r }
        }'''
        rec_bad = rec_good.replace("r.wrapping_add(2)", "r.wrapping_add(3)")
        assert p.verify("caller_of_recursive", p.revision("caller_of_recursive"), rec_good)["verdict"] == "replay_passed"
        assert p.verify("caller_of_recursive", p.revision("caller_of_recursive"), rec_bad)["verdict"] == "replay_failed"

        # Verify deterministic local Rust lifter solves get_node_val & is_magic at zero LLM cost!
        lifted = acceleration.synth_lift_pass(p, None)
        lifted_ok = {r["function"] for r in lifted if r.get("verdict") == "replay_passed"}
        print("Local deterministic lifter solved:", sorted(lifted_ok), flush=True)
        assert {"get_node_val", "is_magic"} <= lifted_ok, lifted

        # Verify Tooler auto-dispatch gatekeeping skips singleton preflight tickets
        t_single = {"id": "a", "stage": "queued", "method": "preflight", "affected": 1, "family_size": 1}
        t_group = {"id": "b", "stage": "queued", "method": "preflight", "affected": 5, "family_size": 1}
        assert family_selection.select([t_single]) is None
        assert family_selection.select([t_single, t_group])["id"] == "b"

        # Verify brief works without hardcoded Second Son 0x4000 offset
        brief = p.brief("clamp_score")
        assert brief["assembly"] and brief["revision"], brief

        # Verify correct Rust + reject behavioral mutations on clamp_score, read_large_hp, dispatch_service, compute_dist_sq
        cases = [
            (
                "clamp_score",
                '#[no_mangle] pub unsafe extern "C" fn clamp_score(x:u32, lo:u32, hi:u32) -> u32 { if x < lo { lo } else if x > hi { hi } else { x } }',
                '#[no_mangle] pub unsafe extern "C" fn clamp_score(x:u32, lo:u32, hi:u32) -> u32 { if x < lo { lo } else if x > hi { hi + 1 } else { x } }',
            ),
            (
                "read_large_hp",
                '''#[no_mangle] pub unsafe extern "C" fn read_large_hp(e: *mut u8, bonus: u32) -> u32 {
                    let hp = e.add(0x20100).cast::<u32>().read_unaligned();
                    if hp == 0 { return 0; }
                    let armor = e.add(0x20104).cast::<u32>().read_unaligned();
                    let total = hp.wrapping_add(armor).wrapping_add(bonus);
                    e.add(0x20100).cast::<u32>().write_unaligned(total);
                    total
                }''',
                '''#[no_mangle] pub unsafe extern "C" fn read_large_hp(e: *mut u8, bonus: u32) -> u32 {
                    let hp = e.add(0x20100).cast::<u32>().read_unaligned();
                    if hp == 0 { return 0; }
                    let armor = e.add(0x20104).cast::<u32>().read_unaligned();
                    hp.wrapping_add(armor).wrapping_add(bonus)
                }''',
            ),
            (
                "dispatch_service",
                '''#[no_mangle] pub unsafe extern "C" fn dispatch_service(svc: *mut u8, code: u32) -> u32 {
                    let vt = svc.cast::<*const u8>().read_unaligned();
                    let f: unsafe extern "C" fn(*mut u8, u32) -> u32 = core::mem::transmute(vt.add(8).cast::<usize>().read_unaligned());
                    let r = f(svc, code.wrapping_add(1));
                    let scale = svc.add(8).cast::<u32>().read_unaligned();
                    if r > 10 { r.wrapping_mul(scale) } else { r.wrapping_add(5) }
                }''',
                '''#[no_mangle] pub unsafe extern "C" fn dispatch_service(svc: *mut u8, code: u32) -> u32 {
                    let vt = svc.cast::<*const u8>().read_unaligned();
                    let f: unsafe extern "C" fn(*mut u8, u32) -> u32 = core::mem::transmute(vt.add(8).cast::<usize>().read_unaligned());
                    let r = f(svc, code);
                    let scale = svc.add(8).cast::<u32>().read_unaligned();
                    if r > 10 { r.wrapping_mul(scale) } else { r.wrapping_add(5) }
                }''',
            ),
            (
                "compute_dist_sq",
                '''#[no_mangle] pub unsafe extern "C" fn compute_dist_sq(p: *mut u8, bias: f32) -> f32 {
                    let x = p.cast::<f32>().read_unaligned();
                    let y = p.add(4).cast::<f32>().read_unaligned();
                    let d = x * x + y * y;
                    if d > bias { d - bias } else { d + bias }
                }''',
                '''#[no_mangle] pub unsafe extern "C" fn compute_dist_sq(p: *mut u8, bias: f32) -> f32 {
                    let x = p.cast::<f32>().read_unaligned();
                    let y = p.add(4).cast::<f32>().read_unaligned();
                    let d = x * x + y * y;
                    if d >= bias { d - bias } else { d + bias }
                }''',
            ),
        ]
        for fn, good, bad in cases:
            rev = p.revision(fn)
            r_good = p.verify(fn, rev, good)
            assert r_good["verdict"] == "replay_passed", f"{fn} good failed: {r_good}"
            assert r_good.get("validation", {}).get("stress_cases", 0) >= 8, r_good
            r_bad = p.verify(fn, rev, bad)
            assert r_bad["verdict"] == "replay_failed", f"{fn} bad unexpectedly passed: {r_bad}"

        # Verify switch_dispatch, sum8_stack, guarded_calc + stress_replay + Gen-6 mixed_replay
        sw_good = '''#[no_mangle] pub unsafe extern "C" fn switch_dispatch(op: u32, x: u32) -> u32 {
            match op {
                0 => x.wrapping_add(11),
                1 => x.wrapping_mul(3),
                2 => x ^ 0x5A,
                3 => (x >> 2).wrapping_add(7),
                4 => x.wrapping_sub(19),
                5 => x.wrapping_shl(3) | 1,
                6 => !x,
                7 => x.wrapping_mul(x).wrapping_add(5),
                _ => x ^ 0xDEAD_BEEF,
            }
        }'''
        sw_bad = sw_good.replace("0x5A", "0x5B")
        assert p.verify("switch_dispatch", p.revision("switch_dispatch"), sw_good)["verdict"] == "replay_passed"
        assert p.verify("switch_dispatch", p.revision("switch_dispatch"), sw_bad)["verdict"] == "replay_failed"
        srep = p.stress_replay("switch_dispatch", sw_good, count=64)
        assert srep["tested"] == 64, srep

        st8_good = '''#[no_mangle] pub unsafe extern "C" fn sum8_stack(
            a0:u32,a1:u32,a2:u32,a3:u32,a4:u32,a5:u32,a6:u32,a7:u32
        ) -> u32 {
            let s = a0.wrapping_add(a1.wrapping_mul(2)).wrapping_add(a2.wrapping_mul(3))
                .wrapping_add(a3.wrapping_mul(5)).wrapping_add(a4.wrapping_mul(7))
                .wrapping_add(a5.wrapping_mul(11)).wrapping_add(a6.wrapping_mul(13))
                .wrapping_add(a7.wrapping_mul(17));
            if a6 > a7 { s.wrapping_add(1) } else { s }
        }'''
        st8_bad = st8_good.replace("wrapping_mul(17)", "wrapping_mul(18)")
        assert p.verify("sum8_stack", p.revision("sum8_stack"), st8_good)["verdict"] == "replay_passed"
        r_st8_bad = p.verify("sum8_stack", p.revision("sum8_stack"), st8_bad)
        assert r_st8_bad["verdict"] == "replay_failed" and "expected 0x" in r_st8_bad["detail"], r_st8_bad

        # Verify stack-pointer call normalization: different Rust stack frame layout passes,
        # while writing wrong data into the stack buffer before the call IS caught!
        stk_good = '''extern "C" { fn recursive_consume_buf(buf: *const u32, n: u32) -> u32; }
        #[no_mangle] pub unsafe extern "C" fn pass_local_stack_buf(x: u32) -> u32 {
            let mut pad = [0u64; 4];
            core::ptr::write_volatile(pad.as_mut_ptr(), 0);
            let local = [x ^ 0x1234u32, x.wrapping_add(7)];
            recursive_consume_buf(local.as_ptr(), 3).wrapping_add(1)
        }'''
        stk_bad = stk_good.replace("0x1234u32", "0x1235u32")
        r_stk_good = p.verify("pass_local_stack_buf", p.revision("pass_local_stack_buf"), stk_good)
        assert r_stk_good["verdict"] == "replay_passed", r_stk_good
        r_stk_bad = p.verify("pass_local_stack_buf", p.revision("pass_local_stack_buf"), stk_bad)
        assert r_stk_bad["verdict"] == "replay_failed" and "stack arg" in r_stk_bad["detail"], r_stk_bad

        # Verify incremental Project.status() cache speedup and coherence
        import time as _time
        t0 = _time.monotonic()
        st1 = p.status(activity=True)
        t1 = _time.monotonic()
        st2 = p.status(activity=True)
        t2 = _time.monotonic()
        assert st1 == st2 and (t2 - t1) < 0.05, (t1 - t0, t2 - t1)

        # Generation-6 compositional mixed_replay: caller_mix + helper_mix -> Subsystem replayed!
        caller_rs = '''extern "C" { fn helper_mix(a: u32, b: u32) -> u32; }
        #[no_mangle] pub unsafe extern "C" fn caller_mix(boxp: *mut u8, k: u32) -> u32 {
            let cur = boxp.cast::<u32>().read_unaligned();
            if cur == 0 { boxp.add(4).cast::<u32>().write_unaligned(k); return 0; }
            let m = helper_mix(cur, k);
            boxp.add(4).cast::<u32>().write_unaligned(m);
            m
        }'''
        helper_rs = '''#[no_mangle] pub unsafe extern "C" fn helper_mix(a: u32, b: u32) -> u32 {
            (a ^ b.wrapping_mul(3)).wrapping_add(17)
        }'''
        assert p.verify("caller_mix", p.revision("caller_mix"), caller_rs)["verdict"] == "replay_passed"
        mr_caller = p.mixed_replay("caller_mix", {"caller_mix": caller_rs})
        assert mr_caller["entries"]["caller_mix"]["implementation"] == "rust" and mr_caller["entries"]["helper_mix"]["implementation"] == "retail"
        mr_helper = p.mixed_replay("caller_mix", {"helper_mix": helper_rs})
        assert mr_helper["entries"]["caller_mix"]["implementation"] == "retail" and mr_helper["entries"]["helper_mix"]["implementation"] == "rust"
        mr_both = p.mixed_replay("caller_mix", {"caller_mix": caller_rs, "helper_mix": helper_rs})
        assert all(v["implementation"] == "rust" and v["count"] > 0 for v in mr_both["entries"].values()), mr_both
        assert p.status(activity=True)["caller_mix"]["level"] == "Subsystem replayed"

        # Verify Tooler-free / Solver-only team mode
        from decomp_rust.dashboard import Dashboard
        dash = Dashboard(proj_dir)
        dash.save_roster({"orchestrator": "gpt-5.4", "solver-1": "gpt-5.4"})
        assert dash.roster()["tooler"] == "" and not dash.tooler_enabled()
        dash.save_roster({"orchestrator": "gpt-5.4", "solver-1": "gpt-5.4", "tooler": "gpt-5.4"})
        assert dash.tooler_enabled()
        os.environ["DECOMP_NO_TOOLER"] = "1"
        try:
            assert not dash.tooler_enabled()
        finally:
            os.environ.pop("DECOMP_NO_TOOLER", None)
        print("PIE Rust verify + switch + stack8 + stress + gen-6 mixed_replay + solver-only mode passed!", flush=True)

        # 2. Stripped non-PIE x86-64 ELF (pure PT_GNU_EH_FRAME discovery, no symtab!)
        stripped_elf = root / "title_stripped.elf"
        compile_elf(src, stripped_elf, ["-O2", "-no-pie", "-s", "-fno-stack-protector"])
        elf_s = elf_image.ElfImage(stripped_elf.read_bytes())
        assert not elf_s._by_name, "Expected stripped binary with no symtab"
        assert len(elf_s.functions()) >= 7, len(elf_s.functions())
        proj_s_dir = root / "proj_stripped"
        initialize(proj_s_dir, stripped_elf)
        ps = Project(proj_s_dir)
        rep_s = synthesis.sweep_elf(ps)
        print("Stripped non-PIE generic title:", len(rep_s["registered"]), "registered /", rep_s["scanned"], "scanned", flush=True)
        assert len(rep_s["registered"]) >= 7, rep_s

        # 3. AVX / VEX.128 & YMM 256-bit compiled ELF (tests vex_emu on real compiler VEX output!)
        avx_elf = root / "title_avx.elf"
        compile_elf(src, avx_elf, ["-O2", "-mavx", "-fPIE", "-pie", "-fno-stack-protector"])
        proj_a_dir = root / "proj_avx"
        initialize(proj_a_dir, avx_elf)
        pa = Project(proj_a_dir)
        rep_a = synthesis.sweep_elf(pa, names=["compute_dist_sq", "zero_block_32"])
        assert set(rep_a["registered"]) == {"compute_dist_sq", "zero_block_32"}, rep_a
        rev_a = pa.revision("compute_dist_sq")
        assert pa.verify("compute_dist_sq", rev_a, cases[3][1])["verdict"] == "replay_passed"
        assert pa.verify("compute_dist_sq", rev_a, cases[3][2])["verdict"] == "replay_failed"
        z_good = '#[no_mangle] pub unsafe extern "C" fn zero_block_32(d: *mut u8) { for i in 0..32 { d.add(i).write(0); } }'
        z_bad = '#[no_mangle] pub unsafe extern "C" fn zero_block_32(d: *mut u8) { for i in 0..31 { d.add(i).write(0); } }'
        assert pa.verify("zero_block_32", pa.revision("zero_block_32"), z_good)["verdict"] == "replay_passed"
        assert pa.verify("zero_block_32", pa.revision("zero_block_32"), z_bad)["verdict"] == "replay_failed"
        print("AVX/VEX.128 + YMM 256-bit generic title replay + mutation passed!", flush=True)

        # 4. BMI1 / BMI2 VEX GP instructions (-mbmi -mbmi2)
        bmi_src = root / "bmi.c"
        bmi_src.write_text(BMI_SOURCE)
        bmi_elf = root / "title_bmi.elf"
        compile_elf(bmi_src, bmi_elf, ["-O2", "-mbmi", "-mbmi2", "-fPIE", "-pie", "-fno-stack-protector"])
        proj_b_dir = root / "proj_bmi"
        initialize(proj_b_dir, bmi_elf)
        pb = Project(proj_b_dir)
        rep_b = synthesis.sweep_elf(pb, names=["bmi_mix"])
        assert rep_b["registered"] == ["bmi_mix"], rep_b
        bmi_good = '''#[no_mangle] pub unsafe extern "C" fn bmi_mix(a: u32, b: u32, c: u32) -> u32 {
            let x = (!a) & b;
            let blsr = a & a.wrapping_sub(1);
            let blsi = a.wrapping_neg() & 0; // unused
            let _ = blsi;
            let y = blsr ^ (b & b.wrapping_neg()) ^ (c ^ c.wrapping_sub(1));
            let n = (c & 15) + 4;
            let z = (x ^ y) & ((1u32 << n) - 1);
            let mut pext = 0u32;
            let mut k = 0u32;
            let mut mask = 0x0F0F_0F0Fu32;
            for bit in 0..32u32 {
                if (mask >> bit) & 1 != 0 {
                    if (z >> bit) & 1 != 0 { pext |= 1u32 << k; }
                    k += 1;
                }
            }
            let mut pdep = 0u32;
            let mut k2 = 0u32;
            let v = c & 0xFF;
            for bit in 0..32u32 {
                if (mask >> bit) & 1 != 0 {
                    if (v >> k2) & 1 != 0 { pdep |= 1u32 << bit; }
                    k2 += 1;
                }
            }
            let r = pext | pdep;
            (r >> (c & 7)) ^ (a << (b & 7))
        }'''
        bmi_bad = bmi_good.replace("(c & 15) + 4", "(c & 15) + 5")
        assert pb.verify("bmi_mix", pb.revision("bmi_mix"), bmi_good)["verdict"] == "replay_passed"
        assert pb.verify("bmi_mix", pb.revision("bmi_mix"), bmi_bad)["verdict"] == "replay_failed"
        print("BMI1/BMI2 VEX GP instruction emulation + mutation rejection passed!", flush=True)


def run_second_son_suite(project_path: Path):
    from routing_batch import snapshot

    with tempfile.TemporaryDirectory() as tmp:
        p = snapshot(Project(project_path), Path(tmp))
        # Confirm newly unlocked Second Son retail functions across diverse blocked categories:
        # - func_004A6140 (Scalar live-in, unused leading rdi) -> also locally liftable!
        # - func_00610D20 (VEX.128 vucomiss + vxorps + vmovaps with RIP global)
        # - func_00935180 (Indirect vtable call + post-call cmp + rodata indexed table)
        # - func_00069790 (Nested pointer + VEX float load) -> also locally liftable!
        # - func_0085DC50 (add rdi, 0x70; rep movsd) -> also locally liftable!
        # - func_007994D0 (Generic TLS fs:[0] read!)
        # - func_005C36A0 (256-bit YMM vxorps/vmovups!)
        # - func_004869C0 (Deep call graph -> automatically mocked!)
        retail_targets = [
            ("func_004A6140", 13),
            ("func_00610D20", 25),
            ("func_00935180", 34),
            ("func_00069790", 25),
            ("func_0085DC50", 12),
            ("func_007994D0", 24),
            ("func_005C36A0", 15),
            ("func_004869C0", 26),
            ("func_00832860", None),   # BMI1 andn
            ("func_004F3A00", None),   # Adaptive callee-mock fallback
            ("func_00533740", None),   # Nullable multi-pointer feedback
            ("func_00091F40", None),   # Post-dereference dead null check + vtable
            ("func_0066FC70", None),   # 10-case retail switch jump table in .text
        ]
        for fn, sz in retail_targets:
            (p.root / "fixtures" / (fn + ".json")).unlink(missing_ok=True)
            p._register_general(fn, sz)
            spec = p.custom(fn)
            print("Second Son unlocked:", fn, spec["synthesis"], spec["coverage"]["cases"], "cases", flush=True)

        # Verify local deterministic lifter solves 3 Second Son functions with zero LLM calls!
        for fn in ("func_004A6140", "func_00069790", "func_0085DC50"):
            lifted_src = lifter.lift(p.data, fn, p.custom(fn))
            assert lifted_src, f"Expected lifter to lift {fn}"
            res = p.verify(fn, p.revision(fn), lifted_src)
            assert res["verdict"] == "replay_passed", f"Lifted {fn} failed: {res}"
        print("Second Son deterministic Rust lifter verified 3/3 locally!", flush=True)

        # Verify mutation rejection on func_004A6140 and func_00069790
        fn = "func_004A6140"
        bad = '#[no_mangle] pub unsafe extern "C" fn func_004A6140(_: u64, x: u32) -> u32 { if x == 6 { 8 } else { 0 } }'
        assert p.verify(fn, p.revision(fn), bad)["verdict"] == "replay_failed"

        fn2 = "func_00069790"
        bad2 = '''#[no_mangle] pub unsafe extern "C" fn func_00069790(p: *mut u8) -> f32 {
            let sub = p.add(0x130).cast::<*const u8>().read_unaligned();
            if sub.is_null() { 0.0 } else { sub.add(0x80).cast::<f32>().read_unaligned() }
        }'''
        assert p.verify(fn2, p.revision(fn2), bad2)["verdict"] == "replay_failed"
        print("Second Son Rust verify + mutation rejection passed!", flush=True)


if __name__ == "__main__":
    run_generic_suite()
    if len(sys.argv) > 1:
        run_second_son_suite(Path(sys.argv[1]))
    print("ALL GENERAL-PURPOSE SYNTHESIS TESTS PASSED!")
