"""Generation-12 synthesis: data-driven coverage unblocks from blocker_miner.py.

Builds cleanly on gen11_synth without modifying gen6..gen11 — guaranteeing zero
revision drift on all existing fixtures — while targeting the top 4 empirically
ranked blocker clusters:
  1. Auto-repair multi-hop NULL-deref & u64-pointer seeding (`zero_cases_crash_or_unmodeled`)
  2. Indirect / vtable call return-value Z3 solving (`after_call_return_guard`)
  3. Stack-spill symbolic tracking in Z3 (`stack_local_guard`)
  4. [begin, end) iterator loop & 2-hop pointer-chain probing (`two_mem_field_compare`)
"""
from __future__ import annotations

import json
import random
import struct
import sys
from pathlib import Path

from unicorn import UC_HOOK_MEM_READ_UNMAPPED, UC_HOOK_MEM_WRITE_UNMAPPED, UcError, x86_const as X

if __package__:
    from . import (
        elf_image,
        family_runtime as rt,
        gen7_synth as g7,
        gen8_synth as g8,
        gen9_synth as g9,
        gen10_synth as g10,
        gen11_synth as g11,
        general_synth as gs,
        ps4_nids,
        vex_emu,
    )
else:
    import elf_image, family_runtime as rt, gen7_synth as g7, gen8_synth as g8, gen9_synth as g9, gen10_synth as g10, gen11_synth as g11, general_synth as gs, ps4_nids, vex_emu

modules = (sys.modules[__name__], g11, g10, g9, g8, ps4_nids, g7, gs, vex_emu, elf_image, rt)

ARENA_BASE = gs.ARENA_BASE
OBJ_STRIDE = gs.OBJ_STRIDE
MAX_OBJECTS = gs.MAX_OBJECTS
TRAMPOLINE_BASE = gs.TRAMPOLINE_BASE
TLS_DATA_BASE = gs.TLS_DATA_BASE
TLS_DATA_SIZE = gs.TLS_DATA_SIZE
INT_BITS = gs.INT_BITS
FLOAT_BITS = gs.FLOAT_BITS
GP_MAP = gs.GP_MAP
GP_UC = gs.GP_UC
MAX_ROOT_SIZE = g11.MAX_ROOT_SIZE
require = gs.require
negative = gs.negative
check_type = gs.check_type

try:
    import z3
except ImportError:
    z3 = None

_COND_JUMPS = g11._COND_JUMPS


def plan(image, name, size=None, *, force_mock=()):
    """Plan a generation-12 fixture (same contract as gen-11, versioned as generation 12)."""
    spec = g11.plan(image, name, size, force_mock=force_mock)
    spec["generation"] = 12
    return spec


class Guest12(g11.Guest11):
    """Extended Guest11 capturing exact unmapped fault addresses & indirect-call targets."""

    def __init__(self, image, spec, lib=None, *, replacements=None):
        self.last_fault = None  # (access, addr, size, pc)
        self.indirect_call_targets: dict[int, int] = {}  # call_pc -> resolved target addr
        super().__init__(image, spec, lib, replacements=replacements)
        self.vm.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED, self._on_unmapped_diag)

    def _on_unmapped_diag(self, vm, access, addr, size, value, data):
        pc = vm.reg_read(X.UC_X86_REG_RIP)
        self.last_fault = (access, addr, size, pc)
        return False

    def play(self, case, poison=31, observe=False, invert_stack=False):
        self.last_fault = None
        self.indirect_call_targets = {}
        return super().play(case, poison=poison, observe=observe, invert_stack=invert_stack)

    def trace(self, vm, pc, size, data):
        if self.snap_pcs and pc in self.snap_pcs:
            op = self.decode.get(pc)
            if op and op.mnemonic == "call" and op.operands and op.operands[0].type != 2:
                # Resolve exact indirect call target address right before executing `call`!
                a0 = op.operands[0]
                rsnap = {name: vm.reg_read(reg) for name, reg in g11._ALL_GP_UC}
                self.pc_reg_snaps[pc] = rsnap
                tgt = None
                if a0.type == 1:
                    canon = GP_MAP.get(op.reg_name(a0.reg), (None,))[0]
                    if canon:
                        tgt = rsnap.get(canon)
                elif a0.type == 3:
                    maddr = g11._eval_concrete_mem_addr(op, a0, rsnap)
                    if maddr is not None:
                        try:
                            tgt = int.from_bytes(vm.mem_read(maddr, 8), "little")
                        except UcError:
                            tgt = None
                if tgt is not None:
                    self.indirect_call_targets[pc] = tgt
        super().trace(vm, pc, size, data)


def _seed_repair_null_derefs(ref: Guest12, spec: dict, slots: list[dict]) -> list[dict]:
    """Recover deterministic base cases when initial seeds crash on NULL/u64-ptr derefs."""
    gp_types = [t for t in ref.sig["args"] if t not in FLOAT_BITS]
    fl_types = [t for t in ref.sig["args"] if t in FLOAT_BITS]

    next_obj_idx = max(8, len(gp_types) + 4)

    def alloc_ptr() -> int:
        nonlocal next_obj_idx
        if next_obj_idx >= MAX_OBJECTS - 2:
            return 0
        addr = ARENA_BASE + next_obj_idx * OBJ_STRIDE
        next_obj_idx += 1
        try:
            ref.ensure_arena_page(addr & ~4095)
            return addr
        except (ValueError, UcError):
            return 0

    def _writable_addr(addr, width):
        page = addr & ~4095
        if ref.uses_tls and TLS_DATA_BASE <= addr <= TLS_DATA_BASE + TLS_DATA_SIZE - width:
            return True
        return page in ref.arena_pages or (page in ref.global_pages and ref.global_pages[page][1])

    # Build 3 starting seeds:
    #   (0) normal ptr args + u64 args ALSO given arena pointers (fixes misclassified u64 pointers!)
    #   (1) normal ptr args + u64=0 + zero_bg=True
    #   (2) normal ptr args + u64=arena pointers + global_mode=1
    base_seeds = []
    for mode_idx in range(3):
        args = []
        for j, t in enumerate(gp_types):
            if t == "ptr" or (t == "u64" and mode_idx in (0, 2)):
                p = ARENA_BASE + j * OBJ_STRIDE
                try:
                    ref.ensure_arena_page(p & ~4095)
                except (ValueError, UcError):
                    pass
                args.append(p)
            else:
                args.append(0 if mode_idx != 2 else 1)
        base_seeds.append(
            dict(
                seed=3100 + mode_idx,
                zero_bg=(mode_idx != 2),
                global_mode=(1 if mode_idx == 2 else 0),
                args=args,
                floats=[0] * len(fl_types),
                writes=[],
                tramp_rets={str(k): 0 for k in range(len(slots))},
            )
        )

    recovered = []
    for base in base_seeds:
        case = dict(
            seed=base["seed"],
            zero_bg=base["zero_bg"],
            global_mode=base["global_mode"],
            args=list(base["args"]),
            floats=list(base["floats"]),
            writes=[list(w) for w in base["writes"]],
            tramp_rets=dict(base["tramp_rets"]),
        )
        # Up to 6 chained NULL-deref / unmapped-global repairs
        for _hop in range(6):
            try:
                out_obs, _ = ref.play(case, poison=31, observe=True)
                out1, _ = ref.play(case, poison=31, observe=False)
                tr1 = list(ref.trace_log)
                out2, _ = ref.play(case, poison=799, observe=False, invert_stack=True)
                if out1 == out2 and ref.trace_log == tr1:
                    recovered.append(case)
                break
            except (UcError, ValueError):
                fault = ref.last_fault
                if not fault:
                    break
                _acc, faddr, _fsz, fpc = fault
                # Case A: Unmapped ELF global page (e.g., .bss / .data / .rodata not yet mapped)
                if faddr >= 0x10000 and ref.elf.find_segment(faddr, 1) is not None:
                    page = faddr & ~4095
                    if page not in ref.global_pages:
                        try:
                            ref.ensure_global_page(page)
                            continue
                        except (ValueError, UcError):
                            break
                # Case B: Unmapped arena page near an allocated object
                if ARENA_BASE <= faddr < ARENA_BASE + MAX_OBJECTS * OBJ_STRIDE:
                    page = faddr & ~4095
                    if page not in ref.arena_pages:
                        try:
                            ref.ensure_arena_page(page)
                            continue
                        except (ValueError, UcError):
                            break
                # Case C: Classic NULL + offset dereference (0 <= faddr < 0x10000)!
                if 0 <= faddr < 0x10000:
                    patched = False
                    # 1. Check most recent 8-byte zero load from writable arena/global/TLS
                    for laddr, lval in reversed(ref.recent_loads8):
                        if lval == 0 and _writable_addr(laddr, 8):
                            if not any(w[0] == laddr for w in case["writes"]):
                                ptr = alloc_ptr()
                                if ptr:
                                    case["writes"].append([laddr, 8, ptr])
                                    patched = True
                                    break
                    # 2. Check if a mock/indirect call returned 0 just before the crash
                    if not patched and ref.events:
                        for ev in reversed(ref.events):
                            if ev[1] in ("mock", "indirect"):
                                taddr = ev[0]
                                slot_id = None
                                if taddr in ref.mock_addrs:
                                    slot_id = ref.mock_addrs[taddr][0]
                                elif TRAMPOLINE_BASE <= taddr < TRAMPOLINE_BASE + 0x100000:
                                    slot_id = ((taddr - TRAMPOLINE_BASE) // 0x1000) // 2
                                if slot_id is not None and case["tramp_rets"].get(str(slot_id), 0) == 0:
                                    ptr = alloc_ptr()
                                    if ptr:
                                        case["tramp_rets"][str(slot_id)] = ptr
                                        patched = True
                                        break
                    # 3. Check if an integer u64 arg was 0 and dereferenced as a pointer
                    if not patched:
                        for j, t in enumerate(gp_types):
                            if t == "u64" and case["args"][j] == 0:
                                ptr = alloc_ptr()
                                if ptr:
                                    case["args"][j] = ptr
                                    patched = True
                                    break
                    if patched:
                        continue
                break
    return recovered


def _z3_solve_branch_flips12(
    ref: Guest12,
    op_by_pc: dict,
    parent_case: dict,
    parent_trace: list[int],
    missing_edges: set[tuple[int, int]],
    gp_types: list[str],
    links: dict,
    slot_by_addr: dict,
    _writable_addr,
    fresh_arena_ptr: int,
    fresh_arena_ptr2: int,
):
    """Gen-12 frontier solver: Gen-11 + indirect-call Z3 + stack-spill tracking + [begin,end) loops."""
    if z3 is None or not missing_edges or not parent_trace:
        return []

    last_idx = {}
    for idx, pc in enumerate(parent_trace):
        last_idx[pc] = idx

    frontier_items = []
    snap_pcs: set[int] = set()
    for src_pc, want_dst in sorted(missing_edges):
        pos = last_idx.get(src_pc)
        if pos is None:
            continue
        br_op = op_by_pc.get(src_pc)
        if not br_op or not br_op.operands or br_op.operands[0].type != 2 or br_op.mnemonic not in _COND_JUMPS:
            continue
        start = max(0, pos - 40)
        slice_pcs = parent_trace[start : pos + 1]
        frontier_items.append((src_pc, want_dst, pos, br_op, slice_pcs))
        snap_pcs.update(slice_pcs)
        if len(frontier_items) >= 6:
            break

    if not frontier_items:
        return []

    ref.snap_pcs = snap_pcs
    try:
        ref.play(parent_case, poison=31, observe=False)
        snaps = dict(ref.pc_reg_snaps)
        ind_targets = dict(ref.indirect_call_targets)
    except (UcError, ValueError):
        snaps = {}
        ind_targets = {}
    finally:
        ref.snap_pcs = set()

    arg_regs = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
    gp_reg_to_arg = {arg_regs[j]: (j, t) for j, t in enumerate(gp_types[:6]) if t != "ptr"}
    ptr_bases = {arg_regs[j]: parent_case["args"][j] for j, t in enumerate(gp_types[:6]) if t == "ptr" and parent_case["args"][j]}
    fl_types = [t for t in ref.sig["args"] if t in FLOAT_BITS]

    results = []
    for src_pc, want_dst, pos, br_op, slice_pcs in frontier_items:
        want_taken = (want_dst == br_op.operands[0].imm)

        # Walk back up to 40 executed instructions, allowing:
        #   - up to 2 prior conditional branches (path constraints)
        #   - direct mocked calls AND indirect trampoline/vtable calls!
        clean_steps = []
        prior_cond_count = 0
        for idx in range(pos - 1, max(-1, pos - 41), -1):
            pc = parent_trace[idx]
            nxt = parent_trace[idx + 1]
            op = op_by_pc.get(pc)
            if not op or op.mnemonic == "ret":
                break
            if op.mnemonic == "jmp":
                continue
            if op.mnemonic in _COND_JUMPS:
                if prior_cond_count >= 2:
                    break
                prior_cond_count += 1
                clean_steps.append((op, nxt))
                continue
            if op.mnemonic.startswith("j"):
                break
            if op.mnemonic == "call":
                # Keep direct mocked calls AND resolved indirect trampoline calls!
                if op.operands and op.operands[0].type == 2 and op.operands[0].imm in ref.mock_addrs:
                    clean_steps.append((op, nxt))
                elif pc in ind_targets and TRAMPOLINE_BASE <= ind_targets[pc] < TRAMPOLINE_BASE + 0x100000:
                    clean_steps.append((op, nxt))
                break
            clean_steps.append((op, nxt))
        clean_steps.reverse()
        if not clean_steps:
            continue

        # --- Fast path A: Float scalar compare ---
        last_op = clean_steps[-1][0]
        if last_op.mnemonic in ("ucomiss", "vucomiss", "comiss", "vcomiss", "ucomisd", "vucomisd", "comisd", "vcomisd"):
            is_f64 = last_op.mnemonic.endswith("sd")
            w = 8 if is_f64 else 4
            probe_vals = (
                [struct.unpack("<Q", struct.pack("<d", v))[0] for v in (-1e4, -10.0, -1.0, 0.0, 1.0, 10.0, 1e4)]
                if is_f64 else
                [struct.unpack("<I", struct.pack("<f", v))[0] for v in (-1e4, -10.0, -1.0, 0.0, 1.0, 10.0, 1e4)]
            )
            fl_idx = None
            mem_target = None
            for operand in last_op.operands:
                if operand.type == 1:
                    rn = last_op.reg_name(operand.reg)
                    if rn.startswith("xmm") and rn[3:].isdigit():
                        k = int(rn[3:])
                        if k < len(fl_types):
                            fl_idx = k
                elif operand.type == 3:
                    maddr = g11._eval_concrete_mem_addr(last_op, operand, snaps.get(last_op.address))
                    if maddr is not None and maddr not in links and maddr not in slot_by_addr and _writable_addr(maddr, w):
                        mem_target = (maddr, w)
            if mem_target is None:
                for prev_op, _ in reversed(clean_steps[-6:]):
                    if prev_op.mnemonic in ("movss", "vmovss", "movsd", "vmovsd") and len(prev_op.operands) >= 2 and prev_op.operands[-1].type == 3:
                        maddr = g11._eval_concrete_mem_addr(prev_op, prev_op.operands[-1], snaps.get(prev_op.address))
                        if maddr is not None and maddr not in links and maddr not in slot_by_addr and _writable_addr(maddr, w):
                            mem_target = (maddr, w)
                            break
            if fl_idx is not None:
                for pv in probe_vals:
                    results.append((("f12", src_pc, want_dst, fl_idx, pv), (parent_case, None, None, None, {fl_idx: pv})))
            if mem_target is not None:
                maddr, mw = mem_target
                for pv in probe_vals:
                    results.append((("fm12", src_pc, want_dst, maddr, pv), (parent_case, [[maddr, mw, pv]], None, None, None)))
            if fl_idx is not None or mem_target is not None:
                continue

        # --- Fast path B: SIMD mask branch ---
        if any(op.mnemonic in ("movmskps", "vmovmskps", "movmskpd", "vmovmskpd", "ptest", "vptest") for op, _ in clean_steps[-4:]):
            vec_addrs = []
            for prev_op, _ in reversed(clean_steps[-10:]):
                for a in prev_op.operands:
                    if a.type == 3:
                        maddr = g11._eval_concrete_mem_addr(prev_op, a, snaps.get(prev_op.address))
                        if maddr is not None and maddr not in links and maddr not in slot_by_addr and _writable_addr(maddr, 16):
                            if maddr not in vec_addrs:
                                vec_addrs.append(maddr)
                if len(vec_addrs) >= 2:
                    break
            for maddr in vec_addrs:
                for vp in ((-100.0, -100.0, -100.0, -100.0), (0.0, 0.0, 0.0, 0.0), (100.0, 100.0, 100.0, 100.0), (-1.0, 1.0, -1.0, 1.0)):
                    lo_q, hi_q = struct.unpack("<QQ", struct.pack("<4f", *vp))
                    results.append((
                        ("v12", src_pc, want_dst, maddr, lo_q),
                        (parent_case, [[maddr, 8, lo_q], [maddr + 8, 8, hi_q]], None, None, None),
                    ))
            if vec_addrs:
                continue

        # --- Main path: Snapshot-backed Multi-Branch Z3 + Stack Spills + Indirect Call Mocks ---
        sym_args = {}     # j -> (BitVec(64), width_bits)
        sym_mems = {}     # (addr, width) -> BitVec(64)
        sym_mocks = {}    # slot_idx -> BitVec(64)
        stack_slots = {}  # concrete stack_addr -> BitVec(64)
        regs = {}         # canonical GP name -> BitVec(64)
        path_constraints = []

        def _is_stack_op(op, a):
            if a.type != 3 or not a.mem.base:
                return False
            bn = op.reg_name(a.mem.base)
            return bn in ("rbp", "rsp", "ebp", "esp")

        def get_reg(op, rname, size_bytes):
            canon = GP_MAP.get(rname, (None,))[0]
            if not canon:
                return None
            if canon not in regs:
                if canon in gp_reg_to_arg and len(clean_steps) <= 10 and pos < 14:
                    j, t = gp_reg_to_arg[canon]
                    v = z3.BitVec(f"arg_{j}", 64)
                    sym_args[j] = (v, INT_BITS[t])
                    regs[canon] = v
                elif canon in ptr_bases and pos < 14:
                    regs[canon] = z3.BitVecVal(ptr_bases[canon], 64)
                else:
                    rsnap = snaps.get(op.address)
                    if rsnap and canon in rsnap:
                        if canon in gp_reg_to_arg:
                            j, t = gp_reg_to_arg[canon]
                            mask = (1 << INT_BITS[t]) - 1
                            if (rsnap[canon] & mask) == (parent_case["args"][j] & mask):
                                v = z3.BitVec(f"arg_{j}", 64)
                                sym_args[j] = (v, INT_BITS[t])
                                regs[canon] = v
                            else:
                                regs[canon] = z3.BitVecVal(rsnap[canon], 64)
                        else:
                            regs[canon] = z3.BitVecVal(rsnap[canon], 64)
                    else:
                        return None
            val = regs[canon]
            bits = size_bytes * 8
            if bits < 64:
                return z3.ZeroExt(64 - bits, z3.Extract(bits - 1, 0, val))
            return val

        def set_reg(rname, size_bytes, val):
            canon = GP_MAP.get(rname, (None,))[0]
            if not canon or val is None:
                return
            if size_bytes == 4:
                regs[canon] = z3.ZeroExt(32, z3.Extract(31, 0, val))
            elif size_bytes == 8:
                regs[canon] = val
            else:
                bits = size_bytes * 8
                prev = regs.get(canon, z3.BitVecVal(0, 64))
                regs[canon] = (
                    (prev & z3.BitVecVal(~((1 << bits) - 1) & ((1 << 64) - 1), 64))
                    | z3.ZeroExt(64 - bits, z3.Extract(bits - 1, 0, val))
                )

        def read_op(op, a):
            if a.type == 1:
                return get_reg(op, op.reg_name(a.reg), a.size)
            if a.type == 2:
                return z3.BitVecVal(a.imm & ((1 << 64) - 1), 64)
            if a.type == 3:
                maddr = g11._eval_concrete_mem_addr(op, a, snaps.get(op.address))
                if maddr is None:
                    return None
                # Stack spill lookup!
                if _is_stack_op(op, a):
                    if maddr in stack_slots:
                        v = stack_slots[maddr]
                        bits = a.size * 8
                        return z3.ZeroExt(64 - bits, z3.Extract(bits - 1, 0, v)) if bits < 64 else v
                    return None
                if maddr in slot_by_addr or not _writable_addr(maddr, a.size):
                    return None
                if a.size not in (1, 2, 4, 8):
                    return None
                key = (maddr, a.size)
                if key not in sym_mems:
                    sym_mems[key] = z3.BitVec(f"mem_{maddr:x}_{a.size}", 64)
                bits = a.size * 8
                v = sym_mems[key]
                return z3.ZeroExt(64 - bits, z3.Extract(bits - 1, 0, v)) if bits < 64 else v
            return None

        flags_cmp = None
        for op, nxt_pc in clean_steps:
            m = op.mnemonic
            a = op.operands
            if m in _COND_JUMPS and a and a[0].type == 2:
                if flags_cmp is not None:
                    fkind, lhs, rhs, bits = flags_cmp
                    c_prior = g11._branch_z3_cond(fkind, lhs, rhs, bits, m)
                    if c_prior is not None:
                        was_taken = (nxt_pc == a[0].imm)
                        path_constraints.append(c_prior if was_taken else z3.Not(c_prior))
                continue
            if m == "call":
                slot_idx = None
                if a and a[0].type == 2 and a[0].imm in ref.mock_addrs:
                    slot_idx = ref.mock_addrs[a[0].imm][0]
                elif op.address in ind_targets and TRAMPOLINE_BASE <= ind_targets[op.address] < TRAMPOLINE_BASE + 0x100000:
                    slot_idx = ((ind_targets[op.address] - TRAMPOLINE_BASE) // 0x1000) // 2
                if slot_idx is not None:
                    v = z3.BitVec(f"mock_{slot_idx}", 64)
                    sym_mocks[slot_idx] = v
                    regs["rax"] = v
            elif m == "mov" and len(a) == 2 and a[0].type == 3 and _is_stack_op(op, a[0]):
                # Record stack spill `mov [rbp-off], reg/imm`!
                saddr = g11._eval_concrete_mem_addr(op, a[0], snaps.get(op.address))
                v = read_op(op, a[1])
                if saddr is not None and v is not None:
                    stack_slots[saddr] = v
            elif m == "mov" and len(a) == 2 and a[0].type == 1:
                set_reg(op.reg_name(a[0].reg), a[0].size, read_op(op, a[1]))
            elif m == "movzx" and len(a) == 2 and a[0].type == 1:
                v = read_op(op, a[1])
                if v is not None:
                    bits = a[1].size * 8
                    v = z3.ZeroExt(64 - bits, z3.Extract(bits - 1, 0, v))
                set_reg(op.reg_name(a[0].reg), a[0].size, v)
            elif m in ("movsx", "movsxd") and len(a) == 2 and a[0].type == 1:
                v = read_op(op, a[1])
                if v is not None:
                    bits = a[1].size * 8
                    v = z3.SignExt(64 - bits, z3.Extract(bits - 1, 0, v))
                set_reg(op.reg_name(a[0].reg), a[0].size, v)
            elif m == "lea" and len(a) == 2 and a[0].type == 1 and a[1].type == 3:
                mop = a[1]
                res = z3.BitVecVal(mop.mem.disp & ((1 << 64) - 1), 64)
                ok_lea = True
                if mop.mem.base:
                    bv = get_reg(op, op.reg_name(mop.mem.base), 8)
                    if bv is None:
                        ok_lea = False
                    else:
                        res = res + bv
                if ok_lea and mop.mem.index:
                    iv = get_reg(op, op.reg_name(mop.mem.index), 8)
                    if iv is None:
                        ok_lea = False
                    else:
                        res = res + iv * z3.BitVecVal(mop.mem.scale or 1, 64)
                if ok_lea:
                    set_reg(op.reg_name(a[0].reg), a[0].size, res)
            elif m in ("add", "sub", "and", "or", "xor", "shl", "shr", "sar", "imul") and len(a) == 2 and a[0].type == 1:
                if m == "xor" and a[1].type == 1 and op.reg_name(a[0].reg) == op.reg_name(a[1].reg):
                    bits = a[0].size * 8
                    set_reg(op.reg_name(a[0].reg), a[0].size, z3.BitVecVal(0, 64))
                    flags_cmp = ("cmp", z3.BitVecVal(0, bits), z3.BitVecVal(0, bits), bits)
                    continue
                v0 = read_op(op, a[0])
                v1 = read_op(op, a[1])
                if v0 is not None and v1 is not None:
                    bits = a[0].size * 8
                    x = z3.Extract(bits - 1, 0, v0)
                    y = z3.Extract(bits - 1, 0, v1)
                    if m == "add": r = x + y
                    elif m == "sub": r = x - y
                    elif m == "and": r = x & y
                    elif m == "or": r = x | y
                    elif m == "xor": r = x ^ y
                    elif m == "shl": r = x << (y & (bits - 1))
                    elif m == "shr": r = z3.LShR(x, y & (bits - 1))
                    elif m == "sar": r = x >> (y & (bits - 1))
                    else: r = x * y
                    r64 = z3.ZeroExt(64 - bits, r) if bits < 64 else r
                    set_reg(op.reg_name(a[0].reg), a[0].size, r64)
                    if m in ("add", "sub", "and", "or", "xor"):
                        flags_cmp = ("cmp", r, z3.BitVecVal(0, bits), bits)
            elif m in ("inc", "dec", "neg", "not") and len(a) == 1 and a[0].type == 1:
                v0 = read_op(op, a[0])
                if v0 is not None:
                    bits = a[0].size * 8
                    x = z3.Extract(bits - 1, 0, v0)
                    r = x + 1 if m == "inc" else (x - 1 if m == "dec" else (-x if m == "neg" else ~x))
                    r64 = z3.ZeroExt(64 - bits, r) if bits < 64 else r
                    set_reg(op.reg_name(a[0].reg), a[0].size, r64)
                    if m in ("inc", "dec", "neg"):
                        flags_cmp = ("cmp", r, z3.BitVecVal(0, bits), bits)
            elif m == "cmp" and len(a) == 2:
                v0 = read_op(op, a[0])
                v1 = read_op(op, a[1])
                if v0 is not None and v1 is not None:
                    bits = a[0].size * 8
                    flags_cmp = ("cmp", z3.Extract(bits - 1, 0, v0), z3.Extract(bits - 1, 0, v1), bits)
            elif m == "test" and len(a) == 2:
                v0 = read_op(op, a[0])
                v1 = read_op(op, a[1])
                if v0 is not None and v1 is not None:
                    bits = a[0].size * 8
                    flags_cmp = ("test", z3.Extract(bits - 1, 0, v0), z3.Extract(bits - 1, 0, v1), bits)
            elif m == "bt" and len(a) == 2:
                v0 = read_op(op, a[0])
                v1 = read_op(op, a[1])
                if v0 is not None and v1 is not None:
                    bits = a[0].size * 8
                    bit_idx = z3.Extract(bits - 1, 0, v1) & (bits - 1)
                    bit_val = z3.LShR(z3.Extract(bits - 1, 0, v0), bit_idx) & 1
                    flags_cmp = ("cmp", z3.BitVecVal(0, bits), bit_val, bits)

        if flags_cmp is None or (not sym_args and not sym_mems and not sym_mocks):
            continue
        fkind, lhs, rhs, bits = flags_cmp
        cond = g11._branch_z3_cond(fkind, lhs, rhs, bits, br_op.mnemonic)
        if cond is None:
            continue

        solver = z3.Solver()
        solver.set("timeout", 120)
        for j, (bv, wbits) in sym_args.items():
            if wbits < 64:
                solver.add(z3.Extract(63, wbits, bv) == 0)
        for (maddr, mw), bv in sym_mems.items():
            if mw < 8:
                solver.add(z3.Extract(63, mw * 8, bv) == 0)
        for pc_cond in path_constraints:
            solver.add(pc_cond)
        solver.add(cond if want_taken else z3.Not(cond))

        sat = solver.check() == z3.sat
        if not sat and path_constraints:
            solver = z3.Solver()
            solver.set("timeout", 80)
            for j, (bv, wbits) in sym_args.items():
                if wbits < 64:
                    solver.add(z3.Extract(63, wbits, bv) == 0)
            for (maddr, mw), bv in sym_mems.items():
                if mw < 8:
                    solver.add(z3.Extract(63, mw * 8, bv) == 0)
            solver.add(cond if want_taken else z3.Not(cond))
            sat = solver.check() == z3.sat

        if sat:
            model = solver.model()
            ov_args = {}
            for j, (bv, wbits) in sym_args.items():
                val = model.evaluate(bv, model_completion=True)
                if z3.is_bv_value(val):
                    ov_args[j] = val.as_long() & ((1 << wbits) - 1)
            ov_writes = []
            mem64_nonzero = []
            for (maddr, mw), bv in sym_mems.items():
                val = model.evaluate(bv, model_completion=True)
                if z3.is_bv_value(val):
                    iv = val.as_long() & ((1 << (8 * mw)) - 1)
                    ov_writes.append([maddr, mw, iv])
                    if mw == 8 and iv != 0:
                        mem64_nonzero.append(maddr)
            ov_tramp = {}
            for slot_idx, bv in sym_mocks.items():
                val = model.evaluate(bv, model_completion=True)
                if z3.is_bv_value(val):
                    ov_tramp[str(slot_idx)] = val.as_long() & ((1 << 64) - 1)

            if ov_args or ov_writes or ov_tramp:
                results.append((("z12", src_pc, want_dst), (parent_case, ov_writes or None, ov_tramp or None, ov_args or None, None)))

            # Pointer-valued companion probes (including 2-slot [begin, end) iterator pairs!)
            if len(mem64_nonzero) == 1 and fresh_arena_ptr:
                ptr_writes = [
                    [maddr, mw, fresh_arena_ptr if (mw == 8 and iv != 0) else iv]
                    for maddr, mw, iv in ov_writes
                ]
                results.append((("z12p", src_pc, want_dst), (parent_case, ptr_writes, ov_tramp or None, ov_args or None, None)))
            elif len(sym_mems) >= 2 and fresh_arena_ptr:
                # Two 8-byte fields compared (`[begin, end)` iterator pair!): probe begin + 8 / begin + 16 / equal!
                m8s = sorted(maddr for (maddr, mw) in sym_mems if mw == 8)
                if len(m8s) == 2:
                    a0, a1 = m8s
                    for stride in (0, 8, 16, 24):
                        results.append((
                            ("z12rng", src_pc, want_dst, stride),
                            (parent_case, [[a0, 8, fresh_arena_ptr], [a1, 8, fresh_arena_ptr + stride]], ov_tramp or None, ov_args or None, None),
                        ))
                        if fresh_arena_ptr2 and stride == 8:
                            # Also seed a 2-hop pointer inside [fresh_arena_ptr] pointing to fresh_arena_ptr2!
                            results.append((
                                ("z12hop", src_pc, want_dst),
                                (parent_case, [[a0, 8, fresh_arena_ptr], [a1, 8, fresh_arena_ptr + 8], [fresh_arena_ptr, 8, fresh_arena_ptr2]], ov_tramp or None, ov_args or None, None),
                            ))

            if sym_mocks and fresh_arena_ptr:
                for slot_idx in sym_mocks:
                    sk = str(slot_idx)
                    if ov_tramp.get(sk, 0) != 0:
                        ptr_tramp = dict(ov_tramp, **{sk: fresh_arena_ptr})
                        results.append((("z12m", src_pc, want_dst, slot_idx), (parent_case, ov_writes or None, ptr_tramp, ov_args or None, None)))
    return results


def discover12(ref: Guest12, spec, required, edges, cmov_wanted, root_ops):
    """Gen-12 discovery: gen-9 + NULL-deref auto-repair + indirect/stack/range Z3 + tramp parity."""
    selected, slots, rel_fields = g9.discover9(ref, spec, required, edges, cmov_wanted)

    # Step 0: If discover9 got 0 cases (or < 4 cases), run multi-hop NULL-deref & u64-ptr recovery!
    if len(selected) < 4:
        repaired = _seed_repair_null_derefs(ref, spec, slots)
        for rc in repaired:
            selected.append(rc)

    if not selected:
        return selected, slots, rel_fields

    seen = set()
    taken = set()
    cmov_seen = set()
    tramp_hits = set()
    selected_traces = []
    for case in selected:
        try:
            out, _ = ref.play(case, poison=31, observe=False)
        except (UcError, ValueError):
            selected_traces.append([])
            continue
        tr = list(ref.trace_log)
        selected_traces.append(tr)
        seen.update(tr)
        taken.update(set(zip(tr, tr[1:])) & edges)
        cmov_seen.update(ref.cmov_hits & cmov_wanted)
        for ev in out[1]:
            if ev[1] == "indirect":
                tramp_hits.add(ev[0])

    # Step A: Snapshot-backed Gen-12 Z3 (indirect calls, stack spills, [begin,end) ranges, 2-hop ptrs, SIMD)
    if z3 is not None and (edges - taken):
        op_by_pc = {o.address: o for o in root_ops}
        gp_types = [t for t in ref.sig["args"] if t not in FLOAT_BITS]
        slot_by_addr = {sl["addr"]: k for k, sl in enumerate(slots) if sl.get("kind", "indirect") == "indirect"}
        links = {}
        for c in selected:
            for w in c["writes"]:
                if w[1] == 8 and ARENA_BASE <= w[2] < ARENA_BASE + MAX_OBJECTS * OBJ_STRIDE:
                    links[w[0]] = w[2]

        spare_idx = min(MAX_OBJECTS - 2, max(12, len(ref.arena_pages) + 4))
        fresh_arena_ptr = ARENA_BASE + spare_idx * OBJ_STRIDE
        fresh_arena_ptr2 = ARENA_BASE + (spare_idx + 1) * OBJ_STRIDE
        try:
            ref.ensure_arena_page(fresh_arena_ptr & ~4095)
            ref.ensure_arena_page(fresh_arena_ptr2 & ~4095)
        except (ValueError, UcError):
            fresh_arena_ptr = 0
            fresh_arena_ptr2 = 0

        def _writable_addr(addr, width):
            page = addr & ~4095
            if ref.uses_tls and TLS_DATA_BASE <= addr <= TLS_DATA_BASE + TLS_DATA_SIZE - width:
                return True
            return page in ref.arena_pages or (page in ref.global_pages and ref.global_pages[page][1])

        def _try_play_with_null_repair(case):
            """Play a Z3 proposal; if it hits a post-branch NULL deref or unmapped ELF page, auto-repair up to 3 hops!"""
            nonlocal spare_idx
            for _hop in range(4):
                try:
                    out, _ = ref.play(case, poison=31, observe=True)
                    return out, list(ref.trace_log)
                except (UcError, ValueError):
                    fault = ref.last_fault
                    if not fault:
                        return None, None
                    _acc, faddr, _fsz, _fpc = fault
                    if faddr >= 0x10000 and ref.elf.find_segment(faddr, 1) is not None:
                        page = faddr & ~4095
                        if page not in ref.global_pages:
                            try:
                                ref.ensure_global_page(page)
                                continue
                            except (ValueError, UcError):
                                return None, None
                    if ARENA_BASE <= faddr < ARENA_BASE + MAX_OBJECTS * OBJ_STRIDE:
                        page = faddr & ~4095
                        if page not in ref.arena_pages:
                            try:
                                ref.ensure_arena_page(page)
                                continue
                            except (ValueError, UcError):
                                return None, None
                    if 0 <= faddr < 0x10000 and spare_idx < MAX_OBJECTS - 2:
                        patched = False
                        for laddr, lval in reversed(ref.recent_loads8):
                            if lval == 0 and laddr not in slot_by_addr and _writable_addr(laddr, 8):
                                spare_idx += 1
                                new_ptr = ARENA_BASE + spare_idx * OBJ_STRIDE
                                try:
                                    ref.ensure_arena_page(new_ptr & ~4095)
                                except (ValueError, UcError):
                                    return None, None
                                case["writes"] = [w for w in case["writes"] if w[0] != laddr]
                                case["writes"].append([laddr, 8, new_ptr])
                                # Preserve zero-diff `[end, cursor]` / `[begin, end]` pairs if adjacent 8B slot was also loaded as 0
                                zero_loads8 = {a for a, v in ref.recent_loads8 if v == 0}
                                for adj in (laddr - 8, laddr + 8):
                                    if adj in zero_loads8 and adj not in slot_by_addr and _writable_addr(adj, 8):
                                        if not any(w[0] == adj for w in case["writes"]):
                                            case["writes"].append([adj, 8, new_ptr])
                                patched = True
                                break
                        if patched:
                            continue
                    return None, None
            return None, None

        for _round in range(3):
            missing_edges = edges - taken
            if not missing_edges or len(selected) >= 128:
                break
            missing_pcs = {s for s, _ in missing_edges}
            proposals = []
            seen_keys = set()
            for parent, tr in zip(selected, selected_traces):
                if not (set(tr) & missing_pcs):
                    continue
                for key, item in _z3_solve_branch_flips12(
                    ref, op_by_pc, parent, tr, missing_edges, gp_types, links, slot_by_addr,
                    _writable_addr, fresh_arena_ptr, fresh_arena_ptr2,
                ):
                    if key not in seen_keys:
                        seen_keys.add(key)
                        proposals.append(item)
                if len(proposals) >= 24:
                    break
            if not proposals:
                break
            added_any = False
            for parent, ov_w, ov_t, ov_a, ov_f in proposals:
                writes = [list(w) for w in parent["writes"]]
                if ov_w:
                    ov_addrs = {w[0] for w in ov_w}
                    writes = [w for w in writes if w[0] not in ov_addrs]
                    writes.extend(ov_w)
                args = list(parent["args"])
                if ov_a:
                    for j, v in ov_a.items():
                        if 0 <= j < len(args):
                            args[j] = v
                floats = list(parent["floats"])
                if ov_f:
                    for j, v in ov_f.items():
                        if 0 <= j < len(floats):
                            floats[j] = v
                tramp_rets = {k: (list(v) if isinstance(v, list) else v) for k, v in parent["tramp_rets"].items()}
                if ov_t:
                    for k, v in ov_t.items():
                        tramp_rets[k] = v
                case = dict(
                    seed=parent["seed"],
                    zero_bg=parent["zero_bg"],
                    global_mode=parent["global_mode"],
                    args=args,
                    floats=floats,
                    writes=writes,
                    tramp_rets=tramp_rets,
                )
                try:
                    out, tr = _try_play_with_null_repair(case)
                    if out is None or tr is None:
                        continue
                    hits = set(zip(tr, tr[1:])) & edges
                    chits = ref.cmov_hits & cmov_wanted
                    if not ((hits - taken) or ((set(tr) & required) - seen) or (chits - cmov_seen)):
                        continue
                    out_c, _ = ref.play(case, poison=31, observe=False)
                    tr_c = list(ref.trace_log)
                    out2, _ = ref.play(case, poison=799, observe=False, invert_stack=True)
                    if out2 != out_c or ref.trace_log != tr_c:
                        continue
                    seen.update(tr_c)
                    taken.update(set(zip(tr_c, tr_c[1:])) & edges)
                    cmov_seen.update(ref.cmov_hits & cmov_wanted)
                    for ev in out_c[1]:
                        if ev[1] == "indirect":
                            tramp_hits.add(ev[0])
                    selected.append(case)
                    selected_traces.append(tr_c)
                    added_any = True
                except (UcError, ValueError):
                    continue
            if not added_any:
                break

    # Step B: If coverage is complete except for < 8 cases (e.g. recovered via NULL-deref seeder),
    # pad deterministically with varied seeds up to 8 cases!
    if 0 < len(selected) < 8:
        base_n = len(selected)
        for k in range(16):
            if len(selected) >= 8:
                break
            src = selected[k % base_n]
            cand = dict(
                seed=src["seed"] + 100 + k,
                zero_bg=(k % 2 == 0),
                global_mode=src["global_mode"],
                args=list(src["args"]),
                floats=list(src["floats"]),
                writes=[list(w) for w in src["writes"]],
                tramp_rets={tk: (list(tv) if isinstance(tv, list) else tv) for tk, tv in src["tramp_rets"].items()},
            )
            try:
                out1, _ = ref.play(cand, poison=31, observe=False)
                tr1 = list(ref.trace_log)
                out2, _ = ref.play(cand, poison=799, observe=False, invert_stack=True)
                if out1 == out2 and ref.trace_log == tr1:
                    selected.append(cand)
                    for ev in out1[1]:
                        if ev[1] == "indirect":
                            tramp_hits.add(ev[0])
            except (UcError, ValueError):
                continue

    # Step C: Trampoline parity flipping post-pass!
    g11._flip_missing_tramp_parities(ref, selected, slots, tramp_hits)

    return selected, slots, rel_fields


def execute(image, spec, lib=None):
    name = spec["function"]
    force_mock = tuple(spec["contract"].get("force_mock", ()))
    built = plan(image, name, spec["size"], force_mock=force_mock)
    require(
        built == {k: v for k, v in spec.items() if k not in ("cases", "coverage")},
        "Synthesis plan changed",
    )

    elf = elf_image.ElfImage.cached(image)
    _, _, _, root_ops = elf.inspect(name, spec["size"], limit=MAX_ROOT_SIZE)
    dead_pcs = set(spec["contract"].get("dead_pcs", []))
    dead_edges = {tuple(e) for e in spec["contract"].get("dead_edges", [])}
    required = {o.address for o in root_ops if o.mnemonic not in ("nop", "endbr64") and o.address not in dead_pcs}
    edges = set(map(tuple, spec["contract"]["edges"])) - dead_edges
    cmov_wanted = {(pc, bit) for pc in spec["contract"]["cmovs"] for bit in (0, 1)}

    ref = Guest12(image, built, None)
    if "cases" in spec:
        cov = spec["coverage"]
        gs._setup_guest_from_spec(ref, spec)
        cases = spec["cases"]
        slots_meta = cov["indirect_slots"]
        mocks_meta = cov.get("mock_slots", [])
        rel_fields = cov.get("discovered_fields", [])
    else:
        cases, slots, rel_fields = discover12(ref, built, required, edges, cmov_wanted, root_ops)
        slots_meta = [dict(id=k, widths=sl["widths"]) for k, sl in enumerate(slots) if sl.get("kind", "indirect") == "indirect"]
        mocks_meta = [
            dict(id=k, name=sl["name"], address=sl["addr"], widths=sl["widths"], is_import=sl.get("is_import", False))
            for k, sl in enumerate(slots)
            if sl.get("kind") == "mock"
        ]

    rust = None
    if lib:
        rust = Guest12(image, built, lib)
        for p in sorted(ref.arena_pages):
            rust.ensure_arena_page(p)
        for p in sorted(ref.global_pages):
            rust.ensure_global_page(p)
        for sl in slots_meta:
            rust.install_slot(sl["id"], sl["widths"])
        for mk in mocks_meta:
            rust.install_mock(mk["address"], mk["id"], mk["widths"], is_import=mk.get("is_import", False))

    seen = set()
    taken = set()
    cmov_seen = set()
    targets = set()
    tramp_hits = set()
    call_count = 0
    effect = False

    for i, case in enumerate(cases):
        out, observable = ref.play(case, poison=31, observe=False)
        snaps1 = list(ref.event_stack_snaps)
        trace = ref.trace_log
        out2, _ = ref.play(case, poison=799, observe=False, invert_stack=True)
        snaps2 = list(ref.event_stack_snaps)
        require(out2 == out and ref.trace_log == trace, "Unmodeled entry state")
        seen.update(trace)
        taken.update(set(zip(trace, trace[1:])) & edges)
        cmov_seen.update(ref.cmov_hits & cmov_wanted)
        effect |= observable
        for ev in out[1]:
            if ev[1] in ("call", "indirect", "mock", "intrinsic"):
                call_count += 1
                targets.add(ev[0])
                if ev[1] == "indirect":
                    tramp_hits.add(ev[0])
        if rust:
            actual, _ = rust.play(case, poison=987, observe=False)
            for a, b, label in zip(out, actual, ("return", "calls", "memory")):
                if a != b:
                    detail = gs._describe_mismatch(ref, built, case, label, a, b)
                    raise ValueError(f"Generated mismatch in {label}, case {i}: {detail}")
            gs._check_stack_snaps(snaps1, snaps2, rust.event_stack_snaps, f"Generated mismatch in calls, case {i}")

    want_tramps = {TRAMPOLINE_BASE + (2 * sl["id"] + p) * 0x1000 for sl in slots_meta for p in (0, 1)}
    visited_req = len(required & seen)
    total_req = len(required)
    covered_edges = len(taken) + len(cmov_seen)
    total_edges = len(edges) + len(cmov_wanted)

    full_ok = (
        len(cases) >= 8
        and required <= seen
        and taken == edges
        and cmov_seen == cmov_wanted
        and want_tramps <= tramp_hits
        and effect
    )
    partial_ok = (
        not full_ok
        and total_req > 0
        and want_tramps <= tramp_hits
        and effect
        and (
            (
                spec["size"] >= g9.PARTIAL_MIN_SIZE
                and len(cases) >= g9.PARTIAL_MIN_CASES
                and (visited_req / total_req) >= g9.PARTIAL_MIN_INSN_RATIO
                and (total_edges == 0 or (covered_edges / total_edges) >= g9.PARTIAL_MIN_EDGE_RATIO)
            )
            or (
                g10.MED_PARTIAL_MIN_SIZE <= spec["size"] < g9.PARTIAL_MIN_SIZE
                and len(cases) >= g10.MED_PARTIAL_MIN_CASES
                and (visited_req / total_req) >= g10.MED_PARTIAL_MIN_INSN_RATIO
                and (total_edges == 0 or (covered_edges / total_edges) >= g10.MED_PARTIAL_MIN_EDGE_RATIO)
            )
        )
    )
    require(full_ok or partial_ok, "Insufficient replay coverage")

    coverage = dict(
        cases=len(cases),
        instructions=total_req,
        visited=visited_req,
        branches=covered_edges,
        edges=total_edges,
        calls=call_count,
        targets=sorted(targets),
        arena_pages=sorted(ref.arena_pages),
        global_pages=sorted(ref.global_pages),
        indirect_slots=slots_meta,
        mock_slots=mocks_meta,
        discovered_fields=rel_fields,
    )
    if partial_ok:
        coverage["partial"] = True
    built.update(cases=cases, coverage=coverage)
    if "cases" in spec:
        require(built == spec, "Coverage changed")
    return built


def stress(image, spec, lib, count=96):
    require("cases" in spec and "coverage" in spec, "Stress replay requires a materialized generation-12 fixture")
    ref = Guest12(image, spec, None)
    rust = Guest12(image, spec, lib)
    gs._setup_guest_from_spec(ref, spec)
    gs._setup_guest_from_spec(rust, spec)

    base_cases = spec["cases"]
    gp_types = [t for t in ref.sig["args"] if t not in FLOAT_BITS]
    fl_types = [t for t in ref.sig["args"] if t in FLOAT_BITS]
    rng = random.Random(0xC0DEC0DE ^ int(spec["address"]))
    tested = 0

    for i in range(count):
        src = base_cases[i % len(base_cases)]
        args = list(src["args"])
        for j, t in enumerate(gp_types):
            if t != "ptr" and rng.random() < 0.7:
                if ARENA_BASE <= args[j] < ARENA_BASE + MAX_OBJECTS * OBJ_STRIDE:
                    continue  # Preserve arena pointer passed via u64 slot
                if rng.random() < 0.3:
                    args[j] = (args[j] + rng.choice([-2, -1, 0, 1, 2, 4])) & ((1 << INT_BITS[t]) - 1)
                else:
                    args[j] = rng.getrandbits(INT_BITS[t])
        floats = list(src["floats"])
        for j, t in enumerate(fl_types):
            if rng.random() < 0.7:
                floats[j] = gs._float_bits(t, i + 100, j + rng.randrange(16))
        writes = []
        for w in src["writes"]:
            addr, width, val = w[0], w[1], w[2]
            if width == 8 and (ARENA_BASE <= val < ARENA_BASE + MAX_OBJECTS * OBJ_STRIDE or TRAMPOLINE_BASE <= val < TRAMPOLINE_BASE + 0x100000):
                writes.append([addr, width, val])
            elif rng.random() < 0.4:
                writes.append([addr, width, rng.getrandbits(8 * width)])
            else:
                writes.append([addr, width, val])
        tramp_rets = {}
        for k, v in src["tramp_rets"].items():
            if isinstance(v, list):
                tramp_rets[k] = list(v)
            elif ARENA_BASE <= v < ARENA_BASE + MAX_OBJECTS * OBJ_STRIDE:
                tramp_rets[k] = v
            elif rng.random() < 0.4:
                tramp_rets[k] = rng.choice([0, 1, rng.getrandbits(32)])
            else:
                tramp_rets[k] = v
        case = dict(
            seed=90000 + i,
            zero_bg=False,
            global_mode=src["global_mode"],
            args=args,
            floats=floats,
            writes=writes,
            tramp_rets=tramp_rets,
        )
        try:
            out, _ = ref.play(case, poison=31, observe=False)
            snaps1 = list(ref.event_stack_snaps)
            trace = ref.trace_log
            out2, _ = ref.play(case, poison=799, observe=False, invert_stack=True)
            snaps2 = list(ref.event_stack_snaps)
            if out2 != out or ref.trace_log != trace:
                continue
        except (UcError, ValueError):
            continue
        actual, _ = rust.play(case, poison=987, observe=False)
        for a, b, label in zip(out, actual, ("return", "calls", "memory")):
            if a != b:
                detail = gs._describe_mismatch(ref, spec, case, label, a, b)
                raise ValueError(f"Stress mismatch in {label}, fuzz case {i}: {detail}")
        gs._check_stack_snaps(snaps1, snaps2, rust.event_stack_snaps, f"Stress mismatch in calls, case {i}")
        tested += 1

    return dict(tested=tested, requested=count)


def mixed_replay(image, spec, replacements):
    require("cases" in spec and "coverage" in spec, "Mixed replay requires a materialized generation-12 fixture")
    require(replacements, "No Rust replacements selected")
    for rname in replacements:
        require(rname in spec["routines"], f"Unknown routine in spec: {rname}")

    ref = Guest12(image, spec, None)
    mix = Guest12(image, spec, None, replacements=replacements)
    gs._setup_guest_from_spec(ref, spec)
    gs._setup_guest_from_spec(mix, spec)

    for i, case in enumerate(spec["cases"]):
        out, _ = ref.play(case, poison=31, observe=False)
        snaps1 = list(ref.event_stack_snaps)
        out2, _ = ref.play(case, poison=799, observe=False, invert_stack=True)
        snaps2 = list(ref.event_stack_snaps)
        require(out2 == out, "Unmodeled entry state")
        actual, _ = mix.play(case, poison=987, observe=False)
        for a, b, label in zip(out, actual, ("return", "calls", "memory")):
            if a != b:
                detail = gs._describe_mismatch(ref, spec, case, label, a, b)
                raise ValueError(f"Mixed replay mismatch in {label}, case {i}: {detail}")
        gs._check_stack_snaps(snaps1, snaps2, mix.event_stack_snaps, f"Mixed replay mismatch in calls, case {i}")

    entries = {
        rname: dict(
            implementation="rust" if rname in replacements else "retail",
            count=mix.entry_counts.get(rname, 0),
        )
        for rname in sorted(spec["routines"])
    }
    for rname in replacements:
        require(entries[rname]["count"] > 0, f"Replaced routine {rname} was never entered during mixed replay")
    return dict(
        function=spec["function"],
        kind="generated",
        generation=12,
        cases=len(spec["cases"]),
        replaced=sorted(replacements),
        entries=entries,
        calls=spec["coverage"]["calls"],
    )


def synthesize(image, name, size=None):
    spec = plan(image, name, size)
    callees = tuple(sorted(k for k in spec["routines"] if k != name))
    if callees and ((spec.get("size") or 0) > 512 or len(callees) >= 4):
        spec = plan(image, name, size, force_mock=callees)
        return execute(image, spec)
    try:
        return execute(image, spec)
    except ValueError as exc:
        if (
            str(exc) in ("Insufficient replay coverage", "Unmodeled entry state")
            and callees
            and not spec["contract"].get("force_mock")
        ):
            spec2 = plan(image, name, size, force_mock=callees)
            return execute(image, spec2)
        raise


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "--stress":
        count = int(sys.argv[2])
        spec = json.loads(Path(sys.argv[3]).read_text())
        report = stress(Path(sys.argv[4]).read_bytes(), spec, sys.argv[5], count=count)
        print(json.dumps(report))
    else:
        spec = json.loads(Path(sys.argv[1]).read_text())
        result = execute(Path(sys.argv[2]).read_bytes(), spec, *sys.argv[3:])
        if "cases" in spec:
            print(f"{len(result['cases'])} generated replays passed, {result['coverage']['calls']} traced calls")
        else:
            print(json.dumps(result))
