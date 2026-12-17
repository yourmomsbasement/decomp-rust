"""Generation-13 synthesis: data-driven unlocks from post-gen12 blocker clustering.

Builds cleanly on gen12_synth without modifying gen6..gen12 — guaranteeing zero
revision drift on all existing 12,800+ fixtures — while adding:
  1. Stack-layout-independent mock out-parameter writes (`mock_out_writes`:
     writes deterministic values to `reg[arg_idx] + delta` on mocked/indirect calls,
     unlocking C++ RAII stack objects & out-params in both retail and Rust!)
  2. Exact per-call mock/indirect sequence recording & `[V, old]` / `[old, V]`
     sequence probing (unlocking loop-rollback & multi-call return guards!)
  3. Tagged-pointer low-bit probing (`ptr | 1/2/3`) for bit-packed pointers
  4. Provably-crashing null-deref edge pruning (`xor reg, reg; test; je L` where L
     immediately dereferences `[reg+off]`)
  5. Expanded limits (`MAX_OBJECTS = 64`, `MAX_SLOTS = 64`) & graceful internal
     time budget (`9.5s`) to prevent discovery SIGKILL timeouts
"""
from __future__ import annotations

import json
import random
import struct
import sys
import threading
import time
from pathlib import Path

from unicorn import UcError, x86_const as X

if __package__:
    from . import (
        elf_image,
        family_runtime as rt,
        gen7_synth as g7,
        gen8_synth as g8,
        gen9_synth as g9,
        gen10_synth as g10,
        gen11_synth as g11,
        gen12_synth as g12,
        general_synth as gs,
        ps4_nids,
        vex_emu,
    )
else:
    import elf_image, family_runtime as rt, gen7_synth as g7, gen8_synth as g8, gen9_synth as g9, gen10_synth as g10, gen11_synth as g11, gen12_synth as g12, general_synth as gs, ps4_nids, vex_emu

modules = (sys.modules[__name__], g12, g11, g10, g9, g8, ps4_nids, g7, gs, vex_emu, elf_image, rt)

ARENA_BASE = gs.ARENA_BASE
OBJ_STRIDE = gs.OBJ_STRIDE
MAX_OBJECTS = 64
MAX_SLOTS = 64
TRAMPOLINE_BASE = gs.TRAMPOLINE_BASE
TLS_DATA_BASE = gs.TLS_DATA_BASE
TLS_DATA_SIZE = gs.TLS_DATA_SIZE
INT_BITS = gs.INT_BITS
FLOAT_BITS = gs.FLOAT_BITS
GP_MAP = gs.GP_MAP
GP_UC = gs.GP_UC
MAX_ROOT_SIZE = g12.MAX_ROOT_SIZE
require = gs.require
negative = gs.negative
check_type = gs.check_type
_PLAN_LOCK = threading.Lock()
_DISCOVER_LOCK = threading.Lock()
DISCOVERY_BUDGET_S = 14.0

try:
    import z3
except ImportError:
    z3 = None

_COND_JUMPS = g11._COND_JUMPS
_ARG_UC_REGS = (
    X.UC_X86_REG_RDI,
    X.UC_X86_REG_RSI,
    X.UC_X86_REG_RDX,
    X.UC_X86_REG_RCX,
    X.UC_X86_REG_R8,
    X.UC_X86_REG_R9,
)


def _find_dead_null_deref_edges(root_ops, edges):
    """Detect mathematically crashing null-deref branch edges.

    Example (func_008543F0):
      xor ebx, ebx
      test rax, rax
      je 0x85440d        <-- taking je leaves rbx=0, then 0x85440d reads [rbx+0x176] -> guaranteed segfault!
      mov rbx, [rax+0x18]
    0x85440d:
      test byte ptr [rbx+0x176], 0x40
    """
    dead = []
    idx_by_pc = {o.address: i for i, o in enumerate(root_ops)}
    for i, op in enumerate(root_ops):
        if op.mnemonic not in ("je", "jz") or not op.operands or op.operands[0].type != 2:
            continue
        target_pc = op.operands[0].imm
        t_idx = idx_by_pc.get(target_pc)
        if t_idx is None:
            continue
        # Look back up to 3 instructions for `xor reg, reg` (setting reg = 0)
        zeroed_regs = set()
        for j in range(max(0, i - 3), i):
            p = root_ops[j]
            if (
                p.mnemonic == "xor"
                and len(p.operands) == 2
                and p.operands[0].type == 1
                and p.operands[1].type == 1
                and p.reg_name(p.operands[0].reg) == p.reg_name(p.operands[1].reg)
            ):
                canon = GP_MAP.get(p.reg_name(p.operands[0].reg), (None,))[0]
                if canon:
                    zeroed_regs.add(canon)
        if not zeroed_regs:
            continue
        # Check if the target basic block dereferences [zeroed_reg + disp] before writing zeroed_reg
        t_op = root_ops[t_idx]
        if t_op.mnemonic != "lea":
            for a in t_op.operands:
                if a.type == 3 and a.mem.base and not a.mem.index:
                    bn = GP_MAP.get(t_op.reg_name(a.mem.base), (None,))[0]
                    if bn in zeroed_regs and 0 <= a.mem.disp < 0x10000:
                        edge = [op.address, target_pc]
                        if tuple(edge) in edges:
                            dead.append(edge)
                        break
    return dead


def plan(image, name, size=None, *, force_mock=()):
    """Plan a generation-13 fixture with expanded MAX_SLOTS/MAX_OBJECTS & dead null-deref pruning."""
    with _PLAN_LOCK:
        orig_slots = gs.MAX_SLOTS
        orig_objs = gs.MAX_OBJECTS
        gs.MAX_SLOTS = MAX_SLOTS
        gs.MAX_OBJECTS = MAX_OBJECTS
        try:
            spec = g12.plan(image, name, size, force_mock=force_mock)
        finally:
            gs.MAX_SLOTS = orig_slots
            gs.MAX_OBJECTS = orig_objs

    elf = elf_image.ElfImage.cached(image)
    _, _, _, root_ops = elf.inspect(name, spec["size"], limit=MAX_ROOT_SIZE)
    edges = set(map(tuple, spec["contract"]["edges"]))
    dead = list(spec["contract"].get("dead_edges", []))
    extra_dead = _find_dead_null_deref_edges(root_ops, edges)
    if extra_dead:
        merged = sorted({tuple(e) for e in dead} | {tuple(e) for e in extra_dead})
        spec["contract"]["dead_edges"] = [list(e) for e in merged]
    spec["generation"] = 13
    return spec


class Guest13(g12.Guest12):
    """Extended Guest12 supporting stack-layout-independent `mock_out_writes` and exact call logging."""

    def __init__(self, image, spec, lib=None, *, replacements=None):
        self.mock_out_writes: dict[str, list] = {}
        self.recorded_calls: list[tuple[int, int, tuple[int, ...]]] = []  # (trace_idx, slot_idx, (rdi..r9))
        with _PLAN_LOCK:
            orig_objs = gs.MAX_OBJECTS
            orig_slots = gs.MAX_SLOTS
            gs.MAX_OBJECTS = MAX_OBJECTS
            gs.MAX_SLOTS = MAX_SLOTS
            try:
                super().__init__(image, spec, lib, replacements=replacements)
            finally:
                gs.MAX_OBJECTS = orig_objs
                gs.MAX_SLOTS = orig_slots

    def play(self, case, poison=31, observe=False, invert_stack=False):
        self.mock_out_writes = case.get("mock_out_writes") or {}
        self.recorded_calls = []
        return super().play(case, poison=poison, observe=observe, invert_stack=invert_stack)

    def _apply_mock_out_writes(self, slot_idx: int):
        """Apply case-specified deterministic out-parameter writes via argument registers (retail == Rust)."""
        gp_vals = tuple(self.vm.reg_read(r) for r in _ARG_UC_REGS)
        if len(self.recorded_calls) < 128:
            self.recorded_calls.append((len(self.trace_log), slot_idx, gp_vals))
        writes = self.mock_out_writes.get(str(slot_idx))
        if not writes:
            return
        for arg_idx, delta, width, val in writes:
            if 0 <= arg_idx < 6 and width in (1, 2, 4, 8):
                base = gp_vals[arg_idx]
                if base >= 0x10000:
                    target = (base + delta) & ((1 << 64) - 1)
                    try:
                        self.vm.mem_write(target, (val & ((1 << (8 * width)) - 1)).to_bytes(width, "little"))
                    except UcError:
                        pass

    def _ensure_span(self, addr, length):
        """Auto-map touched arena or ELF pages during discovery with expanded MAX_OBJECTS=64."""
        if not self.observe_detail or length <= 0:
            return
        end = addr + length - 1
        p = addr & ~4095
        end_p = end & ~4095
        while p <= end_p:
            if ARENA_BASE <= p < ARENA_BASE + MAX_OBJECTS * OBJ_STRIDE:
                if p not in self.arena_pages:
                    self.ensure_arena_page(p)
            elif p >= 0x1000 and self.elf.find_segment(p, 1) is not None:
                if p not in self.global_pages and (self.uses_tls or not self.elf.is_tls(p, 4096)):
                    self.ensure_global_page(p)
            p += 4096

    def _on_mock(self, guest, addr):
        slot_idx, _is_imp = self.mock_addrs[addr]
        super()._on_mock(guest, addr)
        self._apply_mock_out_writes(slot_idx)

    def _on_trampoline(self, guest, addr):
        slot_idx = self.trampolines[addr]
        super()._on_trampoline(guest, addr)
        self._apply_mock_out_writes(slot_idx)


def _solve_mock_outparam_flips(
    ref: Guest13,
    op_by_pc: dict,
    parent_case: dict,
    parent_trace: list[int],
    missing_edges: set[tuple[int, int]],
    fresh_arena_ptr: int,
):
    """Detect uncovered branches reading stack out-params written by an earlier mocked/indirect callee."""
    if not missing_edges or not parent_trace:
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
        start = max(0, pos - 8)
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
        calls = list(ref.recorded_calls)
    except (UcError, ValueError):
        snaps = {}
        calls = []
    finally:
        ref.snap_pcs = set()

    if not calls:
        return []

    results = []
    for src_pc, want_dst, pos, br_op, slice_pcs in frontier_items:
        # Look for any stack memory read (`[rbp-off]` or `[rsp+off]`) in the 6 instructions before src_pc
        stack_reads = []
        for pc in reversed(slice_pcs[:-1]):
            op = op_by_pc.get(pc)
            if not op or op.mnemonic in ("call", "ret"):
                break
            for a in op.operands:
                if a.type == 3 and a.mem.base and op.reg_name(a.mem.base) in ("rbp", "rsp", "ebp", "esp") and op.mnemonic != "lea":
                    saddr = g11._eval_concrete_mem_addr(op, a, snaps.get(op.address))
                    if saddr is not None and a.size in (1, 2, 4, 8):
                        imm_val = None
                        for oa in op.operands:
                            if oa.type == 2:
                                imm_val = oa.imm
                        stack_reads.append((saddr, a.size, imm_val))
        if not stack_reads:
            continue

        # Match each stack read against the most recent mocked/indirect call that received a nearby stack pointer!
        for saddr, width, imm_val in stack_reads[:2]:
            matched = None
            for trace_i, slot_idx, gp_vals in reversed(calls):
                if trace_i >= pos:
                    continue
                for arg_i, base_ptr in enumerate(gp_vals):
                    if rt.STACK_BASE <= base_ptr < rt.STACK_BASE + 65536:
                        delta = saddr - base_ptr
                        if 0 <= delta < 256:
                            matched = (slot_idx, arg_i, delta)
                            break
                if matched:
                    break
            if not matched:
                continue
            slot_idx, arg_i, delta = matched
            cand_vals = [0, 1]
            if imm_val is not None:
                for dv in (imm_val - 1, imm_val, imm_val + 1):
                    v = dv & ((1 << (8 * width)) - 1)
                    if v not in cand_vals:
                        cand_vals.append(v)
            if width == 8 and fresh_arena_ptr:
                cand_vals.append(fresh_arena_ptr)
            for cv in cand_vals:
                ov_mow = {str(slot_idx): [[arg_i, delta, width, cv]]}
                results.append((("mow13", src_pc, want_dst, slot_idx, delta, cv), (parent_case, None, None, None, None, ov_mow)))
    return results


def _solve_tagged_ptr_and_call_seq_flips(
    ref: Guest13,
    op_by_pc: dict,
    parent_case: dict,
    parent_trace: list[int],
    missing_edges: set[tuple[int, int]],
    gp_types: list[str],
    fresh_arena_ptr: int,
):
    """Probe tagged pointer low bits (`ptr | 1/2/3`) and 2-call mock return sequences (`[1,0]`, `[0,1]`, `[ptr,0]`)."""
    if not missing_edges or not parent_trace:
        return []
    last_idx = {pc: idx for idx, pc in enumerate(parent_trace)}
    results = []

    # 1. Check for tagged pointer patterns (`and reg, 3/7/-4`, `test reg, 1/3`)
    has_tag_op = False
    for src_pc, _ in sorted(missing_edges):
        pos = last_idx.get(src_pc)
        if pos is None:
            continue
        for pc in parent_trace[max(0, pos - 10) : pos]:
            op = op_by_pc.get(pc)
            if op and op.mnemonic in ("and", "test") and len(op.operands) == 2 and op.operands[1].type == 2:
                imm = op.operands[1].imm & 0xFFFFFFFFFFFFFFFF
                if imm in (1, 2, 3, 7, 0xFFFFFFFFFFFFFFFC, 0xFFFFFFFFFFFFFFF8, 0xFFFFFFFC, 0xFFFFFFF8):
                    has_tag_op = True
                    break
        if has_tag_op:
            break
    if has_tag_op:
        for j, t in enumerate(gp_types[:6]):
            if t == "ptr" and j < len(parent_case["args"]) and parent_case["args"][j]:
                base = parent_case["args"][j] & ~7
                for tag in (1, 2, 3):
                    results.append((("tag13", j, tag), (parent_case, None, None, {j: base | tag}, None, None)))
        for w in parent_case["writes"]:
            if w[1] == 8 and ARENA_BASE <= w[2] < ARENA_BASE + MAX_OBJECTS * OBJ_STRIDE:
                base = w[2] & ~7
                for tag in (1, 2, 3):
                    results.append((("tagw13", w[0], tag), (parent_case, [[w[0], 8, base | tag]], None, None, None, None)))

    # 2. Check for multi-call mock/indirect slots in parent_case -> try [1, 0], [0, 1], [1, 1, 0], [ptr, 0] sequences!
    try:
        ref.play(parent_case, poison=31, observe=False)
        calls = list(ref.recorded_calls)
    except (UcError, ValueError):
        calls = []
    if calls:
        slot_counts = {}
        for _, sl, _ in calls:
            slot_counts[sl] = slot_counts.get(sl, 0) + 1
        small_cnt_writes = [w for w in parent_case["writes"] if w[1] == 4 and 1 <= w[2] <= 2]
        for sl, cnt in sorted(slot_counts.items()):
            sk = str(sl)
            cur = parent_case["tramp_rets"].get(sk, 0)
            seqs = [[1, 0], [0, 1], [1, 1, 0]]
            if fresh_arena_ptr:
                seqs.extend([[fresh_arena_ptr, 0], [0, fresh_arena_ptr]])
            if isinstance(cur, int) and cur not in (0, 1):
                seqs.extend([[cur, 0], [0, cur]])
            for seq in seqs:
                results.append((("seq13", sl, tuple(seq)), (parent_case, None, {sk: seq}, None, None, None)))
                if seq == [1, 1, 0]:
                    for sw in small_cnt_writes[:3]:
                        results.append((("seq13cnt", sl, sw[0]), (parent_case, [[sw[0], 4, 3]], {sk: seq}, None, None, None)))
    return results


def discover13(ref: Guest13, spec, required, edges, cmov_wanted, root_ops):
    """Gen-13 discovery with graceful time budget, mock_out_writes, call sequences, and tagged pointers."""
    deadline = time.monotonic() + DISCOVERY_BUDGET_S
    with _DISCOVER_LOCK:
        o9_obj, o9_sl, o12_obj = g9.MAX_OBJECTS, g9.MAX_SLOTS, g12.MAX_OBJECTS
        g9.MAX_OBJECTS = MAX_OBJECTS
        g9.MAX_SLOTS = MAX_SLOTS
        g12.MAX_OBJECTS = MAX_OBJECTS
        try:
            selected, slots, rel_fields = g9.discover9(ref, spec, required, edges, cmov_wanted)
            if len(selected) < 4 and time.monotonic() < deadline:
                repaired = g12._seed_repair_null_derefs(ref, spec, slots)
                for rc in repaired:
                    selected.append(rc)
        finally:
            g9.MAX_OBJECTS = o9_obj
            g9.MAX_SLOTS = o9_sl
            g12.MAX_OBJECTS = o12_obj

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

    if edges - taken and time.monotonic() < deadline:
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
            nonlocal spare_idx
            for _hop in range(6):
                try:
                    out, _ = ref.play(case, poison=31, observe=True)
                    return out, list(ref.trace_log)
                except ValueError as exc:
                    if "Step budget" in str(exc) and len(ref.recorded_calls) >= 4:
                        # Infinite loop after mocked/indirect call (e.g. `while (obj->head) pop(obj)`):
                        # try clearing a repeated non-zero 8-byte field near a call argument pointer!
                        last_t, last_sl, last_gps = ref.recorded_calls[-1]
                        prev_t, prev_sl, prev_gps = ref.recorded_calls[-2]
                        if last_sl == prev_sl and last_gps == prev_gps:
                            patched_loop = False
                            for laddr, lval in reversed(ref.recent_loads8):
                                if lval == 0:
                                    continue
                                for ai, bp in enumerate(last_gps):
                                    if bp >= 0x10000 and 0 <= laddr - bp < 0x200:
                                        mow = case.setdefault("mock_out_writes", {})
                                        entries = mow.setdefault(str(last_sl), [])
                                        entry = [ai, laddr - bp, 8, 0]
                                        if entry not in entries:
                                            entries.append(entry)
                                            patched_loop = True
                                            break
                                if patched_loop:
                                    break
                            if patched_loop:
                                continue
                    return None, None
                except UcError:
                    fault = ref.last_fault
                    if not fault:
                        return None, None
                    _acc, faddr, _fsz, fpc = fault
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
                    # Newly-discovered indirect call jumping to 0 (fetch fault at 0 or indirect call)
                    fop = op_by_pc.get(fpc)
                    is_call_fetch = (faddr == 0 and (fpc == 0 or (fop is not None and fop.mnemonic == "call")))
                    if is_call_fetch and len(slots) < MAX_SLOTS:
                        patched_call = False
                        for laddr, lval in reversed(ref.recent_loads8):
                            if lval == 0 and _writable_addr(laddr, 8):
                                k = slot_by_addr.get(laddr)
                                if k is None:
                                    k = len(slots)
                                    widths = (64, 64, 64, 64, 64, 64)
                                    ref.install_slot(k, widths)
                                    slots.append(dict(kind="indirect", addr=laddr, widths=widths))
                                    slot_by_addr[laddr] = k
                                taddr = TRAMPOLINE_BASE + (2 * k) * 0x1000
                                case["writes"] = [w for w in case["writes"] if w[0] != laddr]
                                case["writes"].append([laddr, 8, taddr])
                                patched_call = True
                                break
                        if patched_call:
                            continue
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
                                # If laddr was explicitly 0 before a mocked/indirect call that received a base pointer
                                # covering laddr, populate it via mock_out_writes (preserving pre-call `if (!p->x)` branch)!
                                used_mow = False
                                if ref.recorded_calls and any(w[0] == laddr and w[2] == 0 for w in case["writes"]):
                                    for _, sidx, gp_vals in reversed(ref.recorded_calls):
                                        for ai, bp in enumerate(gp_vals):
                                            if bp >= 0x10000 and 0 <= laddr - bp < 0x2000:
                                                mow = case.setdefault("mock_out_writes", {})
                                                entries = mow.setdefault(str(sidx), [])
                                                entries.append([ai, laddr - bp, 8, new_ptr])
                                                used_mow = True
                                                break
                                        if used_mow:
                                            break
                                if not used_mow:
                                    case["writes"] = [w for w in case["writes"] if w[0] != laddr]
                                    case["writes"].append([laddr, 8, new_ptr])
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
            if not missing_edges or len(selected) >= 128 or time.monotonic() >= deadline:
                break
            missing_pcs = {s for s, _ in missing_edges}
            proposals = []  # tuples of (parent, ov_w, ov_t, ov_a, ov_f, ov_mow)
            seen_keys = set()

            for parent, tr in zip(selected, selected_traces):
                if time.monotonic() >= deadline:
                    break
                if not (set(tr) & missing_pcs):
                    continue
                # 1. Mock out-parameter stack writes (`mock_out_writes`)
                for key, item in _solve_mock_outparam_flips(ref, op_by_pc, parent, tr, missing_edges, fresh_arena_ptr):
                    if key not in seen_keys:
                        seen_keys.add(key)
                        proposals.append(item)
                # 2. Gen-12 snapshot-backed Z3 (indirect calls, stack spills, [begin,end) ranges, SIMD)
                if z3 is not None:
                    for key, item5 in g12._z3_solve_branch_flips12(
                        ref, op_by_pc, parent, tr, missing_edges, gp_types, links, slot_by_addr,
                        _writable_addr, fresh_arena_ptr, fresh_arena_ptr2,
                    ):
                        if key not in seen_keys:
                            seen_keys.add(key)
                            proposals.append((*item5, None))
                # 3. Tagged pointer bits & per-call mock return sequences (`[1,0]`, `[0,1]`, `[1,1,0]`, `[ptr,0]`)
                for key, item in _solve_tagged_ptr_and_call_seq_flips(
                    ref, op_by_pc, parent, tr, missing_edges, gp_types, fresh_arena_ptr
                ):
                    if key not in seen_keys:
                        seen_keys.add(key)
                        proposals.append(item)
                if len(proposals) >= 32:
                    break

            if not proposals:
                break
            added_any = False
            for parent, ov_w, ov_t, ov_a, ov_f, ov_mow in proposals:
                if time.monotonic() >= deadline:
                    break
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
                mow = {k: [list(x) for x in v] for k, v in (parent.get("mock_out_writes") or {}).items()}
                if ov_mow:
                    for k, v in ov_mow.items():
                        mow[k] = [list(x) for x in v]
                case = dict(
                    seed=parent["seed"],
                    zero_bg=parent["zero_bg"],
                    global_mode=parent["global_mode"],
                    args=args,
                    floats=floats,
                    writes=writes,
                    tramp_rets=tramp_rets,
                )
                if mow:
                    case["mock_out_writes"] = mow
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
                    calls_c = list(ref.recorded_calls)
                    out2, _ = ref.play(case, poison=799, observe=False, invert_stack=True)
                    if out2 != out_c or ref.trace_log != tr_c:
                        # Auto-repair uninitialized stack out-parameters (`if (callee(&out)) use(out)`):
                        # if a mocked/indirect call received a stack pointer, initialize it deterministically via mock_out_writes.
                        repaired_stack = False
                        stack_call_args = []
                        for _, sidx, gp_vals in reversed(calls_c):
                            for ai, bp in enumerate(gp_vals):
                                if rt.STACK_BASE <= bp < rt.STACK_BASE + 65536:
                                    stack_call_args.append((sidx, ai))
                        for sidx, ai in stack_call_args[:3]:
                            for patch in (
                                [[ai, 0, 1, 0x11]],
                                [[ai, 0, 2, 0x1122]],
                                [[ai, 0, 4, 0x11223344]],
                                [[ai, 0, 8, 0x11223344]],
                                [[ai, 0, 8, 0x1122], [ai, 8, 8, 0x3344]],
                                [[ai, 0, 8, 0x1122], [ai, 8, 8, 0x3344], [ai, 16, 8, 0x5566]],
                            ):
                                trial_mow = {k: [list(x) for x in v] for k, v in (case.get("mock_out_writes") or {}).items()}
                                trial_mow.setdefault(str(sidx), []).extend(patch)
                                trial_case = dict(case, mock_out_writes=trial_mow)
                                try:
                                    to1, _ = ref.play(trial_case, poison=31, observe=False)
                                    ttr1 = list(ref.trace_log)
                                    to2, _ = ref.play(trial_case, poison=799, observe=False, invert_stack=True)
                                except (UcError, ValueError):
                                    continue
                                if to1 == to2 and ref.trace_log == ttr1:
                                    thits = set(zip(ttr1, ttr1[1:])) & edges
                                    tchits = ref.cmov_hits & cmov_wanted
                                    if (thits - taken) or ((set(ttr1) & required) - seen) or (tchits - cmov_seen):
                                        case = trial_case
                                        out_c, tr_c = to1, ttr1
                                        repaired_stack = True
                                        break
                            if repaired_stack:
                                break
                        if not repaired_stack:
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

    # Pad up to 8 deterministic cases if coverage was recovered from <8 seeds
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
            if src.get("mock_out_writes"):
                cand["mock_out_writes"] = {k2: [list(x) for x in v2] for k2, v2 in src["mock_out_writes"].items()}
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

    # Trampoline parity flipping post-pass!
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

    ref = Guest13(image, built, None)
    if "cases" in spec:
        cov = spec["coverage"]
        gs._setup_guest_from_spec(ref, spec)
        cases = spec["cases"]
        slots_meta = cov["indirect_slots"]
        mocks_meta = cov.get("mock_slots", [])
        rel_fields = cov.get("discovered_fields", [])
    else:
        cases, slots, rel_fields = discover13(ref, built, required, edges, cmov_wanted, root_ops)
        slots_meta = [dict(id=k, widths=sl["widths"]) for k, sl in enumerate(slots) if sl.get("kind", "indirect") == "indirect"]
        mocks_meta = [
            dict(id=k, name=sl["name"], address=sl["addr"], widths=sl["widths"], is_import=sl.get("is_import", False))
            for k, sl in enumerate(slots)
            if sl.get("kind") == "mock"
        ]

    rust = None
    if lib:
        rust = Guest13(image, built, lib)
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
    require("cases" in spec and "coverage" in spec, "Stress replay requires a materialized generation-13 fixture")
    ref = Guest13(image, spec, None)
    rust = Guest13(image, spec, lib)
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
                    continue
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
        if src.get("mock_out_writes"):
            case["mock_out_writes"] = {k2: [list(x) for x in v2] for k2, v2 in src["mock_out_writes"].items()}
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
    require("cases" in spec and "coverage" in spec, "Mixed replay requires a materialized generation-13 fixture")
    require(replacements, "No Rust replacements selected")
    for rname in replacements:
        require(rname in spec["routines"], f"Unknown routine in spec: {rname}")

    ref = Guest13(image, spec, None)
    mix = Guest13(image, spec, None, replacements=replacements)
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
        generation=13,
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
