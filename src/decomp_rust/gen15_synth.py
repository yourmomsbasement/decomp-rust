"""Generation-15 universal x86-64 synthesis engine.

Builds strictly on gen14_synth (zero edits to gen6..gen14 or universal_*.py ->
guaranteed zero revision drift on all 13,350+ existing fixtures!) and adds:
  1. Sound Kildall forward must-dataflow dead-edge + unreachable-block pruning:
     - Post-deref non-null registers (`[reg + disp]` -> `test reg, reg; je` is dead)
     - Post-deref non-null pointer sums (`[r1 + r2 + disp]` -> `add r, r2; je` is dead)
     - Bounded non-negative 32-bit loop indices (`xor r, r; cmp r, movsxd(i32); jl` -> `test r, r; js` is dead)
     - BFS reachability sweep marking blocks unreachable after dead-edge pruning as `dead_pcs`
  2. `UC_HOOK_MEM_FETCH_UNMAPPED` hook in `Guest15` + `DemandPager15` so unmapped
     indirect call jumps (`faddr == 0` or bogus vtable pointers) reliably set `last_fault`
     and auto-install trampoline slots.
  3. Extended minimal-width stack `sret` out-parameter repair up to 96 bytes
     (`1, 2, 4, 8, 12, 16, 24, 32, 48, 64, 80, 96` bytes for Vec3/Vec4/Mat3x4/Mat4x4).
  4. Extended AVX / AVX2 / FMA3 VEX instruction emulation via `universal_vex.UniversalVexEmulator`.
"""
from __future__ import annotations

from collections import deque
import json
import random
import sys
import threading
import time
from pathlib import Path

from unicorn import UC_HOOK_MEM_FETCH_UNMAPPED, UcError, x86_const as X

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
        gen13_synth as g13,
        gen14_synth as g14,
        general_synth as gs,
        ps4_nids,
        universal_binary as ubin,
        universal_cfg as ucfg,
        universal_concolic as uconc,
        universal_fuzzer as ufuzz,
        universal_vex as uvex,
        vex_emu,
    )
else:
    import elf_image, family_runtime as rt, gen7_synth as g7, gen8_synth as g8, gen9_synth as g9, gen10_synth as g10, gen11_synth as g11, gen12_synth as g12, gen13_synth as g13, gen14_synth as g14, general_synth as gs, ps4_nids, universal_binary as ubin, universal_cfg as ucfg, universal_concolic as uconc, universal_fuzzer as ufuzz, universal_vex as uvex, vex_emu

modules = (
    sys.modules[__name__],
    uvex,
    g14,
    uconc,
    ufuzz,
    ucfg,
    ubin,
    g13,
    g12,
    g11,
    g10,
    g9,
    g8,
    ps4_nids,
    g7,
    gs,
    vex_emu,
    elf_image,
    rt,
)

ARENA_BASE = g14.ARENA_BASE
OBJ_STRIDE = g14.OBJ_STRIDE
EXT_ARENA_BASE = g14.EXT_ARENA_BASE
EXT_OBJ_STRIDE = g14.EXT_OBJ_STRIDE
MAX_OBJECTS = g14.MAX_OBJECTS
MAX_SLOTS = g14.MAX_SLOTS
MAX_ARENA_PAGES = g14.MAX_ARENA_PAGES
TRAMPOLINE_BASE = g14.TRAMPOLINE_BASE
TLS_DATA_BASE = g14.TLS_DATA_BASE
TLS_DATA_SIZE = g14.TLS_DATA_SIZE
INT_BITS = g14.INT_BITS
FLOAT_BITS = g14.FLOAT_BITS
GP_MAP = g14.GP_MAP
GP_UC = g14.GP_UC
MAX_ROOT_SIZE = g14.MAX_ROOT_SIZE
require = g14.require
negative = g14.negative
check_type = g14.check_type

_PLAN_LOCK = threading.Lock()
_DISCOVER_LOCK = threading.Lock()
DISCOVERY_BUDGET_S = 15.0

_CALLEE_SAVED = frozenset({"rbx", "rbp", "r12", "r13", "r14", "r15"})
_COND_JUMPS = ucfg._COND_JUMPS
_TRAP_MNEMONICS = ucfg._TRAP_MNEMONICS


# ---------------------------------------------------------------------------
# Sound Kildall Forward Must-Dataflow Dead-Edge & Unreachable-Block Pruner
# ---------------------------------------------------------------------------

def _find_must_dataflow_dead_cfg(
    root_ops: list,
    edges: set[tuple[int, int]],
    existing_dead_pcs: set[int],
    existing_dead_edges: set[tuple[int, int]],
) -> tuple[set[int], set[tuple[int, int]]]:
    """Sound forward must-dataflow analysis pruning mathematically unreachable compiler checks."""
    dead_pcs = set(existing_dead_pcs)
    dead_edges = set(existing_dead_edges)
    if not root_ops:
        return dead_pcs, dead_edges

    idx_by_pc = {o.address: i for i, o in enumerate(root_ops)}
    entry_pc = root_ops[0].address

    # 1. Partition into basic blocks
    leaders = {entry_pc}
    for i, op in enumerate(root_ops):
        m = op.mnemonic
        if m in _COND_JUMPS or m == "jmp":
            if op.operands and op.operands[0].type == 2:
                tgt = op.operands[0].imm
                if tgt in idx_by_pc:
                    leaders.add(tgt)
            if i + 1 < len(root_ops):
                leaders.add(root_ops[i + 1].address)
        elif m in ("ret", *_TRAP_MNEMONICS):
            if i + 1 < len(root_ops):
                leaders.add(root_ops[i + 1].address)
    for src, dst in edges:
        if dst in idx_by_pc:
            leaders.add(dst)

    sorted_leaders = sorted(leaders)
    blocks: dict[int, list] = {}
    pc_to_block: dict[int, int] = {}
    for bi, bstart in enumerate(sorted_leaders):
        si = idx_by_pc[bstart]
        ei = idx_by_pc[sorted_leaders[bi + 1]] if bi + 1 < len(sorted_leaders) else len(root_ops)
        bops = root_ops[si:ei]
        blocks[bstart] = bops
        for o in bops:
            pc_to_block[o.address] = bstart

    # Build CFG adjacency (excluding already-dead edges and dead blocks)
    succs: dict[int, set[int]] = {b: set() for b in blocks}
    preds: dict[int, set[int]] = {b: set() for b in blocks}

    def _add_cfg_edge(bsrc: int, bdst: int, src_pc: int):
        if bdst in blocks and bdst not in dead_pcs and (src_pc, bdst) not in dead_edges:
            succs[bsrc].add(bdst)
            preds[bdst].add(bsrc)

    for bstart, bops in blocks.items():
        if not bops or bstart in dead_pcs:
            continue
        last = bops[-1]
        lm = last.mnemonic
        next_i = idx_by_pc[last.address] + 1
        fall = root_ops[next_i].address if next_i < len(root_ops) else None
        if lm in ("ret", *_TRAP_MNEMONICS):
            continue
        if lm == "jmp":
            if last.operands and last.operands[0].type == 2:
                _add_cfg_edge(bstart, last.operands[0].imm, last.address)
            else:
                # Indirect jump (e.g. jump table): include any recorded edges from last.address
                for s, d in edges:
                    if s == last.address:
                        _add_cfg_edge(bstart, d, last.address)
        elif lm in _COND_JUMPS:
            if last.operands and last.operands[0].type == 2:
                _add_cfg_edge(bstart, last.operands[0].imm, last.address)
            if fall is not None:
                _add_cfg_edge(bstart, fall, last.address)
        else:
            if fall is not None:
                _add_cfg_edge(bstart, fall, last.address)

    # Identify signed-32-bit bound registers (`movsxd r, dword ptr [...]` in dominating entry / header)
    sext32_regs: set[str] = set()
    for op in root_ops:
        if op.mnemonic == "movsxd" and len(op.operands) == 2 and op.operands[0].type == 1:
            c = GP_MAP.get(op.reg_name(op.operands[0].reg), (None,))[0]
            if c:
                sext32_regs.add(c)

    # 2. Forward Must-Analysis (Kildall worklist, intersection join over reachable predecessors!)
    # State per block: (non_null: frozenset[str], non_null_sums: frozenset[tuple[str,str]], non_neg32: frozenset[str])
    # Use None as TOP (unvisited); entry starts at (empty, empty, empty).
    in_state: dict[int, tuple[frozenset, frozenset, frozenset] | None] = {b: None for b in blocks}
    out_state: dict[int, tuple[frozenset, frozenset, frozenset] | None] = {b: None for b in blocks}
    in_state[entry_pc] = (frozenset(), frozenset(), frozenset())

    def _transfer_block(bops: list, st: tuple[frozenset, frozenset, frozenset]):
        nn = set(st[0])
        nns = set(st[1])
        nneg = set(st[2])
        # Track if this block ends in `cmp r, sext32_bound; jl` (so `inc r` stays < 2^31!)
        loop_bounded_inc: set[str] = set()
        if len(bops) >= 2 and bops[-1].mnemonic == "jl" and bops[-2].mnemonic == "cmp" and len(bops[-2].operands) == 2:
            c0, c1 = bops[-2].operands[0], bops[-2].operands[1]
            if c0.type == 1 and c1.type == 1:
                r0 = GP_MAP.get(bops[-2].reg_name(c0.reg), (None,))[0]
                r1 = GP_MAP.get(bops[-2].reg_name(c1.reg), (None,))[0]
                if r0 and r1 in sext32_regs:
                    loop_bounded_inc.add(r0)

        for op in bops:
            m = op.mnemonic
            ops = op.operands
            # 2a. Memory dereferences (not lea) establish non-null invariants on base / base+index!
            if m != "lea":
                for a in ops:
                    if a.type == 3 and a.mem.base and 0 <= a.mem.disp < 0x10000:
                        bn = GP_MAP.get(op.reg_name(a.mem.base), (None,))[0]
                        if bn and bn not in ("rsp", "rbp"):
                            if not a.mem.index:
                                nn.add(bn)
                            elif (a.mem.scale or 1) == 1:
                                in_c = GP_MAP.get(op.reg_name(a.mem.index), (None,))[0]
                                if in_c:
                                    nns.add((bn, in_c) if bn <= in_c else (in_c, bn))

            # 2b. Transfer across writes
            if m == "call":
                nn &= _CALLEE_SAVED
                nneg &= _CALLEE_SAVED
                nns = {p for p in nns if p[0] in _CALLEE_SAVED and p[1] in _CALLEE_SAVED}
                continue

            if m == "xor" and len(ops) == 2 and ops[0].type == 1 and ops[1].type == 1 and ops[0].reg == ops[1].reg:
                rn = op.reg_name(ops[0].reg)
                if rn in GP_MAP:
                    c, bits = GP_MAP[rn][:2]
                    nn.discard(c)
                    nns = {p for p in nns if c not in p}
                    if bits in (32, 64):
                        nneg.add(c)
                continue

            if m == "mov" and len(ops) == 2 and ops[0].type == 1:
                dst_rn = op.reg_name(ops[0].reg)
                if dst_rn in GP_MAP:
                    dc, dbits = GP_MAP[dst_rn][:2]
                    nns = {p for p in nns if dc not in p}
                    if dbits == 64 and ops[1].type == 1:
                        src_rn = op.reg_name(ops[1].reg)
                        sc = GP_MAP.get(src_rn, (None,))[0]
                        if sc and sc in nn:
                            nn.add(dc)
                        else:
                            nn.discard(dc)
                        if sc and sc in nneg:
                            nneg.add(dc)
                        else:
                            nneg.discard(dc)
                    elif dbits in (32, 64) and ops[1].type == 2 and 0 <= ops[1].imm <= 0x7FFFFFFF:
                        nn.discard(dc)
                        nneg.add(dc)
                    else:
                        nn.discard(dc)
                        nneg.discard(dc)
                continue

            if m == "inc" and len(ops) == 1 and ops[0].type == 1:
                c = GP_MAP.get(op.reg_name(ops[0].reg), (None,))[0]
                if c:
                    nn.discard(c)
                    nns = {p for p in nns if c not in p}
                    if c not in loop_bounded_inc:
                        nneg.discard(c)
                continue

            if m == "add" and len(ops) == 2 and ops[0].type == 1 and ops[1].type == 2 and ops[1].imm == 1:
                c = GP_MAP.get(op.reg_name(ops[0].reg), (None,))[0]
                if c:
                    nn.discard(c)
                    nns = {p for p in nns if c not in p}
                    if c not in loop_bounded_inc:
                        nneg.discard(c)
                continue

            # Any other instruction writing GP regs invalidates written regs
            try:
                _, regs_w = op.regs_access()
            except Exception:
                regs_w = ()
            for r in regs_w:
                c = GP_MAP.get(op.reg_name(r), (None,))[0]
                if c:
                    nn.discard(c)
                    nneg.discard(c)
                    nns = {p for p in nns if c not in p}

        return (frozenset(nn), frozenset(nns), frozenset(nneg))

    work = deque([entry_pc])
    iters = 0
    while work and iters < 2000:
        iters += 1
        b = work.popleft()
        st_in = in_state[b]
        if st_in is None:
            continue
        st_out = _transfer_block(blocks[b], st_in)
        if st_out != out_state[b]:
            out_state[b] = st_out
            for s in succs[b]:
                # Intersect over all visited predecessors of `s`
                p_outs = [out_state[p] for p in preds[s] if out_state[p] is not None]
                if not p_outs:
                    continue
                if s == entry_pc:
                    new_in = (frozenset(), frozenset(), frozenset())
                else:
                    nn_j = set(p_outs[0][0])
                    nns_j = set(p_outs[0][1])
                    nneg_j = set(p_outs[0][2])
                    for po in p_outs[1:]:
                        nn_j &= po[0]
                        nns_j &= po[1]
                        nneg_j &= po[2]
                    new_in = (frozenset(nn_j), frozenset(nns_j), frozenset(nneg_j))
                if new_in != in_state[s]:
                    in_state[s] = new_in
                    work.append(s)

    # 3. Inspect block-ending conditional branches against converged must-invariants!
    for b, bops in blocks.items():
        st_in = in_state.get(b)
        if st_in is None or len(bops) < 2:
            continue
        br = bops[-1]
        if br.mnemonic not in ("je", "jz", "js") or not br.operands or br.operands[0].type != 2:
            continue
        tgt = br.operands[0].imm
        if (br.address, tgt) not in edges:
            continue

        # Run transfer up to (not including) the final comparison/test/add pair
        pre_st = _transfer_block(bops[:-2], st_in) if len(bops) >= 2 else st_in
        nn_pre, nns_pre, nneg_pre = pre_st
        prev = bops[-2]

        # Pattern A: `test reg64, reg64; je tgt` or `cmp reg64, 0; je tgt` where reg64 in non_null
        if br.mnemonic in ("je", "jz"):
            if (
                prev.mnemonic == "test"
                and len(prev.operands) == 2
                and prev.operands[0].type == 1
                and prev.operands[1].type == 1
                and prev.operands[0].reg == prev.operands[1].reg
            ):
                rn = prev.reg_name(prev.operands[0].reg)
                if rn in GP_MAP and GP_MAP[rn][1] == 64 and GP_MAP[rn][0] in nn_pre:
                    dead_edges.add((br.address, tgt))
                    continue
            if (
                prev.mnemonic == "cmp"
                and len(prev.operands) == 2
                and prev.operands[0].type == 1
                and prev.operands[1].type == 2
                and prev.operands[1].imm == 0
            ):
                rn = prev.reg_name(prev.operands[0].reg)
                if rn in GP_MAP and GP_MAP[rn][1] == 64 and GP_MAP[rn][0] in nn_pre:
                    dead_edges.add((br.address, tgt))
                    continue
            # Pattern B: `mov d, a; add d, b; je tgt` where (a, b) in non_null_sums!
            if (
                prev.mnemonic == "add"
                and len(prev.operands) == 2
                and prev.operands[0].type == 1
                and prev.operands[1].type == 1
            ):
                rn0 = prev.reg_name(prev.operands[0].reg)
                rn1 = prev.reg_name(prev.operands[1].reg)
                if rn0 in GP_MAP and rn1 in GP_MAP and GP_MAP[rn0][1] == 64 and GP_MAP[rn1][1] == 64:
                    c0, c1 = GP_MAP[rn0][0], GP_MAP[rn1][0]
                    pair = (c0, c1) if c0 <= c1 else (c1, c0)
                    if pair in nns_pre:
                        dead_edges.add((br.address, tgt))
                        continue
                    # Check `mov d, a` immediately before `add d, b`!
                    if len(bops) >= 3:
                        p2 = bops[-3]
                        pre2_st = _transfer_block(bops[:-3], st_in)
                        if (
                            p2.mnemonic == "mov"
                            and len(p2.operands) == 2
                            and p2.operands[0].type == 1
                            and p2.operands[1].type == 1
                            and GP_MAP.get(p2.reg_name(p2.operands[0].reg), (None,))[0] == c0
                        ):
                            src_a = GP_MAP.get(p2.reg_name(p2.operands[1].reg), (None,))[0]
                            if src_a:
                                pair2 = (src_a, c1) if src_a <= c1 else (c1, src_a)
                                if pair2 in pre2_st[1]:
                                    dead_edges.add((br.address, tgt))
                                    continue

        # Pattern C: `test reg32, reg32; js tgt` where reg32 in non_neg32!
        if br.mnemonic == "js":
            if (
                prev.mnemonic == "test"
                and len(prev.operands) == 2
                and prev.operands[0].type == 1
                and prev.operands[1].type == 1
                and prev.operands[0].reg == prev.operands[1].reg
            ):
                rn = prev.reg_name(prev.operands[0].reg)
                if rn in GP_MAP and GP_MAP[rn][1] == 32 and GP_MAP[rn][0] in nneg_pre:
                    dead_edges.add((br.address, tgt))
                    continue

    # 4. BFS reachability from entry after pruning dead_edges -> any now-unreachable block's PCs are dead_pcs!
    reachable: set[int] = {entry_pc}
    q = deque([entry_pc])
    while q:
        b = q.popleft()
        bops = blocks.get(b)
        if not bops:
            continue
        last = bops[-1]
        for s in succs.get(b, ()):
            if (last.address, s) in dead_edges or s in dead_pcs:
                continue
            if s not in reachable:
                reachable.add(s)
                q.append(s)

    for b, bops in blocks.items():
        if b not in reachable:
            for o in bops:
                dead_pcs.add(o.address)
            for s, d in list(edges):
                if pc_to_block.get(s) == b or pc_to_block.get(d) == b:
                    dead_edges.add((s, d))

    return dead_pcs, dead_edges


def plan(image, name, size=None, *, force_mock=()):
    """Plan a generation-15 fixture with sound Kildall forward must-dataflow dead-edge pruning."""
    with _PLAN_LOCK:
        spec = g14.plan(image, name, size, force_mock=force_mock)

    img = ubin.load_binary(image)
    _, _, _, root_ops = img.inspect(name, spec["size"], limit=MAX_ROOT_SIZE)
    edges = set(map(tuple, spec["contract"]["edges"]))
    dead_pcs = set(spec["contract"].get("dead_pcs", []))
    dead_edges = {tuple(e) for e in spec["contract"].get("dead_edges", [])}

    dead_pcs, dead_edges = _find_must_dataflow_dead_cfg(root_ops, edges, dead_pcs, dead_edges)
    if dead_pcs:
        spec["contract"]["dead_pcs"] = sorted(dead_pcs)
    if dead_edges:
        spec["contract"]["dead_edges"] = [list(e) for e in sorted(dead_edges)]

    spec["generation"] = 15
    return spec


class Guest15(g14.Guest14):
    """Universal Guest15 adding UC_HOOK_MEM_FETCH_UNMAPPED & extended AVX/AVX2/FMA3 VEX emulator."""

    def __init__(self, image, spec, lib=None, *, replacements=None, op_by_pc: dict | None = None):
        super().__init__(image, spec, lib, replacements=replacements, op_by_pc=op_by_pc)
        # Swap in UniversalVexEmulator (supports integer AVX/AVX2 pack/unpack/shift/mul/FMA3!)
        self.vex = uvex.UniversalVexEmulator()
        # Hook unmapped code fetches so DemandPager15 can auto-install indirect call trampolines!
        self.vm.hook_add(UC_HOOK_MEM_FETCH_UNMAPPED, self._on_fetch_unmapped)

    def _on_fetch_unmapped(self, vm, access, addr, size, value, user_data):
        self.last_fault = (access, addr, size, vm.reg_read(X.UC_X86_REG_RIP))
        return False


class DemandPager15(ufuzz.DemandPager):
    """DemandPager subclass also catching non-zero/zero indirect call fetch faults via trace_log[-1]."""

    def play_and_repair(self, case: dict, *, max_hops: int = 10):
        ref = self.ref
        for _hop in range(max_hops):
            try:
                out, _ = ref.play(case, poison=31, observe=True)
                return out, list(ref.trace_log)
            except UcError:
                fault = ref.last_fault
                if fault:
                    _acc, faddr, _fsz, fpc = fault
                    prev_pc = ref.trace_log[-1] if ref.trace_log else None
                    prev_op = self.op_by_pc.get(prev_pc) if prev_pc is not None else None
                    # Indirect call fetched an unmapped target (0 or bogus pointer)!
                    if (
                        faddr == fpc
                        and prev_op is not None
                        and prev_op.mnemonic in ("call", "jmp")
                        and len(self.slots) < MAX_SLOTS
                    ):
                        patched_call = False
                        for laddr, lval in reversed(ref.recent_loads8):
                            if lval == faddr and self._writable(laddr, 8):
                                k = self.slot_by_addr.get(laddr)
                                if k is None:
                                    k = len(self.slots)
                                    widths = (64, 64, 64, 64, 64, 64)
                                    ref.install_slot(k, widths)
                                    self.slots.append(dict(kind="indirect", addr=laddr, widths=widths))
                                    self.slot_by_addr[laddr] = k
                                taddr = TRAMPOLINE_BASE + (2 * k) * 0x1000
                                case["writes"] = [w for w in case["writes"] if w[0] != laddr]
                                case["writes"].append([laddr, 8, taddr])
                                patched_call = True
                                break
                        if patched_call:
                            continue
                # Delegate all other fault types (NULL data, global/arena pages, loops) to parent DemandPager!
                return super().play_and_repair(case, max_hops=max(1, max_hops - _hop))
            except ValueError:
                return super().play_and_repair(case, max_hops=max(1, max_hops - _hop))
        return None, None


def _auto_repair_stack_outparam15(
    ref: Guest15, case: dict, calls_c: list,
    required: set, edges: set, cmov_wanted: set,
    seen: set, taken: set, cmov_seen: set,
):
    """Minimal-width stack out-param / sret auto-repair up to 96 bytes (Vec3/Vec4/Mat3x4/Mat4x4)."""
    stack_call_args = []
    for _, sidx, gp_vals in reversed(calls_c):
        for ai, bp in enumerate(gp_vals):
            if rt.STACK_BASE <= bp < rt.STACK_BASE + 65536:
                stack_call_args.append((sidx, ai))

    def _chunk_patch(ai: int, total_bytes: int) -> list:
        if total_bytes in (1, 2, 4, 8):
            return [[ai, 0, total_bytes, 0x11223344 & ((1 << (8 * total_bytes)) - 1)]]
        if total_bytes == 12:
            return [[ai, 0, 8, 0x3F8000003F000000], [ai, 8, 4, 0x3F800000]]
        return [[ai, off, 8, 0x3F80000000000000 ^ (off * 0x01010101)] for off in range(0, total_bytes, 8)]

    for sidx, ai in stack_call_args[:3]:
        for width_bytes in (1, 2, 4, 8, 12, 16, 24, 32, 48, 64, 80, 96):
            patch = _chunk_patch(ai, width_bytes)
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
                if (not seen and ttr1) or (thits - taken) or ((set(ttr1) & required) - seen) or (tchits - cmov_seen):
                    return trial_case, to1, ttr1
    return None, None, None


def discover15(ref: Guest15, spec, required, edges, cmov_wanted, root_ops):
    """Gen-15 universal Driller discovery with fetch-fault pager, 96B sret repair, and AVX2 emulation."""
    deadline = time.monotonic() + DISCOVERY_BUDGET_S
    op_by_pc = {o.address: o for o in root_ops}
    ref._op_by_pc = op_by_pc
    gp_types = [t for t in ref.sig["args"] if t not in FLOAT_BITS]
    fl_types = [t for t in ref.sig["args"] if t in FLOAT_BITS]

    with _DISCOVER_LOCK:
        o9_obj, o9_sl, o9_ap = g9.MAX_OBJECTS, g9.MAX_SLOTS, g9.MAX_ARENA_PAGES
        o12_obj = g12.MAX_OBJECTS
        g9.MAX_OBJECTS = MAX_OBJECTS
        g9.MAX_SLOTS = MAX_SLOTS
        g9.MAX_ARENA_PAGES = MAX_ARENA_PAGES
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
            g9.MAX_ARENA_PAGES = o9_ap
            g12.MAX_OBJECTS = o12_obj

    slot_by_addr = {sl["addr"]: k for k, sl in enumerate(slots) if sl.get("kind", "indirect") == "indirect"}
    spare_idx = min(MAX_OBJECTS - 4, max(16, len(ref.arena_pages) + 6))
    pager = DemandPager15(ref, op_by_pc, slots, slot_by_addr, spare_idx)

    if len(selected) < 2 and time.monotonic() < deadline:
        for seed_i in range(6):
            args = []
            for j, t in enumerate(gp_types):
                if t == "ptr":
                    p = pager._alloc_fresh()
                    args.append(p if p else 0)
                else:
                    args.append(seed_i if seed_i < 3 else 0)
            floats = [0 if seed_i % 2 == 0 else 0x3F800000 for _ in fl_types]
            tramp_rets = {str(k): (0 if seed_i % 2 == 0 else 1) for k in range(len(slots))}
            cand = dict(seed=15000 + seed_i, zero_bg=(seed_i % 2 == 0), global_mode=seed_i % 3, args=args, floats=floats, writes=[], tramp_rets=tramp_rets)
            out, tr = pager.play_and_repair(cand, max_hops=10)
            if out is not None and tr:
                try:
                    o1, _ = ref.play(cand, poison=31, observe=False)
                    tr1 = list(ref.trace_log)
                    calls1 = list(ref.recorded_calls)
                    o2, _ = ref.play(cand, poison=799, observe=False, invert_stack=True)
                    if o1 == o2 and ref.trace_log == tr1:
                        selected.append(cand)
                    elif calls1:
                        rcand, _, _ = _auto_repair_stack_outparam15(
                            ref, cand, calls1, required, edges, cmov_wanted, set(), set(), set()
                        )
                        if rcand is not None:
                            selected.append(rcand)
                except (UcError, ValueError):
                    pass

    if not selected:
        return selected, slots, rel_fields

    seen, taken, cmov_seen, tramp_hits = set(), set(), set(), set()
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
        ufuzz.run_greybox_burst(
            ref, pager, selected, selected_traces, required, edges, cmov_wanted,
            seen, taken, cmov_seen, tramp_hits, op_by_pc, gp_types, fl_types,
            budget_s=min(0.65, max(0.1, deadline - time.monotonic())),
            max_iters=96,
            seed_salt=spec["address"],
        )

    if edges - taken and time.monotonic() < deadline:
        fresh_ptr = pager._alloc_fresh() or 0

        def _writable(addr, width):
            return pager._writable(addr, width)

        seen_keys = set()
        for rnd in range(7):
            missing_edges = edges - taken
            if not missing_edges or len(selected) >= 128 or time.monotonic() >= deadline:
                break
            missing_pcs = {s for s, _ in missing_edges}
            proposals = []

            frontier_parents = [
                (parent, tr) for parent, tr in zip(selected, selected_traces)
                if tr and (set(tr) & missing_pcs)
            ]
            frontier_parents.sort(key=lambda pair: len(pair[1]))

            for parent, tr in frontier_parents[:8]:
                if time.monotonic() >= deadline or len(proposals) >= 36:
                    break
                cprops, _unsat = uconc.solve_full_path_branch_flips(
                    ref, op_by_pc, parent, tr, missing_edges,
                    gp_types, fl_types, slot_by_addr, _writable, fresh_ptr,
                    abi=ref.uni_img.abi,
                    max_targets=6,
                    max_trace_len=650,
                    z3_timeout_ms=110,
                )
                for key, item in cprops:
                    if key not in seen_keys:
                        seen_keys.add(key)
                        proposals.append(item)

                if rnd <= 1 and len(proposals) < 36:
                    for key, item in g13._solve_mock_outparam_flips(ref, op_by_pc, parent, tr, missing_edges, fresh_ptr):
                        if key not in seen_keys:
                            seen_keys.add(key)
                            proposals.append(item)
                    for key, item in g13._solve_tagged_ptr_and_call_seq_flips(ref, op_by_pc, parent, tr, missing_edges, gp_types, fresh_ptr):
                        if key not in seen_keys:
                            seen_keys.add(key)
                            proposals.append(item)

            added_any = False
            for parent, ov_w, ov_t, ov_a, ov_f, ov_mow in proposals:
                if time.monotonic() >= deadline or not (edges - taken) or len(selected) >= 128:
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
                        mow.setdefault(k, []).extend(list(x) for x in v)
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

                out, tr = pager.play_and_repair(case, max_hops=8)
                if out is None or tr is None:
                    continue
                hits = set(zip(tr, tr[1:])) & edges
                chits = ref.cmov_hits & cmov_wanted
                if not ((hits - taken) or ((set(tr) & required) - seen) or (chits - cmov_seen)):
                    continue
                try:
                    out_c, _ = ref.play(case, poison=31, observe=False)
                    tr_c = list(ref.trace_log)
                    calls_c = list(ref.recorded_calls)
                    out2, _ = ref.play(case, poison=799, observe=False, invert_stack=True)
                    if out2 != out_c or ref.trace_log != tr_c:
                        case, out_c, tr_c = _auto_repair_stack_outparam15(
                            ref, case, calls_c, required, edges, cmov_wanted, seen, taken, cmov_seen
                        )
                        if case is None:
                            continue
                except (UcError, ValueError):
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

            if added_any and (edges - taken) and time.monotonic() < deadline:
                ufuzz.run_greybox_burst(
                    ref, pager, selected, selected_traces, required, edges, cmov_wanted,
                    seen, taken, cmov_seen, tramp_hits, op_by_pc, gp_types, fl_types,
                    budget_s=min(0.28, max(0.05, deadline - time.monotonic())),
                    max_iters=48,
                    seed_salt=spec["address"] + rnd * 997,
                )
            elif not added_any:
                break

    if 0 < len(selected) < 8:
        base_n = len(selected)
        for k in range(16):
            if len(selected) >= 8:
                break
            src = selected[k % base_n]
            cand = ufuzz._clone_case(src, seed=src["seed"] + 200 + k)
            cand["zero_bg"] = (k % 2 == 0)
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

    img = ubin.load_binary(image)
    _, _, _, root_ops = img.inspect(name, spec["size"], limit=MAX_ROOT_SIZE)
    dead_pcs = set(spec["contract"].get("dead_pcs", []))
    dead_edges = {tuple(e) for e in spec["contract"].get("dead_edges", [])}
    required = {o.address for o in root_ops if o.mnemonic not in ("nop", "endbr64") and o.address not in dead_pcs}
    edges = set(map(tuple, spec["contract"]["edges"])) - dead_edges
    cmov_wanted = {(pc, bit) for pc in spec["contract"]["cmovs"] for bit in (0, 1)}

    ref = Guest15(image, built, None)
    if "cases" in spec:
        cov = spec["coverage"]
        gs._setup_guest_from_spec(ref, spec)
        cases = spec["cases"]
        slots_meta = cov["indirect_slots"]
        mocks_meta = cov.get("mock_slots", [])
        rel_fields = cov.get("discovered_fields", [])
    else:
        cases, slots, rel_fields = discover15(ref, built, required, edges, cmov_wanted, root_ops)
        slots_meta = [dict(id=k, widths=sl["widths"]) for k, sl in enumerate(slots) if sl.get("kind", "indirect") == "indirect"]
        mocks_meta = [
            dict(id=k, name=sl["name"], address=sl["addr"], widths=sl["widths"], is_import=sl.get("is_import", False))
            for k, sl in enumerate(slots)
            if sl.get("kind") == "mock"
        ]

    rust = None
    if lib:
        rust = Guest15(image, built, lib)
        for p in sorted(ref.arena_pages):
            rust.ensure_arena_page(p)
        for p in sorted(ref.global_pages):
            rust.ensure_global_page(p)
        for sl in slots_meta:
            rust.install_slot(sl["id"], sl["widths"])
        for mk in mocks_meta:
            rust.install_mock(mk["address"], mk["id"], mk["widths"], is_import=mk.get("is_import", False))

    seen, taken, cmov_seen, targets, tramp_hits = set(), set(), set(), set(), set()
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
    require("cases" in spec and "coverage" in spec, "Stress replay requires a materialized generation-15 fixture")
    ref = Guest15(image, spec, None)
    rust = Guest15(image, spec, lib)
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
                if ufuzz.is_arena_addr(args[j]):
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
            if width == 8 and (ufuzz.is_arena_addr(val) or TRAMPOLINE_BASE <= val < TRAMPOLINE_BASE + 0x200000):
                writes.append([addr, width, val])
            elif rng.random() < 0.4:
                writes.append([addr, width, rng.getrandbits(8 * width)])
            else:
                writes.append([addr, width, val])
        tramp_rets = {}
        for k, v in src["tramp_rets"].items():
            if isinstance(v, list):
                tramp_rets[k] = list(v)
            elif ufuzz.is_arena_addr(v):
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
    require("cases" in spec and "coverage" in spec, "Mixed replay requires a materialized generation-15 fixture")
    require(replacements, "No Rust replacements selected")
    for rname in replacements:
        require(rname in spec["routines"], f"Unknown routine in spec: {rname}")

    ref = Guest15(image, spec, None)
    mix = Guest15(image, spec, None, replacements=replacements)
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
        generation=15,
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
