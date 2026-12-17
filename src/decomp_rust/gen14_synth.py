"""Generation-14 universal x86-64 deterministic replay synthesis engine.

Unifies all six architectural pillars into one standalone, zero-drift engine
supporting any x86-64 executable or shared library (ELF64, PE32+, Mach-O 64):
  1. Full-path concolic Z3 execution (`universal_concolic`): entry -> frontier
     branch over GP, XMM/IEEE-754 FP, byte-granular symbolic memory with store
     forwarding, per-call mock return sequences, and symbolic stack/heap out-params.
  2. Hybrid Driller loop (`universal_fuzzer`): coverage-guided greybox fuzzing
     with cmp-log harvesting alternating with concolic frontier solving.
  3. Fault-driven demand-paging (`DemandPager`): bidirectional negative-offset
     guard cushions (`base + 0x10000`), extended 64-bit arena (`0x2000000000`),
     multi-hop NULL/indirect-call/mock-return/loop repair.
  4. Universal binary & ABI layer (`universal_binary`): ELF64, PE32+ (.pdata),
     Mach-O 64, SysV AMD64 & Win64 ABIs, 50+ libc/libm/WinCRT intrinsics.
  5. Static CFG post-dominator trap/noreturn pruning & jump-table recovery (`universal_cfg`).
  6. Bottom-up call-graph signature & noreturn propagation (`CallGraphAnalyzer`).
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
        gen13_synth as g13,
        general_synth as gs,
        ps4_nids,
        universal_binary as ubin,
        universal_cfg as ucfg,
        universal_concolic as uconc,
        universal_fuzzer as ufuzz,
        vex_emu,
    )
else:
    import elf_image, family_runtime as rt, gen7_synth as g7, gen8_synth as g8, gen9_synth as g9, gen10_synth as g10, gen11_synth as g11, gen12_synth as g12, gen13_synth as g13, general_synth as gs, ps4_nids, universal_binary as ubin, universal_cfg as ucfg, universal_concolic as uconc, universal_fuzzer as ufuzz, vex_emu

modules = (
    sys.modules[__name__],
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

ARENA_BASE = gs.ARENA_BASE
OBJ_STRIDE = gs.OBJ_STRIDE
EXT_ARENA_BASE = ufuzz.EXT_ARENA_BASE
EXT_OBJ_STRIDE = ufuzz.EXT_OBJ_STRIDE
MAX_OBJECTS = ufuzz.MAX_OBJECTS
MAX_SLOTS = ufuzz.MAX_SLOTS
MAX_ARENA_PAGES = ufuzz.MAX_ARENA_PAGES
TRAMPOLINE_BASE = gs.TRAMPOLINE_BASE
TLS_DATA_BASE = gs.TLS_DATA_BASE
TLS_DATA_SIZE = gs.TLS_DATA_SIZE
INT_BITS = gs.INT_BITS
FLOAT_BITS = gs.FLOAT_BITS
GP_MAP = gs.GP_MAP
GP_UC = gs.GP_UC
MAX_ROOT_SIZE = 32768
require = gs.require
negative = gs.negative
check_type = gs.check_type

_PLAN_LOCK = threading.Lock()
_DISCOVER_LOCK = threading.Lock()
DISCOVERY_BUDGET_S = 15.0

_ALL_GP_UC = (
    ("rax", X.UC_X86_REG_RAX), ("rbx", X.UC_X86_REG_RBX), ("rcx", X.UC_X86_REG_RCX),
    ("rdx", X.UC_X86_REG_RDX), ("rsi", X.UC_X86_REG_RSI), ("rdi", X.UC_X86_REG_RDI),
    ("rbp", X.UC_X86_REG_RBP), ("rsp", X.UC_X86_REG_RSP), ("r8", X.UC_X86_REG_R8),
    ("r9", X.UC_X86_REG_R9), ("r10", X.UC_X86_REG_R10), ("r11", X.UC_X86_REG_R11),
    ("r12", X.UC_X86_REG_R12), ("r13", X.UC_X86_REG_R13), ("r14", X.UC_X86_REG_R14),
    ("r15", X.UC_X86_REG_R15),
)
_XMM_UC = uconc._XMM_UC


def _plan_non_elf(img: ubin.UniversalImage, name, size=None, *, force_mock=()):
    """Standalone contract planner for PE32+ (Windows x64) and Mach-O 64 binaries."""
    addr, nm, code, ops = img.inspect(name, size, limit=MAX_ROOT_SIZE)
    sz = len(code)
    require(bool(ops), f"No decoded instructions for {nm}")
    lo, hi = addr, addr + sz
    cg = ucfg.CallGraphAnalyzer.for_image(img)
    summary = cg.summarize(addr)
    abi = img.abi

    args = []
    if summary:
        for i in range(len(abi.gp_arg_names)):
            if summary.gp_live_in & (1 << i):
                args.append("ptr" if (summary.out_param_mask & (1 << i)) else "u64")
        for i in range(abi.xmm_arg_count):
            if summary.xmm_live_in & (1 << i):
                args.append("f64")
    if not args:
        args = ["u64"]
    returns = "f64" if (summary and summary.returns_fp and not summary.returns_int) else ("u64" if (summary and summary.returns_int) else "void")

    edges = set()
    cmovs = []
    mock_callees = {}
    intrinsics = {}
    idx_by_pc = {o.address: i for i, o in enumerate(ops)}
    for i, op in enumerate(ops):
        m = op.mnemonic
        if m.startswith("cmov"):
            cmovs.append(op.address)
        if m in ucfg._COND_JUMPS and op.operands and op.operands[0].type == 2:
            tgt = op.operands[0].imm
            if tgt in idx_by_pc:
                edges.add((op.address, tgt))
            if i + 1 < len(ops):
                edges.add((op.address, ops[i + 1].address))
        elif m in ("call", "jmp") and op.operands and op.operands[0].type == 2:
            tgt = op.operands[0].imm
            if not (lo <= tgt < hi):
                ik = img.intrinsic_kind(tgt)
                if ik:
                    intrinsics[f"func_{tgt:08X}"] = dict(address=tgt, kind=ik)
                else:
                    cname = img.import_name(tgt) or f"func_{tgt:08X}"
                    if cname not in mock_callees:
                        mock_callees[cname] = dict(address=tgt, is_import=bool(img.import_name(tgt)), widths=[64] * len(abi.gp_arg_names))

    jtables = ucfg.recover_jump_tables(img, ops)
    for jpc, tgts in jtables.items():
        for t in tgts:
            edges.add((jpc, t))

    dead_pcs, dead_edges = ucfg.prune_dead_cfg(img, ops, edges)
    return dict(
        function=nm,
        address=addr,
        size=sz,
        kind="generated",
        generation=14,
        synthesis="universal_concolic",
        abi=abi.name,
        format=img.format,
        routines={nm: dict(address=addr, size=sz, args=args, returns=returns)},
        bindings={},
        contract=dict(
            edges=[list(e) for e in sorted(edges)],
            cmovs=sorted(cmovs),
            dead_pcs=sorted(dead_pcs),
            dead_edges=[list(e) for e in sorted(dead_edges)],
            mock_callees=mock_callees,
            intrinsics=intrinsics,
            jump_tables={str(k): v for k, v in jtables.items()},
            force_mock=list(force_mock),
            tls=False,
        ),
    )


def plan(image, name, size=None, *, force_mock=()):
    """Plan a generation-14 universal fixture (ELF64, PE32+, Mach-O 64) with full CFG pruning."""
    img = ubin.load_binary(image)
    if img.format != "elf64":
        return _plan_non_elf(img, name, size, force_mock=force_mock)

    with _PLAN_LOCK:
        orig_slots = gs.MAX_SLOTS
        orig_objs = gs.MAX_OBJECTS
        orig_root = gs.MAX_ROOT_SIZE
        orig_pure = gs.PURE_INTRINSICS
        orig_g10_root = g10.MAX_ROOT_SIZE
        gs.MAX_SLOTS = MAX_SLOTS
        gs.MAX_OBJECTS = MAX_OBJECTS
        gs.MAX_ROOT_SIZE = MAX_ROOT_SIZE
        g10.MAX_ROOT_SIZE = MAX_ROOT_SIZE
        gs.PURE_INTRINSICS = set(orig_pure) | set(ubin.ALL_UNIVERSAL_INTRINSICS)
        try:
            spec = g13.plan(image, name, size, force_mock=force_mock)
        finally:
            gs.MAX_SLOTS = orig_slots
            gs.MAX_OBJECTS = orig_objs
            gs.MAX_ROOT_SIZE = orig_root
            g10.MAX_ROOT_SIZE = orig_g10_root
            gs.PURE_INTRINSICS = orig_pure

    _, _, _, root_ops = img.inspect(name, spec["size"], limit=MAX_ROOT_SIZE)
    edges = set(map(tuple, spec["contract"]["edges"]))
    dead_pcs = set(spec["contract"].get("dead_pcs", []))
    dead_edges = {tuple(e) for e in spec["contract"].get("dead_edges", [])}

    # Prune all noreturn/trap/abort/assert/crashing-null-deref blocks & edges via CFG post-dominance!
    dead_pcs, dead_edges = ucfg.prune_dead_cfg(img, root_ops, edges, dead_pcs, dead_edges)
    if dead_pcs:
        spec["contract"]["dead_pcs"] = sorted(dead_pcs)
    if dead_edges:
        spec["contract"]["dead_edges"] = [list(e) for e in sorted(dead_edges)]

    jtables = ucfg.recover_jump_tables(img, root_ops)
    if jtables:
        spec["contract"]["recovered_jump_tables"] = {str(k): v for k, v in jtables.items()}

    spec["generation"] = 14
    return spec


class Guest14(g13.Guest13):
    """Universal Guest supporting 64-bit extended arena, 50+ intrinsics, and concolic tracing."""

    def __init__(self, image, spec, lib=None, *, replacements=None, op_by_pc: dict | None = None):
        self.concolic_mode = False
        self.concolic_limit = 600
        self.concolic_steps: list[dict] = []
        self._op_by_pc: dict = op_by_pc or {}
        self.uni_img = ubin.load_binary(image)
        with _PLAN_LOCK:
            orig_objs = gs.MAX_OBJECTS
            orig_slots = gs.MAX_SLOTS
            orig_root = gs.MAX_ROOT_SIZE
            orig_pure = gs.PURE_INTRINSICS
            gs.MAX_OBJECTS = MAX_OBJECTS
            gs.MAX_SLOTS = MAX_SLOTS
            gs.MAX_ROOT_SIZE = MAX_ROOT_SIZE
            gs.PURE_INTRINSICS = set(orig_pure) | set(ubin.ALL_UNIVERSAL_INTRINSICS)
            try:
                super().__init__(image, spec, lib, replacements=replacements)
            finally:
                gs.MAX_OBJECTS = orig_objs
                gs.MAX_SLOTS = orig_slots
                gs.MAX_ROOT_SIZE = orig_root
                gs.PURE_INTRINSICS = orig_pure

    def ensure_arena_page(self, page):
        page &= ~4095
        if page in self.arena_pages:
            return
        require(len(self.arena_pages) < MAX_ARENA_PAGES, "Arena page budget exceeded")
        self.map(page, 4096, rt.RW)
        self.arena_pages.add(page)

    def _ensure_span(self, addr, length):
        if not self.observe_detail or length <= 0:
            return
        end = addr + length - 1
        p = addr & ~4095
        end_p = end & ~4095
        while p <= end_p:
            if ufuzz.is_arena_addr(p):
                if p not in self.arena_pages:
                    self.ensure_arena_page(p)
            elif p >= 0x1000 and self.elf.find_segment(p, 1) is not None:
                if p not in self.global_pages and (self.uses_tls or not self.elf.is_tls(p, 4096)):
                    self.ensure_global_page(p)
            p += 4096

    def _on_intrinsic(self, guest, addr):
        kind = self.intrinsic_addrs.get(addr)
        if kind and kind in ubin.ALL_UNIVERSAL_INTRINSICS:
            require(self.vm.reg_read(X.UC_X86_REG_RSP) % 8 == 0, "Intrinsic stack alignment")
            if ubin.emulate_universal_intrinsic(self, kind, self.uni_img.abi):
                return
        super()._on_intrinsic(guest, addr)

    def play(self, case, poison=31, observe=False, invert_stack=False):
        if self.concolic_mode:
            self.concolic_steps = []
        return super().play(case, poison=poison, observe=observe, invert_stack=invert_stack)

    def trace(self, vm, addr, size, data):
        if self.concolic_mode and len(self.concolic_steps) < self.concolic_limit:
            if addr in self.mock_addrs:
                sidx = self.mock_addrs[addr][0]
                gp_args = tuple(vm.reg_read(r) for r in self.uni_img.abi.gp_arg_uc)
                self.concolic_steps.append(dict(pc=addr, call_event=(sidx, gp_args), gp={}, xmm={}, mem_read=None))
            elif addr in self.trampolines:
                sidx = self.trampolines[addr]
                gp_args = tuple(vm.reg_read(r) for r in self.uni_img.abi.gp_arg_uc)
                self.concolic_steps.append(dict(pc=addr, call_event=(sidx, gp_args), gp={}, xmm={}, mem_read=None))
            elif addr in self._op_by_pc:
                gp = {nm: vm.reg_read(r) for nm, r in _ALL_GP_UC}
                xmm = {}
                op = self._op_by_pc[addr]
                if len(self.concolic_steps) == 0 or (
                    op.mnemonic.startswith(("v", "movs", "adds", "subs", "muls", "divs", "mins", "maxs", "ucomi", "comi", "cvt", "xorps", "xorpd", "andps", "orps", "pxor", "pand", "por", "movap", "movup", "movdq"))
                ):
                    for xi in range(16):
                        xmm[xi] = vm.reg_read(_XMM_UC[xi])
                mem_read = None
                if op.mnemonic != "lea":
                    for operand in op.operands:
                        if operand.type == 3 and operand.size in (1, 2, 4, 8, 16):
                            maddr = uconc._eval_mem_addr_from_snap(op, operand, gp)
                            if maddr is not None:
                                try:
                                    mem_read = bytes(vm.mem_read(maddr, operand.size))
                                except UcError:
                                    pass
                                break
                    if op.mnemonic == "pop":
                        try:
                            mem_read = bytes(vm.mem_read(gp["rsp"], 8))
                        except UcError:
                            pass
                self.concolic_steps.append(dict(pc=addr, call_event=None, gp=gp, xmm=xmm, mem_read=mem_read))
        super().trace(vm, addr, size, data)


def _auto_repair_stack_outparam(ref: Guest14, case: dict, calls_c: list, required: set, edges: set, cmov_wanted: set, seen: set, taken: set, cmov_seen: set):
    """Minimal-width (1 -> 2 -> 4 -> 8 byte) stack out-param auto-repair for `if (callee(&out)) use(out)`."""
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
                    return trial_case, to1, ttr1
    return None, None, None


def discover14(ref: Guest14, spec, required, edges, cmov_wanted, root_ops):
    """Universal Driller discovery: demand-paged seeds -> greybox fuzzing -> full-path concolic Z3."""
    deadline = time.monotonic() + DISCOVERY_BUDGET_S
    op_by_pc = {o.address: o for o in root_ops}
    ref._op_by_pc = op_by_pc
    gp_types = [t for t in ref.sig["args"] if t not in FLOAT_BITS]
    fl_types = [t for t in ref.sig["args"] if t in FLOAT_BITS]

    # Stage A: Initial seed discovery + demand-paged zero-case recovery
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
    pager = ufuzz.DemandPager(ref, op_by_pc, slots, slot_by_addr, spare_idx)

    # Demand-paged bidirectional-guarded seed recovery if zero cases survived (handles negative offsets & deep chains!)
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
            cand = dict(seed=14000 + seed_i, zero_bg=(seed_i % 2 == 0), global_mode=seed_i % 3, args=args, floats=floats, writes=[], tramp_rets=tramp_rets)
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
                        rcand, _, _ = _auto_repair_stack_outparam(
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

    # Stage B: Fast coverage-guided greybox fuzz burst (cmp-log constants + pairwise fields + sequences)
    if edges - taken and time.monotonic() < deadline:
        ufuzz.run_greybox_burst(
            ref, pager, selected, selected_traces, required, edges, cmov_wanted,
            seen, taken, cmov_seen, tramp_hits, op_by_pc, gp_types, fl_types,
            budget_s=min(0.65, max(0.1, deadline - time.monotonic())),
            max_iters=96,
            seed_salt=spec["address"],
        )

    # Stage C: Alternating Full-Path Concolic Z3 + DemandPager + Greybox Driller Rounds!
    if edges - taken and time.monotonic() < deadline:
        fresh_ptr = pager._alloc_fresh() or 0
        links = {}
        for c in selected:
            for w in c["writes"]:
                if w[1] == 8 and ufuzz.is_arena_addr(w[2]):
                    links[w[0]] = w[2]

        def _writable(addr, width):
            return pager._writable(addr, width)

        seen_keys = set()
        for rnd in range(7):
            missing_edges = edges - taken
            if not missing_edges or len(selected) >= 128 or time.monotonic() >= deadline:
                break
            missing_pcs = {s for s, _ in missing_edges}
            proposals = []

            # Pick up to 8 distinct parents hitting the uncovered frontier
            frontier_parents = [
                (parent, tr) for parent, tr in zip(selected, selected_traces)
                if tr and (set(tr) & missing_pcs)
            ]
            # Prefer shorter traces first (faster, cleaner Z3 path constraints!)
            frontier_parents.sort(key=lambda pair: len(pair[1]))

            for parent, tr in frontier_parents[:8]:
                if time.monotonic() >= deadline or len(proposals) >= 36:
                    break
                # 1. Full-path concolic Z3 solver (entry -> frontier branch!)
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

                # 2. Gen-13 stack out-param & call-sequence / tagged-ptr fallback proposals on round 0..1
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
                        case, out_c, tr_c = _auto_repair_stack_outparam(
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

            # Driller synergy: if concolic cracked a new gate, run a quick greybox burst to explore behind it!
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

    # Stage D: Pad to >= 8 deterministic cases + flip missing trampoline parities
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

    ref = Guest14(image, built, None)
    if "cases" in spec:
        cov = spec["coverage"]
        gs._setup_guest_from_spec(ref, spec)
        cases = spec["cases"]
        slots_meta = cov["indirect_slots"]
        mocks_meta = cov.get("mock_slots", [])
        rel_fields = cov.get("discovered_fields", [])
    else:
        cases, slots, rel_fields = discover14(ref, built, required, edges, cmov_wanted, root_ops)
        slots_meta = [dict(id=k, widths=sl["widths"]) for k, sl in enumerate(slots) if sl.get("kind", "indirect") == "indirect"]
        mocks_meta = [
            dict(id=k, name=sl["name"], address=sl["addr"], widths=sl["widths"], is_import=sl.get("is_import", False))
            for k, sl in enumerate(slots)
            if sl.get("kind") == "mock"
        ]

    rust = None
    if lib:
        rust = Guest14(image, built, lib)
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
    require("cases" in spec and "coverage" in spec, "Stress replay requires a materialized generation-14 fixture")
    ref = Guest14(image, spec, None)
    rust = Guest14(image, spec, lib)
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
    require("cases" in spec and "coverage" in spec, "Mixed replay requires a materialized generation-14 fixture")
    require(replacements, "No Rust replacements selected")
    for rname in replacements:
        require(rname in spec["routines"], f"Unknown routine in spec: {rname}")

    ref = Guest14(image, spec, None)
    mix = Guest14(image, spec, None, replacements=replacements)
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
        generation=14,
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
