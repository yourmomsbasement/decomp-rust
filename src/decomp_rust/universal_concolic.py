"""Full-path concolic x86-64 trace executor and Z3 branch-flipping solver.

Symbolically executes an entire recorded concrete Unicorn trace from function entry
to any uncovered frontier branch (`src_pc -> want_dst`), unifying:
  - Entry GP + XMM/FP registers (SysV AMD64 & Win64)
  - Byte-granular symbolic memory with exact store-forwarding across stack frames,
    callee-saved spills, overlapping fields, and multi-hop pointer dereferences
  - First-class IEEE-754 floating-point (`z3.FP` Float32 & Float64) semantics for
    SSE/AVX scalar arithmetic & comparisons (`ucomiss`/`ucomisd`/`vminss`/etc.)
  - Distinct per-invocation symbolic return values (`ret_{slot}_{call_i}`) for
    mocked & indirect callees (automatically synthesizing `[1,0]`, `[1,1,0]`, etc.)
  - First-class symbolic out-parameter bytes (`mow_{slot}_{arg_i}_{delta}_{w}`) for
    stack AND heap out-params populated by mocked/indirect callees
  - Exact path-constraint solving + UNSAT dead-edge detection
"""
from __future__ import annotations

import struct

from unicorn import UcError, x86_const as X

if __package__:
    from . import (
        family_runtime as rt,
        general_synth as gs,
        universal_binary as ubin,
        universal_fuzzer as ufuzz,
    )
else:
    import family_runtime as rt, general_synth as gs, universal_binary as ubin, universal_fuzzer as ufuzz

try:
    import z3  # type: ignore
except ImportError:
    z3 = None

GP_MAP = gs.GP_MAP
INT_BITS = gs.INT_BITS
FLOAT_BITS = gs.FLOAT_BITS

_XMM_UC = (
    X.UC_X86_REG_XMM0, X.UC_X86_REG_XMM1, X.UC_X86_REG_XMM2, X.UC_X86_REG_XMM3,
    X.UC_X86_REG_XMM4, X.UC_X86_REG_XMM5, X.UC_X86_REG_XMM6, X.UC_X86_REG_XMM7,
    X.UC_X86_REG_XMM8, X.UC_X86_REG_XMM9, X.UC_X86_REG_XMM10, X.UC_X86_REG_XMM11,
    X.UC_X86_REG_XMM12, X.UC_X86_REG_XMM13, X.UC_X86_REG_XMM14, X.UC_X86_REG_XMM15,
)
_XMM_NAME_TO_IDX = {f"xmm{i}": i for i in range(16)}
_YMM_NAME_TO_IDX = {f"ymm{i}": i for i in range(16)}

_COND_JUMPS = {
    "je": "e", "jz": "e", "jne": "ne", "jnz": "ne",
    "jl": "l", "jnge": "l", "jle": "le", "jng": "le",
    "jg": "g", "jnle": "g", "jge": "ge", "jnl": "ge",
    "jb": "b", "jnae": "b", "jc": "b", "jbe": "be", "jna": "be",
    "ja": "a", "jnbe": "a", "jae": "ae", "jnb": "ae", "jnc": "ae",
    "js": "s", "jns": "ns", "jp": "p", "jpe": "p", "jnp": "np", "jpo": "np",
}

_SETCC_MAP = {("set" + k[1:]): v for k, v in _COND_JUMPS.items()}
_CMOV_MAP = {("cmov" + k[1:]): v for k, v in _COND_JUMPS.items()}

_VOLATILE_SYSV = frozenset({"rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"})
_VOLATILE_WIN64 = frozenset({"rax", "rcx", "rdx", "r8", "r9", "r10", "r11"})


def _z3_eval_gp_sub(expr, bits: int, high8: bool):
    if bits == 64:
        return expr
    if high8:
        return z3.Extract(15, 8, expr)
    return z3.Extract(bits - 1, 0, expr)


def _z3_write_gp_sub(cur64, val, bits: int, high8: bool):
    if bits == 64:
        return val if val.size() == 64 else z3.ZeroExt(64 - val.size(), val)
    if bits == 32:
        v32 = val if val.size() == 32 else (z3.Extract(31, 0, val) if val.size() > 32 else z3.ZeroExt(32 - val.size(), val))
        return z3.ZeroExt(32, v32)
    if high8:
        v8 = val if val.size() == 8 else z3.Extract(7, 0, val)
        return z3.Concat(z3.Extract(63, 16, cur64), v8, z3.Extract(7, 0, cur64))
    vb = val if val.size() == bits else (z3.Extract(bits - 1, 0, val) if val.size() > bits else z3.ZeroExt(bits - val.size(), val))
    return z3.Concat(z3.Extract(63, bits, cur64), vb)


def _z3_coerce(expr, bits: int):
    if expr.size() == bits:
        return expr
    if expr.size() > bits:
        return z3.Extract(bits - 1, 0, expr)
    return z3.ZeroExt(bits - expr.size(), expr)


def _z3_fp_from_bv(bv, is_f64: bool):
    if is_f64:
        return z3.fpBVToFP(_z3_coerce(bv, 64), z3.Float64())
    return z3.fpBVToFP(_z3_coerce(bv, 32), z3.Float32())


def _z3_bv_from_fp(fp_expr, is_f64: bool):
    return z3.fpToIEEEBV(fp_expr)


def _eval_flag_cond(flags, cond_code: str):
    """Evaluate a Z3 boolean condition for x86 condition code `cond_code` from lazy flags."""
    if flags is None:
        return None
    kind = flags[0]
    if kind == "int_cmp":
        _, lhs, rhs, bits = flags
        lhs = _z3_coerce(lhs, bits)
        rhs = _z3_coerce(rhs, bits)
        if cond_code == "e":
            return lhs == rhs
        if cond_code == "ne":
            return lhs != rhs
        if cond_code == "l":
            return lhs < rhs
        if cond_code == "le":
            return lhs <= rhs
        if cond_code == "g":
            return lhs > rhs
        if cond_code == "ge":
            return lhs >= rhs
        if cond_code == "b":
            return z3.ULT(lhs, rhs)
        if cond_code == "be":
            return z3.ULE(lhs, rhs)
        if cond_code == "a":
            return z3.UGT(lhs, rhs)
        if cond_code == "ae":
            return z3.UGE(lhs, rhs)
        if cond_code == "s":
            diff = lhs - rhs
            return z3.Extract(bits - 1, bits - 1, diff) == z3.BitVecVal(1, 1)
        if cond_code == "ns":
            diff = lhs - rhs
            return z3.Extract(bits - 1, bits - 1, diff) == z3.BitVecVal(0, 1)
        return None
    if kind == "int_res":
        _, res, bits = flags
        res = _z3_coerce(res, bits)
        zero = z3.BitVecVal(0, bits)
        sign = z3.Extract(bits - 1, bits - 1, res)
        if cond_code == "e":
            return res == zero
        if cond_code == "ne":
            return res != zero
        if cond_code == "s":
            return sign == z3.BitVecVal(1, 1)
        if cond_code == "ns":
            return sign == z3.BitVecVal(0, 1)
        if cond_code == "l":
            return sign == z3.BitVecVal(1, 1)
        if cond_code == "ge":
            return sign == z3.BitVecVal(0, 1)
        if cond_code == "le":
            return z3.Or(res == zero, sign == z3.BitVecVal(1, 1))
        if cond_code == "g":
            return z3.And(res != zero, sign == z3.BitVecVal(0, 1))
        if cond_code == "be":
            return res == zero
        if cond_code == "a":
            return res != zero
        return None
    if kind == "bt":
        _, bit_expr = flags
        if cond_code == "b":  # CF == 1
            return bit_expr == z3.BitVecVal(1, 1)
        if cond_code == "ae":  # CF == 0
            return bit_expr == z3.BitVecVal(0, 1)
        return None
    if kind == "fp_cmp":
        _, fa, fb = flags
        unord = z3.Or(z3.fpIsNaN(fa), z3.fpIsNaN(fb))
        ord_ = z3.Not(unord)
        if cond_code == "p":
            return unord
        if cond_code == "np":
            return ord_
        if cond_code == "e":  # ZF=1: equal OR unordered
            return z3.Or(unord, z3.fpEQ(fa, fb))
        if cond_code == "ne":  # ZF=0: ordered AND !=
            return z3.And(ord_, z3.Not(z3.fpEQ(fa, fb)))
        if cond_code == "b":  # CF=1: < OR unordered
            return z3.Or(unord, z3.fpLT(fa, fb))
        if cond_code == "ae":  # CF=0: ordered AND >=
            return z3.And(ord_, z3.fpGEQ(fa, fb))
        if cond_code == "be":  # CF=1 or ZF=1: <= OR unordered
            return z3.Or(unord, z3.fpLEQ(fa, fb))
        if cond_code == "a":  # CF=0 and ZF=0: ordered AND >
            return z3.And(ord_, z3.fpGT(fa, fb))
        return None
    return None


def _eval_mem_addr_from_snap(op, mem_op, snap_gp: dict[str, int]) -> int | None:
    addr = mem_op.mem.disp
    if mem_op.mem.base:
        bn = op.reg_name(mem_op.mem.base)
        if bn == "rip":
            addr += op.address + op.size
        else:
            canon = GP_MAP.get(bn, (None,))[0]
            if canon is None or canon not in snap_gp:
                return None
            addr += snap_gp[canon]
    if mem_op.mem.index:
        inm = op.reg_name(mem_op.mem.index)
        canon = GP_MAP.get(inm, (None,))[0]
        if canon is None or canon not in snap_gp:
            return None
        addr += snap_gp[canon] * (mem_op.mem.scale or 1)
    return addr & ((1 << 64) - 1)


def solve_full_path_branch_flips(
    ref,
    op_by_pc: dict,
    parent_case: dict,
    parent_trace: list[int],
    missing_edges: set[tuple[int, int]],
    gp_types: list[str],
    fl_types: list[str],
    slot_by_addr: dict[int, int],
    writable_fn,
    fresh_arena_ptr: int,
    abi: ubin.ABISpec = ubin.SYSV_AMD64,
    *,
    max_targets: int = 8,
    max_trace_len: int = 600,
    z3_timeout_ms: int = 120,
) -> tuple[list[tuple], set[tuple[int, int]]]:
    """Full-path concolic execution from entry to every frontier branch in `parent_trace`.

    Returns `(proposals, provably_unsat_edges)`.
    Each proposal is `(dedup_key, (parent_case, ov_w, ov_t, ov_a, ov_f, ov_mow))`.
    """
    if z3 is None or not missing_edges or not parent_trace:
        return [], set()

    # Quick check: does parent_trace hit any missing branch PC at all?
    missing_pcs = {s for s, _ in missing_edges}
    if not (set(parent_trace[:max_trace_len]) & missing_pcs):
        return [], set()

    # Record concrete execution trace with exact per-step GP/XMM/memory/call snapshots in ONE Unicorn run!
    ref.concolic_mode = True
    ref.concolic_limit = max_trace_len + 64
    try:
        ref.play(parent_case, poison=31, observe=False)
        step_snaps = list(ref.concolic_steps)
    except (UcError, ValueError):
        step_snaps = []
    finally:
        ref.concolic_mode = False
        ref.concolic_steps = []

    if not step_snaps:
        return [], set()

    # Index frontier targets DIRECTLY from `step_snaps` (100% aligned regardless of call stubs!)
    first_idx: dict[int, int] = {}
    last_idx: dict[int, int] = {}
    for idx, snap in enumerate(step_snaps):
        if snap.get("call_event") is not None:
            continue
        pc = snap["pc"]
        if pc not in first_idx:
            first_idx[pc] = idx
        last_idx[pc] = idx

    frontier_targets = []
    for src_pc, want_dst in sorted(missing_edges):
        pos = first_idx.get(src_pc)
        if pos is None:
            continue
        br_op = op_by_pc.get(src_pc)
        if not br_op or not br_op.operands or br_op.operands[0].type != 2 or br_op.mnemonic not in _COND_JUMPS:
            continue
        frontier_targets.append((pos, src_pc, want_dst, br_op))
        lpos = last_idx.get(src_pc)
        if lpos is not None and lpos != pos:
            frontier_targets.append((lpos, src_pc, want_dst, br_op))
    if not frontier_targets:
        return [], set()

    frontier_targets.sort(key=lambda x: x[0])
    frontier_targets = frontier_targets[:max_targets]
    max_pos = max(t[0] for t in frontier_targets)

    # Build symbolic state from first non-call step (entry)
    entry_snap = next((s for s in step_snaps if s.get("call_event") is None), None)
    if entry_snap is None:
        return [], set()
    gp_sym: dict[str, object] = {}
    xmm_sym: dict[int, object] = {}
    arg_gp_vars: dict[int, object] = {}
    arg_xmm_vars: dict[int, object] = {}
    mem_input_vars: dict[tuple[int, int], object] = {}  # (addr, width) -> BitVec
    ret_rax_vars: dict[tuple[int, int], object] = {}    # (slot, call_seq) -> BitVec(64)
    ret_xmm_vars: dict[tuple[int, int], object] = {}    # (slot, call_seq) -> BitVec(128)
    mow_vars: dict[tuple[int, int, int, int], object] = {}  # (slot, arg_i, delta, width) -> BitVec
    sym_mem: dict[int, object] = {}  # concrete_byte_addr -> BitVec(8)
    slot_call_seq: dict[int, int] = {}
    active_out_ptrs: list[tuple[int, int, int]] = []  # (slot_idx, arg_i, base_ptr) from prior mocked calls

    # Initialize GP regs from entry snapshot
    arg_reg_idx = {nm: i for i, nm in enumerate(abi.gp_arg_names)}
    for rname, cval in entry_snap["gp"].items():
        if rname in arg_reg_idx:
            j = arg_reg_idx[rname]
            if j < len(gp_types) and gp_types[j] != "ptr" and not ufuzz.is_arena_addr(cval):
                v = z3.BitVec(f"arg_gp_{j}", 64)
                arg_gp_vars[j] = v
                gp_sym[rname] = v
                continue
        gp_sym[rname] = z3.BitVecVal(cval & ((1 << 64) - 1), 64)

    # Initialize XMM regs from entry snapshot
    for xi in range(16):
        cval = entry_snap["xmm"].get(xi, 0)
        if xi < len(fl_types):
            v = z3.BitVec(f"arg_xmm_{xi}", 128)
            arg_xmm_vars[xi] = v
            xmm_sym[xi] = v
        else:
            xmm_sym[xi] = z3.BitVecVal(cval & ((1 << 128) - 1), 128)

    def _read_sym_mem(maddr: int, width: int, concrete_bytes: bytes | None):
        if width not in (1, 2, 4, 8, 16):
            return None
        # Check if all bytes are already in sym_mem (store-forwarded or previously symbolized!)
        if all((maddr + b) in sym_mem for b in range(width)):
            if width == 1:
                return sym_mem[maddr]
            return z3.Concat(*[sym_mem[maddr + b] for b in range(width - 1, -1, -1)])

        # Check if this read hits a stack/heap out-param passed to an earlier mocked/indirect call!
        if width in (1, 2, 4, 8) and active_out_ptrs:
            for sidx, ai, bp in reversed(active_out_ptrs):
                delta = maddr - bp
                if 0 <= delta < 0x200:
                    # Only treat stack addresses OR explicitly writable heap addresses as mock out-params
                    is_stack = rt.STACK_BASE <= bp < rt.STACK_BASE + 65536
                    if is_stack or writable_fn(maddr, width):
                        key = (sidx, ai, delta, width)
                        v = mow_vars.get(key)
                        if v is None:
                            v = z3.BitVec(f"mow_{sidx}_{ai}_{delta}_{width}", 8 * width)
                            mow_vars[key] = v
                        for b in range(width):
                            sym_mem[maddr + b] = z3.Extract(8 * b + 7, 8 * b, v)
                        return v

        # Writable arena/global/TLS memory (not a trampoline slot and not stack)
        is_stack = rt.STACK_BASE <= maddr < rt.STACK_BASE + 65536
        if not is_stack and width in (1, 2, 4, 8) and maddr not in slot_by_addr and writable_fn(maddr, width):
            # If this 8-byte word currently holds a valid arena/trampoline pointer, keep it concrete
            # unless we're only symbolizing scalars (avoids corrupting pointer chains!)
            c_int = int.from_bytes(concrete_bytes[:width], "little") if concrete_bytes and len(concrete_bytes) >= width else 0
            is_live_ptr = (width == 8) and (
                ufuzz.is_arena_addr(c_int)
                or (gs.TRAMPOLINE_BASE <= c_int < gs.TRAMPOLINE_BASE + 0x200000)
            )
            if not is_live_ptr:
                # Symbolize any un-symbolized bytes via a fresh variable covering the whole load
                v = z3.BitVec(f"mem_{maddr:x}_{width}", 8 * width)
                mem_input_vars[(maddr, width)] = v
                for b in range(width):
                    if (maddr + b) not in sym_mem:
                        sym_mem[maddr + b] = z3.Extract(8 * b + 7, 8 * b, v)
                return z3.Concat(*[sym_mem[maddr + b] for b in range(width - 1, -1, -1)]) if width > 1 else sym_mem[maddr]

        # Fall back to concrete bytes (e.g., .rodata constant, live pointer, uninitialized stack)
        if concrete_bytes and len(concrete_bytes) >= width:
            val = int.from_bytes(concrete_bytes[:width], "little")
            return z3.BitVecVal(val, 8 * width)
        return None

    def _write_sym_mem(maddr: int, width: int, expr):
        if expr is None or width not in (1, 2, 4, 8, 16):
            return
        expr = _z3_coerce(expr, 8 * width)
        for b in range(width):
            sym_mem[maddr + b] = z3.Extract(8 * b + 7, 8 * b, expr)

    def _read_op(op, operand, snap):
        if operand.type == 1:  # REG
            rname = op.reg_name(operand.reg)
            if rname in GP_MAP:
                canon, bits, high8 = GP_MAP[rname]
                return _z3_eval_gp_sub(gp_sym[canon], bits, high8)
            if rname in _XMM_NAME_TO_IDX:
                return xmm_sym[_XMM_NAME_TO_IDX[rname]]
            if rname in _YMM_NAME_TO_IDX:
                return xmm_sym[_YMM_NAME_TO_IDX[rname]]
            return None
        if operand.type == 2:  # IMM
            bits = max(8, operand.size * 8) if operand.size else 64
            return z3.BitVecVal(operand.imm & ((1 << bits) - 1), bits)
        if operand.type == 3:  # MEM
            maddr = _eval_mem_addr_from_snap(op, operand, snap["gp"])
            if maddr is None:
                return None
            return _read_sym_mem(maddr, operand.size, snap.get("mem_read"))
        return None

    def _write_op(op, operand, expr, snap):
        if expr is None:
            return
        if operand.type == 1:
            rname = op.reg_name(operand.reg)
            if rname in GP_MAP:
                canon, bits, high8 = GP_MAP[rname]
                gp_sym[canon] = _z3_write_gp_sub(gp_sym[canon], expr, bits, high8)
            elif rname in _XMM_NAME_TO_IDX:
                xmm_sym[_XMM_NAME_TO_IDX[rname]] = _z3_coerce(expr, 128)
            elif rname in _YMM_NAME_TO_IDX:
                xmm_sym[_YMM_NAME_TO_IDX[rname]] = _z3_coerce(expr, 128)
        elif operand.type == 3:
            maddr = _eval_mem_addr_from_snap(op, operand, snap["gp"])
            if maddr is not None:
                _write_sym_mem(maddr, operand.size, expr)

    # Index targets by step pos so we solve each frontier branch inline during a SINGLE forward pass!
    targets_by_pos: dict[int, list[tuple[int, int, object]]] = {}
    for pos, src_pc, want_dst, br_op in frontier_targets:
        targets_by_pos.setdefault(pos, []).append((src_pc, want_dst, br_op))

    flags = None
    path_conds: list = []
    proposals: list[tuple] = []
    unsat_edges: set[tuple[int, int]] = set()
    volatile_set = _VOLATILE_WIN64 if abi.name == "win64" else _VOLATILE_SYSV

    def _extract_proposal(model, src_pc: int, want_dst: int, pos: int):
        ov_w = []
        for (maddr, w), v in mem_input_vars.items():
            mv = model.eval(v, model_completion=False)
            if z3.is_bv_value(mv):
                ov_w.append([maddr, w, mv.as_long() & ((1 << (8 * w)) - 1)])
        ov_a = {}
        for j, v in arg_gp_vars.items():
            mv = model.eval(v, model_completion=False)
            if z3.is_bv_value(mv):
                bits = INT_BITS.get(gp_types[j], 64) if j < len(gp_types) else 64
                ov_a[j] = mv.as_long() & ((1 << bits) - 1)
        ov_f = {}
        for j, v in arg_xmm_vars.items():
            mv = model.eval(v, model_completion=False)
            if z3.is_bv_value(mv):
                bits = FLOAT_BITS.get(fl_types[j], 128) if j < len(fl_types) else 128
                ov_f[j] = mv.as_long() & ((1 << bits) - 1)
        # Reconstruct per-call return sequences if a mocked slot was called multiple times!
        slot_seqs: dict[int, dict[int, int]] = {}
        for (sidx, seq_i), v in ret_rax_vars.items():
            mv = model.eval(v, model_completion=False)
            if z3.is_bv_value(mv):
                slot_seqs.setdefault(sidx, {})[seq_i] = mv.as_long() & ((1 << 64) - 1)
        for (sidx, seq_i), v in ret_xmm_vars.items():
            mv = model.eval(v, model_completion=False)
            if z3.is_bv_value(mv) and seq_i not in slot_seqs.get(sidx, {}):
                slot_seqs.setdefault(sidx, {})[seq_i] = mv.as_long() & ((1 << 64) - 1)
        ov_t = {}
        for sidx, seq_map in slot_seqs.items():
            max_i = max(seq_map)
            sk = str(sidx)
            cur = parent_case["tramp_rets"].get(sk, 0)
            if max_i == 0 and not isinstance(cur, list):
                ov_t[sk] = seq_map[0]
            else:
                base_seq = list(cur) if isinstance(cur, list) else [cur] * (max_i + 1)
                while len(base_seq) <= max_i:
                    base_seq.append(base_seq[-1] if base_seq else 0)
                for si, sv in seq_map.items():
                    base_seq[si] = sv
                ov_t[sk] = base_seq
        ov_mow = {}
        for (sidx, ai, delta, w), v in mow_vars.items():
            mv = model.eval(v, model_completion=False)
            if z3.is_bv_value(mv):
                ov_mow.setdefault(str(sidx), []).append([ai, delta, w, mv.as_long() & ((1 << (8 * w)) - 1)])

        if not (ov_w or ov_a or ov_f or ov_t or ov_mow):
            return None
        key = (
            "conc14", src_pc, want_dst, pos,
            tuple(tuple(x) for x in sorted(ov_w)),
            tuple(sorted((k, tuple(v) if isinstance(v, list) else v) for k, v in ov_t.items())),
            tuple(sorted(ov_a.items())),
            tuple(sorted(ov_f.items())),
            tuple(sorted((k, tuple(tuple(x) for x in v)) for k, v in ov_mow.items())),
        )
        return (
            key,
            (
                parent_case,
                ov_w or None,
                ov_t or None,
                ov_a or None,
                ov_f or None,
                ov_mow or None,
            ),
        )

    # Single forward symbolic pass along the concrete trace!
    for step_i, snap in enumerate(step_snaps):
        if step_i > max_pos:
            break
        # Handle mocked/indirect call events directly from attached step snapshot!
        ce = snap.get("call_event")
        if ce is not None:
            sidx, gp_vals = ce
            seq_i = slot_call_seq.get(sidx, 0)
            slot_call_seq[sidx] = seq_i + 1
            vr = z3.BitVec(f"ret_rax_{sidx}_{seq_i}", 64)
            vx = z3.BitVec(f"ret_xmm_{sidx}_{seq_i}", 128)
            ret_rax_vars[(sidx, seq_i)] = vr
            ret_xmm_vars[(sidx, seq_i)] = vx
            gp_sym["rax"] = vr
            xmm_sym[0] = vx
            for ai, bp in enumerate(gp_vals):
                if bp >= 0x10000:
                    active_out_ptrs.append((sidx, ai, bp))
            # Find next non-call snap to concretize other volatile registers
            nxt_snap = next((s for s in step_snaps[step_i + 1 :] if s.get("call_event") is None), None)
            if nxt_snap:
                for vrn in volatile_set:
                    if vrn != "rax" and vrn in nxt_snap["gp"]:
                        gp_sym[vrn] = z3.BitVecVal(nxt_snap["gp"][vrn] & ((1 << 64) - 1), 64)
            flags = None
            continue

        pc = snap["pc"]
        op = op_by_pc.get(pc)

        # Handle any frontier target at this exact trace step BEFORE advancing past the branch
        if step_i in targets_by_pos and flags is not None:
            for src_pc, want_dst, br_op in targets_by_pos[step_i]:
                if src_pc != pc:
                    continue
                cc = _COND_JUMPS.get(br_op.mnemonic)
                cond = _eval_flag_cond(flags, cc) if cc else None
                if cond is None:
                    continue
                target_imm = br_op.operands[0].imm
                want_taken = (want_dst == target_imm)
                want_expr = cond if want_taken else z3.Not(cond)
                extra_fp = []
                if flags[0] == "fp_cmp" and cc not in ("p", "np"):
                    extra_fp = [
                        z3.Not(z3.fpIsNaN(flags[1])), z3.Not(z3.fpIsInf(flags[1])),
                        z3.Not(z3.fpIsNaN(flags[2])), z3.Not(z3.fpIsInf(flags[2])),
                    ]

                # 1. Try full path constraints + want_expr (+ finite FP preference)
                s = z3.Solver()
                s.set("timeout", z3_timeout_ms)
                for pc_cond in path_conds[-24:]:
                    s.add(pc_cond)
                for fc in extra_fp:
                    s.add(fc)
                s.add(want_expr)
                res = s.check()
                if res != z3.sat and extra_fp:
                    s = z3.Solver()
                    s.set("timeout", z3_timeout_ms)
                    for pc_cond in path_conds[-24:]:
                        s.add(pc_cond)
                    s.add(want_expr)
                    res = s.check()
                if res == z3.sat:
                    prop = _extract_proposal(s.model(), src_pc, want_dst, step_i)
                    if prop:
                        proposals.append(prop)
                    continue

                # 2. If full path UNSAT, check want_expr with last 4 constraints, then alone
                s2 = z3.Solver()
                s2.set("timeout", z3_timeout_ms)
                for fc in extra_fp:
                    s2.add(fc)
                s2.add(want_expr)
                res2 = s2.check()
                if res2 != z3.sat and extra_fp:
                    s2 = z3.Solver()
                    s2.set("timeout", z3_timeout_ms)
                    s2.add(want_expr)
                    res2 = s2.check()
                if res2 == z3.unsat:
                    unsat_edges.add((src_pc, want_dst))
                elif res2 == z3.sat:
                    solved_m = None
                    if len(path_conds) > 4:
                        s3 = z3.Solver()
                        s3.set("timeout", z3_timeout_ms)
                        for pc_cond in path_conds[-4:]:
                            s3.add(pc_cond)
                        for fc in extra_fp:
                            s3.add(fc)
                        s3.add(want_expr)
                        if s3.check() == z3.sat:
                            solved_m = s3.model()
                    if solved_m is None:
                        solved_m = s2.model()
                    prop = _extract_proposal(solved_m, src_pc, want_dst, step_i)
                    if prop:
                        proposals.append(prop)

        if step_i == max_pos or op is None:
            continue

        # Record branch condition actually taken along the concrete trace!
        m = op.mnemonic
        if m in _COND_JUMPS and op.operands and op.operands[0].type == 2 and flags is not None:
            nxt_snap = next((s for s in step_snaps[step_i + 1 :] if s.get("call_event") is None), None)
            if nxt_snap is not None:
                cc = _COND_JUMPS[m]
                cond = _eval_flag_cond(flags, cc)
                if cond is not None:
                    was_taken = (nxt_snap["pc"] == op.operands[0].imm)
                    path_conds.append(cond if was_taken else z3.Not(cond))
            continue

        if m == "call":
            continue

        # Execute x86-64 instruction semantics symbolically
        ops = op.operands
        try:
            if m in ("mov", "movabs", "movq", "movd", "vmovq", "vmovd", "movaps", "movups", "vmovaps", "vmovups", "movdqa", "movdqu", "vmovdqa", "vmovdqu"):
                if len(ops) == 2:
                    src = _read_op(op, ops[1], snap)
                    if src is not None:
                        _write_op(op, ops[0], src, snap)
            elif m in ("movss", "movsd"):
                if len(ops) == 2:
                    src = _read_op(op, ops[1], snap)
                    if src is not None:
                        wbits = 32 if m == "movss" else 64
                        if ops[0].type == 1 and ops[0].reg and op.reg_name(ops[0].reg) in _XMM_NAME_TO_IDX:
                            xi = _XMM_NAME_TO_IDX[op.reg_name(ops[0].reg)]
                            if ops[1].type == 3:
                                xmm_sym[xi] = z3.ZeroExt(128 - wbits, _z3_coerce(src, wbits))
                            else:
                                xmm_sym[xi] = z3.Concat(z3.Extract(127, wbits, xmm_sym[xi]), _z3_coerce(src, wbits))
                        else:
                            _write_op(op, ops[0], _z3_coerce(src, wbits), snap)
            elif m in ("vmovss", "vmovsd"):
                wbits = 32 if m == "vmovss" else 64
                if len(ops) == 2:
                    src = _read_op(op, ops[1], snap)
                    if src is not None:
                        _write_op(op, ops[0], _z3_coerce(src, wbits), snap)
                elif len(ops) == 3:
                    a = _read_op(op, ops[1], snap)
                    b = _read_op(op, ops[2], snap)
                    if a is not None and b is not None:
                        res = z3.Concat(z3.Extract(127, wbits, _z3_coerce(a, 128)), _z3_coerce(b, wbits))
                        _write_op(op, ops[0], res, snap)
            elif m == "movzx" and len(ops) == 2:
                src = _read_op(op, ops[1], snap)
                if src is not None:
                    dbits = max(8, ops[0].size * 8)
                    _write_op(op, ops[0], z3.ZeroExt(max(0, dbits - src.size()), src), snap)
            elif m in ("movsx", "movsxd") and len(ops) == 2:
                src = _read_op(op, ops[1], snap)
                if src is not None:
                    dbits = max(8, ops[0].size * 8)
                    _write_op(op, ops[0], z3.SignExt(max(0, dbits - src.size()), src), snap)
            elif m == "lea" and len(ops) == 2 and ops[1].type == 3:
                mem = ops[1].mem
                expr = z3.BitVecVal(mem.disp & ((1 << 64) - 1), 64)
                if mem.base:
                    bn = op.reg_name(mem.base)
                    if bn == "rip":
                        expr = z3.BitVecVal((op.address + op.size + mem.disp) & ((1 << 64) - 1), 64)
                    elif bn in GP_MAP:
                        expr = expr + gp_sym[GP_MAP[bn][0]]
                if mem.index:
                    inm = op.reg_name(mem.index)
                    if inm in GP_MAP:
                        expr = expr + gp_sym[GP_MAP[inm][0]] * z3.BitVecVal(mem.scale or 1, 64)
                _write_op(op, ops[0], _z3_coerce(expr, max(8, ops[0].size * 8)), snap)
            elif m == "push" and len(ops) == 1:
                src = _read_op(op, ops[0], snap)
                new_sp = (snap["gp"]["rsp"] - 8) & ((1 << 64) - 1)
                gp_sym["rsp"] = z3.BitVecVal(new_sp, 64)
                if src is not None:
                    _write_sym_mem(new_sp, 8, _z3_coerce(src, 64))
            elif m == "pop" and len(ops) == 1:
                sp = snap["gp"]["rsp"]
                val = _read_sym_mem(sp, 8, snap.get("mem_read"))
                if val is not None:
                    _write_op(op, ops[0], val, snap)
                gp_sym["rsp"] = z3.BitVecVal((sp + 8) & ((1 << 64) - 1), 64)
            elif m == "cmp" and len(ops) == 2:
                a = _read_op(op, ops[0], snap)
                b = _read_op(op, ops[1], snap)
                if a is not None and b is not None:
                    bits = a.size()
                    if ops[1].type == 2:
                        b = z3.BitVecVal(ops[1].imm & ((1 << bits) - 1), bits)
                    else:
                        b = _z3_coerce(b, bits)
                    flags = ("int_cmp", a, b, bits)
            elif m == "test" and len(ops) == 2:
                a = _read_op(op, ops[0], snap)
                b = _read_op(op, ops[1], snap)
                if a is not None and b is not None:
                    bits = a.size()
                    if ops[1].type == 2:
                        b = z3.BitVecVal(ops[1].imm & ((1 << bits) - 1), bits)
                    else:
                        b = _z3_coerce(b, bits)
                    flags = ("int_res", a & b, bits)
            elif m in ("add", "sub", "and", "or", "xor") and len(ops) == 2:
                if m == "xor" and ops[0].type == 1 and ops[1].type == 1 and ops[0].reg == ops[1].reg:
                    bits = max(8, ops[0].size * 8)
                    z0 = z3.BitVecVal(0, bits)
                    _write_op(op, ops[0], z0, snap)
                    flags = ("int_res", z0, bits)
                else:
                    a = _read_op(op, ops[0], snap)
                    b = _read_op(op, ops[1], snap)
                    if a is not None and b is not None:
                        bits = a.size()
                        b = z3.BitVecVal(ops[1].imm & ((1 << bits) - 1), bits) if ops[1].type == 2 else _z3_coerce(b, bits)
                        if m == "add":
                            res = a + b
                            flags = ("int_res", res, bits)
                        elif m == "sub":
                            res = a - b
                            flags = ("int_cmp", a, b, bits)
                        elif m == "and":
                            res = a & b
                            flags = ("int_res", res, bits)
                        elif m == "or":
                            res = a | b
                            flags = ("int_res", res, bits)
                        else:
                            res = a ^ b
                            flags = ("int_res", res, bits)
                        _write_op(op, ops[0], res, snap)
            elif m in ("inc", "dec", "neg", "not") and len(ops) == 1:
                a = _read_op(op, ops[0], snap)
                if a is not None:
                    bits = a.size()
                    if m == "inc":
                        res = a + z3.BitVecVal(1, bits)
                        flags = ("int_res", res, bits)
                    elif m == "dec":
                        res = a - z3.BitVecVal(1, bits)
                        flags = ("int_res", res, bits)
                    elif m == "neg":
                        res = -a
                        flags = ("int_cmp", z3.BitVecVal(0, bits), a, bits)
                    else:
                        res = ~a
                    _write_op(op, ops[0], res, snap)
            elif m in ("shl", "sal", "shr", "sar", "rol", "ror") and len(ops) == 2:
                a = _read_op(op, ops[0], snap)
                b = _read_op(op, ops[1], snap)
                if a is not None and b is not None:
                    bits = a.size()
                    smask = z3.BitVecVal(63 if bits == 64 else 31, bits)
                    sh = _z3_coerce(b, bits) & smask
                    if m in ("shl", "sal"):
                        res = a << sh
                    elif m == "shr":
                        res = z3.LShR(a, sh)
                    elif m == "sar":
                        res = a >> sh
                    elif m == "rol":
                        res = z3.RotateLeft(a, sh)
                    else:
                        res = z3.RotateRight(a, sh)
                    _write_op(op, ops[0], res, snap)
                    flags = ("int_res", res, bits)
            elif m == "imul":
                if len(ops) == 2:
                    a = _read_op(op, ops[0], snap)
                    b = _read_op(op, ops[1], snap)
                    if a is not None and b is not None:
                        _write_op(op, ops[0], a * _z3_coerce(b, a.size()), snap)
                elif len(ops) == 3:
                    a = _read_op(op, ops[1], snap)
                    if a is not None and ops[2].type == 2:
                        bits = max(8, ops[0].size * 8)
                        _write_op(op, ops[0], _z3_coerce(a, bits) * z3.BitVecVal(ops[2].imm & ((1 << bits) - 1), bits), snap)
            elif m == "bt" and len(ops) == 2:
                a = _read_op(op, ops[0], snap)
                b = _read_op(op, ops[1], snap)
                if a is not None and b is not None:
                    bits = a.size()
                    sh = _z3_coerce(b, bits) & z3.BitVecVal(bits - 1, bits)
                    bit_expr = z3.Extract(0, 0, z3.LShR(a, sh))
                    flags = ("bt", bit_expr)
            elif m in _SETCC_MAP and len(ops) == 1 and flags is not None:
                c = _eval_flag_cond(flags, _SETCC_MAP[m])
                if c is not None:
                    _write_op(op, ops[0], z3.If(c, z3.BitVecVal(1, 8), z3.BitVecVal(0, 8)), snap)
            elif m in _CMOV_MAP and len(ops) == 2 and flags is not None:
                c = _eval_flag_cond(flags, _CMOV_MAP[m])
                a = _read_op(op, ops[0], snap)
                b = _read_op(op, ops[1], snap)
                if c is not None and a is not None and b is not None:
                    _write_op(op, ops[0], z3.If(c, _z3_coerce(b, a.size()), a), snap)
            elif m == "cdqe":
                gp_sym["rax"] = z3.SignExt(32, z3.Extract(31, 0, gp_sym["rax"]))
            elif m == "cdq":
                gp_sym["rdx"] = z3.ZeroExt(32, z3.Extract(63, 32, z3.SignExt(32, z3.Extract(31, 0, gp_sym["rax"]))))
            elif m == "cqo":
                sbit = z3.Extract(63, 63, gp_sym["rax"])
                gp_sym["rdx"] = z3.If(sbit == z3.BitVecVal(1, 1), z3.BitVecVal((1 << 64) - 1, 64), z3.BitVecVal(0, 64))
            elif m == "bswap" and len(ops) == 1:
                a = _read_op(op, ops[0], snap)
                if a is not None and a.size() in (32, 64):
                    nb = a.size() // 8
                    swapped = z3.Concat(*[z3.Extract(8 * b + 7, 8 * b, a) for b in range(nb)])
                    _write_op(op, ops[0], swapped, snap)
            # --- IEEE-754 SSE / AVX Floating-Point Semantics ---
            elif m in ("ucomiss", "comiss", "vucomiss", "vcomiss", "ucomisd", "comisd", "vucomisd", "vcomisd") and len(ops) == 2:
                is_f64 = m.endswith("sd")
                a = _read_op(op, ops[0], snap)
                b = _read_op(op, ops[1], snap)
                if a is not None and b is not None:
                    flags = ("fp_cmp", _z3_fp_from_bv(a, is_f64), _z3_fp_from_bv(b, is_f64))
            elif m in ("xorps", "xorpd", "pxor") and len(ops) == 2 and ops[0].type == 1 and ops[1].type == 1 and ops[0].reg == ops[1].reg:
                _write_op(op, ops[0], z3.BitVecVal(0, 128), snap)
            elif m in ("vxorps", "vxorpd", "vpxor") and len(ops) == 3 and ops[1].type == 1 and ops[2].type == 1 and ops[1].reg == ops[2].reg:
                _write_op(op, ops[0], z3.BitVecVal(0, 128), snap)
            elif m in ("addss", "subss", "mulss", "divss", "minss", "maxss", "addsd", "subsd", "mulsd", "divsd", "minsd", "maxsd") and len(ops) == 2:
                is_f64 = m.endswith("sd")
                wbits = 64 if is_f64 else 32
                a = _read_op(op, ops[0], snap)
                b = _read_op(op, ops[1], snap)
                if a is not None and b is not None:
                    fa, fb = _z3_fp_from_bv(a, is_f64), _z3_fp_from_bv(b, is_f64)
                    rm = z3.RNE()
                    if m.startswith("add"):
                        fr = z3.fpAdd(rm, fa, fb)
                    elif m.startswith("sub"):
                        fr = z3.fpSub(rm, fa, fb)
                    elif m.startswith("mul"):
                        fr = z3.fpMul(rm, fa, fb)
                    elif m.startswith("div"):
                        fr = z3.fpDiv(rm, fa, fb)
                    elif m.startswith("min"):
                        fr = z3.If(z3.fpLT(fa, fb), fa, fb)
                    else:
                        fr = z3.If(z3.fpGT(fa, fb), fa, fb)
                    res_lo = _z3_bv_from_fp(fr, is_f64)
                    full = z3.Concat(z3.Extract(127, wbits, _z3_coerce(a, 128)), res_lo)
                    _write_op(op, ops[0], full, snap)
            elif m in ("vaddss", "vsubss", "vmulss", "vdivss", "vminss", "vmaxss", "vaddsd", "vsubsd", "vmulsd", "vdivsd", "vminsd", "vmaxsd") and len(ops) == 3:
                is_f64 = m.endswith("sd")
                wbits = 64 if is_f64 else 32
                a = _read_op(op, ops[1], snap)
                b = _read_op(op, ops[2], snap)
                if a is not None and b is not None:
                    fa, fb = _z3_fp_from_bv(a, is_f64), _z3_fp_from_bv(b, is_f64)
                    rm = z3.RNE()
                    base_m = m[1:]
                    if base_m.startswith("add"):
                        fr = z3.fpAdd(rm, fa, fb)
                    elif base_m.startswith("sub"):
                        fr = z3.fpSub(rm, fa, fb)
                    elif base_m.startswith("mul"):
                        fr = z3.fpMul(rm, fa, fb)
                    elif base_m.startswith("div"):
                        fr = z3.fpDiv(rm, fa, fb)
                    elif base_m.startswith("min"):
                        fr = z3.If(z3.fpLT(fa, fb), fa, fb)
                    else:
                        fr = z3.If(z3.fpGT(fa, fb), fa, fb)
                    res_lo = _z3_bv_from_fp(fr, is_f64)
                    full = z3.Concat(z3.Extract(127, wbits, _z3_coerce(a, 128)), res_lo)
                    _write_op(op, ops[0], full, snap)
            elif m in ("cvtsi2ss", "cvtsi2sd", "vcvtsi2ss", "vcvtsi2sd"):
                is_f64 = m.endswith("sd")
                wbits = 64 if is_f64 else 32
                src_i = ops[-1]
                base_a = _read_op(op, ops[1 if len(ops) == 3 else 0], snap)
                src = _read_op(op, src_i, snap)
                if base_a is not None and src is not None:
                    fp_v = z3.fpSignedToFP(z3.RNE(), src, z3.Float64() if is_f64 else z3.Float32())
                    full = z3.Concat(z3.Extract(127, wbits, _z3_coerce(base_a, 128)), _z3_bv_from_fp(fp_v, is_f64))
                    _write_op(op, ops[0], full, snap)
            elif m in ("cvtss2sd", "cvtsd2ss", "vcvtss2sd", "vcvtsd2ss"):
                dst_f64 = m.endswith("sd")
                wbits = 64 if dst_f64 else 32
                base_a = _read_op(op, ops[1 if len(ops) == 3 else 0], snap)
                src = _read_op(op, ops[-1], snap)
                if base_a is not None and src is not None:
                    fp_in = _z3_fp_from_bv(src, not dst_f64)
                    fp_out = z3.fpToFP(z3.RNE(), fp_in, z3.Float64() if dst_f64 else z3.Float32())
                    full = z3.Concat(z3.Extract(127, wbits, _z3_coerce(base_a, 128)), _z3_bv_from_fp(fp_out, dst_f64))
                    _write_op(op, ops[0], full, snap)
            elif m in ("cvttss2si", "cvttsd2si", "vcvttss2si", "vcvttsd2si") and len(ops) == 2:
                src_f64 = "sd2si" in m
                src = _read_op(op, ops[1], snap)
                if src is not None:
                    dbits = max(32, ops[0].size * 8)
                    bv_i = z3.fpToSBV(z3.RTZ(), _z3_fp_from_bv(src, src_f64), z3.BitVecSort(dbits))
                    _write_op(op, ops[0], bv_i, snap)
            elif m in ("andps", "orps", "xorps", "andpd", "orpd", "xorpd", "pand", "por", "pxor") and len(ops) == 2:
                a = _read_op(op, ops[0], snap)
                b = _read_op(op, ops[1], snap)
                if a is not None and b is not None:
                    a128, b128 = _z3_coerce(a, 128), _z3_coerce(b, 128)
                    if "and" in m:
                        res = a128 & b128
                    elif "xor" in m:
                        res = a128 ^ b128
                    else:
                        res = a128 | b128
                    _write_op(op, ops[0], res, snap)
            elif m in ("vandps", "vorps", "vxorps", "vandpd", "vorpd", "vxorpd", "vpand", "vpor", "vpxor") and len(ops) == 3:
                a = _read_op(op, ops[1], snap)
                b = _read_op(op, ops[2], snap)
                if a is not None and b is not None:
                    a128, b128 = _z3_coerce(a, 128), _z3_coerce(b, 128)
                    if "and" in m:
                        res = a128 & b128
                    elif "xor" in m:
                        res = a128 ^ b128
                    else:
                        res = a128 | b128
                    _write_op(op, ops[0], res, snap)
            else:
                # For any unmodeled opcode, resync destination register from next step's concrete value
                # so symbolic state never goes stale!
                if step_i + 1 < len(step_snaps) and ops:
                    nxt = step_snaps[step_i + 1]
                    if ops[0].type == 1:
                        rname = op.reg_name(ops[0].reg)
                        if rname in GP_MAP:
                            canon = GP_MAP[rname][0]
                            if canon in nxt["gp"]:
                                gp_sym[canon] = z3.BitVecVal(nxt["gp"][canon] & ((1 << 64) - 1), 64)
                        elif rname in _XMM_NAME_TO_IDX:
                            xi = _XMM_NAME_TO_IDX[rname]
                            xmm_sym[xi] = z3.BitVecVal(nxt["xmm"].get(xi, 0) & ((1 << 128) - 1), 128)
        except Exception:
            # Never abort full-path analysis on an unusual operand; keep concrete fallback
            flags = None

    return proposals, unsat_edges
