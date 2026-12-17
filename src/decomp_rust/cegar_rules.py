"""Hot-swappable CEGAR Repair Rule Plugin Module (Layer-2 Harness Architect target).

SAFETY CONTRACT:
  - This file is the ONLY code module that the autonomous Harness Architect
    (`cegar_architect.py`) is permitted to modify.
  - Every hook is called from `cegar_harness.py` inside a fail-safe `try/except`
    and NEVER modifies frozen replay runners (`replay_runtime.py`, `general_synth.py`,
    `gen7..15_synth.py`, `vex_emu.py`, `universal_vex.py`, etc.).
  - Every candidate edit MUST pass all 4 gates in `cegar_architect.py`:
      1. Frozen-runner SHA drift guard == 0 drift
      2. `tests/test_synth_golden.py` == 7/7 PASSED (soundness + zero revision drift)
      3. Target-cluster unlock benchmark + `project.reject_control()` mutation check
      4. Discovery speed budget guard
"""
from __future__ import annotations

from unicorn import (
    UC_MEM_FETCH_UNMAPPED,
    UC_MEM_READ_UNMAPPED,
    UC_MEM_WRITE_UNMAPPED,
    x86_const as X,
)

if __package__:
    from . import general_synth as gs, replay_runtime as rrt
else:
    import general_synth as gs, replay_runtime as rrt

RULE_VERSION = 4

_MASK64 = (1 << 64) - 1
_ARG_REGS = (
    X.UC_X86_REG_RDI,
    X.UC_X86_REG_RSI,
    X.UC_X86_REG_RDX,
    X.UC_X86_REG_RCX,
    X.UC_X86_REG_R8,
    X.UC_X86_REG_R9,
)
_ARG_NAMES = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
_GP64 = frozenset((
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
))
_CALLER_SAVED = ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11")
_SUBREG_TO_64 = {
    "eax": "rax", "ax": "rax", "al": "rax", "ah": "rax",
    "ebx": "rbx", "bx": "rbx", "bl": "rbx", "bh": "rbx",
    "ecx": "rcx", "cx": "rcx", "cl": "rcx", "ch": "rcx",
    "edx": "rdx", "dx": "rdx", "dl": "rdx", "dh": "rdx",
    "esi": "rsi", "si": "rsi", "sil": "rsi",
    "edi": "rdi", "di": "rdi", "dil": "rdi",
    "ebp": "rbp", "bp": "rbp", "bpl": "rbp",
    "esp": "rsp", "sp": "rsp", "spl": "rsp",
    "r8d": "r8", "r8w": "r8", "r8b": "r8",
    "r9d": "r9", "r9w": "r9", "r9b": "r9",
    "r10d": "r10", "r10w": "r10", "r10b": "r10",
    "r11d": "r11", "r11w": "r11", "r11b": "r11",
    "r12d": "r12", "r12w": "r12", "r12b": "r12",
    "r13d": "r13", "r13w": "r13", "r13b": "r13",
    "r14d": "r14", "r14w": "r14", "r14b": "r14",
    "r15d": "r15", "r15w": "r15", "r15b": "r15",
}
_REG_NAME_TO_UC = {
    "rax": X.UC_X86_REG_RAX, "rbx": X.UC_X86_REG_RBX, "rcx": X.UC_X86_REG_RCX,
    "rdx": X.UC_X86_REG_RDX, "rsi": X.UC_X86_REG_RSI, "rdi": X.UC_X86_REG_RDI,
    "rbp": X.UC_X86_REG_RBP, "rsp": X.UC_X86_REG_RSP, "r8": X.UC_X86_REG_R8,
    "r9": X.UC_X86_REG_R9, "r10": X.UC_X86_REG_R10, "r11": X.UC_X86_REG_R11,
    "r12": X.UC_X86_REG_R12, "r13": X.UC_X86_REG_R13, "r14": X.UC_X86_REG_R14,
    "r15": X.UC_X86_REG_R15,
}
_COND_JMPS = frozenset((
    "jne", "jnz", "je", "jz", "ja", "jb", "jg", "jl", "jge", "jle", "jae", "jbe", "jmp",
))
_NULL_LO = 0x10000
_NULL_HI = (1 << 64) - 0x10000


def _is_null_derived(addr: int) -> bool:
    return addr < _NULL_LO or addr >= _NULL_HI


def _parse_int(s: str):
    try:
        return int(s, 0)
    except ValueError:
        return None


def _reg64(name: str):
    if name in _GP64:
        return name
    return _SUBREG_TO_64.get(name)


def _parse_mem_op(op_s: str):
    lb = op_s.find("[")
    rb = op_s.find("]", lb + 1)
    if lb < 0 or rb < 0:
        return None
    prefix = op_s[:lb].strip().lower()
    if prefix.startswith("qword"):
        width = 8
    elif prefix.startswith("dword"):
        width = 4
    elif prefix.startswith("word"):
        width = 2
    elif prefix.startswith("byte"):
        width = 1
    else:
        width = 0
    inner = op_s[lb + 1 : rb].strip().lower()
    if "*" in inner:
        return None
    if " + " in inner:
        parts = inner.split(" + ")
        if len(parts) != 2:
            return None
        base = parts[0].strip()
        disp = _parse_int(parts[1].strip())
        if disp is None:
            return None
    elif " - " in inner:
        parts = inner.split(" - ")
        if len(parts) != 2:
            return None
        base = parts[0].strip()
        disp = _parse_int(parts[1].strip())
        if disp is None:
            return None
        disp = -disp
    else:
        base = inner
        disp = 0
    if base not in _GP64 and base != "rip":
        return None
    return (width, base, disp)


def _expr_depth(expr) -> int:
    d = 0
    cur = expr
    while cur is not None and cur[0] == "load":
        d += 1
        cur = cur[1]
    return d


def _trace_regs_until(op_by_pc: dict, pcs: list[int], stop_pc: int) -> dict:
    regs = {name: ("arg", i, 0) for i, name in enumerate(_ARG_NAMES)}
    stack = {}
    for pc in pcs:
        if pc >= stop_pc:
            break
        op = op_by_pc[pc]
        mn = op.mnemonic
        if mn == "call":
            for r in _CALLER_SAVED:
                regs[r] = None
            continue
        if "," not in op.op_str:
            if mn == "pop":
                dst = _reg64(op.op_str.strip().lower())
                if dst is not None:
                    regs[dst] = None
            continue
        lhs, rhs = [p.strip().lower() for p in op.op_str.split(",", 1)]
        if mn == "mov":
            if lhs in _GP64:
                if rhs in _GP64:
                    regs[lhs] = regs.get(rhs)
                else:
                    mem = _parse_mem_op(rhs)
                    if mem is not None and mem[0] == 8:
                        _w, base, disp = mem
                        if base == "rip":
                            gaddr = (op.address + op.size + disp) & _MASK64
                            regs[lhs] = ("load", ("global_addr", gaddr), 0)
                        elif base in ("rbp", "rsp") and (base, disp) in stack:
                            regs[lhs] = stack[(base, disp)]
                        else:
                            bexpr = regs.get(base)
                            if bexpr is not None and _expr_depth(bexpr) < 3:
                                regs[lhs] = ("load", bexpr, disp)
                            else:
                                regs[lhs] = None
                    else:
                        regs[lhs] = None
            else:
                dst64 = _reg64(lhs)
                if dst64 is not None:
                    regs[dst64] = None
                else:
                    mem = _parse_mem_op(lhs)
                    if mem is not None and mem[0] == 8 and mem[1] in ("rbp", "rsp"):
                        stack[(mem[1], mem[2])] = regs.get(rhs) if rhs in _GP64 else None
        elif mn == "lea" and lhs in _GP64:
            mem = _parse_mem_op(rhs)
            if mem is not None:
                _w, base, disp = mem
                if base == "rip":
                    regs[lhs] = ("global_addr", (op.address + op.size + disp) & _MASK64)
                else:
                    bexpr = regs.get(base)
                    if bexpr is not None and bexpr[0] == "arg":
                        regs[lhs] = ("arg", bexpr[1], bexpr[2] + disp)
                    else:
                        regs[lhs] = None
            else:
                regs[lhs] = None
        else:
            dst64 = _reg64(lhs)
            if dst64 is not None and mn not in ("cmp", "test"):
                regs[dst64] = None
    return regs


def _unwrap_loads(expr):
    offsets = []
    cur = expr
    while cur is not None and cur[0] == "load":
        offsets.append(cur[2])
        cur = cur[1]
    offsets.reverse()
    return cur, offsets


def _ensure_writable_slot(pager, ref, addr: int, width: int) -> bool:
    if _is_null_derived(addr):
        return False
    prot = pager._protected_pages
    if (addr & ~0xFFF) in prot or ((addr + width - 1) & ~0xFFF) in prot:
        return False
    if pager._writable(addr, width):
        return True
    if rrt.is_arena_addr(addr):
        ref.ensure_arena_page(addr)
    else:
        ref.ensure_global_page(addr)
    return pager._writable(addr, width)


def _seed_linked_list_search(ref, case: dict, pager) -> bool:
    op_by_pc = pager.op_by_pc
    args = case.get("args")
    if not op_by_pc or not args:
        return False
    pcs = sorted(op_by_pc)
    writes = case.setdefault("writes", [])
    existing_w8 = {
        w[0]: w[2]
        for w in writes
        if isinstance(w, (list, tuple)) and len(w) >= 3 and w[1] == 8 and w[2] != 0
    }

    for pc_j in pcs:
        op_j = op_by_pc[pc_j]
        if op_j.mnemonic not in _COND_JMPS:
            continue
        target_pc = _parse_int(op_j.op_str.strip())
        if target_pc is None or target_pc >= pc_j or (pc_j - target_pc) > 160:
            continue
        loop_ops = [op_by_pc[p] for p in pcs if target_pc <= p <= pc_j]
        if len(loop_ops) < 3:
            continue

        # Find pointer-chase load inside the loop: mov node_reg, qword ptr [base_reg + next_off]
        chase = None
        reg_copies = set()
        for lop in loop_ops:
            if lop.mnemonic == "mov" and "," in lop.op_str:
                l, r = [x.strip().lower() for x in lop.op_str.split(",", 1)]
                if l in _GP64 and r in _GP64:
                    reg_copies.add((l, r))
        for lop in loop_ops:
            if lop.mnemonic != "mov" or "," not in lop.op_str:
                continue
            l, r = [x.strip().lower() for x in lop.op_str.split(",", 1)]
            if l not in _GP64:
                continue
            mem = _parse_mem_op(r)
            if mem is None or mem[0] != 8:
                continue
            _w, base, next_off = mem
            if next_off < 0 or next_off > 0x200:
                continue
            if base == l or (base, l) in reg_copies:
                chase = (l, base, next_off, lop.address)
                break
        if chase is None:
            continue

        node_reg, init_reg, next_off, chase_pc = chase
        derived_addr = {node_reg: 0}
        derived_field = {}
        cmp_match = None
        for lop in loop_ops:
            if "," not in lop.op_str:
                continue
            l, r = [x.strip().lower() for x in lop.op_str.split(",", 1)]
            if lop.mnemonic == "lea" and l in _GP64:
                mem = _parse_mem_op(r)
                if mem is not None and mem[1] == node_reg and 0 <= mem[2] <= 0x200:
                    derived_addr[l] = mem[2]
            elif lop.mnemonic == "mov" and _reg64(l) is not None:
                mem = _parse_mem_op(r)
                if mem is not None and mem[1] == node_reg and mem[0] in (4, 8) and 0 <= mem[2] <= 0x200:
                    derived_field[_reg64(l)] = (mem[2], mem[0])
            elif lop.mnemonic == "cmp":
                # Case A: address comparison (node_reg + disp) vs arg_reg
                if l in derived_addr and r in _GP64:
                    cmp_match = ("addr", derived_addr[l], r, 8, lop.address)
                    break
                if r in derived_addr and l in _GP64:
                    cmp_match = ("addr", derived_addr[r], l, 8, lop.address)
                    break
                # Case B: node field comparison [node_reg + field_off] vs arg_reg
                ml = _parse_mem_op(l)
                mr = _parse_mem_op(r)
                if ml is not None and ml[1] == node_reg and ml[0] in (4, 8) and _reg64(r) is not None:
                    cmp_match = ("field", ml[2], _reg64(r), ml[0], lop.address)
                    break
                if mr is not None and mr[1] == node_reg and mr[0] in (4, 8) and _reg64(l) is not None:
                    cmp_match = ("field", mr[2], _reg64(l), mr[0], lop.address)
                    break
                l64, r64 = _reg64(l), _reg64(r)
                if l64 in derived_field and r64 is not None:
                    foff, fw = derived_field[l64]
                    cmp_match = ("field", foff, r64, fw, lop.address)
                    break
                if r64 in derived_field and l64 is not None:
                    foff, fw = derived_field[r64]
                    cmp_match = ("field", foff, l64, fw, lop.address)
                    break
        if cmp_match is None:
            continue

        kind, match_off, cmp_reg, cmp_w, cmp_pc = cmp_match
        regs = _trace_regs_until(op_by_pc, pcs, target_pc)
        cmp_expr = regs.get(cmp_reg)
        init_expr = regs.get(init_reg)
        if cmp_expr is None or cmp_expr[0] != "arg" or init_expr is None:
            continue
        cmp_arg_idx = cmp_expr[1]
        cmp_arg_disp = cmp_expr[2]
        if cmp_arg_idx < 0 or cmp_arg_idx >= len(args):
            continue

        chase_before_cmp = chase_pc < cmp_pc
        first_node_expr = ("load", init_expr, next_off) if chase_before_cmp else init_expr
        root_expr, load_offsets = _unwrap_loads(first_node_expr)
        if root_expr is None or len(load_offsets) > 3:
            continue
        if root_expr[0] == "arg":
            head_arg_idx, head_disp = root_expr[1], root_expr[2]
            if head_arg_idx < 0 or head_arg_idx >= len(args) or head_arg_idx == cmp_arg_idx:
                continue
            cur = (args[head_arg_idx] + head_disp) & _MASK64
        elif root_expr[0] == "global_addr":
            if not load_offsets:
                continue
            cur = root_expr[1]
        else:
            continue

        planned_writes = []
        ok = True
        for off in load_offsets:
            slot_addr = (cur + off) & _MASK64
            if slot_addr in existing_w8 and not _is_null_derived(existing_w8[slot_addr]):
                cur = existing_w8[slot_addr]
                continue
            if not _ensure_writable_slot(pager, ref, slot_addr, 8):
                ok = False
                break
            fresh = pager._alloc_fresh()
            if fresh is None:
                ok = False
                break
            planned_writes.append([slot_addr, 8, fresh])
            cur = fresh
        if not ok or _is_null_derived(cur):
            continue

        if kind == "addr":
            if not rrt.is_arena_addr(cur):
                continue
            for pw in planned_writes:
                writes.append(pw)
            args[cmp_arg_idx] = (cur + match_off - cmp_arg_disp) & _MASK64
            return True
        elif kind == "field":
            if match_off == next_off:
                continue
            field_addr = (cur + match_off) & _MASK64
            if not _ensure_writable_slot(pager, ref, field_addr, cmp_w):
                continue
            mask = _MASK64 if cmp_w == 8 else 0xFFFFFFFF
            val = (args[cmp_arg_idx] + cmp_arg_disp) & mask
            for pw in planned_writes:
                writes.append(pw)
            writes.append([field_addr, cmp_w, val])
            return True
    return False


def _patch_recent_zero_load8(pager, ref, case: dict) -> bool:
    loads = ref.recent_loads8
    if not loads:
        return False
    writes = case.setdefault("writes", [])
    patched_addrs = {
        w[0]
        for w in writes
        if isinstance(w, (list, tuple)) and len(w) >= 3 and w[1] == 8 and w[2] != 0
    }
    prot = pager._protected_pages
    for addr, val in reversed(loads):
        if val != 0 or addr in patched_addrs:
            continue
        if (addr & ~0xFFF) in prot or ((addr + 7) & ~0xFFF) in prot:
            continue
        if not pager._writable(addr, 8):
            continue
        fresh = pager._alloc_fresh()
        if fresh is None:
            return False
        replaced = False
        for i, w in enumerate(writes):
            if isinstance(w, (list, tuple)) and len(w) >= 3 and w[0] == addr and w[1] == 8:
                writes[i] = [addr, 8, fresh]
                replaced = True
                break
        if not replaced:
            writes.append([addr, 8, fresh])
        return True
    return False


def _has_null_reg_for_op(ref, last_op, is_call_op: bool) -> bool:
    if is_call_op:
        for reg in _ARG_REGS:
            try:
                rv = ref.vm.reg_read(reg)
            except Exception:
                continue
            if _is_null_derived(rv):
                return True
        return False
    try:
        if _is_null_derived(ref.vm.reg_read(X.UC_X86_REG_RAX)):
            return True
    except Exception:
        pass
    if last_op is not None:
        op_s = last_op.op_str.lower()
        mem = _parse_mem_op(op_s)
        if mem is not None and mem[1] in _REG_NAME_TO_UC:
            try:
                if _is_null_derived(ref.vm.reg_read(_REG_NAME_TO_UC[mem[1]])):
                    return True
            except Exception:
                pass
    return False


def _clone_case(case: dict) -> dict:
    c = dict(case)
    c["args"] = list(case.get("args", []))
    if "floats" in case:
        c["floats"] = list(case["floats"])
    c["writes"] = [list(w) for w in case.get("writes", [])]
    c["tramp_rets"] = {
        k: (list(v) if isinstance(v, list) else v)
        for k, v in case.get("tramp_rets", {}).items()
    }
    c["mock_out_writes"] = {
        k: [list(e) for e in v]
        for k, v in case.get("mock_out_writes", {}).items()
    }
    return c


def _first_call_div_idx(o1, o2):
    if not isinstance(o1, (tuple, list)) or not isinstance(o2, (tuple, list)):
        return None
    if len(o1) < 2 or len(o2) < 2:
        return None
    c1, c2 = o1[1], o2[1]
    if not isinstance(c1, (list, tuple)) or not isinstance(c2, (list, tuple)):
        return None
    n = min(len(c1), len(c2))
    for i in range(n):
        if c1[i] != c2[i]:
            return i
    if len(c1) != len(c2):
        return n
    return None


def _add_uncovered_zeros(existing_list: list, arg_idx: int, span: int) -> bool:
    if span <= 0:
        return False
    covered = set()
    for e in existing_list:
        if isinstance(e, (list, tuple)) and len(e) >= 3 and e[0] == arg_idx:
            for b in range(e[1], e[1] + e[2]):
                covered.add(b)
    added = False
    off = 0
    while off < span:
        if off in covered:
            off += 1
            continue
        run_end = off
        while run_end < span and run_end not in covered:
            run_end += 1
        cur = off
        while cur < run_end:
            rem = run_end - cur
            if rem >= 8:
                w = 8
            elif rem >= 4:
                w = 4
            elif rem >= 2:
                w = 2
            else:
                w = 1
            existing_list.append([arg_idx, cur, w, 0])
            cur += w
            added = True
        off = run_end
    return added


def _mow_signature(mow: dict) -> tuple:
    return tuple(
        (k, tuple(tuple(e) for e in sorted(v)))
        for k, v in sorted(mow.items())
    )


def pre_seed_case(ref, spec: dict, slots: list[dict], case: dict, pager) -> None:
    """Optional hook called right after initial seed creation (before first `play_and_repair`).
    May add safe `writes`, `tramp_rets`, `mock_out_writes`, `args`, or `floats` entries to `case`."""
    _ = (spec, slots)
    _seed_linked_list_search(ref, case, pager)


def on_fault(pager, ref, case: dict, fault, last_op, exc: Exception) -> bool:
    """Optional demand-pager recovery hook called inside `CegarDemandPager.play_and_repair`
    when built-in handlers did not already recover a Unicorn fault.

    Args:
      fault: 4-tuple `(access, faddr, fsz, fpc)` or `None`.
      last_op: Capstone `CsInsn` (`.mnemonic`, `.op_str`, `.address`) or `None`.
    Return True iff `case` (or mapped pages/slots on `ref`) was patched and execution
    should retry on the next hop.
    """
    is_call_op = last_op is not None and last_op.mnemonic in ("call", "jmp")
    is_rw_fault = False

    if fault is not None:
        access, faddr, _fsz, _fpc = fault
        if access in (UC_MEM_READ_UNMAPPED, UC_MEM_WRITE_UNMAPPED) and _is_null_derived(faddr):
            is_rw_fault = True
    else:
        err_s = str(exc).upper()
        if "READ_UNMAPPED" in err_s or "WRITE_UNMAPPED" in err_s:
            is_rw_fault = True

    if not is_rw_fault:
        return False

    if _patch_recent_zero_load8(pager, ref, case):
        return True

    if ref.recorded_calls and _has_null_reg_for_op(ref, last_op, is_call_op):
        tramp_rets = case.setdefault("tramp_rets", {})
        n_trace = len(ref.trace_log)
        for trace_idx, slot_idx, _gp in reversed(ref.recorded_calls):
            if n_trace - trace_idx > 32:
                break
            key = str(slot_idx)
            cur = tramp_rets.get(key)
            if cur is not None and cur != 0:
                continue
            fresh = pager._alloc_fresh()
            if fresh is None:
                return False
            tramp_rets[key] = fresh
            return True

    return False


def on_loop_bound(pager, ref, case: dict, op_by_pc: dict, slots: list[dict]) -> list[dict]:
    """Optional hook called when execution hits the instruction bound (>=4000 trace steps)
    after built-in loop repairs fail. Return up to 4 cloned/mutated candidate `case` dicts to retry."""
    _ = (pager, ref, case, op_by_pc, slots)
    return []


def on_poison_divergence(ref, slots: list[dict], case: dict, o1, o2, tr1: list[int], calls1: list) -> list[dict]:
    """Optional hook called when `poison=31` vs `poison=799` diverge (`o1 != o2` or trace differs)
    after built-in stack out-param repairs fail. Return up to 4 candidate `case` dicts to verify."""
    _ = (slots, tr1)
    out = []
    try:
        rsp = ref.vm.reg_read(X.UC_X86_REG_RSP)
    except Exception:
        rsp = 0

    gpages = ref.global_pages
    stack_lo = rsp - 0x4000 if rsp > 0x4000 else 0
    stack_hi = rsp - 0x18 if rsp > 0x18 else 0
    safe_top_canary = rsp - 0x40 if rsp > 0x40 else 0

    stack_ptrs_by_key = {}
    unsafe_keys = set()
    all_stack_ptrs = set()

    if calls1 and stack_hi > stack_lo:
        for entry in calls1:
            if not isinstance(entry, (list, tuple)) or len(entry) < 3:
                continue
            slot_idx, gp_vals = entry[1], entry[2]
            if not isinstance(gp_vals, (list, tuple)):
                continue
            for arg_idx, val in enumerate(gp_vals):
                if arg_idx >= 6 or not isinstance(val, int):
                    continue
                key = (slot_idx, arg_idx)
                page = val & ~0xFFF
                if _is_null_derived(val):
                    unsafe_keys.add(key)
                elif stack_lo <= val < stack_hi and not rrt.is_arena_addr(val) and page not in gpages:
                    stack_ptrs_by_key.setdefault(key, []).append(val)
                    all_stack_ptrs.add(val)
                elif rrt.is_arena_addr(val):
                    pass
                elif page in gpages and gpages[page][1]:
                    pass
                else:
                    unsafe_keys.add(key)

    valid_keys = [
        k for k in sorted(stack_ptrs_by_key)
        if k not in unsafe_keys
    ]
    if valid_keys:
        sorted_ptrs = sorted(all_stack_ptrs)
        seen_mow = {_mow_signature(case.get("mock_out_writes", {}))}
        for max_span, bound_neighbor in ((32, True), (64, True), (192, False)):
            cand = _clone_case(case)
            mow = cand["mock_out_writes"]
            changed = False
            for slot_idx, arg_idx in valid_keys:
                ptrs = set(stack_ptrs_by_key[(slot_idx, arg_idx)])
                avail = max_span
                for p in ptrs:
                    top = safe_top_canary if p < safe_top_canary else stack_hi
                    a = top - p
                    if bound_neighbor:
                        for np in sorted_ptrs:
                            if np > p:
                                if np < top:
                                    a = np - p
                                break
                    if a < avail:
                        avail = a
                if avail <= 0:
                    continue
                skey = str(slot_idx)
                elist = mow.setdefault(skey, [])
                if _add_uncovered_zeros(elist, arg_idx, avail):
                    changed = True
            if changed:
                sig = _mow_signature(mow)
                if sig not in seen_mow:
                    seen_mow.add(sig)
                    out.append(cand)
                    if len(out) >= 3:
                        break

    # Fallback candidate(s): steer mock return value before first call divergence
    if calls1 and len(out) < 4:
        div_idx = _first_call_div_idx(o1, o2)
        limit = len(calls1) if div_idx is None else min(div_idx, len(calls1))
        tramp_rets = case.get("tramp_rets", {})
        tried_slots = set()
        probe_indices = []
        if limit > 0:
            probe_indices.append(limit - 1)
            if limit > 1:
                probe_indices.append(0)
        elif len(calls1) > 0:
            probe_indices.append(0)
        for idx in probe_indices:
            if len(out) >= 4:
                break
            entry = calls1[idx]
            if not isinstance(entry, (list, tuple)) or len(entry) < 2:
                continue
            skey = str(entry[1])
            if skey in tried_slots:
                continue
            cur = tramp_rets.get(skey)
            if cur is not None and cur != 0:
                continue
            tried_slots.add(skey)
            cand = _clone_case(case)
            cand["tramp_rets"][skey] = 1
            out.append(cand)

    if not valid_keys and len(out) < 4:
        cand = _clone_case(case)
        cand["zero_bg"] = not bool(case.get("zero_bg", False))
        out.append(cand)

    return out[:4]


def extra_effect_values(op_by_pc: dict, raddr: int, rsz: int) -> list[int]:
    """Optional hook returning extra candidate poke values for `_seek_observable_effect`."""
    _ = (op_by_pc, raddr, rsz)
    return []
