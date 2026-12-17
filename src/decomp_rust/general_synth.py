"""Title-agnostic deterministic replay synthesis engine (generation 6).

Discovers function boundaries, segments, and globals directly from any x86-64
ELF image, infers mixed integer/pointer/float/SIMD ABIs over arbitrary CFGs,
explores object layouts, pointer graphs, globals, direct internal call trees,
and indirect vtable/function-pointer dispatch dynamically in a bounded Unicorn
guest, and freezes deterministic replay cases verified by double-poison checks
and full branch/instruction/target coverage before judging Rust candidates.
"""
from collections import deque
import json
import random
import struct
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from unicorn import (
    UC_HOOK_MEM_READ,
    UC_HOOK_MEM_WRITE,
    UC_MEM_READ,
    UC_PROT_READ,
    UC_PROT_WRITE,
    UcError,
)
from unicorn import x86_const as X

if __package__:
    from . import elf_image, family_runtime as rt, vex_emu
else:
    import elf_image, family_runtime as rt, vex_emu

modules = (elf_image, vex_emu, rt)

ARENA_BASE = 0x30000000
OBJ_STRIDE = 0x200000  # 2 MiB per object/sub-object prevents aliasing on large structs
MAX_OBJECTS = 32
TRAMPOLINE_BASE = 0x38000000
TLS_BASE = 0x39000000
TLS_DATA_BASE = 0x39001000
TLS_DATA_SIZE = 8192
GOT_DATA_BASE = 0x39010000
MAX_SLOTS = 24
MAX_ARENA_PAGES = 64
MAX_GLOBAL_PAGES = 32
MAX_CALLEES = 12
MAX_ROOT_SIZE = 4096
MAX_CALLEE_SIZE = 1536
MAX_STACK_ARGS = 4
PURE_INTRINSICS = {"memset", "memcpy", "memmove", "memcmp", "strlen"}

GP_ALIASES = [
    ("rdi", "edi", "di", "dil"),
    ("rsi", "esi", "si", "sil"),
    ("rdx", "edx", "dx", "dl"),
    ("rcx", "ecx", "cx", "cl"),
    ("r8", "r8d", "r8w", "r8b"),
    ("r9", "r9d", "r9w", "r9b"),
]
GP_ARGS = [g[0] for g in GP_ALIASES]
GP_GROUPS = GP_ALIASES + [
    ("rax", "eax", "ax", "al"),
    ("rbx", "ebx", "bx", "bl"),
    ("rbp", "ebp", "bp", "bpl"),
    ("rsp", "esp", "sp", "spl"),
    *((f"r{i}", f"r{i}d", f"r{i}w", f"r{i}b") for i in range(10, 16)),
]
GP_MAP = {r: (g[0], w) for g in GP_GROUPS for r, w in zip(g, (64, 32, 16, 8))}
GP_UC = {
    "rax": X.UC_X86_REG_RAX, "rbx": X.UC_X86_REG_RBX, "rcx": X.UC_X86_REG_RCX,
    "rdx": X.UC_X86_REG_RDX, "rsi": X.UC_X86_REG_RSI, "rdi": X.UC_X86_REG_RDI,
    "rbp": X.UC_X86_REG_RBP, "rsp": X.UC_X86_REG_RSP,
    **{f"r{i}": getattr(X, f"UC_X86_REG_R{i}") for i in range(8, 16)},
}
CALLEE_SAVED_NAMES = {"rbx", "rbp", "r12", "r13", "r14", "r15"}
VOLATILE_GP = set(GP_ARGS) | {"rax", "r10", "r11"}

FLOAT_BITS = {"f32": 32, "f64": 64, "__m128": 128, "__m128d": 128}
INT_BITS = {"ptr": 64, "u64": 64, "u32": 32, "u16": 16, "u8": 8, "void": 0}
FLOAT_SEEDS = [0.0, -0.0, 1.0, -1.0, 0.5, -2.75, 3.125, 100.0, 1e-20, float("inf"), -float("inf"), float("nan")]


def require(cond, reason):
    if not cond:
        raise ValueError(reason)


def signature(spec):
    abi = spec["routines"][spec["function"]]
    def ty(t):
        if t.startswith("__"):
            return "core::arch::x86_64::" + t
        return {"ptr": "*mut u8", "void": "()"}.get(t, t)
    return [ty(t) for t in abi["args"]], ty(abi["returns"])


def check_type(spec):
    args, ret = signature(spec)
    return f'const _: unsafe extern "C" fn({",".join(args)}) -> {ret} = {spec["function"]};'


def negative(spec):
    args, ret = signature(spec)
    params = ",".join("_: " + a for a in args)
    return f'#[no_mangle] pub unsafe extern "C" fn {spec["function"]}({params}) -> {ret} {{ core::mem::zeroed() }}'


_XMM_REG_MOV = {"movaps", "movapd", "movups", "movupd", "movdqa", "movdqu", "vmovaps", "vmovapd", "vmovups", "vmovupd", "vmovdqa", "vmovdqu"}


def _xmm_kind(mnemonic, current=None, reg_copy=False):
    m = mnemonic
    if reg_copy and m in _XMM_REG_MOV:
        return current or "xmm_any"
    if m.endswith("ss") or m in ("vcvtsi2ss", "vcvtsd2ss", "vcvttss2si", "vcvtss2si", "cvtsi2ss", "cvtsd2ss", "cvttss2si", "cvtss2si"):
        k = "f32"
    elif m.endswith("sd") or m in ("vcvtsi2sd", "vcvtss2sd", "vcvttsd2si", "vcvtsd2si", "cvtsi2sd", "cvtss2sd", "cvttsd2si", "cvtsd2si"):
        k = "f64"
    elif m.endswith("pd"):
        k = "__m128d"
    else:
        k = "__m128"
    if current is None or current == "xmm_any" or current == k:
        return k
    if {current, k} == {"f32", "__m128"}:
        return "__m128"
    if {current, k} == {"f64", "__m128d"}:
        return "__m128d"
    return "__m128"


def _is_self_zero(op):
    m = op.mnemonic
    a = op.operands
    if m in ("xor", "sub", "pxor", "xorps", "xorpd") and len(a) == 2:
        return a[0].type == 1 and a[1].type == 1 and a[0].reg == a[1].reg
    if m in ("vxorps", "vxorpd", "vpxor") and len(a) == 3:
        return a[1].type == 1 and a[2].type == 1 and a[1].reg == a[2].reg
    return False


def _cmov_cond(mnemonic, flags):
    c, p, z, s, o = [bool(flags & (1 << i)) for i in (0, 2, 6, 7, 11)]
    return {
        "e": z, "ne": not z, "b": c, "ae": not c, "a": not c and not z, "be": c or z,
        "g": not z and s == o, "le": z or s != o, "l": s != o, "ge": s == o,
        "s": s, "ns": not s, "o": o, "no": not o, "p": p, "np": not p,
    }[mnemonic[4:]]


def _find_jump_tables(elf, addr, ops):
    """Detect bounded intra-function switch jump tables (PC-relative s32 or absolute u64)."""
    pcs = {o.address for o in ops}
    tables = {}
    for idx, op in enumerate(ops):
        if op.mnemonic not in ("jmp", "notrack jmp") or not op.operands or op.operands[0].type == 2:
            continue
        window = ops[max(0, idx - 18) : idx]
        # Find preceding unsigned range check: `cmp reg, N` + `ja/jae` (with optional mov/lea in between)
        bound = None
        min_val = 0
        for j in range(len(window) - 1, -1, -1):
            w_br = window[j]
            if w_br.mnemonic not in ("ja", "jae"):
                continue
            for k in range(j - 1, max(-1, j - 4), -1):
                w_cmp = window[k]
                if w_cmp.mnemonic == "cmp" and len(w_cmp.operands) == 2 and w_cmp.operands[1].type == 2:
                    n = w_cmp.operands[1].imm
                    if w_br.mnemonic == "ja":
                        n += 1
                    if 2 <= n <= 64:
                        bound = n
                        # Check for optional preceding `sub reg, K` or `add reg, -K` or `lea reg, [reg - K]`
                        for p in range(k - 1, max(-1, k - 4), -1):
                            wp = window[p]
                            if wp.mnemonic == "sub" and len(wp.operands) == 2 and wp.operands[1].type == 2:
                                min_val = wp.operands[1].imm
                                break
                            if wp.mnemonic == "add" and len(wp.operands) == 2 and wp.operands[1].type == 2:
                                min_val = -wp.operands[1].imm
                                break
                            if wp.mnemonic == "lea" and len(wp.operands) == 2 and wp.operands[1].type == 3 and not wp.operands[1].mem.index and wp.operands[1].mem.disp:
                                min_val = -wp.operands[1].mem.disp
                                break
                    break
                if w_cmp.mnemonic not in ("mov", "movzx", "movsxd", "lea", "nop"):
                    break
            if bound is not None:
                break
        if bound is None:
            continue

        # Locate table address either via `lea reg, [rip + disp]` or direct `jmp [idx*8 + disp]`
        table_addr = None
        for w in reversed(window):
            if w.mnemonic == "lea" and len(w.operands) == 2 and w.operands[1].type == 3:
                m = w.operands[1].mem
                if m.base and w.reg_name(m.base) == "rip" and not m.index:
                    loc = w.address + w.size + m.disp
                    if elf.find_segment(loc, 4 * bound) is not None and not elf.is_writable(loc, 4 * bound):
                        table_addr = loc
                        break
        if table_addr is None and op.operands[0].type == 3:
            m = op.operands[0].mem
            if not m.base and m.index and m.scale == 8 and m.disp:
                loc = m.disp & ((1 << 64) - 1)
                if elf.find_segment(loc, 8 * bound) is not None and not elf.is_writable(loc, 8 * bound):
                    table_addr = loc
        if table_addr is None:
            continue

        # Try Form A: PC-relative s32 table (Clang/GCC PIE & PS4)
        targets = None
        elem_sz = 4
        if op.operands[0].type == 1:
            raw = elf.read(table_addr, 4 * bound)
            if raw and len(raw) == 4 * bound:
                cands = [(table_addr + d) & ((1 << 64) - 1) for (d,) in struct.iter_unpack("<i", raw)]
                if all(t in pcs for t in cands):
                    targets = cands
        # Try Form B: Absolute u64 pointer table (non-PIE)
        if targets is None:
            elem_sz = 8
            raw = elf.read(table_addr, 8 * bound)
            if raw and len(raw) == 8 * bound:
                cands = [t for (t,) in struct.iter_unpack("<Q", raw)]
                if all(t in pcs for t in cands):
                    targets = cands
        if targets is not None:
            pages = sorted({(table_addr + off) & ~4095 for off in range(0, bound * elem_sz, 4096)})
            tables[op.address] = dict(
                table=table_addr,
                count=bound,
                min_val=min_val,
                targets=sorted(set(targets)),
                pages=pages,
            )
    return tables


def _find_dead_edges(elf, ops, jump_tables):
    """Identify provably unreachable trap blocks and post-dereference null checks."""
    dead_pcs = set()
    dead_edges = set()
    by_pc = {o.address: o for o in ops}
    end_addr = ops[-1].address + ops[-1].size
    branch_targets = {o.operands[0].imm for o in ops if o.mnemonic.startswith("j") and o.operands and o.operands[0].type == 2}
    for jt in jump_tables.values():
        branch_targets.update(jt["targets"])

    # 1. Cold ud2 / noreturn abort blocks at function tail
    for i, op in enumerate(ops):
        if op.mnemonic == "ud2":
            dead_pcs.add(op.address)
        elif op.mnemonic == "call" and op.operands and op.operands[0].type == 2 and i == len(ops) - 1:
            tgt = op.operands[0].imm
            imp = elf.import_name(tgt)
            if (
                elf.is_import_stub(tgt)
                and (
                    imp in ("__stack_chk_fail", "abort", "__assert_fail")
                    or (i > 0 and ops[i - 1].mnemonic in ("ret", "jmp", "ud2"))
                    or any(o.mnemonic == "ret" for o in ops)
                )
            ):
                dead_pcs.add(op.address)

    for op in ops:
        if op.mnemonic.startswith("j") and op.mnemonic != "jmp" and op.operands and op.operands[0].type == 2:
            tgt = op.operands[0].imm
            if tgt in dead_pcs or (tgt not in by_pc and elf.is_cold_trap(tgt)):
                dead_edges.add((op.address, tgt))

    # 2. Straight-line post-dereference null checks (e.g. mov rax, [rbx]; ...; test rbx, rbx; je/jne skip)
    deref_regs = set()
    for i, op in enumerate(ops):
        if op.address in branch_targets:
            deref_regs.clear()
        m = op.mnemonic
        a = op.operands
        if m == "test" and len(a) == 2 and a[0].type == 1 and a[1].type == 1 and a[0].reg == a[1].reg and a[0].size == 8:
            rk = GP_MAP.get(op.reg_name(a[0].reg), (None,))[0]
            if rk in deref_regs and i + 1 < len(ops):
                br = ops[i + 1]
                if br.mnemonic in ("je", "jz") and br.operands and br.operands[0].type == 2:
                    dead_edges.add((br.address, br.operands[0].imm))
                elif br.mnemonic in ("jne", "jnz") and br.operands and br.operands[0].type == 2:
                    dead_edges.add((br.address, br.address + br.size))
        if m != "lea":
            for x in a:
                if x.type == 3 and x.mem.base and not x.mem.index:
                    bk = GP_MAP.get(op.reg_name(x.mem.base), (None,))[0]
                    if bk and bk not in ("rsp", "rbp"):
                        deref_regs.add(bk)
        if m == "mov" and len(a) == 2 and a[0].type == 1 and a[1].type == 1 and a[0].size == 8:
            dk = GP_MAP.get(op.reg_name(a[0].reg), (None,))[0]
            sk = GP_MAP.get(op.reg_name(a[1].reg), (None,))[0]
            if sk in deref_regs:
                deref_regs.add(dk)
            else:
                deref_regs.discard(dk)
        elif m in ("call", "jmp") or m.startswith("j"):
            if m == "call":
                for vr in VOLATILE_GP:
                    deref_regs.discard(vr)
            else:
                deref_regs.clear()
        else:
            for r in op.regs_access()[1]:
                rk = GP_MAP.get(op.reg_name(r), (None,))[0]
                if rk:
                    deref_regs.discard(rk)

    # 3. Propagate reachability when dead_edges/dead_pcs exist so blocks reachable ONLY via dead edges become dead_pcs
    if dead_pcs or dead_edges:
        reachable = set()
        q = deque([ops[0].address])
        while q:
            pc = q.popleft()
            if pc in reachable or pc not in by_pc or pc in dead_pcs:
                continue
            reachable.add(pc)
            op = by_pc[pc]
            m = op.mnemonic
            a = op.operands
            succs = []
            if m in ("ret", "ud2"):
                pass
            elif m in ("jmp", "notrack jmp"):
                if pc in jump_tables:
                    succs = list(jump_tables[pc]["targets"])
                elif a and a[0].type == 2 and ops[0].address <= a[0].imm < end_addr:
                    succs = [a[0].imm]
            elif m.startswith("j") or m.startswith("loop"):
                if a and a[0].type == 2 and a[0].imm in by_pc:
                    succs.append(a[0].imm)
                if pc + op.size in by_pc:
                    succs.append(pc + op.size)
            else:
                if pc + op.size in by_pc:
                    succs.append(pc + op.size)
            for nxt in succs:
                if (pc, nxt) not in dead_edges and nxt not in dead_pcs and nxt not in reachable:
                    q.append(nxt)
        for op in ops:
            if op.address not in reachable:
                dead_pcs.add(op.address)
    return dead_pcs, dead_edges


def _analyze_routine(elf, addr, name, ops, known_callees):
    """Forward CFG dataflow to infer integer/pointer/float/stack ABI and call-site live sets."""
    pcs = {o.address: o for o in ops}
    end_addr = ops[-1].address + ops[-1].size
    jump_tables = _find_jump_tables(elf, addr, ops)
    has_frame_ptr = (
        len(ops) >= 2
        and ops[0].mnemonic == "push"
        and ops[0].op_str == "rbp"
        and ops[1].mnemonic == "mov"
        and ops[1].op_str == "rbp, rsp"
    )
    # Estimate constant entry rsp offset for frame-pointer-less functions (`sub rsp, N` / `push`)
    entry_rsp_delta = 0
    if not has_frame_ptr:
        for o in ops[:12]:
            om = o.mnemonic
            if om == "push":
                entry_rsp_delta += 8
            elif om == "sub" and len(o.operands) == 2 and o.operands[0].type == 1 and o.reg_name(o.operands[0].reg) == "rsp" and o.operands[1].type == 2:
                entry_rsp_delta += o.operands[1].imm
            elif om.startswith("j") or om in ("call", "ret", "ud2") or om.startswith("loop"):
                break
            elif any(o.reg_name(r) == "rsp" for r in o.regs_access()[1]):
                break

    def _is_arg_origin(orig):
        return orig in GP_ARGS or (isinstance(orig, str) and orig.startswith("stack_"))

    # State per PC: dict of reg_key -> (width, zero_flag, origin_arg)
    # origin_arg is the GP_ARG name if the reg currently holds an unmodified/offset copy of that input arg.
    init = {r: (0, False, r) for r in GP_ARGS}
    init.update({f"xmm{i}": (None, False, f"xmm{i}") for i in range(8)})
    incoming = {ops[0].address: init}
    work = deque([ops[0].address])

    live_gp = {}       # arg -> max read width (8..64)
    live_ptr = set()   # GP_ARGS (or 'stack_k') used as memory base
    live_xmm = {}      # xmm index (0..7) -> kind ('f32','f64','__m128','__m128d')
    live_stack = {}    # stack slot index k (0..MAX_STACK_ARGS-1) -> max read width (8..64)
    has_store = False
    has_call = False
    uses_tls = False
    ret_gp = set()     # (width, is_zero, is_indirect) at ret sites
    ret_xmm = set()    # (kind, unconsumed) at ret sites
    indirect_live = {} # call_pc -> set of (gp_arg, width) defined before indirect/mock call

    def merge(old, new):
        if old is None:
            return new.copy()
        out = {}
        for k in old.keys() & new.keys():
            w1, z1, o1 = old[k]
            w2, z2, o2 = new[k]
            if isinstance(w1, str) or isinstance(w2, str):
                if w1 == w2:
                    mw = w1
                elif w1 == "xmm_any":
                    mw = w2
                elif w2 == "xmm_any":
                    mw = w1
                else:
                    mw = "__m128" if w1 and w2 else None
            else:
                mw = max(w1, w2) if (w1 and w2) else 0
            out[k] = (mw, z1 and z2, o1 if o1 == o2 else None)
        return out

    while work:
        pc = work.popleft()
        op = pcs[pc]
        m = op.mnemonic
        a = op.operands
        st = incoming[pc].copy()

        require("zmm" not in op.op_str, "AVX-512 vector")
        if "fs:" in op.op_str or "gs:" in op.op_str:
            uses_tls = True

        if m == "ret":
            require(not a, "Stack cleanup ret")
            rw, rz, rc = st.get("rax", (0, False, None))
            xw, xz, xlive = st.get("xmm0", (None, False, None))
            ret_gp.add((rw, rz, rc == "__indirect__"))
            ret_xmm.add((xw, xlive == "__unconsumed__"))
            continue

        if m == "ud2":
            continue

        if m in ("nop", "endbr64", "vzeroupper", "vzeroall"):
            nxt = pc + op.size
            if nxt in pcs:
                merged = merge(incoming.get(nxt), st)
                if incoming.get(nxt) != merged:
                    incoming[nxt] = merged
                    work.append(nxt)
            continue

        # Handle calls and tail jumps (excluding intra-function switch jump tables)
        is_switch_jmp = m in ("jmp", "notrack jmp") and pc in jump_tables
        is_tail_jmp = m in ("jmp", "notrack jmp") and not is_switch_jmp and (
            a[0].type != 2 or not (addr <= a[0].imm < end_addr)
        )
        if m in ("call", "notrack call") or is_tail_jmp:
            has_call = True
            is_opaque = False
            if a[0].type == 2:
                target = a[0].imm
                callee = known_callees.get(target)
                if callee:
                    gp_idx = 0
                    xmm_idx = 0
                    for t in callee["args"]:
                        if t in FLOAT_BITS:
                            xr = f"xmm{xmm_idx}"
                            if st.get(xr, (None, False, None))[0] is None and xmm_idx < 8:
                                live_xmm[xmm_idx] = _xmm_kind(t, live_xmm.get(xmm_idx))
                            xmm_idx += 1
                        else:
                            if gp_idx < len(GP_ARGS):
                                gr = GP_ARGS[gp_idx]
                                w, _, orig = st.get(gr, (0, False, None))
                                if w == 0 and orig in GP_ARGS:
                                    live_gp[orig] = max(live_gp.get(orig, 0), INT_BITS[t])
                                    if t == "ptr":
                                        live_ptr.add(orig)
                                elif _is_arg_origin(orig) and t == "ptr":
                                    live_ptr.add(orig)
                            gp_idx += 1
                    cret = callee["returns"]
                else:
                    is_opaque = True
                    defined_here = set()
                    for gr in GP_ARGS:
                        w, _, orig = st.get(gr, (0, False, None))
                        if w > 0:
                            defined_here.add((gr, w))
                        elif orig in GP_ARGS and orig in live_gp:
                            defined_here.add((gr, live_gp[orig]))
                    indirect_live[pc] = indirect_live.get(pc, set()) | defined_here
                    cret = "u64"
            else:
                is_opaque = True
                # Indirect call or indirect tail jump
                # Record memory operand reads (e.g. call [rax + 0x10] or call [rdi])
                for x in a:
                    if x.type == 3:
                        if x.mem.base:
                            bn = op.reg_name(x.mem.base)
                            if bn in GP_MAP:
                                base_k, _ = GP_MAP[bn]
                                w, _, orig = st.get(base_k, (0, False, None))
                                if w == 0 and orig in GP_ARGS:
                                    live_gp[orig] = 64
                                    live_ptr.add(orig)
                                elif orig in GP_ARGS:
                                    live_ptr.add(orig)
                        if x.mem.index:
                            inm = op.reg_name(x.mem.index)
                            if inm in GP_MAP:
                                ik, iw = GP_MAP[inm]
                                w, _, orig = st.get(ik, (0, False, None))
                                if w == 0 and orig in GP_ARGS:
                                    live_gp[orig] = max(live_gp.get(orig, 0), iw)
                    elif x.type == 1:
                        rn = op.reg_name(x.reg)
                        if rn in GP_MAP:
                            rk, rw = GP_MAP[rn]
                            w, _, orig = st.get(rk, (0, False, None))
                            if w == 0 and orig in GP_ARGS:
                                live_gp[orig] = max(live_gp.get(orig, 0), rw)
                # Snapshot which GP_ARGS are actively defined (or live-in receiver) at this indirect site
                defined_here = set()
                for gr in GP_ARGS:
                    w, _, orig = st.get(gr, (0, False, None))
                    if w > 0:
                        defined_here.add((gr, w))
                    elif orig in GP_ARGS and (orig in live_gp or orig == "rdi"):
                        defined_here.add((gr, 64))
                indirect_live[pc] = indirect_live.get(pc, set()) | defined_here
                cret = "u64"

            is_indirect_call = is_opaque
            if is_tail_jmp:
                if cret in FLOAT_BITS:
                    ret_xmm.add((cret, True))
                    ret_gp.add((0, False, False))
                elif cret == "void":
                    ret_xmm.add((None, False))
                    ret_gp.add((0, False, False))
                else:
                    ret_xmm.add((None, False))
                    ret_gp.add((INT_BITS[cret], False, is_indirect_call))
                continue

            # Regular call: clobber volatile registers, define return reg
            for vr in VOLATILE_GP:
                st.pop(vr, None)
            for xi in range(16):
                st.pop(f"xmm{xi}", None)
            if cret in FLOAT_BITS:
                st["xmm0"] = (cret, False, "__unconsumed__")
            elif cret != "void":
                st["rax"] = (INT_BITS[cret], False, "__indirect__" if is_indirect_call else None)
            nxt = pc + op.size
            if nxt in pcs:
                merged = merge(incoming.get(nxt), st)
                if incoming.get(nxt) != merged:
                    incoming[nxt] = merged
                    work.append(nxt)
            continue

        # Handle rep movs* / rep stos*
        if m.startswith("rep "):
            has_store = True
            for gr, is_p in (("rdi", True), ("rsi", "movs" in m), ("rcx", False)):
                if gr == "rsi" and not is_p:
                    continue
                w, _, orig = st.get(gr, (0, False, None))
                if w == 0 and orig in GP_ARGS:
                    live_gp[orig] = 64
                    if is_p:
                        live_ptr.add(orig)
                elif is_p and orig in GP_ARGS:
                    live_ptr.add(orig)
            if "stos" in m:
                w, _, orig = st.get("rax", (0, False, None))
            for gr in ("rdi", "rsi", "rcx"):
                st[gr] = (64, False, None)
            nxt = pc + op.size
            if nxt in pcs:
                merged = merge(incoming.get(nxt), st)
                if incoming.get(nxt) != merged:
                    incoming[nxt] = merged
                    work.append(nxt)
            continue

        # Regular instruction dataflow
        zero = _is_self_zero(op)
        reads, writes = op.regs_access()

        # Check memory operands for pointer usage, incoming stack args, and stores
        stack_src_origin = None
        for x in a:
            if x.type != 3:
                continue
            if x.access & 2:
                has_store = True
            if x.mem.base:
                bn = op.reg_name(x.mem.base)
                if bn in ("rbp", "rsp") and m != "lea" and not (x.access & 2) and not x.mem.index:
                    slot_k = None
                    if has_frame_ptr and bn == "rbp" and x.mem.disp >= 16 and (x.mem.disp - 16) % 8 == 0:
                        slot_k = (x.mem.disp - 16) // 8
                    elif not has_frame_ptr and bn == "rsp" and x.mem.disp >= entry_rsp_delta + 8 and (x.mem.disp - entry_rsp_delta - 8) % 8 == 0:
                        slot_k = (x.mem.disp - entry_rsp_delta - 8) // 8
                    if slot_k is not None and 0 <= slot_k < MAX_STACK_ARGS:
                        sw = min(64, max(8, x.size * 8))
                        live_stack[slot_k] = max(live_stack.get(slot_k, 0), sw)
                        if m == "mov" and len(a) >= 2 and a[0].type == 1 and a[0].size == 8:
                            stack_src_origin = f"stack_{slot_k}"
                elif bn in GP_MAP and bn not in ("rsp", "rbp"):
                    bk, _ = GP_MAP[bn]
                    w, _, orig = st.get(bk, (0, False, None))
                    if m != "lea":
                        if w == 0 and orig in GP_ARGS:
                            live_gp[orig] = 64
                            live_ptr.add(orig)
                        elif _is_arg_origin(orig):
                            live_ptr.add(orig)
                    else:
                        if w == 0 and orig in GP_ARGS:
                            lea_w = min(64, a[0].size * 8) if a else 64
                            live_gp[orig] = max(live_gp.get(orig, 0), lea_w)
            if x.mem.index:
                inm = op.reg_name(x.mem.index)
                if inm in GP_MAP:
                    ik, iw = GP_MAP[inm]
                    w, _, orig = st.get(ik, (0, False, None))
                    if w == 0 and orig in GP_ARGS:
                        eff_w = min(iw, a[0].size * 8) if (m == "lea" and a) else iw
                        live_gp[orig] = max(live_gp.get(orig, 0), eff_w)

        # Check register reads
        xmm_reg_copy = m in _XMM_REG_MOV and len(a) >= 2 and a[0].type == 1 and a[1].type == 1
        if not zero and m != "lea":
            for r in reads:
                rn = op.reg_name(r)
                if rn in ("rsp", "rbp", "rip", "rflags", "eflags") or rn in CALLEE_SAVED_NAMES:
                    continue
                if rn in GP_MAP:
                    rk, rw = GP_MAP[rn]
                    w, _, orig = st.get(rk, (0, False, None))
                    if w == 0 and orig in GP_ARGS:
                        live_gp[orig] = max(live_gp.get(orig, 0), rw)
                elif rn.startswith("xmm"):
                    xw, xz, xorig = st.get(rn, (None, False, None))
                    if xorig and xorig.startswith("xmm"):
                        xi = int(xorig[3:])
                        if xi < 8:
                            live_xmm[xi] = _xmm_kind(m, live_xmm.get(xi), reg_copy=xmm_reg_copy)
                    if rn == "xmm0" and xorig == "__unconsumed__":
                        # Reading xmm0 (e.g. storing to memory) consumes its value
                        st["xmm0"] = (xw, xz, None)
                elif rn.startswith("ymm"):
                    # Internal YMM reads are allowed once defined; live-in 256-bit YMM args are unsupported
                    xrn = "xmm" + rn[3:]
                    require(st.get(xrn, (None, False, None))[0] is not None, "Live-in YMM register")

        # Check register writes
        src_origin = stack_src_origin
        src_xmm_origin = None
        src_xmm_kind = None
        if m == "mov" and len(a) >= 2 and a[1].type == 1:
            sn = op.reg_name(a[1].reg)
            if sn in GP_MAP and a[1].size == 8:
                src_origin = st.get(GP_MAP[sn][0], (0, False, None))[2]
        elif m in ("add", "sub") and len(a) >= 2 and a[0].type == 1 and a[0].size == 8 and a[1].type == 2:
            # Pointer offset arithmetic (e.g. add rdi, 0x70) preserves argument pointer origin
            dn = op.reg_name(a[0].reg)
            if dn in GP_MAP:
                src_origin = st.get(GP_MAP[dn][0], (0, False, None))[2]
        elif m == "lea" and len(a) >= 2 and a[0].size == 8 and a[1].type == 3 and not a[1].mem.index and a[1].mem.base:
            bn = op.reg_name(a[1].mem.base)
            if bn in GP_MAP:
                src_origin = st.get(GP_MAP[bn][0], (0, False, None))[2]
        elif xmm_reg_copy:
            sn = op.reg_name(a[1].reg)
            if sn.startswith("xmm"):
                src_xmm_kind, _, src_xmm_origin = st.get(sn, (None, False, None))

        if m == "pop" and a and a[0].type == 1:
            rn = op.reg_name(a[0].reg)
            if rn in GP_MAP:
                rk, _ = GP_MAP[rn]
                st.pop(rk, None)
        else:
            for r in writes:
                rn = op.reg_name(r)
                if rn in ("rsp", "rbp", "rip", "rflags", "eflags"):
                    continue
                if rn in GP_MAP:
                    rk, rw = GP_MAP[rn]
                    if m.startswith("cmov"):
                        prev_w = st.get(rk, (0, False, None))[0]
                        st[rk] = (max(prev_w, rw), False, None)
                    else:
                        st[rk] = (rw, zero, src_origin)
                elif rn.startswith("xmm"):
                    if xmm_reg_copy:
                        st[rn] = (src_xmm_kind or "xmm_any", False, src_xmm_origin if rn != "xmm0" else (src_xmm_origin or "__unconsumed__"))
                    elif zero:
                        st[rn] = ("xmm_any", True, "__unconsumed__" if rn == "xmm0" else None)
                    else:
                        st[rn] = (_xmm_kind(m), False, "__unconsumed__" if rn == "xmm0" else None)
                elif rn.startswith("ymm"):
                    xrn = "xmm" + rn[3:]
                    st[xrn] = ("__m128", zero, None)

        # Branch transitions
        dests = []
        if is_switch_jmp:
            dests = list(jump_tables[pc]["targets"])
        elif m.startswith("j"):
            require(a and a[0].type == 2, "Indirect intra-function jump")
            if a[0].imm in pcs:
                dests.append(a[0].imm)
            else:
                require(m == "jmp" or elf.is_cold_trap(a[0].imm), "External conditional branch")
            if m != "jmp":
                dests.append(pc + op.size)
        elif m.startswith("loop"):
            require(a and a[0].type == 2 and a[0].imm in pcs, "External loop target")
            dests = [a[0].imm, pc + op.size]
        else:
            dests = [pc + op.size]

        for d in dests:
            require(d in pcs, "Fallthrough outside function")
            merged = merge(incoming.get(d), st)
            if incoming.get(d) != merged:
                incoming[d] = merged
                work.append(d)

    # Assemble GP args (allowing unused leading slots as u64 placeholders, plus incoming stack args)
    gp_count = 6 if live_stack else max((GP_ARGS.index(r) + 1 for r in live_gp), default=0)
    gp_types = []
    for r in GP_ARGS[:gp_count]:
        if r in live_ptr:
            gp_types.append("ptr")
        elif r in live_gp:
            gp_types.append(f"u{live_gp[r]}")
        else:
            gp_types.append("u64")
    if live_stack:
        for k in range(max(live_stack) + 1):
            if f"stack_{k}" in live_ptr:
                gp_types.append("ptr")
            else:
                gp_types.append(f"u{live_stack.get(k, 64)}")

    xmm_count = max(live_xmm, default=-1) + 1
    xmm_types = ["__m128" if live_xmm.get(i) == "xmm_any" else live_xmm.get(i, "f32") for i in range(xmm_count)]
    args = gp_types + xmm_types

    # Infer return type across all return sites
    # If xmm0 is a live-in float argument (e.g. clamp returning input unchanged on one branch),
    # treat paths that leave xmm0 untouched as returning live_xmm[0].
    eff_ret_xmm = set()
    for k, u in ret_xmm:
        if k is None and 0 in live_xmm:
            eff_ret_xmm.add((live_xmm[0], True))
        else:
            eff_ret_xmm.add((k, u))
    all_xmm_defined = bool(eff_ret_xmm) and all(k is not None for k, _ in eff_ret_xmm)
    all_xmm_unconsumed = all_xmm_defined and all(u for _, u in eff_ret_xmm)
    concrete_ret_xmm = {k for k, _ in eff_ret_xmm if k not in (None, "xmm_any")}
    clean_ret_xmm = concrete_ret_xmm if concrete_ret_xmm else ({"__m128"} if all_xmm_defined else set())
    if all_xmm_unconsumed or (all_xmm_defined and not has_store and not has_call and all(w == 0 for w, _, _ in ret_gp)):
        if clean_ret_xmm == {"f32", "__m128"} and live_xmm.get(0) == "f32":
            ret = "f32"
        elif clean_ret_xmm == {"f64", "__m128d"} and live_xmm.get(0) == "f64":
            ret = "f64"
        else:
            ret = "__m128" if len(clean_ret_xmm) > 1 else next(iter(clean_ret_xmm))
    elif ret_gp and all(w > 0 for w, _, _ in ret_gp):
        # On x86-64, an 8-bit or 16-bit write to AL/AX never defines upper bits;
        # if any return path only defines AL or AX, the true ABI width cannot be wider.
        narrow = [w for w, _, ind in ret_gp if not ind and w in (8, 16)]
        if narrow:
            ret = f"u{min(narrow)}"
        else:
            explicit = {w for w, z, ind in ret_gp if not z and not ind}
            widths = {w for w, _, _ in ret_gp}
            if explicit == {32} and all(w in (32, 64) for w in widths):
                ret = "u32" if all(ind or w == 32 for w, _, ind in ret_gp) else "u64"
            elif widths == {32, 64}:
                ret = "u64"
            elif len(widths) == 1:
                ret = f"u{widths.pop()}"
            else:
                ret = f"u{max(widths)}"
    elif clean_ret_xmm and not has_store and not has_call:
        ret = "__m128" if len(clean_ret_xmm) > 1 else next(iter(clean_ret_xmm))
    else:
        require(has_store or has_call, "No observable effect or return")
        ret = "void"

    return dict(args=args, returns=ret, indirect_live=indirect_live, tls=uses_tls, jump_tables=jump_tables)


def _find_got_slots(elf, ops):
    """Detect zero-filled read-only GOT slots (e.g. __stack_chk_guard) dereferenced via RIP-relative mov."""
    cands = {}
    for op in ops:
        if (
            op.mnemonic == "mov"
            and len(op.operands) == 2
            and op.operands[0].type == 1
            and op.operands[0].size == 8
            and op.operands[1].type == 3
        ):
            m = op.operands[1].mem
            if m.base and op.reg_name(m.base) == "rip" and not m.index:
                loc = op.address + op.size + m.disp
                if loc % 8 == 0 and elf.find_segment(loc, 8) is not None and not elf.is_writable(loc, 8) and elf.read(loc, 8) == b"\x00" * 8:
                    rk = GP_MAP.get(op.reg_name(op.operands[0].reg), (None,))[0]
                    if rk:
                        cands.setdefault(rk, set()).add(loc)
    if not cands:
        return set()
    derefed = set()
    for op in ops:
        if op.mnemonic == "lea":
            continue
        for x in op.operands:
            if x.type == 3 and x.mem.base:
                bk = GP_MAP.get(op.reg_name(x.mem.base), (None,))[0]
                if bk in cands:
                    derefed.update(cands[bk])
    return derefed


def plan(image, name, size=None, *, force_mock=()):
    """Build a deterministic, title-agnostic replay plan from any x86-64 ELF."""
    elf = elf_image.ElfImage.cached(image)
    require(elf.max_vaddr() < ARENA_BASE, "ELF overlaps guest arena")
    addr, canonical, code, ops = elf.inspect(name, size, limit=MAX_ROOT_SIZE)
    actual_size = len(code)
    force_mock_set = set(force_mock)
    root_jts = _find_jump_tables(elf, addr, ops)
    dead_pcs, dead_edges = _find_dead_edges(elf, ops, root_jts)
    require(
        ops[-1].mnemonic in ("ret", "jmp", "ud2") or ops[-1].address in dead_pcs,
        "Unsupported function exit",
    )
    require(any(o.mnemonic in ("ret", "jmp") and o.address not in dead_pcs for o in ops), "No function exit")

    # Walk direct internal call graph bottom-up. Any direct callee that is an
    # import, recursive, oversize, force-mocked, or hits graph bounds becomes a
    # recorded mock callee (or built-in pure memory intrinsic when recognized).
    routines = {}
    callees_meta = {}
    root_direct_callees = set()
    mock_callees = {}   # cname -> {address, is_import}
    intrinsics = {}     # cname -> {address, kind}
    indirect_live_map = {}

    def walk(fn_addr, fn_name, fn_size, r_map, c_map, active, is_root=False):
        if fn_addr in c_map:
            return
        require(fn_addr not in active and len(active) < 6 and len(r_map) < MAX_CALLEES, "Call graph bound exceeded")
        active.add(fn_addr)
        _, _, fcode, fops = elf.inspect(fn_addr, fn_size, limit=MAX_ROOT_SIZE if is_root else MAX_CALLEE_SIZE)
        fend = fn_addr + len(fcode)
        for op in fops:
            if is_root and (op.address in dead_pcs or op.address in root_jts):
                continue
            m = op.mnemonic
            is_tail = m == "jmp" and op.operands and op.operands[0].type == 2 and not (fn_addr <= op.operands[0].imm < fend)
            if (m == "call" or is_tail) and op.operands and op.operands[0].type == 2:
                tgt = op.operands[0].imm
                if is_root:
                    imp_name = elf.import_name(tgt)
                    is_imp = elf.is_import_stub(tgt)
                    t_name = imp_name or f"func_{tgt:08X}"
                    if not is_imp:
                        try:
                            _, _, resolved_name = elf.resolve_symbol(tgt)
                            t_name = resolved_name
                        except ValueError:
                            pass
                    if imp_name in PURE_INTRINSICS:
                        intrinsics[t_name] = dict(address=tgt, kind=imp_name)
                        root_direct_callees.add((t_name, tgt))
                        continue
                    if not is_imp and t_name not in force_mock_set:
                        try:
                            t_addr, t_fsize, t_name = elf.resolve_symbol(tgt)
                            t_ext, _, _ = elf.decode_extent(t_addr, t_fsize, limit=MAX_CALLEE_SIZE)
                            sub_r = dict(r_map)
                            sub_c = dict(c_map)
                            walk(t_addr, t_name, t_ext, sub_r, sub_c, set(active), is_root=False)
                            r_map.update(sub_r)
                            c_map.update(sub_c)
                            root_direct_callees.add((t_name, t_addr))
                            continue
                        except ValueError:
                            pass
                    # Fall back to a recorded opaque direct-call mock for imports, force-mocked, or deep/complex callees
                    require(len(mock_callees) < MAX_SLOTS, "Too many mocked callees")
                    known_widths = None
                    if not is_imp:
                        try:
                            t_addr, t_fsize, _ = elf.resolve_symbol(tgt)
                            _, _, _, tops = elf.inspect(t_addr, None, limit=MAX_CALLEE_SIZE)
                            tinfo = _analyze_routine(elf, t_addr, t_name, tops, {})
                            known_widths = [INT_BITS[t] for t in tinfo["args"] if t not in FLOAT_BITS]
                        except ValueError:
                            known_widths = None
                    mock_callees[t_name] = dict(address=tgt, is_import=is_imp, widths=known_widths)
                    root_direct_callees.add((t_name, tgt))
                    continue
                else:
                    if elf.is_import_stub(tgt):
                        # Inside an emulated internal callee, leave cold guards (e.g. __stack_chk_fail) unmapped.
                        continue
                    t_addr, t_fsize, t_name = elf.resolve_symbol(tgt)
                    t_ext, _, _ = elf.decode_extent(t_addr, t_fsize, limit=MAX_CALLEE_SIZE)
                    walk(t_addr, t_name, t_ext, r_map, c_map, active, is_root=False)
        info = _analyze_routine(elf, fn_addr, fn_name, fops, c_map)
        c_map[fn_addr] = info
        r_map[fn_name] = dict(address=fn_addr, size=len(fcode), args=info["args"], returns=info["returns"])
        if is_root:
            indirect_live_map.update(info["indirect_live"])
        active.remove(fn_addr)

    walk(addr, name, actual_size, routines, callees_meta, set(), is_root=True)
    uses_tls = any(info.get("tls") for info in callees_meta.values())

    # Collect RIP-relative global bindings and static branch/constant hints from root
    bindings = {cname: caddr for cname, caddr in sorted(root_direct_callees)}
    if uses_tls:
        bindings["DECOMP_THREAD_BASE"] = TLS_BASE
    edges = []
    cmovs = []
    jt_hints = []
    for jt_pc, jt in sorted(root_jts.items()):
        for t in jt["targets"]:
            if t not in dead_pcs:
                edges.append([jt_pc, t])
        mv = jt["min_val"]
        jt_hints.extend(range(mv, mv + jt["count"]))
        jt_hints.extend([mv - 1, mv + jt["count"]])
    hints = jt_hints + [0, 1, 2, 3, 4, 5, 7, 8, 16, 255, -1, 0x7FFFFFFF, 0x80000000, 0x100000000]
    mock_site_pcs = {}
    for op in ops:
        if op.address in dead_pcs:
            continue
        m = op.mnemonic
        if m.startswith("j") and m != "jmp" and op.operands and op.operands[0].type == 2:
            for dst in (op.address + op.size, op.operands[0].imm):
                if (op.address, dst) not in dead_edges and dst not in dead_pcs:
                    edges.append([op.address, dst])
        elif m.startswith("cmov"):
            cmovs.append(op.address)
        if (m == "call" or (m == "jmp" and op.address not in root_jts and op.operands and op.operands[0].type == 2 and not (addr <= op.operands[0].imm < addr + actual_size))):
            if op.operands and op.operands[0].type == 2:
                tgt = op.operands[0].imm
                for mname, minfo in mock_callees.items():
                    if minfo["address"] == tgt:
                        mock_site_pcs.setdefault(mname, []).append(op.address)
        if m in ("cmp", "test", "and", "sub", "add", "or", "bt") and op.operands and op.operands[-1].type == 2:
            h = op.operands[-1].imm
            hints.extend([h, h - 1, h + 1, -h])
        for a in op.operands:
            if a.type == 3:
                if m == "lea" and a.mem.disp:
                    hints.extend([-a.mem.disp, -a.mem.disp + 1])
                if a.mem.base and op.reg_name(a.mem.base) == "rip":
                    loc = op.address + op.size + a.mem.disp
                    if not uses_tls:
                        require(not elf.is_tls(loc, max(1, a.size)), "Global requires TLS")
                    require(elf.find_segment(loc, 1) is not None, f"Unmapped global {loc:#x}")
                    bindings[f"D_{loc:08X}"] = loc

    for mname, minfo in mock_callees.items():
        minfo["sites"] = sorted(mock_site_pcs.get(mname, []))

    has_indirect = any(
        o.address not in dead_pcs
        and o.address not in root_jts
        and (
            (o.mnemonic in ("call", "notrack call") and o.operands[0].type != 2)
            or (o.mnemonic in ("jmp", "notrack jmp") and o.operands[0].type != 2)
        )
        for o in ops
    )
    has_direct = bool(root_direct_callees)
    has_vex = any(vex_emu.is_vex(o) for o in ops)
    if uses_tls:
        strategy = "general_tls"
    elif has_indirect:
        strategy = "general_indirect"
    elif mock_callees or intrinsics:
        strategy = "general_mocked"
    elif root_jts:
        strategy = "general_switch"
    elif has_direct:
        strategy = "general_graph"
    elif has_vex:
        strategy = "general_simd"
    elif bindings:
        strategy = "general_globals"
    else:
        strategy = "general_layout"

    got_locs = set()
    for rname, rinfo in routines.items():
        lim = MAX_ROOT_SIZE if rname == name else MAX_CALLEE_SIZE
        _, _, _, rops = elf.inspect(rinfo["address"], rinfo["size"], limit=lim)
        got_locs.update(_find_got_slots(elf, rops))
    got_slots = {str(loc): GOT_DATA_BASE + i * 64 for i, loc in enumerate(sorted(got_locs)[:32])}

    contract = dict(
        edges=edges,
        cmovs=cmovs,
        hints=list(dict.fromkeys(hints))[:64],
        indirect_live={str(pc): [list(x) for x in sorted(v)] for pc, v in sorted(indirect_live_map.items())},
        mock_callees={k: mock_callees[k] for k in sorted(mock_callees)},
        intrinsics={k: intrinsics[k] for k in sorted(intrinsics)},
        jump_tables={str(pc): jt for pc, jt in sorted(root_jts.items())},
        dead_pcs=sorted(dead_pcs),
        force_mock=sorted(force_mock_set),
        tls=uses_tls,
    )
    if got_slots:
        contract["got_slots"] = got_slots
    return dict(
        kind="generated",
        generation=6,
        synthesis=strategy,
        function=name,
        address=addr,
        size=actual_size,
        routines=routines,
        bindings=bindings,
        links=[],
        buffer_bytes=48 * 4096,
        contract=contract,
    )


def _float_bits(t, i, j):
    width = 64 if t in ("f64", "__m128d") else 32
    count = FLOAT_BITS[t] // width
    fmt = "<" + ("f" if width == 32 else "d") * count
    vals = [FLOAT_SEEDS[(i * (j + 1) + j + k) % len(FLOAT_SEEDS)] for k in range(count)]
    return int.from_bytes(struct.pack(fmt, *vals), "little")


class Guest(rt.ReplayVM):
    """Bounded Unicorn x86-64 guest with on-demand pages, VEX.128/256, BMI, and call tracing."""

    def __init__(self, image, spec, lib=None, replacements=None):
        super().__init__()
        self.elf = elf_image.ElfImage.cached(image)
        self.spec = spec
        self.root = spec["function"]
        self.sig = spec["routines"][self.root]
        self.vex = vex_emu.VexEmulator()
        self.cs = Cs(CS_ARCH_X86, CS_MODE_64)
        self.cs.detail = True
        self.replacements = dict(replacements or {})
        if lib and self.root not in self.replacements:
            self.replacements[self.root] = lib
        self.lib = lib or bool(self.replacements)

        self.arena_pages = set()
        self.global_pages = {}  # page -> (init_bytes, writable)
        self.trampolines = {}   # tramp_addr -> slot_idx (indirect slots)
        self.slot_widths = {}   # slot_idx -> list of GP bit widths (shared by indirect & mock slots)
        self.mock_addrs = {}    # callee_addr -> (slot_idx, is_import)
        self.intrinsic_addrs = {}  # callee_addr -> kind ('memset', 'memcpy', ...)
        self.callee_meta = {}   # addr -> (arg_widths, ret_type, rname)
        self.callee_redirect = {}  # retail callee addr -> rust entry addr (for mixed_replay)
        self.entry_counts = {rname: 0 for rname in spec["routines"]}
        self.decode = {}
        self.vex_ops = {}
        self.cmov_pcs = set(spec["contract"].get("cmovs", []))
        self.is_root_code = set()
        self.uses_tls = bool(spec["contract"].get("tls", False))

        # Map all routines (retail bytes for unreplaced routines; 1-byte stub for replaced callees)
        root_lo = spec["address"]
        root_hi = root_lo + spec["size"]
        for rname, rinfo in spec["routines"].items():
            raddr = rinfo["address"]
            is_replaced = rname in self.replacements
            if rname == self.root and is_replaced:
                continue
            if is_replaced:
                # Replaced internal callee: install a watched 1-byte redirect point at its canonical retail address
                self.map(raddr, 1, rt.RX)
                self.vm.mem_write(raddr, b"\x90")
            else:
                lim = MAX_ROOT_SIZE if rname == self.root else MAX_CALLEE_SIZE
                _, _, rcode, rops = self.elf.inspect(raddr, rinfo["size"], limit=lim)
                self.map(raddr, len(rcode), rt.RX)
                self.vm.mem_write(raddr, rcode)
                for o in rops:
                    self.decode[o.address] = o
                    if vex_emu.is_vex(o):
                        self.vex_ops[o.address] = o
                    if rname == self.root:
                        self.is_root_code.add(o.address)
            if rname != self.root:
                widths = [INT_BITS[t] for t in rinfo["args"] if t not in FLOAT_BITS]
                self.callee_meta[raddr] = (widths, rinfo["returns"], rname)
                self.watch[raddr] = self._on_callee

        # Map deterministic read-only backing targets for zero-filled GOT slots (e.g. __stack_chk_guard)
        self.got_slots = {int(k): v for k, v in spec["contract"].get("got_slots", {}).items()}
        if self.got_slots:
            self.map(GOT_DATA_BASE, 4096, UC_PROT_READ)
            for idx, (loc, target) in enumerate(sorted(self.got_slots.items())):
                self.vm.mem_write(target, struct.pack("<Q", 0x5A5A5A5A5A5A5A5A ^ idx) * 8)
            for loc in sorted(self.got_slots):
                self.ensure_global_page(loc & ~4095)

        # Pre-map read-only switch jump-table pages
        for jt in spec["contract"].get("jump_tables", {}).values():
            for p in jt.get("pages", ()):
                self.ensure_global_page(p)

        # Map pure stdlib memory/string intrinsics as deterministic recorded handlers
        for iname, iinfo in spec["contract"].get("intrinsics", {}).items():
            iaddr = iinfo["address"]
            require(not (root_lo <= iaddr < root_hi), "Intrinsic overlaps root code")
            self.map(iaddr, 16, rt.RX)
            self.vm.mem_write(iaddr, b"\xc3")
            self.intrinsic_addrs[iaddr] = iinfo["kind"]
            self.watch[iaddr] = self._on_intrinsic

        # Map bounded TLS block when the function uses fs:/gs:
        if self.uses_tls:
            self.map(TLS_BASE, 4096, rt.RW)
            self.map(TLS_DATA_BASE, TLS_DATA_SIZE, rt.RW)

        # Load Rust replacement modules (single root or multi-routine mixed_replay)
        self.entry = spec["address"]
        for idx, (rname, rpath) in enumerate(sorted(self.replacements.items())):
            require(rname in spec["routines"], f"Unknown routine replacement {rname}")
            base = rt.RUST_BASE + idx * 0x100000
            rentry = self.load_at(base, rpath, rname, spec["bindings"])
            if rname == self.root:
                self.entry = rentry
            else:
                self.callee_redirect[spec["routines"][rname]["address"]] = rentry

        self.vm.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, self._on_mem)
        self.initial = self.vm.context_save()

        # Per-trial mutable state
        self.trace_log = []
        self.prev_pc = None
        self.pending = []
        self.cmov_hits = set()
        self.obs_reads = set()
        self.recent_loads8 = []
        self.recent_scalars = []
        self.tramp_rets = {}
        self.tramp_ret_log = []
        self.tramp_reg_snap = {}
        self.cmp_records = []
        self.event_stack_snaps = []
        self.last_cmp = None
        self.observe_detail = False

    def load_at(self, base, path, name, bindings):
        with open(path, "rb") as stream:
            elf = rt.ELFFile(stream)
            if elf["e_machine"] != "EM_X86_64" or elf["e_type"] != "ET_DYN":
                raise ValueError("Invalid Rust ELF")
            for segment in elf.iter_segments():
                if segment["p_type"] != "PT_LOAD" or not segment["p_memsz"]:
                    continue
                addr = base + segment["p_vaddr"]
                if addr + segment["p_memsz"] > base + 0x100000:
                    raise ValueError("Rust image too large")
                self.map(addr, segment["p_memsz"], rt.RX if segment["p_flags"] & 1 else rt.RW)
                self.vm.mem_write(addr, segment.data())
            for section in elf.iter_sections():
                if section["sh_type"] != "SHT_RELA":
                    continue
                table = elf.get_section(section["sh_link"])
                for rel in section.iter_relocations():
                    kind = rel["r_info_type"]
                    symbol = table.get_symbol(rel["r_info_sym"])
                    if kind == 8:
                        value = base
                    elif kind in (1, 6, 7):
                        value = bindings.get(symbol.name, 0) if symbol["st_shndx"] == "SHN_UNDEF" else base + symbol["st_value"]
                    else:
                        continue
                    self.vm.mem_write(base + rel["r_offset"], struct.pack("<Q", (value + rel["r_addend"]) & ((1 << 64) - 1)))
            symbol, = elf.get_section_by_name(".dynsym").get_symbol_by_name(name)
            if symbol["st_shndx"] == "SHN_UNDEF" or symbol["st_info"]["type"] != "STT_FUNC":
                raise ValueError("Missing Rust export")
            return base + symbol["st_value"]

    def _run_entry(self, entry, args=(), limit=8192, seed=0, stack_seed=None, invert_stack=False):
        require(len(args) <= 6 + MAX_STACK_ARGS and 1 <= limit <= 100000, "Unsupported entry contract")
        vm = self.vm
        self.events.clear()
        self.visited.clear()
        rng = random.Random(seed)
        s_rng = random.Random(seed if stack_seed is None else stack_seed)
        s_bytes = s_rng.randbytes(65536)
        if invert_stack:
            s_bytes = bytes(b ^ 0xFF for b in s_bytes)
        vm.mem_write(rt.STACK_BASE, s_bytes)
        if len(args) <= 6:
            sp = rt.STACK_BASE + 65536 - 8
        else:
            extra = len(args) - 6
            sp = ((rt.STACK_BASE + 65536 - 8 - 8 * extra) & ~15) - 8
            for k, v in enumerate(args[6:]):
                vm.mem_write(sp + 8 + 8 * k, struct.pack("<Q", v & ((1 << 64) - 1)))
        vm.mem_write(sp, struct.pack("<Q", rt.END_PC))
        vm.reg_write(X.UC_X86_REG_RSP, sp)
        for r in rt.GP + rt.SAVED + (X.UC_X86_REG_RAX,):
            vm.reg_write(r, rng.getrandbits(64))
        for r, v in zip(rt.GP, args[:6]):
            vm.reg_write(r, v)
        saved = [vm.reg_read(r) for r in rt.SAVED]
        vm.emu_start(entry, rt.END_PC, count=limit, timeout=500000)
        if (
            vm.reg_read(X.UC_X86_REG_RIP) != rt.END_PC
            or vm.reg_read(X.UC_X86_REG_RSP) != sp + 8
            or saved != [vm.reg_read(r) for r in rt.SAVED]
        ):
            raise ValueError("Instruction bound or ABI exit mismatch")
        return vm.reg_read(X.UC_X86_REG_RAX)

    def _capture_args(self, widths, snap_stack=True):
        """Capture call arguments, normalizing local stack pointers by aliasing slot + pointed bytes."""
        raw = self.arguments(widths)
        norm = []
        snaps = {}
        seen_stack = {}
        stack_lo = rt.STACK_BASE
        stack_hi = rt.STACK_BASE + 65536 - 8  # stop before root END_PC slot
        for idx, (w, v) in enumerate(zip(widths, raw)):
            if w == 64 and stack_lo <= v < rt.STACK_BASE + 65536:
                sid = seen_stack.setdefault(v, len(seen_stack))
                norm.append(("stack_ptr", sid))
                if snap_stack and v < stack_hi:
                    snaps[idx] = self.read(v, min(32, stack_hi - v))
            else:
                norm.append(v)
        return tuple(norm), snaps

    def ensure_arena_page(self, page):
        page &= ~4095
        if page in self.arena_pages:
            return
        require(len(self.arena_pages) < MAX_ARENA_PAGES, "Arena page budget exceeded")
        self.map(page, 4096, rt.RW)
        self.arena_pages.add(page)

    def ensure_global_page(self, page):
        page &= ~4095
        if page in self.global_pages:
            return
        require(len(self.global_pages) < MAX_GLOBAL_PAGES, "Global page budget exceeded")
        info = self.elf.page(page)
        require(info is not None, f"Unmapped ELF page {page:#x}")
        data, writable, executable = info
        if not writable and self.got_slots:
            buf = bytearray(data)
            patched = False
            for loc, target in self.got_slots.items():
                if page <= loc <= page + 4088:
                    buf[loc - page : loc - page + 8] = struct.pack("<Q", target)
                    patched = True
            if patched:
                data = bytes(buf)
        flags = rt.RW if writable else (rt.RX if executable else UC_PROT_READ)
        self.map(page, 4096, flags)
        self.vm.mem_write(page, data)
        for raddr in self.callee_redirect:
            if (raddr & ~4095) == page:
                self.vm.mem_write(raddr, b"\x90")
        self.global_pages[page] = (data, writable)

    def install_slot(self, slot_idx, widths):
        self.slot_widths[slot_idx] = list(widths)
        for parity in (0, 1):
            taddr = TRAMPOLINE_BASE + (2 * slot_idx + parity) * 0x1000
            if taddr not in self.trampolines:
                self.map(taddr, 16, rt.RX)
                self.vm.mem_write(taddr, b"\xc3")
                self.trampolines[taddr] = slot_idx
                self.watch[taddr] = self._on_trampoline

    def install_mock(self, addr, slot_idx, widths, is_import=False):
        root_lo = self.spec["address"]
        root_hi = root_lo + self.spec["size"]
        require(not (root_lo <= addr < root_hi), "Mock callee overlaps root code")
        self.slot_widths[slot_idx] = list(widths)
        if addr not in self.mock_addrs:
            self.map(addr, 16, rt.RX)
            self.vm.mem_write(addr, b"\xc3")
            self.mock_addrs[addr] = (slot_idx, is_import)
            self.watch[addr] = self._on_mock

    def snapshot(self):
        ap = tuple(self.read(p, 4096) for p in sorted(self.arena_pages))
        gp = tuple(self.read(p, 4096) for p in sorted(self.global_pages) if self.global_pages[p][1])
        tp = (self.read(TLS_DATA_BASE, TLS_DATA_SIZE),) if self.uses_tls else ()
        return ap + gp + tp

    def _on_mem(self, vm, access, addr, size, value, data):
        if not self.observe_detail:
            return
        page = addr & ~4095
        in_arena = page in self.arena_pages
        in_wglob = page in self.global_pages and self.global_pages[page][1]
        in_tls = self.uses_tls and TLS_DATA_BASE <= addr <= TLS_DATA_BASE + TLS_DATA_SIZE - size
        if not (in_arena or in_wglob or in_tls):
            return
        if access == UC_MEM_READ:
            if len(self.obs_reads) < 256:
                self.obs_reads.add((addr, size))
            val = int.from_bytes(vm.mem_read(addr, size), "little")
            if size == 8:
                if len(self.recent_loads8) < 128:
                    self.recent_loads8.append((addr, val))
            elif size in (1, 2, 4):
                if len(self.recent_scalars) < 128:
                    self.recent_scalars.append((addr, size, val))

    def _on_intrinsic(self, guest, addr):
        require(self.vm.reg_read(X.UC_X86_REG_RSP) % 8 == 0, "Intrinsic stack alignment")
        kind = self.intrinsic_addrs[addr]
        rdi = self.vm.reg_read(X.UC_X86_REG_RDI)
        rsi = self.vm.reg_read(X.UC_X86_REG_RSI)
        rdx = self.vm.reg_read(X.UC_X86_REG_RDX)
        pre = self.snapshot()
        if kind == "memset":
            require(rdx <= 65536, "Oversize memset")
            if rdx:
                self.vm.mem_write(rdi, bytes([rsi & 0xFF]) * rdx)
            ret = rdi
            args = (rdi, rsi & 0xFF, rdx)
        elif kind in ("memcpy", "memmove"):
            require(rdx <= 65536, f"Oversize {kind}")
            if rdx:
                buf = bytes(self.vm.mem_read(rsi, rdx))
                self.vm.mem_write(rdi, buf)
            ret = rdi
            args = (rdi, rsi, rdx)
        elif kind == "memcmp":
            require(rdx <= 65536, "Oversize memcmp")
            a = bytes(self.vm.mem_read(rdi, rdx)) if rdx else b""
            b = bytes(self.vm.mem_read(rsi, rdx)) if rdx else b""
            ret = 0
            for x, y in zip(a, b):
                if x != y:
                    ret = (x - y) & 0xFFFFFFFF
                    break
            args = (rdi, rsi, rdx)
        elif kind == "strlen":
            n = 0
            while n < 4096:
                if self.vm.mem_read(rdi + n, 1)[0] == 0:
                    break
                n += 1
            ret = n
            args = (rdi,)
        else:
            raise ValueError(f"Unsupported intrinsic {kind}")
        self.events.append((addr, "intrinsic", args, ret, pre))
        self.event_stack_snaps.append({})
        self.vm.reg_write(X.UC_X86_REG_RAX, ret & ((1 << 64) - 1))

    def _on_mock(self, guest, addr):
        slot_idx, is_import = self.mock_addrs[addr]
        if is_import:
            require(self.vm.reg_read(X.UC_X86_REG_RSP) % 16 == 8, "Import call stack alignment")
        else:
            require(self.vm.reg_read(X.UC_X86_REG_RSP) % 8 == 0, "Mock callee stack alignment")
        widths = self.slot_widths[slot_idx]
        norm_args, snaps = self._capture_args(widths)
        if self.observe_detail:
            self.tramp_reg_snap.setdefault(slot_idx, []).append(norm_args)
        ret_val = self.tramp_rets.get(slot_idx, 0)
        self.events.append((addr, "mock", norm_args, ret_val, self.snapshot()))
        self.event_stack_snaps.append(snaps)
        self.vm.reg_write(X.UC_X86_REG_RAX, ret_val & ((1 << 64) - 1))
        self.vm.reg_write(X.UC_X86_REG_XMM0, ret_val & ((1 << 128) - 1))
        self.tramp_ret_log.append((slot_idx, ret_val))

    def _on_callee(self, guest, addr):
        # Intra-TU compilers (GCC/Clang IPA stack alignment) may call leaf helpers with 8-byte aligned RSP.
        require(self.vm.reg_read(X.UC_X86_REG_RSP) % 8 == 0, "Callee stack alignment")
        widths, _, rname = self.callee_meta[addr]
        self.entry_counts[rname] = self.entry_counts.get(rname, 0) + 1
        norm_args, snaps = self._capture_args(widths, snap_stack=False)
        self.events.append((addr, "call", norm_args, self.snapshot()))
        self.event_stack_snaps.append(snaps)
        sp = self.vm.reg_read(X.UC_X86_REG_RSP)
        ret_addr = int.from_bytes(self.read(sp, 8), "little")
        self.pending.append((ret_addr, addr))
        target = self.callee_redirect.get(addr)
        if target is not None:
            self.vm.reg_write(X.UC_X86_REG_RIP, target)

    def _on_trampoline(self, guest, addr):
        slot_idx = self.trampolines[addr]
        require(self.vm.reg_read(X.UC_X86_REG_RSP) % 16 == 8, "Indirect call stack alignment")
        widths = self.slot_widths[slot_idx]
        norm_args, snaps = self._capture_args(widths)
        if self.observe_detail:
            self.tramp_reg_snap.setdefault(slot_idx, []).append(norm_args)
        ret_val = self.tramp_rets.get(slot_idx, 0)
        self.events.append((addr, "indirect", norm_args, ret_val, self.snapshot()))
        self.event_stack_snaps.append(snaps)
        self.vm.reg_write(X.UC_X86_REG_RAX, ret_val & ((1 << 64) - 1))
        self.vm.reg_write(X.UC_X86_REG_XMM0, ret_val & ((1 << 128) - 1))
        self.tramp_ret_log.append((slot_idx, ret_val))

    def _decode_at(self, vm, addr):
        op = self.decode.get(addr)
        if op is None and self.lib:
            try:
                raw = bytes(vm.mem_read(addr, 15))
                ops = list(self.cs.disasm(raw, addr, count=1))
                if ops:
                    op = ops[0]
                    self.decode[addr] = op
                    if vex_emu.is_vex(op):
                        self.vex_ops[addr] = op
            except UcError:
                return None
        return op

    def trace(self, vm, addr, size, data):
        if self.pending and self.pending[-1][0] == addr:
            _, callee = self.pending.pop()
            _, rtype, _ = self.callee_meta[callee]
            if rtype in FLOAT_BITS:
                rval = vm.reg_read(X.UC_X86_REG_XMM0) & ((1 << FLOAT_BITS[rtype]) - 1)
            elif rtype == "void":
                rval = 0
            else:
                rval = vm.reg_read(X.UC_X86_REG_RAX) & ((1 << INT_BITS[rtype]) - 1)
            self.events.append((callee, "return", rval, self.snapshot()))
            self.event_stack_snaps.append({})

        if addr in self.is_root_code:
            self.trace_log.append(addr)
            if addr in self.cmov_pcs:
                op = self.decode[addr]
                self.cmov_hits.add((addr, int(_cmov_cond(op.mnemonic, vm.reg_read(X.UC_X86_REG_EFLAGS)))))
            if self.observe_detail:
                op = self.decode.get(addr)
                if op and len(op.operands) == 2 and op.mnemonic in (
                    "cmp", "test", "ucomiss", "ucomisd", "comiss", "comisd",
                    "vucomiss", "vucomisd", "vcomiss", "vcomisd",
                ):
                    self._record_cmp(vm, op)

        super().trace(vm, addr, size, data)
        self.prev_pc = addr

        # Emulate VEX.128 on both retail and candidate code
        op = self.vex_ops.get(addr)
        if op is None and self.lib and addr not in self.decode:
            op = self._decode_at(vm, addr)
            op = self.vex_ops.get(addr)
        if op is not None:
            self.vex.step(vm, op)

    def _record_cmp(self, vm, op):
        if len(self.cmp_records) >= 128:
            return
        m = op.mnemonic
        a0, a1 = op.operands
        is_fp = m in ("ucomiss", "ucomisd", "comiss", "comisd", "vucomiss", "vucomisd", "vcomiss", "vcomisd")
        fsize = 8 if m.endswith("sd") else 4
        def read_op(a):
            if a.type == 2:
                return ("imm", a.imm & ((1 << (8 * max(1, a0.size))) - 1), a0.size, None)
            if a.type == 1:
                rn = op.reg_name(a.reg)
                if rn in GP_MAP:
                    rk, rw = GP_MAP[rn]
                    return ("reg", vm.reg_read(GP_UC[rk]) & ((1 << rw) - 1), rw // 8, rk)
                if rn.startswith("xmm"):
                    xi = int(rn[3:])
                    bits = vm.reg_read(X.UC_X86_REG_XMM0 + xi) & ((1 << (8 * fsize)) - 1)
                    return ("xmm", bits, fsize, xi)
            if a.type == 3:
                try:
                    maddr = self.vex.mem_addr(vm, op, a)
                    w = fsize if is_fp else a.size
                    val = int.from_bytes(vm.mem_read(maddr, w), "little")
                    return ("fmem" if is_fp else "mem", val, w, maddr)
                except (UcError, ValueError, KeyError):
                    return None
            return None
        v0, v1 = read_op(a0), read_op(a1)
        if v0 and v1:
            self.cmp_records.append((op.address, m, v0, v1))

    def play(self, case, poison=31, observe=False, invert_stack=False):
        vm = self.vm
        vm.context_restore(self.initial)
        self.trace_log = []
        self.prev_pc = None
        self.pending = []
        self.cmov_hits = set()
        self.obs_reads = set()
        self.recent_loads8 = []
        self.recent_scalars = []
        self.tramp_ret_log = []
        self.tramp_reg_snap = {}
        self.cmp_records = []
        self.event_stack_snaps = []
        self.observe_detail = observe
        self.tramp_rets = {int(k): v for k, v in case.get("tramp_rets", {}).items()}

        zero_bg = case.get("zero_bg", False)
        for p in sorted(self.arena_pages):
            vm.mem_write(p, bytes(4096) if zero_bg else random.Random((case["seed"] << 20) ^ (p >> 12)).randbytes(4096))
        gmode = case.get("global_mode", 0)
        for p in sorted(self.global_pages):
            init_data, writable = self.global_pages[p]
            if writable:
                if gmode == 0:
                    vm.mem_write(p, init_data)
                elif gmode == 1:
                    vm.mem_write(p, bytes(4096))
                else:
                    vm.mem_write(p, random.Random((case["seed"] << 20) ^ (p >> 12) ^ 0x5A5A5A5A).randbytes(4096))
            else:
                vm.mem_write(p, init_data)

        if self.uses_tls:
            tls_buf = bytes(TLS_DATA_SIZE) if zero_bg else random.Random((case["seed"] << 20) ^ 0x715715).randbytes(TLS_DATA_SIZE)
            vm.mem_write(TLS_DATA_BASE, tls_buf)
            vm.mem_write(TLS_BASE, bytes(4096))
            vm.mem_write(TLS_BASE, struct.pack("<Q", TLS_DATA_BASE + 0x1000))
            vm.mem_write(TLS_BASE + 0x28, struct.pack("<Q", 0x5A5A5A5A5A5A5A5A))
            vm.reg_write(X.UC_X86_REG_FS_BASE, TLS_BASE)
            vm.reg_write(X.UC_X86_REG_GS_BASE, TLS_BASE)

        for addr, width, value in case["writes"]:
            page = addr & ~4095
            in_tls = self.uses_tls and TLS_DATA_BASE <= addr <= TLS_DATA_BASE + TLS_DATA_SIZE - width
            require(
                in_tls or page in self.arena_pages or (page in self.global_pages and self.global_pages[page][1]),
                f"Write to unmapped or read-only page {page:#x}",
            )
            vm.mem_write(addr, (value & ((1 << (8 * width)) - 1)).to_bytes(width, "little"))

        before = self.snapshot()

        # Poison all XMM/YMM registers and scratch GP registers before setting real args
        prng = random.Random(case["seed"] ^ (poison * 0x9E3779B1))
        vm.reg_write(X.UC_X86_REG_MXCSR, 0x1F80)
        # Clear DF flag so rep movs*/stos* always advance forward
        vm.reg_write(X.UC_X86_REG_EFLAGS, vm.reg_read(X.UC_X86_REG_EFLAGS) & ~0x400)
        for j in range(16):
            vm.reg_write(X.UC_X86_REG_YMM0 + j, prng.getrandbits(256))
        for r in (X.UC_X86_REG_R10, X.UC_X86_REG_R11):
            vm.reg_write(r, prng.getrandbits(64))

        for j, fbits in enumerate(case["floats"]):
            vm.reg_write(X.UC_X86_REG_XMM0 + j, fbits & ((1 << 128) - 1))

        self.entry_counts[self.root] = self.entry_counts.get(self.root, 0) + 1
        s_seed = (31 + 17 * case["seed"]) if invert_stack else (poison + 17 * case["seed"])
        val = self._run_entry(
            self.entry,
            case["args"],
            limit=8192,
            seed=poison + 17 * case["seed"],
            stack_seed=s_seed,
            invert_stack=invert_stack,
        )

        # Finalize any tail-called internal callee whose return address is END_PC
        while self.pending and self.pending[-1][0] == rt.END_PC:
            _, callee = self.pending.pop()
            _, rtype, _ = self.callee_meta[callee]
            if rtype in FLOAT_BITS:
                rval = vm.reg_read(X.UC_X86_REG_XMM0) & ((1 << FLOAT_BITS[rtype]) - 1)
            elif rtype == "void":
                rval = 0
            else:
                rval = vm.reg_read(X.UC_X86_REG_RAX) & ((1 << INT_BITS[rtype]) - 1)
            self.events.append((callee, "return", rval, self.snapshot()))
            self.event_stack_snaps.append({})

        require(not self.pending, "Missing internal callee return")

        rtype = self.sig["returns"]
        if rtype in FLOAT_BITS:
            val = vm.reg_read(X.UC_X86_REG_XMM0) & ((1 << FLOAT_BITS[rtype]) - 1)
        elif rtype == "void":
            val = 0
        else:
            val &= (1 << INT_BITS[rtype]) - 1

        after = self.snapshot()
        observable = bool(val or self.events or after != before)
        return (val, tuple(self.events), after), observable


def _infer_slot_widths(spec, site_pc):
    """Initial static estimate of indirect call GP argument widths at site_pc."""
    live = spec["contract"].get("indirect_live", {}).get(str(site_pc), [])
    by_reg = {}
    for reg, w in live:
        by_reg[reg] = max(by_reg.get(reg, 0), w)
    widths = []
    for r in GP_ARGS:
        if r in by_reg:
            widths.append(by_reg[r])
        else:
            break
    if not widths:
        widths = [64]
    return widths


def discover(ref, spec, required, edges, cmov_wanted):
    """Dynamically explore layout, globals, indirect calls, and branches."""
    hints = spec["contract"]["hints"]
    arg_types = ref.sig["args"]
    gp_types = [t for t in arg_types if t not in FLOAT_BITS]
    fl_types = [t for t in arg_types if t in FLOAT_BITS]

    # Allocate initial arena objects for each pointer argument
    obj_bases = []
    ptr_arg_bases = {}
    for j, t in enumerate(gp_types):
        if t == "ptr":
            base = ARENA_BASE + len(obj_bases) * OBJ_STRIDE
            obj_bases.append(base)
            ptr_arg_bases[j] = base
            ref.ensure_arena_page(base)

    links = {}         # src_addr -> dst_base
    slots = []         # list of {kind:'indirect'|'mock', addr, name, is_import, site_pc, widths, returns_ptr, ret_obj}
    slot_by_addr = {}  # addr -> slot_idx (indirect slots only)
    fields = set()     # (addr, width)
    small_fields = set()
    nonzero_fields = set()
    targeted = deque()

    # Pre-install opaque mocked direct callees into the shared trampoline slot table
    for mname, minfo in sorted(spec["contract"].get("mock_callees", {}).items()):
        k = len(slots)
        sites = minfo.get("sites", [])
        if minfo.get("widths") is not None:
            widths = list(minfo["widths"])
        else:
            widths = _infer_slot_widths(spec, sites[0]) if sites else [64]
        ref.install_mock(minfo["address"], k, widths, is_import=minfo.get("is_import", False))
        slots.append(dict(
            kind="mock",
            name=mname,
            addr=minfo["address"],
            is_import=minfo.get("is_import", False),
            site_pc=sites[0] if sites else 0,
            widths=widths,
            returns_ptr=False,
            ret_obj=0,
        ))

    seen = set()
    taken = set()
    cmov_seen = set()
    tramp_hits = set()
    selected = []
    effect = False

    def alloc_obj(extra_offset=0):
        require(len(obj_bases) < MAX_OBJECTS, "Object allocation limit")
        base = ARENA_BASE + len(obj_bases) * OBJ_STRIDE
        obj_bases.append(base)
        ref.ensure_arena_page(base)
        if 0 <= extra_offset < 0x100000:
            ref.ensure_arena_page(base + extra_offset)
        return base

    has_jts = bool(spec["contract"].get("jump_tables"))
    jt_span = sum(jt["count"] + 2 for jt in spec["contract"].get("jump_tables", {}).values())

    def make_case(i, override_writes=None, override_tramp=None, override_args=None):
        h = hints[i % len(hints)]
        if override_args is not None:
            args = list(override_args)
        else:
            args = []
            nh = len(hints)
            scalar_idx = 0
            for j, t in enumerate(gp_types):
                if t == "ptr":
                    null_arg = (i >= 4 and (i % (len(gp_types) + 5) == j) and (i % 2 == 0))
                    args.append(0 if null_arg else ptr_arg_bases[j])
                else:
                    if has_jts and i < min(48, jt_span + 4):
                        v = hints[i % nh]
                    elif i < 2:
                        v = hints[(i + scalar_idx) % nh]
                    elif i % 3 == 0:
                        # Independent small-grid combinations to cover all orderings (a<b<c, b<a<c, etc.)
                        v = [0, 1, 3, 7, 15, 255][((i // 3) // (3 ** min(scalar_idx, 3)) + scalar_idx) % 6]
                    else:
                        v = hints[(i * (scalar_idx + 1) + scalar_idx * 5 + (i // nh)) % nh]
                    scalar_idx += 1
                    args.append(v & ((1 << INT_BITS[t]) - 1))
        floats = [_float_bits(t, i, j) for j, t in enumerate(fl_types)]
        writes = []
        written_addrs = set()

        # Always populate discovered links (occasionally nulling one to test null checks)
        for j, (src_addr, dst_base) in enumerate(sorted(links.items())):
            null_this = (i >= 4 and (i % (len(links) + 3) == j) and (i % 2 == 1))
            writes.append([src_addr, 8, 0 if null_this else dst_base])
            written_addrs.add(src_addr)

        # Populate discovered indirect dispatch slots (alternating T0/T1) and mocked direct callees
        tramp_rets = {}
        for k, sl in enumerate(slots):
            if sl.get("kind", "indirect") == "indirect":
                parity = (i + k) % 2
                taddr = TRAMPOLINE_BASE + (2 * k + parity) * 0x1000
                writes.append([sl["addr"], 8, taddr])
                written_addrs.add(sl["addr"])
            if override_tramp and k in override_tramp:
                tramp_rets[str(k)] = override_tramp[k]
            elif sl["returns_ptr"]:
                tramp_rets[str(k)] = 0 if (i % 3 == 0) else sl["ret_obj"]
            else:
                tramp_rets[str(k)] = hints[(i + k) % len(hints)] & ((1 << 64) - 1)

        # Populate observed non-link fields
        has_fp = bool(fl_types) or ref.sig["returns"] in FLOAT_BITS
        for j, (faddr, fw) in enumerate(sorted(fields)):
            if faddr in written_addrs:
                continue
            if (faddr, fw) in nonzero_fields:
                v = [1, 2, 3, 4, 7][(i + j) % 5]
            elif (faddr, fw) in small_fields:
                v = [0, 1, 2, 3][(i + j) % 4]
            elif has_fp and fw in (4, 8) and i >= 2 and i % 3 != 2:
                v = _float_bits("f64" if fw == 8 else "f32", i, j)
            elif i < 2:
                v = i
            elif i % 5 == 4:
                continue  # leave random background bytes
            else:
                v = hints[(i + j) % len(hints)]
            writes.append([faddr, fw, v & ((1 << (8 * fw)) - 1)])
            written_addrs.add(faddr)

        if override_writes:
            # Replace any conflicting address with targeted override
            ov_addrs = {w[0] for w in override_writes}
            writes = [w for w in writes if w[0] not in ov_addrs]
            writes.extend(override_writes)

        return dict(
            seed=2000 + i,
            zero_bg=(i < 2),
            global_mode=0 if i in (0, 2, 6, 12) else (1 if i == 1 else 2),
            args=args,
            floats=floats,
            writes=writes,
            tramp_rets=tramp_rets,
        )

    def try_repair(case, exc):
        """Attempt one deterministic fault repair on the current trial."""
        pc = ref.vm.reg_read(X.UC_X86_REG_RIP)
        msg = str(exc)

        # 1. Code fetch fault -> indirect call / tail jump through slot
        if "FETCH_UNMAPPED" in msg:
            src_addr = next((a for a, v in reversed(ref.recent_loads8) if v == pc), None)
            if src_addr is None or len(slots) >= MAX_SLOTS:
                return False
            site_pc = ref.prev_pc
            site_op = ref.decode.get(site_pc)
            if not site_op or site_op.mnemonic not in ("call", "jmp"):
                return False
            if src_addr not in slot_by_addr:
                k = len(slots)
                widths = _infer_slot_widths(spec, site_pc)
                ref.install_slot(k, widths)
                sl = dict(kind="indirect", addr=src_addr, site_pc=site_pc, widths=widths, returns_ptr=False, ret_obj=0)
                slots.append(sl)
                slot_by_addr[src_addr] = k
            k = slot_by_addr[src_addr]
            taddr = TRAMPOLINE_BASE + (2 * k) * 0x1000
            case["writes"] = [w for w in case["writes"] if w[0] != src_addr] + [[src_addr, 8, taddr]]
            case["tramp_rets"].setdefault(str(k), 0)
            return True

        op = ref.decode.get(pc)
        if op is None:
            return False

        # 2. Divide-by-zero / arithmetic exception
        if "EXCEPTION" in msg and op.mnemonic in ("div", "idiv"):
            if op.operands and op.operands[0].type == 3:
                try:
                    maddr = ref.vex.mem_addr(ref.vm, op, op.operands[0])
                    w = op.operands[0].size
                    nonzero_fields.add((maddr, w))
                    case["writes"] = [x for x in case["writes"] if x[0] != maddr] + [[maddr, w, 3]]
                    return True
                except (ValueError, KeyError):
                    return False
            if ref.recent_scalars:
                maddr, w, _ = ref.recent_scalars[-1]
                nonzero_fields.add((maddr, w))
                case["writes"] = [x for x in case["writes"] if x[0] != maddr] + [[maddr, w, 3]]
                return True
            return False

        # 3. Unmapped memory read/write
        if "READ_UNMAPPED" in msg or "WRITE_UNMAPPED" in msg:
            mem_ops = [a for a in op.operands if a.type == 3]
            if not mem_ops:
                return False
            mop = mem_ops[0]
            try:
                fault_addr = ref.vex.mem_addr(ref.vm, op, mop)
            except (ValueError, KeyError):
                return False

            # Compute base and index register values if present
            base_val = None
            index_val = None
            is_rip = False
            if mop.mem.base:
                bn = op.reg_name(mop.mem.base)
                if bn == "rip":
                    is_rip = True
                elif bn in GP_MAP:
                    base_val = ref.vm.reg_read(GP_UC[GP_MAP[bn][0]])
            if mop.mem.index:
                inm = op.reg_name(mop.mem.index)
                if inm in GP_MAP:
                    index_val = ref.vm.reg_read(GP_UC[GP_MAP[inm][0]])

            # 3a. Valid ELF global/rodata/BSS page (excluding NULL page < 0x1000 and TLS unless uses_tls).
            # Never treat a NULL-base pointer dereference (e.g. [rax+0x3f0] when rax==0) as ELF page 0!
            has_nonzero_ptr = (base_val is not None and base_val >= 0x1000) or (index_val is not None and index_val >= 0x1000)
            if (
                fault_addr >= 0x1000
                and (is_rip or has_nonzero_ptr)
                and ref.elf.find_segment(fault_addr, 1) is not None
                and (ref.uses_tls or not ref.elf.is_tls(fault_addr, max(1, mop.size)))
            ):
                if (fault_addr & ~4095) not in ref.global_pages and len(ref.global_pages) < MAX_GLOBAL_PAGES:
                    ref.ensure_global_page(fault_addr & ~4095)
                    return True

            # 3b. Large offset inside an already-allocated arena object
            for ob in obj_bases:
                if ob - 0x1000 <= fault_addr < ob + 0x100000:
                    if (fault_addr & ~4095) not in ref.arena_pages and len(ref.arena_pages) < MAX_ARENA_PAGES:
                        ref.ensure_arena_page(fault_addr & ~4095)
                        return True

            # 3c. Dereference of a synthetic indirect call's return value -> mark returns_ptr!
            if base_val is not None:
                for k, rval in reversed(ref.tramp_ret_log):
                    if rval == base_val and not slots[k]["returns_ptr"]:
                        off = (fault_addr - base_val) & ((1 << 64) - 1)
                        if off >= 0x100000:
                            off = 0
                        ret_obj = alloc_obj(off)
                        slots[k]["returns_ptr"] = True
                        slots[k]["ret_obj"] = ret_obj
                        case["tramp_rets"][str(k)] = ret_obj
                        return True

            # 3d. Dereference of an 8-byte pointer loaded from arena or writable global
            if base_val is not None and len(links) < 12:
                src_addr = next((a for a, v in reversed(ref.recent_loads8) if v == base_val and a not in links), None)
                if src_addr is not None:
                    off = (fault_addr - base_val) & ((1 << 64) - 1)
                    if off >= 0x100000:
                        off = 0
                    dst_base = alloc_obj(off)
                    links[src_addr] = dst_base
                    case["writes"] = [w for w in case["writes"] if w[0] != src_addr] + [[src_addr, 8, dst_base]]
                    return True

            # 3e. Out-of-bounds indexed access from a large random scalar field
            if mop.mem.index or any(a.size in (1, 2, 4) for a in op.operands):
                for saddr, sw, sval in reversed(ref.recent_scalars):
                    if (saddr, sw) not in small_fields and sval > 8:
                        small_fields.add((saddr, sw))
                        case["writes"] = [w for w in case["writes"] if w[0] != saddr] + [[saddr, sw, 0]]
                        return True
        return False

    def _clone_case(parent, seed, override_writes=None, override_tramp=None, override_args=None, override_floats=None):
        writes = [list(w) for w in parent["writes"]]
        if override_writes:
            ov_addrs = {w[0] for w in override_writes}
            writes = [w for w in writes if w[0] not in ov_addrs]
            writes.extend(override_writes)
        tramp_rets = dict(parent["tramp_rets"])
        if override_tramp:
            for k, v in override_tramp.items():
                tramp_rets[str(k)] = v
        # Ensure all currently discovered indirect slots have valid trampolines
        for k, sl in enumerate(slots):
            if sl.get("kind", "indirect") == "indirect" and not any(w[0] == sl["addr"] for w in writes):
                taddr = TRAMPOLINE_BASE + (2 * k + (seed % 2)) * 0x1000
                writes.append([sl["addr"], 8, taddr])
            tramp_rets.setdefault(str(k), sl["ret_obj"] if sl["returns_ptr"] else 0)
        args = list(parent["args"])
        if override_args:
            for j, v in override_args.items():
                if 0 <= j < len(args):
                    args[j] = v
        floats = list(parent["floats"])
        if override_floats:
            for j, v in override_floats.items():
                if 0 <= j < len(floats):
                    floats[j] = v
        return dict(
            seed=parent["seed"],
            zero_bg=parent["zero_bg"],
            global_mode=parent["global_mode"],
            args=args,
            floats=floats,
            writes=writes,
            tramp_rets=tramp_rets,
        )

    queued_keys = set()

    def _enqueue(key, item):
        if key not in queued_keys and len(targeted) < 256:
            queued_keys.add(key)
            targeted.append(item)

    def _writable_addr(addr, width):
        page = addr & ~4095
        if ref.uses_tls and TLS_DATA_BASE <= addr <= TLS_DATA_BASE + TLS_DATA_SIZE - width:
            return True
        return page in ref.arena_pages or (page in ref.global_pages and ref.global_pages[page][1])

    def _float_neighbors(bits, fsize):
        fmt = "<d" if fsize == 8 else "<f"
        try:
            fv = struct.unpack(fmt, bits.to_bytes(fsize, "little"))[0]
        except (OverflowError, struct.error):
            return []
        cands = [fv, fv - 1.0, fv + 1.0, -fv, 0.0, float("nan")]
        out = []
        for x in cands:
            try:
                out.append(int.from_bytes(struct.pack(fmt, x), "little"))
            except (OverflowError, struct.error):
                pass
        return out

    def harvest_cmp_feedback(case):
        """Clone parent case with targeted cmp/test/ucomis values to flip uncovered branches."""
        # Always queue one exact non-zero equality boundary probe per FP comparison
        # so > vs >= and < vs <= off-by-one mutations are caught even after branch coverage.
        for cmp_pc, mnem, v0, v1 in ref.cmp_records:
            if mnem in ("ucomiss", "ucomisd", "comiss", "comisd", "vucomiss", "vucomisd", "vcomiss", "vcomisd"):
                for op_a, op_b in ((v0, v1), (v1, v0)):
                    if op_a[0] == "xmm":
                        b_bits, fsize = op_b[1], op_b[2]
                        fmt = "<d" if fsize == 8 else "<f"
                        try:
                            fv = struct.unpack(fmt, b_bits.to_bytes(fsize, "little"))[0]
                        except (OverflowError, struct.error):
                            continue
                        if fv == fv and fv != 0.0 and abs(fv) < 1e30:
                            fmask = (1 << (8 * fsize)) - 1
                            for fi, fbits in enumerate(case["floats"]):
                                if (fbits & fmask) == op_a[1]:
                                    _enqueue(("feq_once", cmp_pc, fi), (case, None, None, None, {fi: b_bits}))
        missing_pcs = {src for src, _ in (edges - taken)}
        if not missing_pcs:
            return
        for cmp_pc, mnem, v0, v1 in ref.cmp_records:
            if not any(0 < bpc - cmp_pc <= 20 for bpc in missing_pcs):
                continue

            # A. Floating-point comparisons (ucomiss/vucomiss/ucomisd/vucomisd)
            if mnem in ("ucomiss", "ucomisd", "comiss", "comisd", "vucomiss", "vucomisd", "vcomiss", "vcomisd"):
                for op_a, op_b in ((v0, v1), (v1, v0)):
                    if op_a[0] == "xmm" and op_a[3] is not None and op_a[3] < len(fl_types):
                        fi = op_a[3]
                        for nb in _float_neighbors(op_b[1], op_b[2]):
                            _enqueue(("farg", cmp_pc, fi, nb), (case, None, None, None, {fi: nb}))
                    elif op_a[0] == "fmem" and _writable_addr(op_a[3], op_a[2]):
                        maddr, mw = op_a[3], op_a[2]
                        if maddr not in links and maddr not in slot_by_addr:
                            for nb in _float_neighbors(op_b[1], op_b[2]):
                                _enqueue(("fmem", cmp_pc, maddr, nb), (case, [[maddr, mw, nb]], None, None, None))
                continue

            # B. Bitmask `test` instructions (memory, recent scalar read, scalar arg, or nullable ptr/link/return)
            if mnem == "test":
                if v0[0] == "reg" and v1[0] == "reg" and v0[3] == v1[3]:
                    rval = v0[1]
                    for j, ob in ptr_arg_bases.items():
                        if case["args"][j] == rval:
                            nv = 0 if rval else ob
                            _enqueue(("pnull", cmp_pc, j, nv), (case, None, None, {j: nv}, None))
                    for src_addr, dst_base in links.items():
                        if rval == dst_base:
                            _enqueue(("lnull", cmp_pc, src_addr, 0), (case, [[src_addr, 8, 0]], None, None, None))
                        elif rval == 0 and any(w[0] == src_addr and w[2] == 0 for w in case["writes"]):
                            _enqueue(("lnull", cmp_pc, src_addr, dst_base), (case, [[src_addr, 8, dst_base]], None, None, None))
                    for k, trv in reversed(ref.tramp_ret_log):
                        if slots[k]["returns_ptr"] and trv == rval:
                            nv = 0 if rval else slots[k]["ret_obj"]
                            _enqueue(("tnull", cmp_pc, k, nv), (case, None, {k: nv}, None, None))
                for op_a, op_b in ((v0, v1), (v1, v0)):
                    mask_val = op_b[1]
                    if op_a[0] == "mem" and _writable_addr(op_a[3], op_a[2]):
                        maddr, mw = op_a[3], op_a[2]
                        if maddr not in links and maddr not in slot_by_addr:
                            m = (1 << (8 * mw)) - 1
                            for nv in (0, mask_val & m, (op_a[1] | mask_val) & m, (op_a[1] & ~mask_val) & m):
                                _enqueue(("tmem", cmp_pc, maddr, nv), (case, [[maddr, mw, nv]], None, None, None))
                    elif op_a[0] == "reg":
                        rval = op_a[1]
                        # Match scalar GP argument
                        for j, t in enumerate(gp_types):
                            if t != "ptr" and (case["args"][j] & ((1 << (8 * op_a[2])) - 1)) == rval:
                                m = (1 << INT_BITS[t]) - 1
                                for nv in (0, mask_val & m, (rval | mask_val) & m, (rval & ~mask_val) & m):
                                    _enqueue(("targ", cmp_pc, j, nv), (case, None, None, {j: nv}, None))
                        # Match recent scalar read
                        for saddr, sw, sval in reversed(ref.recent_scalars):
                            if sval == rval and saddr not in links and saddr not in slot_by_addr and _writable_addr(saddr, sw):
                                m = (1 << (8 * sw)) - 1
                                for nv in (0, mask_val & m, (sval | mask_val) & m, (sval & ~mask_val) & m):
                                    _enqueue(("tsreg", cmp_pc, saddr, nv), (case, [[saddr, sw, nv]], None, None, None))
                                break
                continue

            # C. Integer `cmp` instructions
            # 1. Direct memory operand compared against a runtime value
            for mem_op, other_op in ((v0, v1), (v1, v0)):
                if mem_op[0] == "mem" and _writable_addr(mem_op[3], mem_op[2]):
                    _, _, mw, maddr = mem_op
                    target_val = other_op[1]
                    if maddr not in links and maddr not in slot_by_addr:
                        m = (1 << (8 * mw)) - 1
                        for delta in (0, 1, -1):
                            nv = (target_val + delta) & m
                            _enqueue(("mem", cmp_pc, maddr, nv), (case, [[maddr, mw, nv]], None, None, None))
            # 2. Register compared against immediate or another register (matching ptr arg, scalar arg, or recent read)
            for reg_op, other_op in ((v0, v1), (v1, v0)):
                if reg_op[0] != "reg":
                    continue
                rval, other_val = reg_op[1], other_op[1]
                # 2p. Nullable pointer-arg / link / returns_ptr compared against 0
                if other_val == 0:
                    for j, ob in ptr_arg_bases.items():
                        if case["args"][j] == rval:
                            nv = 0 if rval else ob
                            _enqueue(("pcmp0", cmp_pc, j, nv), (case, None, None, {j: nv}, None))
                    for src_addr, dst_base in links.items():
                        if rval == dst_base:
                            _enqueue(("lcmp0", cmp_pc, src_addr, 0), (case, [[src_addr, 8, 0]], None, None, None))
                        elif rval == 0 and any(w[0] == src_addr and w[2] == 0 for w in case["writes"]):
                            _enqueue(("lcmp0", cmp_pc, src_addr, dst_base), (case, [[src_addr, 8, dst_base]], None, None, None))
                # 2a. Mutate matching scalar GP argument directly
                for j, t in enumerate(gp_types):
                    if t != "ptr" and (case["args"][j] & ((1 << (8 * reg_op[2])) - 1)) == rval:
                        m = (1 << INT_BITS[t]) - 1
                        for delta in (0, 1, -1):
                            nv = (other_val + delta) & m
                            _enqueue(("arg", cmp_pc, j, nv), (case, None, None, {j: nv}, None))
                # 2b. Mutate matching recent scalar memory read
                for saddr, sw, sval in reversed(ref.recent_scalars):
                    if sval == rval and saddr not in links and saddr not in slot_by_addr and _writable_addr(saddr, sw):
                        m = (1 << (8 * sw)) - 1
                        for delta in (0, 1, -1):
                            nv = (other_val + delta) & m
                            _enqueue(("sreg", cmp_pc, saddr, nv), (case, [[saddr, sw, nv]], None, None, None))
                        break
            # 3. Indirect or mocked direct call return value compared against immediate (or shifted by add/sub)
            if ref.tramp_ret_log and (v0[0] == "imm" or v1[0] == "imm"):
                imm_val = v0[1] if v0[0] == "imm" else v1[1]
                last_k, last_ret = ref.tramp_ret_log[-1]
                if not slots[last_k]["returns_ptr"]:
                    reg_val = v0[1] if v0[0] == "reg" else (v1[1] if v1[0] == "reg" else last_ret)
                    shift = (reg_val - last_ret) & 0xFFFFFFFF
                    cands = [imm_val, imm_val + 1, imm_val - 1, (imm_val - shift) & 0xFFFFFFFF, (0 - shift) & 0xFFFFFFFF]
                    for nv in cands:
                        nv &= (1 << 64) - 1
                        _enqueue(("tramp", cmp_pc, last_k, nv), (case, None, {last_k: nv}, None, None))

    def prune_slot_widths(case):
        """Run poison comparison to drop any non-deterministic scratch regs from slot widths."""
        if not slots:
            return
        snap1 = {k: list(v) for k, v in ref.tramp_reg_snap.items()}
        try:
            ref.play(case, poison=799, observe=True)
        except (UcError, ValueError):
            return
        snap2 = ref.tramp_reg_snap
        for k, calls1 in snap1.items():
            calls2 = snap2.get(k, [])
            if len(calls1) != len(calls2) or not calls1:
                continue
            cur = ref.slot_widths[k]
            keep = 0
            for idx in range(min(len(cur), len(calls1[0]), len(calls2[0]))):
                if all(c1[idx] == c2[idx] for c1, c2 in zip(calls1, calls2)):
                    keep = idx + 1
                else:
                    break
            if keep < len(cur):
                ref.slot_widths[k] = cur[:keep]
                slots[k]["widths"] = cur[:keep]

    total_steps = 0
    max_iters = max(180, min(320, len(edges) * 10))
    max_steps = 350000 if len(edges) > 16 else 200000
    for i in range(max_iters):
        want_tramps = {
            TRAMPOLINE_BASE + (2 * k + p) * 0x1000
            for k, sl in enumerate(slots)
            if sl.get("kind", "indirect") == "indirect"
            for p in (0, 1)
        }
        if (
            len(selected) >= 16
            and effect
            and required <= seen
            and taken == edges
            and cmov_seen == cmov_wanted
            and want_tramps <= tramp_hits
        ):
            break
        if total_steps >= max_steps:
            break

        if i >= 4 and targeted:
            parent_case, ov_w, ov_t, ov_a, ov_f = targeted.popleft()
            case = _clone_case(
                parent_case, 2000 + i,
                override_writes=ov_w, override_tramp=ov_t, override_args=ov_a, override_floats=ov_f,
            )
        else:
            case = make_case(i)

        ok = False
        for _ in range(10):
            try:
                out, observable = ref.play(case, poison=31, observe=True)
                total_steps += len(ref.trace_log) + 1
                ok = True
                break
            except (UcError, ValueError) as exc:
                total_steps += len(ref.trace_log) + 16
                fields.update(ref.obs_reads)
                if total_steps >= max_steps or not try_repair(case, exc):
                    break

        fields.update(ref.obs_reads)
        if not ok:
            continue

        # Prune any poison-dependent scratch registers from indirect/mock slots
        if ref.tramp_reg_snap:
            prune_slot_widths(case)
            try:
                out, observable = ref.play(case, poison=31, observe=True)
            except (UcError, ValueError):
                continue

        trace = ref.trace_log
        hits = set(zip(trace, trace[1:])) & edges
        chits = ref.cmov_hits & cmov_wanted
        thits = {e[0] for e in out[1] if e[1] == "indirect"}

        harvest_cmp_feedback(case)

        adds_cov = bool(
            (hits - taken)
            or ((set(trace) & required) - seen)
            or (chits - cmov_seen)
            or (thits - tramp_hits)
            or (observable and not effect)
        )
        if len(selected) >= 16 and not adds_cov:
            continue
        if len(selected) >= min(96, max(48, len(edges) + 12)):
            break

        # Double-poison determinism check: reject any case depending on unmodeled state
        try:
            out2, _ = ref.play(case, poison=799, observe=False)
        except (UcError, ValueError):
            continue
        if out2 != out or ref.trace_log != trace:
            continue

        seen.update(trace)
        taken.update(hits)
        cmov_seen.update(chits)
        tramp_hits.update(thits)
        effect |= observable
        selected.append(case)

    # Summarize relative field offsets inside pointer-argument objects for solver packets
    rel_fields = []
    for faddr, fw in sorted(fields):
        for j, ob in ptr_arg_bases.items():
            if ob <= faddr < ob + 0x100000:
                rel_fields.append([j, faddr - ob, fw])
                break
    return selected, slots, rel_fields[:48]


def _fmt_mem_diff(ref, case, snap_a, snap_b):
    """Locate the first differing byte between two Guest.snapshot() tuples."""
    ap = sorted(ref.arena_pages)
    gp = [p for p in sorted(ref.global_pages) if ref.global_pages[p][1]]
    regions = [("arena", p) for p in ap] + [("global", p) for p in gp]
    if ref.uses_tls:
        regions.append(("tls", TLS_DATA_BASE))
    for idx, (ba, bb) in enumerate(zip(snap_a, snap_b)):
        if ba == bb:
            continue
        kind, base = regions[idx] if idx < len(regions) else ("mem", 0)
        for off in range(len(ba)):
            if ba[off] != bb[off]:
                addr = base + off
                loc = f"{addr:#x}"
                if kind == "arena":
                    for j, aval in enumerate(case["args"]):
                        if ARENA_BASE <= aval < ARENA_BASE + MAX_OBJECTS * OBJ_STRIDE and aval <= addr < aval + OBJ_STRIDE:
                            loc = f"arg{j}+{addr - aval:#x} ({addr:#x})"
                            break
                elif kind == "tls":
                    loc = f"tls+{addr - TLS_DATA_BASE:#x}"
                end = min(len(ba), off + 8)
                return f"at {loc}: expected {ba[off:end].hex()}, got {bb[off:end].hex()}"
    return "memory snapshot length mismatch"


def _fmt_event(ref, spec, ev):
    addr, kind = ev[0], ev[1]
    addr_names = {v: k for k, v in spec.get("bindings", {}).items()}
    for rname, rinfo in spec.get("routines", {}).items():
        addr_names.setdefault(rinfo["address"], rname)
    if addr in ref.trampolines:
        cname = f"indirect#{ref.trampolines[addr]}"
    else:
        cname = addr_names.get(addr, f"{addr:#x}")
    if kind == "return":
        return f"return({cname})={ev[2]:#x}"
    args_s = ", ".join(
        f"stack#{x[1]}" if isinstance(x, tuple) else f"{x:#x}"
        for x in ev[2]
    )
    return f"{kind}:{cname}({args_s})"


def _describe_mismatch(ref, spec, case, label, a, b):
    if label == "return":
        rtype = ref.sig["returns"]
        extra = ""
        if rtype == "f32":
            fa = struct.unpack("<f", (a & 0xFFFFFFFF).to_bytes(4, "little"))[0]
            fb = struct.unpack("<f", (b & 0xFFFFFFFF).to_bytes(4, "little"))[0]
            extra = f" ({fa!r} vs {fb!r})"
        elif rtype == "f64":
            fa = struct.unpack("<d", (a & ((1 << 64) - 1)).to_bytes(8, "little"))[0]
            fb = struct.unpack("<d", (b & ((1 << 64) - 1)).to_bytes(8, "little"))[0]
            extra = f" ({fa!r} vs {fb!r})"
        return f"expected {a:#x}, got {b:#x}{extra}"
    if label == "memory":
        return _fmt_mem_diff(ref, case, a, b)
    if label == "calls":
        if len(a) != len(b):
            ea = [_fmt_event(ref, spec, e) for e in a[:4]]
            eb = [_fmt_event(ref, spec, e) for e in b[:4]]
            return f"expected {len(a)} events {ea}, got {len(b)} events {eb}"
        for idx, (ea, eb) in enumerate(zip(a, b)):
            if ea != eb:
                if ea[:-1] == eb[:-1]:
                    return f"event #{idx} {_fmt_event(ref, spec, ea)} pre-call memory {_fmt_mem_diff(ref, case, ea[-1], eb[-1])}"
                return f"event #{idx} expected {_fmt_event(ref, spec, ea)}, got {_fmt_event(ref, spec, eb)}"
    return "value diverged"


def _check_stack_snaps(snaps1, snaps2, rsnaps, prefix):
    for e_idx, (s1, s2, sr) in enumerate(zip(snaps1, snaps2, rsnaps)):
        for arg_idx, b1 in s1.items():
            b2 = s2.get(arg_idx, b"")
            br = sr.get(arg_idx, b"")
            n = min(16, len(b1), len(b2), len(br))
            # Check only the contiguous initialized prefix from offset 0 (never bleed into
            # unrelated neighboring stack slots or retail stack-canary words at higher offsets).
            for off in range(n):
                if b1[off] != b2[off]:
                    break
                if off + 8 <= n and b1[off : off + 8] == b"\x5a" * 8:
                    break
                if br[off] != b1[off]:
                    raise ValueError(
                        f"{prefix}: event #{e_idx} stack arg #{arg_idx}+{off:#x} expected {b1[off]:#04x}, got {br[off]:#04x}"
                    )


def _setup_guest_from_spec(guest, spec):
    cov = spec["coverage"]
    for p in cov["arena_pages"]:
        guest.ensure_arena_page(p)
    for p in cov["global_pages"]:
        guest.ensure_global_page(p)
    for sl in cov["indirect_slots"]:
        guest.install_slot(sl["id"], sl["widths"])
    for mk in cov.get("mock_slots", []):
        guest.install_mock(mk["address"], mk["id"], mk["widths"], is_import=mk.get("is_import", False))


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
    required = {o.address for o in root_ops if o.mnemonic not in ("nop", "endbr64") and o.address not in dead_pcs}
    edges = set(map(tuple, spec["contract"]["edges"]))
    cmov_wanted = {(pc, bit) for pc in spec["contract"]["cmovs"] for bit in (0, 1)}

    ref = Guest(image, built, None)
    if "cases" in spec:
        cov = spec["coverage"]
        _setup_guest_from_spec(ref, spec)
        cases = spec["cases"]
        slots_meta = cov["indirect_slots"]
        mocks_meta = cov.get("mock_slots", [])
        rel_fields = cov.get("discovered_fields", [])
    else:
        cases, slots, rel_fields = discover(ref, built, required, edges, cmov_wanted)
        slots_meta = [dict(id=k, widths=sl["widths"]) for k, sl in enumerate(slots) if sl.get("kind", "indirect") == "indirect"]
        mocks_meta = [
            dict(id=k, name=sl["name"], address=sl["addr"], widths=sl["widths"], is_import=sl.get("is_import", False))
            for k, sl in enumerate(slots)
            if sl.get("kind") == "mock"
        ]

    rust = None
    if lib:
        rust = Guest(image, built, lib)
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
                    detail = _describe_mismatch(ref, built, case, label, a, b)
                    raise ValueError(f"Generated mismatch in {label}, case {i}: {detail}")
            _check_stack_snaps(snaps1, snaps2, rust.event_stack_snaps, f"Generated mismatch in calls, case {i}")

    want_tramps = {TRAMPOLINE_BASE + (2 * sl["id"] + p) * 0x1000 for sl in slots_meta for p in (0, 1)}
    require(
        len(cases) >= 8
        and required <= seen
        and taken == edges
        and cmov_seen == cmov_wanted
        and want_tramps <= tramp_hits
        and effect,
        "Insufficient replay coverage",
    )

    coverage = dict(
        cases=len(cases),
        instructions=len(required),
        visited=len(required),
        branches=len(taken) + len(cmov_seen),
        edges=len(edges) + len(cmov_wanted),
        calls=call_count,
        targets=sorted(targets),
        arena_pages=sorted(ref.arena_pages),
        global_pages=sorted(ref.global_pages),
        indirect_slots=slots_meta,
        mock_slots=mocks_meta,
        discovered_fields=rel_fields,
    )
    built.update(cases=cases, coverage=coverage)
    if "cases" in spec:
        require(built == spec, "Coverage changed")
    return built


def stress(image, spec, lib, count=64):
    """Post-pass deterministic differential stress fuzzing against the retail routine."""
    require("cases" in spec and "coverage" in spec, "Stress replay requires a materialized generation-6 fixture")
    ref = Guest(image, spec, None)
    rust = Guest(image, spec, lib)
    _setup_guest_from_spec(ref, spec)
    _setup_guest_from_spec(rust, spec)

    arg_types = ref.sig["args"]
    gp_types = [t for t in arg_types if t not in FLOAT_BITS]
    fl_types = [t for t in arg_types if t in FLOAT_BITS]
    hints = spec["contract"].get("hints", [0, 1, -1])
    cases = spec["cases"]
    rng = random.Random(0x57E55 ^ count ^ spec["address"])
    edge_ints = [0, 1, 2, 3, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128, 255, 256, 0x7FFF, 0x8000, 0xFFFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, (1 << 64) - 1]
    edge_floats = [0.0, -0.0, 1.0, -1.0, 0.5, -0.5, 2.0, -2.0, 1e-6, -1e-6, 1e6, -1e6, 3.14159265, -3.14159265]

    def _rand_float_bits(t):
        width = 64 if t in ("f64", "__m128d") else 32
        nlanes = FLOAT_BITS[t] // width
        fmt = "<" + ("f" if width == 32 else "d") * nlanes
        vals = [
            rng.choice(edge_floats) if rng.random() < 0.4 else rng.uniform(-1000.0, 1000.0)
            for _ in range(nlanes)
        ]
        return int.from_bytes(struct.pack(fmt, *vals), "little")

    def _is_pointer_val(v):
        return (ARENA_BASE <= v < ARENA_BASE + MAX_OBJECTS * OBJ_STRIDE) or (TRAMPOLINE_BASE <= v < TRAMPOLINE_BASE + 2 * MAX_SLOTS * 0x1000)

    tested = 0
    attempts = 0
    max_attempts = max(count * 4, 64)
    while tested < count and attempts < max_attempts:
        attempts += 1
        base = cases[rng.randrange(len(cases))]
        args = list(base["args"])
        for j, t in enumerate(gp_types):
            if t != "ptr":
                mask = (1 << INT_BITS[t]) - 1
                pick = rng.random()
                if pick < 0.30:
                    # Stay near valid observed values (helps indexed array / pointer-like u64 args)
                    v = base["args"][j]
                elif pick < 0.55:
                    v = rng.choice(edge_ints[:12])
                elif pick < 0.78 and hints:
                    v = rng.choice(hints) + rng.choice((-1, 0, 1))
                else:
                    v = rng.choice(edge_ints) if rng.random() < 0.5 else rng.getrandbits(INT_BITS[t])
                args[j] = v & mask
        floats = [_rand_float_bits(t) for t in fl_types]
        writes = []
        for addr, width, val in base["writes"]:
            if width == 8 and _is_pointer_val(val):
                writes.append([addr, width, val])
            elif rng.random() < 0.5:
                mask = (1 << (8 * width)) - 1
                nv = rng.choice(edge_ints) if rng.random() < 0.35 else rng.getrandbits(8 * width)
                writes.append([addr, width, nv & mask])
            else:
                writes.append([addr, width, val])
        tramp_rets = {}
        for k, val in base["tramp_rets"].items():
            if _is_pointer_val(val):
                tramp_rets[k] = val
            else:
                tramp_rets[k] = rng.choice(edge_ints) if rng.random() < 0.35 else rng.getrandbits(64)

        fuzz_case = dict(
            seed=rng.getrandbits(24),
            zero_bg=(rng.random() < 0.1),
            global_mode=rng.choice((0, 1, 2)),
            args=args,
            floats=floats,
            writes=writes,
            tramp_rets=tramp_rets,
        )
        try:
            out, _ = ref.play(fuzz_case, poison=31, observe=False)
            snaps1 = list(ref.event_stack_snaps)
            trace = ref.trace_log
            out2, _ = ref.play(fuzz_case, poison=799, observe=False, invert_stack=True)
            snaps2 = list(ref.event_stack_snaps)
        except (UcError, ValueError):
            continue
        if out2 != out or ref.trace_log != trace:
            continue
        actual, _ = rust.play(fuzz_case, poison=987, observe=False)
        for a, b, label in zip(out, actual, ("return", "calls", "memory")):
            if a != b:
                detail = _describe_mismatch(ref, spec, fuzz_case, label, a, b)
                raise ValueError(f"Stress mismatch in {label}, fuzz {tested}: {detail}")
        _check_stack_snaps(snaps1, snaps2, rust.event_stack_snaps, f"Stress mismatch in calls, fuzz {tested}")
        tested += 1

    return dict(function=spec["function"], tested=tested, attempted=attempts)


def mixed_replay(image, spec, replacements):
    """Replay a generation-6 routine graph with any subset of routines replaced in Rust."""
    require("cases" in spec and "coverage" in spec, "Mixed replay requires a materialized generation-6 fixture")
    require(replacements, "No Rust replacements selected")
    for rname in replacements:
        require(rname in spec["routines"], f"Unknown routine in spec: {rname}")

    ref = Guest(image, spec, None)
    mix = Guest(image, spec, None, replacements=replacements)
    _setup_guest_from_spec(ref, spec)
    _setup_guest_from_spec(mix, spec)

    for i, case in enumerate(spec["cases"]):
        out, _ = ref.play(case, poison=31, observe=False)
        snaps1 = list(ref.event_stack_snaps)
        out2, _ = ref.play(case, poison=799, observe=False, invert_stack=True)
        snaps2 = list(ref.event_stack_snaps)
        actual, _ = mix.play(case, poison=987, observe=False)
        for a, b, label in zip(out, actual, ("return", "calls", "memory")):
            if a != b:
                detail = _describe_mismatch(ref, spec, case, label, a, b)
                raise ValueError(f"Mixed replay mismatch in {label}, case {i}: {detail}")
        _check_stack_snaps(snaps1, snaps2, mix.event_stack_snaps, f"Mixed replay mismatch in calls, case {i}")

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
        generation=6,
        cases=len(spec["cases"]),
        replaced=sorted(replacements),
        entries=entries,
        calls=spec["coverage"]["calls"],
    )


def synthesize(image, name, size=None):
    """Plan and materialize a generation-6 fixture, with adaptive callee-mock fallback."""
    spec = plan(image, name, size)
    try:
        return execute(image, spec)
    except ValueError as exc:
        if (
            str(exc) in ("Insufficient replay coverage", "Unmodeled entry state")
            and len(spec["routines"]) > 1
            and not spec["contract"].get("force_mock")
        ):
            callees = tuple(sorted(k for k in spec["routines"] if k != name))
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
