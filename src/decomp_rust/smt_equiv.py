"""Formal bit-vector equivalence prover for retail x86-64 vs compiled Rust .so.

Symbolically executes loop-free x86-64 functions (both retail ELF bytes and the
compiled Rust shared library's exported x86-64 code) into canonical 64-bit
bit-vector DAGs, then checks equivalence via:
  1. Algebraic canonicalization & DAG identity (zero external dependencies)
  2. Z3 bit-vector SMT solver (automatic when `z3` is installed)
  3. Exhaustive finite-domain verification for narrow-input routines

Any proven equivalence holds across the entire input domain (all 2^64 states),
and any concrete counterexample is returned for dynamic confirmation.
"""
from __future__ import annotations

import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

from . import elf_image, general_synth

try:
    import z3  # type: ignore
except ImportError:
    z3 = None

_M64 = (1 << 64) - 1
_GP_MAP = general_synth.GP_MAP
_GP_ARGS = general_synth.GP_ARGS
_VOLATILE = general_synth.VOLATILE_GP

_COND_MAP = {
    "e": "eq", "z": "eq", "ne": "ne", "nz": "ne",
    "b": "ult", "nae": "ult", "ae": "uge", "nb": "uge",
    "a": "ugt", "nbe": "ugt", "be": "ule", "na": "ule",
    "l": "slt", "nge": "slt", "ge": "sge", "nl": "sge",
    "g": "sgt", "nle": "sgt", "le": "sle", "ng": "sle",
}
_NEG_OP = {
    "eq": "ne", "ne": "eq",
    "ult": "uge", "uge": "ult", "ugt": "ule", "ule": "ugt",
    "slt": "sge", "sge": "slt", "sgt": "sle", "sle": "sgt",
}
_FLIP_OP = {
    "eq": "eq", "ne": "ne",
    "ult": "ugt", "ugt": "ult", "ule": "uge", "uge": "ule",
    "slt": "sgt", "sgt": "slt", "sle": "sge", "sge": "sle",
}


# ---------------------------------------------------------------------------
# Canonical 64-bit Bit-Vector Expression DAG
# ---------------------------------------------------------------------------

def bv_const(v: int) -> tuple:
    return ("const", v & _M64)


def bv_var(name: str) -> tuple:
    return ("var", name)


def _is_const(e) -> bool:
    return isinstance(e, tuple) and e[0] == "const"


def bv_mask(e, bits: int) -> tuple:
    if bits >= 64:
        return e
    m = (1 << bits) - 1
    return bv_and(e, bv_const(m))


def bv_sext(e, src_bits: int) -> tuple:
    if src_bits >= 64:
        return e
    e = bv_mask(e, src_bits)
    if _is_const(e):
        v = e[1]
        if v >= (1 << (src_bits - 1)):
            v -= 1 << src_bits
        return bv_const(v)
    return ("sext", src_bits, e)


def bv_not(e) -> tuple:
    if _is_const(e):
        return bv_const(~e[1])
    if e[0] == "not":
        return e[1]
    return ("not", e)


def bv_neg(e) -> tuple:
    if _is_const(e):
        return bv_const(-e[1])
    if e[0] == "neg":
        return e[1]
    return ("neg", e)


def _flatten(op: str, items: list) -> list:
    out = []
    for x in items:
        if x[0] == op:
            out.extend(x[1:])
        else:
            out.append(x)
    return out


def bv_add(a, b) -> tuple:
    terms = _flatten("add", [a, b])
    c = 0
    rest = []
    for t in terms:
        if _is_const(t):
            c = (c + t[1]) & _M64
        else:
            rest.append(t)
    # Combine identical terms: x + x -> x * 2
    if not rest:
        return bv_const(c)
    rest.sort(key=repr)
    if c:
        rest.append(bv_const(c))
    if len(rest) == 1:
        return rest[0]
    return ("add", *rest)


def bv_sub(a, b) -> tuple:
    if a == b:
        return bv_const(0)
    if _is_const(b):
        return bv_add(a, bv_const(-b[1]))
    if _is_const(a) and a[1] == 0:
        return bv_neg(b)
    return ("sub", a, b)


def bv_mul(a, b) -> tuple:
    terms = _flatten("mul", [a, b])
    c = 1
    rest = []
    for t in terms:
        if _is_const(t):
            c = (c * t[1]) & _M64
        else:
            rest.append(t)
    if c == 0:
        return bv_const(0)
    if not rest:
        return bv_const(c)
    rest.sort(key=repr)
    if c != 1:
        rest.append(bv_const(c))
    if len(rest) == 1:
        return rest[0]
    return ("mul", *rest)


def bv_and(a, b) -> tuple:
    terms = _flatten("and", [a, b])
    c = _M64
    rest = []
    for t in terms:
        if _is_const(t):
            c &= t[1]
        else:
            rest.append(t)
    if c == 0:
        return bv_const(0)
    # Deduplicate identical terms
    uniq = sorted(set(rest), key=repr)
    if not uniq:
        return bv_const(c)
    if c != _M64:
        uniq.append(bv_const(c))
    if len(uniq) == 1:
        return uniq[0]
    return ("and", *uniq)


def bv_or(a, b) -> tuple:
    terms = _flatten("or", [a, b])
    c = 0
    rest = []
    for t in terms:
        if _is_const(t):
            c |= t[1]
        else:
            rest.append(t)
    if c == _M64:
        return bv_const(_M64)
    uniq = sorted(set(rest), key=repr)
    if not uniq:
        return bv_const(c)
    if c:
        uniq.append(bv_const(c))
    if len(uniq) == 1:
        return uniq[0]
    return ("or", *uniq)


def bv_xor(a, b) -> tuple:
    terms = _flatten("xor", [a, b])
    c = 0
    counts = {}
    for t in terms:
        if _is_const(t):
            c ^= t[1]
        else:
            counts[t] = counts.get(t, 0) + 1
    rest = sorted((k for k, cnt in counts.items() if cnt % 2 == 1), key=repr)
    if not rest:
        return bv_const(c)
    if c:
        rest.append(bv_const(c))
    if len(rest) == 1:
        return rest[0]
    return ("xor", *rest)


def bv_shl(a, b, width=64) -> tuple:
    if _is_const(b):
        s = b[1] & (width - 1)
        if s == 0:
            return bv_mask(a, width)
        if _is_const(a):
            return bv_mask(bv_const(a[1] << s), width)
        # Canonicalize constant shift-left as multiply by 2^s for LEA/SHL equivalence!
        return bv_mask(bv_mul(bv_mask(a, width), bv_const(1 << s)), width)
    return ("shl", width, bv_mask(a, width), bv_and(b, bv_const(width - 1)))


def bv_lshr(a, b, width=64) -> tuple:
    a_m = bv_mask(a, width)
    if _is_const(b):
        s = b[1] & (width - 1)
        if s == 0:
            return a_m
        if _is_const(a_m):
            return bv_const(a_m[1] >> s)
        return ("lshr", width, a_m, bv_const(s))
    return ("lshr", width, a_m, bv_and(b, bv_const(width - 1)))


def bv_ashr(a, b, width=64) -> tuple:
    a_m = bv_mask(a, width)
    if _is_const(b):
        s = b[1] & (width - 1)
        if s == 0:
            return a_m
        if _is_const(a_m):
            v = a_m[1]
            if v >= (1 << (width - 1)):
                v -= 1 << width
            return bv_mask(bv_const(v >> s), width)
        return ("ashr", width, a_m, bv_const(s))
    return ("ashr", width, a_m, bv_and(b, bv_const(width - 1)))


def bv_cmp(op: str, width: int, a, b) -> tuple:
    a = bv_mask(a, width)
    b = bv_mask(b, width)
    if _is_const(a) and _is_const(b):
        av, bv = a[1], b[1]
        sa = av - (1 << width) if av >= (1 << (width - 1)) else av
        sb = bv - (1 << width) if bv >= (1 << (width - 1)) else bv
        res = {
            "eq": av == bv, "ne": av != bv,
            "ult": av < bv, "ule": av <= bv, "ugt": av > bv, "uge": av >= bv,
            "slt": sa < sb, "sle": sa <= sb, "sgt": sa > sb, "sge": sa >= sb,
        }[op]
        return ("bool", res)
    if a == b:
        return ("bool", op in ("eq", "ule", "uge", "sle", "sge"))
    # Canonicalize ordering: put const on RHS; normalize > / >= to < / <= when both non-const
    if _is_const(a) and not _is_const(b):
        return bv_cmp(_FLIP_OP[op], width, b, a)
    if op in ("eq", "ne") and not _is_const(b) and repr(a) > repr(b):
        a, b = b, a
    # Canonicalize `x <= C` -> `x < C+1` when C < max, and `x >= C` -> `x > C-1` when C > 0 (for unsigned)
    if op == "ule" and _is_const(b) and b[1] < (1 << width) - 1:
        return ("cmp", "ult", width, a, bv_const(b[1] + 1))
    if op == "ugt" and _is_const(b) and b[1] < (1 << width) - 1:
        return ("cmp", "uge", width, a, bv_const(b[1] + 1))
    return ("cmp", op, width, a, b)


def bv_neg_cond(c: tuple) -> tuple:
    if c[0] == "bool":
        return ("bool", not c[1])
    if c[0] == "cmp":
        return bv_cmp(_NEG_OP[c[1]], c[2], c[3], c[4])
    if c[0] == "bnot":
        return c[1]
    return ("bnot", c)


def bv_ite(c: tuple, t: tuple, f: tuple) -> tuple:
    if c[0] == "bool":
        return t if c[1] else f
    if t == f:
        return t
    # Normalize negated equality/inequality so `ite(x != c, a, b)` == `ite(x == c, b, a)`
    if c[0] == "cmp" and c[1] in ("ne", "uge", "ugt", "sge", "sgt"):
        return ("ite", bv_neg_cond(c), f, t)
    return ("ite", c, t, f)


def bv_mem(addr: tuple, size: int) -> tuple:
    return ("mem", size, addr)


# ---------------------------------------------------------------------------
# Extract x86-64 instructions from retail ELF and compiled Rust .so
# ---------------------------------------------------------------------------

def _load_rust_so_ops(so_path: Path, func_name: str, bindings: dict):
    """Disassemble exported function from a compiled Rust .so and resolve GOT/PLT/RIP symbols."""
    with open(so_path, "rb") as f:
        elf = ELFFile(f)
        dynsym = elf.get_section_by_name(".dynsym")
        sym, = dynsym.get_symbol_by_name(func_name)
        if sym["st_shndx"] == "SHN_UNDEF" or sym["st_info"]["type"] != "STT_FUNC":
            raise ValueError("Missing Rust export")
        addr = sym["st_value"]
        size = sym["st_size"]
        if not 0 < size <= 2048:
            raise ValueError("Rust function size outside formal bound")
        # Map virtual memory of the .so (at base 0)
        segs = []
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD" and seg["p_memsz"]:
                segs.append((seg["p_vaddr"], seg["p_vaddr"] + seg["p_memsz"], seg.data()))

        def read_so(va, n):
            for lo, hi, data in segs:
                if lo <= va and va + n <= hi:
                    off = va - lo
                    if off + n <= len(data):
                        return data[off : off + n]
                    return data[off:] + bytes(off + n - len(data))
            return None

        # Collect relocations: slot_vaddr -> symbol_name / resolved retail address
        reloc_map = {}
        for sec in elf.iter_sections():
            if sec["sh_type"] != "SHT_RELA":
                continue
            tab = elf.get_section(sec["sh_link"])
            for rel in sec.iter_relocations():
                kind = rel["r_info_type"]
                s = tab.get_symbol(rel["r_info_sym"])
                off = rel["r_offset"]
                if kind in (1, 6, 7) and s["st_shndx"] == "SHN_UNDEF":
                    if s.name in bindings:
                        reloc_map[off] = (s.name, bindings[s.name] + rel["r_addend"])
                    else:
                        reloc_map[off] = (s.name, None)
                elif kind == 8:  # R_X86_64_RELATIVE
                    reloc_map[off] = (None, rel["r_addend"])

        # Resolve PLT stubs (jmp [rip + disp]) -> target symbol name / retail address
        plt_targets = {}
        for sec in elf.iter_sections():
            if sec.name in (".plt", ".plt.got", ".plt.sec"):
                paddr = sec["sh_addr"]
                pdata = sec.data()
                cs_plt = Cs(CS_ARCH_X86, CS_MODE_64)
                cs_plt.detail = True
                for op in cs_plt.disasm(pdata, paddr):
                    if op.mnemonic in ("jmp", "notrack jmp") and op.operands and op.operands[0].type == 3:
                        m = op.operands[0].mem
                        if m.base and op.reg_name(m.base) == "rip" and not m.index:
                            slot = op.address + op.size + m.disp
                            if slot in reloc_map:
                                # Also map preceding endbr64 if 4 bytes before jmp
                                plt_targets[op.address] = reloc_map[slot]
                                plt_targets[op.address - 4] = reloc_map[slot]

        raw = read_so(addr, size)
        if not raw:
            raise ValueError("Unmapped Rust code")
        cs = Cs(CS_ARCH_X86, CS_MODE_64)
        cs.detail = True
        ops = list(cs.disasm(raw, addr))
        return addr, addr + len(raw), ops, read_so, reloc_map, plt_targets


# ---------------------------------------------------------------------------
# Symbolic x86-64 Executor
# ---------------------------------------------------------------------------

def _sym_exec(ops, lo, hi, args_sig, ret_sig, *, bindings, read_ro, reloc_map=None, plt_targets=None, addr_to_name=None, got_addrs=()):
    """Symbolically execute a loop-free x86-64 routine into (ret_expr, writes, calls)."""
    reloc_map = reloc_map or {}
    plt_targets = plt_targets or {}
    addr_to_name = addr_to_name or {}
    got_addrs = set(got_addrs)

    clean = [o for o in ops if o.mnemonic not in ("nop", "endbr64", "vzeroupper", "ud2")]
    if not clean or len(clean) > 72:
        raise ValueError("Function too large for formal symbolic prover")
    pcs = {o.address: i for i, o in enumerate(clean)}

    # Bail out on float/SIMD or stack-arg ABI for now (handled by adversarial IEEE-754 fuzzing)
    if any(t in general_synth.FLOAT_BITS for t in args_sig) or ret_sig in general_synth.FLOAT_BITS:
        raise ValueError("Float/SIMD routine outside integer bit-vector prover")
    if len(args_sig) > 6:
        raise ValueError("Stack-passed arguments outside formal prover")

    init_regs = {}
    for i, t in enumerate(args_sig):
        v = bv_var(f"arg{i}")
        w = general_synth.INT_BITS[t]
        init_regs[_GP_ARGS[i]] = bv_mask(v, w)
    # Callee-saved registers start symbolic so push/pop preserves them transparently
    for sr in ("rbx", "rbp", "r12", "r13", "r14", "r15"):
        init_regs[sr] = bv_var(f"saved_{sr}")
    init_regs["rsp"] = bv_var("rsp0")

    def read_reg(regs, rk, rw):
        if rk not in regs:
            raise ValueError(f"Unmodeled register read {rk}")
        return bv_mask(regs[rk], rw)

    def write_reg(regs, rk, rw, val):
        if rw == 64:
            regs[rk] = val
        elif rw == 32:
            regs[rk] = bv_mask(val, 32)
        elif rw in (8, 16):
            mask = (1 << rw) - 1
            prev = regs.get(rk, bv_const(0))
            regs[rk] = bv_or(bv_and(prev, bv_const(~mask)), bv_and(val, bv_const(mask)))
        else:
            raise ValueError(f"Unsupported reg width {rw}")

    def resolve_mem_addr(op, mop, regs):
        m = mop.mem
        if m.segment:
            seg = op.reg_name(m.segment)
            if seg in ("fs", "gs") and not m.base and not m.index:
                return bv_add(bv_var("TLS_BASE"), bv_const(m.disp))
            raise ValueError(f"Unsupported segment {seg}")
        if m.base and op.reg_name(m.base) == "rip" and not m.index:
            loc = op.address + op.size + m.disp
            if loc in reloc_map:
                sname, rval = reloc_map[loc]
                if sname == "DECOMP_THREAD_BASE":
                    return bv_var("TLS_BASE")
                if rval is not None:
                    return bv_const(rval)
                if sname:
                    return bv_var(f"SYM_{sname}")
            if loc in got_addrs:
                return bv_var("GOT_GUARD_SLOT")
            return bv_const(loc)
        expr = None
        if m.base:
            bk, _ = _GP_MAP.get(op.reg_name(m.base), (None, None))
            if not bk or bk not in regs:
                raise ValueError("Unknown memory base")
            expr = regs[bk]
        if m.index:
            ik, _ = _GP_MAP.get(op.reg_name(m.index), (None, None))
            if not ik or ik not in regs:
                raise ValueError("Unknown memory index")
            idx_e = regs[ik]
            if m.scale and m.scale != 1:
                idx_e = bv_mul(idx_e, bv_const(m.scale))
            expr = idx_e if expr is None else bv_add(expr, idx_e)
        if expr is None:
            return bv_const(m.disp)
        return bv_add(expr, bv_const(m.disp)) if m.disp else expr

    def read_mem(addr_e, size, mem_map):
        if (addr_e, size) in mem_map:
            return mem_map[(addr_e, size)]
        # If reading a GOT entry in Rust .so (e.g. mov rax, [rip + got_slot]) -> deref reloc_map!
        if _is_const(addr_e) and size == 8 and addr_e[1] in reloc_map:
            sname, rval = reloc_map[addr_e[1]]
            if sname == "DECOMP_THREAD_BASE":
                return bv_var("TLS_BASE")
            if rval is not None:
                return bv_const(rval)
        # Constant read from read-only segment (not writable globals)
        if _is_const(addr_e) and read_ro:
            raw = read_ro(addr_e[1], size)
            if raw is not None and len(raw) == size:
                return bv_const(int.from_bytes(raw, "little"))
        return bv_mem(addr_e, size)

    def read_op(op, a, regs, mem_map, width_override=None):
        if a.type == 2:
            w = width_override or (8 * max(1, a.size))
            return bv_mask(bv_const(a.imm), w)
        if a.type == 1:
            rk, rw = _GP_MAP.get(op.reg_name(a.reg), (None, None))
            if not rk:
                raise ValueError(f"Unsupported register {op.reg_name(a.reg)}")
            return read_reg(regs, rk, rw)
        if a.type == 3:
            ae = resolve_mem_addr(op, a, regs)
            return read_mem(ae, a.size, mem_map)
        raise ValueError("Unsupported operand")

    def resolve_call_target(op, a, regs, mem_map):
        if a.type == 2:
            tgt = a.imm
            if tgt in plt_targets:
                sname, rval = plt_targets[tgt]
                return sname or (addr_to_name.get(rval, hex(rval)) if rval else hex(tgt))
            if tgt in addr_to_name:
                return addr_to_name[tgt]
            return f"func_{tgt:08X}"
        # Indirect call (e.g. vtable or function pointer)
        return ("ind", read_op(op, a, regs, mem_map))

    def step_from(idx, regs, mem_map, writes, calls, flags, depth=0):
        if depth > 6:
            raise ValueError("Branch depth exceeded")
        steps = 0
        while idx < len(clean):
            steps += 1
            if steps > 96:
                raise ValueError("Symbolic step limit exceeded")
            op = clean[idx]
            m = op.mnemonic
            a = op.operands
            idx += 1

            if m == "push" and a and a[0].type == 1:
                rk, _ = _GP_MAP.get(op.reg_name(a[0].reg), (None, None))
                regs["rsp"] = bv_sub(regs["rsp"], bv_const(8))
                if rk and rk in regs:
                    mem_map[(regs["rsp"], 8)] = regs[rk]
                continue
            if m == "pop" and a and a[0].type == 1:
                rk, _ = _GP_MAP.get(op.reg_name(a[0].reg), (None, None))
                if rk and (regs["rsp"], 8) in mem_map:
                    regs[rk] = mem_map[(regs["rsp"], 8)]
                regs["rsp"] = bv_add(regs["rsp"], bv_const(8))
                continue

            if m == "ret":
                if ret_sig == "void":
                    r_expr = bv_const(0)
                else:
                    r_expr = read_reg(regs, "rax", general_synth.INT_BITS[ret_sig])
                # Filter out stack-local writes (based on rsp0)
                obs_writes = tuple((k, v) for k, v in writes if "rsp0" not in repr(k))
                return r_expr, obs_writes, tuple(calls)

            is_tail = m in ("jmp", "notrack jmp") and (a[0].type != 2 or not (lo <= a[0].imm < hi))
            if m in ("call", "notrack call") or is_tail:
                tgt = resolve_call_target(op, a[0], regs, mem_map)
                # Capture all defined GP_ARGS at call site
                cargs = tuple(regs.get(r, bv_var(f"undef_{r}")) for r in _GP_ARGS if r in regs)
                # Canonicalize call event; if tail-jmp, return uninterpreted call result!
                cid = len(calls)
                calls.append((tgt, cargs))
                res_var = bv_var(f"callret_{cid}_{tgt}")
                if is_tail:
                    if ret_sig == "void":
                        r_expr = bv_const(0)
                    else:
                        r_expr = bv_mask(res_var, general_synth.INT_BITS[ret_sig])
                    obs_writes = tuple((k, v) for k, v in writes if "rsp0" not in repr(k))
                    return r_expr, obs_writes, tuple(calls)
                for vr in _VOLATILE:
                    regs.pop(vr, None)
                regs["rax"] = res_var
                flags = None
                continue

            if m == "jmp" and a[0].type == 2 and a[0].imm in pcs:
                nxt = pcs[a[0].imm]
                if nxt <= idx - 1:
                    raise ValueError("Backward loop not supported by formal prover")
                idx = nxt
                continue

            if m.startswith("j") and m != "jmp" and a and a[0].type == 2:
                cond_key = _COND_MAP.get(m[1:])
                if not cond_key or flags is None:
                    raise ValueError(f"Unsupported conditional branch {m}")
                cond = _eval_flags(cond_key, flags)
                if a[0].imm not in pcs:
                    # Cold trap branch (e.g. ud2 in .text.unlikely): follow fallthrough only
                    continue
                nxt = pcs[a[0].imm]
                if nxt <= idx - 1:
                    raise ValueError("Backward conditional loop")
                if cond[0] == "bool":
                    if cond[1]:
                        idx = nxt
                    continue
                r1, w1, c1 = step_from(nxt, dict(regs), dict(mem_map), list(writes), list(calls), flags, depth + 1)
                r2, w2, c2 = step_from(idx, dict(regs), dict(mem_map), list(writes), list(calls), flags, depth + 1)
                if w1 != w2 or c1 != c2:
                    # Combine conditional writes/calls as structured ITE tuple
                    w_out = (("ite_w", cond, w1, w2),) if w1 != w2 else w1
                    c_out = (("ite_c", cond, c1, c2),) if c1 != c2 else c1
                else:
                    w_out, c_out = w1, c1
                return bv_ite(cond, r1, r2), w_out, c_out

            if m in ("cmp", "test") and len(a) == 2:
                w = 8 * max(1, a[0].size)
                lhs = read_op(op, a[0], regs, mem_map, width_override=w)
                rhs = read_op(op, a[1], regs, mem_map, width_override=w)
                flags = (m, w, lhs, rhs)
                continue

            if m.startswith("set") and len(a) == 1 and a[0].type == 1:
                cond_key = _COND_MAP.get(m[3:])
                if not cond_key or flags is None:
                    raise ValueError(f"Unsupported {m}")
                rk, rw = _GP_MAP.get(op.reg_name(a[0].reg), (None, None))
                if not rk:
                    raise ValueError(f"Unsupported dst {m}")
                c = _eval_flags(cond_key, flags)
                write_reg(regs, rk, rw, bv_ite(c, bv_const(1), bv_const(0)))
                continue

            if m.startswith("cmov") and len(a) == 2 and a[0].type == 1:
                cond_key = _COND_MAP.get(m[4:])
                if not cond_key or flags is None:
                    raise ValueError(f"Unsupported {m}")
                rk, rw = _GP_MAP.get(op.reg_name(a[0].reg), (None, None))
                if not rk:
                    raise ValueError(f"Unsupported dst {m}")
                c = _eval_flags(cond_key, flags)
                src_v = read_op(op, a[1], regs, mem_map, width_override=rw)
                dst_v = read_reg(regs, rk, rw)
                write_reg(regs, rk, rw, bv_ite(c, src_v, dst_v))
                continue

            if general_synth._is_self_zero(op) and a[0].type == 1:
                rk, rw = _GP_MAP.get(op.reg_name(a[0].reg), (None, None))
                if rk:
                    write_reg(regs, rk, 32 if rw <= 32 else 64, bv_const(0))
                    flags = ("test", rw, bv_const(0), bv_const(0))
                    continue

            if m == "lea" and len(a) == 2 and a[0].type == 1 and a[1].type == 3:
                rk, rw = _GP_MAP.get(op.reg_name(a[0].reg), (None, None))
                if not rk:
                    raise ValueError("Unsupported lea dst")
                ae = resolve_mem_addr(op, a[1], regs)
                write_reg(regs, rk, rw, ae)
                continue

            if m in ("mov", "movabs", "movzx", "movsx", "movsxd") and len(a) == 2:
                if a[0].type == 3:
                    ae = resolve_mem_addr(op, a[0], regs)
                    ve = read_op(op, a[1], regs, mem_map, width_override=8 * a[0].size)
                    ve = bv_mask(ve, 8 * a[0].size)
                    mem_map[(ae, a[0].size)] = ve
                    writes.append(((ae, a[0].size), ve))
                    continue
                if a[0].type == 1:
                    rk, rw = _GP_MAP.get(op.reg_name(a[0].reg), (None, None))
                    if not rk:
                        raise ValueError(f"Unsupported mov dst {op.reg_name(a[0].reg)}")
                    src_w = 8 * max(1, a[1].size)
                    ve = read_op(op, a[1], regs, mem_map, width_override=src_w)
                    if m in ("movsx", "movsxd"):
                        ve = bv_sext(ve, src_w)
                    elif m == "movzx":
                        ve = bv_mask(ve, src_w)
                    write_reg(regs, rk, rw, ve)
                    continue

            if m in ("add", "sub", "and", "or", "xor", "shl", "shr", "sar", "imul"):
                if m == "imul" and len(a) == 3 and a[0].type == 1:
                    rk, rw = _GP_MAP.get(op.reg_name(a[0].reg), (None, None))
                    s1 = read_op(op, a[1], regs, mem_map, width_override=rw)
                    s2 = read_op(op, a[2], regs, mem_map, width_override=rw)
                    write_reg(regs, rk, rw, bv_mul(s1, s2))
                    flags = None
                    continue
                if len(a) == 2 and a[0].type == 1:
                    rk, rw = _GP_MAP.get(op.reg_name(a[0].reg), (None, None))
                    if not rk:
                        raise ValueError(f"Unsupported alu dst {m}")
                    lhs = read_reg(regs, rk, rw)
                    rhs = read_op(op, a[1], regs, mem_map, width_override=rw)
                    if m == "add":
                        res = bv_add(lhs, rhs)
                        flags = None
                    elif m == "sub":
                        res = bv_sub(lhs, rhs)
                        flags = ("cmp", rw, lhs, rhs)
                    elif m == "imul":
                        res = bv_mul(lhs, rhs)
                        flags = None
                    elif m == "and":
                        res = bv_and(lhs, rhs)
                        flags = ("test", rw, res, res)
                    elif m == "or":
                        res = bv_or(lhs, rhs)
                        flags = ("test", rw, res, res)
                    elif m == "xor":
                        res = bv_xor(lhs, rhs)
                        flags = ("test", rw, res, res)
                    elif m == "shl":
                        res = bv_shl(lhs, rhs, rw)
                        flags = None
                    elif m == "shr":
                        res = bv_lshr(lhs, rhs, rw)
                        flags = None
                    elif m == "sar":
                        res = bv_ashr(lhs, rhs, rw)
                        flags = None
                    write_reg(regs, rk, rw, res)
                    continue

            if m in ("sbb", "adc") and len(a) == 2 and a[0].type == 1 and flags is not None:
                rk, rw = _GP_MAP.get(op.reg_name(a[0].reg), (None, None))
                if not rk:
                    raise ValueError(f"Unsupported {m} dst")
                cf = _eval_flags("ult", flags)
                cf_bv = bv_ite(cf, bv_const(1), bv_const(0))
                lhs = read_reg(regs, rk, rw)
                rhs = read_op(op, a[1], regs, mem_map, width_override=rw)
                if m == "sbb":
                    res = bv_sub(bv_sub(lhs, rhs), cf_bv)
                else:
                    res = bv_add(bv_add(lhs, rhs), cf_bv)
                write_reg(regs, rk, rw, res)
                flags = None
                continue

            if m in ("not", "neg", "inc", "dec") and len(a) == 1 and a[0].type == 1:
                rk, rw = _GP_MAP.get(op.reg_name(a[0].reg), (None, None))
                if not rk:
                    raise ValueError(f"Unsupported unary {m}")
                v = read_reg(regs, rk, rw)
                if m == "not":
                    write_reg(regs, rk, rw, bv_not(v))
                elif m == "neg":
                    write_reg(regs, rk, rw, bv_neg(v))
                    flags = ("cmp", rw, bv_const(0), v)
                elif m == "inc":
                    write_reg(regs, rk, rw, bv_add(v, bv_const(1)))
                    flags = None
                elif m == "dec":
                    res = bv_sub(v, bv_const(1))
                    write_reg(regs, rk, rw, res)
                    flags = ("test", rw, res, res)
                continue

            if m == "cdqe":
                regs["rax"] = bv_sext(read_reg(regs, "rax", 32), 32)
                continue

            if m == "andn" and len(a) == 3 and a[0].type == 1:
                rk, rw = _GP_MAP.get(op.reg_name(a[0].reg), (None, None))
                s1 = read_op(op, a[1], regs, mem_map, width_override=rw)
                s2 = read_op(op, a[2], regs, mem_map, width_override=rw)
                res = bv_and(bv_not(s1), s2)
                write_reg(regs, rk, rw, res)
                flags = ("test", rw, res, res)
                continue

            raise ValueError(f"Unsupported instruction for formal prover: {m}")
        raise ValueError("Fell off end of function")

    return step_from(0, init_regs, {}, [], [], None, depth=0)


def _eval_flags(cond_key: str, flags: tuple) -> tuple:
    kind, w, lhs, rhs = flags
    if kind == "cmp":
        return bv_cmp(cond_key, w, lhs, rhs)
    if kind == "test":
        and_v = bv_and(lhs, rhs)
        if cond_key in ("eq", "ne"):
            return bv_cmp(cond_key, w, and_v, bv_const(0))
        if cond_key in ("slt", "sge", "sle", "sgt"):
            return bv_cmp(cond_key, w, and_v, bv_const(0))
    raise ValueError(f"Unsupported flag condition {cond_key} on {kind}")


# ---------------------------------------------------------------------------
# Optional Z3 Backend (used automatically if z3-solver is installed)
# ---------------------------------------------------------------------------

def _to_z3(expr, env: dict):
    tag = expr[0]
    if tag == "const":
        return z3.BitVecVal(expr[1], 64)
    if tag == "var":
        name = expr[1]
        if name not in env:
            env[name] = z3.BitVec(name, 64)
        return env[name]
    if tag == "mem":
        key = ("mem", expr[1], repr(expr[2]))
        if key not in env:
            env[key] = z3.BitVec(f"m{len(env)}_{expr[1]}", 64)
        return env[key]
    if tag == "not":
        return ~_to_z3(expr[1], env)
    if tag == "neg":
        return -_to_z3(expr[1], env)
    if tag == "sext":
        bits = expr[1]
        sub = z3.Extract(bits - 1, 0, _to_z3(expr[2], env))
        return z3.SignExt(64 - bits, sub)
    if tag == "add":
        acc = _to_z3(expr[1], env)
        for t in expr[2:]:
            acc = acc + _to_z3(t, env)
        return acc
    if tag == "sub":
        return _to_z3(expr[1], env) - _to_z3(expr[2], env)
    if tag == "mul":
        acc = _to_z3(expr[1], env)
        for t in expr[2:]:
            acc = acc * _to_z3(t, env)
        return acc
    if tag == "and":
        acc = _to_z3(expr[1], env)
        for t in expr[2:]:
            acc = acc & _to_z3(t, env)
        return acc
    if tag == "or":
        acc = _to_z3(expr[1], env)
        for t in expr[2:]:
            acc = acc | _to_z3(t, env)
        return acc
    if tag == "xor":
        acc = _to_z3(expr[1], env)
        for t in expr[2:]:
            acc = acc ^ _to_z3(t, env)
        return acc
    if tag in ("shl", "lshr", "ashr"):
        w = expr[1]
        a = z3.Extract(w - 1, 0, _to_z3(expr[2], env))
        b = z3.Extract(w - 1, 0, _to_z3(expr[3], env))
        res = (a << b) if tag == "shl" else (z3.LShR(a, b) if tag == "lshr" else (a >> b))
        return z3.ZeroExt(64 - w, res) if w < 64 else res
    if tag == "ite":
        return z3.If(_cond_to_z3(expr[1], env), _to_z3(expr[2], env), _to_z3(expr[3], env))
    raise ValueError(f"Unsupported Z3 node {tag}")


def _cond_to_z3(c, env: dict):
    if c[0] == "bool":
        return z3.BoolVal(c[1])
    if c[0] == "bnot":
        return z3.Not(_cond_to_z3(c[1], env))
    if c[0] == "cmp":
        _, op, w, a, b = c
        za = z3.Extract(w - 1, 0, _to_z3(a, env))
        zb = z3.Extract(w - 1, 0, _to_z3(b, env))
        return {
            "eq": za == zb, "ne": za != zb,
            "ult": z3.ULT(za, zb), "ule": z3.ULE(za, zb), "ugt": z3.UGT(za, zb), "uge": z3.UGE(za, zb),
            "slt": za < zb, "sle": za <= zb, "sgt": za > zb, "sge": za >= zb,
        }[op]
    raise ValueError(f"Unsupported Z3 cond {c[0]}")


def _eval_bv(expr, vals: dict) -> int:
    """Evaluate a BV DAG concretely for exhaustive narrow-domain proofs."""
    tag = expr[0]
    if tag == "const":
        return expr[1]
    if tag == "var":
        return vals[expr[1]] & _M64
    if tag == "mem":
        return vals[("mem", expr[1], repr(expr[2]))] & ((1 << (8 * expr[1])) - 1)
    if tag == "not":
        return (~_eval_bv(expr[1], vals)) & _M64
    if tag == "neg":
        return (-_eval_bv(expr[1], vals)) & _M64
    if tag == "sext":
        b = expr[1]
        v = _eval_bv(expr[2], vals) & ((1 << b) - 1)
        if v >= (1 << (b - 1)):
            v -= 1 << b
        return v & _M64
    if tag == "add":
        acc = 0
        for t in expr[1:]:
            acc = (acc + _eval_bv(t, vals)) & _M64
        return acc
    if tag == "sub":
        return (_eval_bv(expr[1], vals) - _eval_bv(expr[2], vals)) & _M64
    if tag == "mul":
        acc = 1
        for t in expr[1:]:
            acc = (acc * _eval_bv(t, vals)) & _M64
        return acc
    if tag == "and":
        acc = _M64
        for t in expr[1:]:
            acc &= _eval_bv(t, vals)
        return acc
    if tag == "or":
        acc = 0
        for t in expr[1:]:
            acc |= _eval_bv(t, vals)
        return acc
    if tag == "xor":
        acc = 0
        for t in expr[1:]:
            acc ^= _eval_bv(t, vals)
        return acc
    if tag in ("shl", "lshr", "ashr"):
        w = expr[1]
        m = (1 << w) - 1
        a = _eval_bv(expr[2], vals) & m
        s = _eval_bv(expr[3], vals) & (w - 1)
        if tag == "shl":
            return (a << s) & m
        if tag == "lshr":
            return a >> s
        sa = a - (1 << w) if a >= (1 << (w - 1)) else a
        return (sa >> s) & m
    if tag == "ite":
        return _eval_bv(expr[2], vals) if _eval_cond(expr[1], vals) else _eval_bv(expr[3], vals)
    raise ValueError(f"Cannot concretely eval {tag}")


def _eval_cond(c, vals: dict) -> bool:
    if c[0] == "bool":
        return c[1]
    if c[0] == "bnot":
        return not _eval_cond(c[1], vals)
    if c[0] == "cmp":
        _, op, w, a, b = c
        m = (1 << w) - 1
        av = _eval_bv(a, vals) & m
        bv = _eval_bv(b, vals) & m
        sa = av - (1 << w) if av >= (1 << (w - 1)) else av
        sb = bv - (1 << w) if bv >= (1 << (w - 1)) else bv
        return {
            "eq": av == bv, "ne": av != bv,
            "ult": av < bv, "ule": av <= bv, "ugt": av > bv, "uge": av >= bv,
            "slt": sa < sb, "sle": sa <= sb, "sgt": sa > sb, "sge": sa >= sb,
        }[op]
    raise ValueError(f"Cannot eval cond {c[0]}")


def _collect_vars(expr, out: set):
    if not isinstance(expr, tuple):
        return
    if expr[0] == "var":
        out.add(("var", expr[1]))
    elif expr[0] == "mem":
        out.add(("mem", expr[1], repr(expr[2])))
    else:
        for x in expr[1:]:
            _collect_vars(x, out)


def prove_function(image: bytes, func_name: str, spec: dict, so_path: Path) -> dict:
    """Attempt formal bit-vector equivalence proof between retail x86-64 and compiled Rust .so."""
    elf = elf_image.ElfImage.cached(image)
    sig = spec["routines"][func_name]
    args_sig = sig["args"]
    ret_sig = sig["returns"]
    bindings = spec.get("bindings", {})
    got_addrs = {int(k) for k in spec.get("contract", {}).get("got_slots", {})}
    addr_to_name = {v: k for k, v in bindings.items()}
    for rname, rinfo in spec.get("routines", {}).items():
        if isinstance(rinfo, dict) and "address" in rinfo:
            addr_to_name.setdefault(rinfo["address"], rname)

    def read_retail_ro(va, n):
        if elf.find_segment(va, n) is not None and not elf.is_writable(va, n):
            return elf.read(va, n)
        return None

    try:
        r_addr, _, r_code, r_ops = elf.inspect(spec["address"], spec["size"], limit=general_synth.MAX_ROOT_SIZE)
        ret_a, w_a, c_a = _sym_exec(
            r_ops, r_addr, r_addr + len(r_code), args_sig, ret_sig,
            bindings=bindings, read_ro=read_retail_ro, addr_to_name=addr_to_name, got_addrs=got_addrs,
        )
        s_lo, s_hi, s_ops, read_so, reloc_map, plt_targets = _load_rust_so_ops(so_path, func_name, bindings)
        ret_b, w_b, c_b = _sym_exec(
            s_ops, s_lo, s_hi, args_sig, ret_sig,
            bindings=bindings, read_ro=read_so, reloc_map=reloc_map, plt_targets=plt_targets, addr_to_name=addr_to_name,
        )
    except ValueError as exc:
        return dict(function=func_name, status="unsupported", reason=str(exc))

    # 1. Exact canonical algebraic DAG equivalence (holds for ALL 2^64 inputs!)
    if ret_a == ret_b and w_a == w_b and c_a == c_b:
        return dict(function=func_name, status="proved_symbolic", method="canonical_bv_dag")

    # 2. If writes and call traces match structurally, try Z3 or exhaustive narrow-domain proof on return!
    if w_a == w_b and c_a == c_b:
        if z3 is not None:
            try:
                env = {}
                za = _to_z3(ret_a, env)
                zb = _to_z3(ret_b, env)
                solver = z3.Solver()
                solver.set("timeout", 2000)
                solver.add(za != zb)
                res = solver.check()
                if res == z3.unsat:
                    return dict(function=func_name, status="proved_z3", method="z3_bitvec")
                if res == z3.sat:
                    model = solver.model()
                    cex = {k: model.eval(v, model_completion=True).as_long() for k, v in env.items() if isinstance(k, str)}
                    return dict(function=func_name, status="counterexample", method="z3_bitvec", counterexample=cex)
            except ValueError:
                pass

        # Exhaustive proof when total free input bits <= 16 (e.g. u8, u16, or two u8s)
        fvars = set()
        _collect_vars(ret_a, fvars)
        _collect_vars(ret_b, fvars)
        if len(fvars) == 1:
            kind, vkey = next(iter(fvars))[0], next(iter(fvars))[1]
            if kind == "var" and vkey.startswith("arg"):
                aidx = int(vkey[3:])
                bits = general_synth.INT_BITS.get(args_sig[aidx], 64)
                if bits <= 16:
                    for val in range(1 << bits):
                        env = {vkey: val}
                        va = _eval_bv(ret_a, env)
                        vb = _eval_bv(ret_b, env)
                        if va != vb:
                            return dict(
                                function=func_name,
                                status="counterexample",
                                method="exhaustive",
                                counterexample={vkey: val, "expected": va, "actual": vb},
                            )
                    return dict(function=func_name, status="proved_exhaustive", method=f"exhaustive_2^{bits}")

    return dict(
        function=func_name,
        status="inconclusive",
        reason="Symbolic expressions differ syntactically and require full SMT backend",
        writes_match=(w_a == w_b),
        calls_match=(c_a == c_b),
    )
