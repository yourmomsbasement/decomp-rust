"""Deterministic Rust lifter for straightforward synthesized x86-64 functions.

Every emitted candidate is still compiled and checked by the full replay judge;
this module merely solves common accessors, setters, predicates, global lookups,
fixed copies, and vtable forwarders locally at zero LLM token cost.
"""
from . import elf_image, general_synth

_GP_ARG_REGS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
_REG_TO_ARG = {
    alias: idx
    for idx, group in enumerate(general_synth.GP_ALIASES)
    for alias in group
}
_INT_TY = {1: "u8", 2: "u16", 4: "u32", 8: "u64"}
_SINT_TY = {1: "i8", 2: "i16", 4: "i32", 8: "i64"}
_SETCC_OP = {
    "sete": "==", "setz": "==", "setne": "!=", "setnz": "!=",
    "setb": "<", "setae": ">=", "seta": ">", "setbe": "<=",
    "setl": "<", "setge": ">=", "setg": ">", "setle": "<=",
}
_SIGNED_SETCC = {"setl", "setge", "setg", "setle"}


def _sig_parts(spec):
    args, ret = general_synth.signature(spec)
    params = [f"a{i}: {t}" for i, t in enumerate(args)]
    return args, ret, params


def _wrap_fn(name, params, ret, body, externs=()):
    lines = []
    if externs:
        lines.append('extern "C" {')
        for decl in externs:
            lines.append(f"    {decl}")
        lines.append("}")
        lines.append("")
    lines.append("#[no_mangle]")
    ret_part = "" if ret == "()" else f" -> {ret}"
    lines.append(f'pub unsafe extern "C" fn {name}({", ".join(params)}){ret_part} {{')
    for b in body:
        lines.append(f"    {b}")
    lines.append("}")
    return "\n".join(lines)


def _strip_frame(ops):
    """Strip standard prologue/epilogue and padding instructions."""
    out = [o for o in ops if o.mnemonic not in ("nop", "endbr64", "vzeroupper")]
    if len(out) >= 3 and out[0].mnemonic == "push" and out[0].op_str == "rbp" and out[1].mnemonic == "mov" and out[1].op_str == "rbp, rsp":
        if out[-1].mnemonic == "ret" and out[-2].mnemonic == "pop" and out[-2].op_str == "rbp":
            out = out[2:-2] + [out[-1]]
    return out


def _cast_ret(expr, src_ty, dst_ty):
    if src_ty == dst_ty:
        return expr
    if dst_ty in ("u8", "u16", "u32", "u64") and src_ty in ("u8", "u16", "u32", "u64", "i8", "i16", "i32", "i64"):
        return f"({expr}) as {dst_ty}"
    return None


def _read_mem_expr(base_expr, disp, size, signed=False, is_float=False):
    ty = ("f64" if size == 8 else "f32") if is_float else (_SINT_TY[size] if signed else _INT_TY[size])
    ptr = f"{base_expr}.add({disp:#x})" if disp > 0 else (f"{base_expr}.sub({-disp:#x})" if disp < 0 else base_expr)
    return f"{ptr}.cast::<{ty}>().read_unaligned()", ty


def _lift_direct_getter(ops, name, args, ret, params, spec):
    """[mov/movzx/movsx/movsxd/vmovss/movss/vmovsd/movsd] ret_reg, [ptr_arg + disp]; ret"""
    if len(ops) != 2 or ops[-1].mnemonic != "ret":
        return None
    op = ops[0]
    m = op.mnemonic
    a = op.operands
    if len(a) != 2 or a[0].type != 1 or a[1].type != 3:
        return None
    if a[1].mem.index or a[1].mem.segment or not a[1].mem.base:
        return None
    dst = op.reg_name(a[0].reg)
    base = op.reg_name(a[1].mem.base)
    disp = a[1].mem.disp
    if base == "rip":
        loc = op.address + op.size + disp
        sym = f"D_{loc:08X}"
        if sym not in spec["bindings"]:
            return None
        base_expr = f"core::ptr::addr_of!({sym})"
        externs = [f"static {sym}: u8;"]
        disp = 0
    elif base in _REG_TO_ARG:
        idx = _REG_TO_ARG[base]
        if idx >= len(args) or args[idx] != "*mut u8":
            return None
        base_expr = f"a{idx}"
        externs = []
    else:
        return None

    if m in ("vmovss", "movss", "vmovsd", "movsd") and dst == "xmm0":
        expr, ty = _read_mem_expr(base_expr, disp, a[1].size, is_float=True)
        if ty != ret:
            return None
        return _wrap_fn(name, params, ret, [expr], externs)
    if m in ("mov", "movzx", "movsx", "movsxd") and dst in ("rax", "eax", "ax", "al"):
        signed = m in ("movsx", "movsxd")
        expr, ty = _read_mem_expr(base_expr, disp, a[1].size, signed=signed)
        casted = _cast_ret(expr, ty, ret)
        if not casted:
            return None
        return _wrap_fn(name, params, ret, [casted], externs)
    return None


def _lift_direct_setter(ops, name, args, ret, params, spec):
    """mov/vmovss [ptr_arg + disp], reg_or_imm; ret"""
    if ret != "()" or len(ops) != 2 or ops[-1].mnemonic != "ret":
        return None
    op = ops[0]
    m = op.mnemonic
    a = op.operands
    if len(a) != 2 or a[0].type != 3 or a[0].mem.index or a[0].mem.segment or not a[0].mem.base:
        return None
    base = op.reg_name(a[0].mem.base)
    disp = a[0].mem.disp
    if base == "rip":
        loc = op.address + op.size + disp
        sym = f"D_{loc:08X}"
        if sym not in spec["bindings"]:
            return None
        base_expr = f"core::ptr::addr_of_mut!({sym})"
        externs = [f"static mut {sym}: u8;"]
        disp = 0
    elif base in _REG_TO_ARG:
        idx = _REG_TO_ARG[base]
        if idx >= len(args) or args[idx] != "*mut u8":
            return None
        base_expr = f"a{idx}"
        externs = []
    else:
        return None

    ptr = f"{base_expr}.add({disp:#x})" if disp > 0 else (f"{base_expr}.sub({-disp:#x})" if disp < 0 else base_expr)
    if m in ("vmovss", "movss", "vmovsd", "movsd") and a[1].type == 1:
        rn = op.reg_name(a[1].reg)
        if not rn.startswith("xmm"):
            return None
        fl_idx = int(rn[3:])
        fl_args = [i for i, t in enumerate(args) if t in ("f32", "f64")]
        if fl_idx >= len(fl_args):
            return None
        ai = fl_args[fl_idx]
        ty = "f64" if a[0].size == 8 else "f32"
        if args[ai] != ty:
            return None
        return _wrap_fn(name, params, ret, [f"{ptr}.cast::<{ty}>().write_unaligned(a{ai});"], externs)
    if m == "mov":
        ty = _INT_TY.get(a[0].size)
        if not ty:
            return None
        if a[1].type == 2:
            val_expr = f"{a[1].imm & ((1 << (8 * a[0].size)) - 1)} as {ty}"
        elif a[1].type == 1 and op.reg_name(a[1].reg) in _REG_TO_ARG:
            idx = _REG_TO_ARG[op.reg_name(a[1].reg)]
            if idx >= len(args):
                return None
            val_expr = f"a{idx} as {ty}"
        else:
            return None
        return _wrap_fn(name, params, ret, [f"{ptr}.cast::<{ty}>().write_unaligned({val_expr});"], externs)
    return None


def _lift_global_lea_accessor(ops, name, args, ret, params, spec):
    """lea r, [rip+disp]; mov/vmovss/movss ret_or_mem, [r + off]; ret"""
    if len(ops) != 3 or ops[-1].mnemonic != "ret":
        return None
    o0, o1 = ops[0], ops[1]
    if o0.mnemonic != "lea" or o0.operands[1].type != 3 or o0.operands[1].mem.base == 0:
        return None
    if o0.reg_name(o0.operands[1].mem.base) != "rip" or o0.operands[1].mem.index:
        return None
    reg = o0.reg_name(o0.operands[0].reg)
    loc = o0.address + o0.size + o0.operands[1].mem.disp
    sym = f"D_{loc:08X}"
    if sym not in spec["bindings"]:
        return None
    a = o1.operands
    m = o1.mnemonic
    # Getter: mov/movzx/movsx/vmovss dst, [reg + off]
    if len(a) == 2 and a[0].type == 1 and a[1].type == 3 and not a[1].mem.index and a[1].mem.base and o1.reg_name(a[1].mem.base) == reg:
        dst = o1.reg_name(a[0].reg)
        off = a[1].mem.disp
        base_expr = f"core::ptr::addr_of!({sym})"
        if m in ("vmovss", "movss", "vmovsd", "movsd") and dst == "xmm0":
            expr, ty = _read_mem_expr(base_expr, off, a[1].size, is_float=True)
            if ty == ret:
                return _wrap_fn(name, params, ret, [expr], [f"static {sym}: u8;"])
        if m in ("mov", "movzx", "movsx", "movsxd") and dst in ("rax", "eax", "ax", "al"):
            expr, ty = _read_mem_expr(base_expr, off, a[1].size, signed=(m in ("movsx", "movsxd")))
            casted = _cast_ret(expr, ty, ret)
            if casted:
                return _wrap_fn(name, params, ret, [casted], [f"static {sym}: u8;"])
    # Setter: mov [reg + off], src
    if ret == "()" and len(a) == 2 and a[0].type == 3 and not a[0].mem.index and a[0].mem.base and o1.reg_name(a[0].mem.base) == reg:
        off = a[0].mem.disp
        base_expr = f"core::ptr::addr_of_mut!({sym})"
        ptr = f"{base_expr}.add({off:#x})" if off > 0 else (f"{base_expr}.sub({-off:#x})" if off < 0 else base_expr)
        if m == "mov" and a[0].size in _INT_TY:
            ty = _INT_TY[a[0].size]
            if a[1].type == 2:
                val = f"{a[1].imm & ((1 << (8 * a[0].size)) - 1)} as {ty}"
            elif a[1].type == 1 and o1.reg_name(a[1].reg) in _REG_TO_ARG:
                idx = _REG_TO_ARG[o1.reg_name(a[1].reg)]
                if idx >= len(args):
                    return None
                val = f"a{idx} as {ty}"
            else:
                return None
            return _wrap_fn(name, params, ret, [f"{ptr}.cast::<{ty}>().write_unaligned({val});"], [f"static mut {sym}: u8;"])
    return None


def _lift_nullable_nested_getter(ops, name, args, ret, params, spec):
    """mov r, [rdi + o1]; (xor/vxorps zero); test r, r; je ret; mov/vmovss ret_reg, [r + o2]; ret"""
    if len(ops) != 6 or ops[-1].mnemonic != "ret" or not args or args[0] != "*mut u8":
        return None
    o0, o1, o2, o3, o4, o5 = ops
    if o0.mnemonic != "mov" or o0.operands[0].type != 1 or o0.operands[1].type != 3:
        return None
    if o0.operands[1].size != 8 or o0.operands[1].mem.index or not o0.operands[1].mem.base:
        return None
    b0 = o0.reg_name(o0.operands[1].mem.base)
    if b0 not in _REG_TO_ARG or args[_REG_TO_ARG[b0]] != "*mut u8":
        return None
    arg_idx = _REG_TO_ARG[b0]
    tmp_reg = o0.reg_name(o0.operands[0].reg)
    o1_off = o0.operands[1].mem.disp
    if not general_synth._is_self_zero(o1):
        return None
    if o2.mnemonic != "test" or o2.operands[0].type != 1 or o2.operands[1].type != 1:
        return None
    if o2.reg_name(o2.operands[0].reg) != tmp_reg or o2.reg_name(o2.operands[1].reg) != tmp_reg:
        return None
    if o3.mnemonic not in ("je", "jz") or o3.operands[0].imm != o5.address:
        return None
    a4 = o4.operands
    if len(a4) != 2 or a4[0].type != 1 or a4[1].type != 3 or a4[1].mem.index or not a4[1].mem.base:
        return None
    if o4.reg_name(a4[1].mem.base) != tmp_reg:
        return None
    o2_off = a4[1].mem.disp
    sub_ptr = f"a{arg_idx}.add({o1_off:#x})" if o1_off else f"a{arg_idx}"
    if o4.mnemonic in ("vmovss", "movss", "vmovsd", "movsd") and o4.reg_name(a4[0].reg) == "xmm0":
        expr, ty = _read_mem_expr("sub", o2_off, a4[1].size, is_float=True)
        if ty != ret:
            return None
        return _wrap_fn(name, params, ret, [
            f"let sub = {sub_ptr}.cast::<*const u8>().read_unaligned();",
            f"if sub.is_null() {{ 0.0 }} else {{ {expr} }}",
        ])
    if o4.mnemonic in ("mov", "movzx", "movsx", "movsxd") and o4.reg_name(a4[0].reg) in ("rax", "eax", "ax", "al"):
        expr, ty = _read_mem_expr("sub", o2_off, a4[1].size, signed=(o4.mnemonic in ("movsx", "movsxd")))
        casted = _cast_ret(expr, ty, ret)
        if not casted:
            return None
        return _wrap_fn(name, params, ret, [
            f"let sub = {sub_ptr}.cast::<*const u8>().read_unaligned();",
            f"if sub.is_null() {{ 0 }} else {{ {casted} }}",
        ])
    return None


_CMOVCC_OP = {k.replace("set", "cmov", 1): v for k, v in _SETCC_OP.items()}
_SIGNED_CMOVCC = {k.replace("set", "cmov", 1) for k in _SIGNED_SETCC}


def _lift_cmp_setcc(ops, name, args, ret, params, spec):
    """[xor eax, eax]; cmp reg, imm; setCC al; [movzx eax, al]; [shl eax, k]; ret
    or [xor/mov eax, c0]; [mov r, c1]; cmp reg, imm; cmovCC eax, r; ret"""
    if len(ops) < 3 or len(ops) > 6 or ops[-1].mnemonic != "ret" or ret not in ("u8", "u16", "u32", "u64"):
        return None
    # Strip optional leading `xor eax, eax`
    body = ops[:-1]
    if body and general_synth._is_self_zero(body[0]) and body[0].operands[0].type == 1 and body[0].reg_name(body[0].operands[0].reg) in ("eax", "rax"):
        body = body[1:]
    if len(body) >= 2 and body[0].mnemonic == "cmp" and body[1].mnemonic in _SETCC_OP:
        o0, o1 = body[0], body[1]
        if o0.operands[0].type != 1 or o0.operands[1].type != 2:
            return None
        if o1.operands[0].type != 1 or o1.reg_name(o1.operands[0].reg) != "al":
            return None
        rn = o0.reg_name(o0.operands[0].reg)
        if rn not in _REG_TO_ARG:
            return None
        idx = _REG_TO_ARG[rn]
        if idx >= len(args):
            return None
        cmp_w = o0.operands[0].size
        signed = o1.mnemonic in _SIGNED_SETCC
        cmp_ty = _SINT_TY[cmp_w] if signed else _INT_TY[cmp_w]
        imm = o0.operands[1].imm
        if signed:
            bits = 8 * cmp_w
            imm = imm & ((1 << bits) - 1)
            if imm >= (1 << (bits - 1)):
                imm -= 1 << bits
        else:
            imm = imm & ((1 << (8 * cmp_w)) - 1)
        shift = 0
        for extra in body[2:]:
            if extra.mnemonic == "movzx" and extra.op_str == "eax, al":
                continue
            if extra.mnemonic == "shl" and extra.operands[0].type == 1 and extra.operands[1].type == 2 and extra.reg_name(extra.operands[0].reg) in ("eax", "rax"):
                shift += extra.operands[1].imm
                continue
            return None
        cond = f"(a{idx} as {cmp_ty}) {_SETCC_OP[o1.mnemonic]} ({imm} as {cmp_ty})"
        expr = f"if {cond} {{ {1 << shift} }} else {{ 0 }}"
        return _wrap_fn(name, params, ret, [expr])

    # Handle `mov r, c1; xor/mov eax, c0; cmp reg, imm; cmovCC eax, r; ret`
    consts = {}
    cmp_op = None
    cmov_op = None
    for o in ops[:-1]:
        if general_synth._is_self_zero(o) and o.operands[0].type == 1:
            consts[general_synth.GP_MAP.get(o.reg_name(o.operands[0].reg), (None,))[0]] = 0
        elif o.mnemonic == "mov" and o.operands[0].type == 1 and o.operands[1].type == 2:
            consts[general_synth.GP_MAP.get(o.reg_name(o.operands[0].reg), (None,))[0]] = o.operands[1].imm
        elif o.mnemonic == "cmp" and o.operands[0].type == 1 and o.operands[1].type == 2 and cmp_op is None:
            cmp_op = o
        elif o.mnemonic in _CMOVCC_OP and o.operands[0].type == 1 and o.operands[1].type == 1 and cmov_op is None:
            cmov_op = o
        else:
            return None
    if cmp_op and cmov_op and cmov_op.reg_name(cmov_op.operands[0].reg) in ("eax", "rax"):
        rn = cmp_op.reg_name(cmp_op.operands[0].reg)
        src_k = general_synth.GP_MAP.get(cmov_op.reg_name(cmov_op.operands[1].reg), (None,))[0]
        if rn in _REG_TO_ARG and "rax" in consts and src_k in consts:
            idx = _REG_TO_ARG[rn]
            if idx < len(args):
                cmp_w = cmp_op.operands[0].size
                signed = cmov_op.mnemonic in _SIGNED_CMOVCC
                cmp_ty = _SINT_TY[cmp_w] if signed else _INT_TY[cmp_w]
                imm = cmp_op.operands[1].imm & ((1 << (8 * cmp_w)) - 1)
                if signed and imm >= (1 << (8 * cmp_w - 1)):
                    imm -= 1 << (8 * cmp_w)
                c_true = consts[src_k] & ((1 << general_synth.INT_BITS[ret]) - 1)
                c_false = consts["rax"] & ((1 << general_synth.INT_BITS[ret]) - 1)
                cond = f"(a{idx} as {cmp_ty}) {_CMOVCC_OP[cmov_op.mnemonic]} ({imm} as {cmp_ty})"
                return _wrap_fn(name, params, ret, [f"if {cond} {{ {c_true} }} else {{ {c_false} }}"])
    return None


def _lift_rep_movs(ops, name, args, ret, params, spec):
    """[add rdi, off]; mov ecx, N; rep movsd/movsb; ret"""
    if ret != "()" or len(args) < 2 or args[0] != "*mut u8" or args[1] != "*mut u8":
        return None
    if len(ops) not in (3, 4) or ops[-1].mnemonic != "ret":
        return None
    idx = 0
    dst_off = 0
    if ops[0].mnemonic == "add" and ops[0].operands[0].type == 1 and ops[0].reg_name(ops[0].operands[0].reg) == "rdi" and ops[0].operands[1].type == 2:
        dst_off = ops[0].operands[1].imm
        idx = 1
    if len(ops) - idx != 3:
        return None
    o_cnt, o_rep = ops[idx], ops[idx + 1]
    if o_cnt.mnemonic != "mov" or o_cnt.operands[0].type != 1 or o_cnt.reg_name(o_cnt.operands[0].reg) not in ("ecx", "rcx") or o_cnt.operands[1].type != 2:
        return None
    elem = {"rep movsb": 1, "rep movsw": 2, "rep movsd": 4, "rep movsq": 8}.get(o_rep.mnemonic)
    if not elem:
        return None
    nbytes = o_cnt.operands[1].imm * elem
    dst = f"a0.add({dst_off:#x})" if dst_off else "a0"
    return _wrap_fn(name, params, ret, [f"core::ptr::copy_nonoverlapping(a1, {dst}, {nbytes});"])


_JCC_OP = {
    "je": "==", "jz": "==", "jne": "!=", "jnz": "!=",
    "jb": "<", "jnae": "<", "jae": ">=", "jnb": ">=",
    "ja": ">", "jnbe": ">", "jbe": "<=", "jna": "<=",
    "jl": "<", "jnge": "<", "jge": ">=", "jnl": ">=",
    "jg": ">", "jnle": ">", "jle": "<=", "jng": "<=",
}
_SIGNED_JCC = {"jl", "jnge", "jge", "jnl", "jg", "jnle", "jle", "jng"}


def _lift_symbolic(raw_ops, name, args, ret, params, spec):
    """Symbolic straight-line / single-guard x86-64 -> Rust lifter for wrappers, thunks, and TLS."""
    ops = [o for o in raw_ops if o.mnemonic not in ("nop", "endbr64", "vzeroupper")]
    if not ops or len(ops) > 32:
        return None
    # Bail if any jump targets an earlier PC (loop) or stack-local memory ([rbp-N] / [rsp+N]) is used
    pcs = {o.address: idx for idx, o in enumerate(ops)}
    for o in ops:
        for a in o.operands:
            if a.type == 3 and a.mem.base and o.reg_name(a.mem.base) in ("rsp", "rbp"):
                return None

    addr_to_name = {v: k for k, v in spec.get("bindings", {}).items()}
    mock_by_addr = {mk["address"]: mk for mk in spec.get("coverage", {}).get("mock_slots", [])}
    routine_by_addr = {rinfo["address"]: (rname, rinfo) for rname, rinfo in spec.get("routines", {}).items()}
    ind_slots = spec.get("coverage", {}).get("indirect_slots", [])
    root_lo = spec["address"]
    root_hi = root_lo + spec["size"]

    # Map initial ABI arguments to symbolic GP and XMM expressions
    init_regs = {}
    init_xmms = {}
    gp_i = 0
    fl_i = 0
    for idx, ty in enumerate(args):
        if ty in ("f32", "f64", "core::arch::x86_64::__m128", "core::arch::x86_64::__m128d"):
            init_xmms[f"xmm{fl_i}"] = (f"a{idx}", ty)
            fl_i += 1
        elif gp_i < 6:
            expr = f"(a{idx} as usize as u64)" if ty == "*mut u8" else f"(a{idx} as u64)"
            init_regs[_GP_ARG_REGS[gp_i]] = expr
            gp_i += 1

    externs = {}
    tmp_id = [0]

    def fresh(prefix="t"):
        tmp_id[0] += 1
        return f"{prefix}{tmp_id[0]}"

    def add_extern(key, decl):
        externs.setdefault(key, decl)

    def reg_key_width(op, operand):
        rn = op.reg_name(operand.reg)
        if rn in general_synth.GP_MAP:
            return general_synth.GP_MAP[rn]
        return None, None

    def read_reg(regs, rk, rw):
        if rk not in regs:
            return None
        e = regs[rk]
        if rw == 64:
            return e
        if rw == 32:
            return f"(({e}) as u32)"
        if rw == 16:
            return f"(({e}) as u16)"
        if rw == 8:
            return f"(({e}) as u8)"
        return None

    def write_reg(regs, rk, rw, val_expr):
        if rw == 64:
            regs[rk] = f"(({val_expr}) as u64)"
        elif rw == 32:
            regs[rk] = f"((({val_expr}) as u32) as u64)"
        elif rw in (8, 16):
            mask = (1 << rw) - 1
            prev = regs.get(rk, "0u64")
            regs[rk] = f"((({prev}) & !({mask:#x}u64)) | ((({val_expr}) as u64) & {mask:#x}u64))"
        else:
            return False
        return True

    def mem_addr_expr(op, mem_op, regs):
        m = mem_op.mem
        if m.segment:
            seg = op.reg_name(m.segment)
            if seg in ("fs", "gs") and not m.base and not m.index:
                if "DECOMP_THREAD_BASE" not in spec.get("bindings", {}):
                    return None
                add_extern("DECOMP_THREAD_BASE", "static DECOMP_THREAD_BASE: u8;")
                base = "(core::ptr::addr_of!(DECOMP_THREAD_BASE) as usize as u64)"
                return f"({base}).wrapping_add({m.disp & ((1 << 64) - 1):#x}u64)" if m.disp else base
            return None
        if m.base and op.reg_name(m.base) == "rip" and not m.index:
            loc = op.address + op.size + m.disp
            sym = f"D_{loc:08X}"
            if sym not in spec.get("bindings", {}):
                return None
            add_extern(sym, f"static mut {sym}: u8;")
            return f"(core::ptr::addr_of_mut!({sym}) as usize as u64)"
        parts = []
        if m.base:
            bk, _ = general_synth.GP_MAP.get(op.reg_name(m.base), (None, None))
            if not bk or bk not in regs:
                return None
            parts.append(f"({regs[bk]})")
        if m.index:
            ik, _ = general_synth.GP_MAP.get(op.reg_name(m.index), (None, None))
            if not ik or ik not in regs:
                return None
            idx_e = f"({regs[ik]})"
            if m.scale and m.scale != 1:
                idx_e = f"({idx_e}.wrapping_mul({m.scale}u64))"
            parts.append(idx_e)
        if not parts:
            return f"({m.disp & ((1 << 64) - 1):#x}u64)"
        expr = parts[0]
        for p in parts[1:]:
            expr = f"({expr}.wrapping_add({p}))"
        if m.disp > 0:
            expr = f"({expr}.wrapping_add({m.disp:#x}u64))"
        elif m.disp < 0:
            expr = f"({expr}.wrapping_sub({-m.disp:#x}u64))"
        return expr

    def read_op(op, operand, regs, signed=False):
        if operand.type == 2:
            bits = 8 * max(1, operand.size)
            v = operand.imm & ((1 << bits) - 1)
            if signed and v >= (1 << (bits - 1)):
                v -= 1 << bits
                return f"({v}i{bits})"
            return f"({v:#x}u{bits})"
        if operand.type == 1:
            rk, rw = reg_key_width(op, operand)
            if not rk:
                return None
            e = read_reg(regs, rk, rw)
            if e is None:
                return None
            return f"(({e}) as i{rw})" if signed else e
        if operand.type == 3:
            addr_e = mem_addr_expr(op, operand, regs)
            if not addr_e or operand.size not in _INT_TY:
                return None
            ty = _SINT_TY[operand.size] if signed else _INT_TY[operand.size]
            return f"((({addr_e}) as usize as *const {ty}).read_unaligned())"
        return None

    def emit_call(target_op, op, regs, xmms, stmts, is_tail=False):
        if target_op.type == 2:
            tgt = target_op.imm
            if tgt in mock_by_addr:
                mk = mock_by_addr[tgt]
                cname = mk["name"]
                widths = mk.get("widths", [])
                cargs = []
                decl_args = []
                for idx, w in enumerate(widths):
                    if idx >= 6:
                        return None
                    rk = _GP_ARG_REGS[idx]
                    e = read_reg(regs, rk, w)
                    if e is None:
                        return None
                    cargs.append(e)
                    decl_args.append(f"p{idx}: u{w}")
                add_extern(cname, f'fn {cname}({", ".join(decl_args)}) -> u64;')
                call_expr = f'{cname}({", ".join(cargs)})'
                cret = "u64"
            elif tgt in routine_by_addr:
                cname, rinfo = routine_by_addr[tgt]
                cargs = []
                decl_args = []
                gpi = 0
                fli = 0
                for idx, t in enumerate(rinfo["args"]):
                    if t in general_synth.FLOAT_BITS:
                        xk = f"xmm{fli}"
                        if xk not in xmms:
                            return None
                        rty = "core::arch::x86_64::" + t if t.startswith("__") else t
                        cargs.append(xmms[xk][0])
                        decl_args.append(f"p{idx}: {rty}")
                        fli += 1
                    else:
                        if gpi >= 6:
                            return None
                        rk = _GP_ARG_REGS[gpi]
                        w = general_synth.INT_BITS[t]
                        e = read_reg(regs, rk, w)
                        if e is None:
                            return None
                        if t == "ptr":
                            cargs.append(f"({e} as usize as *mut u8)")
                            decl_args.append(f"p{idx}: *mut u8")
                        else:
                            cargs.append(e)
                            decl_args.append(f"p{idx}: {t}")
                        gpi += 1
                rret = rinfo["returns"]
                rret_ty = "()" if rret == "void" else ("core::arch::x86_64::" + rret if rret.startswith("__") else ("*mut u8" if rret == "ptr" else rret))
                add_extern(cname, f'fn {cname}({", ".join(decl_args)})' + (f" -> {rret_ty};" if rret_ty != "()" else ";"))
                call_expr = f'{cname}({", ".join(cargs)})'
                cret = rret_ty
            else:
                return None
        else:
            # Indirect call/tail-jmp: resolve function pointer from register or memory
            fn_ptr = read_op(op, target_op, regs)
            if not fn_ptr or not ind_slots:
                return None
            # Pick indirect slot widths: prefer exact match where all args are defined in regs
            chosen = None
            for sl in ind_slots:
                ws = sl.get("widths", [])
                if all(_GP_ARG_REGS[k] in regs for k in range(min(len(ws), 6))):
                    chosen = ws
                    break
            if chosen is None:
                chosen = ind_slots[0].get("widths", [64])
            cargs = []
            tys = []
            for idx, w in enumerate(chosen):
                if idx >= 6:
                    return None
                e = read_reg(regs, _GP_ARG_REGS[idx], w)
                if e is None:
                    return None
                cargs.append(e)
                tys.append(f"u{w}")
            fn_var = fresh("f")
            stmts.append(f'let {fn_var}: unsafe extern "C" fn({", ".join(tys)}) -> u64 = core::mem::transmute(({fn_ptr}) as usize);')
            call_expr = f'{fn_var}({", ".join(cargs)})'
            cret = "u64"

        if is_tail:
            if ret == "()":
                stmts.append(f"{call_expr};")
                return ""
            if cret == ret:
                return call_expr
            if cret in ("u8", "u16", "u32", "u64") and ret in ("u8", "u16", "u32", "u64"):
                return f"({call_expr}) as {ret}"
            if cret == "*mut u8" and ret == "u64":
                return f"({call_expr}) as usize as u64"
            return None

        rvar = fresh("r")
        if cret == "()":
            stmts.append(f"{call_expr};")
        else:
            stmts.append(f"let {rvar} = {call_expr};")
        for vr in general_synth.VOLATILE_GP:
            regs.pop(vr, None)
        xmms.clear()
        if cret in ("u8", "u16", "u32", "u64"):
            regs["rax"] = f"({rvar} as u64)"
        elif cret == "*mut u8":
            regs["rax"] = f"({rvar} as usize as u64)"
        elif cret in ("f32", "f64", "core::arch::x86_64::__m128", "core::arch::x86_64::__m128d"):
            xmms["xmm0"] = (rvar, cret)
        return True

    def lift_path(start_idx, regs, xmms, depth=0):
        stmts = []
        last_cmp = None  # (lhs_u, rhs_u, lhs_s, rhs_s, is_test)
        idx = start_idx
        steps = 0
        while idx < len(ops) and steps < 40:
            steps += 1
            op = ops[idx]
            m = op.mnemonic
            a = op.operands
            idx += 1

            # Ignore harmless frame-pointer / callee-saved prologue & epilogue ops
            if m in ("push", "pop"):
                continue
            if m == "mov" and len(a) == 2 and a[0].type == 1 and a[1].type == 1 and op.reg_name(a[0].reg) == "rbp" and op.reg_name(a[1].reg) == "rsp":
                continue
            if m in ("sub", "add") and len(a) == 2 and a[0].type == 1 and op.reg_name(a[0].reg) == "rsp" and a[1].type == 2:
                continue

            if m == "ret":
                if ret == "()":
                    return stmts, ""
                if ret in ("u8", "u16", "u32", "u64"):
                    if "rax" not in regs:
                        return None
                    return stmts, f"({regs['rax']}) as {ret}"
                if ret in ("f32", "f64", "core::arch::x86_64::__m128", "core::arch::x86_64::__m128d"):
                    if "xmm0" not in xmms or xmms["xmm0"][1] != ret:
                        return None
                    return stmts, xmms["xmm0"][0]
                return None

            is_tail = m in ("jmp", "notrack jmp") and (a[0].type != 2 or not (root_lo <= a[0].imm < root_hi))
            if m in ("call", "notrack call"):
                res = emit_call(a[0], op, regs, xmms, stmts, is_tail=False)
                if not res:
                    return None
                last_cmp = None
                continue
            if is_tail:
                res = emit_call(a[0], op, regs, xmms, stmts, is_tail=True)
                if res is None:
                    return None
                return stmts, res

            if m == "jmp" and a[0].type == 2 and a[0].imm in pcs:
                tgt_idx = pcs[a[0].imm]
                if tgt_idx <= idx - 1:
                    return None  # no backward loops
                idx = tgt_idx
                continue

            if m in _JCC_OP and a and a[0].type == 2 and a[0].imm in pcs:
                tgt_idx = pcs[a[0].imm]
                if tgt_idx <= idx - 1 or depth >= 2 or last_cmp is None:
                    return None
                lhs_u, rhs_u, lhs_s, rhs_s, is_test = last_cmp
                if is_test:
                    if m in ("je", "jz"):
                        cond = f"(({lhs_u}) & ({rhs_u})) == 0"
                    elif m in ("jne", "jnz"):
                        cond = f"(({lhs_u}) & ({rhs_u})) != 0"
                    else:
                        return None
                else:
                    if m in _SIGNED_JCC:
                        cond = f"({lhs_s}) {_JCC_OP[m]} ({rhs_s})"
                    else:
                        cond = f"({lhs_u}) {_JCC_OP[m]} ({rhs_u})"
                t_res = lift_path(tgt_idx, regs.copy(), xmms.copy(), depth + 1)
                f_res = lift_path(idx, regs.copy(), xmms.copy(), depth + 1)
                if t_res is None or f_res is None:
                    return None
                t_stmts, t_ret = t_res
                f_stmts, f_ret = f_res
                t_body = "\n        ".join(t_stmts + ([t_ret] if t_ret else []))
                f_body = "\n        ".join(f_stmts + ([f_ret] if f_ret else []))
                if ret == "()":
                    stmts.append(f"if {cond} {{\n        {t_body}\n    }} else {{\n        {f_body}\n    }}")
                    return stmts, ""
                return stmts, f"if {cond} {{\n        {t_body}\n    }} else {{\n        {f_body}\n    }}"

            if m in ("cmp", "test") and len(a) == 2:
                lu = read_op(op, a[0], regs, signed=False)
                ru = read_op(op, a[1], regs, signed=False)
                ls = read_op(op, a[0], regs, signed=True)
                rs = read_op(op, a[1], regs, signed=True)
                if not (lu and ru and ls and rs):
                    return None
                w = 8 * max(1, a[0].size)
                ru = f"(({ru}) as u{w})"
                rs = f"(({rs}) as i{w})"
                last_cmp = (f"(({lu}) as u{w})", ru, f"(({ls}) as i{w})", rs, m == "test")
                continue

            if m in _SETCC_OP and len(a) == 1 and a[0].type == 1 and last_cmp is not None:
                rk, rw = reg_key_width(op, a[0])
                if not rk or rw != 8:
                    return None
                lhs_u, rhs_u, lhs_s, rhs_s, is_test = last_cmp
                if is_test:
                    if m in ("sete", "setz"):
                        cond = f"(({lhs_u}) & ({rhs_u})) == 0"
                    elif m in ("setne", "setnz"):
                        cond = f"(({lhs_u}) & ({rhs_u})) != 0"
                    else:
                        return None
                else:
                    cond = f"({lhs_s}) {_SETCC_OP[m]} ({rhs_s})" if m in _SIGNED_SETCC else f"({lhs_u}) {_SETCC_OP[m]} ({rhs_u})"
                v = fresh("b")
                stmts.append(f"let {v}: u8 = if {cond} {{ 1 }} else {{ 0 }};")
                write_reg(regs, rk, 8, v)
                continue

            if general_synth._is_self_zero(op):
                if a[0].type == 1:
                    rn = op.reg_name(a[0].reg)
                    if rn in general_synth.GP_MAP:
                        rk, rw = general_synth.GP_MAP[rn]
                        write_reg(regs, rk, 32 if rw <= 32 else 64, "0u64")
                        continue
                    if rn.startswith("xmm"):
                        xmms[rn] = ("0.0f32", "f32")
                        continue

            if m == "lea" and len(a) == 2 and a[0].type == 1 and a[1].type == 3:
                rk, rw = reg_key_width(op, a[0])
                ae = mem_addr_expr(op, a[1], regs)
                if not rk or not ae:
                    return None
                v = fresh("v")
                stmts.append(f"let {v}: u64 = {ae};")
                write_reg(regs, rk, rw, v)
                continue

            if m in ("mov", "movzx", "movsx", "movsxd") and len(a) == 2:
                if a[0].type == 3:
                    # Memory store
                    ae = mem_addr_expr(op, a[0], regs)
                    ve = read_op(op, a[1], regs, signed=False)
                    if not ae or not ve or a[0].size not in _INT_TY:
                        return None
                    ty = _INT_TY[a[0].size]
                    stmts.append(f"(({ae}) as usize as *mut {ty}).write_unaligned(({ve}) as {ty});")
                    continue
                if a[0].type == 1:
                    rk, rw = reg_key_width(op, a[0])
                    if not rk:
                        return None
                    signed = m in ("movsx", "movsxd")
                    ve = read_op(op, a[1], regs, signed=signed)
                    if not ve:
                        return None
                    v = fresh("v")
                    if signed:
                        stmts.append(f"let {v}: u64 = (({ve}) as i{rw}) as u{rw} as u64;")
                    else:
                        stmts.append(f"let {v}: u64 = (({ve}) as u64);")
                    write_reg(regs, rk, rw, v)
                    continue

            if m in ("vmovss", "movss", "vmovsd", "movsd") and len(a) == 2:
                ty = "f64" if m.endswith("sd") else "f32"
                if a[0].type == 1 and a[1].type == 3:
                    rn = op.reg_name(a[0].reg)
                    ae = mem_addr_expr(op, a[1], regs)
                    if not rn.startswith("xmm") or not ae:
                        return None
                    v = fresh("f")
                    stmts.append(f"let {v}: {ty} = (({ae}) as usize as *const {ty}).read_unaligned();")
                    xmms[rn] = (v, ty)
                    continue
                if a[0].type == 3 and a[1].type == 1:
                    rn = op.reg_name(a[1].reg)
                    ae = mem_addr_expr(op, a[0], regs)
                    if rn not in xmms or xmms[rn][1] != ty or not ae:
                        return None
                    stmts.append(f"(({ae}) as usize as *mut {ty}).write_unaligned({xmms[rn][0]});")
                    continue

            if m in ("add", "sub", "and", "or", "xor", "shl", "shr", "sar", "imul"):
                if m == "imul" and len(a) == 3 and a[0].type == 1:
                    rk, rw = reg_key_width(op, a[0])
                    s1 = read_op(op, a[1], regs, signed=True)
                    s2 = read_op(op, a[2], regs, signed=True)
                    if not (rk and s1 and s2):
                        return None
                    v = fresh("v")
                    stmts.append(f"let {v}: u{rw} = (({s1}) as i{rw}).wrapping_mul(({s2}) as i{rw}) as u{rw};")
                    write_reg(regs, rk, rw, v)
                    last_cmp = None
                    continue
                if len(a) == 2 and a[0].type == 1:
                    rk, rw = reg_key_width(op, a[0])
                    if not rk:
                        return None
                    lhs = read_reg(regs, rk, rw)
                    rhs = read_op(op, a[1], regs, signed=(m in ("sar", "imul")))
                    if not (lhs and rhs):
                        return None
                    v = fresh("v")
                    if m == "add":
                        expr = f"({lhs}).wrapping_add(({rhs}) as u{rw})"
                    elif m == "sub":
                        expr = f"({lhs}).wrapping_sub(({rhs}) as u{rw})"
                    elif m == "imul":
                        expr = f"({lhs}).wrapping_mul(({rhs}) as u{rw})"
                    elif m == "and":
                        expr = f"({lhs}) & (({rhs}) as u{rw})"
                    elif m == "or":
                        expr = f"({lhs}) | (({rhs}) as u{rw})"
                    elif m == "xor":
                        expr = f"({lhs}) ^ (({rhs}) as u{rw})"
                    elif m == "shl":
                        expr = f"({lhs}).wrapping_shl((({rhs}) as u32) & {rw - 1})"
                    elif m == "shr":
                        expr = f"({lhs}).wrapping_shr((({rhs}) as u32) & {rw - 1})"
                    elif m == "sar":
                        expr = f"(({lhs}) as i{rw}).wrapping_shr((({rhs}) as u32) & {rw - 1}) as u{rw}"
                    stmts.append(f"let {v}: u{rw} = {expr};")
                    write_reg(regs, rk, rw, v)
                    last_cmp = None
                    continue

            return None
        return None

    lifted = lift_path(0, init_regs, init_xmms, depth=0)
    if lifted is None:
        return None
    stmts, ret_expr = lifted
    body = list(stmts)
    if ret_expr:
        body.append(ret_expr)
    return _wrap_fn(name, params, ret, body, list(externs.values()))


def lift(image, name, spec):
    """Attempt deterministic Rust lifting for a generation-6 synthesized fixture.

    Returns Rust source string or None. Caller MUST verify via replay judge.
    """
    if spec.get("kind") != "generated" or spec.get("generation") not in (6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16):
        return None
    elf = elf_image.ElfImage.cached(image)
    try:
        _, _, _, raw_ops = elf.inspect(spec["address"], spec["size"], limit=16384)
    except ValueError:
        return None
    ops = _strip_frame(raw_ops)
    if not ops or len(ops) > 32:
        return None
    args, ret, params = _sig_parts(spec)
    if not spec.get("contract", {}).get("tls") and len(ops) <= 8:
        for fn in (
            _lift_direct_getter,
            _lift_direct_setter,
            _lift_global_lea_accessor,
            _lift_nullable_nested_getter,
            _lift_cmp_setcc,
            _lift_rep_movs,
        ):
            src = fn(ops, name, args, ret, params, spec)
            if src:
                return src
    return _lift_symbolic(raw_ops, name, args, ret, params, spec)
