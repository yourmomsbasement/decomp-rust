"""Whole-binary interprocedural static ABI, call-graph, and data-width oracle.

Analyzes all functions in the retail PS4 ELF (`eboot.elf`) in read-only mode
to produce `.decomp-rust/abi_oracle.json`:

1. Call graph (`callers`, `callees`, tail-calls) across all retail functions.
2. Bottom-up fixed-point input register liveness (`gp_in_mask`, `xmm_in_mask`,
   `stack_args`) including pass-through registers forwarded across calls/jumps.
3. Top-down return-register liveness (`ret_kind`: `void`, `gp`, `xmm`,
   `gp_or_void`) inferred from both callee writes and caller post-call reads.
4. Global data/table access widths & strides (`D_XXXXXXXX` -> byte widths,
   index scales, float vs int), catching `u8`-stride table-read bugs.
5. PIC jump-table target offset sets (`D_XXXXXXXX` -> unique retail offsets),
   catching incomplete `match` arms.

Zero frozen-runner edits, zero revision drift, zero LLM tokens.
"""
from __future__ import annotations

import json
import os
import re
import struct
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ORACLE_VERSION = 1

# GP arg register aliases -> arg index (0..5)
GP_ARG_MAP: dict[str, int] = {
    "rdi": 0, "edi": 0, "di": 0, "dil": 0,
    "rsi": 1, "esi": 1, "si": 1, "sil": 1,
    "rdx": 2, "edx": 2, "dx": 2, "dl": 2, "dh": 2,
    "rcx": 3, "ecx": 3, "cx": 3, "cl": 3, "ch": 3,
    "r8": 4, "r8d": 4, "r8w": 4, "r8b": 4,
    "r9": 5, "r9d": 5, "r9w": 5, "r9b": 5,
}
XMM_ARG_MAP: dict[str, int] = {
    f"{p}{i}": i for i in range(8) for p in ("xmm", "ymm", "zmm")
}
RET_GP_REGS = {"rax", "eax", "ax", "al", "ah"}
RET_XMM_REGS = {"xmm0", "ymm0", "zmm0"}

REG_TOKEN_RE = re.compile(r"\b([a-z][a-z0-9]{1,4})\b")
RIP_DISP_RE = re.compile(r"\[rip\s*([+-])\s*0x([0-9a-fA-F]+)\]")
HEX_TARGET_RE = re.compile(r"^0x([0-9a-fA-F]+)$")
SCALE_RE = re.compile(r"\*\s*([1248])\b")
MEM_WIDTH_PREFIXES = (
    ("ymmword ptr", 32),
    ("xmmword ptr", 16),
    ("qword ptr", 8),
    ("dword ptr", 4),
    ("word ptr", 2),
    ("byte ptr", 1),
)

# Instructions where op0 is PURELY written (not read) if op0 is a register
PURE_WRITE_MNEMS = {
    "mov", "movzx", "movsx", "movsxd", "movabs", "lea", "pop",
    "bsf", "bsr", "lzcnt", "tzcnt", "popcnt", "bextr", "andn", "blsi", "blsr", "blsmsk",
    "movaps", "movups", "movdqa", "movdqu", "movd", "movq", "movss", "movsd",
    "movlps", "movhps", "movlpd", "movhpd", "movsldup", "movshdup", "movddup",
    "pmovzxbd", "pmovzxbq", "pmovzxbw", "pmovzxwd", "pmovzxwq", "pmovzxdq",
    "pmovsxbd", "pmovsxbq", "pmovsxbw", "pmovsxwd", "pmovsxwq", "pmovsxdq",
    "cvtsi2ss", "cvtsi2sd", "cvtss2sd", "cvtsd2ss", "cvtss2si", "cvtsd2si",
    "cvttss2si", "cvttsd2si", "cvtps2pd", "cvtpd2ps", "cvtdq2ps", "cvtps2dq",
    "cvttps2dq", "movmskps", "movmskpd", "pmovmskb", "vmovmskps", "vmovmskpd",
    "vpmovmskb", "cdqe", "cwde", "cbw",
}
SETCC_PREFIX = "set"
# Instructions that never write any operand
READ_ONLY_MNEMS = {
    "cmp", "test", "push", "ucomiss", "ucomisd", "comiss", "comisd",
    "vucomiss", "vucomisd", "vcomiss", "vcomisd", "bt", "prefetcht0",
    "prefetcht1", "prefetcht2", "prefetchnta", "nop",
}
FMA_PREFIXES = ("vfmadd", "vfmsub", "vfnmadd", "vfnmsub")
SELF_ZERO_MNEMS = {"xor", "sub", "xorps", "xorpd", "pxor", "vxorps", "vxorpd", "vpxor"}
FLOAT_MNEM_HINTS = ("ss", "sd", "ps", "pd")
COND_JMPS = {
    "je", "jne", "jz", "jnz", "ja", "jae", "jb", "jbe", "jg", "jge", "jl", "jle",
    "js", "jns", "jo", "jno", "jp", "jnp", "jrcxz", "jecxz",
}

# Canonical 64-bit name for tracking `lea reg, [rip + disp]`
REG64_CANON: dict[str, str] = {}
for _r in ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp"):
    REG64_CANON[_r] = _r
    REG64_CANON["e" + _r[1:]] = _r
for _i in range(8, 16):
    REG64_CANON[f"r{_i}"] = f"r{_i}"
    REG64_CANON[f"r{_i}d"] = f"r{_i}"


def _split_ops(op_str: str) -> list[str]:
    if not op_str:
        return []
    return [p.strip() for p in op_str.split(",")]


def _regs_in(text: str) -> list[str]:
    return REG_TOKEN_RE.findall(text)


def _mem_width(op: str) -> int | None:
    for pref, w in MEM_WIDTH_PREFIXES:
        if pref in op:
            return w
    return None


def _is_float_insn(mnem: str, op_str: str) -> bool:
    if "xmm" in op_str or "ymm" in op_str:
        if mnem.startswith(("vp", "p", "vmovd", "vmovq", "movd", "movq")):
            return False
        return True
    return any(mnem.endswith(s) for s in FLOAT_MNEM_HINTS)


def _is_pure_write(mnem: str, ops: list[str]) -> bool:
    if mnem in PURE_WRITE_MNEMS or mnem.startswith(SETCC_PREFIX):
        return True
    # 3-operand VEX/AVX instructions write op0 purely except FMA
    if mnem.startswith("v") and len(ops) >= 3:
        if mnem.startswith(FMA_PREFIXES):
            return False
        return True
    # 2-operand vmov* / vcvt* / vbroadcast*
    if mnem.startswith(("vmov", "vcvt", "vbroadcast", "vpbroadcast", "vpmov", "vzero")):
        return True
    return False


def _is_self_zero(mnem: str, ops: list[str]) -> bool:
    if mnem not in SELF_ZERO_MNEMS:
        return False
    if len(ops) == 2 and ops[0] == ops[1] and "[" not in ops[0]:
        return True
    if len(ops) == 3 and ops[0] == ops[1] == ops[2] and "[" not in ops[0]:
        return True
    return False


def _analyze_batch(args: tuple[bytes, list[tuple[int, int, str, int]], set[int], list[tuple[int, int, int]]]) -> tuple[dict[int, dict[str, Any]], dict[int, dict[str, Any]]]:
    """Worker: disassemble a batch of retail functions and extract local ABI facts."""
    elf_bytes, batch, known_vaddrs, seg_map = args
    md = Cs(CS_ARCH_X86, CS_MODE_64)

    def va_to_off(va: int) -> int | None:
        for v_start, v_fend, foff in seg_map:
            if v_start <= va < v_fend:
                return foff + (va - v_start)
        return None

    fn_results: dict[int, dict[str, Any]] = {}
    data_acc: dict[int, dict[str, Any]] = {}

    def rec_data(target_va: int, width: int, scale: int, is_flt: bool) -> None:
        e = data_acc.get(target_va)
        if e is None:
            data_acc[target_va] = {"w": {width}, "s": {scale}, "f": is_flt}
        else:
            e["w"].add(width)
            e["s"].add(scale)
            if is_flt:
                e["f"] = True

    for vaddr, size, name, foff in batch:
        if foff < 0 or size <= 0 or foff + size > len(elf_bytes):
            continue
        code = elf_bytes[foff:foff + size]
        insns = list(md.disasm(code, vaddr))
        if not insns:
            continue

        # Build CFG basic blocks for exact backward register liveness
        addr_to_idx = {ins.address: i for i, ins in enumerate(insns)}
        block_starts: set[int] = {0}
        for i, ins in enumerate(insns):
            m = ins.mnemonic
            if m in COND_JMPS or m == "jmp":
                mt = HEX_TARGET_RE.match(ins.op_str.strip())
                if mt:
                    t = int(mt.group(1), 16)
                    if t in addr_to_idx:
                        block_starts.add(addr_to_idx[t])
                if i + 1 < len(insns):
                    block_starts.add(i + 1)
            elif m == "ret" and i + 1 < len(insns):
                block_starts.add(i + 1)
        b_starts = sorted(block_starts)
        b_id_of = {s: bi for bi, s in enumerate(b_starts)}
        n_blocks = len(b_starts)
        b_use_gp = [0] * n_blocks
        b_def_gp = [0] * n_blocks
        b_use_xmm = [0] * n_blocks
        b_def_xmm = [0] * n_blocks
        b_succs: list[list[int]] = [[] for _ in range(n_blocks)]

        for bi, start_i in enumerate(b_starts):
            end_i = b_starts[bi + 1] if bi + 1 < n_blocks else len(insns)
            ug = dg = ux = dx = 0
            for ii in range(start_i, end_i):
                ins = insns[ii]
                mn = ins.mnemonic
                os_ = ins.op_str
                op_l = _split_ops(os_)
                if mn == "call":
                    # Indirect call reads operand before clobbering
                    if op_l and not HEX_TARGET_RE.match(op_l[0]):
                        for r in _regs_in(os_):
                            gi = GP_ARG_MAP.get(r)
                            if gi is not None and not (dg & (1 << gi)):
                                ug |= (1 << gi)
                    dg |= 0x3f
                    dx |= 0xff
                    continue
                if _is_self_zero(mn, op_l):
                    d0 = op_l[0]
                    if d0 in GP_ARG_MAP:
                        dg |= (1 << GP_ARG_MAP[d0])
                    elif d0 in XMM_ARG_MAP:
                        dx |= (1 << XMM_ARG_MAP[d0])
                    continue
                rr: list[str] = []
                wr: str | None = None
                if mn in READ_ONLY_MNEMS:
                    rr = _regs_in(os_)
                elif op_l:
                    for o in op_l[1:]:
                        rr.extend(_regs_in(o))
                    if "[" in op_l[0]:
                        rr.extend(_regs_in(op_l[0]))
                    else:
                        if not _is_pure_write(mn, op_l):
                            rr.extend(_regs_in(op_l[0]))
                        wr = op_l[0]
                for r in rr:
                    gi = GP_ARG_MAP.get(r)
                    if gi is not None and not (dg & (1 << gi)):
                        ug |= (1 << gi)
                    else:
                        xi = XMM_ARG_MAP.get(r)
                        if xi is not None and not (dx & (1 << xi)):
                            ux |= (1 << xi)
                if wr is not None:
                    gi = GP_ARG_MAP.get(wr)
                    if gi is not None:
                        dg |= (1 << gi)
                    else:
                        xi = XMM_ARG_MAP.get(wr)
                        if xi is not None:
                            dx |= (1 << xi)
            b_use_gp[bi] = ug
            b_def_gp[bi] = dg
            b_use_xmm[bi] = ux
            b_def_xmm[bi] = dx
            last_ins = insns[end_i - 1]
            lm = last_ins.mnemonic
            if lm == "ret":
                pass
            elif lm == "jmp":
                mt = HEX_TARGET_RE.match(last_ins.op_str.strip())
                if mt:
                    t = int(mt.group(1), 16)
                    if t in addr_to_idx and addr_to_idx[t] in b_id_of:
                        b_succs[bi].append(b_id_of[addr_to_idx[t]])
            elif lm in COND_JMPS:
                mt = HEX_TARGET_RE.match(last_ins.op_str.strip())
                if mt:
                    t = int(mt.group(1), 16)
                    if t in addr_to_idx and addr_to_idx[t] in b_id_of:
                        b_succs[bi].append(b_id_of[addr_to_idx[t]])
                if bi + 1 < n_blocks:
                    b_succs[bi].append(bi + 1)
            else:
                if bi + 1 < n_blocks:
                    b_succs[bi].append(bi + 1)

        # Standard backward dataflow fixpoint: in[b] = use[b] | (out[b] & ~def[b])
        in_gp = list(b_use_gp)
        in_xmm = list(b_use_xmm)
        for _ in range(min(32, n_blocks + 2)):
            chg = False
            for bi in range(n_blocks - 1, -1, -1):
                og = ox = 0
                for s in b_succs[bi]:
                    og |= in_gp[s]
                    ox |= in_xmm[s]
                ng = b_use_gp[bi] | (og & (~b_def_gp[bi] & 0x3f))
                nx = b_use_xmm[bi] | (ox & (~b_def_xmm[bi] & 0xff))
                if ng != in_gp[bi]:
                    in_gp[bi] = ng
                    chg = True
                if nx != in_xmm[bi]:
                    in_xmm[bi] = nx
                    chg = True
            if not chg:
                break

        local_gp_in = in_gp[0]
        local_xmm_in = in_xmm[0]
        internal_targets: set[int] = {insns[s].address for s in b_starts if s > 0}
        written_gp = 0
        written_xmm = 0
        in_bb0 = True
        bb0_written_gp = 0
        bb0_written_xmm = 0
        stack_args = 0
        writes_gp_ret = False
        writes_xmm_ret = False

        calls: list[dict[str, Any]] = []
        jump_tables: list[dict[str, Any]] = []
        # Track recent `lea reg, [rip + disp]` -> (sym_va, ins_idx)
        lea_syms: dict[str, tuple[int, int]] = {}
        # Track `movsxd r, dword ptr [base + idx*4]` for PIC jump tables
        jt_load: dict[str, tuple[int, str, int]] = {}

        n_ins = len(insns)
        for idx, ins in enumerate(insns):
            if ins.address in internal_targets:
                in_bb0 = False
                # At merge points, only bb0_written is guaranteed to have executed
                written_gp = bb0_written_gp
                written_xmm = bb0_written_xmm
                lea_syms.clear()

            mnem = ins.mnemonic
            op_str = ins.op_str
            ops = _split_ops(op_str)

            # Check RIP-relative data references
            m_rip = RIP_DISP_RE.search(op_str)
            if m_rip:
                sign = 1 if m_rip.group(1) == "+" else -1
                disp = int(m_rip.group(2), 16) * sign
                target_va = ins.address + ins.size + disp
                if mnem == "lea" and len(ops) == 2:
                    dst_c = REG64_CANON.get(ops[0])
                    if dst_c:
                        lea_syms[dst_c] = (target_va, idx)
                elif target_va not in known_vaddrs:
                    w = _mem_width(op_str)
                    if w is None:
                        if "xmm" in op_str:
                            w = 16
                        elif "ymm" in op_str:
                            w = 32
                        elif len(ops) >= 1 and ops[0] in REG64_CANON:
                            w = 8 if ops[0].startswith("r") else 4
                    if w is not None:
                        rec_data(target_va, w, 1, _is_float_insn(mnem, op_str))

            # Check indexed access via recent `lea reg, [rip + disp]`
            if "[" in op_str and "rip" not in op_str and lea_syms:
                for mem_op in ops:
                    if "[" not in mem_op:
                        continue
                    bracket = mem_op[mem_op.find("[") + 1:mem_op.rfind("]")]
                    b_regs = _regs_in(bracket)
                    for br in b_regs:
                        bc = REG64_CANON.get(br)
                        if bc and bc in lea_syms:
                            sym_va, lea_idx = lea_syms[bc]
                            if idx - lea_idx <= 10:
                                sc_m = SCALE_RE.search(bracket)
                                scale = int(sc_m.group(1)) if sc_m else 1
                                w = _mem_width(mem_op)
                                if w is None and "xmm" in op_str:
                                    w = 16
                                if w is not None and sym_va not in known_vaddrs:
                                    rec_data(sym_va, w, scale, _is_float_insn(mnem, op_str))
                                # PIC jump table load: movsxd r, dword ptr [base + idx*4]
                                if mnem == "movsxd" and scale == 4 and w == 4 and len(ops) == 2:
                                    dc = REG64_CANON.get(ops[0])
                                    if dc:
                                        jt_load[dc] = (sym_va, bc, idx)

            # Detect PIC jump table `add r, base; jmp r`
            if mnem == "jmp" and len(ops) == 1 and ops[0] in REG64_CANON and "[" not in ops[0]:
                jc = REG64_CANON[ops[0]]
                if jc in jt_load:
                    tbl_va, _base_r, ld_idx = jt_load[jc]
                    if idx - ld_idx <= 4:
                        toff = va_to_off(tbl_va)
                        if toff is not None:
                            uniq_offs: set[int] = set()
                            for k in range(256):
                                if toff + (k + 1) * 4 > len(elf_bytes):
                                    break
                                rel = struct.unpack_from("<i", elf_bytes, toff + k * 4)[0]
                                tgt = tbl_va + rel
                                if vaddr <= tgt < vaddr + size:
                                    uniq_offs.add(rel)
                                else:
                                    break
                            if len(uniq_offs) >= 2:
                                jump_tables.append({
                                    "table_sym": f"D_{tbl_va:08X}",
                                    "table_va": tbl_va,
                                    "unique_offsets": sorted(uniq_offs),
                                })

            # Detect stack arg reads: [rbp + 0x10..0x48]
            if "[rbp + 0x" in op_str:
                m_stk = re.search(r"\[rbp \+ 0x([0-9a-fA-F]+)\]", op_str)
                if m_stk:
                    off = int(m_stk.group(1), 16)
                    if 0x10 <= off <= 0x60 and (off % 8) == 0:
                        slot = (off - 0x10) // 8 + 1
                        if slot > stack_args:
                            stack_args = slot

            # Handle direct call / tail-jump to another known function
            if mnem in ("call", "jmp") and len(ops) == 1:
                m_t = HEX_TARGET_RE.match(ops[0])
                if m_t:
                    tgt = int(m_t.group(1), 16)
                    if tgt in known_vaddrs and tgt != vaddr:
                        is_tail = (mnem == "jmp")
                        # Look ahead after non-tail call to see if caller reads rax or xmm0
                        post_gp = False
                        post_xmm = False
                        if not is_tail:
                            post_w_gp = False
                            post_w_xmm = False
                            for j in range(idx + 1, min(n_ins, idx + 8)):
                                jins = insns[j]
                                jm = jins.mnemonic
                                jops = _split_ops(jins.op_str)
                                if jm in ("call", "jmp", "ret") or jins.address in internal_targets:
                                    break
                                if _is_self_zero(jm, jops):
                                    if jops[0] in RET_GP_REGS:
                                        post_w_gp = True
                                    if jops[0] in RET_XMM_REGS:
                                        post_w_xmm = True
                                    continue
                                # Determine reads & writes of jins
                                j_reads = []
                                if jm in READ_ONLY_MNEMS:
                                    j_reads = _regs_in(jins.op_str)
                                elif jops:
                                    for o in jops[1:]:
                                        j_reads.extend(_regs_in(o))
                                    if "[" in jops[0] or not _is_pure_write(jm, jops):
                                        j_reads.extend(_regs_in(jops[0]))
                                if not post_w_gp and any(r in RET_GP_REGS for r in j_reads):
                                    post_gp = True
                                if not post_w_xmm and any(r in RET_XMM_REGS for r in j_reads):
                                    post_xmm = True
                                if jops and "[" not in jops[0] and jm not in READ_ONLY_MNEMS:
                                    if jops[0] in RET_GP_REGS:
                                        post_w_gp = True
                                    if jops[0] in RET_XMM_REGS:
                                        post_w_xmm = True
                                if post_w_gp and post_w_xmm:
                                    break
                        calls.append({
                            "callee_va": tgt,
                            "pre_w_gp": written_gp,
                            "pre_w_xmm": written_xmm,
                            "in_bb0": in_bb0,
                            "is_tail": is_tail,
                            "post_gp": post_gp,
                            "post_xmm": post_xmm,
                        })
                        if not is_tail:
                            # Call clobbers all caller-saved GP & XMM args + return regs
                            written_gp |= 0x3f
                            written_xmm |= 0xff
                            if in_bb0:
                                bb0_written_gp |= 0x3f
                                bb0_written_xmm |= 0xff
                            lea_syms.clear()
                        continue

            # Track branch ending bb0
            if mnem in COND_JMPS or mnem == "jmp":
                in_bb0 = False

            # Self-zero idiom: pure write of op0
            if _is_self_zero(mnem, ops):
                d = ops[0]
                if d in GP_ARG_MAP:
                    bit = 1 << GP_ARG_MAP[d]
                    written_gp |= bit
                    if in_bb0:
                        bb0_written_gp |= bit
                elif d in XMM_ARG_MAP:
                    bit = 1 << XMM_ARG_MAP[d]
                    written_xmm |= bit
                    if in_bb0:
                        bb0_written_xmm |= bit
                if d in RET_GP_REGS:
                    writes_gp_ret = True
                if d in RET_XMM_REGS:
                    writes_xmm_ret = True
                dc = REG64_CANON.get(d)
                if dc:
                    lea_syms.pop(dc, None)
                continue

            # Compute read registers and written destination register
            read_regs: list[str] = []
            write_reg: str | None = None
            if mnem in READ_ONLY_MNEMS:
                read_regs = _regs_in(op_str)
            elif mnem == "call":
                # Indirect call: reads target operand, then clobbers caller-saved
                read_regs = _regs_in(op_str)
            elif ops:
                for o in ops[1:]:
                    read_regs.extend(_regs_in(o))
                op0 = ops[0]
                if "[" in op0:
                    read_regs.extend(_regs_in(op0))
                else:
                    if not _is_pure_write(mnem, ops):
                        read_regs.extend(_regs_in(op0))
                    write_reg = op0

            # Record writes
            if write_reg is not None:
                gi = GP_ARG_MAP.get(write_reg)
                if gi is not None:
                    bit = 1 << gi
                    written_gp |= bit
                    if in_bb0:
                        bb0_written_gp |= bit
                else:
                    xi = XMM_ARG_MAP.get(write_reg)
                    if xi is not None:
                        bit = 1 << xi
                        written_xmm |= bit
                        if in_bb0:
                            bb0_written_xmm |= bit
                if write_reg in RET_GP_REGS:
                    writes_gp_ret = True
                if write_reg in RET_XMM_REGS:
                    writes_xmm_ret = True
                dc = REG64_CANON.get(write_reg)
                if dc and mnem != "lea":
                    lea_syms.pop(dc, None)

            if mnem == "call":
                written_gp |= 0x3f
                written_xmm |= 0xff
                if in_bb0:
                    bb0_written_gp |= 0x3f
                    bb0_written_xmm |= 0xff
                lea_syms.clear()

        fn_results[vaddr] = {
            "name": name,
            "vaddr": vaddr,
            "size": size,
            "local_gp_in": local_gp_in,
            "local_xmm_in": local_xmm_in,
            "stack_args": stack_args,
            "writes_gp_ret": writes_gp_ret,
            "writes_xmm_ret": writes_xmm_ret,
            "calls": calls,
            "jump_tables": jump_tables,
        }

    # Convert sets to sorted lists for pickling
    data_out = {
        va: {"w": sorted(v["w"]), "s": sorted(v["s"]), "f": v["f"]}
        for va, v in data_acc.items()
    }
    return fn_results, data_out


def _mask_to_count(mask: int) -> int:
    if mask == 0:
        return 0
    return mask.bit_length()


def build_oracle(project, workers: int = 8) -> dict[str, Any]:
    """Build the whole-binary interprocedural ABI oracle from retail `eboot.elf`."""
    from . import elf_image

    t0 = time.monotonic()
    elf = elf_image.ElfImage.cached(project.data)
    elf_fns = elf.functions()  # {vaddr: (size, name, fde_off)}

    seg_map = [
        (v_start, v_fend, foff)
        for v_start, v_fend, _v_mend, foff, _flags in elf.segments
        if v_fend > v_start
    ]
    known_vaddrs = set(elf_fns.keys())

    # Prepare batches
    items: list[tuple[int, int, str, int]] = []
    for va, (sz, name, _fde) in elf_fns.items():
        foff = elf.vaddr_to_offset(va)
        if foff is not None and sz > 0:
            items.append((va, sz, name, foff))

    n_workers = max(1, min(workers, os.cpu_count() or 4))
    chunk_sz = max(1, (len(items) + n_workers - 1) // n_workers)
    batches = [
        (project.data, items[i:i + chunk_sz], known_vaddrs, seg_map)
        for i in range(0, len(items), chunk_sz)
    ]

    local_fns: dict[int, dict[str, Any]] = {}
    merged_data: dict[int, dict[str, Any]] = {}

    if n_workers == 1 or len(batches) == 1:
        for b in batches:
            fres, dres = _analyze_batch(b)
            local_fns.update(fres)
            for va, dv in dres.items():
                cur = merged_data.get(va)
                if cur is None:
                    merged_data[va] = {"w": set(dv["w"]), "s": set(dv["s"]), "f": dv["f"]}
                else:
                    cur["w"].update(dv["w"])
                    cur["s"].update(dv["s"])
                    cur["f"] = cur["f"] or dv["f"]
    else:
        with ProcessPoolExecutor(max_workers=n_workers) as pool:
            for fres, dres in pool.map(_analyze_batch, batches):
                local_fns.update(fres)
                for va, dv in dres.items():
                    cur = merged_data.get(va)
                    if cur is None:
                        merged_data[va] = {"w": set(dv["w"]), "s": set(dv["s"]), "f": dv["f"]}
                    else:
                        cur["w"].update(dv["w"])
                        cur["s"].update(dv["s"])
                        cur["f"] = cur["f"] or dv["f"]

    # Fixed-point interprocedural propagation
    gp_in = {va: d["local_gp_in"] for va, d in local_fns.items()}
    xmm_in = {va: d["local_xmm_in"] for va, d in local_fns.items()}
    writes_gp = {va: d["writes_gp_ret"] for va, d in local_fns.items()}
    writes_xmm = {va: d["writes_xmm_ret"] for va, d in local_fns.items()}

    # Propagate pass-through inputs & tail-call return writes (up to 16 iterations)
    iters = 0
    for iters in range(1, 17):
        changed = False
        for va, d in local_fns.items():
            cur_g = gp_in[va]
            cur_x = xmm_in[va]
            for c in d["calls"]:
                cva = c["callee_va"]
                if cva not in gp_in:
                    continue
                # Only propagate pass-through from calls where register wasn't written
                pt_g = gp_in[cva] & (~c["pre_w_gp"] & 0x3f)
                pt_x = xmm_in[cva] & (~c["pre_w_xmm"] & 0xff)
                if (cur_g | pt_g) != cur_g:
                    cur_g |= pt_g
                    changed = True
                if (cur_x | pt_x) != cur_x:
                    cur_x |= pt_x
                    changed = True
                if c["is_tail"]:
                    if writes_gp[cva] and not writes_gp[va]:
                        writes_gp[va] = True
                        changed = True
                    if writes_xmm[cva] and not writes_xmm[va]:
                        writes_xmm[va] = True
                        changed = True
            gp_in[va] = cur_g
            xmm_in[va] = cur_x
        if not changed:
            break

    # Aggregate caller lists and top-down post-call return reads
    callers_of: dict[int, set[int]] = {va: set() for va in local_fns}
    caller_reads_gp: dict[int, int] = {va: 0 for va in local_fns}
    caller_reads_xmm: dict[int, int] = {va: 0 for va in local_fns}

    for va, d in local_fns.items():
        for c in d["calls"]:
            cva = c["callee_va"]
            if cva in callers_of:
                callers_of[cva].add(va)
                if c["post_gp"]:
                    caller_reads_gp[cva] += 1
                if c["post_xmm"]:
                    caller_reads_xmm[cva] += 1

    # Assemble final JSON-serializable oracle keyed by canonical function name
    functions_out: dict[str, dict[str, Any]] = {}
    for va, d in local_fns.items():
        name = d["name"]
        # Determine return kind from both caller reads and callee writes
        rg = caller_reads_gp[va]
        rx = caller_reads_xmm[va]
        wg = writes_gp[va]
        wx = writes_xmm[va]
        if rx > 0 and rg == 0:
            ret_kind = "xmm"
        elif rg > 0 and rx == 0:
            ret_kind = "gp"
        elif rg > 0 and rx > 0:
            ret_kind = "gp_or_xmm"
        elif wx and not wg:
            ret_kind = "xmm"
        elif wg:
            ret_kind = "gp_or_void"
        else:
            ret_kind = "void"

        # Deduplicate callees with combined pass-through masks
        callee_map: dict[str, dict[str, Any]] = {}
        for c in d["calls"]:
            cva = c["callee_va"]
            cname = local_fns[cva]["name"] if cva in local_fns else f"func_{cva:08X}"
            pt_g = (gp_in.get(cva, 0) & (~c["pre_w_gp"] & 0x3f)) if c["in_bb0"] else 0
            pt_x = (xmm_in.get(cva, 0) & (~c["pre_w_xmm"] & 0xff)) if c["in_bb0"] else 0
            ent = callee_map.get(cname)
            if ent is None:
                callee_map[cname] = {
                    "pt_gp": pt_g,
                    "pt_xmm": pt_x,
                    "tail": c["is_tail"],
                }
            else:
                ent["pt_gp"] |= pt_g
                ent["pt_xmm"] |= pt_x
                ent["tail"] = ent["tail"] or c["is_tail"]

        functions_out[name] = {
            "va": va,
            "sz": d["size"],
            "gp_in": gp_in[va],
            "gp_n": _mask_to_count(gp_in[va]),
            "xmm_in": xmm_in[va],
            "xmm_n": _mask_to_count(xmm_in[va]),
            "stk_n": d["stack_args"],
            "ret": ret_kind,
            "cr_gp": rg,
            "cr_xmm": rx,
            "callers": len(callers_of[va]),
            "callees": callee_map,
            "jts": d["jump_tables"],
        }

    globals_out = {
        f"D_{va:08X}": {
            "w": sorted(v["w"]),
            "s": sorted(v["s"]),
            "f": v["f"],
        }
        for va, v in merged_data.items()
    }

    elapsed = round(time.monotonic() - t0, 2)
    oracle = {
        "version": ORACLE_VERSION,
        "elf_sha1": project.reference_sha1,
        "built_s": elapsed,
        "fixpoint_iters": iters,
        "function_count": len(functions_out),
        "global_count": len(globals_out),
        "functions": functions_out,
        "globals": globals_out,
    }
    out_path = project.root / "abi_oracle.json"
    tmp_path = project.root / f"abi_oracle.json.tmp.{os.getpid()}"
    tmp_path.write_text(json.dumps(oracle, separators=(",", ":")))
    os.replace(tmp_path, out_path)
    _ORACLE_CACHE[str(project.root)] = oracle
    return oracle


_ORACLE_CACHE: dict[str, dict[str, Any]] = {}


def load_oracle(project, build_if_missing: bool = False) -> dict[str, Any] | None:
    """Load cached `.decomp-rust/abi_oracle.json` (in-memory cached per project)."""
    key = str(project.root)
    cached = _ORACLE_CACHE.get(key)
    if cached is not None:
        return cached
    path = project.root / "abi_oracle.json"
    if path.is_file():
        try:
            data = json.loads(path.read_text())
            if (
                data.get("version") == ORACLE_VERSION
                and data.get("elf_sha1") == getattr(project, "reference_sha1", None)
            ):
                _ORACLE_CACHE[key] = data
                return data
        except Exception:
            pass
    if build_if_missing:
        return build_oracle(project)
    return None


def load_oracle_from_env() -> dict[str, Any] | None:
    """Load cached `abi_oracle.json` using `DECOMP_PROJECT_ROOT` (for fixture synthesis)."""
    root_s = os.environ.get("DECOMP_PROJECT_ROOT")
    if not root_s:
        return None
    cached = _ORACLE_CACHE.get(root_s)
    if cached is not None:
        return cached
    path = Path(root_s) / "abi_oracle.json"
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text())
        if data.get("version") == ORACLE_VERSION:
            _ORACLE_CACHE[root_s] = data
            return data
    except Exception:
        pass
    return None


def get_function_abi(project, fn_name: str) -> dict[str, Any] | None:
    oracle = load_oracle(project, build_if_missing=False)
    if not oracle:
        return None
    return (oracle.get("functions") or {}).get(fn_name)


def get_global_access(project, d_sym: str) -> dict[str, Any] | None:
    oracle = load_oracle(project, build_if_missing=False)
    if not oracle:
        return None
    return (oracle.get("globals") or {}).get(d_sym)


_SENTINEL_5A_RE = re.compile(r"0x5a5a_?5a5a_?5a5a_?5a5a", re.IGNORECASE)


def audit_sentinel_5a_returns(project) -> dict[str, Any]:
    """Cross-check every verified Rust function containing `0x5a5a5a5a5a5a5a5a`
    against `abi_oracle.json` to separate CRITICAL poison returns (where retail
    callers actually read `rax`) from benign void functions."""
    oracle = load_oracle(project, build_if_missing=True)
    fns_meta = oracle.get("functions") or {}
    mod_re = re.compile(r"^pub mod m_(func_[0-9A-Fa-f]+) \{", re.M)
    critical: list[dict[str, Any]] = []
    benign_void: list[str] = []
    benign_stack_canary: list[str] = []
    other_mention: list[str] = []

    lc_src = project.root / "linked-crate" / "src"
    for rs in sorted(lc_src.glob("shard_*.rs")):
        txt = rs.read_text()
        if "5a5a" not in txt.lower():
            continue
        matches = list(mod_re.finditer(txt))
        for i, m in enumerate(matches):
            fn = m.group(1)
            start = m.start()
            end = matches[i + 1].start() if i + 1 < len(matches) else len(txt)
            body = txt[start:end]
            if not _SENTINEL_5A_RE.search(body):
                continue
            info = fns_meta.get(fn) or {}
            cr_gp = int(info.get("cr_gp", 0))
            cr_xmm = int(info.get("cr_xmm", 0))
            ret_k = info.get("ret", "unknown")
            if cr_gp > 0:
                # Void functions with stack-canary epilogues (`call 0x984360` = __stack_chk_fail)
                # legitimately leave __stack_chk_guard (0x5a5a5a5a5a5a5a5a in replay) in rax on return.
                is_canary = False
                try:
                    from . import elf_image as _elf_img
                    _img = _elf_img.ElfImage.cached(project.data)
                    _res = _img.inspect(fn)
                    _insns = _res[-1] if isinstance(_res, tuple) else _res
                    is_canary = any(i.mnemonic == "call" and i.op_str.strip() == "0x984360" for i in _insns)
                except Exception:
                    pass
                if is_canary:
                    benign_stack_canary.append(fn)
                else:
                    critical.append({
                        "function": fn,
                        "cr_gp": cr_gp,
                        "callers": int(info.get("callers", 0)),
                        "ret": ret_k,
                    })
            elif cr_xmm == 0:
                benign_void.append(fn)
            else:
                other_mention.append(fn)

    critical.sort(key=lambda x: (-x["cr_gp"], x["function"]))
    report = {
        "total_sentinel_5a": len(critical) + len(benign_void) + len(benign_stack_canary) + len(other_mention),
        "critical_caller_reads_rax": len(critical),
        "benign_void": len(benign_void),
        "benign_stack_canary": len(benign_stack_canary),
        "other": len(other_mention),
        "critical": critical,
    }
    (project.root / "sentinel_5a_audit.json").write_text(json.dumps(report, indent=2) + "\n")
    return report
