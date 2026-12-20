"""Additive Generation-17 CEGAR replay runtime (ZERO edits to frozen runners -> ZERO revision drift).

Extends frozen `replay_runtime` + `universal_vex` ONLY for newly synthesized generation-17 fixtures:
  1. 26 additional AVX/AVX2/SSE4 VEX instructions (`vpminsd`/`vpmaxsd`/`vpminud`/`vpmaxud`,
     `vpminsw`/`vpmaxsw`/`vpminuw`/`vpmaxuw`, `vpminsb`/`vpmaxsb`/`vpminub`/`vpmaxub`,
     `vpaddq`/`vpsubq`, `vpcmpeqq`/`vpcmpgtq`, `vpinsrb`/`w`/`d`/`q`, `vpextrb`/`w`/`d`/`q`,
     `vlddqu`, `vmovntdqa`, `vstmxcsr`/`vldmxcsr`).
  2. Trailing inline switch jump-table support (functions whose `.eh_frame`/symbol size includes
     relative jump-table data placed after `ret`/`jmp`, which previously tripped linear decode).
  3. Extended `memset` cap (up to 1 MiB) and arena page budget (1024 pages).

Existing generation-6..16 verified fixtures never import or hash this module.
"""
from __future__ import annotations

from contextlib import contextmanager
import json
import random
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from unicorn import UcError, x86_const as X

if __package__:
    from . import (
        elf_image,
        gen15_synth as g15,
        general_synth as gs,
        replay_runtime as rrt,
        universal_binary as ubin,
        universal_vex as uvex,
    )
else:
    import elf_image, gen15_synth as g15, general_synth as gs, replay_runtime as rrt, universal_binary as ubin, universal_vex as uvex

modules = (sys.modules[__name__], *rrt.modules)

ARENA_BASE = rrt.ARENA_BASE
OBJ_STRIDE = rrt.OBJ_STRIDE
EXT_ARENA_BASE = rrt.EXT_ARENA_BASE
EXT_OBJ_STRIDE = rrt.EXT_OBJ_STRIDE
MAX_OBJECTS = rrt.MAX_OBJECTS
MAX_SLOTS = rrt.MAX_SLOTS
MAX_SLOTS_17 = 128
MAX_ARENA_PAGES = 1024
TRAMPOLINE_BASE = rrt.TRAMPOLINE_BASE
TLS_DATA_BASE = rrt.TLS_DATA_BASE
TLS_DATA_SIZE = rrt.TLS_DATA_SIZE
INT_BITS = rrt.INT_BITS
FLOAT_BITS = rrt.FLOAT_BITS
MAX_ROOT_SIZE = rrt.MAX_ROOT_SIZE
MAX_ROOT_SIZE_17 = 65536
MAX_STEPS_17 = 400_000
MAX_STACK_ARGS_17 = 16
require = rrt.require
negative = rrt.negative
check_type = rrt.check_type
is_arena_addr = rrt.is_arena_addr

GEN17_VEX_MNEMONICS = frozenset({
    "vpminsd", "vpmaxsd", "vpminud", "vpmaxud",
    "vpminsw", "vpmaxsw", "vpminuw", "vpmaxuw",
    "vpminsb", "vpmaxsb", "vpminub", "vpmaxub",
    "vpaddq", "vpsubq", "vpcmpeqq", "vpcmpgtq",
    "vpinsrb", "vpinsrw", "vpinsrd", "vpinsrq",
    "vpextrb", "vpextrw", "vpextrd", "vpextrq",
    "vlddqu", "vmovntdqa",
    "vldmxcsr", "vstmxcsr",
    "vcvtph2ps", "vcvtps2ph",
})

MAX_ARENA_PAGES_17 = 1024
MAX_MEMSET_BYTES_17 = 1_048_576

_M256 = uvex._M256
_M128 = uvex._M128
_M64 = uvex._M64
_M32 = uvex._M32
_to_signed = uvex._to_signed
_split_lanes = uvex._split_lanes
_join_lanes = uvex._join_lanes

# Map x86-64 GP register names (8/16/32/64-bit) -> (Unicorn 64-bit reg ID, width_bits, is_high8)
_GP_REG_MAP: dict[str, tuple[int, int, bool]] = {
    "rax": (X.UC_X86_REG_RAX, 64, False), "eax": (X.UC_X86_REG_RAX, 32, False), "ax": (X.UC_X86_REG_RAX, 16, False), "al": (X.UC_X86_REG_RAX, 8, False), "ah": (X.UC_X86_REG_RAX, 8, True),
    "rbx": (X.UC_X86_REG_RBX, 64, False), "ebx": (X.UC_X86_REG_RBX, 32, False), "bx": (X.UC_X86_REG_RBX, 16, False), "bl": (X.UC_X86_REG_RBX, 8, False), "bh": (X.UC_X86_REG_RBX, 8, True),
    "rcx": (X.UC_X86_REG_RCX, 64, False), "ecx": (X.UC_X86_REG_RCX, 32, False), "cx": (X.UC_X86_REG_RCX, 16, False), "cl": (X.UC_X86_REG_RCX, 8, False), "ch": (X.UC_X86_REG_RCX, 8, True),
    "rdx": (X.UC_X86_REG_RDX, 64, False), "edx": (X.UC_X86_REG_RDX, 32, False), "dx": (X.UC_X86_REG_RDX, 16, False), "dl": (X.UC_X86_REG_RDX, 8, False), "dh": (X.UC_X86_REG_RDX, 8, True),
    "rsi": (X.UC_X86_REG_RSI, 64, False), "esi": (X.UC_X86_REG_RSI, 32, False), "si": (X.UC_X86_REG_RSI, 16, False), "sil": (X.UC_X86_REG_RSI, 8, False),
    "rdi": (X.UC_X86_REG_RDI, 64, False), "edi": (X.UC_X86_REG_RDI, 32, False), "di": (X.UC_X86_REG_RDI, 16, False), "dil": (X.UC_X86_REG_RDI, 8, False),
    "rbp": (X.UC_X86_REG_RBP, 64, False), "ebp": (X.UC_X86_REG_RBP, 32, False), "bp": (X.UC_X86_REG_RBP, 16, False), "bpl": (X.UC_X86_REG_RBP, 8, False),
    "rsp": (X.UC_X86_REG_RSP, 64, False), "esp": (X.UC_X86_REG_RSP, 32, False), "sp": (X.UC_X86_REG_RSP, 16, False), "spl": (X.UC_X86_REG_RSP, 8, False),
    "r8": (X.UC_X86_REG_R8, 64, False), "r8d": (X.UC_X86_REG_R8, 32, False), "r8w": (X.UC_X86_REG_R8, 16, False), "r8b": (X.UC_X86_REG_R8, 8, False),
    "r9": (X.UC_X86_REG_R9, 64, False), "r9d": (X.UC_X86_REG_R9, 32, False), "r9w": (X.UC_X86_REG_R9, 16, False), "r9b": (X.UC_X86_REG_R9, 8, False),
    "r10": (X.UC_X86_REG_R10, 64, False), "r10d": (X.UC_X86_REG_R10, 32, False), "r10w": (X.UC_X86_REG_R10, 16, False), "r10b": (X.UC_X86_REG_R10, 8, False),
    "r11": (X.UC_X86_REG_R11, 64, False), "r11d": (X.UC_X86_REG_R11, 32, False), "r11w": (X.UC_X86_REG_R11, 16, False), "r11b": (X.UC_X86_REG_R11, 8, False),
    "r12": (X.UC_X86_REG_R12, 64, False), "r12d": (X.UC_X86_REG_R12, 32, False), "r12w": (X.UC_X86_REG_R12, 16, False), "r12b": (X.UC_X86_REG_R12, 8, False),
    "r13": (X.UC_X86_REG_R13, 64, False), "r13d": (X.UC_X86_REG_R13, 32, False), "r13w": (X.UC_X86_REG_R13, 16, False), "r13b": (X.UC_X86_REG_R13, 8, False),
    "r14": (X.UC_X86_REG_R14, 64, False), "r14d": (X.UC_X86_REG_R14, 32, False), "r14w": (X.UC_X86_REG_R14, 16, False), "r14b": (X.UC_X86_REG_R14, 8, False),
    "r15": (X.UC_X86_REG_R15, 64, False), "r15d": (X.UC_X86_REG_R15, 32, False), "r15w": (X.UC_X86_REG_R15, 16, False), "r15b": (X.UC_X86_REG_R15, 8, False),
}

_MINMAX_SPEC: dict[str, tuple[int, bool, bool]] = {
    "vpminsb": (8, True, True), "vpmaxsb": (8, True, False),
    "vpminub": (8, False, True), "vpmaxub": (8, False, False),
    "vpminsw": (16, True, True), "vpmaxsw": (16, True, False),
    "vpminuw": (16, False, True), "vpmaxuw": (16, False, False),
    "vpminsd": (32, True, True), "vpmaxsd": (32, True, False),
    "vpminud": (32, False, True), "vpmaxud": (32, False, False),
}

_PINSR_BITS = {"vpinsrb": 8, "vpinsrw": 16, "vpinsrd": 32, "vpinsrq": 64}
_PEXTR_BITS = {"vpextrb": 8, "vpextrw": 16, "vpextrd": 32, "vpextrq": 64}


class Gen17VexEmulator(uvex.UniversalVexEmulator):
    """Extends frozen UniversalVexEmulator with 26 additional AVX/AVX2/SSE4 VEX instructions."""

    def __init__(self):
        super().__init__()
        self.mxcsr: int = 0x1F80

    def _read_gp_operand(self, vm, op, operand, eb: int) -> int:
        mask = (1 << eb) - 1
        if operand.type == 1:
            rname = op.reg_name(operand.reg).lower()
            entry = _GP_REG_MAP.get(rname)
            if not entry:
                raise ValueError(f"Unsupported GP reg {rname} in {op.mnemonic}")
            uc_r, _, is_hi8 = entry
            val = vm.reg_read(uc_r)
            if is_hi8:
                val >>= 8
            return val & mask
        if operand.type == 3:
            addr = self.mem_addr(vm, op, operand)
            return int.from_bytes(vm.mem_read(addr, eb // 8), "little") & mask
        raise ValueError(f"Unsupported operand in {op.mnemonic}")

    def _write_gp_operand(self, vm, op, operand, val: int, eb: int) -> None:
        mask = (1 << eb) - 1
        v = val & mask
        if operand.type == 1:
            rname = op.reg_name(operand.reg).lower()
            entry = _GP_REG_MAP.get(rname)
            if not entry:
                raise ValueError(f"Unsupported GP reg {rname} in {op.mnemonic}")
            uc_r, bits, is_hi8 = entry
            # x86-64: vpextrb/w/d/q writing to 32/64-bit GP reg zero-extends the full 64-bit register
            if bits >= 32:
                vm.reg_write(uc_r, v)
            elif is_hi8:
                cur = vm.reg_read(uc_r)
                vm.reg_write(uc_r, (cur & ~0xFF00) | ((v & 0xFF) << 8))
            else:
                cur = vm.reg_read(uc_r)
                rmask = (1 << bits) - 1
                vm.reg_write(uc_r, (cur & ~rmask) | (v & rmask))
            return
        if operand.type == 3:
            addr = self.mem_addr(vm, op, operand)
            vm.mem_write(addr, v.to_bytes(eb // 8, "little"))
            return
        raise ValueError(f"Unsupported destination operand in {op.mnemonic}")

    def _step_extended(self, vm, op) -> bool:
        if super()._step_extended(vm, op):
            return True
        m = op.mnemonic.lower()
        ops = op.operands
        next_pc = op.address + op.size

        # --- Packed integer min / max (signed & unsigned, 8/16/32-bit, 128/256-bit) ---
        if m in _MINMAX_SPEC and len(ops) == 3:
            eb, signed, is_min = _MINMAX_SPEC[m]
            _, w = self._vec_reg(op, ops[0])
            a = _split_lanes(self._read_vec_any(vm, op, ops[1], w), eb, w)
            b = _split_lanes(self._read_vec_any(vm, op, ops[2], w), eb, w)
            out = []
            for x, y in zip(a, b):
                xv = _to_signed(x, eb) if signed else x
                yv = _to_signed(y, eb) if signed else y
                out.append(x if ((xv <= yv) if is_min else (xv >= yv)) else y)
            self._write_vec_any(vm, op, ops[0], _join_lanes(out, eb), w)
            vm.reg_write(X.UC_X86_REG_RIP, next_pc)
            return True

        # --- 64-bit packed integer add / sub / cmp ---
        if m in ("vpaddq", "vpsubq", "vpcmpeqq", "vpcmpgtq") and len(ops) == 3:
            _, w = self._vec_reg(op, ops[0])
            a = _split_lanes(self._read_vec_any(vm, op, ops[1], w), 64, w)
            b = _split_lanes(self._read_vec_any(vm, op, ops[2], w), 64, w)
            if m == "vpaddq":
                out = [(x + y) & _M64 for x, y in zip(a, b)]
            elif m == "vpsubq":
                out = [(x - y) & _M64 for x, y in zip(a, b)]
            elif m == "vpcmpeqq":
                out = [_M64 if x == y else 0 for x, y in zip(a, b)]
            else:
                out = [_M64 if _to_signed(x, 64) > _to_signed(y, 64) else 0 for x, y in zip(a, b)]
            self._write_vec_any(vm, op, ops[0], _join_lanes(out, 64), w)
            vm.reg_write(X.UC_X86_REG_RIP, next_pc)
            return True

        # --- Packed integer insert (`vpinsrb/w/d/q xmm, xmm, r/m, imm8`) ---
        if m in _PINSR_BITS and len(ops) == 4 and ops[3].type == 2:
            eb = _PINSR_BITS[m]
            _, w = self._vec_reg(op, ops[0])
            lanes = _split_lanes(self._read_vec_any(vm, op, ops[1], 128), eb, 128)
            val = self._read_gp_operand(vm, op, ops[2], eb)
            idx = int(ops[3].imm) & (len(lanes) - 1)
            lanes[idx] = val
            self._write_vec_any(vm, op, ops[0], _join_lanes(lanes, eb), 128)
            vm.reg_write(X.UC_X86_REG_RIP, next_pc)
            return True

        # --- Packed integer extract (`vpextrb/w/d/q r/m, xmm, imm8`) ---
        if m in _PEXTR_BITS and len(ops) == 3 and ops[2].type == 2:
            eb = _PEXTR_BITS[m]
            lanes = _split_lanes(self._read_vec_any(vm, op, ops[1], 128), eb, 128)
            idx = int(ops[2].imm) & (len(lanes) - 1)
            self._write_gp_operand(vm, op, ops[0], lanes[idx], eb)
            vm.reg_write(X.UC_X86_REG_RIP, next_pc)
            return True

        # --- Unaligned / streaming vector loads (`vlddqu`, `vmovntdqa`) ---
        if m in ("vlddqu", "vmovntdqa") and len(ops) == 2:
            _, w = self._vec_reg(op, ops[0])
            val = self._read_vec_any(vm, op, ops[1], w)
            self._write_vec_any(vm, op, ops[0], val, w)
            vm.reg_write(X.UC_X86_REG_RIP, next_pc)
            return True

        # --- MXCSR save/restore (`vstmxcsr m32`, `vldmxcsr m32`) ---
        if m == "vstmxcsr" and len(ops) == 1 and ops[0].type == 3:
            addr = self.mem_addr(vm, op, ops[0])
            vm.mem_write(addr, (self.mxcsr & _M32).to_bytes(4, "little"))
            vm.reg_write(X.UC_X86_REG_RIP, next_pc)
            return True

        if m == "vldmxcsr" and len(ops) == 1 and ops[0].type == 3:
            addr = self.mem_addr(vm, op, ops[0])
            self.mxcsr = int.from_bytes(vm.mem_read(addr, 4), "little") & _M32
            vm.reg_write(X.UC_X86_REG_RIP, next_pc)
            return True

        # --- F16C half-float conversions (`vcvtph2ps`, `vcvtps2ph`, 128-bit & 256-bit) ---
        if m == "vcvtph2ps" and len(ops) == 2:
            import struct
            _, w = self._vec_reg(op, ops[0])
            n_lanes = 8 if w == 256 else 4
            src_bytes = n_lanes * 2
            if ops[1].type == 3:
                raw = bytes(vm.mem_read(self.mem_addr(vm, op, ops[1]), src_bytes))
            else:
                sval = self._read_vec_any(vm, op, ops[1], 128)
                raw = sval.to_bytes(16, "little")[:src_bytes]
            out_u32 = []
            for h in struct.unpack(f"<{n_lanes}H", raw):
                exp = (h >> 10) & 0x1F
                mant = h & 0x3FF
                if exp == 0x1F and mant != 0:
                    # Preserve NaN sign + payload, quiet bit set (matches x86-64 F16C)
                    out_u32.append(((h & 0x8000) << 16) | 0x7FC00000 | (mant << 13))
                else:
                    fval = struct.unpack("<e", struct.pack("<H", h))[0]
                    out_u32.append(struct.unpack("<I", struct.pack("<f", fval))[0])
            self._write_vec_any(vm, op, ops[0], _join_lanes(out_u32, 32), w)
            vm.reg_write(X.UC_X86_REG_RIP, next_pc)
            return True

        if m == "vcvtps2ph" and len(ops) == 3:
            import math
            import struct
            _, w = self._vec_reg(op, ops[1])
            n_lanes = 8 if w == 256 else 4
            sval = self._read_vec_any(vm, op, ops[1], w)
            raw = sval.to_bytes(w // 8, "little")
            out_u16 = []
            for u in struct.unpack(f"<{n_lanes}I", raw):
                sign = (u >> 16) & 0x8000
                exp = (u >> 23) & 0xFF
                mant = u & 0x7FFFFF
                if exp == 0xFF and mant != 0:
                    out_u16.append(sign | 0x7E00 | ((mant >> 13) & 0x3FF))
                else:
                    fval = struct.unpack("<f", struct.pack("<I", u))[0]
                    if math.isinf(fval):
                        out_u16.append(sign | 0x7C00)
                    else:
                        try:
                            h_bits = struct.unpack("<H", struct.pack("<e", fval))[0]
                            out_u16.append(h_bits)
                        except OverflowError:
                            out_u16.append(sign | 0x7C00)
            packed = struct.pack(f"<{n_lanes}H", *out_u16)
            if ops[0].type == 3:
                vm.mem_write(self.mem_addr(vm, op, ops[0]), packed)
            else:
                self._write_vec_any(vm, op, ops[0], int.from_bytes(packed.ljust(16, b"\x00"), "little"), 128)
            vm.reg_write(X.UC_X86_REG_RIP, next_pc)
            return True

        return False


def _emulate_large_memset(guest) -> bool:
    """Handle `memset` up to 1 MiB for gen-17 guests (frozen universal_binary caps at 64 KiB)."""
    vm = guest.vm
    abi = guest.uni_img.abi
    if abi == "win64":
        a0, a1, a2 = vm.reg_read(X.UC_X86_REG_RCX), vm.reg_read(X.UC_X86_REG_RDX), vm.reg_read(X.UC_X86_REG_R8)
    else:
        a0, a1, a2 = vm.reg_read(X.UC_X86_REG_RDI), vm.reg_read(X.UC_X86_REG_RSI), vm.reg_read(X.UC_X86_REG_RDX)
    n = a2 & _M64
    if n <= 65536:
        return False
    rrt.require(n <= MAX_MEMSET_BYTES_17, "Oversize memset")
    guest._ensure_span(a0, n)
    vm.mem_write(a0, bytes([a1 & 0xFF]) * n)
    vm.reg_write(X.UC_X86_REG_RAX, a0)
    guest._record_call_event(guest.intrinsic_addrs_rev.get("memset", 0), "intrinsic", (a0, a1 & 0xFF, n))
    rsp = vm.reg_read(X.UC_X86_REG_RSP)
    ret_addr = int.from_bytes(vm.mem_read(rsp, 8), "little")
    vm.reg_write(X.UC_X86_REG_RSP, rsp + 8)
    vm.reg_write(X.UC_X86_REG_RIP, ret_addr)
    return True


def _ensure_arena_page_17(guest, page: int) -> None:
    page &= ~4095
    if page in guest.arena_pages:
        return
    rrt.require(len(guest.arena_pages) < MAX_ARENA_PAGES_17, "Arena page budget exceeded")
    guest.map(page, 4096, rrt.rt.RW)
    guest.arena_pages.add(page)


@contextmanager
def _lenient_decode_ctx(image, addr_target: int, code_sz: int):
    """Temporarily allow large (<=64 KiB) functions and inline switch jump-table data at
    `addr_target` without modifying frozen elf_image.py or general_synth.py."""
    elf = elf_image.ElfImage.cached(image)
    orig_decode = elf.decode_extent
    orig_gs_slots = getattr(rrt, "MAX_SLOTS", 24)
    try:
        from . import general_synth as _gs, gen13_synth as _g13, gen14_synth as _g14
    except ImportError:
        import general_synth as _gs, gen13_synth as _g13, gen14_synth as _g14
    orig_gs_max_slots = _gs.MAX_SLOTS
    orig_gs_max_stack = _gs.MAX_STACK_ARGS
    orig_g13_max_slots = getattr(_g13, "MAX_SLOTS", 64)
    orig_g14_max_slots = getattr(_g14, "MAX_SLOTS", 64)
    orig_g15_max_slots = getattr(g15, "MAX_SLOTS", orig_gs_max_slots)

    def _patched_decode(addr, frame_size, limit=rrt.MAX_ROOT_SIZE):
        if addr == addr_target:
            return _decode_lenient_ops(elf, addr_target, code_sz)
        return orig_decode(addr, frame_size, limit=limit)

    elf.decode_extent = _patched_decode
    _gs.MAX_SLOTS = max(orig_gs_max_slots, MAX_SLOTS_17)
    _gs.MAX_STACK_ARGS = max(orig_gs_max_stack, MAX_STACK_ARGS_17)
    _g13.MAX_SLOTS = max(orig_g13_max_slots, MAX_SLOTS_17)
    _g14.MAX_SLOTS = max(orig_g14_max_slots, MAX_SLOTS_17)
    if hasattr(g15, "MAX_SLOTS"):
        g15.MAX_SLOTS = max(orig_g15_max_slots, MAX_SLOTS_17)
    try:
        yield elf
    finally:
        elf.decode_extent = orig_decode
        _gs.MAX_SLOTS = orig_gs_max_slots
        _gs.MAX_STACK_ARGS = orig_gs_max_stack
        _g13.MAX_SLOTS = orig_g13_max_slots
        _g14.MAX_SLOTS = orig_g14_max_slots
        if hasattr(g15, "MAX_SLOTS"):
            g15.MAX_SLOTS = orig_g15_max_slots


def _run_entry_17(guest, entry, args=(), limit=8192, seed=0, stack_seed=None, invert_stack=False):
    """Gen-17 `_run_entry` supporting high step limits (up to 400,000 insns / 0.8s), up to 16
    stack args, and a deterministic caller-arg page at STACK_TOP (`0x40010000`) for SysV x86-64
    pass-by-value stack structs (`lea reg, [rbp + 0x10]`) without editing frozen general_synth.py."""
    import random
    import struct
    step_cap = int(guest.spec.get("step_limit") or 0)
    ext_stack = bool(guest.spec.get("extended_stack_args"))
    if step_cap <= 100000 and not ext_stack and len(args) <= 6 + rrt.gs.MAX_STACK_ARGS:
        return super(type(guest), guest)._run_entry(
            entry, args=args, limit=limit, seed=seed, stack_seed=stack_seed, invert_stack=invert_stack
        )
    eff_limit = max(int(limit), min(step_cap, MAX_STEPS_17)) if step_cap > 0 else int(limit)
    rt = rrt.rt
    rrt.require(len(args) <= 6 + MAX_STACK_ARGS_17 and 1 <= eff_limit <= MAX_STEPS_17, "Unsupported entry contract")
    vm = guest.vm
    guest.events.clear()
    guest.visited.clear()
    rng = random.Random(seed)
    s_rng = random.Random(seed if stack_seed is None else stack_seed)
    s_bytes = s_rng.randbytes(65536)
    if invert_stack:
        s_bytes = bytes(b ^ 0xFF for b in s_bytes)
    vm.mem_write(rt.STACK_BASE, s_bytes)
    if ext_stack:
        stack_top = rt.STACK_BASE + 65536
        if not getattr(guest, "_stack_top_mapped", False):
            try:
                guest.map(stack_top, 4096, rt.RW)
            except Exception:
                pass
            guest._stack_top_mapped = True
        # Deterministic, non-inverted caller stack-arg bytes above STACK_TOP (shared across retail/Rust & poison=31/799)
        vm.mem_write(stack_top, random.Random(seed ^ 0x57AC4).randbytes(4096))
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
    vm.emu_start(entry, rt.END_PC, count=eff_limit, timeout=800_000)
    if (
        vm.reg_read(X.UC_X86_REG_RIP) != rt.END_PC
        or vm.reg_read(X.UC_X86_REG_RSP) != sp + 8
        or saved != [vm.reg_read(r) for r in rt.SAVED]
    ):
        raise ValueError("Instruction bound or ABI exit mismatch")
    return vm.reg_read(X.UC_X86_REG_RAX)


class Gen17Guest(rrt.ReplayGuest):
    """Gen-17 deterministic guest with Gen17VexEmulator + 1 MiB memset + 1024 arena pages."""

    def __init__(self, image, spec, lib=None, *, replacements=None):
        code_sz = spec.get("code_size")
        if code_sz and spec.get("address"):
            with _lenient_decode_ctx(image, int(spec["address"]), int(code_sz)):
                super().__init__(image, spec, lib, replacements=replacements)
        else:
            super().__init__(image, spec, lib, replacements=replacements)
        self.vex = Gen17VexEmulator()
        self.intrinsic_addrs_rev = {v: k for k, v in self.intrinsic_addrs.items()}

    def ensure_arena_page(self, page):
        _ensure_arena_page_17(self, page)

    def _run_entry(self, entry, args=(), limit=8192, seed=0, stack_seed=None, invert_stack=False):
        return _run_entry_17(self, entry, args=args, limit=limit, seed=seed, stack_seed=stack_seed, invert_stack=invert_stack)

    def _on_intrinsic(self, guest, addr):
        kind = self.intrinsic_addrs.get(addr)
        if kind == "memset":
            rrt.require(self.vm.reg_read(X.UC_X86_REG_RSP) % 8 == 0, "Intrinsic stack alignment")
            vm = self.vm
            n = (vm.reg_read(X.UC_X86_REG_R8) if self.uni_img.abi == "win64" else vm.reg_read(X.UC_X86_REG_RDX)) & _M64
            if 65536 < n <= MAX_MEMSET_BYTES_17:
                a0 = vm.reg_read(X.UC_X86_REG_RCX if self.uni_img.abi == "win64" else X.UC_X86_REG_RDI)
                a1 = vm.reg_read(X.UC_X86_REG_RDX if self.uni_img.abi == "win64" else X.UC_X86_REG_RSI)
                self._ensure_span(a0, n)
                vm.mem_write(a0, bytes([a1 & 0xFF]) * n)
                vm.reg_write(X.UC_X86_REG_RAX, a0)
                rsp = vm.reg_read(X.UC_X86_REG_RSP)
                ret_addr = int.from_bytes(vm.mem_read(rsp, 8), "little")
                vm.reg_write(X.UC_X86_REG_RSP, rsp + 8)
                vm.reg_write(X.UC_X86_REG_RIP, ret_addr)
                return
        super()._on_intrinsic(guest, addr)


class Gen17DiscoveryGuest(g15.Guest15):
    """Discovery guest for gen-17 CEGAR (inherits Guest15 + Gen17VexEmulator + 1 MiB memset)."""

    def __init__(self, image, spec, lib=None, *, op_by_pc=None):
        code_sz = spec.get("code_size")
        if code_sz and spec.get("address"):
            with _lenient_decode_ctx(image, int(spec["address"]), int(code_sz)):
                super().__init__(image, spec, lib, op_by_pc=op_by_pc)
        else:
            super().__init__(image, spec, lib, op_by_pc=op_by_pc)
        self.vex = Gen17VexEmulator()

    def ensure_arena_page(self, page):
        _ensure_arena_page_17(self, page)

    def _run_entry(self, entry, args=(), limit=8192, seed=0, stack_seed=None, invert_stack=False):
        return _run_entry_17(self, entry, args=args, limit=limit, seed=seed, stack_seed=stack_seed, invert_stack=invert_stack)

    def _on_intrinsic(self, guest, addr):
        kind = self.intrinsic_addrs.get(addr)
        if kind == "memset":
            rrt.require(self.vm.reg_read(X.UC_X86_REG_RSP) % 8 == 0, "Intrinsic stack alignment")
            vm = self.vm
            n = vm.reg_read(X.UC_X86_REG_RDX) & _M64
            if 65536 < n <= MAX_MEMSET_BYTES_17:
                a0 = vm.reg_read(X.UC_X86_REG_RDI)
                a1 = vm.reg_read(X.UC_X86_REG_RSI)
                self._ensure_span(a0, n)
                vm.mem_write(a0, bytes([a1 & 0xFF]) * n)
                vm.reg_write(X.UC_X86_REG_RAX, a0)
                rsp = vm.reg_read(X.UC_X86_REG_RSP)
                ret_addr = int.from_bytes(vm.mem_read(rsp, 8), "little")
                vm.reg_write(X.UC_X86_REG_RSP, rsp + 8)
                vm.reg_write(X.UC_X86_REG_RIP, ret_addr)
                return
        super()._on_intrinsic(guest, addr)


def trim_trailing_jumptable_size(image, name: str, size: int | None = None) -> tuple[int, int] | None:
    """Detect inline relative switch jump-table data placed after `ret`/`jmp` at the end of a function.
    Returns `(full_symbol_size, clean_code_size)` if trailing data caused `Incomplete instruction decode`, else None."""
    img = ubin.load_binary(image)
    elf = getattr(img, "elf", img)
    if name.startswith("func_") and len(name) == 13:
        addr = int(name[5:], 16)
        full_sz = size or (elf.functions().get(addr, (0,))[0])
    else:
        sym = elf.resolve_symbol(name)
        if not sym:
            return None
        addr, full_sz = sym[0], (size or sym[1])
    if not full_sz or full_sz > rrt.MAX_ROOT_SIZE:
        return None
    blob = elf.read(addr, full_sz)
    if not blob:
        return None
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    insns = list(md.disasm(blob, addr))
    if not insns:
        return None
    decoded_end = insns[-1].address + insns[-1].size
    if decoded_end == addr + full_sz:
        return None  # Already decodes cleanly; no trailing table

    # Walk backwards to find the last real code terminator (`ret`, `jmp`, `ud2`, `int3`) before the invalid gap
    term_idx = None
    for idx in range(len(insns) - 1, -1, -1):
        mn = insns[idx].mnemonic.lower()
        if mn in ("ret", "retn", "jmp", "ud2", "int3"):
            term_idx = idx
            break
    if term_idx is None:
        return None
    clean_end = insns[term_idx].address + insns[term_idx].size
    code_sz = clean_end - addr
    if code_sz < 8 or code_sz >= full_sz:
        return None
    # Verify remaining bytes are plausible jump-table / alignment padding (not half a missing function)
    trailing = full_sz - code_sz
    if trailing > max(2048, full_sz // 2):
        return None
    return full_sz, code_sz


def _decode_lenient_ops(elf, addr: int, code_sz: int):
    if code_sz <= 0 or code_sz > MAX_ROOT_SIZE_17:
        raise ValueError(f"Function size {code_sz} outside Gen-17 limit {MAX_ROOT_SIZE_17}")
    code = elf.read(addr, code_sz)
    if code is None or len(code) != code_sz:
        raise ValueError(f"Unmapped code at {addr:#x}")
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    end_addr = addr + code_sz

    # Seed CFG worklist with function entry; if linear decode stops early at an embedded
    # mid-function switch/data table, follow intra-function branch targets to recover all
    # code blocks across `[addr, addr + code_sz)` without misclassifying branches as external.
    ops_by_pc: dict[int, object] = {}
    visited_starts: set[int] = set()
    worklist: list[int] = [addr]

    while worklist:
        start = worklist.pop()
        if start in visited_starts or not (addr <= start < end_addr):
            continue
        visited_starts.add(start)
        off = start - addr
        for op in decoder.disasm(code[off:], start):
            if op.address in ops_by_pc:
                break
            ops_by_pc[op.address] = op
            mn = op.mnemonic.lower()
            if mn.startswith("j") and op.operands and op.operands[0].type == 2:  # X86_OP_IMM
                tgt = int(op.operands[0].imm)
                if addr <= tgt < end_addr and tgt not in ops_by_pc and tgt not in visited_starts:
                    worklist.append(tgt)
            if mn in ("ret", "retn", "jmp", "ud2", "int3"):
                # Also allow linear fallthrough past a jump/ret if it's followed by another basic block
                nxt = op.address + op.size
                if nxt < end_addr and nxt not in ops_by_pc and nxt not in visited_starts:
                    # Only queue fallthrough if it isn't obviously trailing zero padding
                    if code[nxt - addr : nxt - addr + 4] not in (b"\x00\x00\x00\x00", b"\xcc\xcc\xcc\xcc"):
                        worklist.append(nxt)
                break

    ops = [ops_by_pc[pc] for pc in sorted(ops_by_pc)]
    while ops and ops[-1].mnemonic.lower() not in ("ret", "retn", "jmp", "ud2", "call"):
        ops.pop()
    if not ops:
        raise ValueError(f"Empty decode at {addr:#x}")
    extent = ops[-1].address + ops[-1].size - addr
    return extent, code[:extent], ops


def resolve_full_symbol_size(image, name: str, size: int | None = None) -> int | None:
    """Resolve full ELF symbol size up to MAX_ROOT_SIZE_17 (64 KiB)."""
    img = ubin.load_binary(image)
    elf = getattr(img, "elf", img)
    if name.startswith("func_") and len(name) == 13:
        addr = int(name[5:], 16)
        full_sz = size or (elf.functions().get(addr, (0,))[0])
    else:
        sym = elf.resolve_symbol(name)
        if not sym:
            return None
        full_sz = size or sym[1]
    if not full_sz or full_sz > MAX_ROOT_SIZE_17:
        return None
    return int(full_sz)


def plan_gen17_extended(image, name: str, full_sz: int, *, force_mock=()):
    """Plan a Gen-17 function supporting <=64 KiB size, mid-function inline jump tables,
    and up to 64 mocked callee slots without modifying frozen modules."""
    elf = elf_image.ElfImage.cached(image)
    addr_target, _, _ = elf.resolve_symbol(name)
    with _lenient_decode_ctx(image, addr_target, full_sz):
        return g15.plan(image, name, full_sz, force_mock=force_mock)


def plan_with_jumptable(image, name: str, full_sz: int, code_sz: int, *, force_mock=()):
    """Plan a function containing trailing inline switch jump-table data without editing frozen elf_image.py."""
    elf = elf_image.ElfImage.cached(image)
    addr_target, _, _ = elf.resolve_symbol(name)
    with _lenient_decode_ctx(image, addr_target, code_sz):
        return g15.plan(image, name, code_sz, force_mock=force_mock)


def inspect_gen17(image, spec):
    """Inspect root instructions for a generation-17 fixture (supporting trimmed trailing switch tables)."""
    img = ubin.load_binary(image)
    elf = getattr(img, "elf", img)
    if spec.get("code_size"):
        addr, _, canonical = elf.resolve_symbol(spec["function"])
        _, code, ops = _decode_lenient_ops(elf, addr, int(spec["code_size"]))
        return addr, canonical, code, ops
    return img.inspect(spec["function"], spec["size"], limit=rrt.MAX_ROOT_SIZE)


def plan(image, name, size=None, *, force_mock=()):
    if __package__:
        from . import cegar_harness
    else:
        import cegar_harness
    spec = cegar_harness.plan(image, name, size, force_mock=force_mock)
    spec["generation"] = 17
    return spec


def execute(image, spec, lib=None):
    """Execute or materialize a generation-17 CEGAR differential fixture."""
    rrt.require(spec.get("generation") == 17, "Expected generation-17 CEGAR fixture")
    _, _, _, root_ops = inspect_gen17(image, spec)
    dead_pcs = set(spec["contract"].get("dead_pcs", []))
    dead_edges = {tuple(e) for e in spec["contract"].get("dead_edges", [])}
    required = {o.address for o in root_ops if o.mnemonic not in ("nop", "endbr64") and o.address not in dead_pcs}
    edges = set(map(tuple, spec["contract"]["edges"])) - dead_edges
    cmov_wanted = {(pc, bit) for pc in spec["contract"]["cmovs"] for bit in (0, 1)}

    built = {k: v for k, v in spec.items() if k not in ("cases", "coverage")}
    ref = Gen17Guest(image, built, None)

    if "cases" in spec:
        cov = spec["coverage"]
        gs._setup_guest_from_spec(ref, spec)
        cases = spec["cases"]
        slots_meta = cov["indirect_slots"]
        mocks_meta = cov.get("mock_slots", [])
        rel_fields = cov.get("discovered_fields", [])
    else:
        if __package__:
            from . import cegar_harness
        else:
            import cegar_harness
        cases, slots, rel_fields = cegar_harness.discover_cegar(image, built, required, edges, cmov_wanted, root_ops)
        for p in sorted(cegar_harness.last_arena_pages):
            ref.ensure_arena_page(p)
        for p in sorted(cegar_harness.last_global_pages):
            ref.ensure_global_page(p)
        slots_meta = [dict(id=k, widths=sl["widths"]) for k, sl in enumerate(slots) if sl.get("kind", "indirect") == "indirect"]
        mocks_meta = [
            dict(id=k, name=sl["name"], address=sl["addr"], widths=sl["widths"], is_import=sl.get("is_import", False))
            for k, sl in enumerate(slots)
            if sl.get("kind") == "mock"
        ]
        for sl in slots_meta:
            ref.install_slot(sl["id"], sl["widths"])
        for mk in mocks_meta:
            ref.install_mock(mk["address"], mk["id"], mk["widths"], is_import=mk.get("is_import", False))

    rust = None
    if lib:
        rust = Gen17Guest(image, built, lib)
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
        rrt.require(out2 == out and ref.trace_log == trace, "Unmodeled entry state")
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
                    raise ValueError(rrt._format_counterexample(ref, built, case, label, a, b, f"case {i}"))
            gs._check_stack_snaps(snaps1, snaps2, rust.event_stack_snaps, f"Generated mismatch in calls, case {i}")

    exercised_tramps = {
        rrt.TRAMPOLINE_BASE + (2 * sl["id"] + p) * 0x1000
        for sl in slots_meta
        if any((rrt.TRAMPOLINE_BASE + (2 * sl["id"] + q) * 0x1000) in tramp_hits for q in (0, 1))
        for p in (0, 1)
    }
    visited_req = len(required & seen)
    total_req = len(required)
    covered_edges = len(taken) + len(cmov_seen)
    total_edges = len(edges) + len(cmov_wanted)

    rrt.require(
        len(cases) >= 8 and visited_req > 0 and exercised_tramps <= tramp_hits and effect,
        "Insufficient CEGAR harness cases",
    )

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
        mode="cegar_differential_gen17",
    )
    if visited_req < total_req or covered_edges < total_edges:
        coverage["partial"] = True
    built.update(cases=cases, coverage=coverage)
    if "cases" in spec:
        rrt.require(built == spec, "Coverage changed")
    return built


def stress(image, spec, lib, count=128):
    """Heavy differential fuzzing for generation-17 fixtures."""
    rrt.require("cases" in spec and "coverage" in spec, "Stress replay requires a materialized generation-17 fixture")
    ref = Gen17Guest(image, spec, None)
    rust = Gen17Guest(image, spec, lib)
    gs._setup_guest_from_spec(ref, spec)
    gs._setup_guest_from_spec(rust, spec)

    base_cases = spec["cases"]
    gp_types = [t for t in ref.sig["args"] if t not in rrt.FLOAT_BITS]
    fl_types = [t for t in ref.sig["args"] if t in rrt.FLOAT_BITS]
    rng = random.Random(0xCE6A717 ^ int(spec["address"]))
    tested = 0
    edge_ints = (0, 1, 2, 3, 4, 7, 8, 15, 16, 32, 64, 0xFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF)

    for i in range(count):
        src = base_cases[i % len(base_cases)]
        args = list(src["args"])
        for j, t in enumerate(gp_types):
            if t != "ptr" and rng.random() < 0.72:
                if rrt.is_arena_addr(args[j]):
                    continue
                pick = rng.random()
                if pick < 0.30:
                    args[j] = (args[j] + rng.choice((-2, -1, 0, 1, 2, 4))) & ((1 << rrt.INT_BITS[t]) - 1)
                elif pick < 0.55:
                    args[j] = rng.choice(edge_ints) & ((1 << rrt.INT_BITS[t]) - 1)
                else:
                    args[j] = rng.getrandbits(rrt.INT_BITS[t])
        floats = list(src["floats"])
        for j, t in enumerate(fl_types):
            if rng.random() < 0.72:
                floats[j] = gs._float_bits(t, i + 100, j + rng.randrange(16))
        writes = []
        for w in src["writes"]:
            addr, width, val = w[0], w[1], w[2]
            if width == 8 and (rrt.is_arena_addr(val) or rrt.TRAMPOLINE_BASE <= val < rrt.TRAMPOLINE_BASE + 0x200000):
                writes.append([addr, width, val])
            elif rng.random() < 0.45:
                if rng.random() < 0.4:
                    writes.append([addr, width, rng.choice(edge_ints) & ((1 << (8 * width)) - 1)])
                else:
                    writes.append([addr, width, rng.getrandbits(8 * width)])
            else:
                writes.append([addr, width, val])
        tramp_rets = {}
        for k, v in src["tramp_rets"].items():
            if isinstance(v, list):
                tramp_rets[k] = list(v)
            elif rrt.is_arena_addr(v):
                tramp_rets[k] = v
            elif rng.random() < 0.45:
                tramp_rets[k] = rng.choice((0, 1, 2, 0xFFFFFFFF, rng.getrandbits(32)))
            else:
                tramp_rets[k] = v
        case = dict(
            seed=170000 + i,
            zero_bg=(i % 3 == 0),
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
                raise ValueError(rrt._format_counterexample(ref, spec, case, label, a, b, f"differential fuzz {i}"))
        gs._check_stack_snaps(snaps1, snaps2, rust.event_stack_snaps, f"CEGAR stress mismatch in calls, fuzz {i}")
        tested += 1

    return dict(tested=tested, native_tested=0, requested=count)


def mixed_replay(image, spec, replacements):
    rrt.require("cases" in spec and "coverage" in spec, "Mixed replay requires a materialized generation-17 fixture")
    rrt.require(replacements, "No Rust replacements selected")
    for rname in replacements:
        rrt.require(rname in spec["routines"], f"Unknown routine in spec: {rname}")
    ref = Gen17Guest(image, spec, None)
    mix = Gen17Guest(image, spec, None, replacements=replacements)
    gs._setup_guest_from_spec(ref, spec)
    gs._setup_guest_from_spec(mix, spec)
    for i, case in enumerate(spec["cases"]):
        out, _ = ref.play(case, poison=31, observe=False)
        snaps1 = list(ref.event_stack_snaps)
        out2, _ = ref.play(case, poison=799, observe=False, invert_stack=True)
        snaps2 = list(ref.event_stack_snaps)
        rrt.require(out2 == out, "Unmodeled entry state")
        actual, _ = mix.play(case, poison=987, observe=False)
        for a, b, label in zip(out, actual, ("return", "calls", "memory")):
            if a != b:
                raise ValueError(rrt._format_counterexample(ref, spec, case, label, a, b, f"mixed replay case {i}"))
        gs._check_stack_snaps(snaps1, snaps2, mix.event_stack_snaps, f"Mixed replay mismatch in calls, case {i}")
    entries = {
        rname: dict(implementation="rust" if rname in replacements else "retail", count=mix.entry_counts.get(rname, 0))
        for rname in sorted(spec["routines"])
    }
    for rname in replacements:
        rrt.require(entries[rname]["count"] > 0, f"Replaced routine {rname} was never entered during mixed replay")
    return dict(
        function=spec["function"], kind="generated", generation=17, cases=len(spec["cases"]),
        replaced=sorted(replacements), entries=entries, calls=spec["coverage"]["calls"],
    )


def synthesize(image, name, size=None):
    if __package__:
        from . import cegar_harness
    else:
        import cegar_harness
    return cegar_harness.synthesize(image, name, size)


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
