"""Exact IEEE-754 VEX.128 instruction emulator for Unicorn 2.x guests.

Unicorn 2.1.4 ignores the VEX.vvvv operand on 3-operand VEX instructions and
rejects several 3-byte VEX opcodes. Intercepting VEX.128 instructions and
delegating FP math to an isolated SSE Unicorn CPU preserves exact hardware
IEEE-754 behavior, NaNs, MXCSR, and EFLAGS across arbitrary x86-64 binaries.
"""
import struct
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
from unicorn import x86_const as X

_GP_INFO = {
    "rax": (X.UC_X86_REG_RAX, 64), "eax": (X.UC_X86_REG_RAX, 32), "ax": (X.UC_X86_REG_RAX, 16), "al": (X.UC_X86_REG_RAX, 8),
    "rbx": (X.UC_X86_REG_RBX, 64), "ebx": (X.UC_X86_REG_RBX, 32), "bx": (X.UC_X86_REG_RBX, 16), "bl": (X.UC_X86_REG_RBX, 8),
    "rcx": (X.UC_X86_REG_RCX, 64), "ecx": (X.UC_X86_REG_RCX, 32), "cx": (X.UC_X86_REG_RCX, 16), "cl": (X.UC_X86_REG_RCX, 8),
    "rdx": (X.UC_X86_REG_RDX, 64), "edx": (X.UC_X86_REG_RDX, 32), "dx": (X.UC_X86_REG_RDX, 16), "dl": (X.UC_X86_REG_RDX, 8),
    "rsi": (X.UC_X86_REG_RSI, 64), "esi": (X.UC_X86_REG_RSI, 32), "si": (X.UC_X86_REG_RSI, 16), "sil": (X.UC_X86_REG_RSI, 8),
    "rdi": (X.UC_X86_REG_RDI, 64), "edi": (X.UC_X86_REG_RDI, 32), "di": (X.UC_X86_REG_RDI, 16), "dil": (X.UC_X86_REG_RDI, 8),
    "rbp": (X.UC_X86_REG_RBP, 64), "ebp": (X.UC_X86_REG_RBP, 32), "bp": (X.UC_X86_REG_RBP, 16), "bpl": (X.UC_X86_REG_RBP, 8),
    "rsp": (X.UC_X86_REG_RSP, 64), "esp": (X.UC_X86_REG_RSP, 32), "sp": (X.UC_X86_REG_RSP, 16), "spl": (X.UC_X86_REG_RSP, 8),
}
for _i in range(8, 16):
    _reg = getattr(X, f"UC_X86_REG_R{_i}")
    _GP_INFO[f"r{_i}"] = (_reg, 64)
    _GP_INFO[f"r{_i}d"] = (_reg, 32)
    _GP_INFO[f"r{_i}w"] = (_reg, 16)
    _GP_INFO[f"r{_i}b"] = (_reg, 8)

_BIN_FP = {
    "vadd": 0x58, "vmul": 0x59, "vsub": 0x5C, "vmin": 0x5D, "vdiv": 0x5E, "vmax": 0x5F,
}
_PREFIX = {"ps": b"", "ss": b"\xf3", "pd": b"\x66", "sd": b"\xf2"}

_CMP_PRED = {
    "eq": 0, "lt": 1, "le": 2, "unord": 3, "neq": 4, "nlt": 5, "nle": 6, "ord": 7,
    "eq_uq": 8, "nge": 9, "ngt": 10, "false": 11, "neq_oq": 12, "ge": 13, "gt": 14, "true": 15,
}

_EFLAGS_CMP_MASK = 0x8D5  # CF|PF|AF|ZF|SF|OF
_M256 = (1 << 256) - 1
_M128 = (1 << 128) - 1
_M64 = (1 << 64) - 1
_M32 = (1 << 32) - 1


def is_vex(op) -> bool:
    return bool(op.bytes) and op.bytes[0] in (0xC4, 0xC5)


def _lanes32(v):
    return [(v >> (32 * i)) & _M32 for i in range(4)]


def _pack32(parts):
    out = 0
    for i, v in enumerate(parts):
        out |= (v & _M32) << (32 * i)
    return out


def _lanes64(v):
    return [v & _M64, (v >> 64) & _M64]


def _pack64(lo, hi):
    return (lo & _M64) | ((hi & _M64) << 64)


class VexEmulator:
    """Stateless-per-step VEX.128 decoder/executor backed by an SSE helper CPU."""

    def __init__(self):
        self.cpu = Uc(UC_ARCH_X86, UC_MODE_64)
        self.cpu.mem_map(0x1000, 0x4000)
        self.cpu.reg_write(X.UC_X86_REG_MXCSR, 0x1F80)
        self._code = {}
        self._cursor = 0x1000

    def _run_sse(self, key, code, xmm0=0, xmm1=0, rax=0):
        slot = self._code.get(key)
        if slot is None:
            start = self._cursor
            end = start + len(code)
            if end > 0x5000:
                raise ValueError("VEX helper cache overflow")
            self.cpu.mem_write(start, code)
            slot = (start, end)
            self._code[key] = slot
            self._cursor = (end + 7) & ~7
        self.cpu.reg_write(X.UC_X86_REG_XMM0, xmm0 & _M128)
        self.cpu.reg_write(X.UC_X86_REG_XMM1, xmm1 & _M128)
        self.cpu.reg_write(X.UC_X86_REG_RAX, rax & _M64)
        self.cpu.emu_start(slot[0], slot[1])
        return (
            self.cpu.reg_read(X.UC_X86_REG_XMM0),
            self.cpu.reg_read(X.UC_X86_REG_RAX),
            self.cpu.reg_read(X.UC_X86_REG_EFLAGS),
        )

    @staticmethod
    def _vec_reg(op, operand):
        name = op.reg_name(operand.reg)
        if name.startswith("xmm"):
            return X.UC_X86_REG_YMM0 + int(name[3:]), 128
        if name.startswith("ymm"):
            return X.UC_X86_REG_YMM0 + int(name[3:]), 256
        raise ValueError(f"Unsupported vector register {name} in {op.mnemonic}")

    @staticmethod
    def _xmm_reg(op, operand):
        name = op.reg_name(operand.reg)
        if not name.startswith("xmm"):
            raise ValueError(f"Unsupported vector register {name} in {op.mnemonic}")
        return X.UC_X86_REG_XMM0 + int(name[3:])

    @staticmethod
    def _read_gp(vm, op, operand):
        name = op.reg_name(operand.reg)
        reg, width = _GP_INFO[name]
        return vm.reg_read(reg) & ((1 << width) - 1), width

    @staticmethod
    def _write_gp(vm, op, operand, value):
        name = op.reg_name(operand.reg)
        reg, width = _GP_INFO[name]
        if width >= 32:
            vm.reg_write(reg, value & ((1 << width) - 1))
        else:
            cur = vm.reg_read(reg)
            mask = (1 << width) - 1
            vm.reg_write(reg, (cur & ~mask) | (value & mask))

    @staticmethod
    def mem_addr(vm, op, operand):
        m = operand.mem
        if m.segment:
            raise ValueError(f"Segmented vector memory access in {op.mnemonic}")
        addr = m.disp
        if m.base:
            bname = op.reg_name(m.base)
            if bname == "rip":
                addr += op.address + op.size
            else:
                reg, width = _GP_INFO[bname]
                addr += vm.reg_read(reg) & ((1 << width) - 1)
        if m.index:
            iname = op.reg_name(m.index)
            reg, width = _GP_INFO[iname]
            addr += (vm.reg_read(reg) & ((1 << width) - 1)) * m.scale
        return addr & _M64

    def _read_val(self, vm, op, operand, aligned=False):
        if operand.type == 1:
            name = op.reg_name(operand.reg)
            if name.startswith("xmm"):
                return vm.reg_read(X.UC_X86_REG_XMM0 + int(name[3:]))
            if name.startswith("ymm"):
                return vm.reg_read(X.UC_X86_REG_YMM0 + int(name[3:]))
            if name in _GP_INFO:
                return self._read_gp(vm, op, operand)[0]
            raise ValueError(f"Unsupported register {name} in {op.mnemonic}")
        if operand.type == 2:
            return operand.imm
        addr = self.mem_addr(vm, op, operand)
        align = 32 if operand.size == 32 else 16
        if aligned and (addr & (align - 1)):
            raise ValueError(f"Unaligned vector access at {addr:#x} in {op.mnemonic}")
        return int.from_bytes(vm.mem_read(addr, operand.size), "little")

    def _step_ymm(self, vm, op):
        """Emulate 256-bit YMM VEX instructions (moves, zeroing, bitwise, lane FP)."""
        m = op.mnemonic
        ops = op.operands
        aligned = m in ("vmovaps", "vmovapd", "vmovdqa")

        # 256-bit memory stores and vextractf128/vextracti128 to memory
        if ops[0].type == 3:
            if m in ("vmovups", "vmovaps", "vmovupd", "vmovapd", "vmovdqu", "vmovdqa"):
                addr = self.mem_addr(vm, op, ops[0])
                if aligned and (addr & 31):
                    raise ValueError(f"Unaligned 256-bit vector store at {addr:#x} in {m}")
                val = self._read_val(vm, op, ops[1])
                vm.mem_write(addr, (val & _M256).to_bytes(32, "little")[: ops[0].size])
                vm.reg_write(X.UC_X86_REG_RIP, op.address + op.size)
                return
            if m in ("vextractf128", "vextracti128"):
                addr = self.mem_addr(vm, op, ops[0])
                src = self._read_val(vm, op, ops[1])
                half = (src >> 128) & _M128 if (ops[2].imm & 1) else (src & _M128)
                vm.mem_write(addr, half.to_bytes(16, "little"))
                vm.reg_write(X.UC_X86_REG_RIP, op.address + op.size)
                return
            raise ValueError(f"Unsupported YMM store {m}")

        # 256-bit vector test instructions setting ZF/CF (clearing OF/SF/PF/AF)
        if m in ("vtestps", "vtestpd", "vptest"):
            a = self._read_val(vm, op, ops[0]) & _M256
            b = self._read_val(vm, op, ops[1]) & _M256
            if m == "vtestps":
                sa = sum((((a >> (32 * i + 31)) & 1) << i) for i in range(8))
                sb = sum((((b >> (32 * i + 31)) & 1) << i) for i in range(8))
                zf = (sa & sb) == 0
                cf = ((~sa & 0xFF) & sb) == 0
            elif m == "vtestpd":
                sa = sum((((a >> (64 * i + 63)) & 1) << i) for i in range(4))
                sb = sum((((b >> (64 * i + 63)) & 1) << i) for i in range(4))
                zf = (sa & sb) == 0
                cf = ((~sa & 0xF) & sb) == 0
            else:
                zf = (a & b) == 0
                cf = ((~a & _M256) & b) == 0
            eflags = vm.reg_read(X.UC_X86_REG_EFLAGS) & ~_EFLAGS_CMP_MASK
            if cf: eflags |= 1 << 0
            if zf: eflags |= 1 << 6
            vm.reg_write(X.UC_X86_REG_EFLAGS, eflags)
            vm.reg_write(X.UC_X86_REG_RIP, op.address + op.size)
            return

        # GP destination masks on YMM
        dst_name = op.reg_name(ops[0].reg)
        if dst_name in _GP_INFO:
            if m == "vmovmskps":
                v = self._read_val(vm, op, ops[1])
                mask = sum((((v >> (32 * i + 31)) & 1) << i) for i in range(8))
                self._write_gp(vm, op, ops[0], mask)
            elif m == "vmovmskpd":
                v = self._read_val(vm, op, ops[1])
                mask = sum((((v >> (64 * i + 63)) & 1) << i) for i in range(4))
                self._write_gp(vm, op, ops[0], mask)
            elif m == "vpmovmskb":
                v = self._read_val(vm, op, ops[1])
                mask = sum((((v >> (8 * i + 7)) & 1) << i) for i in range(32))
                self._write_gp(vm, op, ops[0], mask)
            else:
                raise ValueError(f"Unsupported YMM GP instruction {m}")
            vm.reg_write(X.UC_X86_REG_RIP, op.address + op.size)
            return

        dst, width = self._vec_reg(op, ops[0])
        if width == 128 and m in ("vextractf128", "vextracti128"):
            src = self._read_val(vm, op, ops[1])
            half = (src >> 128) & _M128 if (ops[2].imm & 1) else (src & _M128)
            vm.reg_write(X.UC_X86_REG_YMM0 + (dst - X.UC_X86_REG_XMM0), half)
            vm.reg_write(X.UC_X86_REG_RIP, op.address + op.size)
            return
        if width != 256:
            raise ValueError(f"Unexpected mixed YMM/XMM instruction {m}")

        if m in ("vmovups", "vmovaps", "vmovupd", "vmovapd", "vmovdqu", "vmovdqa"):
            val = self._read_val(vm, op, ops[1], aligned=aligned)
        elif m in ("vxorps", "vxorpd", "vpxor"):
            val = self._read_val(vm, op, ops[1]) ^ self._read_val(vm, op, ops[2])
        elif m in ("vandps", "vandpd", "vpand"):
            val = self._read_val(vm, op, ops[1]) & self._read_val(vm, op, ops[2])
        elif m in ("vandnps", "vandnpd", "vpandn"):
            val = (~self._read_val(vm, op, ops[1]) & _M256) & self._read_val(vm, op, ops[2])
        elif m in ("vorps", "vorpd", "vpor"):
            val = self._read_val(vm, op, ops[1]) | self._read_val(vm, op, ops[2])
        elif m in ("vbroadcastss", "vpbroadcastd"):
            w = self._read_val(vm, op, ops[1]) & _M32
            lo = _pack32([w, w, w, w])
            val = lo | (lo << 128)
        elif m in ("vbroadcastsd", "vpbroadcastq"):
            w = self._read_val(vm, op, ops[1]) & _M64
            lo = _pack64(w, w)
            val = lo | (lo << 128)
        elif m == "vbroadcastf128" or m == "vbroadcasti128":
            lo = self._read_val(vm, op, ops[1]) & _M128
            val = lo | (lo << 128)
        elif m == "vpbroadcastb":
            b = self._read_val(vm, op, ops[1]) & 0xFF
            val = int.from_bytes(bytes([b]) * 32, "little")
        elif m == "vpbroadcastw":
            w = (self._read_val(vm, op, ops[1]) & 0xFFFF).to_bytes(2, "little")
            val = int.from_bytes(w * 16, "little")
        elif m in ("vinsertf128", "vinserti128"):
            a = self._read_val(vm, op, ops[1]) & _M256
            b = self._read_val(vm, op, ops[2]) & _M128
            val = ((a & _M128) | (b << 128)) if (ops[3].imm & 1) else ((a & (_M128 << 128)) | b)
        elif m in ("vperm2f128", "vperm2i128"):
            a = self._read_val(vm, op, ops[1]) & _M256
            b = self._read_val(vm, op, ops[2]) & _M256
            imm = ops[3].imm
            lanes = [a & _M128, (a >> 128) & _M128, b & _M128, (b >> 128) & _M128]
            lo = 0 if (imm & 8) else lanes[imm & 3]
            hi = 0 if (imm & 0x80) else lanes[(imm >> 4) & 3]
            val = lo | (hi << 128)
        elif m in ("vpermpd", "vpermq"):
            a = self._read_val(vm, op, ops[1]) & _M256
            imm = ops[2].imm
            lanes = [(a >> (64 * i)) & _M64 for i in range(4)]
            lo = _pack64(lanes[imm & 3], lanes[(imm >> 2) & 3])
            hi = _pack64(lanes[(imm >> 4) & 3], lanes[(imm >> 6) & 3])
            val = lo | (hi << 128)
        elif m in ("vpermps", "vpermd"):
            idx = self._read_val(vm, op, ops[1]) & _M256
            src = self._read_val(vm, op, ops[2]) & _M256
            sl = [(src >> (32 * i)) & _M32 for i in range(8)]
            il = [(idx >> (32 * i)) & 7 for i in range(8)]
            val = sum((sl[il[i]] << (32 * i)) for i in range(8))
        elif m == "vpermilps":
            a = self._read_val(vm, op, ops[1]) & _M256
            la, ha = _lanes32(a), _lanes32(a >> 128)
            if ops[2].type == 2:
                imm = ops[2].imm
                lo = _pack32([la[(imm >> (2 * i)) & 3] for i in range(4)])
                hi = _pack32([ha[(imm >> (2 * i)) & 3] for i in range(4)])
            else:
                sel = self._read_val(vm, op, ops[2]) & _M256
                ls, hs = _lanes32(sel), _lanes32(sel >> 128)
                lo = _pack32([la[ls[i] & 3] for i in range(4)])
                hi = _pack32([ha[hs[i] & 3] for i in range(4)])
            val = lo | (hi << 128)
        elif m == "vpermilpd":
            a = self._read_val(vm, op, ops[1]) & _M256
            la, ha = _lanes64(a), _lanes64(a >> 128)
            if ops[2].type == 2:
                imm = ops[2].imm
                lo = _pack64(la[imm & 1], la[(imm >> 1) & 1])
                hi = _pack64(ha[(imm >> 2) & 1], ha[(imm >> 3) & 1])
            else:
                sel = self._read_val(vm, op, ops[2]) & _M256
                ls, hs = _lanes64(sel), _lanes64(sel >> 128)
                lo = _pack64(la[(ls[0] >> 1) & 1], la[(ls[1] >> 1) & 1])
                hi = _pack64(ha[(hs[0] >> 1) & 1], ha[(hs[1] >> 1) & 1])
            val = lo | (hi << 128)
        elif len(m) >= 5 and m[:-2] in _BIN_FP and m[-2:] in ("ps", "pd"):
            a = self._read_val(vm, op, ops[1])
            b = self._read_val(vm, op, ops[2])
            code = _PREFIX[m[-2:]] + bytes([0x0F, _BIN_FP[m[:-2]], 0xC1])
            lo, _, _ = self._run_sse(m, code, a & _M128, b & _M128)
            hi, _, _ = self._run_sse(m, code, (a >> 128) & _M128, (b >> 128) & _M128)
            val = (lo & _M128) | ((hi & _M128) << 128)
        elif m in ("vsqrtps", "vsqrtpd", "vrcpps", "vrsqrtps"):
            suffix = m[-2:]
            opc = {"vsqrt": 0x51, "vrsqrt": 0x52, "vrcp": 0x53}[m[:-2]]
            code = _PREFIX[suffix] + bytes([0x0F, opc, 0xC1])
            b = self._read_val(vm, op, ops[1])
            lo, _, _ = self._run_sse(m, code, 0, b & _M128)
            hi, _, _ = self._run_sse(m, code, 0, (b >> 128) & _M128)
            val = (lo & _M128) | ((hi & _M128) << 128)
        elif m == "vblendps":
            a = self._read_val(vm, op, ops[1])
            b = self._read_val(vm, op, ops[2])
            imm = ops[3].imm
            lo = _pack32([_lanes32(b)[i] if (imm >> i) & 1 else _lanes32(a)[i] for i in range(4)])
            hi = _pack32([_lanes32(b >> 128)[i] if (imm >> (i + 4)) & 1 else _lanes32(a >> 128)[i] for i in range(4)])
            val = lo | (hi << 128)
        elif m == "vblendvps":
            a = self._read_val(vm, op, ops[1])
            b = self._read_val(vm, op, ops[2])
            c = self._read_val(vm, op, ops[3])
            lo = _pack32([_lanes32(b)[i] if (_lanes32(c)[i] >> 31) & 1 else _lanes32(a)[i] for i in range(4)])
            hi = _pack32([_lanes32(b >> 128)[i] if (_lanes32(c >> 128)[i] >> 31) & 1 else _lanes32(a >> 128)[i] for i in range(4)])
            val = lo | (hi << 128)
        else:
            raise ValueError(f"Unsupported YMM instruction {m}")

        vm.reg_write(dst, val & _M256)
        vm.reg_write(X.UC_X86_REG_RIP, op.address + op.size)

    def step(self, vm, op):
        """Emulate one VEX.128 or VEX.256 instruction and advance RIP."""
        m = op.mnemonic
        if "zmm" in op.op_str:
            raise ValueError(f"AVX-512 vector instruction {m}")
        if m == "vzeroupper":
            for i in range(16):
                vm.reg_write(X.UC_X86_REG_YMM0 + i, vm.reg_read(X.UC_X86_REG_XMM0 + i) & _M128)
            vm.reg_write(X.UC_X86_REG_RIP, op.address + op.size)
            return
        if m == "vzeroall":
            for i in range(16):
                vm.reg_write(X.UC_X86_REG_YMM0 + i, 0)
            vm.reg_write(X.UC_X86_REG_RIP, op.address + op.size)
            return
        if "ymm" in op.op_str:
            self._step_ymm(vm, op)
            return

        ops = op.operands
        if not ops:
            raise ValueError(f"Unsupported VEX instruction {m}")
        aligned = m in ("vmovaps", "vmovapd", "vmovdqa")

        # Memory stores: vmov* [mem], xmm
        if ops[0].type == 3:
            if m in ("vmovss", "vmovsd", "vmovups", "vmovaps", "vmovupd", "vmovapd",
                     "vmovdqu", "vmovdqa", "vmovq", "vmovd", "vmovlps", "vmovlpd"):
                addr = self.mem_addr(vm, op, ops[0])
                if aligned and (addr & 15):
                    raise ValueError(f"Unaligned vector store at {addr:#x} in {m}")
                val = self._read_val(vm, op, ops[1])
                vm.mem_write(addr, (val & _M128).to_bytes(16, "little")[: ops[0].size])
                vm.reg_write(X.UC_X86_REG_RIP, op.address + op.size)
                return
            if m in ("vmovhps", "vmovhpd"):
                addr = self.mem_addr(vm, op, ops[0])
                val = (self._read_val(vm, op, ops[1]) >> 64) & _M64
                vm.mem_write(addr, val.to_bytes(8, "little"))
                vm.reg_write(X.UC_X86_REG_RIP, op.address + op.size)
                return
            if m == "vextractps":
                addr = self.mem_addr(vm, op, ops[0])
                lane = _lanes32(self._read_val(vm, op, ops[1]))[ops[2].imm & 3]
                vm.mem_write(addr, lane.to_bytes(4, "little"))
                vm.reg_write(X.UC_X86_REG_RIP, op.address + op.size)
                return
            raise ValueError(f"Unsupported VEX store {m}")

        # Comparisons setting EFLAGS: vucomis*, vcomis*, vtestps/pd, vptest
        if m in ("vtestps", "vtestpd", "vptest"):
            a = self._read_val(vm, op, ops[0]) & _M128
            b = self._read_val(vm, op, ops[1]) & _M128
            if m == "vtestps":
                sa = sum((((a >> (32 * i + 31)) & 1) << i) for i in range(4))
                sb = sum((((b >> (32 * i + 31)) & 1) << i) for i in range(4))
                zf = (sa & sb) == 0
                cf = ((~sa & 0xF) & sb) == 0
            elif m == "vtestpd":
                sa = ((a >> 63) & 1) | (((a >> 127) & 1) << 1)
                sb = ((b >> 63) & 1) | (((b >> 127) & 1) << 1)
                zf = (sa & sb) == 0
                cf = ((~sa & 0x3) & sb) == 0
            else:
                zf = (a & b) == 0
                cf = ((~a & _M128) & b) == 0
            eflags = vm.reg_read(X.UC_X86_REG_EFLAGS) & ~_EFLAGS_CMP_MASK
            if cf: eflags |= 1 << 0
            if zf: eflags |= 1 << 6
            vm.reg_write(X.UC_X86_REG_EFLAGS, eflags)
            vm.reg_write(X.UC_X86_REG_RIP, op.address + op.size)
            return
        if m in ("vucomiss", "vucomisd", "vcomiss", "vcomisd"):
            a = self._read_val(vm, op, ops[0])
            b = self._read_val(vm, op, ops[1])
            code = {
                "vucomiss": b"\x0f\x2e\xc1",
                "vucomisd": b"\x66\x0f\x2e\xc1",
                "vcomiss": b"\x0f\x2f\xc1",
                "vcomisd": b"\x66\x0f\x2f\xc1",
            }[m]
            _, _, flags = self._run_sse(m, code, a, b)
            cur = vm.reg_read(X.UC_X86_REG_EFLAGS)
            vm.reg_write(X.UC_X86_REG_EFLAGS, (cur & ~_EFLAGS_CMP_MASK) | (flags & _EFLAGS_CMP_MASK))
            vm.reg_write(X.UC_X86_REG_RIP, op.address + op.size)
            return

        # GP destination instructions (BMI1/BMI2 VEX GP ops, masks, FP->int conversions, extracts, vmovd/q)
        dst_name = op.reg_name(ops[0].reg)
        if dst_name in _GP_INFO:
            _, width = _GP_INFO[dst_name]
            mask_w = (1 << width) - 1
            if m in ("andn", "bextr", "blsi", "blsmsk", "blsr", "bzhi", "mulx", "pdep", "pext", "rorx", "sarx", "shlx", "shrx"):
                eflags = vm.reg_read(X.UC_X86_REG_EFLAGS)
                set_flags = None
                if m == "andn":
                    a = self._read_val(vm, op, ops[1]) & mask_w
                    b = self._read_val(vm, op, ops[2]) & mask_w
                    val = (~a & b) & mask_w
                    set_flags = (val == 0, bool(val >> (width - 1)), False, False)
                elif m == "bextr":
                    a = self._read_val(vm, op, ops[1]) & mask_w
                    ctrl = self._read_val(vm, op, ops[2]) & mask_w
                    start, length = ctrl & 0xFF, (ctrl >> 8) & 0xFF
                    val = 0 if (start >= width or length == 0) else ((a >> start) & ((1 << min(length, width - start)) - 1))
                    set_flags = (val == 0, False, False, False)
                elif m == "blsi":
                    a = self._read_val(vm, op, ops[1]) & mask_w
                    val = (a & (-a)) & mask_w
                    set_flags = (val == 0, bool(val >> (width - 1)), a != 0, False)
                elif m == "blsmsk":
                    a = self._read_val(vm, op, ops[1]) & mask_w
                    val = (a ^ (a - 1)) & mask_w
                    set_flags = (False, bool(val >> (width - 1)), a == 0, False)
                elif m == "blsr":
                    a = self._read_val(vm, op, ops[1]) & mask_w
                    val = (a & (a - 1)) & mask_w
                    set_flags = (val == 0, bool(val >> (width - 1)), a == 0, False)
                elif m == "bzhi":
                    a = self._read_val(vm, op, ops[1]) & mask_w
                    idx = self._read_val(vm, op, ops[2]) & 0xFF
                    val = a if idx >= width else (a & ((1 << idx) - 1))
                    set_flags = (val == 0, bool(val >> (width - 1)), idx >= width, False)
                elif m == "rorx":
                    a = self._read_val(vm, op, ops[1]) & mask_w
                    cnt = (self._read_val(vm, op, ops[2]) & (width - 1))
                    val = ((a >> cnt) | (a << ((width - cnt) & (width - 1)))) & mask_w if cnt else a
                elif m == "shlx":
                    a = self._read_val(vm, op, ops[1]) & mask_w
                    cnt = self._read_val(vm, op, ops[2]) & (width - 1)
                    val = (a << cnt) & mask_w
                elif m == "shrx":
                    a = self._read_val(vm, op, ops[1]) & mask_w
                    cnt = self._read_val(vm, op, ops[2]) & (width - 1)
                    val = (a >> cnt) & mask_w
                elif m == "sarx":
                    a = self._read_val(vm, op, ops[1]) & mask_w
                    cnt = self._read_val(vm, op, ops[2]) & (width - 1)
                    sa = a - (1 << width) if (a >> (width - 1)) else a
                    val = (sa >> cnt) & mask_w
                elif m == "mulx":
                    # mulx hi, lo, src (implicit RDX/EDX)
                    rdx_v = vm.reg_read(X.UC_X86_REG_RDX) & mask_w
                    src_v = self._read_val(vm, op, ops[2]) & mask_w
                    prod = rdx_v * src_v
                    self._write_gp(vm, op, ops[1], prod & mask_w)
                    val = (prod >> width) & mask_w
                elif m == "pext":
                    a = self._read_val(vm, op, ops[1]) & mask_w
                    b = self._read_val(vm, op, ops[2]) & mask_w
                    val, k = 0, 0
                    for bit in range(width):
                        if (b >> bit) & 1:
                            if (a >> bit) & 1:
                                val |= 1 << k
                            k += 1
                elif m == "pdep":
                    a = self._read_val(vm, op, ops[1]) & mask_w
                    b = self._read_val(vm, op, ops[2]) & mask_w
                    val, k = 0, 0
                    for bit in range(width):
                        if (b >> bit) & 1:
                            if (a >> k) & 1:
                                val |= 1 << bit
                            k += 1
                self._write_gp(vm, op, ops[0], val)
                if set_flags is not None:
                    zf, sf, cf, of = set_flags
                    eflags &= ~0x8C1  # clear CF(0), ZF(6), SF(7), OF(11)
                    if cf: eflags |= 1 << 0
                    if zf: eflags |= 1 << 6
                    if sf: eflags |= 1 << 7
                    if of: eflags |= 1 << 11
                    vm.reg_write(X.UC_X86_REG_EFLAGS, eflags)
                vm.reg_write(X.UC_X86_REG_RIP, op.address + op.size)
                return
            if m in ("vmovd", "vmovq"):
                val = self._read_val(vm, op, ops[1])
                self._write_gp(vm, op, ops[0], val)
            elif m == "vmovmskps":
                ls = _lanes32(self._read_val(vm, op, ops[1]))
                mask = sum(((ls[i] >> 31) & 1) << i for i in range(4))
                self._write_gp(vm, op, ops[0], mask)
            elif m == "vmovmskpd":
                ls = _lanes64(self._read_val(vm, op, ops[1]))
                mask = ((ls[0] >> 63) & 1) | (((ls[1] >> 63) & 1) << 1)
                self._write_gp(vm, op, ops[0], mask)
            elif m == "vpmovmskb":
                v = self._read_val(vm, op, ops[1])
                mask = sum((((v >> (8 * i + 7)) & 1) << i) for i in range(16))
                self._write_gp(vm, op, ops[0], mask)
            elif m in ("vcvttss2si", "vcvttsd2si", "vcvtss2si", "vcvtsd2si"):
                _, width = _GP_INFO[dst_name]
                rex = b"\x48" if width == 64 else b""
                pre = b"\xf3" if "ss" in m else b"\xf2"
                opc = 0x2C if m.startswith("vcvtt") else 0x2D
                code = pre + rex + bytes([0x0F, opc, 0xC1])  # cvt* rax/eax, xmm1
                _, rax, _ = self._run_sse((m, width), code, 0, self._read_val(vm, op, ops[1]))
                self._write_gp(vm, op, ops[0], rax)
            elif m in ("vextractps", "vpextrd"):
                lane = _lanes32(self._read_val(vm, op, ops[1]))[ops[2].imm & 3]
                self._write_gp(vm, op, ops[0], lane)
            elif m == "vpextrq":
                lane = _lanes64(self._read_val(vm, op, ops[1]))[ops[2].imm & 1]
                self._write_gp(vm, op, ops[0], lane)
            else:
                raise ValueError(f"Unsupported VEX GP instruction {m}")
            vm.reg_write(X.UC_X86_REG_RIP, op.address + op.size)
            return

        # XMM destination instructions
        dst = self._xmm_reg(op, ops[0])

        # Moves & broadcasts
        if m in ("vmovups", "vmovaps", "vmovupd", "vmovapd", "vmovdqu", "vmovdqa"):
            val = self._read_val(vm, op, ops[1], aligned=aligned)
        elif m in ("vmovss", "vmovsd"):
            if len(ops) == 2:
                val = self._read_val(vm, op, ops[1])
                if ops[1].type == 3:
                    val &= _M32 if m == "vmovss" else _M64
            else:
                a = self._read_val(vm, op, ops[1])
                b = self._read_val(vm, op, ops[2])
                mask = _M32 if m == "vmovss" else _M64
                val = (a & ~mask) | (b & mask)
        elif m in ("vmovd", "vmovq"):
            mask = _M32 if m == "vmovd" else _M64
            val = self._read_val(vm, op, ops[1]) & mask
        elif m == "vbroadcastss" or m == "vpbroadcastd":
            w = self._read_val(vm, op, ops[1]) & _M32
            val = _pack32([w, w, w, w])
        elif m == "vpbroadcastq":
            w = self._read_val(vm, op, ops[1]) & _M64
            val = _pack64(w, w)
        elif m == "vpbroadcastb":
            b = self._read_val(vm, op, ops[1]) & 0xFF
            val = int.from_bytes(bytes([b]) * 16, "little")
        elif m == "vpbroadcastw":
            w = (self._read_val(vm, op, ops[1]) & 0xFFFF).to_bytes(2, "little")
            val = int.from_bytes(w * 8, "little")
        elif m == "vmovddup":
            lo = self._read_val(vm, op, ops[1]) & _M64
            val = _pack64(lo, lo)
        elif m == "vmovsldup":
            ls = _lanes32(self._read_val(vm, op, ops[1]))
            val = _pack32([ls[0], ls[0], ls[2], ls[2]])
        elif m == "vmovshdup":
            ls = _lanes32(self._read_val(vm, op, ops[1]))
            val = _pack32([ls[1], ls[1], ls[3], ls[3]])
        elif m == "vmovhlps":
            a = _lanes64(self._read_val(vm, op, ops[1]))
            b = _lanes64(self._read_val(vm, op, ops[2]))
            val = _pack64(b[1], a[1])
        elif m == "vmovlhps":
            a = _lanes64(self._read_val(vm, op, ops[1]))
            b = _lanes64(self._read_val(vm, op, ops[2]))
            val = _pack64(a[0], b[0])
        elif m in ("vmovlps", "vmovlpd"):
            a = _lanes64(self._read_val(vm, op, ops[1]))
            b = self._read_val(vm, op, ops[2]) & _M64
            val = _pack64(b, a[1])
        elif m in ("vmovhps", "vmovhpd"):
            a = _lanes64(self._read_val(vm, op, ops[1]))
            b = self._read_val(vm, op, ops[2]) & _M64
            val = _pack64(a[0], b)
        # Bitwise
        elif m in ("vxorps", "vxorpd", "vpxor"):
            val = self._read_val(vm, op, ops[1]) ^ self._read_val(vm, op, ops[2])
        elif m in ("vandps", "vandpd", "vpand"):
            val = self._read_val(vm, op, ops[1]) & self._read_val(vm, op, ops[2])
        elif m in ("vandnps", "vandnpd", "vpandn"):
            val = (~self._read_val(vm, op, ops[1]) & _M128) & self._read_val(vm, op, ops[2])
        elif m in ("vorps", "vorpd", "vpor"):
            val = self._read_val(vm, op, ops[1]) | self._read_val(vm, op, ops[2])
        # Binary FP arithmetic
        elif len(m) >= 5 and m[:-2] in _BIN_FP and m[-2:] in _PREFIX:
            a = self._read_val(vm, op, ops[1])
            b = self._read_val(vm, op, ops[2])
            code = _PREFIX[m[-2:]] + bytes([0x0F, _BIN_FP[m[:-2]], 0xC1])
            val, _, _ = self._run_sse(m, code, a, b)
        # Sqrt / rcp / rsqrt
        elif m in ("vsqrtss", "vsqrtsd", "vsqrtps", "vsqrtpd", "vrcpss", "vrcpps", "vrsqrtss", "vrsqrtps"):
            suffix = m[-2:]
            opc = {"vsqrt": 0x51, "vrsqrt": 0x52, "vrcp": 0x53}[m[:-2]]
            code = _PREFIX[suffix] + bytes([0x0F, opc, 0xC1])
            if len(ops) == 3:
                a = self._read_val(vm, op, ops[1])
                b = self._read_val(vm, op, ops[2])
            else:
                a = 0
                b = self._read_val(vm, op, ops[1])
            val, _, _ = self._run_sse(m, code, a, b)
        # Horizontal FP add/sub & dot product
        elif m in ("vhaddps", "vhsubps", "vhaddpd", "vhsubpd"):
            a = self._read_val(vm, op, ops[1])
            b = self._read_val(vm, op, ops[2])
            code = {
                "vhaddps": b"\xf2\x0f\x7c\xc1",
                "vhsubps": b"\xf2\x0f\x7d\xc1",
                "vhaddpd": b"\x66\x0f\x7c\xc1",
                "vhsubpd": b"\x66\x0f\x7d\xc1",
            }[m]
            val, _, _ = self._run_sse(m, code, a, b)
        elif m in ("vdpps", "vdppd"):
            a = self._read_val(vm, op, ops[1])
            b = self._read_val(vm, op, ops[2])
            imm = ops[3].imm & 0xFF
            opc = 0x40 if m == "vdpps" else 0x41
            code = bytes([0x66, 0x0F, 0x3A, opc, 0xC1, imm])
            val, _, _ = self._run_sse((m, imm), code, a, b)
        # Conversions
        elif m in ("vcvtsi2ss", "vcvtsi2sd"):
            a = self._read_val(vm, op, ops[1])
            b = self._read_val(vm, op, ops[2])
            is64 = ops[2].size == 8
            pre = b"\xf3" if m == "vcvtsi2ss" else b"\xf2"
            rex = b"\x48" if is64 else b""
            code = pre + rex + bytes([0x0F, 0x2A, 0xC0])  # cvtsi2s* xmm0, rax/eax
            val, _, _ = self._run_sse((m, is64), code, a, 0, b)
        elif m in ("vcvtss2sd", "vcvtsd2ss"):
            a = self._read_val(vm, op, ops[1])
            b = self._read_val(vm, op, ops[2])
            pre = b"\xf3" if m == "vcvtss2sd" else b"\xf2"
            code = pre + bytes([0x0F, 0x5A, 0xC1])
            val, _, _ = self._run_sse(m, code, a, b)
        elif m in ("vcvtdq2ps", "vcvtps2dq", "vcvttps2dq", "vcvtdq2pd", "vcvtpd2dq", "vcvttpd2dq", "vcvtps2pd", "vcvtpd2ps"):
            b = self._read_val(vm, op, ops[1])
            code = {
                "vcvtdq2ps": b"\x0f\x5b\xc1",
                "vcvtps2dq": b"\x66\x0f\x5b\xc1",
                "vcvttps2dq": b"\xf3\x0f\x5b\xc1",
                "vcvtdq2pd": b"\xf3\x0f\xe6\xc1",
                "vcvtpd2dq": b"\xf2\x0f\xe6\xc1",
                "vcvttpd2dq": b"\x66\x0f\xe6\xc1",
                "vcvtps2pd": b"\x0f\x5a\xc1",
                "vcvtpd2ps": b"\x66\x0f\x5a\xc1",
            }[m]
            val, _, _ = self._run_sse(m, code, 0, b)
        # Round
        elif m in ("vroundps", "vroundpd", "vroundss", "vroundsd"):
            opc = {"vroundps": 0x08, "vroundpd": 0x09, "vroundss": 0x0A, "vroundsd": 0x0B}[m]
            if len(ops) == 4:
                a = self._read_val(vm, op, ops[1])
                b = self._read_val(vm, op, ops[2])
                imm = ops[3].imm & 0xFF
            else:
                a = 0
                b = self._read_val(vm, op, ops[1])
                imm = ops[2].imm & 0xFF
            code = bytes([0x66, 0x0F, 0x3A, opc, 0xC1, imm])
            val, _, _ = self._run_sse((m, imm), code, a, b)
        # FP comparisons producing masks (vcmp*ps/ss/pd/sd)
        elif m.startswith("vcmp") and m[-2:] in _PREFIX:
            suffix = m[-2:]
            pred_name = m[4:-2]
            if pred_name == "":
                a = self._read_val(vm, op, ops[1])
                b = self._read_val(vm, op, ops[2])
                imm = ops[3].imm & 0x1F
            elif pred_name in _CMP_PRED:
                a = self._read_val(vm, op, ops[1])
                b = self._read_val(vm, op, ops[2])
                imm = _CMP_PRED[pred_name]
            else:
                raise ValueError(f"Unsupported VEX compare {m}")
            if imm < 8:
                code = _PREFIX[suffix] + bytes([0x0F, 0xC2, 0xC1, imm])
                val, _, _ = self._run_sse((suffix, imm), code, a, b)
            else:
                # Extended AVX predicates (8..15) via SSE complement/swapped pairs.
                val = self._vcmp_ext(suffix, imm, a, b)
        # Shuffles, unpacks, permutes, blends, insert
        elif m == "vshufps":
            a = _lanes32(self._read_val(vm, op, ops[1]))
            b = _lanes32(self._read_val(vm, op, ops[2]))
            imm = ops[3].imm
            val = _pack32([a[imm & 3], a[(imm >> 2) & 3], b[(imm >> 4) & 3], b[(imm >> 6) & 3]])
        elif m == "vshufpd":
            a = _lanes64(self._read_val(vm, op, ops[1]))
            b = _lanes64(self._read_val(vm, op, ops[2]))
            imm = ops[3].imm
            val = _pack64(a[imm & 1], b[(imm >> 1) & 1])
        elif m == "vunpcklps":
            a = _lanes32(self._read_val(vm, op, ops[1]))
            b = _lanes32(self._read_val(vm, op, ops[2]))
            val = _pack32([a[0], b[0], a[1], b[1]])
        elif m == "vunpckhps":
            a = _lanes32(self._read_val(vm, op, ops[1]))
            b = _lanes32(self._read_val(vm, op, ops[2]))
            val = _pack32([a[2], b[2], a[3], b[3]])
        elif m == "vunpcklpd":
            a = _lanes64(self._read_val(vm, op, ops[1]))
            b = _lanes64(self._read_val(vm, op, ops[2]))
            val = _pack64(a[0], b[0])
        elif m == "vunpckhpd":
            a = _lanes64(self._read_val(vm, op, ops[1]))
            b = _lanes64(self._read_val(vm, op, ops[2]))
            val = _pack64(a[1], b[1])
        elif m == "vpermilps":
            a = _lanes32(self._read_val(vm, op, ops[1]))
            if ops[2].type == 2:
                imm = ops[2].imm
                val = _pack32([a[(imm >> (2 * i)) & 3] for i in range(4)])
            else:
                sel = _lanes32(self._read_val(vm, op, ops[2]))
                val = _pack32([a[sel[i] & 3] for i in range(4)])
        elif m == "vpermilpd":
            a = _lanes64(self._read_val(vm, op, ops[1]))
            if ops[2].type == 2:
                imm = ops[2].imm
                val = _pack64(a[imm & 1], a[(imm >> 1) & 1])
            else:
                sel = _lanes64(self._read_val(vm, op, ops[2]))
                val = _pack64(a[(sel[0] >> 1) & 1], a[(sel[1] >> 1) & 1])
        elif m == "vblendps":
            a = _lanes32(self._read_val(vm, op, ops[1]))
            b = _lanes32(self._read_val(vm, op, ops[2]))
            imm = ops[3].imm
            val = _pack32([b[i] if (imm >> i) & 1 else a[i] for i in range(4)])
        elif m == "vblendpd":
            a = _lanes64(self._read_val(vm, op, ops[1]))
            b = _lanes64(self._read_val(vm, op, ops[2]))
            imm = ops[3].imm
            val = _pack64(b[0] if imm & 1 else a[0], b[1] if (imm >> 1) & 1 else a[1])
        elif m == "vblendvps":
            a = _lanes32(self._read_val(vm, op, ops[1]))
            b = _lanes32(self._read_val(vm, op, ops[2]))
            c = _lanes32(self._read_val(vm, op, ops[3]))
            val = _pack32([b[i] if (c[i] >> 31) & 1 else a[i] for i in range(4)])
        elif m == "vblendvpd":
            a = _lanes64(self._read_val(vm, op, ops[1]))
            b = _lanes64(self._read_val(vm, op, ops[2]))
            c = _lanes64(self._read_val(vm, op, ops[3]))
            val = _pack64(b[0] if (c[0] >> 63) & 1 else a[0], b[1] if (c[1] >> 63) & 1 else a[1])
        elif m == "vinsertps":
            a = _lanes32(self._read_val(vm, op, ops[1]))
            imm = ops[3].imm
            src_val = self._read_val(vm, op, ops[2])
            elem = (src_val & _M32) if ops[2].type == 3 else _lanes32(src_val)[(imm >> 6) & 3]
            a[(imm >> 4) & 3] = elem
            for i in range(4):
                if (imm >> i) & 1:
                    a[i] = 0
            val = _pack32(a)
        # Integer SIMD
        elif m == "vpshufd":
            a = _lanes32(self._read_val(vm, op, ops[1]))
            imm = ops[2].imm
            val = _pack32([a[(imm >> (2 * i)) & 3] for i in range(4)])
        elif m in ("vpaddd", "vpsubd", "vpmulld", "vpcmpeqd", "vpcmpgtd"):
            a = _lanes32(self._read_val(vm, op, ops[1]))
            b = _lanes32(self._read_val(vm, op, ops[2]))
            if m == "vpaddd":
                val = _pack32([(x + y) & _M32 for x, y in zip(a, b)])
            elif m == "vpsubd":
                val = _pack32([(x - y) & _M32 for x, y in zip(a, b)])
            elif m == "vpmulld":
                val = _pack32([(x * y) & _M32 for x, y in zip(a, b)])
            elif m == "vpcmpeqd":
                val = _pack32([_M32 if x == y else 0 for x, y in zip(a, b)])
            else:
                def s32(v): return v - 0x100000000 if v >= 0x80000000 else v
                val = _pack32([_M32 if s32(x) > s32(y) else 0 for x, y in zip(a, b)])
        elif m in ("vpslld", "vpsrld", "vpsrad"):
            a = _lanes32(self._read_val(vm, op, ops[1]))
            cnt = self._read_val(vm, op, ops[2]) & _M64
            if m == "vpslld":
                val = _pack32([0 if cnt >= 32 else (x << cnt) & _M32 for x in a])
            elif m == "vpsrld":
                val = _pack32([0 if cnt >= 32 else x >> cnt for x in a])
            else:
                s = min(cnt, 31)
                def sar32(x):
                    v = x - 0x100000000 if x >= 0x80000000 else x
                    return (v >> s) & _M32
                val = _pack32([sar32(x) for x in a])
        elif m == "vpunpckldq":
            a = _lanes32(self._read_val(vm, op, ops[1]))
            b = _lanes32(self._read_val(vm, op, ops[2]))
            val = _pack32([a[0], b[0], a[1], b[1]])
        elif m == "vpunpckhdq":
            a = _lanes32(self._read_val(vm, op, ops[1]))
            b = _lanes32(self._read_val(vm, op, ops[2]))
            val = _pack32([a[2], b[2], a[3], b[3]])
        elif m == "vpunpcklqdq":
            a = _lanes64(self._read_val(vm, op, ops[1]))
            b = _lanes64(self._read_val(vm, op, ops[2]))
            val = _pack64(a[0], b[0])
        elif m == "vpunpckhqdq":
            a = _lanes64(self._read_val(vm, op, ops[1]))
            b = _lanes64(self._read_val(vm, op, ops[2]))
            val = _pack64(a[1], b[1])
        else:
            raise ValueError(f"Unsupported VEX instruction {m}")

        # VEX.128 writes zero the upper 128 bits of the corresponding YMM register.
        vm.reg_write(X.UC_X86_REG_YMM0 + (dst - X.UC_X86_REG_XMM0), val & _M128)
        vm.reg_write(X.UC_X86_REG_RIP, op.address + op.size)

    def _vcmp_ext(self, suffix, imm, a, b):
        # Implement AVX predicates 8..15 cleanly via IEEE float unpacking.
        fmt = "<f" if suffix in ("ss", "ps") else "<d"
        w = 4 if suffix in ("ss", "ps") else 8
        count = 1 if suffix in ("ss", "sd") else (16 // w)
        mask_full = (1 << (8 * w)) - 1
        out = a
        for i in range(count):
            fa = struct.unpack(fmt, ((a >> (8 * w * i)) & mask_full).to_bytes(w, "little"))[0]
            fb = struct.unpack(fmt, ((b >> (8 * w * i)) & mask_full).to_bytes(w, "little"))[0]
            unord = (fa != fa) or (fb != fb)
            p = imm & 15
            if p == 8: ok = unord or fa == fb
            elif p == 9: ok = unord or not (fa >= fb)
            elif p == 10: ok = unord or not (fa > fb)
            elif p == 11: ok = False
            elif p == 12: ok = (not unord) and fa != fb
            elif p == 13: ok = (not unord) and fa >= fb
            elif p == 14: ok = (not unord) and fa > fb
            elif p == 15: ok = True
            else: raise ValueError(f"Unsupported VEX predicate {imm}")
            bits = mask_full if ok else 0
            out = (out & ~(mask_full << (8 * w * i))) | (bits << (8 * w * i))
        return out
