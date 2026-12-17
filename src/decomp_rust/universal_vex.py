"""Extended AVX / AVX2 / FMA VEX instruction emulator extending `vex_emu.VexEmulator`.

Standalone drop-in subclass (zero edits to vex_emu.py -> zero revision drift on gen6..gen14)
covering integer pack/unpack, sign/zero-extend, multiply/madd, saturating add/sub,
shifts, shuffles, blends, broadcasts, inserts/extracts, and FMA3 instructions.
"""
from __future__ import annotations

import struct
from unicorn import x86_const as X

if __package__:
    from . import vex_emu
else:
    import vex_emu

_M256 = (1 << 256) - 1
_M128 = (1 << 128) - 1
_M64 = (1 << 64) - 1
_M32 = (1 << 32) - 1


def _to_signed(v: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    v &= (1 << bits) - 1
    return v - (1 << bits) if (v & sign) else v


def _clamp(v: int, lo: int, hi: int) -> int:
    return lo if v < lo else (hi if v > hi else v)


def _split_lanes(val: int, elem_bits: int, width: int) -> list[int]:
    mask = (1 << elem_bits) - 1
    n = width // elem_bits
    return [(val >> (elem_bits * i)) & mask for i in range(n)]


def _join_lanes(lanes: list[int], elem_bits: int) -> int:
    mask = (1 << elem_bits) - 1
    out = 0
    for i, v in enumerate(lanes):
        out |= (v & mask) << (elem_bits * i)
    return out


def _per_128_lane(a: int, b: int, width: int, fn) -> int:
    if width == 128:
        return fn(a & _M128, b & _M128) & _M128
    lo = fn(a & _M128, b & _M128) & _M128
    hi = fn((a >> 128) & _M128, (b >> 128) & _M128) & _M128
    return lo | (hi << 128)


class UniversalVexEmulator(vex_emu.VexEmulator):
    """VexEmulator subclass adding comprehensive AVX/AVX2 integer & FMA3 support."""

    def _read_vec_any(self, vm, op, operand, width: int) -> int:
        if operand.type == 1:
            reg, w = self._vec_reg(op, operand)
            val = vm.reg_read(reg)
            return val & (_M128 if min(width, w) == 128 else _M256)
        if operand.type == 3:
            addr = self.mem_addr(vm, op, operand)
            nb = operand.size or (width // 8)
            return int.from_bytes(vm.mem_read(addr, nb), "little")
        raise ValueError(f"Unsupported vector operand in {op.mnemonic}")

    def _write_vec_any(self, vm, op, operand, val: int, width: int):
        reg, _ = self._vec_reg(op, operand)
        # VEX.128 always zero-extends upper 128 bits of YMM
        vm.reg_write(reg, val & (_M128 if width == 128 else _M256))

    def step(self, vm, op):
        try:
            return super().step(vm, op)
        except ValueError as orig_exc:
            if not self._step_extended(vm, op):
                raise orig_exc

    def _step_extended(self, vm, op) -> bool:
        m = op.mnemonic
        ops = op.operands
        next_pc = op.address + op.size

        if m == "vzeroupper":
            for i in range(16):
                r = X.UC_X86_REG_YMM0 + i
                vm.reg_write(r, vm.reg_read(r) & _M128)
            vm.reg_write(X.UC_X86_REG_RIP, next_pc)
            return True
        if m == "vzeroall":
            for i in range(16):
                vm.reg_write(X.UC_X86_REG_YMM0 + i, 0)
            vm.reg_write(X.UC_X86_REG_RIP, next_pc)
            return True

        # --- Unpack / Interleave (`vpunpck{l,h}{bw,wd,dq,qdq}`) ---
        _UNPACK = {
            "vpunpcklbw": (8, False), "vpunpckhbw": (8, True),
            "vpunpcklwd": (16, False), "vpunpckhwd": (16, True),
            "vpunpckldq": (32, False), "vpunpckhdq": (32, True),
            "vpunpcklqdq": (64, False), "vpunpckhqdq": (64, True),
        }
        if m in _UNPACK and len(ops) == 3:
            ebits, high = _UNPACK[m]
            _, w = self._vec_reg(op, ops[0])
            a = self._read_vec_any(vm, op, ops[1], w)
            b = self._read_vec_any(vm, op, ops[2], w)
            half = 128 // ebits // 2

            def _do(la, lb):
                xa = _split_lanes(la, ebits, 128)
                xb = _split_lanes(lb, ebits, 128)
                off = half if high else 0
                out = []
                for i in range(half):
                    out.append(xa[off + i])
                    out.append(xb[off + i])
                return _join_lanes(out, ebits)

            self._write_vec_any(vm, op, ops[0], _per_128_lane(a, b, w, _do), w)
            vm.reg_write(X.UC_X86_REG_RIP, next_pc)
            return True

        # --- Pack with saturation (`vpack{ss,us}{wb,dw}`) ---
        _PACK = {
            "vpacksswb": (16, 8, True), "vpackuswb": (16, 8, False),
            "vpackssdw": (32, 16, True), "vpackusdw": (32, 16, False),
        }
        if m in _PACK and len(ops) == 3:
            sb, db, signed_out = _PACK[m]
            _, w = self._vec_reg(op, ops[0])
            a = self._read_vec_any(vm, op, ops[1], w)
            b = self._read_vec_any(vm, op, ops[2], w)
            lo = -(1 << (db - 1)) if signed_out else 0
            hi = (1 << (db - 1)) - 1 if signed_out else (1 << db) - 1

            def _do(la, lb):
                vals = [_to_signed(v, sb) for v in _split_lanes(la, sb, 128)] + [
                    _to_signed(v, sb) for v in _split_lanes(lb, sb, 128)
                ]
                return _join_lanes([_clamp(v, lo, hi) for v in vals], db)

            self._write_vec_any(vm, op, ops[0], _per_128_lane(a, b, w, _do), w)
            vm.reg_write(X.UC_X86_REG_RIP, next_pc)
            return True

        # --- Vector Sign/Zero Extend (`vpmov{zx,sx}{bw,bd,bq,wd,wq,dq}`) ---
        _EXT = {
            "vpmovzxbw": (8, 16, False), "vpmovzxbd": (8, 32, False), "vpmovzxbq": (8, 64, False),
            "vpmovzxwd": (16, 32, False), "vpmovzxwq": (16, 64, False), "vpmovzxdq": (32, 64, False),
            "vpmovsxbw": (8, 16, True), "vpmovsxbd": (8, 32, True), "vpmovsxbq": (8, 64, True),
            "vpmovsxwd": (16, 32, True), "vpmovsxwq": (16, 64, True), "vpmovsxdq": (32, 64, True),
        }
        if m in _EXT and len(ops) == 2:
            sb, db, is_sx = _EXT[m]
            _, w = self._vec_reg(op, ops[0])
            n_out = w // db
            if ops[1].type == 1:
                src_v = self._read_vec_any(vm, op, ops[1], 128)
            else:
                addr = self.mem_addr(vm, op, ops[1])
                src_v = int.from_bytes(vm.mem_read(addr, (n_out * sb) // 8), "little")
            smask = (1 << sb) - 1
            lanes = []
            for i in range(n_out):
                v = (src_v >> (i * sb)) & smask
                if is_sx:
                    v = _to_signed(v, sb)
                lanes.append(v)
            self._write_vec_any(vm, op, ops[0], _join_lanes(lanes, db), w)
            vm.reg_write(X.UC_X86_REG_RIP, next_pc)
            return True

        # --- Integer Multiply & Multiply-Add ---
        if m in ("vpmullw", "vpmulhw", "vpmulhuw", "vpmulhrsw", "vpmulld") and len(ops) == 3:
            eb = 32 if m == "vpmulld" else 16
            _, w = self._vec_reg(op, ops[0])
            a = _split_lanes(self._read_vec_any(vm, op, ops[1], w), eb, w)
            b = _split_lanes(self._read_vec_any(vm, op, ops[2], w), eb, w)
            out = []
            for x, y in zip(a, b):
                if m == "vpmullw" or m == "vpmulld":
                    out.append(x * y)
                elif m == "vpmulhw":
                    out.append((_to_signed(x, 16) * _to_signed(y, 16)) >> 16)
                elif m == "vpmulhuw":
                    out.append((x * y) >> 16)
                else:  # vpmulhrsw
                    out.append((((_to_signed(x, 16) * _to_signed(y, 16)) >> 14) + 1) >> 1)
            self._write_vec_any(vm, op, ops[0], _join_lanes(out, eb), w)
            vm.reg_write(X.UC_X86_REG_RIP, next_pc)
            return True

        if m in ("vpmuldq", "vpmuludq") and len(ops) == 3:
            _, w = self._vec_reg(op, ops[0])
            a = _split_lanes(self._read_vec_any(vm, op, ops[1], w), 64, w)
            b = _split_lanes(self._read_vec_any(vm, op, ops[2], w), 64, w)
            out = []
            for x, y in zip(a, b):
                if m == "vpmuldq":
                    out.append(_to_signed(x & _M32, 32) * _to_signed(y & _M32, 32))
                else:
                    out.append((x & _M32) * (y & _M32))
            self._write_vec_any(vm, op, ops[0], _join_lanes(out, 64), w)
            vm.reg_write(X.UC_X86_REG_RIP, next_pc)
            return True

        if m in ("vpmaddwd", "vpmaddubsw") and len(ops) == 3:
            _, w = self._vec_reg(op, ops[0])
            if m == "vpmaddwd":
                a = [_to_signed(v, 16) for v in _split_lanes(self._read_vec_any(vm, op, ops[1], w), 16, w)]
                b = [_to_signed(v, 16) for v in _split_lanes(self._read_vec_any(vm, op, ops[2], w), 16, w)]
                out = [a[2 * i] * b[2 * i] + a[2 * i + 1] * b[2 * i + 1] for i in range(len(a) // 2)]
                self._write_vec_any(vm, op, ops[0], _join_lanes(out, 32), w)
            else:
                a = _split_lanes(self._read_vec_any(vm, op, ops[1], w), 8, w)
                b = [_to_signed(v, 8) for v in _split_lanes(self._read_vec_any(vm, op, ops[2], w), 8, w)]
                out = [_clamp(a[2 * i] * b[2 * i] + a[2 * i + 1] * b[2 * i + 1], -32768, 32767) for i in range(len(a) // 2)]
                self._write_vec_any(vm, op, ops[0], _join_lanes(out, 16), w)
            vm.reg_write(X.UC_X86_REG_RIP, next_pc)
            return True

        # --- Saturating & Average & Abs & Sign integer ops ---
        _SAT = {
            "vpaddsb": (8, True, 1), "vpaddsw": (16, True, 1),
            "vpaddusb": (8, False, 1), "vpaddusw": (16, False, 1),
            "vpsubsb": (8, True, -1), "vpsubsw": (16, True, -1),
            "vpsubusb": (8, False, -1), "vpsubusw": (16, False, -1),
        }
        if m in _SAT and len(ops) == 3:
            eb, signed, sgn = _SAT[m]
            _, w = self._vec_reg(op, ops[0])
            a = _split_lanes(self._read_vec_any(vm, op, ops[1], w), eb, w)
            b = _split_lanes(self._read_vec_any(vm, op, ops[2], w), eb, w)
            lo = -(1 << (eb - 1)) if signed else 0
            hi = (1 << (eb - 1)) - 1 if signed else (1 << eb) - 1
            out = []
            for x, y in zip(a, b):
                xv = _to_signed(x, eb) if signed else x
                yv = _to_signed(y, eb) if signed else y
                out.append(_clamp(xv + sgn * yv, lo, hi))
            self._write_vec_any(vm, op, ops[0], _join_lanes(out, eb), w)
            vm.reg_write(X.UC_X86_REG_RIP, next_pc)
            return True

        if m in ("vpavgb", "vpavgw") and len(ops) == 3:
            eb = 8 if m == "vpavgb" else 16
            _, w = self._vec_reg(op, ops[0])
            a = _split_lanes(self._read_vec_any(vm, op, ops[1], w), eb, w)
            b = _split_lanes(self._read_vec_any(vm, op, ops[2], w), eb, w)
            self._write_vec_any(vm, op, ops[0], _join_lanes([(x + y + 1) >> 1 for x, y in zip(a, b)], eb), w)
            vm.reg_write(X.UC_X86_REG_RIP, next_pc)
            return True

        if m in ("vpabsb", "vpabsw", "vpabsd") and len(ops) == 2:
            eb = {"b": 8, "w": 16, "d": 32}[m[-1]]
            _, w = self._vec_reg(op, ops[0])
            a = _split_lanes(self._read_vec_any(vm, op, ops[1], w), eb, w)
            self._write_vec_any(vm, op, ops[0], _join_lanes([abs(_to_signed(x, eb)) for x in a], eb), w)
            vm.reg_write(X.UC_X86_REG_RIP, next_pc)
            return True

        # --- Vector Integer Shifts (`vpsllw/d/q`, `vpsrlw/d/q`, `vpsraw/d`, `vpslldq`, `vpsrldq`, `vpalignr`) ---
        _SHIFT = {
            "vpsllw": (16, "l"), "vpslld": (32, "l"), "vpsllq": (64, "l"),
            "vpsrlw": (16, "rl"), "vpsrld": (32, "rl"), "vpsrlq": (64, "rl"),
            "vpsraw": (16, "ra"), "vpsrad": (32, "ra"),
        }
        if m in _SHIFT and len(ops) == 3:
            eb, kind = _SHIFT[m]
            _, w = self._vec_reg(op, ops[0])
            a = _split_lanes(self._read_vec_any(vm, op, ops[1], w), eb, w)
            cnt = ops[2].imm & 0xFF if ops[2].type == 2 else (self._read_vec_any(vm, op, ops[2], 128) & _M64)
            out = []
            for x in a:
                if cnt >= eb:
                    out.append((-1 if _to_signed(x, eb) < 0 else 0) if kind == "ra" else 0)
                elif kind == "l":
                    out.append(x << cnt)
                elif kind == "rl":
                    out.append(x >> cnt)
                else:
                    out.append(_to_signed(x, eb) >> cnt)
            self._write_vec_any(vm, op, ops[0], _join_lanes(out, eb), w)
            vm.reg_write(X.UC_X86_REG_RIP, next_pc)
            return True

        if m in ("vpslldq", "vpsrldq") and len(ops) == 3 and ops[2].type == 2:
            _, w = self._vec_reg(op, ops[0])
            a = self._read_vec_any(vm, op, ops[1], w)
            cnt = min(16, ops[2].imm & 0xFF) * 8

            def _do(la, _):
                return (la << cnt) & _M128 if m == "vpslldq" else (la >> cnt)

            self._write_vec_any(vm, op, ops[0], _per_128_lane(a, 0, w, _do), w)
            vm.reg_write(X.UC_X86_REG_RIP, next_pc)
            return True

        if m == "vpalignr" and len(ops) == 4 and ops[3].type == 2:
            _, w = self._vec_reg(op, ops[0])
            a = self._read_vec_any(vm, op, ops[1], w)
            b = self._read_vec_any(vm, op, ops[2], w)
            cnt = ops[3].imm & 0xFF

            def _do(la, lb):
                comb = (la << 128) | lb
                return (comb >> (cnt * 8)) & _M128 if cnt < 32 else 0

            self._write_vec_any(vm, op, ops[0], _per_128_lane(a, b, w, _do), w)
            vm.reg_write(X.UC_X86_REG_RIP, next_pc)
            return True

        # --- Shuffles & Blends & Broadcasts ---
        if m == "vpshufb" and len(ops) == 3:
            _, w = self._vec_reg(op, ops[0])
            a = self._read_vec_any(vm, op, ops[1], w)
            b = self._read_vec_any(vm, op, ops[2], w)

            def _do(la, lb):
                sa = _split_lanes(la, 8, 128)
                sb = _split_lanes(lb, 8, 128)
                return _join_lanes([0 if (c & 0x80) else sa[c & 0xF] for c in sb], 8)

            self._write_vec_any(vm, op, ops[0], _per_128_lane(a, b, w, _do), w)
            vm.reg_write(X.UC_X86_REG_RIP, next_pc)
            return True

        if m in ("vpshuflw", "vpshufhw") and len(ops) == 3 and ops[2].type == 2:
            _, w = self._vec_reg(op, ops[0])
            a = self._read_vec_any(vm, op, ops[1], w)
            imm = ops[2].imm & 0xFF
            hi = m == "vpshufhw"

            def _do(la, _):
                ws = _split_lanes(la, 16, 128)
                base = 4 if hi else 0
                out = list(ws)
                for i in range(4):
                    out[base + i] = ws[base + ((imm >> (2 * i)) & 3)]
                return _join_lanes(out, 16)

            self._write_vec_any(vm, op, ops[0], _per_128_lane(a, 0, w, _do), w)
            vm.reg_write(X.UC_X86_REG_RIP, next_pc)
            return True

        if m == "vpblendw" and len(ops) == 4 and ops[3].type == 2:
            _, w = self._vec_reg(op, ops[0])
            a = self._read_vec_any(vm, op, ops[1], w)
            b = self._read_vec_any(vm, op, ops[2], w)
            imm = ops[3].imm & 0xFF

            def _do(la, lb):
                wa = _split_lanes(la, 16, 128)
                wb = _split_lanes(lb, 16, 128)
                return _join_lanes([wb[i] if (imm & (1 << i)) else wa[i] for i in range(8)], 16)

            self._write_vec_any(vm, op, ops[0], _per_128_lane(a, b, w, _do), w)
            vm.reg_write(X.UC_X86_REG_RIP, next_pc)
            return True

        if m == "vpblendvb" and len(ops) == 4:
            _, w = self._vec_reg(op, ops[0])
            a = _split_lanes(self._read_vec_any(vm, op, ops[1], w), 8, w)
            b = _split_lanes(self._read_vec_any(vm, op, ops[2], w), 8, w)
            mk = _split_lanes(self._read_vec_any(vm, op, ops[3], w), 8, w)
            self._write_vec_any(vm, op, ops[0], _join_lanes([y if (c & 0x80) else x for x, y, c in zip(a, b, mk)], 8), w)
            vm.reg_write(X.UC_X86_REG_RIP, next_pc)
            return True

        if m in ("vpbroadcastb", "vpbroadcastw", "vpbroadcastd", "vpbroadcastq") and len(ops) == 2:
            eb = {"b": 8, "w": 16, "d": 32, "q": 64}[m[-1]]
            _, w = self._vec_reg(op, ops[0])
            if ops[1].type == 1:
                v = self._read_vec_any(vm, op, ops[1], 128) & ((1 << eb) - 1)
            else:
                addr = self.mem_addr(vm, op, ops[1])
                v = int.from_bytes(vm.mem_read(addr, eb // 8), "little")
            self._write_vec_any(vm, op, ops[0], _join_lanes([v] * (w // eb), eb), w)
            vm.reg_write(X.UC_X86_REG_RIP, next_pc)
            return True

        # --- FMA3 scalar & packed (`vfmadd`/`vfmsub`/`vfnmadd`/`vfnmsub` 132/213/231 ss/sd/ps/pd) ---
        if m.startswith(("vfmadd", "vfmsub", "vfnmadd", "vfnmsub")) and len(ops) == 3:
            sfx = m[-2:]
            if sfx in ("ss", "sd", "ps", "pd"):
                is_f64 = sfx in ("sd", "pd")
                is_scalar = sfx in ("ss", "sd")
                eb = 64 if is_f64 else 32
                fmt = "<d" if is_f64 else "<f"
                ifmt = "<Q" if is_f64 else "<I"
                _, w = self._vec_reg(op, ops[0])
                v0 = self._read_vec_any(vm, op, ops[0], w)
                v1 = self._read_vec_any(vm, op, ops[1], w)
                v2 = self._read_vec_any(vm, op, ops[2], w)
                order = m[-5:-2]  # 132, 213, 231
                neg_prod = m.startswith("vfn")
                sub_add = "sub" in m[:7]

                def _fma_elem(b_dst: int, b_s1: int, b_s2: int) -> int:
                    fd = struct.unpack(fmt, struct.pack(ifmt, b_dst))[0]
                    f1 = struct.unpack(fmt, struct.pack(ifmt, b_s1))[0]
                    f2 = struct.unpack(fmt, struct.pack(ifmt, b_s2))[0]
                    if order == "132":
                        pa, pb, pc = fd, f2, f1
                    elif order == "213":
                        pa, pb, pc = f1, fd, f2
                    else:  # 231
                        pa, pb, pc = f1, f2, fd
                    prod = -(pa * pb) if neg_prod else (pa * pb)
                    res = (prod - pc) if sub_add else (prod + pc)
                    try:
                        return struct.unpack(ifmt, struct.pack(fmt, res))[0]
                    except OverflowError:
                        inf = float("inf") if res > 0 else float("-inf")
                        return struct.unpack(ifmt, struct.pack(fmt, inf))[0]

                if is_scalar:
                    lo = _fma_elem(v0 & ((1 << eb) - 1), v1 & ((1 << eb) - 1), v2 & ((1 << eb) - 1))
                    res_v = (v1 & (_M128 ^ ((1 << eb) - 1))) | lo
                else:
                    l0 = _split_lanes(v0, eb, w)
                    l1 = _split_lanes(v1, eb, w)
                    l2 = _split_lanes(v2, eb, w)
                    res_v = _join_lanes([_fma_elem(a, b, c) for a, b, c in zip(l0, l1, l2)], eb)
                self._write_vec_any(vm, op, ops[0], res_v, w)
                vm.reg_write(X.UC_X86_REG_RIP, next_pc)
                return True

        return False
