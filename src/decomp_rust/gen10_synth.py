"""Generation-10 synthesis: Z3 concolic branch solving, self-recursion / interior-call support, and <=16KB bodies.

Builds on gen9_synth without modifying gen6/gen7/gen8/gen9 — guaranteeing zero
revision drift on all existing fixtures — while adding:
  - Self-recursive & interior-label direct calls (eliminating "Mock callee overlaps root code")
  - Z3 bit-vector concolic branch flipping for compound arithmetic/bitfield guards
  - Expanded MAX_ROOT_SIZE = 16384 to unlock large audit functions (>4096B)
"""
from collections import deque
import hashlib
import io
import json
import math
import random
import struct
import sys
import threading
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import UcError, x86_const as X

if __package__:
    from . import elf_image, family_runtime as rt, gen7_synth as g7, gen8_synth as g8, gen9_synth as g9, general_synth as gs, ps4_nids, vex_emu
else:
    import elf_image, family_runtime as rt, gen7_synth as g7, gen8_synth as g8, gen9_synth as g9, general_synth as gs, ps4_nids, vex_emu

modules = (sys.modules[__name__], g9, g8, ps4_nids, g7, gs, vex_emu, elf_image, rt)

ARENA_BASE = gs.ARENA_BASE
OBJ_STRIDE = gs.OBJ_STRIDE
MAX_OBJECTS = gs.MAX_OBJECTS
TRAMPOLINE_BASE = gs.TRAMPOLINE_BASE
TLS_DATA_BASE = gs.TLS_DATA_BASE
TLS_DATA_SIZE = gs.TLS_DATA_SIZE
INT_BITS = gs.INT_BITS
FLOAT_BITS = gs.FLOAT_BITS
GP_MAP = gs.GP_MAP
GP_UC = gs.GP_UC
MAX_ROOT_SIZE = 16384
require = gs.require
negative = gs.negative
check_type = gs.check_type
_PLAN_LOCK = threading.Lock()

EXTRA_GEN10_STRING_SYMBOLS = ("strcasecmp", "strncasecmp", "memchr", "strchr", "strrchr", "strnlen")
EXTRA_GEN10_MATH_F32 = (
    "expf", "sinf", "cosf", "tanf", "sqrtf", "powf", "atan2f", "logf",
    "floorf", "ceilf", "roundf", "fmodf", "fabsf", "acosf", "asinf", "atanf",
)
EXTRA_GEN10_MATH_F64 = (
    "exp", "sin", "cos", "tan", "sqrt", "pow", "atan2", "log",
    "floor", "ceil", "round", "fmod", "fabs",
)
EXTRA_GEN10_SYMBOLS = (*EXTRA_GEN10_STRING_SYMBOLS, *EXTRA_GEN10_MATH_F32, *EXTRA_GEN10_MATH_F64)
ALL_GEN10_INTRINSICS = (*g9.ALL_GEN9_INTRINSICS, *EXTRA_GEN10_SYMBOLS)
_GEN10_NID_TO_NAME = {ps4_nids.compute_nid(n): n for n in EXTRA_GEN10_SYMBOLS}
_GEN10_NID_CACHE = {}

# High-coverage partial tier for medium bodies (256..512B) with unreachable panic/assert tails
MED_PARTIAL_MIN_SIZE = 256
MED_PARTIAL_MIN_CASES = 16
MED_PARTIAL_MIN_INSN_RATIO = 0.92
MED_PARTIAL_MIN_EDGE_RATIO = 0.85

try:
    import z3
except ImportError:
    z3 = None


def resolve_gen10_ps4_imports(image: bytes) -> dict[int, str]:
    """Return {plt_vaddr: symbol_name} for all gen-8..10 PS4 NID libc, string, and libm stubs."""
    base_map = g9.resolve_all_ps4_imports(image)
    key = (len(image), hashlib.sha256(image[:4096]).digest())
    cached = _GEN10_NID_CACHE.get(key)
    if cached is not None:
        return cached
    merged = dict(base_map)
    try:
        ef = ELFFile(io.BytesIO(image))
        dyn_seg = None
        dynlib_seg = None
        rx_segs = []
        for seg in ef.iter_segments():
            ptype = seg["p_type"]
            if ptype == "PT_DYNAMIC":
                dyn_seg = seg
            elif ptype == 0x61000000:
                dynlib_seg = seg
            elif ptype == "PT_LOAD" and (seg["p_flags"] & 1):
                rx_segs.append((seg["p_vaddr"], seg["p_offset"], seg["p_filesz"]))
        if dyn_seg is not None and dynlib_seg is not None:
            ddata = image[dynlib_seg["p_offset"] : dynlib_seg["p_offset"] + dynlib_seg["p_filesz"]]
            raw_dyn = image[dyn_seg["p_offset"] : dyn_seg["p_offset"] + dyn_seg["p_filesz"]]
            tags = {}
            for off in range(0, len(raw_dyn) - 15, 16):
                tag, val = struct.unpack_from("<qQ", raw_dyn, off)
                if tag == 0:
                    break
                tags[tag] = val
            strtab = tags.get(0x61000035)
            symtab = tags.get(0x61000039)
            jmprel = tags.get(0x61000029)
            pltrelsz = tags.get(0x6100002D, 0)
            if None not in (strtab, symtab, jmprel) and pltrelsz:
                got_to_name = {}
                for off in range(jmprel, min(jmprel + pltrelsz, len(ddata) - 23), 24):
                    r_offset, r_info, _ = struct.unpack_from("<QQq", ddata, off)
                    sym_idx = r_info >> 32
                    sym_off = symtab + sym_idx * 24
                    if sym_off + 4 > len(ddata):
                        continue
                    st_name = struct.unpack_from("<I", ddata, sym_off)[0]
                    s_start = strtab + st_name
                    if s_start >= len(ddata):
                        continue
                    s_end = ddata.find(b"\x00", s_start, min(len(ddata), s_start + 128))
                    if s_end < 0:
                        continue
                    nid = ddata[s_start:s_end].decode("ascii", "ignore").split("#", 1)[0]
                    if nid in _GEN10_NID_TO_NAME:
                        got_to_name[r_offset] = _GEN10_NID_TO_NAME[nid]
                if got_to_name:
                    for base, off0, sz in rx_segs:
                        code = image[off0 : off0 + sz]
                        idx = 0
                        while True:
                            pos = code.find(b"\xff\x25", idx)
                            if pos < 0 or pos + 6 > len(code):
                                break
                            idx = pos + 1
                            disp = struct.unpack_from("<i", code, pos + 2)[0]
                            pc = base + pos
                            target_got = pc + 6 + disp
                            if target_got in got_to_name:
                                merged[pc] = got_to_name[target_got]
    except Exception:
        pass
    _GEN10_NID_CACHE[key] = merged
    return merged


def plan(image, name, size=None, *, force_mock=()):
    """Plan a generation-10 fixture supporting <=16KB bodies, libm/string NIDs, and interior/self-recursive calls."""
    elf = elf_image.ElfImage.cached(image)
    nid_imports = resolve_gen10_ps4_imports(image)
    with _PLAN_LOCK:
        orig_import_name = elf.import_name
        orig_pure = gs.PURE_INTRINSICS
        orig_max_root = gs.MAX_ROOT_SIZE
        if nid_imports:
            def _patched_import_name(addr):
                return orig_import_name(addr) or nid_imports.get(addr)
            elf.import_name = _patched_import_name
        gs.PURE_INTRINSICS = set(ALL_GEN10_INTRINSICS)
        gs.MAX_ROOT_SIZE = MAX_ROOT_SIZE
        try:
            spec = gs.plan(image, name, size, force_mock=force_mock)
        finally:
            elf.import_name = orig_import_name
            gs.PURE_INTRINSICS = orig_pure
            gs.MAX_ROOT_SIZE = orig_max_root

    # Drop any mock_callees whose address lies inside [root_lo, root_hi) (self-recursion or interior
    # shared-tail labels): they are already mapped inside the root function body and execute natively!
    root_lo = spec["address"]
    root_hi = root_lo + spec["size"]
    mocks = spec["contract"].get("mock_callees", {})
    overlapping = [k for k, v in mocks.items() if root_lo <= v["address"] < root_hi]
    if overlapping:
        for k in overlapping:
            del mocks[k]
            spec["bindings"].pop(k, None)
        spec["contract"]["interior_calls"] = sorted(overlapping)

    spec["generation"] = 10
    return spec


def _eval_math_f32(kind, x, y=0.0):
    try:
        if kind == "expf": v = math.exp(x)
        elif kind == "sinf": v = math.sin(x)
        elif kind == "cosf": v = math.cos(x)
        elif kind == "tanf": v = math.tan(x)
        elif kind == "sqrtf": v = math.sqrt(x) if x >= 0.0 else float("nan")
        elif kind == "powf": v = math.pow(x, y)
        elif kind == "atan2f": v = math.atan2(x, y)
        elif kind == "logf": v = math.log(x) if x > 0.0 else (float("-inf") if x == 0.0 else float("nan"))
        elif kind == "floorf": v = float(math.floor(x))
        elif kind == "ceilf": v = float(math.ceil(x))
        elif kind == "roundf": v = float(math.copysign(math.floor(abs(x) + 0.5), x))
        elif kind == "fmodf": v = math.fmod(x, y) if y != 0.0 else float("nan")
        elif kind == "fabsf": v = math.fabs(x)
        elif kind == "acosf": v = math.acos(x) if -1.0 <= x <= 1.0 else float("nan")
        elif kind == "asinf": v = math.asin(x) if -1.0 <= x <= 1.0 else float("nan")
        elif kind == "atanf": v = math.atan(x)
        else: v = float("nan")
    except (ValueError, OverflowError):
        v = float("inf") if kind in ("expf", "powf") else float("nan")
    try:
        return struct.unpack("<I", struct.pack("<f", v))[0]
    except OverflowError:
        return struct.unpack("<I", struct.pack("<f", math.copysign(float("inf"), v)))[0]


def _eval_math_f64(kind, x, y=0.0):
    try:
        if kind == "exp": v = math.exp(x)
        elif kind == "sin": v = math.sin(x)
        elif kind == "cos": v = math.cos(x)
        elif kind == "tan": v = math.tan(x)
        elif kind == "sqrt": v = math.sqrt(x) if x >= 0.0 else float("nan")
        elif kind == "pow": v = math.pow(x, y)
        elif kind == "atan2": v = math.atan2(x, y)
        elif kind == "log": v = math.log(x) if x > 0.0 else (float("-inf") if x == 0.0 else float("nan"))
        elif kind == "floor": v = float(math.floor(x))
        elif kind == "ceil": v = float(math.ceil(x))
        elif kind == "round": v = float(math.copysign(math.floor(abs(x) + 0.5), x))
        elif kind == "fmod": v = math.fmod(x, y) if y != 0.0 else float("nan")
        elif kind == "fabs": v = math.fabs(x)
        else: v = float("nan")
    except (ValueError, OverflowError):
        v = float("inf") if kind in ("exp", "pow") else float("nan")
    return struct.unpack("<Q", struct.pack("<d", v))[0]


class Guest10(g9.Guest9):
    """Extended Guest9 with safe handling for self-recursive/interior calls, libm/string intrinsics, and <=16KB bodies."""

    def __init__(self, image, spec, lib=None, *, replacements=None):
        with _PLAN_LOCK:
            orig_max_root = gs.MAX_ROOT_SIZE
            gs.MAX_ROOT_SIZE = MAX_ROOT_SIZE
            try:
                super().__init__(image, spec, lib, replacements=replacements)
            finally:
                gs.MAX_ROOT_SIZE = orig_max_root

    def install_mock(self, addr, slot_idx, widths, is_import=False):
        root_lo = self.spec["address"]
        root_hi = root_lo + self.spec["size"]
        if root_lo <= addr < root_hi:
            # Interior label or self-recursion: never overwrite root code with a ret stub.
            return
        super().install_mock(addr, slot_idx, widths, is_import=is_import)

    def _on_intrinsic(self, guest, addr):
        kind = self.intrinsic_addrs[addr]
        if kind in g9.ALL_GEN9_INTRINSICS:
            return super()._on_intrinsic(guest, addr)
        require(self.vm.reg_read(X.UC_X86_REG_RSP) % 8 == 0, "Intrinsic stack alignment")
        if kind in EXTRA_GEN10_MATH_F32:
            x0_bits = self.vm.reg_read(X.UC_X86_REG_XMM0) & 0xFFFFFFFF
            x1_bits = self.vm.reg_read(X.UC_X86_REG_XMM1) & 0xFFFFFFFF
            x0 = struct.unpack("<f", struct.pack("<I", x0_bits))[0]
            x1 = struct.unpack("<f", struct.pack("<I", x1_bits))[0]
            res_bits = _eval_math_f32(kind, x0, x1)
            self.vm.reg_write(X.UC_X86_REG_XMM0, res_bits)
            return
        if kind in EXTRA_GEN10_MATH_F64:
            x0_bits = self.vm.reg_read(X.UC_X86_REG_XMM0) & ((1 << 64) - 1)
            x1_bits = self.vm.reg_read(X.UC_X86_REG_XMM1) & ((1 << 64) - 1)
            x0 = struct.unpack("<d", struct.pack("<Q", x0_bits))[0]
            x1 = struct.unpack("<d", struct.pack("<Q", x1_bits))[0]
            res_bits = _eval_math_f64(kind, x0, x1)
            self.vm.reg_write(X.UC_X86_REG_XMM0, res_bits)
            return
        rdi = self.vm.reg_read(X.UC_X86_REG_RDI)
        rsi = self.vm.reg_read(X.UC_X86_REG_RSI)
        rdx = self.vm.reg_read(X.UC_X86_REG_RDX)
        if kind == "strcasecmp":
            a = self._read_cstr(rdi).lower()
            b = self._read_cstr(rsi).lower()
            ret = 0
            for x, y in zip(a, b):
                if x != y:
                    ret = (x - y) & 0xFFFFFFFF
                    break
            else:
                if len(a) != len(b):
                    ret = (a[len(b)] if len(a) > len(b) else -b[len(a)]) & 0xFFFFFFFF
        elif kind == "strncasecmp":
            if rdx > 65536:
                self.last_oversize_len = rdx
                raise ValueError("Oversize strncasecmp")
            lim = min(rdx, 4096)
            a = self._read_cstr(rdi, lim).lower()
            b = self._read_cstr(rsi, lim).lower()
            ret = 0
            for x, y in zip(a, b):
                if x != y:
                    ret = (x - y) & 0xFFFFFFFF
                    break
            else:
                if len(a) != len(b):
                    ret = (a[len(b)] if len(a) > len(b) else -b[len(a)]) & 0xFFFFFFFF
        elif kind == "memchr":
            if rdx > 65536:
                self.last_oversize_len = rdx
                raise ValueError("Oversize memchr")
            needle = rsi & 0xFF
            ret = 0
            if rdx:
                self._ensure_span(rdi, rdx)
                buf = bytes(self.vm.mem_read(rdi, rdx))
                idx = buf.find(needle)
                ret = (rdi + idx) if idx >= 0 else 0
        elif kind == "strchr":
            needle = rsi & 0xFF
            s = self._read_cstr(rdi)
            if needle == 0:
                ret = rdi + len(s)
            else:
                idx = s.find(needle)
                ret = (rdi + idx) if idx >= 0 else 0
        elif kind == "strrchr":
            needle = rsi & 0xFF
            s = self._read_cstr(rdi)
            if needle == 0:
                ret = rdi + len(s)
            else:
                idx = s.rfind(needle)
                ret = (rdi + idx) if idx >= 0 else 0
        elif kind == "strnlen":
            if rsi > 65536:
                self.last_oversize_len = rsi
                raise ValueError("Oversize strnlen")
            ret = len(self._read_cstr(rdi, min(rsi, 4096)))
        else:
            raise ValueError(f"Unsupported intrinsic {kind}")
        self.vm.reg_write(X.UC_X86_REG_RAX, ret & ((1 << 64) - 1))


def _z3_solve_branch_flips(ref, op_by_pc, parent_case, parent_trace, missing_edges, gp_types, fields, links, slot_by_addr, _writable_addr):
    """Concolic Z3 solver over a short straight-line basic-block slice preceding each uncovered branch."""
    if z3 is None or not missing_edges or not parent_trace:
        return []
    # Map trace PCs to last occurrence index in parent_trace
    last_idx = {}
    for idx, pc in enumerate(parent_trace):
        last_idx[pc] = idx

    arg_regs = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
    gp_reg_to_arg = {arg_regs[j]: (j, t) for j, t in enumerate(gp_types[:6]) if t != "ptr"}
    # Build concrete lookup of writable fields from parent_case["writes"]
    write_vals = {w[0]: (w[1], w[2]) for w in parent_case["writes"]}
    ptr_bases = {arg_regs[j]: parent_case["args"][j] for j, t in enumerate(gp_types[:6]) if t == "ptr" and parent_case["args"][j]}

    results = []
    tried = 0
    for src_pc, want_dst in sorted(missing_edges):
        if tried >= 4:
            break
        pos = last_idx.get(src_pc)
        if pos is None:
            continue
        br_op = op_by_pc.get(src_pc)
        if not br_op or not br_op.operands or br_op.operands[0].type != 2:
            continue
        br_m = br_op.mnemonic
        if br_m not in ("je", "jz", "jne", "jnz", "jl", "jnge", "jle", "jng", "jg", "jnle", "jge", "jnl",
                        "jb", "jnae", "jc", "jbe", "jna", "ja", "jnbe", "jae", "jnb", "jnc", "js", "jns"):
            continue
        want_taken = (want_dst == br_op.operands[0].imm)
        # Walk backwards up to 16 executed instructions in the same straight-line block
        # (allowing one preceding mocked callee `call` so we can solve its return value in rax!)
        start = max(0, pos - 16)
        slice_pcs = parent_trace[start:pos]
        clean = []
        for pc in reversed(slice_pcs):
            op = op_by_pc.get(pc)
            if not op or op.mnemonic.startswith("j") or op.mnemonic == "ret":
                break
            if op.mnemonic == "call":
                # Keep direct calls to known mocked callees, then stop walking further back
                if op.operands and op.operands[0].type == 2 and op.operands[0].imm in ref.mock_addrs:
                    clean.append(op)
                break
            clean.append(op)
        clean.reverse()
        if not clean:
            continue

        # Float comparison fast-path: ucomiss/vucomiss/comiss/vcomiss/ucomisd/vucomisd
        last_op = clean[-1]
        if last_op.mnemonic in ("ucomiss", "vucomiss", "comiss", "vcomiss", "ucomisd", "vucomisd", "comisd", "vcomisd"):
            fl_types = [t for t in ref.sig["args"] if t in FLOAT_BITS]
            is_f64 = last_op.mnemonic.endswith("sd")
            probe_vals = (
                [struct.unpack("<Q", struct.pack("<d", v))[0] for v in (-100.0, -1.0, 0.0, 1.0, 100.0)]
                if is_f64 else
                [struct.unpack("<I", struct.pack("<f", v))[0] for v in (-100.0, -1.0, 0.0, 1.0, 100.0)]
            )
            # Check if any operand is an xmm arg register or a writable memory float
            fl_idx = None
            mem_target = None
            for operand in last_op.operands:
                if operand.type == 1:
                    rn = last_op.reg_name(operand.reg)
                    if rn.startswith("xmm") and rn[3:].isdigit():
                        k = int(rn[3:])
                        if k < len(fl_types):
                            fl_idx = k
                elif operand.type == 3 and not operand.mem.index and operand.mem.base:
                    bn = last_op.reg_name(operand.mem.base)
                    canon = GP_MAP.get(bn, (None,))[0]
                    if canon and canon in ptr_bases:
                        maddr = ptr_bases[canon] + operand.mem.disp
                        w = 8 if is_f64 else 4
                        if maddr not in links and maddr not in slot_by_addr and _writable_addr(maddr, w):
                            mem_target = (maddr, w)
            if fl_idx is not None:
                tried += 1
                for pv in probe_vals:
                    results.append((("z3f", src_pc, want_dst, fl_idx, pv), (parent_case, None, None, None, {fl_idx: pv})))
                continue
            if mem_target is not None:
                tried += 1
                maddr, w = mem_target
                for pv in probe_vals:
                    results.append((("z3fm", src_pc, want_dst, maddr, pv), (parent_case, [[maddr, w, pv]], None, None, None)))
                continue

        tried += 1
        sym_args = {}   # j -> z3.BitVec(64)
        sym_mems = {}   # (addr, width) -> z3.BitVec(64)
        sym_mocks = {}  # slot_idx -> z3.BitVec(64)
        regs = {}       # canonical GP name -> z3.BitVec(64)

        def get_reg(rname, size_bytes):
            canon = GP_MAP.get(rname, (None,))[0]
            if not canon:
                return None
            if canon not in regs:
                if canon in gp_reg_to_arg:
                    j, t = gp_reg_to_arg[canon]
                    v = z3.BitVec(f"arg_{j}", 64)
                    sym_args[j] = (v, INT_BITS[t])
                    regs[canon] = v
                elif canon in ptr_bases:
                    regs[canon] = z3.BitVecVal(ptr_bases[canon], 64)
                else:
                    return None
            val = regs[canon]
            bits = size_bytes * 8
            if bits < 64:
                return z3.ZeroExt(64 - bits, z3.Extract(bits - 1, 0, val))
            return val

        def set_reg(rname, size_bytes, val):
            canon = GP_MAP.get(rname, (None,))[0]
            if not canon or val is None:
                return
            if size_bytes == 4:
                regs[canon] = z3.ZeroExt(32, z3.Extract(31, 0, val))
            elif size_bytes == 8:
                regs[canon] = val
            else:
                bits = size_bytes * 8
                prev = regs.get(canon, z3.BitVecVal(0, 64))
                regs[canon] = (prev & z3.BitVecVal(~((1 << bits) - 1) & ((1 << 64) - 1), 64)) | z3.ZeroExt(64 - bits, z3.Extract(bits - 1, 0, val))

        def eval_mem_addr(op, mop):
            if mop.mem.index:
                return None
            if not mop.mem.base:
                return mop.mem.disp
            bn = op.reg_name(mop.mem.base)
            canon = GP_MAP.get(bn, (None,))[0]
            if canon and canon in ptr_bases:
                return ptr_bases[canon] + mop.mem.disp
            return None

        def read_op(op, a):
            if a.type == 1:
                return get_reg(op.reg_name(a.reg), a.size)
            if a.type == 2:
                return z3.BitVecVal(a.imm & ((1 << 64) - 1), 64)
            if a.type == 3:
                maddr = eval_mem_addr(op, a)
                if maddr is None or maddr in links or maddr in slot_by_addr or not _writable_addr(maddr, a.size):
                    return None
                key = (maddr, a.size)
                if key not in sym_mems:
                    v = z3.BitVec(f"mem_{maddr:x}_{a.size}", 64)
                    sym_mems[key] = v
                bits = a.size * 8
                v = sym_mems[key]
                return z3.ZeroExt(64 - bits, z3.Extract(bits - 1, 0, v)) if bits < 64 else v
            return None

        flags_cmp = None  # ("cmp"|"test", lhs_bv, rhs_bv, bits)
        for op in clean:
            m = op.mnemonic
            a = op.operands
            if m == "call" and a and a[0].type == 2 and a[0].imm in ref.mock_addrs:
                slot_idx, _is_imp = ref.mock_addrs[a[0].imm]
                v = z3.BitVec(f"mock_{slot_idx}", 64)
                sym_mocks[slot_idx] = v
                regs["rax"] = v
            elif m == "mov" and len(a) == 2 and a[0].type == 1:
                set_reg(op.reg_name(a[0].reg), a[0].size, read_op(op, a[1]))
            elif m == "movzx" and len(a) == 2 and a[0].type == 1:
                v = read_op(op, a[1])
                if v is not None:
                    bits = a[1].size * 8
                    v = z3.ZeroExt(64 - bits, z3.Extract(bits - 1, 0, v))
                set_reg(op.reg_name(a[0].reg), a[0].size, v)
            elif m in ("movsx", "movsxd") and len(a) == 2 and a[0].type == 1:
                v = read_op(op, a[1])
                if v is not None:
                    bits = a[1].size * 8
                    v = z3.SignExt(64 - bits, z3.Extract(bits - 1, 0, v))
                set_reg(op.reg_name(a[0].reg), a[0].size, v)
            elif m == "lea" and len(a) == 2 and a[0].type == 1 and a[1].type == 3:
                mop = a[1]
                res = z3.BitVecVal(mop.mem.disp & ((1 << 64) - 1), 64)
                ok_lea = True
                if mop.mem.base:
                    bv = get_reg(op.reg_name(mop.mem.base), 8)
                    if bv is None:
                        ok_lea = False
                    else:
                        res = res + bv
                if ok_lea and mop.mem.index:
                    iv = get_reg(op.reg_name(mop.mem.index), 8)
                    if iv is None:
                        ok_lea = False
                    else:
                        res = res + iv * z3.BitVecVal(mop.mem.scale or 1, 64)
                if ok_lea:
                    set_reg(op.reg_name(a[0].reg), a[0].size, res)
            elif m in ("add", "sub", "and", "or", "xor", "shl", "shr", "sar", "imul") and len(a) == 2 and a[0].type == 1:
                v0 = read_op(op, a[0])
                v1 = read_op(op, a[1])
                if v0 is not None and v1 is not None:
                    bits = a[0].size * 8
                    x = z3.Extract(bits - 1, 0, v0)
                    y = z3.Extract(bits - 1, 0, v1)
                    if m == "add": r = x + y
                    elif m == "sub": r = x - y
                    elif m == "and": r = x & y
                    elif m == "or": r = x | y
                    elif m == "xor": r = x ^ y
                    elif m == "shl": r = x << (y & (bits - 1))
                    elif m == "shr": r = z3.LShR(x, y & (bits - 1))
                    elif m == "sar": r = x >> (y & (bits - 1))
                    else: r = x * y
                    r64 = z3.ZeroExt(64 - bits, r) if bits < 64 else r
                    set_reg(op.reg_name(a[0].reg), a[0].size, r64)
                    if m in ("add", "sub", "and", "or", "xor"):
                        flags_cmp = ("cmp", r, z3.BitVecVal(0, bits), bits)
            elif m in ("inc", "dec", "neg", "not") and len(a) == 1 and a[0].type == 1:
                v0 = read_op(op, a[0])
                if v0 is not None:
                    bits = a[0].size * 8
                    x = z3.Extract(bits - 1, 0, v0)
                    r = x + 1 if m == "inc" else (x - 1 if m == "dec" else (-x if m == "neg" else ~x))
                    r64 = z3.ZeroExt(64 - bits, r) if bits < 64 else r
                    set_reg(op.reg_name(a[0].reg), a[0].size, r64)
                    if m in ("inc", "dec", "neg"):
                        flags_cmp = ("cmp", r, z3.BitVecVal(0, bits), bits)
            elif m == "cmp" and len(a) == 2:
                v0 = read_op(op, a[0])
                v1 = read_op(op, a[1])
                if v0 is not None and v1 is not None:
                    bits = a[0].size * 8
                    flags_cmp = ("cmp", z3.Extract(bits - 1, 0, v0), z3.Extract(bits - 1, 0, v1), bits)
            elif m == "test" and len(a) == 2:
                v0 = read_op(op, a[0])
                v1 = read_op(op, a[1])
                if v0 is not None and v1 is not None:
                    bits = a[0].size * 8
                    flags_cmp = ("test", z3.Extract(bits - 1, 0, v0), z3.Extract(bits - 1, 0, v1), bits)

        if flags_cmp is None or (not sym_args and not sym_mems and not sym_mocks):
            continue
        fkind, lhs, rhs, bits = flags_cmp
        if fkind == "test":
            res_and = lhs & rhs
            zero = z3.BitVecVal(0, bits)
            cond = {
                "je": res_and == zero, "jz": res_and == zero,
                "jne": res_and != zero, "jnz": res_and != zero,
                "js": res_and < zero, "jns": res_and >= zero,
                "jle": res_and <= zero, "jng": res_and <= zero,
                "jg": res_and > zero, "jnle": res_and > zero,
            }.get(br_m)
        else:
            cond = {
                "je": lhs == rhs, "jz": lhs == rhs,
                "jne": lhs != rhs, "jnz": lhs != rhs,
                "jl": lhs < rhs, "jnge": lhs < rhs,
                "jle": lhs <= rhs, "jng": lhs <= rhs,
                "jg": lhs > rhs, "jnle": lhs > rhs,
                "jge": lhs >= rhs, "jnl": lhs >= rhs,
                "jb": z3.ULT(lhs, rhs), "jnae": z3.ULT(lhs, rhs), "jc": z3.ULT(lhs, rhs),
                "jbe": z3.ULE(lhs, rhs), "jna": z3.ULE(lhs, rhs),
                "ja": z3.UGT(lhs, rhs), "jnbe": z3.UGT(lhs, rhs),
                "jae": z3.UGE(lhs, rhs), "jnb": z3.UGE(lhs, rhs), "jnc": z3.UGE(lhs, rhs),
                "js": (lhs - rhs) < z3.BitVecVal(0, bits),
                "jns": (lhs - rhs) >= z3.BitVecVal(0, bits),
            }.get(br_m)
        if cond is None:
            continue

        solver = z3.Solver()
        solver.set("timeout", 100)
        for j, (bv, wbits) in sym_args.items():
            if wbits < 64:
                solver.add(z3.Extract(63, wbits, bv) == 0)
        for (maddr, mw), bv in sym_mems.items():
            if mw < 8:
                solver.add(z3.Extract(63, mw * 8, bv) == 0)
        solver.add(cond if want_taken else z3.Not(cond))
        if solver.check() == z3.sat:
            model = solver.model()
            ov_args = {}
            for j, (bv, wbits) in sym_args.items():
                val = model.evaluate(bv, model_completion=True)
                if z3.is_bv_value(val):
                    ov_args[j] = val.as_long() & ((1 << wbits) - 1)
            ov_writes = []
            for (maddr, mw), bv in sym_mems.items():
                val = model.evaluate(bv, model_completion=True)
                if z3.is_bv_value(val):
                    ov_writes.append([maddr, mw, val.as_long() & ((1 << (8 * mw)) - 1)])
            ov_tramp = {}
            for slot_idx, bv in sym_mocks.items():
                val = model.evaluate(bv, model_completion=True)
                if z3.is_bv_value(val):
                    ov_tramp[str(slot_idx)] = val.as_long() & ((1 << 64) - 1)
            if ov_args or ov_writes or ov_tramp:
                results.append((("z3", src_pc, want_dst), (parent_case, ov_writes or None, ov_tramp or None, ov_args or None, None)))
    return results


def discover10(ref, spec, required, edges, cmov_wanted, root_ops):
    """Gen-10 discovery: runs gen-9 discovery plus Z3 concolic branch flipping when edges remain uncovered."""
    selected, slots, rel_fields = g9.discover9(ref, spec, required, edges, cmov_wanted)
    if z3 is None or not selected:
        return selected, slots, rel_fields

    # Measure coverage reached so far
    seen = set()
    taken = set()
    cmov_seen = set()
    selected_traces = []
    for case in selected:
        try:
            ref.play(case, poison=31, observe=False)
        except (UcError, ValueError):
            selected_traces.append([])
            continue
        tr = list(ref.trace_log)
        selected_traces.append(tr)
        seen.update(tr)
        taken.update(set(zip(tr, tr[1:])) & edges)
        cmov_seen.update(ref.cmov_hits & cmov_wanted)

    missing_edges = edges - taken
    if not missing_edges:
        return selected, slots, rel_fields

    # Build lightweight helpers for Z3 frontier solving
    op_by_pc = {o.address: o for o in root_ops}
    gp_types = [t for t in ref.sig["args"] if t not in FLOAT_BITS]
    slot_by_addr = {sl["addr"]: k for k, sl in enumerate(slots) if sl.get("kind", "indirect") == "indirect"}
    links = {}
    for c in selected:
        for w in c["writes"]:
            if w[1] == 8 and ARENA_BASE <= w[2] < ARENA_BASE + MAX_OBJECTS * OBJ_STRIDE:
                links[w[0]] = w[2]

    def _writable_addr(addr, width):
        page = addr & ~4095
        if ref.uses_tls and TLS_DATA_BASE <= addr <= TLS_DATA_BASE + TLS_DATA_SIZE - width:
            return True
        return page in ref.arena_pages or (page in ref.global_pages and ref.global_pages[page][1])

    # Try up to 2 rounds of Z3 concolic solving on frontier cases
    for _round in range(2):
        missing_edges = edges - taken
        if not missing_edges or len(selected) >= 128:
            break
        missing_pcs = {s for s, _ in missing_edges}
        proposals = []
        seen_keys = set()
        for parent, tr in zip(selected, selected_traces):
            if not (set(tr) & missing_pcs):
                continue
            for key, item in _z3_solve_branch_flips(
                ref, op_by_pc, parent, tr, missing_edges, gp_types, rel_fields, links, slot_by_addr, _writable_addr
            ):
                if key not in seen_keys:
                    seen_keys.add(key)
                    proposals.append(item)
            if len(proposals) >= 12:
                break
        if not proposals:
            break
        added_any = False
        for parent, ov_w, ov_t, ov_a, ov_f in proposals:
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
            case = dict(
                seed=parent["seed"],
                zero_bg=parent["zero_bg"],
                global_mode=parent["global_mode"],
                args=args,
                floats=floats,
                writes=writes,
                tramp_rets=tramp_rets,
            )
            try:
                out, _ = ref.play(case, poison=31, observe=False)
                tr = list(ref.trace_log)
                hits = set(zip(tr, tr[1:])) & edges
                chits = ref.cmov_hits & cmov_wanted
                if not ((hits - taken) or ((set(tr) & required) - seen) or (chits - cmov_seen)):
                    continue
                out2, _ = ref.play(case, poison=799, observe=False, invert_stack=True)
                if out2 != out or ref.trace_log != tr:
                    continue
                seen.update(tr)
                taken.update(hits)
                cmov_seen.update(chits)
                selected.append(case)
                selected_traces.append(tr)
                added_any = True
            except (UcError, ValueError):
                continue
        if not added_any:
            break

    return selected, slots, rel_fields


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

    ref = Guest10(image, built, None)
    if "cases" in spec:
        cov = spec["coverage"]
        gs._setup_guest_from_spec(ref, spec)
        cases = spec["cases"]
        slots_meta = cov["indirect_slots"]
        mocks_meta = cov.get("mock_slots", [])
        rel_fields = cov.get("discovered_fields", [])
    else:
        cases, slots, rel_fields = discover10(ref, built, required, edges, cmov_wanted, root_ops)
        slots_meta = [dict(id=k, widths=sl["widths"]) for k, sl in enumerate(slots) if sl.get("kind", "indirect") == "indirect"]
        mocks_meta = [
            dict(id=k, name=sl["name"], address=sl["addr"], widths=sl["widths"], is_import=sl.get("is_import", False))
            for k, sl in enumerate(slots)
            if sl.get("kind") == "mock"
        ]

    rust = None
    if lib:
        rust = Guest10(image, built, lib)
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
                MED_PARTIAL_MIN_SIZE <= spec["size"] < g9.PARTIAL_MIN_SIZE
                and len(cases) >= MED_PARTIAL_MIN_CASES
                and (visited_req / total_req) >= MED_PARTIAL_MIN_INSN_RATIO
                and (total_edges == 0 or (covered_edges / total_edges) >= MED_PARTIAL_MIN_EDGE_RATIO)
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
    require("cases" in spec and "coverage" in spec, "Stress replay requires a materialized generation-10 fixture")
    ref = Guest10(image, spec, None)
    rust = Guest10(image, spec, lib)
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
            if width == 8 and (ARENA_BASE <= val < ARENA_BASE + MAX_OBJECTS * OBJ_STRIDE or TRAMPOLINE_BASE <= val < TRAMPOLINE_BASE + 0x100000):
                writes.append([addr, width, val])
            elif rng.random() < 0.4:
                writes.append([addr, width, rng.getrandbits(8 * width)])
            else:
                writes.append([addr, width, val])
        tramp_rets = {}
        for k, v in src["tramp_rets"].items():
            if isinstance(v, list):
                tramp_rets[k] = list(v)
            elif ARENA_BASE <= v < ARENA_BASE + MAX_OBJECTS * OBJ_STRIDE:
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
        gs._check_stack_snaps(snaps1, snaps2, rust.event_stack_snaps, f"Stress mismatch in calls, fuzz case {i}")
        tested += 1

    return dict(tested=tested, requested=count)


def mixed_replay(image, spec, replacements):
    require("cases" in spec and "coverage" in spec, "Mixed replay requires a materialized generation-10 fixture")
    require(replacements, "No Rust replacements selected")
    for rname in replacements:
        require(rname in spec["routines"], f"Unknown routine in spec: {rname}")

    ref = Guest10(image, spec, None)
    mix = Guest10(image, spec, None, replacements=replacements)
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
        generation=10,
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
