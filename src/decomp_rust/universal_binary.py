"""Universal x86-64 binary loader (ELF64, PE32+, Mach-O 64), ABI specs, and intrinsic library.

Standalone module (zero edits to elf_image.py or gen6..gen13) enabling generation-14
synthesis to target any x86-64 executable or shared library across Linux/PS4 (ELF64),
Windows (PE32+), and macOS (Mach-O 64).
"""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
import hashlib
import math
import re
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from unicorn import x86_const as X

if __package__:
    from . import elf_image, ps4_nids
else:
    import elf_image, ps4_nids

HEX_SYMBOL = re.compile(r"func_([0-9A-Fa-f]{4,16})")


# ---------------------------------------------------------------------------
# Universal x86-64 Calling Conventions (System V AMD64 & Microsoft x64/Win64)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ABISpec:
    name: str
    gp_arg_names: tuple[str, ...]
    gp_arg_uc: tuple[int, ...]
    xmm_arg_count: int
    callee_saved_uc: tuple[int, ...]
    callee_saved_xmm: tuple[int, ...]
    shadow_space: int
    tls_segment: str  # "fs" or "gs"
    int_ret_uc: tuple[int, ...]
    fp_ret_uc: tuple[int, ...]


SYSV_AMD64 = ABISpec(
    name="sysv_amd64",
    gp_arg_names=("rdi", "rsi", "rdx", "rcx", "r8", "r9"),
    gp_arg_uc=(
        X.UC_X86_REG_RDI, X.UC_X86_REG_RSI, X.UC_X86_REG_RDX,
        X.UC_X86_REG_RCX, X.UC_X86_REG_R8, X.UC_X86_REG_R9,
    ),
    xmm_arg_count=8,
    callee_saved_uc=(
        X.UC_X86_REG_RBX, X.UC_X86_REG_RBP,
        X.UC_X86_REG_R12, X.UC_X86_REG_R13, X.UC_X86_REG_R14, X.UC_X86_REG_R15,
    ),
    callee_saved_xmm=(),
    shadow_space=0,
    tls_segment="fs",
    int_ret_uc=(X.UC_X86_REG_RAX, X.UC_X86_REG_RDX),
    fp_ret_uc=(X.UC_X86_REG_XMM0, X.UC_X86_REG_XMM1),
)

WIN64_ABI = ABISpec(
    name="win64",
    gp_arg_names=("rcx", "rdx", "r8", "r9"),
    gp_arg_uc=(X.UC_X86_REG_RCX, X.UC_X86_REG_RDX, X.UC_X86_REG_R8, X.UC_X86_REG_R9),
    xmm_arg_count=4,
    callee_saved_uc=(
        X.UC_X86_REG_RBX, X.UC_X86_REG_RBP, X.UC_X86_REG_RDI, X.UC_X86_REG_RSI,
        X.UC_X86_REG_R12, X.UC_X86_REG_R13, X.UC_X86_REG_R14, X.UC_X86_REG_R15,
    ),
    callee_saved_xmm=(
        X.UC_X86_REG_XMM6, X.UC_X86_REG_XMM7, X.UC_X86_REG_XMM8, X.UC_X86_REG_XMM9,
        X.UC_X86_REG_XMM10, X.UC_X86_REG_XMM11, X.UC_X86_REG_XMM12, X.UC_X86_REG_XMM13,
        X.UC_X86_REG_XMM14, X.UC_X86_REG_XMM15,
    ),
    shadow_space=32,
    tls_segment="gs",
    int_ret_uc=(X.UC_X86_REG_RAX,),
    fp_ret_uc=(X.UC_X86_REG_XMM0,),
)


# ---------------------------------------------------------------------------
# Universal Standard Intrinsic Library (libc, libm, C++ ABI, WinCRT)
# ---------------------------------------------------------------------------

MEM_INTRINSICS = frozenset({
    "memset", "memcpy", "memmove", "memcmp", "bcmp", "memchr", "bzero",
    "strlen", "strnlen", "strcmp", "strncmp", "strcasecmp", "strncasecmp",
    "_stricmp", "_strnicmp", "strchr", "strrchr", "strcpy", "strncpy", "strcat",
})

MATH_F32_UNARY = {
    "fabsf": abs,
    "sqrtf": lambda x: math.sqrt(x) if x >= 0.0 else float("nan"),
    "sinf": math.sin,
    "cosf": math.cos,
    "tanf": math.tan,
    "asinf": lambda x: math.asin(x) if -1.0 <= x <= 1.0 else float("nan"),
    "acosf": lambda x: math.acos(x) if -1.0 <= x <= 1.0 else float("nan"),
    "atanf": math.atan,
    "sinhf": lambda x: math.sinh(x) if abs(x) < 88.0 else math.copysign(float("inf"), x),
    "coshf": lambda x: math.cosh(x) if abs(x) < 88.0 else float("inf"),
    "tanhf": math.tanh,
    "expf": lambda x: math.exp(x) if x < 88.0 else float("inf"),
    "exp2f": lambda x: math.pow(2.0, x) if x < 127.0 else float("inf"),
    "logf": lambda x: math.log(x) if x > 0.0 else (float("-inf") if x == 0.0 else float("nan")),
    "log2f": lambda x: math.log2(x) if x > 0.0 else (float("-inf") if x == 0.0 else float("nan")),
    "log10f": lambda x: math.log10(x) if x > 0.0 else (float("-inf") if x == 0.0 else float("nan")),
    "floorf": lambda x: float(math.floor(x)) if math.isfinite(x) else x,
    "ceilf": lambda x: float(math.ceil(x)) if math.isfinite(x) else x,
    "truncf": lambda x: float(math.trunc(x)) if math.isfinite(x) else x,
    "roundf": lambda x: math.copysign(math.floor(abs(x) + 0.5), x) if math.isfinite(x) else x,
    "cbrtf": lambda x: math.copysign(abs(x) ** (1.0 / 3.0), x) if math.isfinite(x) else x,
}

MATH_F64_UNARY = {
    "fabs": abs,
    "sqrt": lambda x: math.sqrt(x) if x >= 0.0 else float("nan"),
    "sin": math.sin,
    "cos": math.cos,
    "tan": math.tan,
    "asin": lambda x: math.asin(x) if -1.0 <= x <= 1.0 else float("nan"),
    "acos": lambda x: math.acos(x) if -1.0 <= x <= 1.0 else float("nan"),
    "atan": math.atan,
    "sinh": lambda x: math.sinh(x) if abs(x) < 709.0 else math.copysign(float("inf"), x),
    "cosh": lambda x: math.cosh(x) if abs(x) < 709.0 else float("inf"),
    "tanh": math.tanh,
    "exp": lambda x: math.exp(x) if x < 709.0 else float("inf"),
    "exp2": lambda x: math.pow(2.0, x) if x < 1023.0 else float("inf"),
    "log": lambda x: math.log(x) if x > 0.0 else (float("-inf") if x == 0.0 else float("nan")),
    "log2": lambda x: math.log2(x) if x > 0.0 else (float("-inf") if x == 0.0 else float("nan")),
    "log10": lambda x: math.log10(x) if x > 0.0 else (float("-inf") if x == 0.0 else float("nan")),
    "floor": lambda x: float(math.floor(x)) if math.isfinite(x) else x,
    "ceil": lambda x: float(math.ceil(x)) if math.isfinite(x) else x,
    "trunc": lambda x: float(math.trunc(x)) if math.isfinite(x) else x,
    "round": lambda x: math.copysign(math.floor(abs(x) + 0.5), x) if math.isfinite(x) else x,
    "cbrt": lambda x: math.copysign(abs(x) ** (1.0 / 3.0), x) if math.isfinite(x) else x,
}

MATH_F32_BINARY = {
    "atan2f": math.atan2,
    "powf": lambda a, b: _safe_pow(a, b, 128.0),
    "fmodf": lambda a, b: math.fmod(a, b) if (b != 0.0 and math.isfinite(a) and math.isfinite(b)) else float("nan"),
    "fminf": lambda a, b: b if math.isnan(a) else (a if math.isnan(b) else min(a, b)),
    "fmaxf": lambda a, b: b if math.isnan(a) else (a if math.isnan(b) else max(a, b)),
    "copysignf": math.copysign,
    "hypotf": math.hypot,
}

MATH_F64_BINARY = {
    "atan2": math.atan2,
    "pow": lambda a, b: _safe_pow(a, b, 1024.0),
    "fmod": lambda a, b: math.fmod(a, b) if (b != 0.0 and math.isfinite(a) and math.isfinite(b)) else float("nan"),
    "fmin": lambda a, b: b if math.isnan(a) else (a if math.isnan(b) else min(a, b)),
    "fmax": lambda a, b: b if math.isnan(a) else (a if math.isnan(b) else max(a, b)),
    "copysign": math.copysign,
    "hypot": math.hypot,
}

INT_SCALAR_INTRINSICS = frozenset({
    "abs", "labs", "llabs", "tolower", "toupper", "isdigit", "isalpha", "isspace",
    "isalnum", "isxdigit", "isprint", "islower", "isupper",
})

ALL_UNIVERSAL_INTRINSICS = (
    MEM_INTRINSICS
    | frozenset(MATH_F32_UNARY)
    | frozenset(MATH_F64_UNARY)
    | frozenset(MATH_F32_BINARY)
    | frozenset(MATH_F64_BINARY)
    | frozenset({"fmaf", "fma", "ldexpf", "ldexp"})
    | INT_SCALAR_INTRINSICS
)

# Canonicalize platform-prefixed import names (macOS leading `_`, glibc `__`, WinCRT `_`)
_INTRINSIC_ALIASES = {
    "_memset": "memset", "__memset_chk": "memset",
    "_memcpy": "memcpy", "__memcpy_chk": "memcpy",
    "_memmove": "memmove", "__memmove_chk": "memmove",
    "_memcmp": "memcmp", "_strlen": "strlen", "_strcmp": "strcmp", "_strncmp": "strncmp",
    "_strchr": "strchr", "_strrchr": "strrchr", "_memchr": "memchr",
    "_strcpy": "strcpy", "_strncpy": "strncpy", "_strcat": "strcat",
    "_stricmp": "strcasecmp", "_strnicmp": "strncasecmp",
    "__builtin_memset": "memset", "__builtin_memcpy": "memcpy",
}


def canonical_intrinsic_name(sym: str | None) -> str | None:
    if not sym:
        return None
    s = sym.strip()
    if s in ALL_UNIVERSAL_INTRINSICS:
        return s
    if s in _INTRINSIC_ALIASES:
        return _INTRINSIC_ALIASES[s]
    if s.startswith("_") and s[1:] in ALL_UNIVERSAL_INTRINSICS:
        return s[1:]
    return None


def _safe_pow(a: float, b: float, max_exp: float) -> float:
    try:
        if math.isnan(a) or math.isnan(b):
            return float("nan")
        if b == 0.0:
            return 1.0
        if a == 0.0:
            return 0.0 if b > 0.0 else float("inf")
        if a < 0.0 and not b.is_integer():
            return float("nan")
        val = math.pow(a, b)
        if not math.isfinite(val):
            return val
        return val
    except (ValueError, OverflowError):
        return float("inf") if b > 0.0 else 0.0


def _f32_to_u32(val: float) -> int:
    try:
        return struct.unpack("<I", struct.pack("<f", val))[0]
    except OverflowError:
        return struct.unpack("<I", struct.pack("<f", math.copysign(float("inf"), val)))[0]


def _f64_to_u64(val: float) -> int:
    try:
        return struct.unpack("<Q", struct.pack("<d", val))[0]
    except OverflowError:
        return struct.unpack("<Q", struct.pack("<d", math.copysign(float("inf"), val)))[0]


def emulate_universal_intrinsic(guest, kind: str, abi: ABISpec = SYSV_AMD64) -> bool:
    """Execute a deterministic standard intrinsic directly inside Unicorn. Returns True if handled."""
    vm = guest.vm
    a0 = vm.reg_read(abi.gp_arg_uc[0])
    a1 = vm.reg_read(abi.gp_arg_uc[1])
    a2 = vm.reg_read(abi.gp_arg_uc[2])
    ensure = getattr(guest, "_ensure_span", None)

    def _span(addr: int, n: int):
        if ensure and n > 0:
            ensure(addr, n)

    if kind == "memset":
        n = a2 & 0xFFFFFFFFFFFFFFFF
        if n > 65536:
            raise ValueError("Oversize memset")
        if n:
            _span(a0, n)
            vm.mem_write(a0, bytes([a1 & 0xFF]) * n)
        vm.reg_write(X.UC_X86_REG_RAX, a0)
        return True
    if kind == "bzero":
        n = a1 & 0xFFFFFFFFFFFFFFFF
        if n > 65536:
            raise ValueError("Oversize bzero")
        if n:
            _span(a0, n)
            vm.mem_write(a0, bytes(n))
        return True
    if kind in ("memcpy", "memmove"):
        n = a2 & 0xFFFFFFFFFFFFFFFF
        if n > 65536:
            raise ValueError(f"Oversize {kind}")
        if n:
            _span(a1, n)
            _span(a0, n)
            vm.mem_write(a0, bytes(vm.mem_read(a1, n)))
        vm.reg_write(X.UC_X86_REG_RAX, a0)
        return True
    if kind in ("memcmp", "bcmp"):
        n = a2 & 0xFFFFFFFFFFFFFFFF
        if n > 65536:
            raise ValueError(f"Oversize {kind}")
        if n:
            _span(a0, n)
            _span(a1, n)
            ba = bytes(vm.mem_read(a0, n))
            bb = bytes(vm.mem_read(a1, n))
            ret = 0
            for x, y in zip(ba, bb):
                if x != y:
                    ret = (x - y) & 0xFFFFFFFF
                    break
        else:
            ret = 0
        vm.reg_write(X.UC_X86_REG_RAX, ret)
        return True
    if kind == "memchr":
        n = min(a2 & 0xFFFFFFFFFFFFFFFF, 65536)
        ch = a1 & 0xFF
        ret = 0
        if n:
            _span(a0, n)
            buf = bytes(vm.mem_read(a0, n))
            idx = buf.find(bytes([ch]))
            if idx >= 0:
                ret = a0 + idx
        vm.reg_write(X.UC_X86_REG_RAX, ret)
        return True
    if kind in ("strlen", "strnlen"):
        limit = 4096 if kind == "strlen" else min(a1 & 0xFFFFFFFFFFFFFFFF, 4096)
        n = 0
        while n < limit:
            if n == 0 or ((a0 + n) & 4095) == 0:
                _span(a0 + n, 1)
            if vm.mem_read(a0 + n, 1)[0] == 0:
                break
            n += 1
        vm.reg_write(X.UC_X86_REG_RAX, n)
        return True
    if kind in ("strcmp", "strncmp", "strcasecmp", "strncasecmp"):
        limit = 4096 if kind in ("strcmp", "strcasecmp") else min(a2 & 0xFFFFFFFFFFFFFFFF, 4096)
        ci = "case" in kind
        ret = 0
        for i in range(limit):
            if i == 0 or ((a0 + i) & 4095) == 0:
                _span(a0 + i, 1)
            if i == 0 or ((a1 + i) & 4095) == 0:
                _span(a1 + i, 1)
            c1 = vm.mem_read(a0 + i, 1)[0]
            c2 = vm.mem_read(a1 + i, 1)[0]
            if ci:
                if 65 <= c1 <= 90:
                    c1 += 32
                if 65 <= c2 <= 90:
                    c2 += 32
            if c1 != c2:
                ret = (c1 - c2) & 0xFFFFFFFF
                break
            if c1 == 0:
                break
        vm.reg_write(X.UC_X86_REG_RAX, ret)
        return True
    if kind in ("strchr", "strrchr"):
        ch = a1 & 0xFF
        ret = 0
        for i in range(4096):
            if i == 0 or ((a0 + i) & 4095) == 0:
                _span(a0 + i, 1)
            c = vm.mem_read(a0 + i, 1)[0]
            if c == ch:
                ret = a0 + i
                if kind == "strchr":
                    break
            if c == 0:
                break
        vm.reg_write(X.UC_X86_REG_RAX, ret)
        return True
    if kind in ("strcpy", "strncpy"):
        limit = 4096 if kind == "strcpy" else min(a2 & 0xFFFFFFFFFFFFFFFF, 4096)
        i = 0
        while i < limit:
            if i == 0 or ((a1 + i) & 4095) == 0:
                _span(a1 + i, 1)
            if i == 0 or ((a0 + i) & 4095) == 0:
                _span(a0 + i, 1)
            c = vm.mem_read(a1 + i, 1)[0]
            vm.mem_write(a0 + i, bytes([c]))
            i += 1
            if c == 0:
                break
        if kind == "strncpy":
            while i < limit:
                if ((a0 + i) & 4095) == 0:
                    _span(a0 + i, 1)
                vm.mem_write(a0 + i, b"\x00")
                i += 1
        vm.reg_write(X.UC_X86_REG_RAX, a0)
        return True
    if kind == "strcat":
        dlen = 0
        while dlen < 4096:
            if dlen == 0 or ((a0 + dlen) & 4095) == 0:
                _span(a0 + dlen, 1)
            if vm.mem_read(a0 + dlen, 1)[0] == 0:
                break
            dlen += 1
        for i in range(4096):
            if i == 0 or ((a1 + i) & 4095) == 0:
                _span(a1 + i, 1)
            if i == 0 or ((a0 + dlen + i) & 4095) == 0:
                _span(a0 + dlen + i, 1)
            c = vm.mem_read(a1 + i, 1)[0]
            vm.mem_write(a0 + dlen + i, bytes([c]))
            if c == 0:
                break
        vm.reg_write(X.UC_X86_REG_RAX, a0)
        return True

    if kind in MATH_F32_UNARY:
        x = struct.unpack("<f", struct.pack("<I", vm.reg_read(X.UC_X86_REG_XMM0) & 0xFFFFFFFF))[0]
        vm.reg_write(X.UC_X86_REG_XMM0, _f32_to_u32(MATH_F32_UNARY[kind](x)))
        return True
    if kind in MATH_F64_UNARY:
        x = struct.unpack("<d", struct.pack("<Q", vm.reg_read(X.UC_X86_REG_XMM0) & 0xFFFFFFFFFFFFFFFF))[0]
        vm.reg_write(X.UC_X86_REG_XMM0, _f64_to_u64(MATH_F64_UNARY[kind](x)))
        return True
    if kind in MATH_F32_BINARY:
        x = struct.unpack("<f", struct.pack("<I", vm.reg_read(X.UC_X86_REG_XMM0) & 0xFFFFFFFF))[0]
        y = struct.unpack("<f", struct.pack("<I", vm.reg_read(X.UC_X86_REG_XMM1) & 0xFFFFFFFF))[0]
        vm.reg_write(X.UC_X86_REG_XMM0, _f32_to_u32(MATH_F32_BINARY[kind](x, y)))
        return True
    if kind in MATH_F64_BINARY:
        x = struct.unpack("<d", struct.pack("<Q", vm.reg_read(X.UC_X86_REG_XMM0) & 0xFFFFFFFFFFFFFFFF))[0]
        y = struct.unpack("<d", struct.pack("<Q", vm.reg_read(X.UC_X86_REG_XMM1) & 0xFFFFFFFFFFFFFFFF))[0]
        vm.reg_write(X.UC_X86_REG_XMM0, _f64_to_u64(MATH_F64_BINARY[kind](x, y)))
        return True
    if kind == "fmaf":
        x = struct.unpack("<f", struct.pack("<I", vm.reg_read(X.UC_X86_REG_XMM0) & 0xFFFFFFFF))[0]
        y = struct.unpack("<f", struct.pack("<I", vm.reg_read(X.UC_X86_REG_XMM1) & 0xFFFFFFFF))[0]
        z = struct.unpack("<f", struct.pack("<I", vm.reg_read(X.UC_X86_REG_XMM2) & 0xFFFFFFFF))[0]
        vm.reg_write(X.UC_X86_REG_XMM0, _f32_to_u32(x * y + z))
        return True
    if kind == "fma":
        x = struct.unpack("<d", struct.pack("<Q", vm.reg_read(X.UC_X86_REG_XMM0) & 0xFFFFFFFFFFFFFFFF))[0]
        y = struct.unpack("<d", struct.pack("<Q", vm.reg_read(X.UC_X86_REG_XMM1) & 0xFFFFFFFFFFFFFFFF))[0]
        z = struct.unpack("<d", struct.pack("<Q", vm.reg_read(X.UC_X86_REG_XMM2) & 0xFFFFFFFFFFFFFFFF))[0]
        vm.reg_write(X.UC_X86_REG_XMM0, _f64_to_u64(x * y + z))
        return True
    if kind in ("ldexpf", "ldexp"):
        exp_i = struct.unpack("<i", struct.pack("<I", a0 & 0xFFFFFFFF))[0]
        if kind == "ldexpf":
            x = struct.unpack("<f", struct.pack("<I", vm.reg_read(X.UC_X86_REG_XMM0) & 0xFFFFFFFF))[0]
            try:
                res = math.ldexp(x, exp_i) if math.isfinite(x) else x
            except OverflowError:
                res = math.copysign(float("inf"), x)
            vm.reg_write(X.UC_X86_REG_XMM0, _f32_to_u32(res))
        else:
            x = struct.unpack("<d", struct.pack("<Q", vm.reg_read(X.UC_X86_REG_XMM0) & 0xFFFFFFFFFFFFFFFF))[0]
            try:
                res = math.ldexp(x, exp_i) if math.isfinite(x) else x
            except OverflowError:
                res = math.copysign(float("inf"), x)
            vm.reg_write(X.UC_X86_REG_XMM0, _f64_to_u64(res))
        return True
    if kind == "abs":
        v = struct.unpack("<i", struct.pack("<I", a0 & 0xFFFFFFFF))[0]
        vm.reg_write(X.UC_X86_REG_RAX, (abs(v) & 0xFFFFFFFF))
        return True
    if kind in ("labs", "llabs"):
        v = struct.unpack("<q", struct.pack("<Q", a0 & 0xFFFFFFFFFFFFFFFF))[0]
        vm.reg_write(X.UC_X86_REG_RAX, (abs(v) & 0xFFFFFFFFFFFFFFFF))
        return True
    if kind in ("tolower", "toupper", "isdigit", "isalpha", "isspace", "isalnum", "isxdigit", "isprint", "islower", "isupper"):
        c = a0 & 0xFF
        if kind == "tolower":
            r = c + 32 if 65 <= c <= 90 else c
        elif kind == "toupper":
            r = c - 32 if 97 <= c <= 122 else c
        elif kind == "isdigit":
            r = int(48 <= c <= 57)
        elif kind == "isalpha":
            r = int((65 <= c <= 90) or (97 <= c <= 122))
        elif kind == "isspace":
            r = int(c in (9, 10, 11, 12, 13, 32))
        elif kind == "isalnum":
            r = int((48 <= c <= 57) or (65 <= c <= 90) or (97 <= c <= 122))
        elif kind == "isxdigit":
            r = int((48 <= c <= 57) or (65 <= c <= 70) or (97 <= c <= 102))
        elif kind == "isprint":
            r = int(32 <= c <= 126)
        elif kind == "islower":
            r = int(97 <= c <= 122)
        else:
            r = int(65 <= c <= 90)
        vm.reg_write(X.UC_X86_REG_RAX, r)
        return True
    return False


# ---------------------------------------------------------------------------
# Pure-Python PE32+ (Windows x86-64) & Mach-O 64 (macOS x86-64) Parsers
# ---------------------------------------------------------------------------

class _Segment:
    __slots__ = ("vaddr", "memsz", "raw", "writable", "executable")

    def __init__(self, vaddr: int, memsz: int, raw: bytes, writable: bool, executable: bool):
        self.vaddr = vaddr
        self.memsz = memsz
        self.raw = raw
        self.writable = writable
        self.executable = executable


class PE64Image:
    """Pure-Python x86-64 PE32+ image parser with .pdata unwind boundaries and IAT/EAT."""

    def __init__(self, data: bytes):
        if len(data) < 0x100 or data[:2] != b"MZ":
            raise ValueError("Not a PE image")
        pe_off, = struct.unpack_from("<I", data, 0x3C)
        if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
            raise ValueError("Invalid PE header")
        machine, nsec, _ts, _symp, _nsym, opt_sz, _chars = struct.unpack_from("<HHIIIHH", data, pe_off + 4)
        if machine != 0x8664:
            raise ValueError(f"Unsupported PE machine {machine:#x} (expected AMD64 0x8664)")
        opt_off = pe_off + 24
        magic, = struct.unpack_from("<H", data, opt_off)
        if magic != 0x20B:
            raise ValueError(f"Expected PE32+ (0x20B), got {magic:#x}")
        self.data = data
        self.sha1 = hashlib.sha1(data).hexdigest()
        self.format = "pe64"
        self.abi = WIN64_ABI
        self.image_base, = struct.unpack_from("<Q", data, opt_off + 24)
        self.num_rvas, = struct.unpack_from("<I", data, opt_off + 108)
        dd_off = opt_off + 112
        self.data_dirs = []
        for i in range(min(16, self.num_rvas)):
            rva, sz = struct.unpack_from("<II", data, dd_off + 8 * i)
            self.data_dirs.append((rva, sz))

        self.segments: list[_Segment] = []
        sec_off = opt_off + opt_sz
        for i in range(nsec):
            off = sec_off + 40 * i
            if off + 40 > len(data):
                break
            _name, vsz, rva, rsz, rptr, _rp, _lp, _nr, _nl, flags = struct.unpack_from("<8sIIIIIIHHI", data, off)
            memsz = max(vsz, rsz)
            raw = data[rptr : rptr + rsz] if rsz else b""
            if len(raw) < memsz:
                raw += bytes(memsz - len(raw))
            self.segments.append(
                _Segment(
                    self.image_base + rva,
                    memsz,
                    raw,
                    writable=bool(flags & 0x80000000),
                    executable=bool(flags & 0x20000000),
                )
            )
        self._cs = Cs(CS_ARCH_X86, CS_MODE_64)
        self._cs.detail = True
        self._funcs: dict[int, tuple[int, str, str]] = {}
        self._by_name: dict[str, int] = {}
        self._iat_names: dict[int, str] = {}
        self._parse_imports()
        self._parse_exports_and_pdata()

    def find_segment(self, vaddr: int, size: int = 1):
        for seg in self.segments:
            if seg.vaddr <= vaddr and vaddr + size <= seg.vaddr + seg.memsz:
                return seg
        return None

    def read_vaddr(self, vaddr: int, size: int) -> bytes | None:
        seg = self.find_segment(vaddr, size)
        if seg is None:
            return None
        off = vaddr - seg.vaddr
        return seg.raw[off : off + size]

    def _read_cstr(self, vaddr: int, limit: int = 256) -> str:
        seg = self.find_segment(vaddr, 1)
        if seg is None:
            return ""
        off = vaddr - seg.vaddr
        end = seg.raw.find(b"\x00", off, min(len(seg.raw), off + limit))
        if end < 0:
            end = min(len(seg.raw), off + limit)
        return seg.raw[off:end].decode("ascii", errors="ignore")

    def _parse_imports(self):
        if len(self.data_dirs) <= 1 or not self.data_dirs[1][0]:
            return
        imp_va = self.image_base + self.data_dirs[1][0]
        for idx in range(2048):
            desc = self.read_vaddr(imp_va + 20 * idx, 20)
            if not desc or desc == bytes(20):
                break
            oft_rva, _ts, _fc, _name_rva, ft_rva = struct.unpack("<IIIII", desc)
            if not ft_rva:
                continue
            thunk_rva = oft_rva or ft_rva
            for k in range(8192):
                entry = self.read_vaddr(self.image_base + thunk_rva + 8 * k, 8)
                if not entry:
                    break
                val, = struct.unpack("<Q", entry)
                if val == 0:
                    break
                iat_addr = self.image_base + ft_rva + 8 * k
                if not (val & (1 << 63)):
                    sym = self._read_cstr(self.image_base + (val & 0x7FFFFFFF) + 2)
                    if sym:
                        self._iat_names[iat_addr] = sym

    def _parse_exports_and_pdata(self):
        exp_names: dict[int, str] = {}
        if self.data_dirs and self.data_dirs[0][0]:
            exp_va = self.image_base + self.data_dirs[0][0]
            hdr = self.read_vaddr(exp_va, 40)
            if hdr:
                _f, _ts, _mj, _mn, _nr, _ob, nfn, nnames, af_rva, an_rva, ao_rva = struct.unpack("<IIHHIIIIIII", hdr)
                for i in range(min(nnames, 65536)):
                    nr_b = self.read_vaddr(self.image_base + an_rva + 4 * i, 4)
                    or_b = self.read_vaddr(self.image_base + ao_rva + 2 * i, 2)
                    if not nr_b or not or_b:
                        break
                    nr, = struct.unpack("<I", nr_b)
                    ord_i, = struct.unpack("<H", or_b)
                    if ord_i >= nfn:
                        continue
                    fr_b = self.read_vaddr(self.image_base + af_rva + 4 * ord_i, 4)
                    if not fr_b:
                        continue
                    fr, = struct.unpack("<I", fr_b)
                    name = self._read_cstr(self.image_base + nr)
                    if name:
                        exp_names[self.image_base + fr] = name

        # .pdata exception directory (index 3) gives exact (BeginRVA, EndRVA) for every x64 function!
        if len(self.data_dirs) > 3 and self.data_dirs[3][0] and self.data_dirs[3][1]:
            p_va = self.image_base + self.data_dirs[3][0]
            p_sz = self.data_dirs[3][1]
            raw = self.read_vaddr(p_va, p_sz) or b""
            for off in range(0, len(raw) - 11, 12):
                b_rva, e_rva, _u_rva = struct.unpack_from("<III", raw, off)
                if e_rva > b_rva:
                    va = self.image_base + b_rva
                    sz = e_rva - b_rva
                    nm = exp_names.get(va, f"func_{va:08X}")
                    self._funcs[va] = (sz, nm, "pdata")
                    self._by_name[nm] = va

        for va, nm in exp_names.items():
            if va not in self._funcs:
                self._funcs[va] = (256, nm, "export")
                self._by_name[nm] = va

    def max_vaddr(self) -> int:
        return max((s.vaddr + s.memsz for s in self.segments), default=0)

    def is_tls(self, vaddr: int, size: int = 1) -> bool:
        return False

    def functions(self) -> dict[int, tuple[int, str, str]]:
        return dict(self._funcs)

    def is_import_stub(self, addr: int) -> bool:
        return self.import_name(addr) is not None

    def import_name(self, addr: int) -> str | None:
        if addr in self._iat_names:
            return self._iat_names[addr]
        raw = self.read_vaddr(addr, 6)
        if raw and len(raw) == 6 and raw[:2] == b"\xff\x25":
            disp, = struct.unpack("<i", raw[2:6])
            target = addr + 6 + disp
            return self._iat_names.get(target)
        return None

    def page(self, vaddr: int):
        page_va = vaddr & ~4095
        seg = self.find_segment(page_va, 1)
        if seg is None:
            return None
        buf = bytearray(4096)
        lo = max(page_va, seg.vaddr)
        hi = min(page_va + 4096, seg.vaddr + seg.memsz)
        buf[lo - page_va : hi - page_va] = seg.raw[lo - seg.vaddr : hi - seg.vaddr]
        return bytes(buf), seg.writable, seg.executable

    def resolve(self, name_or_addr, size=None):
        if isinstance(name_or_addr, int):
            addr = name_or_addr
            if addr in self._funcs:
                fsz, nm, _ = self._funcs[addr]
                return addr, size or fsz, nm
            return addr, size or 256, f"func_{addr:08X}"
        nm = str(name_or_addr)
        if nm in self._by_name:
            addr = self._by_name[nm]
            fsz, _, _ = self._funcs[addr]
            return addr, size or fsz, nm
        m = HEX_SYMBOL.fullmatch(nm)
        if m:
            addr = int(m.group(1), 16)
            fsz = self._funcs[addr][0] if addr in self._funcs else (size or 256)
            return addr, size or fsz, nm
        raise ValueError(f"Unknown PE64 symbol {nm}")

    def inspect(self, name_or_addr, size=None, *, limit=32768):
        addr, sz, nm = self.resolve(name_or_addr, size)
        if sz > limit:
            raise ValueError(f"Function {nm} too large ({sz} > {limit})")
        raw = self.read_vaddr(addr, sz)
        if not raw:
            raise ValueError(f"Unmapped code at {addr:#x}")
        ops = list(self._cs.disasm(raw, addr))
        return addr, nm, raw, ops


class MachO64Image:
    """Pure-Python x86-64 Mach-O 64-bit parser (LC_SEGMENT_64, LC_SYMTAB, LC_FUNCTION_STARTS)."""

    def __init__(self, data: bytes):
        if len(data) < 32:
            raise ValueError("Truncated Mach-O")
        magic, cputype, _cpusub, _ft, ncmds, _szcmds, _flags, _res = struct.unpack_from("<IIIIIIII", data, 0)
        if magic != 0xFEEDFACF or cputype != 0x01000007:
            raise ValueError("Expected little-endian x86-64 Mach-O 64")
        self.data = data
        self.sha1 = hashlib.sha1(data).hexdigest()
        self.format = "macho64"
        self.abi = SYSV_AMD64
        self.segments: list[_Segment] = []
        self._funcs: dict[int, tuple[int, str, str]] = {}
        self._by_name: dict[str, int] = {}
        self._cs = Cs(CS_ARCH_X86, CS_MODE_64)
        self._cs.detail = True

        pos = 32
        text_base = 0
        symtab_cmd = None
        fstarts_cmd = None
        for _ in range(ncmds):
            if pos + 8 > len(data):
                break
            cmd, cmdsize = struct.unpack_from("<II", data, pos)
            if cmd == 0x19:  # LC_SEGMENT_64
                name_b, vmaddr, vmsize, fileoff, filesize, _mp, initprot, _ns, _fl = struct.unpack_from("<16sQQQQIIII", data, pos + 8)
                segname = name_b.split(b"\x00", 1)[0].decode("ascii", errors="ignore")
                if segname == "__TEXT":
                    text_base = vmaddr
                if vmsize > 0 and segname != "__PAGEZERO":
                    raw = data[fileoff : fileoff + filesize] if filesize else b""
                    if len(raw) < vmsize:
                        raw += bytes(vmsize - len(raw))
                    self.segments.append(
                        _Segment(vmaddr, vmsize, raw, writable=bool(initprot & 2), executable=bool(initprot & 4))
                    )
            elif cmd == 0x02:  # LC_SYMTAB
                symtab_cmd = struct.unpack_from("<IIII", data, pos + 8)
            elif cmd == 0x26:  # LC_FUNCTION_STARTS
                fstarts_cmd = struct.unpack_from("<II", data, pos + 8)
            pos += cmdsize

        sym_names: dict[int, str] = {}
        if symtab_cmd:
            symoff, nsyms, stroff, strsize = symtab_cmd
            strtab = data[stroff : stroff + strsize]
            for i in range(min(nsyms, 200000)):
                off = symoff + 16 * i
                if off + 16 > len(data):
                    break
                n_strx, n_type, n_sect, _n_desc, n_value = struct.unpack_from("<IBBHQ", data, off)
                if n_sect and n_value and n_strx < len(strtab):
                    end = strtab.find(b"\x00", n_strx)
                    nm = strtab[n_strx : (end if end >= 0 else len(strtab))].decode("ascii", errors="ignore")
                    if nm:
                        sym_names[n_value] = nm

        starts: list[int] = []
        if fstarts_cmd and text_base:
            doff, dsz = fstarts_cmd
            p = doff
            end = min(len(data), doff + dsz)
            cur = text_base
            while p < end:
                val, shift = 0, 0
                while p < end:
                    b = data[p]
                    p += 1
                    val |= (b & 0x7F) << shift
                    if not (b & 0x80):
                        break
                    shift += 7
                if val == 0:
                    break
                cur += val
                starts.append(cur)
        for i, va in enumerate(starts):
            nxt = starts[i + 1] if i + 1 < len(starts) else va + 256
            sz = max(1, min(nxt - va, 32768))
            nm = sym_names.get(va, f"func_{va:08X}")
            self._funcs[va] = (sz, nm, "fstarts")
            self._by_name[nm] = va

    def find_segment(self, vaddr: int, size: int = 1):
        for seg in self.segments:
            if seg.vaddr <= vaddr and vaddr + size <= seg.vaddr + seg.memsz:
                return seg
        return None

    def read_vaddr(self, vaddr: int, size: int) -> bytes | None:
        seg = self.find_segment(vaddr, size)
        if seg is None:
            return None
        off = vaddr - seg.vaddr
        return seg.raw[off : off + size]

    def max_vaddr(self) -> int:
        return max((s.vaddr + s.memsz for s in self.segments), default=0)

    def is_tls(self, vaddr: int, size: int = 1) -> bool:
        return False

    def functions(self) -> dict[int, tuple[int, str, str]]:
        return dict(self._funcs)

    def is_import_stub(self, addr: int) -> bool:
        return False

    def import_name(self, addr: int) -> str | None:
        return None

    def page(self, vaddr: int):
        page_va = vaddr & ~4095
        seg = self.find_segment(page_va, 1)
        if seg is None:
            return None
        buf = bytearray(4096)
        lo = max(page_va, seg.vaddr)
        hi = min(page_va + 4096, seg.vaddr + seg.memsz)
        buf[lo - page_va : hi - page_va] = seg.raw[lo - seg.vaddr : hi - seg.vaddr]
        return bytes(buf), seg.writable, seg.executable

    def resolve(self, name_or_addr, size=None):
        if isinstance(name_or_addr, int):
            addr = name_or_addr
            if addr in self._funcs:
                fsz, nm, _ = self._funcs[addr]
                return addr, size or fsz, nm
            return addr, size or 256, f"func_{addr:08X}"
        nm = str(name_or_addr)
        if nm in self._by_name:
            addr = self._by_name[nm]
            fsz, _, _ = self._funcs[addr]
            return addr, size or fsz, nm
        m = HEX_SYMBOL.fullmatch(nm)
        if m:
            addr = int(m.group(1), 16)
            fsz = self._funcs[addr][0] if addr in self._funcs else (size or 256)
            return addr, size or fsz, nm
        raise ValueError(f"Unknown Mach-O symbol {nm}")

    def inspect(self, name_or_addr, size=None, *, limit=32768):
        addr, sz, nm = self.resolve(name_or_addr, size)
        if sz > limit:
            raise ValueError(f"Function {nm} too large ({sz} > {limit})")
        raw = self.read_vaddr(addr, sz)
        if not raw:
            raise ValueError(f"Unmapped code at {addr:#x}")
        ops = list(self._cs.disasm(raw, addr))
        return addr, nm, raw, ops


class UniversalImage:
    """Unified wrapper over ELF64, PE32+, or Mach-O 64 images with resolved intrinsic map."""

    def __init__(self, data: bytes):
        self.data = data
        self.sha1 = hashlib.sha1(data).hexdigest()
        if data[:4] == b"\x7fELF":
            self.backend = elf_image.ElfImage.cached(data)
            self.format = "elf64"
            self.abi = SYSV_AMD64
            self._ps4_imports = dict(ps4_nids.resolve_plt_imports(data) or {})
            try:
                if __package__:
                    from . import gen10_synth as _g10
                else:
                    import gen10_synth as _g10
                self._ps4_imports.update(_g10.resolve_gen10_ps4_imports(data) or {})
            except Exception:
                pass
        elif data[:2] == b"MZ":
            self.backend = PE64Image(data)
            self.format = "pe64"
            self.abi = WIN64_ABI
            self._ps4_imports = {}
        elif data[:4] == b"\xcf\xfa\xed\xfe":
            self.backend = MachO64Image(data)
            self.format = "macho64"
            self.abi = SYSV_AMD64
            self._ps4_imports = {}
        else:
            raise ValueError("Unsupported x86-64 binary format (expected ELF64, PE32+, or Mach-O 64)")

    @classmethod
    @lru_cache(maxsize=4)
    def cached(cls, data: bytes) -> "UniversalImage":
        return cls(data)

    def __getattr__(self, item):
        return getattr(self.backend, item)

    def read_vaddr(self, vaddr: int, size: int) -> bytes | None:
        if hasattr(self.backend, "read_vaddr"):
            return self.backend.read_vaddr(vaddr, size)
        if size <= 0:
            return b""
        out = bytearray()
        cur = vaddr
        rem = size
        while rem > 0:
            p = cur & ~4095
            info = self.backend.page(p)
            if info is None:
                return None
            page_bytes = info[0]
            off = cur - p
            take = min(rem, 4096 - off)
            out.extend(page_bytes[off : off + take])
            cur += take
            rem -= take
        return bytes(out)

    def import_name(self, addr: int) -> str | None:
        nm = self._ps4_imports.get(addr)
        if nm:
            return nm
        return self.backend.import_name(addr)

    def intrinsic_kind(self, addr: int) -> str | None:
        return canonical_intrinsic_name(self.import_name(addr))


def load_binary(data: bytes) -> UniversalImage:
    return UniversalImage.cached(data)
