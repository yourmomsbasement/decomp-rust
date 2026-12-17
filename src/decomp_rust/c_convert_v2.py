"""Next-generation local Python C-to-Rust converter (v2) with CEGAR (gen16) verification.

Never modifies c-matches.sqlite (always opens strictly read-only) and never leaves
unverified fixtures in the project. Upgrades over c_convert.py (v1):
- Full C function-pointer casts, declarations, vtable indexing, and indirect calls
- Inline & top-level struct/union declarations (including anonymous nested aggregates),
  `.` and `->` member access (lvalue read/write/address-of), `sizeof`, `u128`/`i128`
- Local C arrays `T buf[N]` with automatic pointer decay & initializer lists
- GCC vector_size typedefs (`__v4sf`, `vector_size(16/32)`) and compound literals
- Complete GCC `__atomic_*` / `__sync_*` builtins and `__ATOMIC_*` memory-order constants
- Complete `__builtin_*` suite (overflow ops, comparisons, memcpy/memset, bswap, math)
- Full control flow: `break`, `continue`, `do..while`, `switch` (with fallthrough), and
  two-tier `goto label;` lowering (forward labeled block + general CFG state machine)
- Complete portable 92-intrinsic SIMD layer (SSE/SSE2 native + pure-Rust SSE3/SSE4.1/AVX/F16C
  helpers that compile with default rustc without extra -C target-feature flags)
- TLS (`decomp_tls_context` -> `DECOMP_THREAD_BASE`)
- Multi-tier ephemeral synthesis including Generation 16 CEGAR (`cegar_harness` + `replay_runtime`)
  and automatic `force_mock` retry when C calls an inlined callee
- Zero-cost solving of already-open unverified fixtures whose functions exist in c-matches.sqlite
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
import threading

from . import (
    cegar_harness,
    gen10_synth,
    gen11_synth,
    gen12_synth,
    gen13_synth,
    gen14_synth,
    gen15_synth,
    gen9_synth,
    general_synth,
    library,
    lifter,
    replay_runtime,
)
from .generated_runner import rust_signature

# ---------------------------------------------------------------------------
# C Type & Constant Tables
# ---------------------------------------------------------------------------

_C_BASE_TYPES: dict[str, tuple[str, int]] = {
    "bool": ("bool", 1),
    "_Bool": ("bool", 1),
    "char": ("i8", 1),
    "signed char": ("i8", 1),
    "s8": ("i8", 1),
    "int8_t": ("i8", 1),
    "unsigned char": ("u8", 1),
    "u8": ("u8", 1),
    "uint8_t": ("u8", 1),
    "byte": ("u8", 1),
    "short": ("i16", 2),
    "signed short": ("i16", 2),
    "short int": ("i16", 2),
    "signed short int": ("i16", 2),
    "s16": ("i16", 2),
    "int16_t": ("i16", 2),
    "unsigned short": ("u16", 2),
    "unsigned short int": ("u16", 2),
    "u16": ("u16", 2),
    "uint16_t": ("u16", 2),
    "int": ("i32", 4),
    "signed": ("i32", 4),
    "signed int": ("i32", 4),
    "s32": ("i32", 4),
    "int32_t": ("i32", 4),
    "unsigned": ("u32", 4),
    "unsigned int": ("u32", 4),
    "u32": ("u32", 4),
    "uint32_t": ("u32", 4),
    "uint": ("u32", 4),
    "long": ("i64", 8),
    "signed long": ("i64", 8),
    "long int": ("i64", 8),
    "signed long int": ("i64", 8),
    "long long": ("i64", 8),
    "signed long long": ("i64", 8),
    "long long int": ("i64", 8),
    "s64": ("i64", 8),
    "int64_t": ("i64", 8),
    "intptr_t": ("isize", 8),
    "ssize_t": ("isize", 8),
    "ptrdiff_t": ("isize", 8),
    "unsigned long": ("u64", 8),
    "unsigned long int": ("u64", 8),
    "unsigned long long": ("u64", 8),
    "unsigned long long int": ("u64", 8),
    "u64": ("u64", 8),
    "uint64_t": ("u64", 8),
    "ulong": ("u64", 8),
    "uintptr_t": ("usize", 8),
    "size_t": ("usize", 8),
    "__int128": ("i128", 16),
    "signed __int128": ("i128", 16),
    "__int128_t": ("i128", 16),
    "s128": ("i128", 16),
    "unsigned __int128": ("u128", 16),
    "__uint128_t": ("u128", 16),
    "u128": ("u128", 16),
    "float": ("f32", 4),
    "f32": ("f32", 4),
    "double": ("f64", 8),
    "f64": ("f64", 8),
    "long double": ("f64", 8),
    "void": ("()", 0),
    "__m128": ("core::arch::x86_64::__m128", 16),
    "__m128i": ("core::arch::x86_64::__m128i", 16),
    "__m128d": ("core::arch::x86_64::__m128d", 16),
    "__m64": ("u64", 8),
    "__m256": ("[f32; 8]", 32),
    "__m256i": ("[i32; 8]", 32),
    "__m256d": ("[f64; 4]", 32),
    "__v4sf": ("core::arch::x86_64::__m128", 16),
    "__v4si": ("core::arch::x86_64::__m128i", 16),
    "__v2df": ("core::arch::x86_64::__m128d", 16),
    "__v2di": ("core::arch::x86_64::__m128i", 16),
    "__v8sf": ("[f32; 8]", 32),
    "Vec4Unaligned": ("core::arch::x86_64::__m128", 16),
    "Vec4": ("core::arch::x86_64::__m128", 16),
    "v4": ("core::arch::x86_64::__m128", 16),
    "v4sfu": ("core::arch::x86_64::__m128", 16),
    "v4sf": ("core::arch::x86_64::__m128", 16),
    "v4si": ("core::arch::x86_64::__m128i", 16),
    "v8sf": ("[f32; 8]", 32),
    "float4": ("core::arch::x86_64::__m128", 16),
    "Pair16": ("[u8; 16]", 16),
}

_RUST_SIZES: dict[str, int] = {
    "bool": 1, "i8": 1, "u8": 1, "i16": 2, "u16": 2,
    "i32": 4, "u32": 4, "f32": 4, "i64": 8, "u64": 8,
    "isize": 8, "usize": 8, "f64": 8, "i128": 16, "u128": 16,
    "core::arch::x86_64::__m128": 16,
    "core::arch::x86_64::__m128i": 16,
    "core::arch::x86_64::__m128d": 16,
    "[u8; 16]": 16,
    "[f32; 8]": 32,
    "[i32; 8]": 32,
    "[f64; 4]": 32,
}

_QUALIFIERS: frozenset[str] = frozenset({
    "const", "volatile", "restrict", "__restrict", "__restrict__",
    "static", "register", "inline", "__inline", "__inline__", "__extension__",
})

_TYPE_KEYWORDS: frozenset[str] = frozenset({
    "void", "bool", "_Bool", "char", "short", "int", "long", "signed", "unsigned",
    "float", "double", "const", "volatile", "restrict", "__restrict", "__restrict__",
    "static", "register", "inline", "__inline", "__inline__", "__int128",
    "u8", "u16", "u32", "u64", "u128", "s8", "s16", "s32", "s64", "s128", "f32", "f64",
    "uint8_t", "uint16_t", "uint32_t", "uint64_t", "int8_t", "int16_t", "int32_t", "int64_t",
    "__int128_t", "__uint128_t",
    "size_t", "ssize_t", "uintptr_t", "intptr_t", "ptrdiff_t", "byte", "uint", "ulong",
    "__m64", "__m128", "__m128i", "__m128d", "__m256", "__m256i", "__m256d",
    "__v4sf", "__v4si", "__v2df", "__v2di", "__v8sf",
    "Vec4Unaligned", "Vec4", "v4", "v4sfu", "v4sf", "v4si", "v8sf", "float4", "Pair16",
})

_RUST_KEYWORDS: frozenset[str] = frozenset({
    "type", "match", "in", "ref", "mut", "fn", "loop", "mod", "self", "Self",
    "box", "move", "use", "where", "as", "impl", "trait", "pub", "crate",
    "super", "async", "await", "dyn", "extern", "unsafe", "abstract", "become",
    "final", "macro", "override", "priv", "try", "typeof", "unsized", "virtual", "yield",
})

_ATOMIC_CONSTS: dict[str, str] = {
    "__ATOMIC_RELAXED": "0i32",
    "__ATOMIC_CONSUME": "1i32",
    "__ATOMIC_ACQUIRE": "2i32",
    "__ATOMIC_RELEASE": "3i32",
    "__ATOMIC_ACQ_REL": "4i32",
    "__ATOMIC_SEQ_CST": "5i32",
    "_MM_HINT_T0": "3i32",
    "_MM_HINT_T1": "2i32",
    "_MM_HINT_T2": "1i32",
    "_MM_HINT_NTA": "0i32",
    "_MM_FROUND_TO_NEAREST_INT": "0i32",
    "_MM_FROUND_TO_NEG_INF": "1i32",
    "_MM_FROUND_TO_POS_INF": "2i32",
    "_MM_FROUND_TO_ZERO": "3i32",
    "_MM_FROUND_CUR_DIRECTION": "4i32",
    "_MM_FROUND_NO_EXC": "8i32",
    "_MM_FROUND_NINT": "0i32",
    "_MM_FROUND_FLOOR": "1i32",
    "_MM_FROUND_CEIL": "2i32",
    "_MM_FROUND_TRUNC": "3i32",
    "_MM_FROUND_RINT": "4i32",
    "_MM_FROUND_NEARBYINT": "12i32",
    "_CMP_EQ_OQ": "0i32",
    "_CMP_LT_OS": "1i32",
    "_CMP_LE_OS": "2i32",
    "_CMP_UNORD_Q": "3i32",
    "_CMP_NEQ_UQ": "4i32",
    "_CMP_NLT_US": "5i32",
    "_CMP_NLE_US": "6i32",
    "_CMP_ORD_Q": "7i32",
}


# ---------------------------------------------------------------------------
# Data Model: CType, AggregateDef, RExpr
# ---------------------------------------------------------------------------

@dataclass
class CType:
    base: str
    ptr_depth: int = 0
    fn_sig: tuple[list["CType"], "CType"] | None = None
    array_len: int | None = None
    vec_elem: tuple[str, int] | None = None  # e.g. ("f32", 4) or ("f32", 8)
    agg_size: int | None = None              # byte size for struct/union

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, CType):
            return False
        return (
            self.base == other.base
            and self.ptr_depth == other.ptr_depth
            and self.fn_sig == other.fn_sig
            and self.array_len == other.array_len
            and self.vec_elem == other.vec_elem
        )

    def rust(self) -> str:
        if self.array_len is not None and self.ptr_depth == 0:
            elem = CType(self.base, 0, self.fn_sig, None, self.vec_elem, self.agg_size).rust()
            return f"[{elem}; {self.array_len}]"
        if self.fn_sig is not None:
            # Function pointer (`ptr_depth == 1`) represented as `usize` for effortless cast/transmute;
            # pointers to function pointers (`ptr_depth >= 2`) are `*mut usize`, `*mut *mut usize`, etc.
            if self.ptr_depth <= 1:
                return "usize"
            return ("*mut " * (self.ptr_depth - 1)) + "usize"
        if self.ptr_depth == 0:
            return self.base
        inner = "u8" if self.base == "()" else self.base
        return ("*mut " * self.ptr_depth) + inner

    def rust_fn_type(self) -> str:
        assert self.fn_sig is not None
        p_types, r_ty = self.fn_sig
        ps = ", ".join(p.rust() for p in p_types)
        if r_ty.base == "()" and r_ty.ptr_depth == 0 and r_ty.fn_sig is None:
            return f"unsafe extern \"C\" fn({ps})"
        return f"unsafe extern \"C\" fn({ps}) -> {r_ty.rust()}"

    def is_fn_ptr(self) -> bool:
        return self.fn_sig is not None and self.ptr_depth == 1 and self.array_len is None

    def is_ptr(self) -> bool:
        if self.array_len is not None:
            return False
        if self.fn_sig is not None:
            return self.ptr_depth >= 2
        return self.ptr_depth > 0

    def is_any_ptr_or_fn(self) -> bool:
        return self.is_ptr() or self.is_fn_ptr()

    def is_array(self) -> bool:
        return self.array_len is not None and self.ptr_depth == 0

    def is_float(self) -> bool:
        return self.ptr_depth == 0 and self.array_len is None and self.fn_sig is None and self.base in ("f32", "f64")

    def is_simd128(self) -> bool:
        return self.ptr_depth == 0 and self.array_len is None and self.fn_sig is None and self.base in (
            "core::arch::x86_64::__m128",
            "core::arch::x86_64::__m128i",
            "core::arch::x86_64::__m128d",
        )

    def is_simd256(self) -> bool:
        return self.ptr_depth == 0 and self.array_len is None and self.fn_sig is None and self.base in (
            "[f32; 8]", "[i32; 8]", "[f64; 4]"
        )

    def is_simd(self) -> bool:
        return self.is_simd128() or self.is_simd256()

    def is_vec(self) -> bool:
        return self.ptr_depth == 0 and self.array_len is None and self.vec_elem is not None

    def is_int(self) -> bool:
        return self.ptr_depth == 0 and self.array_len is None and self.fn_sig is None and self.base in (
            "bool", "i8", "u8", "i16", "u16", "i32", "u32", "i64", "u64", "i128", "u128", "isize", "usize"
        )

    def byte_size(self) -> int:
        if self.array_len is not None and self.ptr_depth == 0:
            elem = CType(self.base, 0, self.fn_sig, None, self.vec_elem, self.agg_size)
            return self.array_len * elem.byte_size()
        if self.fn_sig is not None or self.ptr_depth > 0:
            return 8
        if self.vec_elem is not None:
            return _RUST_SIZES.get(self.vec_elem[0], 4) * self.vec_elem[1]
        if self.agg_size is not None:
            return self.agg_size
        return _RUST_SIZES.get(self.base, 8)

    def elem_size(self) -> int:
        if self.array_len is not None and self.ptr_depth == 0:
            return CType(self.base, 0, self.fn_sig, None, self.vec_elem, self.agg_size).byte_size()
        if self.fn_sig is not None:
            return 8
        if self.ptr_depth > 1:
            return 8
        if self.ptr_depth == 1:
            if self.base == "()":
                return 1
            if self.vec_elem is not None:
                return _RUST_SIZES.get(self.vec_elem[0], 4) * self.vec_elem[1]
            if self.agg_size is not None:
                return self.agg_size
            return _RUST_SIZES.get(self.base, 1)
        return self.byte_size()

    def deref(self) -> "CType":
        if self.array_len is not None and self.ptr_depth == 0:
            return CType(self.base, 0, self.fn_sig, None, self.vec_elem, self.agg_size)
        if self.fn_sig is not None:
            if self.ptr_depth >= 2:
                return CType(self.base, self.ptr_depth - 1, self.fn_sig)
            return self
        if self.ptr_depth <= 0:
            return CType("u64", 0)
        if self.ptr_depth == 1 and self.base == "()":
            return CType("u8", 0)
        return CType(self.base, self.ptr_depth - 1, None, None, self.vec_elem, self.agg_size)


@dataclass
class AggregateDef:
    rust_name: str
    kind: str  # "struct" or "union"
    # Direct fields for Rust emission: list of (rust_field_name, CType)
    direct_fields: list[tuple[str, CType]] = field(default_factory=list)
    # Lookup map from C member name -> (access_path e.g. "i" or "__anon0.i", CType)
    member_map: dict[str, tuple[str, CType]] = field(default_factory=dict)
    size: int = 8


@dataclass
class RExpr:
    code: str
    ty: CType
    lvalue_ptr: str | None = None     # Rust expr for pointer address of deref
    lvalue_var: str | None = None     # Assignable local var / field path (e.g. `u.v`, `arr[i]`)
    lvalue_global: str | None = None  # Global D_XXXXXXXX symbol name


# ---------------------------------------------------------------------------
# Portable SIMD Helper Library (Pure Rust — works on default rustc & Unicorn!)
# ---------------------------------------------------------------------------

_PORTABLE_SIMD_HELPERS: dict[str, str] = {
    "__v2_m128_to_f4": """#[inline(always)]
unsafe fn __v2_m128_to_f4(v: core::arch::x86_64::__m128) -> [f32; 4] {
    core::mem::transmute::<core::arch::x86_64::__m128, [f32; 4]>(v)
}""",
    "__v2_f4_to_m128": """#[inline(always)]
unsafe fn __v2_f4_to_m128(v: [f32; 4]) -> core::arch::x86_64::__m128 {
    core::mem::transmute::<[f32; 4], core::arch::x86_64::__m128>(v)
}""",
    "__v2_m128_to_u4": """#[inline(always)]
unsafe fn __v2_m128_to_u4(v: core::arch::x86_64::__m128) -> [u32; 4] {
    core::mem::transmute::<core::arch::x86_64::__m128, [u32; 4]>(v)
}""",
    "__v2_u4_to_m128": """#[inline(always)]
unsafe fn __v2_u4_to_m128(v: [u32; 4]) -> core::arch::x86_64::__m128 {
    core::mem::transmute::<[u32; 4], core::arch::x86_64::__m128>(v)
}""",
    "__v2_mm_insert_ps": """#[inline(always)]
unsafe fn __v2_mm_insert_ps(a: core::arch::x86_64::__m128, b: core::arch::x86_64::__m128, imm: i32) -> core::arch::x86_64::__m128 {
    let mut r = core::mem::transmute::<core::arch::x86_64::__m128, [f32; 4]>(a);
    let bv = core::mem::transmute::<core::arch::x86_64::__m128, [f32; 4]>(b);
    let src = ((imm >> 6) & 3) as usize;
    let dst = ((imm >> 4) & 3) as usize;
    r[dst] = bv[src];
    for i in 0..4usize {
        if ((imm >> i) & 1) != 0 { r[i] = 0.0f32; }
    }
    core::mem::transmute::<[f32; 4], core::arch::x86_64::__m128>(r)
}""",
    "__v2_mm_blend_ps": """#[inline(always)]
unsafe fn __v2_mm_blend_ps(a: core::arch::x86_64::__m128, b: core::arch::x86_64::__m128, imm: i32) -> core::arch::x86_64::__m128 {
    let av = core::mem::transmute::<core::arch::x86_64::__m128, [u32; 4]>(a);
    let bv = core::mem::transmute::<core::arch::x86_64::__m128, [u32; 4]>(b);
    let mut r = [0u32; 4];
    for i in 0..4usize { r[i] = if ((imm >> i) & 1) != 0 { bv[i] } else { av[i] }; }
    core::mem::transmute::<[u32; 4], core::arch::x86_64::__m128>(r)
}""",
    "__v2_mm_blend_pd": """#[inline(always)]
unsafe fn __v2_mm_blend_pd(a: core::arch::x86_64::__m128d, b: core::arch::x86_64::__m128d, imm: i32) -> core::arch::x86_64::__m128d {
    let av = core::mem::transmute::<core::arch::x86_64::__m128d, [u64; 2]>(a);
    let bv = core::mem::transmute::<core::arch::x86_64::__m128d, [u64; 2]>(b);
    let r = [if (imm & 1) != 0 { bv[0] } else { av[0] }, if (imm & 2) != 0 { bv[1] } else { av[1] }];
    core::mem::transmute::<[u64; 2], core::arch::x86_64::__m128d>(r)
}""",
    "__v2_mm_blendv_ps": """#[inline(always)]
unsafe fn __v2_mm_blendv_ps(a: core::arch::x86_64::__m128, b: core::arch::x86_64::__m128, mask: core::arch::x86_64::__m128) -> core::arch::x86_64::__m128 {
    let av = core::mem::transmute::<core::arch::x86_64::__m128, [u32; 4]>(a);
    let bv = core::mem::transmute::<core::arch::x86_64::__m128, [u32; 4]>(b);
    let mv = core::mem::transmute::<core::arch::x86_64::__m128, [u32; 4]>(mask);
    let mut r = [0u32; 4];
    for i in 0..4usize { r[i] = if (mv[i] & 0x80000000) != 0 { bv[i] } else { av[i] }; }
    core::mem::transmute::<[u32; 4], core::arch::x86_64::__m128>(r)
}""",
    "__v2_mm_blend_epi16": """#[inline(always)]
unsafe fn __v2_mm_blend_epi16(a: core::arch::x86_64::__m128i, b: core::arch::x86_64::__m128i, imm: i32) -> core::arch::x86_64::__m128i {
    let av = core::mem::transmute::<core::arch::x86_64::__m128i, [u16; 8]>(a);
    let bv = core::mem::transmute::<core::arch::x86_64::__m128i, [u16; 8]>(b);
    let mut r = [0u16; 8];
    for i in 0..8usize { r[i] = if ((imm >> i) & 1) != 0 { bv[i] } else { av[i] }; }
    core::mem::transmute::<[u16; 8], core::arch::x86_64::__m128i>(r)
}""",
    "__v2_mm_hadd_ps": """#[inline(always)]
unsafe fn __v2_mm_hadd_ps(a: core::arch::x86_64::__m128, b: core::arch::x86_64::__m128) -> core::arch::x86_64::__m128 {
    let av = core::mem::transmute::<core::arch::x86_64::__m128, [f32; 4]>(a);
    let bv = core::mem::transmute::<core::arch::x86_64::__m128, [f32; 4]>(b);
    core::mem::transmute::<[f32; 4], core::arch::x86_64::__m128>([av[0] + av[1], av[2] + av[3], bv[0] + bv[1], bv[2] + bv[3]])
}""",
    "__v2_mm_dp_ps": """#[inline(always)]
unsafe fn __v2_mm_dp_ps(a: core::arch::x86_64::__m128, b: core::arch::x86_64::__m128, imm: i32) -> core::arch::x86_64::__m128 {
    let av = core::mem::transmute::<core::arch::x86_64::__m128, [f32; 4]>(a);
    let bv = core::mem::transmute::<core::arch::x86_64::__m128, [f32; 4]>(b);
    let mut sum = 0.0f32;
    for i in 0..4usize { if ((imm >> (4 + i)) & 1) != 0 { sum += av[i] * bv[i]; } }
    let mut r = [0.0f32; 4];
    for i in 0..4usize { if ((imm >> i) & 1) != 0 { r[i] = sum; } }
    core::mem::transmute::<[f32; 4], core::arch::x86_64::__m128>(r)
}""",
    "__v2_mm_permute_ps": """#[inline(always)]
unsafe fn __v2_mm_permute_ps(a: core::arch::x86_64::__m128, imm: i32) -> core::arch::x86_64::__m128 {
    let av = core::mem::transmute::<core::arch::x86_64::__m128, [u32; 4]>(a);
    let r = [
        av[(imm & 3) as usize],
        av[((imm >> 2) & 3) as usize],
        av[((imm >> 4) & 3) as usize],
        av[((imm >> 6) & 3) as usize],
    ];
    core::mem::transmute::<[u32; 4], core::arch::x86_64::__m128>(r)
}""",
    "__v2_mm_permute_pd": """#[inline(always)]
unsafe fn __v2_mm_permute_pd(a: core::arch::x86_64::__m128d, imm: i32) -> core::arch::x86_64::__m128d {
    let av = core::mem::transmute::<core::arch::x86_64::__m128d, [u64; 2]>(a);
    let r = [av[(imm & 1) as usize], av[((imm >> 1) & 1) as usize]];
    core::mem::transmute::<[u64; 2], core::arch::x86_64::__m128d>(r)
}""",
    "__v2_mm_movehdup_ps": """#[inline(always)]
unsafe fn __v2_mm_movehdup_ps(a: core::arch::x86_64::__m128) -> core::arch::x86_64::__m128 {
    let av = core::mem::transmute::<core::arch::x86_64::__m128, [u32; 4]>(a);
    core::mem::transmute::<[u32; 4], core::arch::x86_64::__m128>([av[1], av[1], av[3], av[3]])
}""",
    "__v2_mm_extract_ps": """#[inline(always)]
unsafe fn __v2_mm_extract_ps(a: core::arch::x86_64::__m128, imm: i32) -> i32 {
    let av = core::mem::transmute::<core::arch::x86_64::__m128, [i32; 4]>(a);
    av[(imm & 3) as usize]
}""",
    "__v2_mm_broadcast_ss": """#[inline(always)]
unsafe fn __v2_mm_broadcast_ss(p: *const f32) -> core::arch::x86_64::__m128 {
    let v = core::ptr::read_unaligned(p);
    core::mem::transmute::<[f32; 4], core::arch::x86_64::__m128>([v, v, v, v])
}""",
    "__v2_mm_round_ss": """#[inline(always)]
unsafe fn __v2_mm_round_ss(a: core::arch::x86_64::__m128, b: core::arch::x86_64::__m128, imm: i32) -> core::arch::x86_64::__m128 {
    let mut r = core::mem::transmute::<core::arch::x86_64::__m128, [f32; 4]>(a);
    let x = core::mem::transmute::<core::arch::x86_64::__m128, [f32; 4]>(b)[0];
    r[0] = match imm & 3 {
        0 => x.round_ties_even(),
        1 => x.floor(),
        2 => x.ceil(),
        _ => x.trunc(),
    };
    core::mem::transmute::<[f32; 4], core::arch::x86_64::__m128>(r)
}""",
    "__v2_mm_floor_ps": """#[inline(always)]
unsafe fn __v2_mm_floor_ps(a: core::arch::x86_64::__m128) -> core::arch::x86_64::__m128 {
    let av = core::mem::transmute::<core::arch::x86_64::__m128, [f32; 4]>(a);
    core::mem::transmute::<[f32; 4], core::arch::x86_64::__m128>([av[0].floor(), av[1].floor(), av[2].floor(), av[3].floor()])
}""",
    "__v2_mm_ceil_ps": """#[inline(always)]
unsafe fn __v2_mm_ceil_ps(a: core::arch::x86_64::__m128) -> core::arch::x86_64::__m128 {
    let av = core::mem::transmute::<core::arch::x86_64::__m128, [f32; 4]>(a);
    core::mem::transmute::<[f32; 4], core::arch::x86_64::__m128>([av[0].ceil(), av[1].ceil(), av[2].ceil(), av[3].ceil()])
}""",
    "__v2_mm_min_epi32": """#[inline(always)]
unsafe fn __v2_mm_min_epi32(a: core::arch::x86_64::__m128i, b: core::arch::x86_64::__m128i) -> core::arch::x86_64::__m128i {
    let av = core::mem::transmute::<core::arch::x86_64::__m128i, [i32; 4]>(a);
    let bv = core::mem::transmute::<core::arch::x86_64::__m128i, [i32; 4]>(b);
    let r = [av[0].min(bv[0]), av[1].min(bv[1]), av[2].min(bv[2]), av[3].min(bv[3])];
    core::mem::transmute::<[i32; 4], core::arch::x86_64::__m128i>(r)
}""",
    "__v2_mm_max_epi32": """#[inline(always)]
unsafe fn __v2_mm_max_epi32(a: core::arch::x86_64::__m128i, b: core::arch::x86_64::__m128i) -> core::arch::x86_64::__m128i {
    let av = core::mem::transmute::<core::arch::x86_64::__m128i, [i32; 4]>(a);
    let bv = core::mem::transmute::<core::arch::x86_64::__m128i, [i32; 4]>(b);
    let r = [av[0].max(bv[0]), av[1].max(bv[1]), av[2].max(bv[2]), av[3].max(bv[3])];
    core::mem::transmute::<[i32; 4], core::arch::x86_64::__m128i>(r)
}""",
    "__v2_mm_cmp_ps": """#[inline(always)]
unsafe fn __v2_mm_cmp_ps(a: core::arch::x86_64::__m128, b: core::arch::x86_64::__m128, imm: i32) -> core::arch::x86_64::__m128 {
    let av = core::mem::transmute::<core::arch::x86_64::__m128, [f32; 4]>(a);
    let bv = core::mem::transmute::<core::arch::x86_64::__m128, [f32; 4]>(b);
    let mut r = [0u32; 4];
    for i in 0..4usize {
        let c = match imm & 7 {
            0 => av[i] == bv[i],
            1 => av[i] < bv[i],
            2 => av[i] <= bv[i],
            3 => av[i].is_nan() || bv[i].is_nan(),
            4 => av[i] != bv[i],
            5 => !(av[i] < bv[i]),
            6 => !(av[i] <= bv[i]),
            _ => !av[i].is_nan() && !bv[i].is_nan(),
        };
        r[i] = if c { 0xFFFFFFFF } else { 0 };
    }
    core::mem::transmute::<[u32; 4], core::arch::x86_64::__m128>(r)
}""",
    "__v2_mm_cvtps_ph": """#[inline(always)]
unsafe fn __v2_mm_cvtps_ph(a: core::arch::x86_64::__m128, _imm: i32) -> core::arch::x86_64::__m128i {
    let av = core::mem::transmute::<core::arch::x86_64::__m128, [u32; 4]>(a);
    let mut r = [0u16; 8];
    for i in 0..4usize {
        let bits = av[i];
        let sign = ((bits >> 16) & 0x8000) as u16;
        let exp = ((bits >> 23) & 0xFF) as i32;
        let frac = bits & 0x7FFFFF;
        r[i] = if exp == 255 {
            sign | 0x7C00 | if frac != 0 { ((frac >> 13) as u16) | 1 } else { 0 }
        } else {
            let new_exp = exp - 127 + 15;
            if new_exp >= 31 {
                sign | 0x7C00
            } else if new_exp <= 0 {
                if new_exp < -10 {
                    sign
                } else {
                    let m = (frac | 0x800000) >> (1 - new_exp);
                    sign | (((m + 0x1000) >> 13) as u16)
                }
            } else {
                let half = sign | ((new_exp as u16) << 10) | ((frac >> 13) as u16);
                let rem = frac & 0x1FFF;
                if rem > 0x1000 || (rem == 0x1000 && (half & 1) != 0) { half + 1 } else { half }
            }
        };
    }
    core::mem::transmute::<[u16; 8], core::arch::x86_64::__m128i>(r)
}""",
    "__v2_mm_cvtph_ps": """#[inline(always)]
unsafe fn __v2_mm_cvtph_ps(a: core::arch::x86_64::__m128i) -> core::arch::x86_64::__m128 {
    let av = core::mem::transmute::<core::arch::x86_64::__m128i, [u16; 8]>(a);
    let mut r = [0u32; 4];
    for i in 0..4usize {
        let h = av[i] as u32;
        let sign = (h & 0x8000) << 16;
        let exp = (h >> 10) & 0x1F;
        let frac = h & 0x3FF;
        r[i] = if exp == 0 {
            if frac == 0 {
                sign
            } else {
                let mut e = 127 - 14u32;
                let mut f = frac;
                while (f & 0x400) == 0 { f <<= 1; e -= 1; }
                sign | (e << 23) | ((f & 0x3FF) << 13)
            }
        } else if exp == 31 {
            sign | 0x7F800000 | (frac << 13) | if frac != 0 { 0x400000 } else { 0 }
        } else {
            sign | ((exp + 112) << 23) | (frac << 13)
        };
    }
    core::mem::transmute::<[u32; 4], core::arch::x86_64::__m128>(r)
}""",
    "__v2_mm_storel_pi": """#[inline(always)]
unsafe fn __v2_mm_storel_pi(p: *mut u8, a: core::arch::x86_64::__m128) {
    let lo = core::mem::transmute::<core::arch::x86_64::__m128, [u64; 2]>(a)[0];
    core::ptr::write_unaligned(p as *mut u64, lo);
}""",
    "__v2_mm_slli_si128": """#[inline(always)]
unsafe fn __v2_mm_slli_si128(a: core::arch::x86_64::__m128i, imm: i32) -> core::arch::x86_64::__m128i {
    let sh = (imm & 0xFF) as usize;
    let av = core::mem::transmute::<core::arch::x86_64::__m128i, [u8; 16]>(a);
    let mut r = [0u8; 16];
    if sh < 16 {
        for i in sh..16 { r[i] = av[i - sh]; }
    }
    core::mem::transmute::<[u8; 16], core::arch::x86_64::__m128i>(r)
}""",
    "__v2_mm_srli_si128": """#[inline(always)]
unsafe fn __v2_mm_srli_si128(a: core::arch::x86_64::__m128i, imm: i32) -> core::arch::x86_64::__m128i {
    let sh = (imm & 0xFF) as usize;
    let av = core::mem::transmute::<core::arch::x86_64::__m128i, [u8; 16]>(a);
    let mut r = [0u8; 16];
    if sh < 16 {
        for i in 0..(16 - sh) { r[i] = av[i + sh]; }
    }
    core::mem::transmute::<[u8; 16], core::arch::x86_64::__m128i>(r)
}""",
    "__v2_mm256_loadu_ps": """#[inline(always)]
unsafe fn __v2_mm256_loadu_ps(p: *const f32) -> [f32; 8] {
    core::ptr::read_unaligned(p as *const [f32; 8])
}""",
    "__v2_mm256_storeu_ps": """#[inline(always)]
unsafe fn __v2_mm256_storeu_ps(p: *mut f32, v: [f32; 8]) {
    core::ptr::write_unaligned(p as *mut [f32; 8], v);
}""",
    "__v2_mm256_castps256_ps128": """#[inline(always)]
unsafe fn __v2_mm256_castps256_ps128(v: [f32; 8]) -> core::arch::x86_64::__m128 {
    core::mem::transmute::<[f32; 4], core::arch::x86_64::__m128>([v[0], v[1], v[2], v[3]])
}""",
    "__v2_mm256_castsi256_ps": """#[inline(always)]
unsafe fn __v2_mm256_castsi256_ps(v: [i32; 8]) -> [f32; 8] {
    core::mem::transmute::<[i32; 8], [f32; 8]>(v)
}""",
    "__v2_mm256_castps_si256": """#[inline(always)]
unsafe fn __v2_mm256_castps_si256(v: [f32; 8]) -> [i32; 8] {
    core::mem::transmute::<[f32; 8], [i32; 8]>(v)
}""",
}


# ---------------------------------------------------------------------------
# Preprocessing & Tokenizer
# ---------------------------------------------------------------------------

def _strip_c_comments(src: str) -> str:
    # Preserve string/char literals while stripping // and /* */ comments
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        if ch in ('"', "'"):
            q = ch
            j = i + 1
            while j < n and src[j] != q:
                if src[j] == "\\":
                    j += 1
                j += 1
            out.append(src[i : j + 1])
            i = j + 1
        elif ch == "/" and i + 1 < n and src[i + 1] == "/":
            j = src.find("\n", i + 2)
            if j < 0:
                break
            out.append("\n")
            i = j + 1
        elif ch == "/" and i + 1 < n and src[i + 1] == "*":
            j = src.find("*/", i + 2)
            if j < 0:
                break
            out.append(" ")
            i = j + 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _strip_balanced_attr(src: str, keyword: str) -> str:
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        idx = src.find(keyword, i)
        if idx < 0:
            out.append(src[i:])
            break
        if idx > 0 and (src[idx - 1].isalnum() or src[idx - 1] == "_"):
            out.append(src[i : idx + len(keyword)])
            i = idx + len(keyword)
            continue
        out.append(src[i:idx])
        j = idx + len(keyword)
        while j < n and src[j].isspace():
            j += 1
        if j < n and src[j] == "(":
            depth = 0
            while j < n:
                if src[j] == "(":
                    depth += 1
                elif src[j] == ")":
                    depth -= 1
                    if depth == 0:
                        j += 1
                        break
                j += 1
        i = j
    return "".join(out)


def _unwrap_builtin_first_arg(src: str, name: str) -> str:
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        idx = src.find(name, i)
        if idx < 0:
            out.append(src[i:])
            break
        if idx > 0 and (src[idx - 1].isalnum() or src[idx - 1] == "_"):
            out.append(src[i : idx + len(name)])
            i = idx + len(name)
            continue
        out.append(src[i:idx])
        j = idx + len(name)
        while j < n and src[j].isspace():
            j += 1
        if j >= n or src[j] != "(":
            out.append(name)
            i = j
            continue
        depth = 0
        start = j + 1
        comma = -1
        end = -1
        k = j
        while k < n:
            ch = src[k]
            if ch in ('"', "'"):
                q = ch
                k += 1
                while k < n and src[k] != q:
                    if src[k] == "\\":
                        k += 1
                    k += 1
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    end = k
                    break
            elif ch == "," and depth == 1 and comma < 0:
                comma = k
            k += 1
        if end < 0 or comma < 0:
            out.append(name)
            i = idx + len(name)
            continue
        first_arg = _unwrap_builtin_first_arg(src[start:comma].strip(), name)
        out.append(f"({first_arg})")
        i = end + 1
    return "".join(out)


_TOKEN_RE = re.compile(
    r"""
    (?P<WS>\s+)
  | (?P<HEX>0[xX][0-9a-fA-F]+[uUlL]*)
  | (?P<FLOAT>(?:\d+\.\d*|\.\d+)(?:[eE][+-]?\d+)?[fFlL]?|\d+[eE][+-]?\d+[fFlL]?)
  | (?P<INT>\d+[uUlL]*)
  | (?P<STR>"(?:\\.|[^"\\])*")
  | (?P<CHAR>'(?:\\.|[^'\\])*')
  | (?P<IDENT>[A-Za-z_][A-Za-z0-9_]*)
  | (?P<OP><<=|>>=|<<|>>|<=|>=|==|!=|&&|\|\||\+\+|--|->|\+=|-=|\*=|/=|%=|&=|\|=|\^=)
  | (?P<PUNC>[(){}\[\];,:?+\-*/%&|^~!<>=\.])
    """,
    re.VERBOSE,
)


def _tokenize(src: str) -> list[tuple[str, str]]:
    toks: list[tuple[str, str]] = []
    pos = 0
    n = len(src)
    while pos < n:
        m = _TOKEN_RE.match(src, pos)
        if not m:
            raise ValueError(f"Unsupported C token at {src[pos:pos+24]!r}")
        kind = m.lastgroup
        val = m.group()
        pos = m.end()
        if kind != "WS":
            toks.append((kind, val))
    return toks


def _rust_str_to_ctype(rty: str) -> CType:
    s = rty.strip()
    depth = 0
    while s.startswith("*mut ") or s.startswith("*const "):
        depth += 1
        s = s.split(" ", 1)[1].strip()
    if s.startswith("__m128"):
        s = "core::arch::x86_64::" + s
    return CType(s, depth)


def _parse_c_base_type(tstr: str, typedefs: dict[str, CType], aggregates: dict[str, AggregateDef]) -> CType | None:
    s = tstr.strip()
    s = re.sub(r"\b(const|volatile|restrict|__restrict|__restrict__|static|register|inline|__inline|__inline__|__extension__)\b", " ", s)
    stars = s.count("*")
    s = s.replace("*", " ")
    s = re.sub(r"\s+", " ", s).strip()
    if not s:
        return None
    if s in typedefs:
        td = typedefs[s]
        return CType(td.base, td.ptr_depth + stars, td.fn_sig, td.array_len if stars == 0 else None, td.vec_elem, td.agg_size)
    if s in aggregates:
        ag = aggregates[s]
        return CType(ag.rust_name, stars, agg_size=ag.size)
    if s.startswith("struct ") or s.startswith("union "):
        tag = s.split(" ", 1)[1].strip()
        if tag in aggregates:
            ag = aggregates[tag]
            return CType(ag.rust_name, stars, agg_size=ag.size)
        if tag in typedefs:
            td = typedefs[tag]
            return CType(td.base, td.ptr_depth + stars, td.fn_sig, td.array_len if stars == 0 else None, td.vec_elem, td.agg_size)
        # Opaque struct pointer (`struct Foo *`) — treat as opaque `*mut u8` when pointer!
        if stars > 0:
            return CType("u8", stars)
        return None
    if s.startswith("enum "):
        return CType("i32", stars)
    if s in _C_BASE_TYPES:
        base, sz = _C_BASE_TYPES[s]
        vec_elem = None
        if base == "[f32; 8]":
            vec_elem = ("f32", 8)
        elif base == "[i32; 8]":
            vec_elem = ("i32", 8)
        elif base == "[f64; 4]":
            vec_elem = ("f64", 4)
        return CType(base, stars, vec_elem=vec_elem, agg_size=sz if vec_elem else None)
    return None


def _decode_c_char_lit(lit: str) -> int:
    inner = lit[1:-1]
    if not inner:
        return 0
    if inner[0] == "\\":
        esc = {"n": 10, "r": 13, "t": 9, "0": 0, "\\": 92, "'": 39, '"': 34, "a": 7, "b": 8, "f": 12, "v": 11}
        if len(inner) >= 2 and inner[1] in esc:
            return esc[inner[1]]
        if len(inner) >= 3 and inner[1] == "x":
            return int(inner[2:], 16) & 0xFF
        if len(inner) >= 2 and inner[1].isdigit():
            return int(inner[1:], 8) & 0xFF
    return ord(inner[0])


def _extract_balanced_fn_header(src: str, fn_name: str) -> tuple[int, list[str], list[str], int, int] | None:
    """Locate `<ret> <fn_name>(<balanced params>) { <body> }` and extract parameter names + C type strings."""
    pattern = re.compile(r"\b" + re.escape(fn_name) + r"\s*\(")
    for m in pattern.finditer(src):
        # Skip declarations inside `extern ...` or `__typeof__(fn_name)`
        prefix = src[max(0, m.start() - 40) : m.start()]
        if "__typeof__" in prefix or re.search(r"\bextern\b[^;{]*$", prefix):
            continue
        # Match balanced parameter list `(...)`
        p_start = m.end()
        depth = 1
        i = p_start
        n = len(src)
        while i < n and depth > 0:
            ch = src[i]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            i += 1
        if depth != 0:
            continue
        p_end = i - 1
        # Must be followed by `{` (ignoring whitespace)
        j = i
        while j < n and src[j].isspace():
            j += 1
        if j >= n or src[j] != "{":
            continue
        # Find matching `}` for function body
        b_start = j
        b_depth = 0
        b_end = -1
        k = b_start
        while k < n:
            ch = src[k]
            if ch in ('"', "'"):
                q = ch
                k += 1
                while k < n and src[k] != q:
                    if src[k] == "\\":
                        k += 1
                    k += 1
            elif ch == "{":
                b_depth += 1
            elif ch == "}":
                b_depth -= 1
                if b_depth == 0:
                    b_end = k
                    break
            k += 1
        if b_end < 0:
            continue
        # Split top-level comma-separated parameters
        params_raw = src[p_start:p_end].strip()
        param_names: list[str] = []
        param_type_strs: list[str] = []
        if params_raw and params_raw != "void":
            parts: list[str] = []
            cur: list[str] = []
            d = 0
            for ch in params_raw:
                if ch in "([":
                    d += 1
                    cur.append(ch)
                elif ch in ")]":
                    d -= 1
                    cur.append(ch)
                elif ch == "," and d == 0:
                    parts.append("".join(cur).strip())
                    cur = []
                else:
                    cur.append(ch)
            if cur:
                parts.append("".join(cur).strip())
            for idx, part in enumerate(parts):
                # Function pointer param like `void (*cb)(int)`
                m_fp = re.search(r"\(\s*\*+\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)", part)
                if m_fp:
                    param_names.append(m_fp.group(1))
                    param_type_strs.append("")
                else:
                    # Strip trailing array brackets `[...]` -> decays to pointer
                    has_arr = bool(re.search(r"\[[^\]]*\]\s*$", part))
                    part_clean = re.sub(r"\[[^\]]*\]\s*$", "", part).strip()
                    m_id = re.search(r"([A-Za-z_][A-Za-z0-9_]*)\s*$", part_clean)
                    if m_id:
                        param_names.append(m_id.group(1))
                        tstr = part_clean[: m_id.start()].strip()
                        if has_arr:
                            tstr += " *"
                        param_type_strs.append(tstr)
                    else:
                        param_names.append(f"_p{idx}")
                        param_type_strs.append(part_clean)
        return m.start(), param_names, param_type_strs, b_start, b_end
    return None


def _extract_vector_typedefs(src: str) -> tuple[str, dict[str, CType]]:
    """Extract `typedef <base> <name> __attribute__((vector_size(N)...));` before stripping attrs."""
    vec_defs: dict[str, CType] = {}

    def _repl(m: re.Match) -> str:
        base_s = m.group(1).strip()
        name = m.group(2).strip()
        vbytes = int(m.group(3))
        bt = _C_BASE_TYPES.get(re.sub(r"\s+", " ", base_s))
        if bt is not None:
            rbase, esz = bt
            if esz > 0 and vbytes % esz == 0:
                cnt = vbytes // esz
                if rbase == "f32" and cnt == 4:
                    vec_defs[name] = CType("core::arch::x86_64::__m128", 0, vec_elem=("f32", 4), agg_size=16)
                elif rbase == "f32" and cnt == 8:
                    vec_defs[name] = CType("[f32; 8]", 0, vec_elem=("f32", 8), agg_size=32)
                elif rbase == "i32" and cnt == 4:
                    vec_defs[name] = CType("core::arch::x86_64::__m128i", 0, vec_elem=("i32", 4), agg_size=16)
                elif rbase == "i32" and cnt == 8:
                    vec_defs[name] = CType("[i32; 8]", 0, vec_elem=("i32", 8), agg_size=32)
                else:
                    vec_defs[name] = CType(f"[{rbase}; {cnt}]", 0, vec_elem=(rbase, cnt), agg_size=vbytes)
        return ""

    pat = re.compile(
        r"typedef\s+([A-Za-z0-9_\s]+?)\s+([A-Za-z_][A-Za-z0-9_]*)\s*"
        r"__attribute__\s*\(\(\s*[^;]*?vector_size\s*\(\s*(\d+)\s*\)[^;]*?\)\)\s*;",
        re.DOTALL,
    )
    cleaned = pat.sub(_repl, src)
    return cleaned, vec_defs


def _extract_asm_aliases(src: str) -> dict[str, str]:
    """Extract ALL `extern ... <alias> __asm__("<target>") ...;` declarations (even with trailing __attribute__)."""
    aliases: dict[str, str] = {}
    pat = re.compile(
        r'\b([A-Za-z_][A-Za-z0-9_]*)\s+(?:__asm__|__asm|asm)\s*\(\s*"([^"]+)"\s*\)',
    )
    for m in pat.finditer(src):
        alias, target = m.group(1), m.group(2)
        if target.startswith("func_") or target.startswith("D_"):
            aliases[alias] = target
    return aliases


# ---------------------------------------------------------------------------
# Next-Gen Recursive-Descent C -> Rust Translator
# ---------------------------------------------------------------------------

class _MissingCalleeError(ValueError):
    def __init__(self, callee: str):
        super().__init__(f"Unknown callee {callee}")
        self.callee = callee


class _CTranslatorV2:
    def __init__(
        self,
        tokens: list[tuple[str, str]],
        fn_name: str,
        param_names: list[str],
        rust_args: list[str],
        rust_ret: str,
        extern_sigs: dict[str, tuple[list[CType], CType]],
        global_names: set[str],
        alias_map: dict[str, str],
        known_fn_names: set[str],
        typedefs: dict[str, CType] | None = None,
        aggregates: dict[str, AggregateDef] | None = None,
        allow_trunc_callee_args: bool = True,
        global_types: dict[str, CType] | None = None,
        intrinsic_fns: dict[str, str] | None = None,
        c_param_types: list[CType | None] | None = None,
    ):
        self.toks = tokens
        self.pos = 0
        self.fn_name = fn_name
        self.rust_ret = _rust_str_to_ctype(rust_ret)
        self.extern_sigs = extern_sigs
        self.global_names = global_names
        self.global_types: dict[str, CType] = dict(global_types or {})
        self.intrinsic_fns: dict[str, str] = dict(intrinsic_fns or {})
        self.alias_map = alias_map
        self.known_fn_names = known_fn_names
        self.typedefs: dict[str, CType] = dict(typedefs or {})
        self.aggregates: dict[str, AggregateDef] = dict(aggregates or {})
        self.agg_by_rust: dict[str, AggregateDef] = {a.rust_name: a for a in self.aggregates.values()}
        self.allow_trunc_callee_args = allow_trunc_callee_args

        self.vars: dict[str, CType] = {}
        self.used_simd = False
        self.needed_helpers: list[str] = []
        self.emitted_agg_defs: list[str] = []
        self._agg_counter = 0
        self._tmp_counter = 0
        self._switch_label_stack: list[str | None] = []  # None = loop (normal break), str = switch label
        self.missing_callees: set[str] = set()
        self.param_names_safe: list[str] = []
        self.abi_param_names: list[str] = []
        self.extra_param_inits: list[str] = []

        for idx, rty_s in enumerate(rust_args):
            cname = param_names[idx] if idx < len(param_names) else f"_arg{idx}"
            sname = self._safe_ident(cname)
            self.param_names_safe.append(sname)
            abi_ct = _rust_str_to_ctype(rty_s)
            c_ct = c_param_types[idx] if (c_param_types and idx < len(c_param_types)) else None
            # Preserve C signedness (e.g. `int b` vs ABI `u32`) and typed pointers (`float *p` vs `*mut u8`)!
            use_c_ct = False
            if c_ct is not None and c_ct != abi_ct:
                if (abi_ct.is_int() and c_ct.is_int()) or (abi_ct.is_ptr() and c_ct.is_ptr()) or (abi_ct.is_ptr() and c_ct.is_int()) or (abi_ct.is_int() and c_ct.is_ptr()):
                    use_c_ct = True
            if use_c_ct and c_ct is not None:
                raw_name = f"__abi_p{idx}"
                self.abi_param_names.append(raw_name)
                self.vars[sname] = c_ct
                coerced = self._coerce(RExpr(raw_name, abi_ct), c_ct)
                self.extra_param_inits.append(f"    let mut {sname}: {c_ct.rust()} = {coerced.code};")
            else:
                self.abi_param_names.append(sname)
                self.vars[sname] = abi_ct

        # If C declared extra trailing unused params (e.g. jump-thunk stubs `a..h`), bind them to dummy zero locals
        for idx in range(len(rust_args), len(param_names)):
            sname = self._safe_ident(param_names[idx])
            if sname not in self.vars:
                self.vars[sname] = CType("u64", 0)
                self.extra_param_inits.append(f"    let mut {sname}: u64 = 0;")

    def _safe_ident(self, name: str) -> str:
        if name in _RUST_KEYWORDS:
            return name + "_"
        return name

    def _need_helper(self, hname: str) -> None:
        if hname not in self.needed_helpers:
            self.needed_helpers.append(hname)

    def _fresh(self, prefix: str = "__v") -> str:
        self._tmp_counter += 1
        return f"{prefix}{self._tmp_counter}"

    def peek(self, off: int = 0) -> tuple[str, str] | None:
        i = self.pos + off
        return self.toks[i] if 0 <= i < len(self.toks) else None

    def match(self, val: str) -> bool:
        t = self.peek()
        if t and t[1] == val:
            self.pos += 1
            return True
        return False

    def expect(self, val: str) -> None:
        if not self.match(val):
            raise ValueError(f"Expected {val!r}, got {self.peek()!r} near pos {self.pos}")

    def _zero_expr(self, ct: CType) -> str:
        if ct.is_array():
            elem = CType(ct.base, 0, ct.fn_sig, None, ct.vec_elem, ct.agg_size)
            return f"[{self._zero_expr(elem)}; {ct.array_len}]"
        if ct.fn_sig is not None:
            if ct.ptr_depth <= 1:
                return "0usize"
            return f"0usize as {ct.rust()}"
        if ct.is_ptr():
            if ct.ptr_depth == 1:
                inner = "u8" if ct.base == "()" else ct.base
                return f"core::ptr::null_mut::<{inner}>()"
            return f"0usize as {ct.rust()}"
        if ct.is_float():
            return "0.0"
        if ct.base == "core::arch::x86_64::__m128":
            self.used_simd = True
            return "_mm_setzero_ps()"
        if ct.base == "core::arch::x86_64::__m128i":
            self.used_simd = True
            return "_mm_setzero_si128()"
        if ct.base == "core::arch::x86_64::__m128d":
            self.used_simd = True
            return "_mm_setzero_pd()"
        if ct.base == "[u8; 16]":
            return "[0u8; 16]"
        if ct.base == "[f32; 8]":
            return "[0.0f32; 8]"
        if ct.base == "[i32; 8]":
            return "[0i32; 8]"
        if ct.base == "[f64; 4]":
            return "[0.0f64; 4]"
        if ct.vec_elem is not None and ct.base.startswith("["):
            eb, cnt = ct.vec_elem
            ez = "0.0" if eb in ("f32", "f64") else f"0 as {eb}"
            return f"[{ez}; {cnt}]"
        if ct.base == "bool":
            return "false"
        if ct.base in self.agg_by_rust:
            return f"core::mem::zeroed::<{ct.base}>()"
        if ct.base == "()":
            return "()"
        return f"0 as {ct.rust()}"

    def _decay_array(self, expr: RExpr) -> RExpr:
        if not expr.ty.is_array():
            return expr
        elem = CType(expr.ty.base, 0, expr.ty.fn_sig, None, expr.ty.vec_elem, expr.ty.agg_size)
        ptr_ty = CType(elem.base, elem.ptr_depth + 1, elem.fn_sig, None, elem.vec_elem, elem.agg_size)
        if expr.lvalue_var is not None:
            return RExpr(f"({expr.lvalue_var}.as_mut_ptr() as {ptr_ty.rust()})", ptr_ty)
        if expr.lvalue_ptr is not None:
            return RExpr(f"(({expr.lvalue_ptr}) as {ptr_ty.rust()})", ptr_ty)
        return RExpr(f"({expr.code}.as_mut_ptr() as {ptr_ty.rust()})", ptr_ty)

    def _coerce(self, expr: RExpr, target: CType) -> RExpr:
        if expr.ty.is_array() and not target.is_array():
            expr = self._decay_array(expr)
        if expr.ty == target:
            return expr
        c = expr.code
        # Void target
        if target.base == "()" and target.ptr_depth == 0 and target.fn_sig is None:
            return RExpr(f"{{ let _ = {c}; }}", target)
        # Bool target
        if target.base == "bool" and target.ptr_depth == 0 and target.fn_sig is None:
            if expr.ty.is_ptr():
                return RExpr(f"!({c}).is_null()", target)
            if expr.ty.is_fn_ptr():
                return RExpr(f"(({c}) != 0usize)", target)
            if expr.ty.is_float():
                return RExpr(f"(({c}) != 0.0)", target)
            if expr.ty.base == "bool" and expr.ty.ptr_depth == 0:
                return expr
            return RExpr(f"(({c}) != 0)", target)
        # Function pointer target (`ptr_depth == 1`, rust = `usize`)
        if target.is_fn_ptr():
            if expr.ty.is_ptr() or expr.ty.is_int() or expr.ty.is_fn_ptr():
                return RExpr(f"(({c}) as usize)", target)
            raise ValueError(f"Cannot coerce {expr.ty} -> fn_ptr {target}")
        if expr.ty.is_fn_ptr():
            if target.is_ptr():
                return RExpr(f"(({c}) as {target.rust()})", target)
            if target.is_int():
                return RExpr(f"(({c}) as {target.rust()})", target)
        # SIMD 128 <-> SIMD 128 bitcast
        if target.is_simd128() and expr.ty.is_simd128():
            return RExpr(f"core::mem::transmute::<{expr.ty.rust()}, {target.rust()}>({c})", target)
        # Scalar float/int <-> SIMD 128 lane-0 conversions (when ABI inferred f32/f64 while C used __m128)
        if target.base == "core::arch::x86_64::__m128" and target.ptr_depth == 0:
            if expr.ty.base == "f32" and expr.ty.ptr_depth == 0:
                self.used_simd = True
                return RExpr(f"_mm_set_ss({c})", target)
            if expr.ty.base == "f64" and expr.ty.ptr_depth == 0:
                self.used_simd = True
                return RExpr(f"_mm_castpd_ps(_mm_set_sd({c}))", target)
            if expr.ty.is_int():
                self.used_simd = True
                if expr.ty.byte_size() <= 4:
                    return RExpr(f"_mm_castsi128_ps(_mm_cvtsi32_si128(({c}) as i32))", target)
                return RExpr(f"_mm_castsi128_ps(_mm_cvtsi64_si128(({c}) as i64))", target)
        if expr.ty.base == "core::arch::x86_64::__m128" and expr.ty.ptr_depth == 0:
            if target.base == "f32" and target.ptr_depth == 0:
                self.used_simd = True
                return RExpr(f"_mm_cvtss_f32({c})", target)
            if target.base == "f64" and target.ptr_depth == 0:
                self.used_simd = True
                return RExpr(f"_mm_cvtsd_f64(_mm_castps_pd({c}))", target)
            if target.is_int():
                self.used_simd = True
                if target.byte_size() <= 4:
                    return RExpr(f"(_mm_cvtsi128_si32(_mm_castps_si128({c})) as {target.rust()})", target)
                return RExpr(f"(_mm_cvtsi128_si64(_mm_castps_si128({c})) as {target.rust()})", target)
        # Exact x86 cvttss2si / cvttsd2si semantics for float -> integer casts (returns INT_MIN on NaN/overflow, not saturating!)
        if expr.ty.is_float() and target.base in ("i8", "u8", "i16", "u16", "i32", "u32", "i64") and target.ptr_depth == 0:
            self.used_simd = True
            if expr.ty.base == "f32" and target.base == "i32":
                return RExpr(f"_mm_cvtt_ss2si(_mm_set_ss({c}))", target)
            if expr.ty.base == "f32" and target.base == "i64":
                return RExpr(f"_mm_cvttss_si64(_mm_set_ss({c}))", target)
            if expr.ty.base == "f32" and target.base == "u32":
                return RExpr(f"(_mm_cvttss_si64(_mm_set_ss({c})) as u32)", target)
            if expr.ty.base == "f32" and target.base in ("i8", "u8", "i16", "u16"):
                return RExpr(f"(_mm_cvtt_ss2si(_mm_set_ss({c})) as {target.base})", target)
            if expr.ty.base == "f64" and target.base == "i32":
                return RExpr(f"_mm_cvttsd_si32(_mm_set_sd({c}))", target)
            if expr.ty.base == "f64" and target.base == "i64":
                return RExpr(f"_mm_cvttsd_si64(_mm_set_sd({c}))", target)
            if expr.ty.base == "f64" and target.base == "u32":
                return RExpr(f"(_mm_cvttsd_si64(_mm_set_sd({c})) as u32)", target)
            if expr.ty.base == "f64" and target.base in ("i8", "u8", "i16", "u16"):
                return RExpr(f"(_mm_cvttsd_si32(_mm_set_sd({c})) as {target.base})", target)
        # SIMD 256 <-> SIMD 256 / 32-byte vector bitcast
        if target.byte_size() == expr.ty.byte_size() and (target.is_simd() or expr.ty.is_simd() or target.is_vec() or expr.ty.is_vec()):
            return RExpr(f"core::mem::transmute::<{expr.ty.rust()}, {target.rust()}>({c})", target)
        # Pointer -> Pointer
        if target.is_ptr() and expr.ty.is_ptr():
            return RExpr(f"(({c}) as {target.rust()})", target)
        # Int -> Pointer
        if target.is_ptr() and expr.ty.is_int():
            return RExpr(f"(({c}) as usize as {target.rust()})", target)
        # Pointer -> Int
        if target.is_int() and expr.ty.is_ptr():
            return RExpr(f"(({c}) as usize as {target.rust()})", target)
        # Int/Float -> Int/Float
        if (target.is_int() or target.is_float()) and (expr.ty.is_int() or expr.ty.is_float()):
            if expr.ty.base == "bool":
                if target.is_float():
                    return RExpr(f"((({c}) as u8) as {target.rust()})", target)
                return RExpr(f"(({c}) as {target.rust()})", target)
            return RExpr(f"(({c}) as {target.rust()})", target)
        # Struct/Union of same size transmute fallback (e.g. `Pair16` <-> `u128` or `__m128`)
        if target.byte_size() == expr.ty.byte_size() and (target.base in self.agg_by_rust or expr.ty.base in self.agg_by_rust):
            return RExpr(f"core::mem::transmute::<{expr.ty.rust()}, {target.rust()}>({c})", target)
        raise ValueError(f"Unsupported coercion {expr.ty} -> {target}")

    # ------------------------------------------------------------------
    # Aggregate (`struct` / `union`) & Full C Type Parsing
    # ------------------------------------------------------------------

    def _emit_agg_rust(self, agg: AggregateDef) -> None:
        lines = [f"#[repr(C)]", f"#[derive(Copy, Clone)]", f"{agg.kind} {agg.rust_name} {{"]
        for fname, fty in agg.direct_fields:
            lines.append(f"    pub {fname}: {fty.rust()},")
        lines.append("}")
        self.emitted_agg_defs.append("\n".join(lines))

    def _parse_inline_aggregate_def(self, kind: str) -> AggregateDef:
        """Parse `struct [Tag] { fields... }` or `union [Tag] { fields... }` (after `struct`/`union` consumed)."""
        tag: str | None = None
        t = self.peek()
        if t and t[0] == "IDENT" and self.peek(1) and self.peek(1)[1] == "{":
            tag = t[1]
            self.pos += 1
        self.expect("{")
        self._agg_counter += 1
        rname = f"__V2{'Union' if kind == 'union' else 'Struct'}{self._agg_counter}"
        direct_fields: list[tuple[str, CType]] = []
        member_map: dict[str, tuple[str, CType]] = {}
        anon_idx = 0
        total_size = 0
        max_size = 0

        while self.peek() and self.peek()[1] != "}":
            ft = self.peek()
            if ft and ft[1] in ("struct", "union"):
                sub_kind = ft[1]
                self.pos += 1
                # Nested inline struct/union `{ ... } [name];`
                if (self.peek() and self.peek()[1] == "{") or (
                    self.peek() and self.peek()[0] == "IDENT" and self.peek(1) and self.peek(1)[1] == "{"
                ):
                    sub_agg = self._parse_inline_aggregate_def(sub_kind)
                    sub_ct = CType(sub_agg.rust_name, 0, agg_size=sub_agg.size)
                    if self.match(";"):
                        # Anonymous nested struct/union!
                        fname = f"__anon{anon_idx}"
                        anon_idx += 1
                        direct_fields.append((fname, sub_ct))
                        for m_name, (m_path, m_ty) in sub_agg.member_map.items():
                            member_map[m_name] = (f"{fname}.{m_path}", m_ty)
                        total_size += sub_agg.size
                        max_size = max(max_size, sub_agg.size)
                        continue
                    # Named nested struct/union field(s)
                    while True:
                        stars = 0
                        while self.match("*"):
                            stars += 1
                            while self.peek() and self.peek()[1] in ("const", "volatile", "restrict"):
                                self.pos += 1
                        nt = self.peek()
                        if not nt or nt[0] != "IDENT":
                            raise ValueError(f"Expected field name in {kind}, got {nt!r}")
                        self.pos += 1
                        fn_safe = self._safe_ident(nt[1])
                        arr_len = self._parse_optional_array_dim()
                        fty = CType(sub_agg.rust_name, stars, array_len=arr_len, agg_size=sub_agg.size)
                        direct_fields.append((fn_safe, fty))
                        member_map[nt[1]] = (fn_safe, fty)
                        sz = fty.byte_size()
                        total_size += sz
                        max_size = max(max_size, sz)
                        if not self.match(","):
                            break
                    self.expect(";")
                    continue
                else:
                    # Pointer/value field of previously defined struct/union
                    self.pos -= 1

            # Normal field declaration inside struct/union (including fn_ptr fields!)
            f_decls = self._parse_field_decl_list()
            for c_fname, fty in f_decls:
                fn_safe = self._safe_ident(c_fname)
                direct_fields.append((fn_safe, fty))
                member_map[c_fname] = (fn_safe, fty)
                sz = fty.byte_size()
                total_size += sz
                max_size = max(max_size, sz)

        self.expect("}")
        agg_sz = max(1, max_size if kind == "union" else total_size)
        agg = AggregateDef(rname, kind, direct_fields, member_map, agg_sz)
        self.agg_by_rust[rname] = agg
        if tag:
            self.aggregates[tag] = agg
        self._emit_agg_rust(agg)
        return agg

    def _parse_optional_array_dim(self) -> int | None:
        if not self.match("["):
            return None
        if self.match("]"):
            return 0
        # Evaluate simple constant integer expression inside `[...]`
        dim = self._eval_const_int_expr()
        self.expect("]")
        return max(1, dim)

    def _eval_const_int_expr(self) -> int:
        # Handle simple constant int expressions like `56`, `0x10`, `4 * 4`, `-1`, `1 << 4`
        toks = []
        depth = 0
        while self.peek():
            v = self.peek()[1]
            if v in ("]", ":", ",", ";") and depth == 0:
                break
            if v == "(":
                depth += 1
            elif v == ")":
                if depth == 0:
                    break
                depth -= 1
            toks.append(self.peek())
            self.pos += 1
        parts = []
        for k, v in toks:
            if k in ("HEX", "INT"):
                parts.append(v.rstrip("uUlL"))
            elif k == "CHAR":
                parts.append(str(_decode_c_char_lit(v)))
            elif v in ("+", "-", "*", "/", "%", "<<", ">>", "&", "|", "^", "~", "(", ")"):
                parts.append("//" if v == "/" else v)
            else:
                raise ValueError(f"Non-constant token in int expr: {v!r}")
        return int(eval(" ".join(parts), {"__builtins__": {}}, {}))

    def _parse_base_type_spec(self) -> CType | None:
        """Parse base type specifier (without trailing pointer `*`s or declarator)."""
        save = self.pos
        t = self.peek()
        if not t:
            return None
        # `struct Tag` / `union Tag` / `enum Tag`
        if t[1] in ("struct", "union", "enum"):
            kw = t[1]
            self.pos += 1
            nt = self.peek()
            if nt and nt[0] == "IDENT":
                self.pos += 1
                ct = _parse_c_base_type(f"{kw} {nt[1]}", self.typedefs, self.aggregates)
                if ct is not None:
                    return ct
                # Unknown struct tag — allow if followed by `*` (opaque pointer)
                if self.peek() and self.peek()[1] == "*":
                    return CType("u8", 0)
            self.pos = save
            return None

        parts: list[str] = []
        while True:
            t = self.peek()
            if t and t[0] == "IDENT":
                if t[1] in _TYPE_KEYWORDS:
                    parts.append(t[1])
                    self.pos += 1
                    continue
                if all(p in _QUALIFIERS for p in parts) and (t[1] in self.typedefs or t[1] in self.aggregates):
                    parts.append(t[1])
                    self.pos += 1
                    # Consume trailing qualifiers like `const` / `volatile`
                    while self.peek() and self.peek()[1] in _QUALIFIERS:
                        self.pos += 1
                    break
            break
        if not parts:
            self.pos = save
            return None
        ct = _parse_c_base_type(" ".join(parts), self.typedefs, self.aggregates)
        if ct is None:
            self.pos = save
            return None
        return ct

    def _try_parse_type(self) -> CType | None:
        """Parse a full C type name (including pointers AND function-pointer types like `void (**)(void *, int)`)."""
        save = self.pos
        base_ct = self._parse_base_type_spec()
        if base_ct is None:
            return None
        # Leading stars on return type (e.g. `void *(*)(int)`)
        stars = 0
        while self.match("*"):
            stars += 1
            while self.peek() and self.peek()[1] in ("const", "volatile", "restrict", "__restrict", "__restrict__"):
                self.pos += 1
        ret_ct = CType(base_ct.base, base_ct.ptr_depth + stars, base_ct.fn_sig, None, base_ct.vec_elem, base_ct.agg_size)

        # Check for function-pointer declarator `(*...) (param_types...)`
        if self.peek() and self.peek()[1] == "(":
            fp_save = self.pos
            self.pos += 1
            fp_stars = 0
            while self.match("*"):
                fp_stars += 1
                while self.peek() and self.peek()[1] in ("const", "volatile", "restrict"):
                    self.pos += 1
            if fp_stars > 0 and self.match(")") and self.match("("):
                p_types = self._parse_fn_type_params()
                if p_types is not None:
                    return CType("usize", fp_stars, fn_sig=(p_types, ret_ct))
            self.pos = fp_save

        return ret_ct

    def _parse_fn_type_params(self) -> list[CType] | None:
        """Parse parameter type list inside `(...)` after `(` is consumed."""
        p_types: list[CType] = []
        if self.match(")"):
            return p_types
        # Handle `(void)`
        if self.peek() and self.peek()[1] == "void" and self.peek(1) and self.peek(1)[1] == ")":
            self.pos += 2
            return p_types
        while True:
            # Ellipsis `...`
            if self.peek() and self.peek()[1] == "." and self.peek(1) and self.peek(1)[1] == ".":
                self.pos += 3
                self.expect(")")
                return p_types
            pt = self._try_parse_type()
            if pt is None:
                return None
            # Optional parameter name (ignore)
            if self.peek() and self.peek()[0] == "IDENT":
                self.pos += 1
            # Optional array `[]` -> pointer decay
            if self.match("["):
                while self.peek() and self.peek()[1] != "]":
                    self.pos += 1
                self.expect("]")
                pt = CType(pt.base, pt.ptr_depth + 1, pt.fn_sig, None, pt.vec_elem, pt.agg_size)
            p_types.append(pt)
            if self.match(")"):
                return p_types
            if not self.match(","):
                return None

    def _parse_field_decl_list(self) -> list[tuple[str, CType]]:
        """Parse `<type> declarator1, declarator2;` inside a struct/union body."""
        base_ct = self._parse_base_type_spec()
        if base_ct is None:
            raise ValueError(f"Unsupported struct/union field at {self.peek()!r}")
        out: list[tuple[str, CType]] = []
        while True:
            stars = 0
            while self.match("*"):
                stars += 1
                while self.peek() and self.peek()[1] in ("const", "volatile", "restrict"):
                    self.pos += 1
            # Function pointer field: `void (*cb)(int, void *);`
            if self.peek() and self.peek()[1] == "(":
                self.pos += 1
                fp_stars = 0
                while self.match("*"):
                    fp_stars += 1
                nt = self.peek()
                if not nt or nt[0] != "IDENT":
                    raise ValueError(f"Expected fn ptr field name, got {nt!r}")
                self.pos += 1
                cname = nt[1]
                self.expect(")")
                self.expect("(")
                p_types = self._parse_fn_type_params()
                if p_types is None:
                    raise ValueError("Invalid fn ptr field params")
                ret_ct = CType(base_ct.base, base_ct.ptr_depth + stars, base_ct.fn_sig, None, base_ct.vec_elem, base_ct.agg_size)
                out.append((cname, CType("usize", fp_stars, fn_sig=(p_types, ret_ct))))
            else:
                nt = self.peek()
                if not nt or nt[0] != "IDENT":
                    raise ValueError(f"Expected field name, got {nt!r}")
                self.pos += 1
                cname = nt[1]
                arr_len = self._parse_optional_array_dim()
                fty = CType(base_ct.base, base_ct.ptr_depth + stars, base_ct.fn_sig, arr_len, base_ct.vec_elem, base_ct.agg_size)
                out.append((cname, fty))
            if not self.match(","):
                break
        self.expect(";")
        return out

    def _is_decl_ahead(self) -> bool:
        t = self.peek()
        if not t:
            return False
        if t[1] == "typedef":
            return True
        if t[1] in ("struct", "union"):
            # `union { ... } u;` or `struct Foo { ... } s;` or `struct Foo *p;`
            if self.peek(1) and self.peek(1)[1] == "{":
                return True
            if self.peek(1) and self.peek(1)[0] == "IDENT":
                if self.peek(2) and self.peek(2)[1] == "{":
                    return True
                if self.peek(2) and (self.peek(2)[1] == "*" or self.peek(2)[0] == "IDENT"):
                    return True
        save = self.pos
        base_ct = self._parse_base_type_spec()
        if base_ct is None:
            return False
        while self.match("*"):
            while self.peek() and self.peek()[1] in ("const", "volatile", "restrict", "__restrict", "__restrict__"):
                self.pos += 1
        nt = self.peek()
        ok = False
        if nt and nt[0] == "IDENT" and nt[1] not in ("return", "if", "else", "while", "for", "do", "switch", "goto", "break", "continue", "sizeof"):
            ok = True
        elif nt and nt[1] == "(":
            # Function pointer variable declaration: `void (**vt)(...) = ...;`
            self.pos += 1
            fp_stars = 0
            while self.match("*"):
                fp_stars += 1
            if fp_stars > 0 and self.peek() and self.peek()[0] == "IDENT":
                ok = True
        self.pos = save
        return ok

    # ------------------------------------------------------------------
    # Statements & Control Flow (incl. do..while, switch, break/continue, goto)
    # ------------------------------------------------------------------

    def _body_has_goto(self) -> bool:
        return any(k == "IDENT" and v == "goto" for k, v in self.toks)

    def parse_block(self, indent: str = "    ") -> list[str]:
        self.expect("{")
        lines = self._parse_stmt_list_until("}", indent)
        self.expect("}")
        return lines

    def _parse_stmt_list_until(self, stop_tok: str, indent: str) -> list[str]:
        """Parse statements until `stop_tok`, handling forward top-level `goto label;` via labeled blocks."""
        # Peek ahead for any top-level labels `lbl:` inside this block so forward `goto lbl;` works cleanly!
        # Find top-level labels at brace-depth 0 within this block.
        top_labels: dict[str, int] = {}
        d = 0
        j = self.pos
        n = len(self.toks)
        while j < n:
            v = self.toks[j][1]
            if v == "{":
                d += 1
            elif v == "}":
                if d == 0:
                    break
                d -= 1
            elif d == 0 and self.toks[j][0] == "IDENT" and v not in ("case", "default") and j + 1 < n and self.toks[j + 1][1] == ":":
                top_labels[v] = j
            j += 1

        if not top_labels:
            lines: list[str] = []
            while self.peek() and self.peek()[1] != stop_tok:
                lines.extend(self.parse_stmt(indent))
            return lines

        # Check if ALL `goto X;` in this block jump forward to one of `top_labels`!
        # Collect statements grouped by segments ending at each top-level label.
        ordered_labels = sorted(top_labels.items(), key=lambda kv: kv[1])
        # Verify no backward goto to any top-level label
        seen_labels: set[str] = set()
        backward = False
        k = self.pos
        while k < j:
            if k in {pos for _, pos in ordered_labels}:
                seen_labels.add(self.toks[k][1])
            elif self.toks[k][1] == "goto" and k + 1 < j and self.toks[k + 1][0] == "IDENT":
                tgt = self.toks[k + 1][1]
                if tgt in seen_labels or tgt not in top_labels:
                    backward = True
                    break
            k += 1

        if backward:
            # Fall back to general CFG state-machine lowering (handled at top-level function entry)
            raise _NeedGotoCFG()

        # Pure forward-label lowering!
        # Wait: if a variable is declared BEFORE the forward goto block and used AFTER the label,
        # wrapping in `'lbl: { let mut r = 0; ... }` would hide `r` after the block!
        # SOLUTION: hoist all `let mut var: T = zero;` declarations inside this block BEFORE the labeled block!
        # Even simpler and 100% general: for any function with ANY `goto`, use the flat CFG state machine
        # OR hoist declarations! Wait: let's check how clean hoisting is:
        # Collect leading declarations before the first `if`/non-decl stmt, emit them outside `'lbl: { ... }`,
        # and only wrap from the first statement that can jump to `lbl` up to `lbl:`!
        if len(ordered_labels) == 1:
            lbl_name, lbl_pos = ordered_labels[0]
            # Find the first statement index that contains `goto lbl_name` (or just hoist leading decls!)
            leading: list[str] = []
            while self.pos < lbl_pos and self._is_decl_ahead():
                leading.extend(self.parse_decl(indent))
            # Check if any further decls appear between self.pos and lbl_pos
            has_inner_decl = False
            inner_lines: list[str] = []
            self._forward_goto_labels = getattr(self, "_forward_goto_labels", set()) | {lbl_name}
            while self.pos < lbl_pos:
                if self._is_decl_ahead():
                    has_inner_decl = True
                inner_lines.extend(self.parse_stmt(indent + "    "))
            # Consume `lbl_name:`
            self.expect(lbl_name)
            self.expect(":")
            after_lines: list[str] = []
            while self.peek() and self.peek()[1] != stop_tok:
                after_lines.extend(self.parse_stmt(indent))
            if not has_inner_decl:
                return [*leading, f"{indent}'__lbl_{lbl_name}: {{", *inner_lines, f"{indent}}}", *after_lines]
            # If an inner decl was used after label, fall back to full CFG lowering!
            raise _NeedGotoCFG()

        raise _NeedGotoCFG()

    def parse_stmt(self, indent: str = "    ") -> list[str]:
        t = self.peek()
        if t is None:
            return []
        if t[1] == ";":
            self.pos += 1
            return []
        if t[1] == "{":
            inner = self.parse_block(indent + "    ")
            return [f"{indent}{{", *inner, f"{indent}}}"]
        if t[1] == "typedef":
            self._parse_local_typedef()
            return []
        # Labeled statement `label: stmt` (when unused label appears)
        if t[0] == "IDENT" and t[1] not in ("case", "default") and self.peek(1) and self.peek(1)[1] == ":":
            self.pos += 2
            return self.parse_stmt(indent)
        if t[1] == "goto":
            self.pos += 1
            lt = self.peek()
            if not lt or lt[0] != "IDENT":
                raise ValueError(f"Expected goto label, got {lt!r}")
            self.pos += 1
            self.expect(";")
            fwd = getattr(self, "_forward_goto_labels", set())
            if lt[1] in fwd:
                return [f"{indent}break '__lbl_{lt[1]};"]
            raise _NeedGotoCFG()
        if t[1] == "break":
            self.pos += 1
            self.expect(";")
            if self._switch_label_stack and self._switch_label_stack[-1] is not None:
                return [f"{indent}break '{self._switch_label_stack[-1]};"]
            return [f"{indent}break;"]
        if t[1] == "continue":
            self.pos += 1
            self.expect(";")
            return [f"{indent}continue;"]
        if t[1] == "return":
            self.pos += 1
            if self.match(";"):
                if self.rust_ret.base == "()" and self.rust_ret.ptr_depth == 0:
                    return [f"{indent}return;"]
                return [f"{indent}return {self._zero_expr(self.rust_ret)};"]
            e = self.parse_expr()
            self.expect(";")
            if self.rust_ret.base == "()" and self.rust_ret.ptr_depth == 0:
                return [f"{indent}let _ = {e.code};", f"{indent}return;"]
            e = self._coerce(e, self.rust_ret)
            return [f"{indent}return {e.code};"]
        if t[1] == "if":
            self.pos += 1
            self.expect("(")
            cond = self._coerce(self.parse_expr(), CType("bool", 0))
            self.expect(")")
            then_lines = self.parse_block(indent + "    ") if (self.peek() and self.peek()[1] == "{") else self.parse_stmt(indent + "    ")
            lines = [f"{indent}if {cond.code} {{", *then_lines]
            if self.match("else"):
                else_lines = self.parse_block(indent + "    ") if (self.peek() and self.peek()[1] == "{") else self.parse_stmt(indent + "    ")
                lines.append(f"{indent}}} else {{")
                lines.extend(else_lines)
            lines.append(f"{indent}}}")
            return lines
        if t[1] == "while":
            self.pos += 1
            self.expect("(")
            cond = self._coerce(self.parse_expr(), CType("bool", 0))
            self.expect(")")
            self._switch_label_stack.append(None)
            try:
                body = self.parse_block(indent + "    ") if (self.peek() and self.peek()[1] == "{") else self.parse_stmt(indent + "    ")
            finally:
                self._switch_label_stack.pop()
            return [f"{indent}while {cond.code} {{", *body, f"{indent}}}"]
        if t[1] == "do":
            self.pos += 1
            self._switch_label_stack.append(None)
            try:
                body = self.parse_block(indent + "    ") if (self.peek() and self.peek()[1] == "{") else self.parse_stmt(indent + "    ")
            finally:
                self._switch_label_stack.pop()
            self.expect("while")
            self.expect("(")
            cond = self._coerce(self.parse_expr(), CType("bool", 0))
            self.expect(")")
            self.expect(";")
            first_var = self._fresh("__do_first")
            return [
                f"{indent}let mut {first_var}: bool = true;",
                f"{indent}while {first_var} || ({cond.code}) {{",
                f"{indent}    {first_var} = false;",
                *body,
                f"{indent}}}",
            ]
        if t[1] == "for":
            self.pos += 1
            self.expect("(")
            init_lines: list[str] = []
            if not self.match(";"):
                if self._is_decl_ahead():
                    init_lines = self.parse_decl(indent + "    ")
                else:
                    ie = self.parse_expr()
                    self.expect(";")
                    init_lines = [f"{indent}    {ie.code};"]
            cond = RExpr("true", CType("bool", 0))
            if not self.match(";"):
                cond = self._coerce(self.parse_expr(), CType("bool", 0))
                self.expect(";")
            step_lines: list[str] = []
            if not self.match(")"):
                se = self.parse_expr()
                self.expect(")")
                step_lines = [f"{indent}        {se.code};"]
            self._switch_label_stack.append(None)
            try:
                body = self.parse_block(indent + "        ") if (self.peek() and self.peek()[1] == "{") else self.parse_stmt(indent + "        ")
            finally:
                self._switch_label_stack.pop()
            # Note: if body contains `continue;` and step_lines is non-empty, use a first-flag so `continue;` still runs step!
            if step_lines and any("continue;" in ln for ln in body):
                fv = self._fresh("__for_first")
                return [
                    f"{indent}{{",
                    *init_lines,
                    f"{indent}    let mut {fv}: bool = true;",
                    f"{indent}    loop {{",
                    f"{indent}        if !{fv} {{",
                    *[f"    {s}" for s in step_lines],
                    f"{indent}        }}",
                    f"{indent}        {fv} = false;",
                    f"{indent}        if !({cond.code}) {{ break; }}",
                    *body,
                    f"{indent}    }}",
                    f"{indent}}}",
                ]
            return [f"{indent}{{", *init_lines, f"{indent}    while {cond.code} {{", *body, *step_lines, f"{indent}    }}", f"{indent}}}"]
        if t[1] == "switch":
            return self._parse_switch(indent)
        if self._is_decl_ahead():
            return self.parse_decl(indent)
        e = self.parse_expr()
        self.expect(";")
        return [f"{indent}{e.code};"]

    def _parse_switch(self, indent: str) -> list[str]:
        self.expect("switch")
        self.expect("(")
        scrut = self.parse_expr()
        self.expect(")")
        self.expect("{")
        # Promote scrutinee to i64/u64 or its integer type
        st_ty = scrut.ty if scrut.ty.is_int() else CType("i64", 0)
        scrut_c = self._coerce(scrut, st_ty)
        sw_lbl = self._fresh("__sw")
        # Parse list of (labels_or_None_for_default, stmts_lines)
        # Group consecutive `case C1: case C2:` labels that share a body!
        groups: list[tuple[list[int | None], list[str]]] = []
        cur_labels: list[int | None] = []
        cur_stmts: list[str] = []

        self._switch_label_stack.append(sw_lbl)
        try:
            while self.peek() and self.peek()[1] != "}":
                t = self.peek()
                if t[1] == "case":
                    if cur_stmts:
                        groups.append((cur_labels, cur_stmts))
                        cur_labels = []
                        cur_stmts = []
                    self.pos += 1
                    cval = self._eval_const_int_expr()
                    self.expect(":")
                    cur_labels.append(cval)
                elif t[1] == "default":
                    if cur_stmts:
                        groups.append((cur_labels, cur_stmts))
                        cur_labels = []
                        cur_stmts = []
                    self.pos += 1
                    self.expect(":")
                    cur_labels.append(None)
                else:
                    cur_stmts.extend(self.parse_stmt(indent + "            "))
            if cur_labels or cur_stmts:
                groups.append((cur_labels, cur_stmts))
        finally:
            self._switch_label_stack.pop()
        self.expect("}")

        # Check if any non-last group falls through (doesn't end with break/return/continue)
        def _terminates(slines: list[str]) -> bool:
            if not slines:
                return True
            last = slines[-1].strip()
            return (
                last.startswith("return")
                or last.startswith("break")
                or last.startswith("continue")
            )

        has_fallthrough = any(not _terminates(g[1]) for g in groups[:-1])
        if not has_fallthrough:
            lines = [f"{indent}'{sw_lbl}: {{", f"{indent}    match {scrut_c.code} {{"]
            has_default = False
            for lbls, slines in groups:
                if None in lbls:
                    has_default = True
                    pat = "_"
                else:
                    pat = " | ".join(f"{v}" for v in lbls)
                lines.append(f"{indent}        {pat} => {{")
                lines.extend(slines)
                lines.append(f"{indent}        }}")
            if not has_default:
                lines.append(f"{indent}        _ => {{}}")
            lines.append(f"{indent}    }}")
            lines.append(f"{indent}}}")
            return lines

        # Fallthrough switch: dispatch to initial group index, then step through sequentially until break/return!
        sv = self._fresh("__sw_idx")
        lines = [
            f"{indent}'{sw_lbl}: {{",
            f"{indent}    let mut {sv}: usize = match {scrut_c.code} {{",
        ]
        default_idx = len(groups)
        for idx, (lbls, _) in enumerate(groups):
            if None in lbls:
                default_idx = idx
            non_def = [v for v in lbls if v is not None]
            if non_def:
                pat = " | ".join(str(v) for v in non_def)
                lines.append(f"{indent}        {pat} => {idx},")
        lines.append(f"{indent}        _ => {default_idx},")
        lines.append(f"{indent}    }};")
        for idx, (_, slines) in enumerate(groups):
            lines.append(f"{indent}    if {sv} <= {idx} {{")
            lines.extend(slines)
            lines.append(f"{indent}    }}")
        lines.append(f"{indent}}}")
        return lines

    def _parse_local_typedef(self) -> None:
        self.expect("typedef")
        # Handle `typedef struct/union [Tag] { ... } Alias;`
        if self.peek() and self.peek()[1] in ("struct", "union"):
            kind = self.peek()[1]
            self.pos += 1
            if (self.peek() and self.peek()[1] == "{") or (
                self.peek() and self.peek()[0] == "IDENT" and self.peek(1) and self.peek(1)[1] == "{"
            ):
                agg = self._parse_inline_aggregate_def(kind)
                stars = 0
                while self.match("*"):
                    stars += 1
                nt = self.peek()
                if nt and nt[0] == "IDENT":
                    self.pos += 1
                    self.typedefs[nt[1]] = CType(agg.rust_name, stars, agg_size=agg.size)
                self.expect(";")
                return
            self.pos -= 1
        base_ct = self._parse_base_type_spec()
        if base_ct is None:
            # Skip unknown typedef until `;`
            while self.peek() and self.peek()[1] != ";":
                self.pos += 1
            self.match(";")
            return
        stars = 0
        while self.match("*"):
            stars += 1
        # Function pointer typedef `typedef void (*Fn)(int);`
        if self.peek() and self.peek()[1] == "(":
            self.pos += 1
            fp_stars = 0
            while self.match("*"):
                fp_stars += 1
            nt = self.peek()
            if nt and nt[0] == "IDENT":
                self.pos += 1
                alias = nt[1]
                self.expect(")")
                self.expect("(")
                p_types = self._parse_fn_type_params()
                if p_types is not None:
                    ret_ct = CType(base_ct.base, base_ct.ptr_depth + stars, base_ct.fn_sig, None, base_ct.vec_elem, base_ct.agg_size)
                    self.typedefs[alias] = CType("usize", fp_stars, fn_sig=(p_types, ret_ct))
            self.expect(";")
            return
        nt = self.peek()
        if nt and nt[0] == "IDENT":
            self.pos += 1
            self.typedefs[nt[1]] = CType(base_ct.base, base_ct.ptr_depth + stars, base_ct.fn_sig, base_ct.array_len, base_ct.vec_elem, base_ct.agg_size)
        while self.peek() and self.peek()[1] != ";":
            self.pos += 1
        self.expect(";")

    def parse_decl(self, indent: str) -> list[str]:
        # Inline `struct/union [Tag] { ... } var1, var2;`
        t = self.peek()
        if t and t[1] in ("struct", "union"):
            if (self.peek(1) and self.peek(1)[1] == "{") or (
                self.peek(1) and self.peek(1)[0] == "IDENT" and self.peek(2) and self.peek(2)[1] == "{"
            ):
                kind = t[1]
                self.pos += 1
                agg = self._parse_inline_aggregate_def(kind)
                if self.match(";"):
                    return []
                base_ct = CType(agg.rust_name, 0, agg_size=agg.size)
                return self._parse_declarators_after_base(base_ct, indent)

        base_ct = self._parse_base_type_spec()
        if base_ct is None:
            raise ValueError(f"Unsupported C declaration at {self.peek()!r}")
        return self._parse_declarators_after_base(base_ct, indent)

    def _parse_declarators_after_base(self, base_ct: CType, indent: str) -> list[str]:
        lines: list[str] = []
        while True:
            stars = 0
            while self.match("*"):
                stars += 1
                while self.peek() and self.peek()[1] in ("const", "volatile", "restrict", "__restrict", "__restrict__"):
                    self.pos += 1
            # Function-pointer variable declaration: `void (**vt)(void *, void *, int) = ...;`
            if self.peek() and self.peek()[1] == "(":
                self.pos += 1
                fp_stars = 0
                while self.match("*"):
                    fp_stars += 1
                    while self.peek() and self.peek()[1] in ("const", "volatile", "restrict"):
                        self.pos += 1
                nt = self.peek()
                if not nt or nt[0] != "IDENT":
                    raise ValueError(f"Expected fn ptr declarator name, got {nt!r}")
                self.pos += 1
                vname = self._safe_ident(nt[1])
                self.expect(")")
                self.expect("(")
                p_types = self._parse_fn_type_params()
                if p_types is None:
                    raise ValueError("Unsupported fn ptr param list")
                ret_ct = CType(base_ct.base, base_ct.ptr_depth + stars, base_ct.fn_sig, None, base_ct.vec_elem, base_ct.agg_size)
                vty = CType("usize", fp_stars, fn_sig=(p_types, ret_ct))
                self.vars[vname] = vty
            else:
                nt = self.peek()
                if not nt or nt[0] != "IDENT":
                    raise ValueError(f"Expected declarator name, got {nt!r}")
                self.pos += 1
                vname = self._safe_ident(nt[1])
                arr_len = self._parse_optional_array_dim()
                vty = CType(
                    base_ct.base,
                    base_ct.ptr_depth + stars,
                    base_ct.fn_sig,
                    arr_len if stars == 0 else None,
                    base_ct.vec_elem,
                    base_ct.agg_size,
                )
                self.vars[vname] = vty

            if self.match("="):
                if self.peek() and self.peek()[1] == "{":
                    init_code = self._parse_brace_initializer(vty)
                    lines.append(f"{indent}let mut {vname}: {vty.rust()} = {init_code};")
                else:
                    val = self._coerce(self.parse_assign(), vty)
                    lines.append(f"{indent}let mut {vname}: {vty.rust()} = {val.code};")
            else:
                lines.append(f"{indent}let mut {vname}: {vty.rust()} = {self._zero_expr(vty)};")
            if not self.match(","):
                break
        self.expect(";")
        return lines

    def _parse_brace_initializer(self, vty: CType) -> str:
        """Parse `{ e0, e1, ... }` initializer for arrays, vectors, structs, or scalars."""
        self.expect("{")
        items: list[RExpr] = []
        if not self.match("}"):
            while True:
                if self.peek() and self.peek()[1] == "}":
                    self.pos += 1
                    break
                items.append(self.parse_assign())
                if self.match("}"):
                    break
                self.expect(",")
        # Array initializer
        if vty.is_array():
            n = vty.array_len or len(items)
            elem = CType(vty.base, 0, vty.fn_sig, None, vty.vec_elem, vty.agg_size)
            vals = [self._coerce(items[i], elem).code if i < len(items) else self._zero_expr(elem) for i in range(n)]
            return f"[{', '.join(vals)}]"
        # Vector / SIMD initializer
        if vty.vec_elem is not None or vty.is_simd():
            if vty.base == "core::arch::x86_64::__m128":
                self.used_simd = True
                elem = CType("f32", 0)
                vals = [self._coerce(items[i], elem).code if i < len(items) else "0.0f32" for i in range(4)]
                return f"core::mem::transmute::<[f32; 4], core::arch::x86_64::__m128>([{', '.join(vals)}])"
            if vty.base == "core::arch::x86_64::__m128i":
                self.used_simd = True
                elem = CType("i32", 0)
                vals = [self._coerce(items[i], elem).code if i < len(items) else "0i32" for i in range(4)]
                return f"core::mem::transmute::<[i32; 4], core::arch::x86_64::__m128i>([{', '.join(vals)}])"
            if vty.base == "[f32; 8]":
                elem = CType("f32", 0)
                vals = [self._coerce(items[i], elem).code if i < len(items) else "0.0f32" for i in range(8)]
                return f"[{', '.join(vals)}]"
            if vty.base == "[i32; 8]":
                elem = CType("i32", 0)
                vals = [self._coerce(items[i], elem).code if i < len(items) else "0i32" for i in range(8)]
                return f"[{', '.join(vals)}]"
            if vty.vec_elem is not None:
                eb, cnt = vty.vec_elem
                elem = CType(eb, 0)
                vals = [self._coerce(items[i], elem).code if i < len(items) else self._zero_expr(elem) for i in range(cnt)]
                return f"[{', '.join(vals)}]"
        # Struct initializer
        if vty.base in self.agg_by_rust:
            agg = self.agg_by_rust[vty.base]
            if agg.kind == "struct":
                f_inits = []
                for idx, (fname, fty) in enumerate(agg.direct_fields):
                    vcode = self._coerce(items[idx], fty).code if idx < len(items) else self._zero_expr(fty)
                    f_inits.append(f"{fname}: {vcode}")
                return f"{agg.rust_name} {{ {', '.join(f_inits)} }}"
            if agg.kind == "union" and items and agg.direct_fields:
                fname, fty = agg.direct_fields[0]
                return f"{agg.rust_name} {{ {fname}: {self._coerce(items[0], fty).code} }}"
            return self._zero_expr(vty)
        # Scalar `{0}`
        if items:
            return self._coerce(items[0], vty).code
        return self._zero_expr(vty)

    # ------------------------------------------------------------------
    # Expressions
    # ------------------------------------------------------------------

    def parse_expr(self) -> RExpr:
        left = self.parse_assign()
        while self.match(","):
            right = self.parse_assign()
            left = RExpr(f"{{ {left.code}; {right.code} }}", right.ty)
        return left

    def parse_assign(self) -> RExpr:
        lhs = self.parse_ternary()
        t = self.peek()
        if t and t[1] in ("=", "+=", "-=", "|=", "&=", "^=", "<<=", ">>=", "*=", "/=", "%="):
            op = t[1]
            self.pos += 1
            rhs = self.parse_assign()
            if op != "=":
                rhs = self._binop(op[:-1], lhs, rhs)
            val = self._coerce(rhs, lhs.ty)
            if lhs.lvalue_ptr is not None:
                return RExpr(
                    f"{{ let __v = {val.code}; core::ptr::write_unaligned(({lhs.lvalue_ptr}) as *mut {lhs.ty.rust()}, __v); __v }}",
                    lhs.ty,
                )
            if lhs.lvalue_global is not None:
                return RExpr(
                    f"{{ let __v = {val.code}; core::ptr::write_unaligned(core::ptr::addr_of_mut!({lhs.lvalue_global}) as *mut {lhs.ty.rust()}, __v); __v }}",
                    lhs.ty,
                )
            if lhs.lvalue_var is not None:
                return RExpr(f"{{ {lhs.lvalue_var} = {val.code}; {lhs.lvalue_var} }}", lhs.ty)
            raise ValueError(f"Unsupported assignment LHS: {lhs.code}")
        return lhs

    def parse_ternary(self) -> RExpr:
        e = self.parse_lor()
        if self.match("?"):
            t_e = self.parse_expr()
            self.expect(":")
            f_e = self.parse_ternary()
            cond = self._coerce(e, CType("bool", 0))
            common = self._common_type(t_e.ty, f_e.ty)
            t_c = self._coerce(t_e, common)
            f_c = self._coerce(f_e, common)
            return RExpr(f"(if {cond.code} {{ {t_c.code} }} else {{ {f_c.code} }})", common)
        return e

    def parse_lor(self) -> RExpr:
        e = self.parse_land()
        while self.match("||"):
            r = self.parse_land()
            e = RExpr(
                f"({self._coerce(e, CType('bool', 0)).code} || {self._coerce(r, CType('bool', 0)).code})",
                CType("bool", 0),
            )
        return e

    def parse_land(self) -> RExpr:
        e = self.parse_bor()
        while self.match("&&"):
            r = self.parse_bor()
            e = RExpr(
                f"({self._coerce(e, CType('bool', 0)).code} && {self._coerce(r, CType('bool', 0)).code})",
                CType("bool", 0),
            )
        return e

    def parse_bor(self) -> RExpr:
        e = self.parse_bxor()
        while self.match("|"):
            e = self._binop("|", e, self.parse_bxor())
        return e

    def parse_bxor(self) -> RExpr:
        e = self.parse_band()
        while self.match("^"):
            e = self._binop("^", e, self.parse_band())
        return e

    def parse_band(self) -> RExpr:
        e = self.parse_eq()
        while self.match("&"):
            e = self._binop("&", e, self.parse_eq())
        return e

    def parse_eq(self) -> RExpr:
        e = self.parse_rel()
        while self.peek() and self.peek()[1] in ("==", "!="):
            op = self.peek()[1]
            self.pos += 1
            e = self._cmpop(op, e, self.parse_rel())
        return e

    def parse_rel(self) -> RExpr:
        e = self.parse_shift()
        while self.peek() and self.peek()[1] in ("<", "<=", ">", ">="):
            op = self.peek()[1]
            self.pos += 1
            e = self._cmpop(op, e, self.parse_shift())
        return e

    def parse_shift(self) -> RExpr:
        e = self.parse_add()
        while self.peek() and self.peek()[1] in ("<<", ">>"):
            op = self.peek()[1]
            self.pos += 1
            e = self._binop(op, e, self.parse_add())
        return e

    def parse_add(self) -> RExpr:
        e = self.parse_mul()
        while self.peek() and self.peek()[1] in ("+", "-"):
            op = self.peek()[1]
            self.pos += 1
            e = self._binop(op, e, self.parse_mul())
        return e

    def parse_mul(self) -> RExpr:
        e = self.parse_unary()
        while self.peek() and self.peek()[1] in ("*", "/", "%"):
            op = self.peek()[1]
            self.pos += 1
            e = self._binop(op, e, self.parse_unary())
        return e

    def _common_type(self, a: CType, b: CType) -> CType:
        if a == b:
            return a
        if a.is_array():
            a = CType(a.base, 1, a.fn_sig, None, a.vec_elem, a.agg_size)
        if b.is_array():
            b = CType(b.base, 1, b.fn_sig, None, b.vec_elem, b.agg_size)
        if a.is_ptr() or a.is_fn_ptr():
            return a
        if b.is_ptr() or b.is_fn_ptr():
            return b
        if a.is_float() or b.is_float():
            return CType("f64", 0) if ("f64" in (a.base, b.base)) else CType("f32", 0)
        rank = {
            "bool": 0, "i8": 1, "u8": 1, "i16": 2, "u16": 2,
            "i32": 3, "u32": 4, "i64": 5, "isize": 5, "u64": 6, "usize": 6,
            "i128": 7, "u128": 8,
        }
        ra = rank.get(a.base, 3)
        rb = rank.get(b.base, 3)
        if max(ra, rb) < 3:
            return CType("i32", 0)
        return a if ra >= rb else b

    def _cmpop(self, op: str, a: RExpr, b: RExpr) -> RExpr:
        a = self._decay_array(a)
        b = self._decay_array(b)
        if a.ty.is_any_ptr_or_fn() or b.ty.is_any_ptr_or_fn():
            return RExpr(f"(({a.code} as usize) {op} ({b.code} as usize))", CType("bool", 0))
        ct = self._common_type(a.ty, b.ty)
        ac = self._coerce(a, ct)
        bc = self._coerce(b, ct)
        return RExpr(f"({ac.code} {op} {bc.code})", CType("bool", 0))

    def _binop(self, op: str, a: RExpr, b: RExpr) -> RExpr:
        a = self._decay_array(a)
        b = self._decay_array(b)
        if op in ("+", "-") and a.ty.is_ptr() and b.ty.is_int():
            es = a.ty.elem_size()
            idx = f"({b.code} as isize)"
            if op == "-":
                idx = f"(-({idx}))"
            scaled = f"({idx}.wrapping_mul({es}))" if es != 1 else idx
            return RExpr(f"((({a.code}) as *mut u8).wrapping_offset({scaled}) as {a.ty.rust()})", a.ty)
        if op == "+" and b.ty.is_ptr() and a.ty.is_int():
            return self._binop("+", b, a)
        if op == "-" and a.ty.is_ptr() and b.ty.is_ptr():
            es = a.ty.elem_size()
            diff = f"(({a.code} as isize).wrapping_sub({b.code} as isize))"
            return RExpr(f"({diff} / {es})" if es != 1 else diff, CType("i64", 0))
        if op in ("<<", ">>"):
            l_ty = a.ty if _RUST_SIZES.get(a.ty.base, 4) >= 4 else CType("i32", 0)
            ac = self._coerce(a, l_ty)
            method = "wrapping_shl" if op == "<<" else "wrapping_shr"
            return RExpr(f"({ac.code}.{method}(({b.code}) as u32))", l_ty)
        ct = self._common_type(a.ty, b.ty)
        ac = self._coerce(a, ct)
        bc = self._coerce(b, ct)
        if ct.is_float():
            return RExpr(f"({ac.code} {op} {bc.code})", ct)
        if op == "+":
            return RExpr(f"({ac.code}.wrapping_add({bc.code}))", ct)
        if op == "-":
            return RExpr(f"({ac.code}.wrapping_sub({bc.code}))", ct)
        if op == "*":
            return RExpr(f"({ac.code}.wrapping_mul({bc.code}))", ct)
        if op == "/":
            return RExpr(f"({ac.code}.wrapping_div({bc.code}))", ct)
        if op == "%":
            return RExpr(f"({ac.code}.wrapping_rem({bc.code}))", ct)
        return RExpr(f"({ac.code} {op} {bc.code})", ct)

    def parse_unary(self) -> RExpr:
        t = self.peek()
        if t is None:
            raise ValueError("Unexpected EOF in unary expr")
        # `sizeof(type)` or `sizeof(expr)`
        if t[1] == "sizeof":
            self.pos += 1
            if self.match("("):
                save = self.pos
                ct = self._try_parse_type()
                if ct is not None and self.match(")"):
                    return RExpr(f"{ct.byte_size()}usize", CType("usize", 0))
                self.pos = save
                sub = self.parse_expr()
                self.expect(")")
                return RExpr(f"{sub.ty.byte_size()}usize", CType("usize", 0))
            sub = self.parse_unary()
            return RExpr(f"{sub.ty.byte_size()}usize", CType("usize", 0))
        # Cast `(type)expr` OR compound literal `(type){...}`
        if t[1] == "(":
            save = self.pos
            self.pos += 1
            ct = self._try_parse_type()
            if ct is not None and self.match(")"):
                if self.peek() and self.peek()[1] == "{":
                    code = self._parse_brace_initializer(ct)
                    return RExpr(code, ct)
                inner = self.parse_unary()
                return self._coerce(inner, ct)
            self.pos = save
        if t[1] == "*":
            self.pos += 1
            sub = self._decay_array(self.parse_unary())
            if sub.ty.is_fn_ptr():
                # In C, dereferencing a function pointer is a no-op (`(*fn)(args)` == `fn(args)`)
                return sub
            if not sub.ty.is_ptr():
                raise ValueError(f"Cannot deref non-pointer {sub.ty}")
            dty = sub.ty.deref()
            if dty.is_simd128():
                self.used_simd = True
            return RExpr(
                f"core::ptr::read_unaligned(({sub.code}) as *const {dty.rust()})",
                dty,
                lvalue_ptr=sub.code,
            )
        if t[1] == "&":
            self.pos += 1
            sub = self.parse_unary()
            if sub.lvalue_ptr is not None:
                return RExpr(sub.lvalue_ptr, CType(sub.ty.base, sub.ty.ptr_depth + 1, sub.ty.fn_sig, None, sub.ty.vec_elem, sub.ty.agg_size))
            if sub.lvalue_global is not None:
                return RExpr(f"(core::ptr::addr_of_mut!({sub.lvalue_global}) as *mut u8)", CType("u8", 1))
            if sub.lvalue_var is not None:
                if sub.ty.is_array():
                    return self._decay_array(sub)
                return RExpr(
                    f"(core::ptr::addr_of_mut!({sub.lvalue_var}) as *mut {sub.ty.rust()})",
                    CType(sub.ty.base, sub.ty.ptr_depth + 1, sub.ty.fn_sig, None, sub.ty.vec_elem, sub.ty.agg_size),
                )
            raise ValueError(f"Cannot take address of {sub.code}")
        if t[1] == "!":
            self.pos += 1
            sub = self._coerce(self.parse_unary(), CType("bool", 0))
            return RExpr(f"(!{sub.code})", CType("bool", 0))
        if t[1] == "~":
            self.pos += 1
            sub = self.parse_unary()
            if _RUST_SIZES.get(sub.ty.base, 4) < 4:
                sub = self._coerce(sub, CType("i32", 0))
            return RExpr(f"(!{sub.code})", sub.ty)
        if t[1] == "-":
            self.pos += 1
            sub = self.parse_unary()
            if sub.ty.is_float():
                return RExpr(f"(-{sub.code})", sub.ty)
            if _RUST_SIZES.get(sub.ty.base, 4) < 4:
                sub = self._coerce(sub, CType("i32", 0))
            return RExpr(f"({sub.code}.wrapping_neg())", sub.ty)
        if t[1] == "+":
            self.pos += 1
            return self.parse_unary()
        if t[1] in ("++", "--"):
            op = "+" if t[1] == "++" else "-"
            self.pos += 1
            sub = self.parse_unary()
            inc = self._coerce(self._binop(op, sub, RExpr("1i32", CType("i32", 0))), sub.ty)
            if sub.lvalue_var:
                return RExpr(f"{{ {sub.lvalue_var} = {inc.code}; {sub.lvalue_var} }}", sub.ty)
            if sub.lvalue_ptr:
                step = f".wrapping_offset({1 if op == '+' else -1})" if sub.ty.is_ptr() else f".{'wrapping_add' if op == '+' else 'wrapping_sub'}(1 as {sub.ty.rust()})"
                return RExpr(
                    f"{{ let __p = ({sub.lvalue_ptr}) as *mut {sub.ty.rust()}; let __v = core::ptr::read_unaligned(__p){step}; core::ptr::write_unaligned(__p, __v); __v }}",
                    sub.ty,
                )
            if sub.lvalue_global:
                step = f".wrapping_offset({1 if op == '+' else -1})" if sub.ty.is_ptr() else f".{'wrapping_add' if op == '+' else 'wrapping_sub'}(1 as {sub.ty.rust()})"
                return RExpr(
                    f"{{ let __p = core::ptr::addr_of_mut!({sub.lvalue_global}) as *mut {sub.ty.rust()}; let __v = core::ptr::read_unaligned(__p){step}; core::ptr::write_unaligned(__p, __v); __v }}",
                    sub.ty,
                )
            raise ValueError("Unsupported prefix ++/-- target")
        return self.parse_postfix()

    def parse_postfix(self) -> RExpr:
        e = self.parse_primary()
        while True:
            t = self.peek()
            if t is None:
                break
            if t[1] == "[":
                self.pos += 1
                idx = self.parse_expr()
                self.expect("]")
                # Vector element indexing (`v[i]`)
                if e.ty.is_vec() and not e.ty.is_ptr():
                    eb, _ = e.ty.vec_elem
                    if e.ty.is_simd128():
                        self._need_helper("__v2_m128_to_f4")
                        e = RExpr(f"__v2_m128_to_f4({e.code})[({idx.code}) as usize]", CType(eb, 0))
                    else:
                        e = RExpr(f"({e.code})[({idx.code}) as usize]", CType(eb, 0), lvalue_var=f"{e.lvalue_var}[({idx.code}) as usize]" if e.lvalue_var else None)
                else:
                    base_e = self._decay_array(e)
                    ptr = self._binop("+", base_e, idx)
                    dty = ptr.ty.deref()
                    if dty.is_simd128():
                        self.used_simd = True
                    e = RExpr(
                        f"core::ptr::read_unaligned(({ptr.code}) as *const {dty.rust()})",
                        dty,
                        lvalue_ptr=ptr.code,
                    )
            elif t[1] == "(":
                # Indirect function-pointer call! `callee_expr(a0, a1, ...)`
                self.pos += 1
                args: list[RExpr] = []
                if not self.match(")"):
                    while True:
                        args.append(self.parse_assign())
                        if self.match(")"):
                            break
                        self.expect(",")
                e = self._emit_indirect_call(e, args)
            elif t[1] in (".", "->"):
                op = t[1]
                self.pos += 1
                ft = self.peek()
                if not ft or ft[0] != "IDENT":
                    raise ValueError(f"Expected member name after {op}, got {ft!r}")
                self.pos += 1
                mname = ft[1]
                e = self._emit_member_access(e, op, mname)
            elif t[1] in ("++", "--"):
                op = "+" if t[1] == "++" else "-"
                self.pos += 1
                if e.lvalue_var:
                    inc = self._coerce(self._binop(op, e, RExpr("1i32", CType("i32", 0))), e.ty)
                    e = RExpr(f"{{ let __old = {e.lvalue_var}; {e.lvalue_var} = {inc.code}; __old }}", e.ty)
                elif e.lvalue_ptr:
                    step = f".wrapping_offset({1 if op == '+' else -1})" if e.ty.is_ptr() else f".{'wrapping_add' if op == '+' else 'wrapping_sub'}(1 as {e.ty.rust()})"
                    e = RExpr(
                        f"{{ let __p = ({e.lvalue_ptr}) as *mut {e.ty.rust()}; let __old = core::ptr::read_unaligned(__p); core::ptr::write_unaligned(__p, __old{step}); __old }}",
                        e.ty,
                    )
                elif e.lvalue_global:
                    step = f".wrapping_offset({1 if op == '+' else -1})" if e.ty.is_ptr() else f".{'wrapping_add' if op == '+' else 'wrapping_sub'}(1 as {e.ty.rust()})"
                    e = RExpr(
                        f"{{ let __p = core::ptr::addr_of_mut!({e.lvalue_global}) as *mut {e.ty.rust()}; let __old = core::ptr::read_unaligned(__p); core::ptr::write_unaligned(__p, __old{step}); __old }}",
                        e.ty,
                    )
                else:
                    raise ValueError("Unsupported postfix ++/-- target")
            else:
                break
        return e

    def _emit_member_access(self, base: RExpr, op: str, mname: str) -> RExpr:
        if op == "->":
            if not base.ty.is_ptr():
                raise ValueError(f"Arrow access on non-pointer {base.ty}")
            dty = base.ty.deref()
            agg = self.agg_by_rust.get(dty.base)
            if agg is None or mname not in agg.member_map:
                # Opaque struct pointer with offset-encoded member name `field_<hex>` (e.g. `p->field_e8`)
                m_off = re.match(r"^field_([0-9a-fA-F]+)$", mname)
                if m_off:
                    off = int(m_off.group(1), 16)
                    ptr_expr = f"(({base.code} as *mut u8).wrapping_offset({off}isize))"
                    mty = CType("u64", 0)
                    return RExpr(
                        f"core::ptr::read_unaligned({ptr_expr} as *const u64)",
                        mty,
                        lvalue_ptr=ptr_expr,
                    )
                raise ValueError(f"Unknown struct/union member {dty.base}->{mname}")
            mpath, mty = agg.member_map[mname]
            ptr_expr = f"(core::ptr::addr_of_mut!((*({base.code} as *mut {agg.rust_name})).{mpath}))"
            return RExpr(
                f"core::ptr::read_unaligned({ptr_expr} as *const {mty.rust()})",
                mty,
                lvalue_ptr=ptr_expr,
            )
        # Dot access `.`
        agg = self.agg_by_rust.get(base.ty.base)
        if agg is None or mname not in agg.member_map:
            raise ValueError(f"Unknown struct/union member {base.ty.base}.{mname}")
        mpath, mty = agg.member_map[mname]
        if base.lvalue_var is not None:
            full_path = f"{base.lvalue_var}.{mpath}"
            return RExpr(full_path, mty, lvalue_var=full_path)
        if base.lvalue_ptr is not None:
            ptr_expr = f"(core::ptr::addr_of_mut!((*({base.lvalue_ptr} as *mut {agg.rust_name})).{mpath}))"
            return RExpr(
                f"core::ptr::read_unaligned({ptr_expr} as *const {mty.rust()})",
                mty,
                lvalue_ptr=ptr_expr,
            )
        return RExpr(f"({base.code}).{mpath}", mty)

    def _emit_indirect_call(self, callee: RExpr, args: list[RExpr]) -> RExpr:
        if callee.ty.fn_sig is not None:
            p_types, r_ty = callee.ty.fn_sig
            # Build exact Rust fn type matching the call arguments (handles empty `()` C prototypes too!)
            if p_types:
                eff_ptypes = list(p_types)
                coerced = []
                for i, a in enumerate(args):
                    if i < len(eff_ptypes):
                        coerced.append(self._coerce(a, eff_ptypes[i]).code)
                    else:
                        a_d = self._decay_array(a)
                        eff_ptypes.append(a_d.ty)
                        coerced.append(a_d.code)
                for i in range(len(args), len(eff_ptypes)):
                    coerced.append(self._zero_expr(eff_ptypes[i]))
            else:
                eff_ptypes = [self._decay_array(a).ty for a in args]
                coerced = [self._decay_array(a).code for a in args]
            fn_ty_s = CType("usize", 1, fn_sig=(eff_ptypes, r_ty)).rust_fn_type()
            return RExpr(
                f"(core::mem::transmute::<usize, {fn_ty_s}>(({callee.code}) as usize))({', '.join(coerced)})",
                r_ty,
            )
        # Untyped pointer/integer call fallback
        decayed = [self._decay_array(a) for a in args]
        eff_ptypes = [a.ty for a in decayed]
        r_ty = CType("u64", 0)
        fn_ty_s = CType("usize", 1, fn_sig=(eff_ptypes, r_ty)).rust_fn_type()
        return RExpr(
            f"(core::mem::transmute::<usize, {fn_ty_s}>(({callee.code}) as usize))({', '.join(a.code for a in decayed)})",
            r_ty,
        )

    def parse_primary(self) -> RExpr:
        t = self.peek()
        if t is None:
            raise ValueError("Unexpected EOF in primary expr")
        kind, val = t
        if val == "(":
            self.pos += 1
            e = self.parse_expr()
            self.expect(")")
            return e
        if kind == "HEX":
            self.pos += 1
            raw = val.rstrip("uUlL")
            iv = int(raw, 16)
            if val.lower().endswith("ull") or val.lower().endswith("ul") or iv > 0x7FFFFFFF:
                return RExpr(f"{raw}u64", CType("u64", 0))
            if val.lower().endswith("u"):
                return RExpr(f"{raw}u32", CType("u32", 0))
            return RExpr(f"{raw}i32", CType("i32", 0))
        if kind == "INT":
            self.pos += 1
            raw = val.rstrip("uUlL")
            iv = int(raw, 10)
            if val.lower().endswith("ull") or val.lower().endswith("ul") or iv > 0x7FFFFFFF:
                return RExpr(f"{raw}u64", CType("u64", 0))
            if val.lower().endswith("u"):
                return RExpr(f"{raw}u32", CType("u32", 0))
            return RExpr(f"{raw}i32", CType("i32", 0))
        if kind == "FLOAT":
            self.pos += 1
            if val.lower().endswith("f"):
                lit = val[:-1]
                if lit.endswith("."):
                    lit += "0"
                return RExpr(f"{lit}f32", CType("f32", 0))
            lit = val.rstrip("lL")
            if lit.endswith("."):
                lit += "0"
            return RExpr(f"{lit}f64", CType("f64", 0))
        if kind == "CHAR":
            self.pos += 1
            return RExpr(f"{_decode_c_char_lit(val)}i32", CType("i32", 0))
        if kind == "STR":
            self.pos += 1
            # Merge adjacent C string literals
            parts = [val[1:-1]]
            while self.peek() and self.peek()[0] == "STR":
                parts.append(self.peek()[1][1:-1])
                self.pos += 1
            joined = "".join(parts)
            return RExpr(f'(b"{joined}\\0".as_ptr() as *mut i8)', CType("i8", 1))
        if kind == "IDENT":
            self.pos += 1
            if val in ("NULL", "nullptr"):
                return RExpr("core::ptr::null_mut::<u8>()", CType("u8", 1))
            if val == "true":
                return RExpr("true", CType("bool", 0))
            if val == "false":
                return RExpr("false", CType("bool", 0))
            if val in _ATOMIC_CONSTS:
                return RExpr(_ATOMIC_CONSTS[val], CType("i32", 0))
            if val == "decomp_tls_context":
                if "DECOMP_THREAD_BASE" in self.global_names:
                    return RExpr(
                        "core::ptr::read_unaligned((core::ptr::read_unaligned(core::ptr::addr_of!(DECOMP_THREAD_BASE) as *const *const u8)).wrapping_sub(8) as *const *mut u8)",
                        CType("u8", 1),
                    )
                raise ValueError("decomp_tls_context without DECOMP_THREAD_BASE")
            # Direct function/intrinsic call
            if self.match("("):
                args: list[RExpr] = []
                if not self.match(")"):
                    while True:
                        args.append(self.parse_assign())
                        if self.match(")"):
                            break
                        self.expect(",")
                # Check if `val` is a local function-pointer variable!
                sv = self._safe_ident(val)
                if sv in self.vars and (self.vars[sv].fn_sig is not None or self.vars[sv].is_ptr()):
                    return self._emit_indirect_call(RExpr(sv, self.vars[sv], lvalue_var=sv), args)
                return self._emit_call(val, args)
            # Global symbol `D_XXXXXXXX` or `DECOMP_THREAD_BASE` (including `__asm__("D_XXXXXXXX")` aliases!)
            real_sym = self.alias_map.get(val, val)
            if real_sym in self.global_names:
                gty = self.global_types.get(real_sym, CType("u8", 1))
                return RExpr(
                    f"(core::ptr::addr_of_mut!({real_sym}) as {gty.rust()})",
                    gty,
                    lvalue_global=real_sym,
                )
            # Function symbol value (passed as callback)
            if real_sym in self.extern_sigs or real_sym in self.known_fn_names:
                return RExpr(f"({real_sym} as *const () as usize as u64)", CType("u64", 0))
            sv = self._safe_ident(val)
            if sv in self.vars:
                return RExpr(sv, self.vars[sv], lvalue_var=sv)
            raise ValueError(f"Unknown C identifier: {val}")
        raise ValueError(f"Unexpected primary token: {t!r}")

    # ------------------------------------------------------------------
    # Intrinsics, Atomics, Builtins & Callee Calls
    # ------------------------------------------------------------------

    def _imm_int(self, expr: RExpr) -> str:
        c = expr.code.strip()
        for suf in ("i32", "u32", "u64", "i64", "usize", "isize"):
            if c.endswith(suf):
                c = c[: -len(suf)]
                break
        return c

    def _emit_simd_call(self, name: str, args: list[RExpr]) -> RExpr | None:
        m128 = CType("core::arch::x86_64::__m128", 0)
        m128i = CType("core::arch::x86_64::__m128i", 0)
        m128d = CType("core::arch::x86_64::__m128d", 0)
        m256 = CType("[f32; 8]", 0, vec_elem=("f32", 8), agg_size=32)
        m256i = CType("[i32; 8]", 0, vec_elem=("i32", 8), agg_size=32)

        # --- Portable AVX 256-bit helpers (zero AVX target-feature requirement!) ---
        if name == "_mm256_setzero_ps":
            return RExpr("[0.0f32; 8]", m256)
        if name == "_mm256_setzero_si256":
            return RExpr("[0i32; 8]", m256i)
        if name == "_mm256_set1_epi32":
            v = self._coerce(args[0], CType("i32", 0)).code
            return RExpr(f"[{v}; 8]", m256i)
        if name == "_mm256_set1_ps":
            v = self._coerce(args[0], CType("f32", 0)).code
            return RExpr(f"[{v}; 8]", m256)
        if name == "_mm256_loadu_ps" or name == "_mm256_load_ps":
            self._need_helper("__v2_mm256_loadu_ps")
            p = self._coerce(args[0], CType("f32", 1)).code
            return RExpr(f"__v2_mm256_loadu_ps({p} as *const f32)", m256)
        if name == "_mm256_storeu_ps" or name == "_mm256_store_ps":
            self._need_helper("__v2_mm256_storeu_ps")
            p = self._coerce(args[0], CType("f32", 1)).code
            v = self._coerce(args[1], m256).code
            return RExpr(f"__v2_mm256_storeu_ps({p}, {v})", CType("()", 0))
        if name == "_mm256_castps256_ps128":
            self.used_simd = True
            self._need_helper("__v2_mm256_castps256_ps128")
            v = self._coerce(args[0], m256).code
            return RExpr(f"__v2_mm256_castps256_ps128({v})", m128)
        if name == "_mm256_castsi256_ps":
            self._need_helper("__v2_mm256_castsi256_ps")
            v = self._coerce(args[0], m256i).code
            return RExpr(f"__v2_mm256_castsi256_ps({v})", m256)
        if name == "_mm256_castps_si256":
            self._need_helper("__v2_mm256_castps_si256")
            v = self._coerce(args[0], m256).code
            return RExpr(f"__v2_mm256_castps_si256({v})", m256i)

        # --- Portable SSE3 / SSE4.1 / AVX-128 / F16C helpers ---
        if name in ("_mm_insert_ps", "__builtin_ia32_insertps128"):
            self.used_simd = True
            self._need_helper("__v2_mm_insert_ps")
            return RExpr(
                f"__v2_mm_insert_ps({self._coerce(args[0], m128).code}, {self._coerce(args[1], m128).code}, {self._coerce(args[2], CType('i32', 0)).code})",
                m128,
            )
        if name == "_mm_blend_ps":
            self.used_simd = True
            self._need_helper("__v2_mm_blend_ps")
            return RExpr(
                f"__v2_mm_blend_ps({self._coerce(args[0], m128).code}, {self._coerce(args[1], m128).code}, {self._coerce(args[2], CType('i32', 0)).code})",
                m128,
            )
        if name == "_mm_blend_pd":
            self.used_simd = True
            self._need_helper("__v2_mm_blend_pd")
            return RExpr(
                f"__v2_mm_blend_pd({self._coerce(args[0], m128d).code}, {self._coerce(args[1], m128d).code}, {self._coerce(args[2], CType('i32', 0)).code})",
                m128d,
            )
        if name == "_mm_blendv_ps":
            self.used_simd = True
            self._need_helper("__v2_mm_blendv_ps")
            return RExpr(
                f"__v2_mm_blendv_ps({self._coerce(args[0], m128).code}, {self._coerce(args[1], m128).code}, {self._coerce(args[2], m128).code})",
                m128,
            )
        if name == "_mm_blend_epi16":
            self.used_simd = True
            self._need_helper("__v2_mm_blend_epi16")
            return RExpr(
                f"__v2_mm_blend_epi16({self._coerce(args[0], m128i).code}, {self._coerce(args[1], m128i).code}, {self._coerce(args[2], CType('i32', 0)).code})",
                m128i,
            )
        if name == "_mm_hadd_ps":
            self.used_simd = True
            self._need_helper("__v2_mm_hadd_ps")
            return RExpr(
                f"__v2_mm_hadd_ps({self._coerce(args[0], m128).code}, {self._coerce(args[1], m128).code})",
                m128,
            )
        if name == "_mm_dp_ps":
            self.used_simd = True
            self._need_helper("__v2_mm_dp_ps")
            return RExpr(
                f"__v2_mm_dp_ps({self._coerce(args[0], m128).code}, {self._coerce(args[1], m128).code}, {self._coerce(args[2], CType('i32', 0)).code})",
                m128,
            )
        if name == "_mm_permute_ps":
            self.used_simd = True
            self._need_helper("__v2_mm_permute_ps")
            return RExpr(
                f"__v2_mm_permute_ps({self._coerce(args[0], m128).code}, {self._coerce(args[1], CType('i32', 0)).code})",
                m128,
            )
        if name == "_mm_permute_pd":
            self.used_simd = True
            self._need_helper("__v2_mm_permute_pd")
            return RExpr(
                f"__v2_mm_permute_pd({self._coerce(args[0], m128d).code}, {self._coerce(args[1], CType('i32', 0)).code})",
                m128d,
            )
        if name == "_mm_movehdup_ps":
            self.used_simd = True
            self._need_helper("__v2_mm_movehdup_ps")
            return RExpr(f"__v2_mm_movehdup_ps({self._coerce(args[0], m128).code})", m128)
        if name == "_mm_extract_ps":
            self.used_simd = True
            self._need_helper("__v2_mm_extract_ps")
            return RExpr(
                f"__v2_mm_extract_ps({self._coerce(args[0], m128).code}, {self._coerce(args[1], CType('i32', 0)).code})",
                CType("i32", 0),
            )
        if name == "_mm_broadcast_ss":
            self.used_simd = True
            self._need_helper("__v2_mm_broadcast_ss")
            return RExpr(f"__v2_mm_broadcast_ss({self._coerce(args[0], CType('f32', 1)).code} as *const f32)", m128)
        if name == "_mm_round_ss":
            self.used_simd = True
            self._need_helper("__v2_mm_round_ss")
            return RExpr(
                f"__v2_mm_round_ss({self._coerce(args[0], m128).code}, {self._coerce(args[1], m128).code}, {self._coerce(args[2], CType('i32', 0)).code})",
                m128,
            )
        if name == "_mm_floor_ps":
            self.used_simd = True
            self._need_helper("__v2_mm_floor_ps")
            return RExpr(f"__v2_mm_floor_ps({self._coerce(args[0], m128).code})", m128)
        if name == "_mm_ceil_ps":
            self.used_simd = True
            self._need_helper("__v2_mm_ceil_ps")
            return RExpr(f"__v2_mm_ceil_ps({self._coerce(args[0], m128).code})", m128)
        if name == "_mm_min_epi32":
            self.used_simd = True
            self._need_helper("__v2_mm_min_epi32")
            return RExpr(f"__v2_mm_min_epi32({self._coerce(args[0], m128i).code}, {self._coerce(args[1], m128i).code})", m128i)
        if name == "_mm_max_epi32":
            self.used_simd = True
            self._need_helper("__v2_mm_max_epi32")
            return RExpr(f"__v2_mm_max_epi32({self._coerce(args[0], m128i).code}, {self._coerce(args[1], m128i).code})", m128i)
        if name == "_mm_cmp_ps":
            self.used_simd = True
            self._need_helper("__v2_mm_cmp_ps")
            return RExpr(
                f"__v2_mm_cmp_ps({self._coerce(args[0], m128).code}, {self._coerce(args[1], m128).code}, {self._coerce(args[2], CType('i32', 0)).code})",
                m128,
            )
        if name == "_mm_cvtps_ph":
            self.used_simd = True
            self._need_helper("__v2_mm_cvtps_ph")
            return RExpr(f"__v2_mm_cvtps_ph({self._coerce(args[0], m128).code}, {self._coerce(args[1], CType('i32', 0)).code})", m128i)
        if name == "_mm_cvtph_ps":
            self.used_simd = True
            self._need_helper("__v2_mm_cvtph_ps")
            return RExpr(f"__v2_mm_cvtph_ps({self._coerce(args[0], m128i).code})", m128)
        if name == "_mm_storel_pi":
            self.used_simd = True
            self._need_helper("__v2_mm_storel_pi")
            return RExpr(
                f"__v2_mm_storel_pi({self._coerce(args[0], CType('u8', 1)).code}, {self._coerce(args[1], m128).code})",
                CType("()", 0),
            )
        if name == "_mm_slli_si128":
            self.used_simd = True
            self._need_helper("__v2_mm_slli_si128")
            return RExpr(f"__v2_mm_slli_si128({self._coerce(args[0], m128i).code}, {self._coerce(args[1], CType('i32', 0)).code})", m128i)
        if name == "_mm_srli_si128":
            self.used_simd = True
            self._need_helper("__v2_mm_srli_si128")
            return RExpr(f"__v2_mm_srli_si128({self._coerce(args[0], m128i).code}, {self._coerce(args[1], CType('i32', 0)).code})", m128i)
        if name == "_mm_undefined_ps":
            self.used_simd = True
            return RExpr("_mm_setzero_ps()", m128)
        if name == "_mm_prefetch":
            return RExpr("()", CType("()", 0))
        if name == "_mm_mfence":
            self.used_simd = True
            return RExpr("_mm_mfence()", CType("()", 0))

        # --- Standard SSE / SSE2 intrinsics (native in core::arch::x86_64 on default rustc!) ---
        if name in ("_mm_storeu_ps", "_mm_store_ps", "_mm_store_ss"):
            self.used_simd = True
            # Use unaligned store for `_mm_store_ps` too just in case pointer alignment varies
            fn = "_mm_storeu_ps" if name == "_mm_store_ps" else name
            return RExpr(f"{fn}({self._coerce(args[0], CType('f32', 1)).code}, {self._coerce(args[1], m128).code})", CType("()", 0))
        if name in ("_mm_loadu_ps", "_mm_load_ps", "_mm_load_ss"):
            self.used_simd = True
            fn = "_mm_loadu_ps" if name == "_mm_load_ps" else name
            return RExpr(f"{fn}({self._coerce(args[0], CType('f32', 1)).code} as *const f32)", m128)
        if name in ("_mm_storeu_pd", "_mm_store_pd", "_mm_storel_pd"):
            self.used_simd = True
            fn = "_mm_storeu_pd" if name == "_mm_store_pd" else name
            return RExpr(f"{fn}({self._coerce(args[0], CType('f64', 1)).code}, {self._coerce(args[1], m128d).code})", CType("()", 0))
        if name in ("_mm_loadu_pd", "_mm_load_pd", "_mm_load_sd"):
            self.used_simd = True
            fn = "_mm_loadu_pd" if name == "_mm_load_pd" else name
            return RExpr(f"{fn}({self._coerce(args[0], CType('f64', 1)).code} as *const f64)", m128d)
        if name in ("_mm_storeu_si128", "_mm_store_si128"):
            self.used_simd = True
            return RExpr(
                f"_mm_storeu_si128({self._coerce(args[0], CType('core::arch::x86_64::__m128i', 1)).code}, {self._coerce(args[1], m128i).code})",
                CType("()", 0),
            )
        if name in ("_mm_loadu_si128", "_mm_load_si128", "_mm_loadl_epi64"):
            self.used_simd = True
            fn = "_mm_loadu_si128" if name == "_mm_load_si128" else name
            return RExpr(f"{fn}({self._coerce(args[0], CType('core::arch::x86_64::__m128i', 1)).code} as *const core::arch::x86_64::__m128i)", m128i)
        if name == "_mm_setzero_ps":
            self.used_simd = True
            return RExpr("_mm_setzero_ps()", m128)
        if name == "_mm_setzero_si128":
            self.used_simd = True
            return RExpr("_mm_setzero_si128()", m128i)
        if name == "_mm_setzero_pd":
            self.used_simd = True
            return RExpr("_mm_setzero_pd()", m128d)
        if name in ("_mm_set1_ps", "_mm_set_ss"):
            self.used_simd = True
            return RExpr(f"{name}({self._coerce(args[0], CType('f32', 0)).code})", m128)
        if name in ("_mm_set_ps", "_mm_setr_ps"):
            self.used_simd = True
            cs = ", ".join(self._coerce(a, CType("f32", 0)).code for a in args)
            return RExpr(f"{name}({cs})", m128)
        if name in ("_mm_set_pd", "_mm_setr_pd"):
            self.used_simd = True
            cs = ", ".join(self._coerce(a, CType("f64", 0)).code for a in args)
            return RExpr(f"{name}({cs})", m128d)
        if name == "_mm_set_epi64x":
            self.used_simd = True
            return RExpr(f"_mm_set_epi64x({self._coerce(args[0], CType('i64', 0)).code}, {self._coerce(args[1], CType('i64', 0)).code})", m128i)
        if name == "_mm_set1_epi32":
            self.used_simd = True
            return RExpr(f"_mm_set1_epi32({self._coerce(args[0], CType('i32', 0)).code})", m128i)
        if name == "_mm_shuffle_ps":
            self.used_simd = True
            imm = self._imm_int(args[2])
            return RExpr(f"_mm_shuffle_ps::<{{{imm}}}>({self._coerce(args[0], m128).code}, {self._coerce(args[1], m128).code})", m128)
        if name == "_mm_shuffle_pd":
            self.used_simd = True
            imm = self._imm_int(args[2])
            return RExpr(f"_mm_shuffle_pd::<{{{imm}}}>({self._coerce(args[0], m128d).code}, {self._coerce(args[1], m128d).code})", m128d)
        if name == "_mm_shuffle_epi32":
            self.used_simd = True
            imm = self._imm_int(args[1])
            return RExpr(f"_mm_shuffle_epi32::<{{{imm}}}>({self._coerce(args[0], m128i).code})", m128i)
        if name == "_mm_cvtss_f32":
            self.used_simd = True
            return RExpr(f"_mm_cvtss_f32({self._coerce(args[0], m128).code})", CType("f32", 0))
        if name in ("_mm_movemask_ps", "__builtin_ia32_movmskps"):
            self.used_simd = True
            return RExpr(f"_mm_movemask_ps({self._coerce(args[0], m128).code})", CType("i32", 0))
        if name == "_mm_cvtsi32_si128":
            self.used_simd = True
            return RExpr(f"_mm_cvtsi32_si128({self._coerce(args[0], CType('i32', 0)).code})", m128i)
        if name == "_mm_cvtsi64_si128":
            self.used_simd = True
            return RExpr(f"_mm_cvtsi64_si128({self._coerce(args[0], CType('i64', 0)).code})", m128i)
        if name == "_mm_cvtsi128_si32":
            self.used_simd = True
            return RExpr(f"_mm_cvtsi128_si32({self._coerce(args[0], m128i).code})", CType("i32", 0))
        if name == "_mm_cvtsi128_si64":
            self.used_simd = True
            return RExpr(f"_mm_cvtsi128_si64({self._coerce(args[0], m128i).code})", CType("i64", 0))
        if name == "_mm_cvtsi32_ss":
            self.used_simd = True
            return RExpr(f"_mm_cvtsi32_ss({self._coerce(args[0], m128).code}, {self._coerce(args[1], CType('i32', 0)).code})", m128)
        if name == "_mm_cvtsi64_ss":
            self.used_simd = True
            return RExpr(f"_mm_cvtsi64_ss({self._coerce(args[0], m128).code}, {self._coerce(args[1], CType('i64', 0)).code})", m128)
        if name in ("_mm_cvtt_ss2si", "_mm_cvttss_si32"):
            self.used_simd = True
            return RExpr(f"_mm_cvtt_ss2si({self._coerce(args[0], m128).code})", CType("i32", 0))
        if name == "_mm_cvttss_si64":
            self.used_simd = True
            return RExpr(f"_mm_cvttss_si64({self._coerce(args[0], m128).code})", CType("i64", 0))
        if name == "_mm_cvttps_epi32":
            self.used_simd = True
            return RExpr(f"_mm_cvttps_epi32({self._coerce(args[0], m128).code})", m128i)
        if name == "_mm_ucomigt_ss":
            self.used_simd = True
            return RExpr(f"_mm_ucomigt_ss({self._coerce(args[0], m128).code}, {self._coerce(args[1], m128).code})", CType("i32", 0))
        if name == "_mm_castps_si128":
            self.used_simd = True
            return RExpr(f"_mm_castps_si128({self._coerce(args[0], m128).code})", m128i)
        if name == "_mm_castsi128_ps":
            self.used_simd = True
            return RExpr(f"_mm_castsi128_ps({self._coerce(args[0], m128i).code})", m128)
        if name == "_mm_castps_pd":
            self.used_simd = True
            return RExpr(f"_mm_castps_pd({self._coerce(args[0], m128).code})", m128d)
        if name == "_mm_castpd_ps":
            self.used_simd = True
            return RExpr(f"_mm_castpd_ps({self._coerce(args[0], m128d).code})", m128)
        if name in ("_mm_unpacklo_epi64", "_mm_unpackhi_epi64", "_mm_unpacklo_epi32", "_mm_unpackhi_epi32"):
            self.used_simd = True
            return RExpr(f"{name}({self._coerce(args[0], m128i).code}, {self._coerce(args[1], m128i).code})", m128i)
        if name in ("_mm_unpacklo_pd", "_mm_unpackhi_pd"):
            self.used_simd = True
            return RExpr(f"{name}({self._coerce(args[0], m128d).code}, {self._coerce(args[1], m128d).code})", m128d)
        # `__builtin_ia32_*` aliases to SSE2 `_mm_*`
        ia32_map = {
            "__builtin_ia32_cmpeqps": "_mm_cmpeq_ps",
            "__builtin_ia32_cmpltps": "_mm_cmplt_ps",
            "__builtin_ia32_maxps": "_mm_max_ps",
            "__builtin_ia32_minps": "_mm_min_ps",
        }
        if name in ia32_map:
            name = ia32_map[name]
        if name in (
            "_mm_add_ps", "_mm_add_ss", "_mm_sub_ps", "_mm_sub_ss",
            "_mm_mul_ps", "_mm_mul_ss", "_mm_div_ps", "_mm_div_ss",
            "_mm_min_ps", "_mm_min_ss", "_mm_max_ps", "_mm_max_ss",
            "_mm_and_ps", "_mm_andnot_ps", "_mm_or_ps", "_mm_xor_ps",
            "_mm_movelh_ps", "_mm_movehl_ps", "_mm_unpacklo_ps", "_mm_unpackhi_ps", "_mm_move_ss",
            "_mm_cmpeq_ps", "_mm_cmplt_ps", "_mm_cmple_ps", "_mm_cmpgt_ps", "_mm_cmpge_ps", "_mm_cmpneq_ps",
        ):
            self.used_simd = True
            return RExpr(f"{name}({self._coerce(args[0], m128).code}, {self._coerce(args[1], m128).code})", m128)
        if name in ("_mm_sqrt_ps", "_mm_sqrt_ss", "_mm_rsqrt_ps", "_mm_rsqrt_ss", "_mm_rcp_ps", "_mm_rcp_ss"):
            self.used_simd = True
            return RExpr(f"{name}({self._coerce(args[0], m128).code})", m128)
        return None

    def _emit_call(self, raw_name: str, args: list[RExpr]) -> RExpr:
        name = self.alias_map.get(raw_name, raw_name)

        # SIMD intrinsics
        if name.startswith("_mm") or name.startswith("__builtin_ia32_"):
            sres = self._emit_simd_call(name, args)
            if sres is not None:
                return sres
            if name == "__builtin_ia32_bextr_u32":
                src = self._coerce(args[0], CType("u32", 0)).code
                ctl = self._coerce(args[1], CType("u32", 0)).code
                return RExpr(
                    f"{{ let __s = ({ctl}) & 0xFF; let __l = (({ctl}) >> 8) & 0xFF; "
                    f"if __s >= 32 || __l == 0 {{ 0u32 }} else {{ (({src}) >> __s) & if __l >= 32 {{ 0xFFFFFFFFu32 }} else {{ (1u32 << __l) - 1 }} }} }}",
                    CType("u32", 0),
                )

        # Atomics & hardware barriers (true thread-safe core::sync::atomic::Atomic* emission)
        _atomic_map = {
            "u8": ("core::sync::atomic::AtomicU8", "u8"),
            "i8": ("core::sync::atomic::AtomicI8", "i8"),
            "u16": ("core::sync::atomic::AtomicU16", "u16"),
            "i16": ("core::sync::atomic::AtomicI16", "i16"),
            "u32": ("core::sync::atomic::AtomicU32", "u32"),
            "i32": ("core::sync::atomic::AtomicI32", "i32"),
            "u64": ("core::sync::atomic::AtomicU64", "u64"),
            "i64": ("core::sync::atomic::AtomicI64", "i64"),
            "usize": ("core::sync::atomic::AtomicUsize", "usize"),
            "isize": ("core::sync::atomic::AtomicIsize", "isize"),
            "bool": ("core::sync::atomic::AtomicBool", "bool"),
        }

        def _atomic_spec(dty):
            if dty.ptr > 0:
                return "core::sync::atomic::AtomicUsize", "usize", True
            r = dty.rust()
            if r in _atomic_map:
                a_ty, v_ty = _atomic_map[r]
                return a_ty, v_ty, False
            return None, r, False

        if name == "__atomic_signal_fence":
            return RExpr("core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst)", CType("()", 0))
        if name in ("__atomic_thread_fence", "__sync_synchronize"):
            return RExpr("core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst)", CType("()", 0))
        if name in ("_mm_pause", "__builtin_ia32_pause"):
            return RExpr("core::hint::spin_loop()", CType("()", 0))
        if name in ("__atomic_fetch_add", "__atomic_fetch_sub", "__sync_fetch_and_add", "__sync_fetch_and_sub"):
            ptr = self._decay_array(args[0])
            dty = ptr.ty.deref()
            a_ty, v_ty, is_ptr = _atomic_spec(dty)
            meth = "fetch_add" if name.endswith("add") else "fetch_sub"
            delta = self._coerce(args[1], dty).code
            if a_ty and v_ty != "bool":
                if is_ptr:
                    return RExpr(
                        f"((&*(({ptr.code}) as *const {a_ty})).{meth}(({delta}) as usize, core::sync::atomic::Ordering::SeqCst) as {dty.rust()})",
                        dty,
                    )
                return RExpr(
                    f"(&*(({ptr.code}) as *const {a_ty})).{meth}({delta}, core::sync::atomic::Ordering::SeqCst)",
                    dty,
                )
            op = "wrapping_add" if name.endswith("add") else "wrapping_sub"
            return RExpr(
                f"{{ let __p = ({ptr.code}) as *mut {dty.rust()}; let __old = core::ptr::read_unaligned(__p); "
                f"core::ptr::write_unaligned(__p, __old.{op}({delta})); __old }}",
                dty,
            )
        if name in ("__atomic_add_fetch", "__atomic_sub_fetch", "__sync_add_and_fetch", "__sync_sub_and_fetch"):
            ptr = self._decay_array(args[0])
            dty = ptr.ty.deref()
            a_ty, v_ty, is_ptr = _atomic_spec(dty)
            is_add = "add" in name
            meth = "fetch_add" if is_add else "fetch_sub"
            wop = "wrapping_add" if is_add else "wrapping_sub"
            delta = self._coerce(args[1], dty).code
            if a_ty and v_ty != "bool":
                if is_ptr:
                    return RExpr(
                        f"{{ let __d = ({delta}) as usize; ((&*(({ptr.code}) as *const {a_ty})).{meth}(__d, core::sync::atomic::Ordering::SeqCst).{wop}(__d)) as {dty.rust()} }}",
                        dty,
                    )
                return RExpr(
                    f"{{ let __d: {v_ty} = {delta}; (&*(({ptr.code}) as *const {a_ty})).{meth}(__d, core::sync::atomic::Ordering::SeqCst).{wop}(__d) }}",
                    dty,
                )
            return RExpr(
                f"{{ let __p = ({ptr.code}) as *mut {dty.rust()}; let __nv = core::ptr::read_unaligned(__p).{wop}({delta}); "
                f"core::ptr::write_unaligned(__p, __nv); __nv }}",
                dty,
            )
        if name in (
            "__atomic_fetch_and", "__atomic_fetch_or", "__atomic_fetch_xor",
            "__sync_fetch_and_and", "__sync_fetch_and_or", "__sync_fetch_and_xor",
        ):
            ptr = self._decay_array(args[0])
            dty = ptr.ty.deref()
            a_ty, v_ty, is_ptr = _atomic_spec(dty)
            kind = name.rsplit("_", 1)[-1]
            val = self._coerce(args[1], dty).code
            if a_ty:
                if is_ptr:
                    return RExpr(
                        f"((&*(({ptr.code}) as *const {a_ty})).fetch_{kind}(({val}) as usize, core::sync::atomic::Ordering::SeqCst) as {dty.rust()})",
                        dty,
                    )
                return RExpr(
                    f"(&*(({ptr.code}) as *const {a_ty})).fetch_{kind}({val}, core::sync::atomic::Ordering::SeqCst)",
                    dty,
                )
            bop = {"and": "&", "or": "|", "xor": "^"}[kind]
            return RExpr(
                f"{{ let __p = ({ptr.code}) as *mut {dty.rust()}; let __old = core::ptr::read_unaligned(__p); "
                f"core::ptr::write_unaligned(__p, __old {bop} ({val})); __old }}",
                dty,
            )
        if name == "__atomic_load_n":
            ptr = self._decay_array(args[0])
            dty = ptr.ty.deref()
            a_ty, _v_ty, is_ptr = _atomic_spec(dty)
            if a_ty:
                if is_ptr:
                    return RExpr(
                        f"((&*(({ptr.code}) as *const {a_ty})).load(core::sync::atomic::Ordering::Acquire) as {dty.rust()})",
                        dty,
                    )
                return RExpr(
                    f"(&*(({ptr.code}) as *const {a_ty})).load(core::sync::atomic::Ordering::Acquire)",
                    dty,
                )
            return RExpr(f"core::ptr::read_unaligned(({ptr.code}) as *const {dty.rust()})", dty)
        if name == "__atomic_store_n":
            ptr = self._decay_array(args[0])
            dty = ptr.ty.deref()
            val = self._coerce(args[1], dty)
            a_ty, _v_ty, is_ptr = _atomic_spec(dty)
            if a_ty:
                vc = f"({val.code}) as usize" if is_ptr else val.code
                return RExpr(
                    f"(&*(({ptr.code}) as *const {a_ty})).store({vc}, core::sync::atomic::Ordering::Release)",
                    CType("()", 0),
                )
            return RExpr(f"core::ptr::write_unaligned(({ptr.code}) as *mut {dty.rust()}, {val.code})", CType("()", 0))
        if name in ("__atomic_exchange_n", "__sync_lock_test_and_set"):
            ptr = self._decay_array(args[0])
            dty = ptr.ty.deref()
            val = self._coerce(args[1], dty).code
            a_ty, _v_ty, is_ptr = _atomic_spec(dty)
            if a_ty:
                if is_ptr:
                    return RExpr(
                        f"((&*(({ptr.code}) as *const {a_ty})).swap(({val}) as usize, core::sync::atomic::Ordering::SeqCst) as {dty.rust()})",
                        dty,
                    )
                return RExpr(
                    f"(&*(({ptr.code}) as *const {a_ty})).swap({val}, core::sync::atomic::Ordering::SeqCst)",
                    dty,
                )
            return RExpr(
                f"{{ let __p = ({ptr.code}) as *mut {dty.rust()}; let __old = core::ptr::read_unaligned(__p); "
                f"core::ptr::write_unaligned(__p, {val}); __old }}",
                dty,
            )
        if name in ("__sync_val_compare_and_swap", "__sync_bool_compare_and_swap"):
            ptr = self._decay_array(args[0])
            dty = ptr.ty.deref()
            oldv = self._coerce(args[1], dty).code
            newv = self._coerce(args[2], dty).code
            a_ty, _v_ty, is_ptr = _atomic_spec(dty)
            want_bool = name == "__sync_bool_compare_and_swap"
            if a_ty:
                oc = f"({oldv}) as usize" if is_ptr else oldv
                nc = f"({newv}) as usize" if is_ptr else newv
                cx = f"(&*(({ptr.code}) as *const {a_ty})).compare_exchange({oc}, {nc}, core::sync::atomic::Ordering::SeqCst, core::sync::atomic::Ordering::SeqCst)"
                if want_bool:
                    return RExpr(f"{cx}.is_ok()", CType("bool", 0))
                if is_ptr:
                    return RExpr(f"((match {cx} {{ Ok(__v) | Err(__v) => __v }}) as {dty.rust()})", dty)
                return RExpr(f"(match {cx} {{ Ok(__v) | Err(__v) => __v }})", dty)
            if want_bool:
                return RExpr(
                    f"{{ let __p = ({ptr.code}) as *mut {dty.rust()}; let __cur = core::ptr::read_unaligned(__p); "
                    f"if __cur == ({oldv}) {{ core::ptr::write_unaligned(__p, {newv}); true }} else {{ false }} }}",
                    CType("bool", 0),
                )
            return RExpr(
                f"{{ let __p = ({ptr.code}) as *mut {dty.rust()}; let __cur = core::ptr::read_unaligned(__p); "
                f"if __cur == ({oldv}) {{ core::ptr::write_unaligned(__p, {newv}); }} __cur }}",
                dty,
            )
        if name == "__atomic_compare_exchange_n":
            ptr = self._decay_array(args[0])
            exp = self._decay_array(args[1])
            dty = ptr.ty.deref()
            des = self._coerce(args[2], dty).code
            a_ty, _v_ty, is_ptr = _atomic_spec(dty)
            if a_ty:
                if is_ptr:
                    return RExpr(
                        f"{{ let __ep = ({exp.code}) as *mut {dty.rust()}; let __ev = core::ptr::read_unaligned(__ep) as usize; "
                        f"match (&*(({ptr.code}) as *const {a_ty})).compare_exchange(__ev, ({des}) as usize, core::sync::atomic::Ordering::SeqCst, core::sync::atomic::Ordering::SeqCst) "
                        f"{{ Ok(_) => true, Err(__cur) => {{ core::ptr::write_unaligned(__ep, __cur as {dty.rust()}); false }} }} }}",
                        CType("bool", 0),
                    )
                return RExpr(
                    f"{{ let __ep = ({exp.code}) as *mut {dty.rust()}; let __ev = core::ptr::read_unaligned(__ep); "
                    f"match (&*(({ptr.code}) as *const {a_ty})).compare_exchange(__ev, {des}, core::sync::atomic::Ordering::SeqCst, core::sync::atomic::Ordering::SeqCst) "
                    f"{{ Ok(_) => true, Err(__cur) => {{ core::ptr::write_unaligned(__ep, __cur); false }} }} }}",
                    CType("bool", 0),
                )
            return RExpr(
                f"{{ let __p = ({ptr.code}) as *mut {dty.rust()}; let __ep = ({exp.code}) as *mut {dty.rust()}; "
                f"let __cur = core::ptr::read_unaligned(__p); let __exp = core::ptr::read_unaligned(__ep); "
                f"if __cur == __exp {{ core::ptr::write_unaligned(__p, {des}); true }} else {{ core::ptr::write_unaligned(__ep, __cur); false }} }}",
                CType("bool", 0),
            )

        # GCC / Clang builtins
        if name == "__builtin_memset":
            dst = self._coerce(args[0], CType("u8", 1))
            val = self._coerce(args[1], CType("u8", 0))
            cnt = self._coerce(args[2], CType("usize", 0))
            return RExpr(f"{{ core::ptr::write_bytes({dst.code}, {val.code}, {cnt.code}); {dst.code} }}", CType("u8", 1))
        if name == "__builtin_memcpy":
            dst = self._coerce(args[0], CType("u8", 1))
            src = self._coerce(args[1], CType("u8", 1))
            cnt = self._coerce(args[2], CType("usize", 0))
            return RExpr(f"{{ core::ptr::copy_nonoverlapping({src.code} as *const u8, {dst.code}, {cnt.code}); {dst.code} }}", CType("u8", 1))
        if name == "__builtin_memmove":
            dst = self._coerce(args[0], CType("u8", 1))
            src = self._coerce(args[1], CType("u8", 1))
            cnt = self._coerce(args[2], CType("usize", 0))
            return RExpr(f"{{ core::ptr::copy({src.code} as *const u8, {dst.code}, {cnt.code}); {dst.code} }}", CType("u8", 1))
        if name in (
            "__builtin_usub_overflow", "__builtin_usubl_overflow", "__builtin_sub_overflow", "__builtin_ssub_overflow",
            "__builtin_uadd_overflow", "__builtin_uaddl_overflow", "__builtin_add_overflow", "__builtin_sadd_overflow",
            "__builtin_umul_overflow", "__builtin_umull_overflow", "__builtin_mul_overflow", "__builtin_smul_overflow",
        ):
            res_ptr = self._decay_array(args[2])
            rty = res_ptr.ty.deref()
            a0 = self._coerce(args[0], rty).code
            a1 = self._coerce(args[1], rty).code
            meth = "overflowing_sub" if "sub" in name else ("overflowing_add" if "add" in name else "overflowing_mul")
            return RExpr(
                f"{{ let (__v, __ov) = ({a0}).{meth}({a1}); core::ptr::write_unaligned(({res_ptr.code}) as *mut {rty.rust()}, __v); __ov }}",
                CType("bool", 0),
            )
        if name in ("__builtin_islessgreater", "__builtin_isgreaterequal", "__builtin_isgreater", "__builtin_isless", "__builtin_islessequal"):
            ct = self._common_type(args[0].ty, args[1].ty)
            a0 = self._coerce(args[0], ct).code
            a1 = self._coerce(args[1], ct).code
            if name == "__builtin_islessgreater":
                return RExpr(f"(({a0} < {a1}) || ({a0} > {a1}))", CType("bool", 0))
            op = {"__builtin_isgreaterequal": ">=", "__builtin_isgreater": ">", "__builtin_isless": "<", "__builtin_islessequal": "<="}[name]
            return RExpr(f"({a0} {op} {a1})", CType("bool", 0))
        if name in ("__builtin_trap", "__builtin_debugtrap", "__builtin_unreachable"):
            return RExpr("core::hint::unreachable_unchecked()", CType("()", 0))
        if name == "__builtin_prefetch":
            return RExpr("()", CType("()", 0))
        if name in ("__builtin_ceilf", "__builtin_floorf", "__builtin_fabsf", "__builtin_sqrtf", "__builtin_truncf", "__builtin_roundf"):
            x = self._coerce(args[0], CType("f32", 0))
            meth = {"ceilf": "ceil", "floorf": "floor", "fabsf": "abs", "sqrtf": "sqrt", "truncf": "trunc", "roundf": "round"}[name[10:]]
            return RExpr(f"({x.code}).{meth}()", CType("f32", 0))
        if name in ("__builtin_ceil", "__builtin_floor", "__builtin_fabs", "__builtin_sqrt", "__builtin_trunc", "__builtin_round"):
            x = self._coerce(args[0], CType("f64", 0))
            meth = {"ceil": "ceil", "floor": "floor", "fabs": "abs", "sqrt": "sqrt", "trunc": "trunc", "round": "round"}[name[10:]]
            return RExpr(f"({x.code}).{meth}()", CType("f64", 0))
        if name == "__builtin_bswap16":
            return RExpr(f"({self._coerce(args[0], CType('u16', 0)).code}).swap_bytes()", CType("u16", 0))
        if name == "__builtin_bswap32":
            return RExpr(f"({self._coerce(args[0], CType('u32', 0)).code}).swap_bytes()", CType("u32", 0))
        if name == "__builtin_bswap64":
            return RExpr(f"({self._coerce(args[0], CType('u64', 0)).code}).swap_bytes()", CType("u64", 0))
        if name in ("__builtin_clz", "__builtin_ctz", "__builtin_popcount"):
            x = self._coerce(args[0], CType("u32", 0))
            meth = {"__builtin_clz": "leading_zeros", "__builtin_ctz": "trailing_zeros", "__builtin_popcount": "count_ones"}[name]
            return RExpr(f"(({x.code}).{meth}() as i32)", CType("i32", 0))
        if name in ("__builtin_clzll", "__builtin_ctzll", "__builtin_popcountll", "__builtin_clzl", "__builtin_ctzl", "__builtin_popcountl"):
            x = self._coerce(args[0], CType("u64", 0))
            meth = "leading_zeros" if "clz" in name else ("trailing_zeros" if "ctz" in name else "count_ones")
            return RExpr(f"(({x.code}).{meth}() as i32)", CType("i32", 0))

        # Direct call to a harness-recognized intrinsic (e.g. func_009843B0 -> memset/memcpy/memmove)
        if name in self.intrinsic_fns and name not in self.extern_sigs:
            ikind = self.intrinsic_fns[name]
            if ikind == "memset":
                return self._emit_call("__builtin_memset", args)
            if ikind == "memcpy":
                return self._emit_call("__builtin_memcpy", args)
            if ikind == "memmove":
                return self._emit_call("__builtin_memmove", args)
            if ikind == "bzero":
                dst = self._coerce(args[0], CType("u8", 1))
                cnt = self._coerce(args[1], CType("usize", 0))
                return RExpr(f"core::ptr::write_bytes({dst.code}, 0u8, {cnt.code})", CType("()", 0))
            if ikind in ("sinf", "cosf", "tanf", "sqrtf", "fabsf", "floorf", "ceilf", "truncf", "roundf", "expf", "logf"):
                x = self._coerce(args[0], CType("f32", 0))
                meth = "abs" if ikind == "fabsf" else ("ln" if ikind == "logf" else ikind[:-1])
                return RExpr(f"({x.code}).{meth}()", CType("f32", 0))

        # Direct call to an extern "C" callee (or self-recursion!)
        if name == self.fn_name:
            p_types = [self.vars[s] for s in self.param_names_safe]
            r_ty = self.rust_ret
        elif name in self.extern_sigs:
            p_types, r_ty = self.extern_sigs[name]
        else:
            if name.startswith("func_"):
                self.missing_callees.add(name)
            raise _MissingCalleeError(name)

        # Align C call args with extern "C" signature
        eff_args = args
        if len(args) > len(p_types):
            if self.allow_trunc_callee_args:
                eff_args = args[: len(p_types)]
            else:
                raise ValueError(f"Callee {name} arg count mismatch: C passes {len(args)}, extern expects {len(p_types)}")
        coerced = [self._coerce(a, p_types[i]).code for i, a in enumerate(eff_args)]
        for i in range(len(eff_args), len(p_types)):
            coerced.append(self._zero_expr(p_types[i]))
        return RExpr(f"{name}({', '.join(coerced)})", r_ty)


# ---------------------------------------------------------------------------
# General Goto CFG State-Machine Lowerer
# ---------------------------------------------------------------------------

class _NeedGotoCFG(Exception):
    pass


class _GotoCFGLowerer:
    """Flattens arbitrary C statements with forward/backward `goto` into a Rust `match __pc` loop."""

    def __init__(self, tr: _CTranslatorV2):
        self.tr = tr
        self.hoisted_decls: list[str] = []
        self.hoisted_names: set[str] = set()
        # Basic blocks: list of list[str] (Rust lines); label_to_bb maps C label -> bb index
        self.bbs: list[list[str]] = [[]]
        self.label_to_bb: dict[str, int] = {}
        self._pending_gotos: list[tuple[int, int, str]] = []  # (bb_idx, line_idx, label)

    def _new_bb(self) -> int:
        self.bbs.append([])
        return len(self.bbs) - 1

    def _emit(self, bb: int, line: str) -> None:
        self.bbs[bb].append(line)

    def _hoist_decl_stmts(self) -> list[str]:
        """Parse a declaration and hoist `let mut v: T = zero;` to function top, returning init assignments."""
        t = self.tr.peek()
        if t and t[1] in ("struct", "union"):
            if (self.tr.peek(1) and self.tr.peek(1)[1] == "{") or (
                self.tr.peek(1) and self.tr.peek(1)[0] == "IDENT" and self.tr.peek(2) and self.tr.peek(2)[1] == "{"
            ):
                kind = t[1]
                self.tr.pos += 1
                agg = self.tr._parse_inline_aggregate_def(kind)
                if self.tr.match(";"):
                    return []
                base_ct = CType(agg.rust_name, 0, agg_size=agg.size)
                return self._hoist_after_base(base_ct)
        base_ct = self.tr._parse_base_type_spec()
        if base_ct is None:
            raise ValueError(f"Unsupported decl in goto CFG at {self.tr.peek()!r}")
        return self._hoist_after_base(base_ct)

    def _hoist_after_base(self, base_ct: CType) -> list[str]:
        assigns: list[str] = []
        while True:
            stars = 0
            while self.tr.match("*"):
                stars += 1
                while self.tr.peek() and self.tr.peek()[1] in ("const", "volatile", "restrict"):
                    self.tr.pos += 1
            if self.tr.peek() and self.tr.peek()[1] == "(":
                self.tr.pos += 1
                fp_stars = 0
                while self.tr.match("*"):
                    fp_stars += 1
                nt = self.tr.peek()
                if not nt or nt[0] != "IDENT":
                    raise ValueError("Expected fn ptr name in goto CFG")
                self.tr.pos += 1
                vname = self.tr._safe_ident(nt[1])
                self.tr.expect(")")
                self.tr.expect("(")
                p_types = self.tr._parse_fn_type_params()
                if p_types is None:
                    raise ValueError("Invalid fn ptr params in goto CFG")
                ret_ct = CType(base_ct.base, base_ct.ptr_depth + stars, base_ct.fn_sig, None, base_ct.vec_elem, base_ct.agg_size)
                vty = CType("usize", fp_stars, fn_sig=(p_types, ret_ct))
            else:
                nt = self.tr.peek()
                if not nt or nt[0] != "IDENT":
                    raise ValueError(f"Expected declarator name in goto CFG, got {nt!r}")
                self.tr.pos += 1
                vname = self.tr._safe_ident(nt[1])
                arr_len = self.tr._parse_optional_array_dim()
                vty = CType(base_ct.base, base_ct.ptr_depth + stars, base_ct.fn_sig, arr_len if stars == 0 else None, base_ct.vec_elem, base_ct.agg_size)
            self.tr.vars[vname] = vty
            if vname not in self.hoisted_names:
                self.hoisted_names.add(vname)
                self.hoisted_decls.append(f"    let mut {vname}: {vty.rust()} = {self.tr._zero_expr(vty)};")
            if self.tr.match("="):
                if self.tr.peek() and self.tr.peek()[1] == "{":
                    init_c = self.tr._parse_brace_initializer(vty)
                else:
                    init_c = self.tr._coerce(self.tr.parse_assign(), vty).code
                assigns.append(f"{vname} = {init_c};")
            if not self.tr.match(","):
                break
        self.tr.expect(";")
        return assigns

    def lower_block(self, bb: int, break_bb: int | None, cont_bb: int | None) -> int:
        self.tr.expect("{")
        while self.tr.peek() and self.tr.peek()[1] != "}":
            bb = self.lower_stmt(bb, break_bb, cont_bb)
        self.tr.expect("}")
        return bb

    def lower_stmt(self, bb: int, break_bb: int | None, cont_bb: int | None) -> int:
        t = self.tr.peek()
        if t is None:
            return bb
        if t[1] == ";":
            self.tr.pos += 1
            return bb
        if t[1] == "{":
            return self.lower_block(bb, break_bb, cont_bb)
        if t[1] == "typedef":
            self.tr._parse_local_typedef()
            return bb
        # Label `lbl:`
        if t[0] == "IDENT" and t[1] not in ("case", "default") and self.tr.peek(1) and self.tr.peek(1)[1] == ":":
            lbl = t[1]
            self.tr.pos += 2
            lbl_bb = self._new_bb()
            self.label_to_bb[lbl] = lbl_bb
            self._emit(bb, f"__pc = {lbl_bb};")
            return self.lower_stmt(lbl_bb, break_bb, cont_bb)
        if t[1] == "goto":
            self.tr.pos += 1
            lt = self.tr.peek()
            if not lt or lt[0] != "IDENT":
                raise ValueError("Expected goto label")
            self.tr.pos += 1
            self.tr.expect(";")
            self._pending_gotos.append((bb, len(self.bbs[bb]), lt[1]))
            self._emit(bb, f"__GOTO__{lt[1]}__")
            return self._new_bb()
        if t[1] == "break":
            self.tr.pos += 1
            self.tr.expect(";")
            if break_bb is None:
                raise ValueError("break outside loop/switch in goto CFG")
            self._emit(bb, f"__pc = {break_bb};")
            return self._new_bb()
        if t[1] == "continue":
            self.tr.pos += 1
            self.tr.expect(";")
            if cont_bb is None:
                raise ValueError("continue outside loop in goto CFG")
            self._emit(bb, f"__pc = {cont_bb};")
            return self._new_bb()
        if t[1] == "return":
            self.tr.pos += 1
            if self.tr.match(";"):
                if self.tr.rust_ret.base == "()" and self.tr.rust_ret.ptr_depth == 0:
                    self._emit(bb, "return;")
                else:
                    self._emit(bb, f"return {self.tr._zero_expr(self.tr.rust_ret)};")
            else:
                e = self.tr.parse_expr()
                self.tr.expect(";")
                if self.tr.rust_ret.base == "()" and self.tr.rust_ret.ptr_depth == 0:
                    self._emit(bb, f"let _ = {e.code}; return;")
                else:
                    self._emit(bb, f"return {self.tr._coerce(e, self.tr.rust_ret).code};")
            return self._new_bb()
        if t[1] == "if":
            self.tr.pos += 1
            self.tr.expect("(")
            cond = self.tr._coerce(self.tr.parse_expr(), CType("bool", 0))
            self.tr.expect(")")
            then_bb = self._new_bb()
            else_bb = self._new_bb()
            join_bb = self._new_bb()
            self._emit(bb, f"__pc = if {cond.code} {{ {then_bb} }} else {{ {else_bb} }};")
            then_end = self.lower_stmt(then_bb, break_bb, cont_bb)
            self._emit(then_end, f"__pc = {join_bb};")
            if self.tr.match("else"):
                else_end = self.lower_stmt(else_bb, break_bb, cont_bb)
                self._emit(else_end, f"__pc = {join_bb};")
            else:
                self._emit(else_bb, f"__pc = {join_bb};")
            return join_bb
        if t[1] == "while":
            self.tr.pos += 1
            self.tr.expect("(")
            cond = self.tr._coerce(self.tr.parse_expr(), CType("bool", 0))
            self.tr.expect(")")
            head_bb = self._new_bb()
            body_bb = self._new_bb()
            exit_bb = self._new_bb()
            self._emit(bb, f"__pc = {head_bb};")
            self._emit(head_bb, f"__pc = if {cond.code} {{ {body_bb} }} else {{ {exit_bb} }};")
            body_end = self.lower_stmt(body_bb, exit_bb, head_bb)
            self._emit(body_end, f"__pc = {head_bb};")
            return exit_bb
        if t[1] == "do":
            self.tr.pos += 1
            body_bb = self._new_bb()
            cond_bb = self._new_bb()
            exit_bb = self._new_bb()
            self._emit(bb, f"__pc = {body_bb};")
            body_end = self.lower_stmt(body_bb, exit_bb, cond_bb)
            self._emit(body_end, f"__pc = {cond_bb};")
            self.tr.expect("while")
            self.tr.expect("(")
            cond = self.tr._coerce(self.tr.parse_expr(), CType("bool", 0))
            self.tr.expect(")")
            self.tr.expect(";")
            self._emit(cond_bb, f"__pc = if {cond.code} {{ {body_bb} }} else {{ {exit_bb} }};")
            return exit_bb
        if t[1] == "for":
            self.tr.pos += 1
            self.tr.expect("(")
            if not self.tr.match(";"):
                if self.tr._is_decl_ahead():
                    for a in self._hoist_decl_stmts():
                        self._emit(bb, a)
                else:
                    ie = self.tr.parse_expr()
                    self.tr.expect(";")
                    self._emit(bb, f"{ie.code};")
            cond = RExpr("true", CType("bool", 0))
            if not self.tr.match(";"):
                cond = self.tr._coerce(self.tr.parse_expr(), CType("bool", 0))
                self.tr.expect(";")
            step_code = None
            if not self.tr.match(")"):
                se = self.tr.parse_expr()
                self.tr.expect(")")
                step_code = f"{se.code};"
            head_bb = self._new_bb()
            body_bb = self._new_bb()
            step_bb = self._new_bb()
            exit_bb = self._new_bb()
            self._emit(bb, f"__pc = {head_bb};")
            self._emit(head_bb, f"__pc = if {cond.code} {{ {body_bb} }} else {{ {exit_bb} }};")
            body_end = self.lower_stmt(body_bb, exit_bb, step_bb)
            self._emit(body_end, f"__pc = {step_bb};")
            if step_code:
                self._emit(step_bb, step_code)
            self._emit(step_bb, f"__pc = {head_bb};")
            return exit_bb
        if t[1] == "switch":
            self.tr.expect("switch")
            self.tr.expect("(")
            scrut = self.tr.parse_expr()
            self.tr.expect(")")
            self.tr.expect("{")
            st_ty = scrut.ty if scrut.ty.is_int() else CType("i64", 0)
            scrut_c = self.tr._coerce(scrut, st_ty)
            exit_bb = self._new_bb()
            dispatch_arms: list[tuple[int | None, int]] = []
            cur_bb = self._new_bb()
            while self.tr.peek() and self.tr.peek()[1] != "}":
                tk = self.tr.peek()
                if tk[1] == "case":
                    self.tr.pos += 1
                    cval = self.tr._eval_const_int_expr()
                    self.tr.expect(":")
                    nxt = self._new_bb()
                    self._emit(cur_bb, f"__pc = {nxt};")
                    dispatch_arms.append((cval, nxt))
                    cur_bb = nxt
                elif tk[1] == "default":
                    self.tr.pos += 1
                    self.tr.expect(":")
                    nxt = self._new_bb()
                    self._emit(cur_bb, f"__pc = {nxt};")
                    dispatch_arms.append((None, nxt))
                    cur_bb = nxt
                else:
                    cur_bb = self.lower_stmt(cur_bb, exit_bb, cont_bb)
            self.tr.expect("}")
            self._emit(cur_bb, f"__pc = {exit_bb};")
            arm_strs = []
            def_target = exit_bb
            for cv, tbb in dispatch_arms:
                if cv is None:
                    def_target = tbb
                else:
                    arm_strs.append(f"{cv} => {tbb}")
            arm_strs.append(f"_ => {def_target}")
            self._emit(bb, f"__pc = match {scrut_c.code} {{ {', '.join(arm_strs)} }};")
            return exit_bb
        if self.tr._is_decl_ahead():
            for a in self._hoist_decl_stmts():
                self._emit(bb, a)
            return bb
        e = self.tr.parse_expr()
        self.tr.expect(";")
        self._emit(bb, f"{e.code};")
        return bb

    def build_rust_lines(self) -> list[str]:
        end_bb = self.lower_block(0, None, None)
        self._emit(end_bb, "break;")
        for bb_idx, ln_idx, lbl in self._pending_gotos:
            if lbl not in self.label_to_bb:
                raise ValueError(f"Unknown goto label: {lbl}")
            self.bbs[bb_idx][ln_idx] = f"__pc = {self.label_to_bb[lbl]};"
        out = list(self.hoisted_decls)
        out.append("    let mut __pc: usize = 0;")
        out.append("    loop {")
        out.append("        match __pc {")
        for idx, slines in enumerate(self.bbs):
            out.append(f"            {idx} => {{")
            for ln in slines:
                out.append(f"                {ln}")
            if not slines or not (slines[-1].startswith("__pc =") or slines[-1].startswith("return") or slines[-1] == "break;"):
                out.append("                break;")
            out.append("            }")
        out.append("            _ => break,")
        out.append("        }")
        out.append("    }")
        return out


# ---------------------------------------------------------------------------
# Extern Signature Parsing & Top-Level Entrypoint
# ---------------------------------------------------------------------------

def _parse_extern_decl_sigs(extern_decls: list[str]) -> tuple[dict[str, tuple[list[CType], CType]], set[str]]:
    sigs: dict[str, tuple[list[CType], CType]] = {}
    globals_set: set[str] = set()
    for decl in extern_decls:
        clean = decl.split("//", 1)[0].strip()
        m_fn = re.match(r"^fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*(?:->\s*([^;]+))?;$", clean)
        if m_fn:
            fname = m_fn.group(1)
            params_s = m_fn.group(2).strip()
            ret_s = (m_fn.group(3) or "()").strip()
            ptypes = []
            if params_s:
                for part in params_s.split(","):
                    if ":" in part:
                        _, ty = part.split(":", 1)
                        ptypes.append(_rust_str_to_ctype(ty))
            sigs[fname] = (ptypes, _rust_str_to_ctype(ret_s))
            continue
        m_st = re.match(r"^static\s+(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*:", clean)
        if m_st:
            globals_set.add(m_st.group(1))
    return sigs, globals_set


def _parse_top_level_prelude(prelude_src: str, vec_defs: dict[str, CType]) -> tuple[dict[str, CType], dict[str, AggregateDef], list[str]]:
    """Parse any top-level struct/union/typedef declarations appearing before the target function."""
    typedefs = dict(vec_defs)
    aggregates: dict[str, AggregateDef] = {}
    emitted_aggs: list[str] = []
    if not prelude_src.strip():
        return typedefs, aggregates, emitted_aggs
    # Strip extern declarations and preprocessor lines from prelude
    clean = re.sub(r"^\s*#[^\n]*$", "", prelude_src, flags=re.MULTILINE)
    clean = re.sub(r"\bextern\b[^;]*;", "", clean)
    try:
        toks = _tokenize(clean)
    except Exception:
        return typedefs, aggregates, emitted_aggs
    helper_tr = _CTranslatorV2(toks, "__prelude", [], [], "()", {}, set(), {}, set(), typedefs, aggregates)
    while helper_tr.peek():
        t = helper_tr.peek()
        try:
            if t[1] == "typedef":
                helper_tr._parse_local_typedef()
            elif t[1] in ("struct", "union") and (
                (helper_tr.peek(1) and helper_tr.peek(1)[1] == "{")
                or (helper_tr.peek(1) and helper_tr.peek(1)[0] == "IDENT" and helper_tr.peek(2) and helper_tr.peek(2)[1] == "{")
            ):
                kind = t[1]
                helper_tr.pos += 1
                helper_tr._parse_inline_aggregate_def(kind)
                helper_tr.match(";")
            else:
                # Skip unrelated top-level statement/declaration
                if t[1] == "{":
                    d = 0
                    while helper_tr.peek():
                        v = helper_tr.peek()[1]
                        helper_tr.pos += 1
                        if v == "{":
                            d += 1
                        elif v == "}":
                            d -= 1
                            if d == 0:
                                break
                else:
                    helper_tr.pos += 1
        except Exception:
            helper_tr.pos += 1
    return helper_tr.typedefs, helper_tr.aggregates, helper_tr.emitted_agg_defs


def _c_header_is_void(c_source: str, fn_name: str) -> bool:
    """Return True if the byte-matched C donor declares `void fn_name(...)` (not `void *`)."""
    src = _strip_c_comments(c_source)
    src = _strip_balanced_attr(src, "__attribute__")
    src = re.sub(r"^\s*#[^\n]*$", "", src, flags=re.MULTILINE)
    hdr = _extract_balanced_fn_header(src, fn_name)
    if hdr is None:
        return False
    fn_start = hdr[0]
    prefix = src[max(0, fn_start - 80) : fn_start].strip()
    # Grab last statement/line before fn_name
    prefix = re.split(r"[;{}]", prefix)[-1].strip()
    prefix = re.sub(r"\b(static|inline|__inline|__inline__|extern|__extension__)\b", " ", prefix)
    prefix = re.sub(r"\s+", " ", prefix).strip()
    return prefix == "void"


def _extract_c_call_arities(c_source: str, alias_map: dict[str, str]) -> dict[str, int]:
    """Return the max number of arguments passed to each `func_XXXXXXXX` call in the C donor."""
    src = _strip_c_comments(c_source)
    src = _strip_balanced_attr(src, "__attribute__")
    src = _unwrap_builtin_first_arg(src, "__builtin_annotation")
    src = _unwrap_builtin_first_arg(src, "__builtin_expect")
    src = _unwrap_builtin_first_arg(src, "__builtin_assume_aligned")
    src = re.sub(r"\bextern\b[^;]*;", "", src)
    arities: dict[str, int] = {}
    n = len(src)
    for m in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", src):
        raw_name = m.group(1)
        real_name = alias_map.get(raw_name, raw_name)
        if not real_name.startswith("func_"):
            continue
        # Collect top-level comma-separated argument expressions so we can count GP args accurately
        raw_arg_strs: list[str] = []
        i = m.end()
        depth = 1
        seg_start = i
        while i < n and depth > 0:
            ch = src[i]
            if ch in ('"', "'"):
                q = ch
                i += 1
                while i < n and src[i] != q:
                    if src[i] == "\\":
                        i += 1
                    i += 1
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    seg = src[seg_start:i].strip()
                    if seg:
                        raw_arg_strs.append(seg)
                    break
            elif ch == "," and depth == 1:
                raw_arg_strs.append(src[seg_start:i].strip())
                seg_start = i + 1
            i += 1
        if depth != 0:
            continue
        # Skip header definition followed by `{`
        j = i + 1
        while j < n and src[j].isspace():
            j += 1
        if j < n and src[j] == "{":
            continue
        gp_cnt = 0
        for a in raw_arg_strs:
            # Skip clearly float/SIMD expressions that travel in XMM registers on System V AMD64
            if (
                a.startswith("_mm_") or a.startswith("_mm256_")
                or re.match(r"^\(\s*(?:float|double|f32|f64|__m128[id]?)\s*\)", a)
                or re.match(r"^\*\s*\(\s*(?:const\s+)?(?:float|double|f32|f64)\s*\*", a)
                or re.match(r"^[+-]?(?:\d+\.\d*|\.\d+)(?:[eE][+-]?\d+)?[fFlL]?$", a)
            ):
                continue
            gp_cnt += 1
        arities[real_name] = max(arities.get(real_name, 0), gp_cnt)
    return arities


def _extract_c_global_types(src: str, typedefs: dict[str, CType], aggregates: dict[str, AggregateDef]) -> dict[str, CType]:
    """Extract explicit `extern <type> D_XXXXXXXX[];` and contextual indexed global element types."""
    gtypes: dict[str, CType] = {}
    for m in re.finditer(
        r"\bextern\s+([A-Za-z0-9_\s\*]+?)\s+(D_[0-9A-Fa-f]{8})\s*(?:\[[^\]]*\])?\s*;",
        src,
    ):
        tstr = re.sub(r"\s+", " ", m.group(1)).strip()
        if "__typeof__" in tstr:
            continue
        ct = _parse_c_base_type(tstr, typedefs, aggregates)
        if ct is not None:
            gtypes[m.group(2)] = CType(ct.base, ct.ptr_depth + 1, ct.fn_sig, None, ct.vec_elem, ct.agg_size)
    # Contextual hint for undeclared `D_XXXXXXXX[k]` in `*(u32*)... = __atomic_load_n(&D_XXXXXXXX[k], ...)`
    for m in re.finditer(
        r"\*\s*\(\s*(u32|unsigned|int|s32|uint32_t|int32_t|u64|unsigned\s+long|long|s64|u16|unsigned\s+short|short)\s*\*\s*\)[^;]{0,60}=\s*__atomic_load_n\s*\(\s*&\s*(D_[0-9A-Fa-f]{8})\s*\[",
        src,
    ):
        gname = m.group(2)
        if gname not in gtypes:
            ct = _parse_c_base_type(m.group(1), typedefs, aggregates)
            if ct is not None:
                gtypes[gname] = CType(ct.base, 1)
    return gtypes


def translate_c_to_rust_v2(
    c_source: str,
    fn_name: str,
    spec: dict,
    root: Path | None = None,
    *,
    diagnostics: dict | None = None,
    corpus_global_types: dict[str, str] | None = None,
) -> str | None:
    """Translate byte-matched C donor source to Rust aligned to `spec`'s replay ABI."""
    try:
        src = _strip_c_comments(c_source)
        # Strip preprocessor directives (#pragma, #line, etc.) anywhere in the source
        src = re.sub(r"^\s*#[^\n]*$", "", src, flags=re.MULTILINE)
        # Extract __asm__("func_...") aliases & vector_size typedefs BEFORE stripping __attribute__
        alias_map = _extract_asm_aliases(src)
        src, vec_defs = _extract_vector_typedefs(src)
        src = _strip_balanced_attr(src, "__attribute__")
        src = _unwrap_builtin_first_arg(src, "__builtin_annotation")
        src = _unwrap_builtin_first_arg(src, "__builtin_expect")
        src = _unwrap_builtin_first_arg(src, "__builtin_assume_aligned")

        hdr = _extract_balanced_fn_header(src, fn_name)
        if hdr is None:
            if diagnostics is not None:
                diagnostics["error"] = "no_function_header"
            return None
        fn_start, param_names, param_type_strs, b_start, b_end = hdr
        prelude_src = src[:fn_start]
        body_src = src[b_start : b_end + 1]

        typedefs, aggregates, prelude_aggs = _parse_top_level_prelude(prelude_src, vec_defs)
        c_param_types = [
            (_parse_c_base_type(ts, typedefs, aggregates) if ts else None)
            for ts in param_type_strs
        ]
        global_types = _extract_c_global_types(src, typedefs, aggregates)
        if corpus_global_types:
            for gname, tstr in corpus_global_types.items():
                if gname not in global_types and gname in body_src:
                    ct = _parse_c_base_type(tstr, typedefs, aggregates)
                    if ct is not None:
                        global_types[gname] = CType(ct.base, ct.ptr_depth + 1, ct.fn_sig, None, ct.vec_elem, ct.agg_size)

        # Strip inner `extern ...;` declarations inside the C body (aliases & global types already extracted!)
        body_src = re.sub(r"\bextern\b[^;]*;", "", body_src)
        # Reject genuine inline asm in body (after extern __asm__ aliases have been stripped)
        if re.search(r"\b(?:__asm__|__asm|asm)\b", body_src):
            if diagnostics is not None:
                diagnostics["error"] = "inline_asm"
            return None

        rust_args, rust_ret = rust_signature(spec)
        extern_decls, visible_bindings, _ = library._spec_extern_decls(fn_name, spec, root)
        # Rewrite `-> core::arch::x86_64::__m128` in extern "C" decls (stable rustc forbids simd_ffi in extern blocks!)
        # If the callee is called as a statement (unused return) or scalar, void/f32 avoids E0133/simd_ffi.
        sanitized_extern_decls: list[str] = []
        for decl in extern_decls:
            d_clean = decl
            if "-> core::arch::x86_64::__m128" in d_clean or "-> __m128" in d_clean:
                d_clean = re.sub(r"\s*->\s*(?:core::arch::x86_64::)?__m128[id]?", "", d_clean)
            sanitized_extern_decls.append(d_clean)
        extern_sigs, global_names = _parse_extern_decl_sigs(sanitized_extern_decls)
        known_fn_names = {k for k in visible_bindings if k.startswith("func_") and k != fn_name}
        extra_decls = list(sanitized_extern_decls)
        for k in sorted(known_fn_names):
            if k not in extern_sigs:
                extra_decls.append(f"fn {k}();")

        intrinsic_fns: dict[str, str] = {}
        for ikey, iinfo in spec.get("contract", {}).get("intrinsics", {}).items():
            if isinstance(iinfo, dict) and "address" in iinfo:
                intrinsic_fns[f"func_{int(iinfo['address']):08X}"] = str(iinfo.get("kind", ikey))

        toks = _tokenize(body_src)
        tr = _CTranslatorV2(
            toks, fn_name, param_names, rust_args, rust_ret,
            extern_sigs, global_names, alias_map, known_fn_names,
            typedefs=typedefs, aggregates=aggregates, global_types=global_types,
            intrinsic_fns=intrinsic_fns, c_param_types=c_param_types,
        )
        tr.emitted_agg_defs.extend(prelude_aggs)

        try:
            body_lines = tr.parse_block("    ")
        except _NeedGotoCFG:
            # Re-run cleanly with general CFG state machine!
            tr = _CTranslatorV2(
                toks, fn_name, param_names, rust_args, rust_ret,
                extern_sigs, global_names, alias_map, known_fn_names,
                typedefs=typedefs, aggregates=aggregates, global_types=global_types,
                intrinsic_fns=intrinsic_fns, c_param_types=c_param_types,
            )
            tr.emitted_agg_defs.extend(prelude_aggs)
            cfg = _GotoCFGLowerer(tr)
            body_lines = cfg.build_rust_lines()

        # Assemble final Rust module
        out: list[str] = ["#![allow(unused_variables, unused_mut, unused_assignments, dead_code, unused_parens, unreachable_code, non_snake_case, non_camel_case_types, improper_ctypes_definitions)]"]
        if tr.used_simd or any("__m128" in t for t in (*rust_args, rust_ret)):
            out.append("use core::arch::x86_64::*;")
        for hname in tr.needed_helpers:
            out.append(_PORTABLE_SIMD_HELPERS[hname])
        for agg_def in tr.emitted_agg_defs:
            out.append(agg_def)
        if extra_decls:
            out.append('extern "C" {')
            for d in extra_decls:
                out.append("    " + d)
            out.append("}")
        params_sig = [
            f"mut {tr.abi_param_names[idx]}: {rty_s}"
            for idx, rty_s in enumerate(rust_args)
        ]
        ret_s = "" if rust_ret == "()" else f" -> {rust_ret}"
        out.append("#[no_mangle]")
        out.append(f'pub unsafe extern "C" fn {fn_name}({", ".join(params_sig)}){ret_s} {{')
        out.extend(tr.extra_param_inits)
        out.extend(body_lines)
        # Ensure non-void functions preserve tail-call return value or return zero if falling off
        if rust_ret != "()" and (not body_lines or not body_lines[-1].strip().startswith("return ")):
            r_ct = _rust_str_to_ctype(rust_ret)
            tail_patched = False
            if body_lines and (r_ct.is_int() or r_ct.is_ptr()):
                last_l = body_lines[-1].strip()
                m_tail = re.match(r"^(func_[0-9A-Fa-f]+\(.*\));$", last_l)
                if m_tail:
                    cal_name = last_l.split("(", 1)[0]
                    cal_sig = extern_sigs.get(cal_name)
                    if cal_sig and (cal_sig[1].is_int() or cal_sig[1].is_ptr()):
                        coerced_tail = tr._coerce(RExpr(m_tail.group(1), cal_sig[1]), r_ct)
                        out[-1] = f"    return {coerced_tail.code};"
                        tail_patched = True
            if not tail_patched:
                out.append(f"    {tr._zero_expr(r_ct)}")
        out.append("}")
        return "\n".join(out) + "\n"
    except _MissingCalleeError as exc:
        if diagnostics is not None:
            diagnostics["error"] = str(exc)
            diagnostics["missing_callee"] = exc.callee
        return None
    except Exception as exc:
        if diagnostics is not None:
            diagnostics["error"] = str(exc)
        return None


# ---------------------------------------------------------------------------
# Multi-Tier Ephemeral Synthesis (gen6 -> gen9 -> gen15 -> gen16 CEGAR)
# ---------------------------------------------------------------------------

def _synthesize_ephemeral_v2(
    image: bytes,
    fn_name: str,
    size: int | None,
    *,
    force_mock: tuple[str, ...] = (),
):
    """Synthesize a replay fixture in memory across gen6 -> gen9 -> gen15 -> gen16 (CEGAR)."""
    last_err = "Synthesis declined"
    for gen_id, mod in ((6, general_synth), (9, gen9_synth), (15, gen15_synth)):
        try:
            plan_spec = mod.plan(image, fn_name, size, force_mock=force_mock) if force_mock else mod.plan(image, fn_name, size)
        except Exception as exc:
            if gen_id == 6 and size is not None:
                try:
                    plan_spec = mod.plan(image, fn_name, None, force_mock=force_mock) if force_mock else mod.plan(image, fn_name, None)
                except Exception as exc2:
                    last_err = str(exc2)
                    continue
            else:
                last_err = str(exc)
                continue
        callees = tuple(sorted(k for k in plan_spec.get("routines", {}) if k != fn_name))
        try:
            built = mod.execute(image, plan_spec)
            return gen_id, mod, plan_spec, built
        except Exception as exc:
            last_err = str(exc)
            if callees and not plan_spec["contract"].get("force_mock"):
                try:
                    fm = tuple(sorted(set(force_mock) | set(callees)))
                    plan_m = mod.plan(image, fn_name, plan_spec.get("size"), force_mock=fm)
                    built = mod.execute(image, plan_m)
                    return gen_id, mod, plan_m, built
                except Exception as exc_m:
                    last_err = str(exc_m)

    # Tier 4: Generation 16 Harness-First Differential CEGAR!
    try:
        plan16 = cegar_harness.plan(image, fn_name, size, force_mock=force_mock) if force_mock else cegar_harness.plan(image, fn_name, size)
        built16 = replay_runtime.execute(image, plan16)
        return 16, replay_runtime, plan16, built16
    except Exception as exc16:
        last_err = str(exc16)
        # Retry CEGAR with all callees force-mocked if not already forced
        if not force_mock:
            try:
                p_probe = general_synth.plan(image, fn_name, size)
                cals = tuple(sorted(k for k in p_probe.get("routines", {}) if k != fn_name))
                if cals:
                    plan16m = cegar_harness.plan(image, fn_name, p_probe.get("size"), force_mock=cals)
                    built16m = replay_runtime.execute(image, plan16m)
                    return 16, replay_runtime, plan16m, built16m
            except Exception as exc16m:
                last_err = str(exc16m)

    return None, None, None, last_err


_WORKER_IMAGE: bytes | None = None
_WORKER_ROOT: Path | None = None
_WORKER_CORPUS_GLOBALS: dict[str, str] = {}


def _init_worker(image_path: str, project_root: str, corpus_globals: dict[str, str]):
    global _WORKER_IMAGE, _WORKER_ROOT, _WORKER_CORPUS_GLOBALS
    _WORKER_IMAGE = Path(image_path).read_bytes()
    _WORKER_ROOT = Path(project_root)
    _WORKER_CORPUS_GLOBALS = corpus_globals


def _compile_and_replay_candidates(
    image: bytes,
    mod,
    built: dict,
    candidates: list[tuple[str, str]],
) -> tuple[str | None, str | None, str]:
    rustc = os.environ.get("RUSTC", "rustc")
    last_err = ""
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        for method, src in candidates:
            rs_path = work / f"{method}.rs"
            so_path = work / f"{method}.so"
            rs_path.write_text(src + "\n" + general_synth.check_type(built))
            try:
                subprocess.run(
                    [rustc, "--edition=2021", "--crate-name", "candidate", "--crate-type=cdylib", "-O", str(rs_path), "-o", str(so_path)],
                    cwd=work, capture_output=True, text=True, timeout=30, check=True,
                )
            except subprocess.CalledProcessError as exc:
                last_err = f"{method} compile: {(exc.stderr or str(exc))[-220:]}"
                continue
            try:
                mod.execute(image, built, str(so_path))
                return method, src, ""
            except Exception as exc:
                last_err = f"{method} replay: {str(exc)[-220:]}"
                continue
    return None, None, last_err


def _try_cegar_c_refined(
    image: bytes,
    root: Path,
    fn_name: str,
    size: int | None,
    c_source: str,
    c_is_void: bool,
    c_arities: dict[str, int],
    force_mock: tuple[str, ...] = (),
) -> tuple[dict | None, str | None, str]:
    """Synthesize a Generation 16 CEGAR fixture refined by byte-matched C donor ABI (void return + callee arity)."""
    try:
        plan16 = cegar_harness.plan(image, fn_name, size, force_mock=force_mock) if force_mock else cegar_harness.plan(image, fn_name, size)
    except Exception as exc:
        return None, None, f"cegar plan: {str(exc)[:160]}"

    if c_is_void and fn_name in plan16.get("routines", {}):
        plan16["routines"][fn_name]["returns"] = "void"

    # Trim over-inferred static GP mock widths using byte-matched C call arities
    for cal, arity in c_arities.items():
        mc = plan16.get("contract", {}).get("mock_callees", {}).get(cal)
        if mc is not None:
            cur_w = mc.get("widths")
            if cur_w is None:
                mc["widths"] = [64] * arity
            elif isinstance(cur_w, list) and len(cur_w) > arity:
                mc["widths"] = cur_w[:arity]
        rt = plan16.get("routines", {}).get(cal)
        if rt and isinstance(rt.get("args"), list) and len(rt["args"]) > arity:
            rt["args"] = rt["args"][:arity]

    try:
        built16 = replay_runtime.execute(image, plan16)
    except Exception as exc:
        return None, None, f"cegar exec: {str(exc)[:160]}"

    diag: dict = {}
    rs = translate_c_to_rust_v2(
        c_source, fn_name, built16, root,
        diagnostics=diag,
        corpus_global_types=_WORKER_CORPUS_GLOBALS,
    )
    if not rs:
        # If C calls an inlined callee not yet force-mocked, retry once with all C callees force-mocked
        if diag.get("missing_callee") and not force_mock:
            c_callees = sorted(set(re.findall(r"\bfunc_[0-9A-Fa-f]{8}\b", c_source)) - {fn_name})
            existing_r = set(built16.get("routines", {}).keys()) - {fn_name}
            fm = tuple(sorted(set(c_callees) | existing_r))
            if fm:
                return _try_cegar_c_refined(image, root, fn_name, size, c_source, c_is_void, c_arities, force_mock=fm)
        return None, None, f"cegar translate: {diag.get('error', 'unsupported')[:160]}"

    m, src, err = _compile_and_replay_candidates(image, replay_runtime, built16, [("c_transpiler_v2", rs)])
    if m is None or src is None:
        return None, None, err

    # Guarantee negative control (empty stub) is strictly rejected before committing!
    neg_src = replay_runtime.negative(built16)
    nm, _, _ = _compile_and_replay_candidates(image, replay_runtime, built16, [("neg", neg_src)])
    if nm is not None:
        return None, None, "cegar negative control was not rejected"

    return built16, src, ""


def _trial_convert_one_v2(item: tuple[str, int | None, str, dict | None]) -> dict:
    """Worker: ephemerally synthesize (or reuse open fixture), translate C->Rust v2, compile, and replay-test."""
    fn_name, size, c_source, existing_fixture = item
    image = _WORKER_IMAGE
    root = _WORKER_ROOT
    assert image is not None and root is not None
    t0 = time.monotonic()

    runner_map = {
        6: general_synth, 9: gen9_synth, 10: gen10_synth, 11: gen11_synth,
        12: gen12_synth, 13: gen13_synth, 14: gen14_synth, 15: gen15_synth,
        16: replay_runtime,
    }

    c_is_void = _c_header_is_void(c_source, fn_name)
    alias_map = _extract_asm_aliases(_strip_c_comments(c_source))
    c_arities = _extract_c_call_arities(c_source, alias_map)

    if existing_fixture is not None:
        gen_id = int(existing_fixture.get("generation", 6))
        mod = runner_map.get(gen_id, general_synth)
        plan_spec = existing_fixture
        built = existing_fixture
        reused_fixture = True
    else:
        gen_id, mod, plan_spec, built = _synthesize_ephemeral_v2(image, fn_name, size)
        reused_fixture = False
        if mod is None:
            # Try C-refined gen16 directly before giving up on synthesis
            if c_is_void or c_arities:
                p16, src16, err16 = _try_cegar_c_refined(image, root, fn_name, size, c_source, c_is_void, c_arities)
                if p16 is not None and src16 is not None:
                    return dict(
                        function=fn_name, status="passed", method="c_transpiler_v2",
                        generation=16, plan_spec=p16, source=src16, reused_fixture=False,
                        elapsed=round(time.monotonic() - t0, 2),
                    )
            return dict(function=fn_name, status="synth_failed", reason=str(built)[:160], elapsed=round(time.monotonic() - t0, 2))

    # Build candidates: C transpiler v2 + lifter fallback
    diag: dict = {}
    translated = translate_c_to_rust_v2(
        c_source, fn_name, built, root,
        diagnostics=diag,
        corpus_global_types=_WORKER_CORPUS_GLOBALS,
    )

    # Auto-force_mock retry when C calls an inlined callee that wasn't mocked in `built`!
    if translated is None and not reused_fixture and diag.get("missing_callee"):
        c_callees = sorted(set(re.findall(r"\bfunc_[0-9A-Fa-f]{8}\b", c_source)) - {fn_name})
        existing_routines = set(built.get("routines", {}).keys()) - {fn_name}
        fm = tuple(sorted(set(c_callees) | existing_routines))
        if fm:
            g2, m2, p2, b2 = _synthesize_ephemeral_v2(image, fn_name, size, force_mock=fm)
            if m2 is not None:
                gen_id, mod, plan_spec, built = g2, m2, p2, b2
                diag = {}
                translated = translate_c_to_rust_v2(
                    c_source, fn_name, built, root,
                    diagnostics=diag,
                    corpus_global_types=_WORKER_CORPUS_GLOBALS,
                )

    candidates: list[tuple[str, str]] = []
    if translated:
        candidates.append(("c_transpiler_v2", translated))
    try:
        lifted = lifter.lift(image, fn_name, built)
        if lifted:
            candidates.append(("lifter", lifted))
    except Exception:
        pass

    if not candidates:
        return dict(
            function=fn_name,
            status="translate_unsupported",
            reason=str(diag.get("error", "unsupported"))[:160],
            elapsed=round(time.monotonic() - t0, 2),
        )

    # Fast-path optimization: if C is proven `void` and `built` guessed non-void AND we only have c_transpiler_v2,
    # skip wasting a compile on a doomed scratch-RAX return mismatch and try gen16 C-refined first!
    built_ret = built.get("routines", {}).get(fn_name, {}).get("returns", "void")
    skip_initial = (not reused_fixture) and c_is_void and (built_ret != "void") and (len(candidates) == 1 and candidates[0][0] == "c_transpiler_v2")

    last_err = ""
    if not skip_initial:
        method, src, last_err = _compile_and_replay_candidates(image, mod, built, candidates)
        if method is not None and src is not None:
            return dict(
                function=fn_name,
                status="passed",
                method=method,
                generation=gen_id,
                plan_spec=built,
                source=src,
                reused_fixture=reused_fixture,
                elapsed=round(time.monotonic() - t0, 2),
            )

    # Tier 2: C-proven ABI refinement via Generation 16 CEGAR (void return + proven mock GP arities)
    if not reused_fixture and (c_is_void or c_arities):
        init_fm = tuple(plan_spec.get("contract", {}).get("force_mock", ()) or ())
        p16, src16, err16 = _try_cegar_c_refined(
            image, root, fn_name, size, c_source, c_is_void, c_arities,
            force_mock=init_fm,
        )
        if p16 is not None and src16 is not None:
            return dict(
                function=fn_name,
                status="passed",
                method="c_transpiler_v2",
                generation=16,
                plan_spec=p16,
                source=src16,
                reused_fixture=False,
                elapsed=round(time.monotonic() - t0, 2),
            )
        # If CEGAR failed on insufficient cases or mock call args, retry with all C callees force-mocked!
        if any(tok in err16 or tok in last_err for tok in ("Insufficient CEGAR", "CEGAR blocked:", "CEGAR declined:", "mismatch in calls", "Unknown callee")):
            c_callees = sorted((set(re.findall(r"\bfunc_[0-9A-Fa-f]{8}\b", c_source)) | set(c_arities.keys())) - {fn_name})
            fm2 = tuple(sorted(set(init_fm) | set(c_callees)))
            if fm2 and fm2 != init_fm:
                p16m, src16m, err16m = _try_cegar_c_refined(
                    image, root, fn_name, size, c_source, c_is_void, c_arities,
                    force_mock=fm2,
                )
                if p16m is not None and src16m is not None:
                    return dict(
                        function=fn_name,
                        status="passed",
                        method="c_transpiler_v2",
                        generation=16,
                        plan_spec=p16m,
                        source=src16m,
                        reused_fixture=False,
                        elapsed=round(time.monotonic() - t0, 2),
                    )
                err16 = err16m or err16
        last_err = err16 or last_err

    return dict(
        function=fn_name,
        status="verify_failed",
        reason=last_err[:200],
        elapsed=round(time.monotonic() - t0, 2),
    )


def convert_batch_v2(
    project,
    *,
    max_c_bytes: int = 20000,
    limit: int | None = None,
    workers: int = 6,
    functions: list[str] | None = None,
    include_open_fixtures: bool = True,
    commit: bool = True,
    ignore_cache: bool = False,
) -> dict:
    """Convert remaining C-matched functions to replay-verified Rust locally at $0 LLM tokens."""
    catalog = project.root / "c-matches.sqlite"
    if not catalog.is_file():
        raise ValueError("Missing c-matches.sqlite in project")

    st = project.status()
    verified = {k for k, v in st.items() if v["status"] == "verified"}
    fx_dir = project.root / "fixtures"
    existing_fx = {p.stem: p for p in fx_dir.glob("*.json")} if fx_dir.is_dir() else {}

    cdb = sqlite3.connect(f"file:{catalog.resolve()}?mode=ro", uri=True)
    sizes = dict(cdb.execute("SELECT name, size FROM symbols"))
    # Collect explicit `extern <type> D_XXXXXXXX[];` global element types across the read-only catalog
    corpus_globals: dict[str, str] = {}
    for (msrc,) in cdb.execute("SELECT source FROM matches WHERE source LIKE '%extern %D_%'"):
        for m in re.finditer(r"\bextern\s+([A-Za-z0-9_\s\*]+?)\s+(D_[0-9A-Fa-f]{8})\s*(?:\[[^\]]*\])?\s*(?:__attribute__[^;]*)?;", msrc):
            tstr = re.sub(r"\s+", " ", m.group(1)).strip()
            if "__typeof__" not in tstr and m.group(2) not in corpus_globals:
                corpus_globals[m.group(2)] = tstr
    if functions:
        placeholders = ",".join("?" for _ in functions)
        rows = cdb.execute(f"SELECT name, source FROM matches WHERE name IN ({placeholders})", functions).fetchall()
    else:
        rows = cdb.execute(
            "SELECT name, source FROM matches WHERE length(source) BETWEEN 20 AND ? ORDER BY length(source), name",
            (max_c_bytes,),
        ).fetchall()
    cdb.close()

    cache_path = project.root / "c_convert_v2_cache.json"
    tried_cache: dict[str, str] = {}
    if not functions and not ignore_cache and cache_path.is_file():
        try:
            tried_cache = json.loads(cache_path.read_text())
        except Exception:
            tried_cache = {}

    todo: list[tuple[str, int | None, str, dict | None]] = []
    for name, source in rows:
        if name in verified:
            continue
        if not functions and not ignore_cache and name in tried_cache:
            continue
        sz = sizes.get(name)
        if sz is not None and sz <= 4:
            continue
        open_fx = None
        if name in existing_fx:
            if not include_open_fixtures:
                continue
            try:
                open_fx = json.loads(existing_fx[name].read_text())
            except Exception:
                continue
        todo.append((name, sz, source, open_fx))
        if limit and len(todo) >= limit:
            break

    if not todo:
        return dict(scanned=0, converted=0, by_method={}, counts={}, elapsed_s=0.0, sample_failures=[])

    started = time.monotonic()
    counts: dict[str, int] = {}
    by_method: dict[str, int] = {}
    by_gen: dict[int, int] = {}
    converted_names: list[str] = []
    sample_failures: list[dict] = []

    runner_map = {
        6: general_synth, 9: gen9_synth, 10: gen10_synth, 11: gen11_synth,
        12: gen12_synth, 13: gen13_synth, 14: gen14_synth, 15: gen15_synth,
        16: replay_runtime,
    }

    commit_lock = threading.Lock()

    def _commit_one(res: dict) -> tuple[str, dict]:
        fn = res["function"]
        reused = bool(res.get("reused_fixture"))
        try:
            if reused:
                fx_path = project.root / "fixtures" / f"{fn}.json"
                fx_data = json.loads(fx_path.read_text())
                rev = fx_data.get("revision")
                if not rev:
                    raise ValueError("Missing revision on open fixture")
                ver = project._verify(fn, rev, res["source"], origin="c_convert_v2")
            else:
                if (project.root / "fixtures" / f"{fn}.json").is_file():
                    return ("already_registered", res)
                runner = runner_map[res["generation"]]
                reg = project.register(fn, res["plan_spec"], runner)
                ver = project._verify(fn, reg["revision"], res["source"], origin="c_convert_v2")
            if ver.get("verdict") == "replay_passed":
                return ("converted", res)
            if not reused:
                (project.root / "fixtures" / f"{fn}.json").unlink(missing_ok=True)
            res["_fail_reason"] = str(ver.get("verdict"))[:140]
            return ("stress_rejected", res)
        except Exception as exc:
            if not reused:
                (project.root / "fixtures" / f"{fn}.json").unlink(missing_ok=True)
            res["_fail_reason"] = str(exc)[-160:]
            return ("commit_failed", res)

    def _record_commit_outcome(outcome: str, res: dict) -> None:
        fn = res["function"]
        reused = bool(res.get("reused_fixture"))
        with commit_lock:
            if outcome == "converted":
                converted_names.append(fn)
                m_key = f"{res['method']}{'_open' if reused else ''}"
                by_method[m_key] = by_method.get(m_key, 0) + 1
                by_gen[res["generation"]] = by_gen.get(res["generation"], 0) + 1
                counts["converted"] = counts.get("converted", 0) + 1
            else:
                counts[outcome] = counts.get(outcome, 0) + 1
                if outcome in ("stress_rejected", "commit_failed") and len(sample_failures) < 20:
                    sample_failures.append(dict(function=fn, status=outcome, reason=res.get("_fail_reason", "")))

    commit_futs = []
    commit_workers = max(2, min(6, workers))
    with ProcessPoolExecutor(
        max_workers=max(1, workers),
        initializer=_init_worker,
        initargs=(str(project.image), str(project.root), corpus_globals),
    ) as pool, ThreadPoolExecutor(max_workers=commit_workers) as cpool:
        futs = [pool.submit(_trial_convert_one_v2, item) for item in todo]
        done_n = 0
        for fut in as_completed(futs):
            done_n += 1
            try:
                res = fut.result()
            except Exception as exc:
                counts["worker_error"] = counts.get("worker_error", 0) + 1
                if len(sample_failures) < 20:
                    sample_failures.append(dict(function="?", status="worker_error", reason=str(exc)[:180]))
                continue
            status = res["status"]
            fn = res["function"]
            if status == "passed":
                if commit:
                    cf = cpool.submit(_commit_one, res)
                    commit_futs.append(cf)
                    # Drain completed commit futures to bound memory & keep progress fresh
                    still_pending = []
                    for pf in commit_futs:
                        if pf.done():
                            out_k, out_r = pf.result()
                            _record_commit_outcome(out_k, out_r)
                        else:
                            still_pending.append(pf)
                    commit_futs = still_pending
                else:
                    converted_names.append(fn)
                    by_method[res["method"]] = by_method.get(res["method"], 0) + 1
                    by_gen[res["generation"]] = by_gen.get(res["generation"], 0) + 1
                    counts["converted"] = counts.get("converted", 0) + 1
            else:
                counts[status] = counts.get(status, 0) + 1
                if commit and not functions:
                    tried_cache[fn] = status
                if len(sample_failures) < 25:
                    sample_failures.append(dict(function=fn, status=status, reason=res.get("reason", "")))
            if done_n % 50 == 0:
                print(
                    f"[c_convert_v2] {done_n}/{len(todo)} scanned | converted={len(converted_names)} (committing={len(commit_futs)}) "
                    f"| gens={by_gen} | {by_method} | {time.monotonic()-started:.1f}s",
                    file=sys.stderr,
                    flush=True,
                )
                if commit and not functions and done_n % 100 == 0:
                    cache_path.write_text(json.dumps(tried_cache))

        # Drain all remaining commit futures cleanly
        for pf in as_completed(commit_futs):
            out_k, out_r = pf.result()
            _record_commit_outcome(out_k, out_r)

    if commit and not functions:
        cache_path.write_text(json.dumps(tried_cache))

    return dict(
        scanned=len(todo),
        converted=len(converted_names),
        by_method=by_method,
        by_gen=by_gen,
        counts=counts,
        elapsed_s=round(time.monotonic() - started, 1),
        sample_failures=sample_failures,
    )


def load_corpus_global_types(project_root: Path) -> dict[str, str]:
    """Read explicit `extern <type> D_XXXXXXXX[];` declarations from read-only c-matches.sqlite."""
    catalog = project_root / "c-matches.sqlite"
    if not catalog.is_file():
        return {}
    out: dict[str, str] = {}
    cdb = sqlite3.connect(f"file:{catalog.resolve()}?mode=ro", uri=True)
    try:
        for (msrc,) in cdb.execute("SELECT source FROM matches WHERE source LIKE '%extern %D_%'"):
            for m in re.finditer(
                r"\bextern\s+([A-Za-z0-9_\s\*]+?)\s+(D_[0-9A-Fa-f]{8})\s*(?:\[[^\]]*\])?\s*(?:__attribute__[^;]*)?;",
                msrc,
            ):
                tstr = re.sub(r"\s+", " ", m.group(1)).strip()
                if "__typeof__" not in tstr and m.group(2) not in out:
                    out[m.group(2)] = tstr
    finally:
        cdb.close()
    return out


def convert_or_register_c_donor(
    project,
    fn_name: str,
    size: int | None,
    c_source: str,
    corpus_globals: dict[str, str] | None = None,
) -> tuple[str, str | None]:
    """Hybrid zero-token C->Rust conversion + solver-fixture fallback for one C-matched function.

    1. Attempts local zero-token conversion (c_convert_v2 + lifter) against ephemeral gen6..gen16.
       If it passes exact replay + negative control + official `project._verify`, returns `("verified", None)`.
    2. Otherwise registers a deterministic replay fixture (preferring C-proven void/arity refined gen16 CEGAR)
       so an idle LLM solver can convert it using `rust_c_donors`, returning `("fixture_registered", None)`.
    3. If no deterministic fixture can be synthesized, leaves zero pollution and returns `("declined", reason)`.
    """
    if (project.root / "fixtures" / f"{fn_name}.json").is_file():
        return ("existing", None)

    image = project.data
    root = project.root
    c_globals = corpus_globals if corpus_globals is not None else {}
    c_is_void = _c_header_is_void(c_source, fn_name)
    alias_map = _extract_asm_aliases(_strip_c_comments(c_source))
    c_arities = _extract_c_call_arities(c_source, alias_map)

    runner_map = {
        6: general_synth, 9: gen9_synth, 10: gen10_synth, 11: gen11_synth,
        12: gen12_synth, 13: gen13_synth, 14: gen14_synth, 15: gen15_synth,
        16: replay_runtime,
    }

    # Build a C-refined gen16 CEGAR fixture (or fallback gen6) so both local transpiler & LLM solvers get exact ABI!
    def _build_c_refined_gen16(force_mock: tuple[str, ...] = ()):
        try:
            plan16 = cegar_harness.plan(image, fn_name, size, force_mock=force_mock) if force_mock else cegar_harness.plan(image, fn_name, size)
        except Exception as exc:
            return None, str(exc)[:160]
        if c_is_void and fn_name in plan16.get("routines", {}):
            plan16["routines"][fn_name]["returns"] = "void"
        for cal, arity in c_arities.items():
            mc = plan16.get("contract", {}).get("mock_callees", {}).get(cal)
            if mc is not None:
                cur_w = mc.get("widths")
                if cur_w is None:
                    mc["widths"] = [64] * arity
                elif isinstance(cur_w, list) and len(cur_w) > arity:
                    mc["widths"] = cur_w[:arity]
            rt = plan16.get("routines", {}).get(cal)
            if rt and isinstance(rt.get("args"), list) and len(rt["args"]) > arity:
                rt["args"] = rt["args"][:arity]
        try:
            built16 = replay_runtime.execute(image, plan16)
            return built16, None
        except Exception as exc:
            return None, str(exc)[:160]

    # Prefer direct force_mock on medium/multi-callee functions for speed
    c_callees = tuple(sorted((set(re.findall(r"\bfunc_[0-9A-Fa-f]{8}\b", c_source)) | set(c_arities.keys())) - {fn_name}))
    direct_fm = c_callees if (c_callees and ((size or 0) > 256 or len(c_callees) >= 2)) else ()

    built, err = _build_c_refined_gen16(force_mock=direct_fm)
    gen_id = 16
    if built is None and c_callees and not direct_fm:
        built, err = _build_c_refined_gen16(force_mock=c_callees)
    if built is None:
        # Fallback to fast gen6 -> gen16 standard synthesis
        g_id, mod, _ps, b_std = _synthesize_ephemeral_v2(image, fn_name, size)
        if mod is not None:
            gen_id = g_id
            built = b_std
            err = None
        else:
            return ("declined", str(err or b_std)[:180])

    runner = runner_map[gen_id]

    # Stage 1: Try zero-token local C->Rust translation + lifter BEFORE leaving it for LLM solvers!
    diag: dict = {}
    candidates: list[tuple[str, str]] = []
    rs = translate_c_to_rust_v2(c_source, fn_name, built, root, diagnostics=diag, corpus_global_types=c_globals)
    if rs:
        candidates.append(("c_transpiler_v2", rs))
    try:
        lifted = lifter.lift(image, fn_name, built)
        if lifted:
            candidates.append(("lifter", lifted))
    except Exception:
        pass

    # Register the replay fixture (official reject_control runs inside project.register!)
    try:
        reg = project.register(fn_name, built, runner)
    except Exception as exc:
        (project.root / "fixtures" / f"{fn_name}.json").unlink(missing_ok=True)
        return ("declined", str(exc).strip().splitlines()[-1][:180])

    # If we have a local zero-token candidate, verify it right away; if it passes -> $0 tokens!
    # If it fails -> keep the verified open replay fixture so an LLM solver converts it via rust_c_donors!
    for method, src in candidates:
        try:
            ver = project._verify(fn_name, reg["revision"], src, origin=f"c_queue_{method}")
            if ver.get("verdict") == "replay_passed":
                return ("verified", None)
        except Exception:
            continue

    return ("fixture_registered", None)


def run_c_donor_subprocess(
    project_root: Path,
    fn_name: str,
    size: int | None,
    globals_cache_path: Path | None = None,
    timeout: float = 45.0,
) -> tuple[str, str | None]:
    """Run convert_or_register_c_donor in an isolated subprocess so native/Unicorn/Z3 crashes
    can never bring down the dashboard process."""
    import subprocess
    import sys

    cmd = [
        sys.executable,
        "-m",
        "decomp_rust.c_convert_v2",
        "--donor-one",
        str(project_root),
        fn_name,
        str(int(size or 0)),
    ]
    if globals_cache_path is not None:
        cmd.append(str(globals_cache_path))
    try:
        proc = subprocess.run(
            cmd,
            text=True,
            capture_output=True,
            timeout=timeout,
            env=os.environ.copy(),
        )
    except subprocess.TimeoutExpired:
        return ("declined", f"c_donor worker timeout ({timeout:.0f}s)")
    except subprocess.SubprocessError as exc:
        return ("declined", f"c_donor spawn error: {exc}")
    if proc.returncode != 0:
        err_tail = (proc.stderr or proc.stdout or "").strip().splitlines()
        msg = err_tail[-1][:160] if err_tail else f"rc={proc.returncode}"
        return ("declined", f"c_donor worker exited {proc.returncode}: {msg}")
    for line in reversed(proc.stdout.splitlines()):
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                payload = json.loads(line)
                return (str(payload.get("outcome", "declined")), payload.get("error"))
            except ValueError:
                pass
    return ("declined", "c_donor worker produced no result")


def _main_donor_one(argv: list[str]) -> int:
    if len(argv) < 4 or argv[0] != "--donor-one":
        return 2
    project_root = Path(argv[1])
    fn_name = argv[2]
    size = int(argv[3]) if argv[3].isdigit() else None
    globals_path = Path(argv[4]) if len(argv) >= 5 else None
    corpus_globals: dict[str, str] = {}
    if globals_path and globals_path.is_file():
        try:
            corpus_globals = json.loads(globals_path.read_text())
        except Exception:
            corpus_globals = {}
    catalog = project_root / "c-matches.sqlite"
    if not catalog.is_file():
        print(json.dumps({"outcome": "declined", "error": "missing c-matches.sqlite"}))
        return 0
    with sqlite3.connect(f"file:{catalog.resolve()}?mode=ro", uri=True) as cdb:
        row = cdb.execute("SELECT source FROM matches WHERE name=?", (fn_name,)).fetchone()
    if not row or not row[0]:
        print(json.dumps({"outcome": "declined", "error": "missing C source"}))
        return 0
    from .cli import Project
    project = Project(project_root)
    outcome, err = convert_or_register_c_donor(
        project, fn_name, size or None, row[0], corpus_globals=corpus_globals
    )
    print(json.dumps({"outcome": outcome, "error": err}))
    return 0


_DONOR_RES_PREFIX = "__DONOR_RES__:"


_DONOR_POOL_LOCK = None
_ACTIVE_DONOR_POOLS: set = set()


def _donor_cur_epoch() -> int:
    try:
        from . import tool_reloader
        return tool_reloader.current_epoch()
    except Exception:
        return 1


def recycle_donor_pools() -> int:
    """Recycle idle C-donor workers across all active PersistentDonorPool instances."""
    recycled = 0
    for pool in list(_ACTIVE_DONOR_POOLS):
        try:
            recycled += pool.recycle_idle()
        except Exception:
            pass
    return recycled


class PersistentDonorPool:
    """Pool of persistent, single-threaded, crash-isolated C-donor worker subprocesses.

    Each worker loads Python, 17 MB eboot.elf, Unicorn, Capstone, and Z3 ONCE and processes
    jobs via line-delimited JSON over stdin/stdout (auto-recycling every 150 jobs).
    If any worker crashes (e.g. native SIGSEGV) or times out, only that isolated worker
    exits and automatically respawns on the next job — keeping the dashboard 100% immune
    while eliminating ~60% of cold-start CPU overhead.
    """

    def __init__(self, project_root: Path, globals_cache_path: Path | None = None, size: int = 6):
        import queue
        import threading

        self.project_root = Path(project_root)
        self.globals_cache_path = globals_cache_path
        self.size = max(1, int(size))
        self._slots: queue.LifoQueue = queue.LifoQueue()
        self._lock = threading.Lock()
        self._procs: set = set()
        self._epochs: dict[int, int] = {}
        self._closed = False
        _ACTIVE_DONOR_POOLS.add(self)
        for _ in range(self.size):
            self._slots.put(None)

    def _spawn(self):
        import subprocess
        import sys

        cmd = [
            sys.executable,
            "-u",
            "-m",
            "decomp_rust.c_convert_v2",
            "--donor-worker",
            str(self.project_root),
        ]
        if self.globals_cache_path is not None:
            cmd.append(str(self.globals_cache_path))
        env = os.environ.copy()
        # Safe ONLY inside this single-threaded, crash-isolated worker subprocess!
        env["DECOMP_INPROCESS_REJECT"] = "1"
        ep = _donor_cur_epoch()
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1,
            env=env,
        )
        with self._lock:
            self._procs.add(proc)
            self._epochs[id(proc)] = ep
        return proc

    def _kill(self, proc) -> None:
        if proc is None:
            return
        with self._lock:
            self._procs.discard(proc)
            self._epochs.pop(id(proc), None)
        try:
            if proc.stdin:
                proc.stdin.close()
        except Exception:
            pass
        try:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=2)
                except Exception:
                    proc.kill()
                    proc.wait(timeout=2)
        except Exception:
            pass
        try:
            if proc.stdout:
                proc.stdout.close()
        except Exception:
            pass

    def run_one(self, fn_name: str, size: int | None, timeout: float = 45.0) -> tuple[str, str | None]:
        import select

        if self._closed:
            return ("stopped", None)
        proc = self._slots.get()
        try:
            if self._closed:
                return ("stopped", None)
            want_ep = _donor_cur_epoch()
            with self._lock:
                proc_ep = self._epochs.get(id(proc), 0) if proc is not None else 0
            if proc is None or proc.poll() is not None or proc_ep < want_ep:
                self._kill(proc)
                proc = self._spawn()
            req = json.dumps({"fn": fn_name, "size": int(size or 0)}) + "\n"
            try:
                proc.stdin.write(req)
                proc.stdin.flush()
            except (BrokenPipeError, OSError):
                self._kill(proc)
                proc = self._spawn()
                proc.stdin.write(req)
                proc.stdin.flush()

            deadline = time.monotonic() + timeout
            while True:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    self._kill(proc)
                    proc = None
                    return ("declined", f"c_donor worker timeout ({timeout:.0f}s)")
                ready, _, _ = select.select([proc.stdout], [], [], min(1.0, rem))
                if not ready:
                    if self._closed:
                        self._kill(proc)
                        proc = None
                        return ("stopped", None)
                    continue
                line = proc.stdout.readline()
                if not line:
                    rc = proc.poll()
                    self._kill(proc)
                    proc = None
                    return ("declined", f"c_donor worker exited (rc={rc})")
                line = line.strip()
                if line.startswith(_DONOR_RES_PREFIX):
                    try:
                        payload = json.loads(line[len(_DONOR_RES_PREFIX) :])
                        return (str(payload.get("outcome", "declined")), payload.get("error"))
                    except ValueError:
                        return ("declined", "malformed c_donor worker response")
        except Exception as exc:
            self._kill(proc)
            proc = None
            return ("declined", f"c_donor pool error: {str(exc)[:160]}")
        finally:
            if proc is not None:
                with self._lock:
                    stale = self._epochs.get(id(proc), 0) < _donor_cur_epoch()
                if self._closed or stale:
                    self._kill(proc)
                    proc = None
            self._slots.put(proc)

    def recycle_idle(self) -> int:
        import queue

        recycled = 0
        want_ep = _donor_cur_epoch()
        pulled = []
        for _ in range(self.size):
            try:
                pulled.append(self._slots.get_nowait())
            except queue.Empty:
                break
        for proc in pulled:
            if proc is not None:
                with self._lock:
                    proc_ep = self._epochs.get(id(proc), 0)
                if proc_ep < want_ep or proc.poll() is not None:
                    self._kill(proc)
                    proc = None
                    recycled += 1
            self._slots.put(proc)
        return recycled

    def close(self) -> None:
        self._closed = True
        _ACTIVE_DONOR_POOLS.discard(self)
        with self._lock:
            procs = list(self._procs)
        for proc in procs:
            self._kill(proc)


def _main_donor_worker(argv: list[str]) -> int:
    import gc
    import sys

    if len(argv) < 2 or argv[0] != "--donor-worker":
        return 2
    project_root = Path(argv[1])
    globals_path = Path(argv[2]) if len(argv) >= 3 else None
    corpus_globals: dict[str, str] = {}
    if globals_path and globals_path.is_file():
        try:
            corpus_globals = json.loads(globals_path.read_text())
        except Exception:
            corpus_globals = {}
    catalog = project_root / "c-matches.sqlite"
    if not catalog.is_file():
        return 1
    from .cli import Project

    project = Project(project_root)
    cdb = sqlite3.connect(f"file:{catalog.resolve()}?mode=ro", uri=True)
    jobs = 0
    max_jobs = 150
    try:
        for raw_line in sys.stdin:
            raw_line = raw_line.strip()
            if not raw_line:
                continue
            try:
                req = json.loads(raw_line)
                fn_name = str(req["fn"])
                size = int(req.get("size") or 0) or None
            except Exception as exc:
                sys.stdout.write(_DONOR_RES_PREFIX + json.dumps({"outcome": "declined", "error": str(exc)[:120]}) + "\n")
                sys.stdout.flush()
                continue
            row = cdb.execute("SELECT source FROM matches WHERE name=?", (fn_name,)).fetchone()
            if not row or not row[0]:
                outcome, err = "declined", "missing C source"
            else:
                try:
                    outcome, err = convert_or_register_c_donor(
                        project, fn_name, size, row[0], corpus_globals=corpus_globals
                    )
                except Exception as exc:
                    outcome, err = "declined", str(exc)[-180:]
            sys.stdout.write(_DONOR_RES_PREFIX + json.dumps({"fn": fn_name, "outcome": outcome, "error": err}) + "\n")
            sys.stdout.flush()
            jobs += 1
            if jobs % 25 == 0:
                gc.collect()
            if jobs >= max_jobs:
                break
    finally:
        cdb.close()
    return 0


if __name__ == "__main__":
    import sys
    if len(sys.argv) >= 2 and sys.argv[1] == "--donor-worker":
        raise SystemExit(_main_donor_worker(sys.argv[1:]))
    raise SystemExit(_main_donor_one(sys.argv[1:]))
