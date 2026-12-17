"""Lightweight local Python C-to-Rust converter for byte-matched C donors in c-matches.sqlite.

Never modifies c-matches.sqlite (always opens read-only) and never leaves unverified
fixtures in the project: each candidate is synthesized ephemerally, converted locally
via lifter.py or a recursive-descent C->Rust transpiler, compiled with rustc, and
verified against the exact retail deterministic replay judge before registration.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import subprocess
import tempfile
import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path

from . import acceleration, gen10_synth, gen11_synth, gen12_synth, gen13_synth, gen14_synth, gen15_synth, gen9_synth, general_synth, library, lifter, replay_runtime
from .generated_runner import rust_signature

# ---------------------------------------------------------------------------
# C Type Normalization
# ---------------------------------------------------------------------------

_C_INT_TYPES = {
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
    "long long": ("i64", 8),
    "signed long long": ("i64", 8),
    "s64": ("i64", 8),
    "int64_t": ("i64", 8),
    "intptr_t": ("isize", 8),
    "ssize_t": ("isize", 8),
    "ptrdiff_t": ("isize", 8),
    "unsigned long": ("u64", 8),
    "unsigned long int": ("u64", 8),
    "unsigned long long": ("u64", 8),
    "u64": ("u64", 8),
    "uint64_t": ("u64", 8),
    "ulong": ("u64", 8),
    "uintptr_t": ("usize", 8),
    "size_t": ("usize", 8),
    "float": ("f32", 4),
    "f32": ("f32", 4),
    "double": ("f64", 8),
    "f64": ("f64", 8),
    "void": ("()", 0),
    "__m128": ("core::arch::x86_64::__m128", 16),
    "__m128i": ("core::arch::x86_64::__m128i", 16),
    "__m128d": ("core::arch::x86_64::__m128d", 16),
    "Vec4Unaligned": ("core::arch::x86_64::__m128", 16),
}

_RUST_SIZES = {
    "bool": 1, "i8": 1, "u8": 1, "i16": 2, "u16": 2,
    "i32": 4, "u32": 4, "f32": 4, "i64": 8, "u64": 8,
    "isize": 8, "usize": 8, "f64": 8,
    "core::arch::x86_64::__m128": 16,
    "core::arch::x86_64::__m128i": 16,
    "core::arch::x86_64::__m128d": 16,
}

_TYPE_KEYWORDS = frozenset({
    "void", "bool", "_Bool", "char", "short", "int", "long", "signed", "unsigned",
    "float", "double", "const", "volatile", "restrict", "static", "register",
    "u8", "u16", "u32", "u64", "s8", "s16", "s32", "s64", "f32", "f64",
    "uint8_t", "uint16_t", "uint32_t", "uint64_t", "int8_t", "int16_t", "int32_t", "int64_t",
    "size_t", "ssize_t", "uintptr_t", "intptr_t", "ptrdiff_t", "byte", "uint", "ulong",
    "__m128", "__m128i", "__m128d", "Vec4Unaligned",
})

_SIMD_INTRINSICS = {
    "_mm_setzero_ps", "_mm_setzero_si128", "_mm_setzero_pd",
    "_mm_set1_ps", "_mm_set_ss", "_mm_set_ps", "_mm_setr_ps",
    "_mm_loadu_ps", "_mm_load_ps", "_mm_load_ss", "_mm_loadu_si128",
    "_mm_storeu_ps", "_mm_store_ps", "_mm_store_ss", "_mm_storeu_si128",
    "_mm_add_ps", "_mm_add_ss", "_mm_sub_ps", "_mm_sub_ss",
    "_mm_mul_ps", "_mm_mul_ss", "_mm_div_ps", "_mm_div_ss",
    "_mm_min_ps", "_mm_min_ss", "_mm_max_ps", "_mm_max_ss",
    "_mm_sqrt_ps", "_mm_sqrt_ss", "_mm_rsqrt_ps", "_mm_rsqrt_ss", "_mm_rcp_ps", "_mm_rcp_ss",
    "_mm_and_ps", "_mm_andnot_ps", "_mm_or_ps", "_mm_xor_ps",
    "_mm_blend_ps", "_mm_shuffle_ps", "_mm_movelh_ps", "_mm_movehl_ps",
    "_mm_unpacklo_ps", "_mm_unpackhi_ps", "_mm_move_ss",
    "_mm_cmpeq_ps", "_mm_cmplt_ps", "_mm_cmple_ps", "_mm_cmpgt_ps", "_mm_cmpge_ps", "_mm_cmpneq_ps",
    "_mm_cvtss_f32", "_mm_cvtsi32_si128", "_mm_cvtsi128_si32",
    "_mm_castps_si128", "_mm_castsi128_ps", "_mm_castpd_ps", "_mm_castps_pd",
    "_mm_dp_ps", "_mm_hadd_ps", "_mm_floor_ps", "_mm_ceil_ps",
}


def _strip_c_comments(src: str) -> str:
    src = re.sub(r"/\*.*?\*/", " ", src, flags=re.DOTALL)
    src = re.sub(r"//[^\n]*", " ", src)
    return src


def _strip_balanced_attr(src: str, keyword: str) -> str:
    out = []
    i = 0
    n = len(src)
    while i < n:
        idx = src.find(keyword, i)
        if idx < 0:
            out.append(src[i:])
            break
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


def _unwrap_builtin_2arg(src: str, name: str) -> str:
    """Replace __builtin_annotation(expr, tag) or __builtin_expect(expr, val) with (expr)."""
    out = []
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
        # Extract first argument before top-level comma
        depth = 0
        start = j + 1
        comma = -1
        end = -1
        k = j
        while k < n:
            ch = src[k]
            if ch == '"':
                k += 1
                while k < n and src[k] != '"':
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
        first_arg = _unwrap_builtin_2arg(src[start:comma].strip(), name)
        out.append(f"({first_arg})")
        i = end + 1
    return "".join(out)


@dataclass
class CType:
    base: str       # Rust scalar/SIMD type name ("u32", "i64", "f32", "()", "core::arch::x86_64::__m128")
    ptr_depth: int  # 0 for value, 1 for *mut T, 2 for *mut *mut T, etc.

    def rust(self) -> str:
        if self.ptr_depth == 0:
            return self.base
        inner = "u8" if self.base == "()" else self.base
        return ("*mut " * self.ptr_depth) + inner

    def is_ptr(self) -> bool:
        return self.ptr_depth > 0

    def is_float(self) -> bool:
        return self.ptr_depth == 0 and self.base in ("f32", "f64")

    def is_simd(self) -> bool:
        return self.ptr_depth == 0 and "__m128" in self.base

    def is_int(self) -> bool:
        return self.ptr_depth == 0 and self.base in (
            "bool", "i8", "u8", "i16", "u16", "i32", "u32", "i64", "u64", "isize", "usize"
        )

    def elem_size(self) -> int:
        if self.ptr_depth > 1:
            return 8
        if self.ptr_depth == 1:
            return 1 if self.base == "()" else _RUST_SIZES.get(self.base, 1)
        return _RUST_SIZES.get(self.base, 8)

    def deref(self) -> CType:
        if self.ptr_depth <= 0:
            return CType("u64", 0)
        if self.ptr_depth == 1 and self.base == "()":
            return CType("u8", 0)
        return CType(self.base, self.ptr_depth - 1)


def _rust_str_to_ctype(rty: str) -> CType:
    s = rty.strip()
    depth = 0
    while s.startswith("*mut ") or s.startswith("*const "):
        depth += 1
        s = s.split(" ", 1)[1].strip()
    if s.startswith("__m128"):
        s = "core::arch::x86_64::" + s
    return CType(s, depth)


def _parse_c_type_str(tstr: str) -> CType | None:
    s = tstr.strip()
    s = re.sub(r"\b(const|volatile|restrict|static|register|inline)\b", " ", s)
    stars = s.count("*")
    s = s.replace("*", " ")
    s = re.sub(r"\s+", " ", s).strip()
    if s not in _C_INT_TYPES:
        return None
    base, _ = _C_INT_TYPES[s]
    return CType(base, stars)


# ---------------------------------------------------------------------------
# Tokenizer
# ---------------------------------------------------------------------------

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
    toks = []
    pos = 0
    n = len(src)
    while pos < n:
        m = _TOKEN_RE.match(src, pos)
        if not m:
            raise ValueError(f"Unsupported C token at {src[pos:pos+20]!r}")
        kind = m.lastgroup
        val = m.group()
        pos = m.end()
        if kind != "WS":
            toks.append((kind, val))
    return toks


# ---------------------------------------------------------------------------
# Recursive-Descent C -> Rust Translator
# ---------------------------------------------------------------------------

@dataclass
class RExpr:
    code: str
    ty: CType
    lvalue_ptr: str | None = None    # Rust expr for address if assignable deref
    lvalue_var: str | None = None    # Local variable name if assignable var
    lvalue_global: str | None = None # Global D_XXXXXXXX symbol name if assignable global


class _CTranslator:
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
    ):
        self.toks = tokens
        self.pos = 0
        self.fn_name = fn_name
        self.rust_ret = _rust_str_to_ctype(rust_ret)
        self.extern_sigs = extern_sigs
        self.global_names = global_names
        self.alias_map = alias_map
        self.known_fn_names = known_fn_names
        self.vars: dict[str, CType] = {}
        self.used_simd = False
        self.stmts_out: list[str] = []
        # Map C parameter names to Rust arg names + types
        for idx, rty_s in enumerate(rust_args):
            cname = param_names[idx] if idx < len(param_names) else f"_arg{idx}"
            if cname in ("type", "match", "in", "ref", "mut", "fn", "loop", "mod", "self", "Self", "box", "move", "use", "where", "as", "impl", "trait", "pub", "crate", "super", "async", "await", "dyn", "extern", "unsafe"):
                cname = cname + "_"
            self.vars[cname] = _rust_str_to_ctype(rty_s)

    def _safe_ident(self, name: str) -> str:
        if name in ("type", "match", "in", "ref", "mut", "fn", "loop", "mod", "self", "Self", "box", "move", "use", "where", "as", "impl", "trait", "pub", "crate", "super", "async", "await", "dyn", "extern", "unsafe"):
            return name + "_"
        return name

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
            raise ValueError(f"Expected {val!r}, got {self.peek()!r}")

    def _coerce(self, expr: RExpr, target: CType) -> RExpr:
        if expr.ty == target:
            return expr
        c = expr.code
        # Bool conversions
        if target.base == "bool" and target.ptr_depth == 0:
            if expr.ty.is_ptr():
                return RExpr(f"!({c}).is_null()", target)
            if expr.ty.is_float():
                return RExpr(f"(({c}) != 0.0)", target)
            if expr.ty.base == "bool":
                return expr
            return RExpr(f"(({c}) != 0)", target)
        # To SIMD / From SIMD
        if target.is_simd() or expr.ty.is_simd():
            if target.is_simd() and expr.ty.is_simd():
                return expr
            raise ValueError(f"Cannot coerce {expr.ty} -> {target}")
        # Pointer -> Pointer
        if target.is_ptr() and expr.ty.is_ptr():
            return RExpr(f"(({c}) as {target.rust()})", target)
        # Int -> Pointer
        if target.is_ptr() and expr.ty.is_int():
            if expr.ty.base == "bool":
                return RExpr(f"(({c}) as usize as {target.rust()})", target)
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
        raise ValueError(f"Unsupported coercion {expr.ty} -> {target}")

    def _try_parse_type(self) -> CType | None:
        save = self.pos
        parts = []
        while True:
            t = self.peek()
            if t and t[0] == "IDENT" and t[1] in _TYPE_KEYWORDS:
                parts.append(t[1])
                self.pos += 1
            else:
                break
        if not parts:
            self.pos = save
            return None
        stars = 0
        while self.match("*"):
            stars += 1
            while self.peek() and self.peek()[1] in ("const", "volatile", "restrict"):
                self.pos += 1
        ct = _parse_c_type_str(" ".join(parts) + ("*" * stars))
        if ct is None:
            self.pos = save
            return None
        return ct

    def _is_decl_ahead(self) -> bool:
        save = self.pos
        ct = self._try_parse_type()
        if ct is None:
            return False
        t = self.peek()
        ok = bool(t and t[0] == "IDENT" and t[1] not in ("return", "if", "else", "while", "for"))
        self.pos = save
        return ok

    def parse_block(self, indent: str = "    ") -> list[str]:
        self.expect("{")
        lines = []
        while self.peek() and self.peek()[1] != "}":
            lines.extend(self.parse_stmt(indent))
        self.expect("}")
        return lines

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
        if t[1] == "return":
            self.pos += 1
            if self.match(";"):
                if self.rust_ret.base == "()" and self.rust_ret.ptr_depth == 0:
                    return [f"{indent}return;"]
                return [f"{indent}return 0 as {self.rust_ret.rust()};"]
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
            if self.peek() and self.peek()[1] == "{":
                then_lines = self.parse_block(indent + "    ")
            else:
                then_lines = self.parse_stmt(indent + "    ")
            lines = [f"{indent}if {cond.code} {{", *then_lines]
            if self.match("else"):
                if self.peek() and self.peek()[1] == "{":
                    else_lines = self.parse_block(indent + "    ")
                else:
                    else_lines = self.parse_stmt(indent + "    ")
                lines.append(f"{indent}}} else {{")
                lines.extend(else_lines)
            lines.append(f"{indent}}}")
            return lines
        if t[1] == "while":
            self.pos += 1
            self.expect("(")
            cond = self._coerce(self.parse_expr(), CType("bool", 0))
            self.expect(")")
            body = self.parse_block(indent + "    ") if (self.peek() and self.peek()[1] == "{") else self.parse_stmt(indent + "    ")
            return [f"{indent}while {cond.code} {{", *body, f"{indent}}}"]
        if t[1] == "for":
            self.pos += 1
            self.expect("(")
            init_lines = []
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
            step_lines = []
            if not self.match(")"):
                se = self.parse_expr()
                self.expect(")")
                step_lines = [f"{indent}        {se.code};"]
            body = self.parse_block(indent + "        ") if (self.peek() and self.peek()[1] == "{") else self.parse_stmt(indent + "        ")
            return [f"{indent}{{", *init_lines, f"{indent}    while {cond.code} {{", *body, *step_lines, f"{indent}    }}", f"{indent}}}"]
        if t[1] in ("goto", "switch", "do"):
            raise ValueError(f"Unsupported C control flow: {t[1]}")
        if self._is_decl_ahead():
            return self.parse_decl(indent)
        e = self.parse_expr()
        self.expect(";")
        return [f"{indent}{e.code};"]

    def parse_decl(self, indent: str) -> list[str]:
        base_save = self.pos
        # Capture base type without trailing stars so `char *a, *b;` works
        base_parts = []
        while self.peek() and self.peek()[0] == "IDENT" and self.peek()[1] in _TYPE_KEYWORDS:
            base_parts.append(self.peek()[1])
            self.pos += 1
        base_ct = _parse_c_type_str(" ".join(base_parts))
        if base_ct is None:
            self.pos = base_save
            raise ValueError("Unsupported C declaration")
        lines = []
        while True:
            stars = 0
            while self.match("*"):
                stars += 1
                while self.peek() and self.peek()[1] in ("const", "volatile", "restrict"):
                    self.pos += 1
            nt = self.peek()
            if not nt or nt[0] != "IDENT":
                raise ValueError(f"Expected declarator name, got {nt!r}")
            self.pos += 1
            vname = self._safe_ident(nt[1])
            vty = CType(base_ct.base, base_ct.ptr_depth + stars)
            self.vars[vname] = vty
            if self.match("="):
                val = self._coerce(self.parse_assign(), vty)
                lines.append(f"{indent}let mut {vname}: {vty.rust()} = {val.code};")
            else:
                if vty.is_ptr():
                    z = f"core::ptr::null_mut::<{'u8' if vty.base == '()' else vty.base}>()" if vty.ptr_depth == 1 else f"0usize as {vty.rust()}"
                elif vty.is_float():
                    z = "0.0"
                elif vty.is_simd():
                    self.used_simd = True
                    z = "_mm_setzero_ps()"
                elif vty.base == "bool":
                    z = "false"
                else:
                    z = f"0 as {vty.rust()}"
                lines.append(f"{indent}let mut {vname}: {vty.rust()} = {z};")
            if not self.match(","):
                break
        self.expect(";")
        return lines

    def parse_expr(self) -> RExpr:
        left = self.parse_assign()
        while self.match(","):
            right = self.parse_assign()
            left = RExpr(f"{{ {left.code}; {right.code} }}", right.ty)
        return left

    def parse_assign(self) -> RExpr:
        lhs = self.parse_ternary()
        t = self.peek()
        if t and t[1] in ("=", "+=", "-=", "|=", "&=", "^=", "<<=", ">>=", "*=", "/="):
            op = t[1]
            self.pos += 1
            rhs = self.parse_assign()
            if op != "=":
                base_op = op[:-1]
                rhs = self._binop(base_op, lhs, rhs)
            val = self._coerce(rhs, lhs.ty)
            if lhs.lvalue_ptr is not None:
                return RExpr(f"{{ let __v = {val.code}; core::ptr::write_unaligned(({lhs.lvalue_ptr}) as *mut {lhs.ty.rust()}, __v); __v }}", lhs.ty)
            if lhs.lvalue_global is not None:
                return RExpr(f"{{ let __v = {val.code}; core::ptr::write_unaligned(core::ptr::addr_of_mut!({lhs.lvalue_global}) as *mut {lhs.ty.rust()}, __v); __v }}", lhs.ty)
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
            e = RExpr(f"({self._coerce(e, CType('bool', 0)).code} || {self._coerce(r, CType('bool', 0)).code})", CType("bool", 0))
        return e

    def parse_land(self) -> RExpr:
        e = self.parse_bor()
        while self.match("&&"):
            r = self.parse_bor()
            e = RExpr(f"({self._coerce(e, CType('bool', 0)).code} && {self._coerce(r, CType('bool', 0)).code})", CType("bool", 0))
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
        if a.is_ptr() and b.is_ptr():
            return a
        if a.is_ptr():
            return a
        if b.is_ptr():
            return b
        if a.is_float() or b.is_float():
            return CType("f64", 0) if ("f64" in (a.base, b.base)) else CType("f32", 0)
        # Integer promotion (C usual arithmetic conversions)
        rank = {"bool": 0, "i8": 1, "u8": 1, "i16": 2, "u16": 2, "i32": 3, "u32": 4, "i64": 5, "isize": 5, "u64": 6, "usize": 6}
        ra = rank.get(a.base, 3)
        rb = rank.get(b.base, 3)
        if max(ra, rb) < 3:
            return CType("i32", 0)
        return a if ra >= rb else b

    def _cmpop(self, op: str, a: RExpr, b: RExpr) -> RExpr:
        if a.ty.is_ptr() and b.ty.is_int():
            return RExpr(f"(({a.code} as usize) {op} ({b.code} as usize))", CType("bool", 0))
        if b.ty.is_ptr() and a.ty.is_int():
            return RExpr(f"(({a.code} as usize) {op} ({b.code} as usize))", CType("bool", 0))
        if a.ty.is_ptr() and b.ty.is_ptr():
            return RExpr(f"(({a.code} as usize) {op} ({b.code} as usize))", CType("bool", 0))
        ct = self._common_type(a.ty, b.ty)
        ac = self._coerce(a, ct)
        bc = self._coerce(b, ct)
        return RExpr(f"({ac.code} {op} {bc.code})", CType("bool", 0))

    def _binop(self, op: str, a: RExpr, b: RExpr) -> RExpr:
        # Pointer arithmetic: ptr +/- int -> scale by elem_size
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
            # C promotes narrow ints to i32 before shifting unless already >= 32 bits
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
        return RExpr(f"({ac.code} {op} {bc.code})", ct)

    def parse_unary(self) -> RExpr:
        t = self.peek()
        if t is None:
            raise ValueError("Unexpected EOF in unary expr")
        # Check for C-style cast `(type)expr`
        if t[1] == "(":
            save = self.pos
            self.pos += 1
            ct = self._try_parse_type()
            if ct is not None and self.match(")"):
                inner = self.parse_unary()
                return self._coerce(inner, ct)
            self.pos = save
        if t[1] == "*":
            self.pos += 1
            sub = self.parse_unary()
            if not sub.ty.is_ptr():
                raise ValueError(f"Cannot deref non-pointer {sub.ty}")
            dty = sub.ty.deref()
            if dty.is_simd():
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
                return RExpr(sub.lvalue_ptr, CType(sub.ty.base, sub.ty.ptr_depth + 1))
            if sub.lvalue_global is not None:
                return RExpr(f"(core::ptr::addr_of_mut!({sub.lvalue_global}) as *mut u8)", CType("u8", 1))
            if sub.lvalue_var is not None:
                return RExpr(f"(&mut {sub.lvalue_var} as *mut {sub.ty.rust()})", CType(sub.ty.base, sub.ty.ptr_depth + 1))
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
                ptr = self._binop("+", e, idx)
                dty = ptr.ty.deref()
                e = RExpr(
                    f"core::ptr::read_unaligned(({ptr.code}) as *const {dty.rust()})",
                    dty,
                    lvalue_ptr=ptr.code,
                )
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
            elif t[1] in ("->", "."):
                raise ValueError(f"Unsupported struct member access {t[1]}")
            else:
                break
        return e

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
                return RExpr(f"{val[:-1]}f32", CType("f32", 0))
            return RExpr(f"{val.rstrip('lL')}f64", CType("f64", 0))
        if kind == "IDENT":
            self.pos += 1
            if val == "NULL":
                return RExpr("core::ptr::null_mut::<u8>()", CType("u8", 1))
            if val == "true":
                return RExpr("true", CType("bool", 0))
            if val == "false":
                return RExpr("false", CType("bool", 0))
            # Function call?
            if self.match("("):
                args = []
                if not self.match(")"):
                    while True:
                        args.append(self.parse_assign())
                        if self.match(")"):
                            break
                        self.expect(",")
                return self._emit_call(val, args)
            # Global symbol D_XXXXXXXX
            if val in self.global_names:
                return RExpr(
                    f"(core::ptr::addr_of_mut!({val}) as *mut u8)",
                    CType("u8", 1),
                    lvalue_global=val,
                )
            # Function pointer value (e.g. passed as callback arg)
            real_fn = self.alias_map.get(val, val)
            if real_fn in self.extern_sigs or real_fn in self.known_fn_names:
                return RExpr(f"({real_fn} as *const () as usize as u64)", CType("u64", 0))
            sv = self._safe_ident(val)
            if sv in self.vars:
                return RExpr(sv, self.vars[sv], lvalue_var=sv)
            raise ValueError(f"Unknown C identifier: {val}")
        raise ValueError(f"Unexpected primary token: {t!r}")

    def _emit_call(self, raw_name: str, args: list[RExpr]) -> RExpr:
        name = self.alias_map.get(raw_name, raw_name)
        if name in _SIMD_INTRINSICS:
            self.used_simd = True
            if name in ("_mm_storeu_ps", "_mm_store_ps", "_mm_store_ss"):
                p = self._coerce(args[0], CType("f32", 1))
                v = self._coerce(args[1], CType("core::arch::x86_64::__m128", 0))
                return RExpr(f"{name}({p.code}, {v.code})", CType("()", 0))
            if name in ("_mm_loadu_ps", "_mm_load_ps", "_mm_load_ss"):
                p = self._coerce(args[0], CType("f32", 1))
                return RExpr(f"{name}({p.code} as *const f32)", CType("core::arch::x86_64::__m128", 0))
            if name in ("_mm_blend_ps", "_mm_shuffle_ps"):
                a0 = self._coerce(args[0], CType("core::arch::x86_64::__m128", 0))
                a1 = self._coerce(args[1], CType("core::arch::x86_64::__m128", 0))
                imm = args[2].code.rstrip("i32u32u64")
                return RExpr(f"{name}::<{{{imm}}}>({a0.code}, {a1.code})", CType("core::arch::x86_64::__m128", 0))
            if name == "_mm_setzero_ps":
                return RExpr("_mm_setzero_ps()", CType("core::arch::x86_64::__m128", 0))
            if name in ("_mm_set1_ps", "_mm_set_ss"):
                a0 = self._coerce(args[0], CType("f32", 0))
                return RExpr(f"{name}({a0.code})", CType("core::arch::x86_64::__m128", 0))
            if name == "_mm_cvtss_f32":
                a0 = self._coerce(args[0], CType("core::arch::x86_64::__m128", 0))
                return RExpr(f"_mm_cvtss_f32({a0.code})", CType("f32", 0))
            call_args = ", ".join(a.code for a in args)
            return RExpr(f"{name}({call_args})", CType("core::arch::x86_64::__m128", 0))

        if name in ("__atomic_fetch_add", "__atomic_fetch_sub"):
            ptr = args[0]
            delta = args[1]
            dty = ptr.ty.deref()
            op = "wrapping_add" if name.endswith("add") else "wrapping_sub"
            return RExpr(
                f"{{ let __p = ({ptr.code}) as *mut {dty.rust()}; let __old = core::ptr::read_unaligned(__p); "
                f"core::ptr::write_unaligned(__p, __old.{op}({self._coerce(delta, dty).code})); __old }}",
                dty,
            )
        if name == "__atomic_load_n":
            ptr = args[0]
            dty = ptr.ty.deref()
            return RExpr(f"core::ptr::read_unaligned(({ptr.code}) as *const {dty.rust()})", dty)
        if name == "__atomic_store_n":
            ptr = args[0]
            dty = ptr.ty.deref()
            val = self._coerce(args[1], dty)
            return RExpr(f"core::ptr::write_unaligned(({ptr.code}) as *mut {dty.rust()}, {val.code})", CType("()", 0))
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

        if name not in self.extern_sigs:
            raise ValueError(f"Unknown callee {name}")
        p_types, r_ty = self.extern_sigs[name]
        # Align provided C args with extern "C" signature
        if len(args) > len(p_types):
            # Some mock skeletons only capture observed GP args; truncate only if mismatch is harmless? No, reject cleanly.
            raise ValueError(f"Callee {name} arg count mismatch: C passes {len(args)}, extern expects {len(p_types)}")
        coerced = [self._coerce(a, p_types[i]).code for i, a in enumerate(args)]
        # Pad any missing conservatively-inferred tail args with 0
        for i in range(len(args), len(p_types)):
            pt = p_types[i]
            if pt.is_ptr():
                coerced.append(f"0usize as {pt.rust()}")
            elif pt.is_float():
                coerced.append("0.0")
            else:
                coerced.append(f"0 as {pt.rust()}")
        return RExpr(f"{name}({', '.join(coerced)})", r_ty)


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


def translate_c_to_rust(c_source: str, fn_name: str, spec: dict, root: Path | None = None) -> str | None:
    """Attempt deterministic lightweight C->Rust translation aligned to `spec`'s replay ABI."""
    try:
        src = _strip_c_comments(c_source)
        src = _strip_balanced_attr(src, "__attribute__")
        src = _unwrap_builtin_2arg(src, "__builtin_annotation")
        src = _unwrap_builtin_2arg(src, "__builtin_expect")
        src = re.sub(r"__atomic_(?:signal|thread)_fence\s*\([^)]*\)\s*;", "", src)

        # Extract any local `__asm__("func_XXXXXXXX")` alias declarations
        alias_map: dict[str, str] = {}
        for m in re.finditer(r'extern\s+[^;]*?\b([A-Za-z_][A-Za-z0-9_]*)\s+__asm__\s*\(\s*"([^"]+)"\s*\)\s*;', src):
            alias_map[m.group(1)] = m.group(2)

        # Find function header `<ret> fn_name(<params>) { <body> }`
        m_head = re.search(r"\b" + re.escape(fn_name) + r"\s*\(([^)]*)\)\s*\{", src)
        if not m_head:
            return None
        params_raw = m_head.group(1).strip()
        param_names: list[str] = []
        if params_raw and params_raw != "void":
            for part in params_raw.split(","):
                part = part.strip()
                m_id = re.search(r"([A-Za-z_][A-Za-z0-9_]*)\s*$", part)
                if m_id:
                    param_names.append(m_id.group(1))

        # Slice balanced body `{ ... }`
        b_start = m_head.end() - 1
        depth = 0
        b_end = -1
        for i in range(b_start, len(src)):
            if src[i] == "{":
                depth += 1
            elif src[i] == "}":
                depth -= 1
                if depth == 0:
                    b_end = i
                    break
        if b_end < 0:
            return None
        body_src = src[b_start : b_end + 1]
        # Strip any inner `extern ...;` declarations inside the C body
        body_src = re.sub(r"\bextern\b[^;]*;", "", body_src)
        # Reject inline asm in body (better handled by lifter or LLM solver)
        if "__asm" in body_src or re.search(r"\basm\s*\(", body_src):
            return None

        rust_args, rust_ret = rust_signature(spec)
        extern_decls, visible_bindings, _ = library._spec_extern_decls(fn_name, spec, root)
        extern_sigs, global_names = _parse_extern_decl_sigs(extern_decls)
        # Ensure any callback function symbols in bindings are also declared
        known_fn_names = {k for k in visible_bindings if k.startswith("func_") and k != fn_name}
        extra_decls = list(extern_decls)
        for k in sorted(known_fn_names):
            if k not in extern_sigs:
                extra_decls.append(f"fn {k}();")

        toks = _tokenize(body_src)
        tr = _CTranslator(
            toks, fn_name, param_names, rust_args, rust_ret,
            extern_sigs, global_names, alias_map, known_fn_names,
        )
        body_lines = tr.parse_block("    ")

        # Assemble final Rust module
        out: list[str] = []
        if tr.used_simd or any("__m128" in t for t in (*rust_args, rust_ret)):
            out.append("use core::arch::x86_64::*;")
        if extra_decls:
            out.append('extern "C" {')
            for d in extra_decls:
                out.append("    " + d)
            out.append("}")
        params_sig = []
        for idx, rty_s in enumerate(rust_args):
            cname = param_names[idx] if idx < len(param_names) else f"_arg{idx}"
            cname = tr._safe_ident(cname)
            params_sig.append(f"mut {cname}: {rty_s}")
        ret_s = "" if rust_ret == "()" else f" -> {rust_ret}"
        out.append("#[no_mangle]")
        out.append(f'pub unsafe extern "C" fn {fn_name}({", ".join(params_sig)}){ret_s} {{')
        out.extend(body_lines)
        # Ensure non-void functions preserve tail-call return value or return 0 if falling off
        if rust_ret != "()" and (not body_lines or not body_lines[-1].strip().startswith("return ")):
            r_ct = _rust_str_to_ctype(rust_ret)
            # If last top-level statement is a direct call `func_XXXXXXXX(...);` returning an int/ptr, return it!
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
                if r_ct.is_ptr():
                    out.append(f"    0usize as {rust_ret}")
                elif r_ct.is_float():
                    out.append("    0.0")
                elif r_ct.is_simd():
                    out.append("    _mm_setzero_ps()")
                elif r_ct.base == "bool":
                    out.append("    false")
                else:
                    out.append(f"    0 as {rust_ret}")
        out.append("}")
        return "\n".join(out) + "\n"
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Ephemeral Synthesis + Trial Compile/Replay Worker (Zero Pollution on Failure)
# ---------------------------------------------------------------------------

def _synthesize_ephemeral(image: bytes, fn_name: str, size: int | None):
    """Synthesize a replay fixture in memory without writing to project/fixtures."""
    for gen_id, mod in ((6, general_synth), (9, gen9_synth), (15, gen15_synth)):
        try:
            plan_spec = mod.plan(image, fn_name, size)
        except Exception:
            if gen_id == 6 and size is not None:
                try:
                    plan_spec = mod.plan(image, fn_name, None)
                except Exception:
                    continue
            else:
                continue
        callees = tuple(sorted(k for k in plan_spec.get("routines", {}) if k != fn_name))
        try:
            built = mod.execute(image, plan_spec)
            return gen_id, mod, plan_spec, built
        except Exception as exc:
            if callees and not plan_spec["contract"].get("force_mock"):
                try:
                    plan_m = mod.plan(image, fn_name, plan_spec.get("size"), force_mock=callees)
                    built = mod.execute(image, plan_m)
                    return gen_id, mod, plan_m, built
                except Exception:
                    pass
            if gen_id == 15:
                return None, None, None, str(exc)
    return None, None, None, "Synthesis declined"


_WORKER_IMAGE: bytes | None = None
_WORKER_ROOT: Path | None = None


def _init_worker(image_path: str, project_root: str):
    global _WORKER_IMAGE, _WORKER_ROOT
    _WORKER_IMAGE = Path(image_path).read_bytes()
    _WORKER_ROOT = Path(project_root)


def _trial_convert_one(item: tuple[str, int | None, str]) -> dict:
    """Worker: ephemerally synthesize, lift/translate C->Rust, compile, and replay-test one function."""
    fn_name, size, c_source = item
    image = _WORKER_IMAGE
    root = _WORKER_ROOT
    assert image is not None and root is not None
    t0 = time.monotonic()

    gen_id, mod, plan_spec, built = _synthesize_ephemeral(image, fn_name, size)
    if mod is None:
        return dict(function=fn_name, status="synth_failed", reason=str(built)[:140], elapsed=round(time.monotonic() - t0, 2))

    # Candidate 1: deterministic x86->Rust lifter; Candidate 2: Python C->Rust transpiler
    candidates: list[tuple[str, str]] = []
    lifted = lifter.lift(image, fn_name, built)
    if lifted:
        candidates.append(("lifter", lifted))
    translated = translate_c_to_rust(c_source, fn_name, built, root)
    if translated:
        candidates.append(("c_transpiler", translated))

    if not candidates:
        return dict(function=fn_name, status="translate_unsupported", elapsed=round(time.monotonic() - t0, 2))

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
                last_err = f"{method} compile: {(exc.stderr or str(exc))[-200:]}"
                continue
            try:
                mod.execute(image, built, str(so_path))
                return dict(
                    function=fn_name,
                    status="passed",
                    method=method,
                    generation=gen_id,
                    plan_spec=plan_spec,
                    source=src,
                    elapsed=round(time.monotonic() - t0, 2),
                )
            except Exception as exc:
                last_err = f"{method} replay: {str(exc)[-200:]}"
                continue

    return dict(function=fn_name, status="verify_failed", reason=last_err[:180], elapsed=round(time.monotonic() - t0, 2))


def convert_batch(
    project,
    *,
    max_c_bytes: int = 450,
    limit: int | None = None,
    workers: int = 6,
    functions: list[str] | None = None,
    commit: bool = True,
) -> dict:
    """Convert eligible C-matched functions to verified Rust locally with zero LLM tokens."""
    catalog = project.root / "c-matches.sqlite"
    if not catalog.is_file():
        raise ValueError("Missing c-matches.sqlite in project")

    st = project.status()
    verified = {k for k, v in st.items() if v["status"] == "verified"}
    existing_fx = {p.stem for p in (project.root / "fixtures").glob("*.json")}

    cdb = sqlite3.connect(f"file:{catalog.resolve()}?mode=ro", uri=True)
    sizes = dict(cdb.execute("SELECT name, size FROM symbols"))
    if functions:
        placeholders = ",".join("?" for _ in functions)
        rows = cdb.execute(f"SELECT name, source FROM matches WHERE name IN ({placeholders})", functions).fetchall()
    else:
        rows = cdb.execute(
            "SELECT name, source FROM matches WHERE length(source) BETWEEN 55 AND ? ORDER BY length(source), name",
            (max_c_bytes,),
        ).fetchall()
    cdb.close()

    # Track already-attempted C-matches in a standalone cache file so repeated batches never re-scan declines
    cache_path = project.root / "c_convert_cache.json"
    tried_cache: dict[str, str] = {}
    if not functions and cache_path.is_file():
        try:
            tried_cache = json.loads(cache_path.read_text())
        except Exception:
            tried_cache = {}

    todo = []
    for name, source in rows:
        if name in verified or name in existing_fx or (not functions and name in tried_cache):
            continue
        sz = sizes.get(name)
        if sz is not None and sz <= 4:
            continue
        todo.append((name, sz, source))
        if limit and len(todo) >= limit:
            break

    if not todo:
        return dict(scanned=0, converted=0, by_method={}, failed={})

    started = time.monotonic()
    counts: dict[str, int] = {}
    by_method: dict[str, int] = {}
    converted_names: list[str] = []
    sample_failures: list[dict] = []

    runner_map = {6: general_synth, 9: gen9_synth, 10: gen10_synth, 11: gen11_synth, 12: gen12_synth, 13: gen13_synth, 14: gen14_synth, 15: gen15_synth, 16: replay_runtime}

    with ProcessPoolExecutor(
        max_workers=max(1, workers),
        initializer=_init_worker,
        initargs=(str(project.image), str(project.root)),
    ) as pool:
        futs = [pool.submit(_trial_convert_one, item) for item in todo]
        done_n = 0
        for fut in as_completed(futs):
            done_n += 1
            res = fut.result()
            status = res["status"]
            if status == "passed":
                if commit:
                    fn = res["function"]
                    runner = runner_map[res["generation"]]
                    try:
                        reg = project.register(fn, res["plan_spec"], runner)
                        ver = project._verify(fn, reg["revision"], res["source"], origin="c_convert")
                        if ver.get("verdict") == "replay_passed":
                            converted_names.append(fn)
                            by_method[res["method"]] = by_method.get(res["method"], 0) + 1
                            counts["converted"] = counts.get("converted", 0) + 1
                        else:
                            # Remove fixture if official stress/mutation check rejected it
                            (project.root / "fixtures" / f"{fn}.json").unlink(missing_ok=True)
                            counts["stress_rejected"] = counts.get("stress_rejected", 0) + 1
                    except Exception as exc:
                        (project.root / "fixtures" / f"{fn}.json").unlink(missing_ok=True)
                        counts["commit_failed"] = counts.get("commit_failed", 0) + 1
                        if len(sample_failures) < 10:
                            sample_failures.append(dict(function=fn, status="commit_failed", reason=str(exc)[-140:]))
                else:
                    converted_names.append(res["function"])
                    by_method[res["method"]] = by_method.get(res["method"], 0) + 1
                    counts["converted"] = counts.get("converted", 0) + 1
            else:
                counts[status] = counts.get(status, 0) + 1
                if commit and not functions:
                    tried_cache[res["function"]] = status
                if len(sample_failures) < 15 and status != "synth_failed":
                    sample_failures.append(dict(function=res["function"], status=status, reason=res.get("reason", "")))
            if done_n % 50 == 0:
                import sys as _sys
                print(
                    f"[c_convert] {done_n}/{len(todo)} scanned | converted={len(converted_names)} | {by_method} | {time.monotonic()-started:.1f}s",
                    file=_sys.stderr,
                    flush=True,
                )
                if commit and not functions and done_n % 100 == 0:
                    cache_path.write_text(json.dumps(tried_cache))

    if commit and not functions:
        cache_path.write_text(json.dumps(tried_cache))

    return dict(
        scanned=len(todo),
        converted=len(converted_names),
        by_method=by_method,
        counts=counts,
        elapsed_s=round(time.monotonic() - started, 1),
        sample_failures=sample_failures,
    )
