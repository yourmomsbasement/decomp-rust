"""Whole-crate Rust exporter, cross-function ABI consistency checker, and retail relocation generator.

Harvests all verified Rust routines in a decomp-rust project into a single compilable
Cargo/rustc crate with:
  - Isolated per-function modules (`mod f_<name>`) preserving global `#[no_mangle]` C ABI exports
  - Cross-function caller/callee ABI signature verification (`abi_report.json`)
  - Deduplicated retail global data symbols mapped to ELF segments (`src/globals.rs`, `globals.json`)
  - Retail stub trampolines for not-yet-converted callees & PS4 PRX imports (`src/retail_stubs.rs`)
  - Vtable & function-pointer relocation table scanned from `.rodata`/`RELRO` (`src/relocations.rs`, `relocations.json`)
"""
from __future__ import annotations

import json
import os
import re
import struct
import subprocess
import tempfile
from pathlib import Path

from . import elf_image, gen9_synth, verifier


def _export_rs_bin() -> Path | None:
    if os.environ.get("DECOMP_NO_RUST_EXPORT") == "1":
        return None
    p = Path(__file__).with_name("decomp_export_rs")
    if p.is_file() and os.access(p, os.X_OK):
        return p
    return None

STANDARD_LIBC_FUNCS = frozenset({
    "memcpy", "memset", "memmove", "memcmp", "memchr",
    "strlen", "strcmp", "strncmp", "strcasecmp", "strncasecmp",
    "strcpy", "strncpy", "strcat", "strncat", "strchr", "strrchr", "strstr",
    "sscanf", "sprintf", "printf", "qsort", "bsearch",
    "malloc", "free", "calloc", "realloc", "abort", "exit", "_exit",
    "__stack_chk_fail", "bzero", "bcmp",
    "sin", "sinf", "cos", "cosf", "tan", "tanf", "asin", "asinf", "acos", "acosf",
    "atan", "atanf", "atan2", "atan2f", "sqrt", "sqrtf", "pow", "powf",
    "exp", "expf", "exp2", "exp2f", "log", "logf", "log2", "log2f", "log10", "log10f",
    "fmod", "fmodf", "ceil", "ceilf", "floor", "floorf", "round", "roundf", "trunc", "truncf",
    "ldexp", "ldexpf", "frexp", "frexpf", "hypot", "hypotf", "sinh", "sinhf", "cosh", "coshf", "tanh", "tanhf",
    "fma", "fmaf", "copysign", "copysignf", "fabs", "fabsf", "rint", "rintf", "nearbyint", "nearbyintf",
})

_HEX_GLOBAL_RE = re.compile(r"^(?:D|DAT|GLOBAL|global|retail_global)_([0-9A-Fa-f]{4,16})$")
_HEX_FUNC_RE = re.compile(r"^func_([0-9A-Fa-f]{4,16})$")
_FORBIDDEN_INNER_ATTR_RE = re.compile(
    r"^\s*#!\[(?:no_std|no_main|crate_type|crate_name)\b[^\]]*\]\s*$",
    re.MULTILINE,
)


def _strip_comments(src: str) -> str:
    """Strip Rust // and /* ... */ comments while preserving string literals."""
    out = []
    i = 0
    n = len(src)
    in_str = False
    block_depth = 0
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if block_depth > 0:
            if ch == "/" and nxt == "*":
                block_depth += 1
                i += 2
            elif ch == "*" and nxt == "/":
                block_depth -= 1
                i += 2
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
            continue
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            block_depth = 1
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _split_top_level(text: str, sep: str = ",") -> list[str]:
    parts = []
    cur = []
    depth = 0
    for ch in text:
        if ch in "([{<":
            depth += 1
        elif ch in ")]}>":
            depth = max(0, depth - 1)
        if ch == sep and depth == 0:
            item = "".join(cur).strip()
            if item:
                parts.append(item)
            cur = []
        else:
            cur.append(ch)
    item = "".join(cur).strip()
    if item:
        parts.append(item)
    return parts


def _normalize_type_class(ty: str) -> str:
    """Classify a Rust FFI type into its SysV x86-64 ABI register class."""
    t = re.sub(r"\s+", " ", ty.strip())
    if not t or t == "()" or t == "!":
        return "void"
    if t.startswith("*const") or t.startswith("*mut") or t.startswith("&"):
        return "gp"
    if "fn(" in t or "fn (" in t:
        return "gp"
    if t in ("f32",):
        return "xmm_f32"
    if t in ("f64",):
        return "xmm_f64"
    if t.endswith("__m128") or t.endswith("__m128i") or t.endswith("__m128d"):
        return "xmm_v128"
    if t.endswith("__m256") or t.endswith("__m256i") or t.endswith("__m256d"):
        return "ymm_v256"
    base = t.split("::")[-1]
    if base in ("u8", "i8", "u16", "i16", "u32", "i32", "u64", "i64", "usize", "isize", "bool", "c_void", "c_char", "c_int", "c_uint", "c_long", "c_ulong"):
        return "gp"
    return f"other:{base}"


def _parse_fn_sig(params_str: str, ret_str: str | None) -> dict:
    raw_params = []
    abi_params = []
    for part in _split_top_level(params_str, ","):
        if ":" in part:
            _, ty = part.split(":", 1)
            ty = ty.strip()
        else:
            ty = part.strip()
        if not ty or ty == "...":
            continue
        raw_params.append(ty)
        abi_params.append(_normalize_type_class(ty))
    ret_raw = (ret_str or "").strip() or "()"
    ret_abi = _normalize_type_class(ret_raw)
    gp_count = sum(1 for c in abi_params if c == "gp")
    xmm_count = sum(1 for c in abi_params if c.startswith("xmm_"))
    return dict(
        raw_params=raw_params,
        abi_params=abi_params,
        raw_ret=ret_raw,
        abi_ret=ret_abi,
        gp_count=gp_count,
        xmm_count=xmm_count,
    )


def _find_matching_delim(text: str, open_idx: int, open_ch: str, close_ch: str) -> int:
    depth = 0
    for i in range(open_idx, len(text)):
        if text[i] == open_ch:
            depth += 1
        elif text[i] == close_ch:
            depth -= 1
            if depth == 0:
                return i
    return -1


def parse_candidate_signatures(fn_name: str, source: str) -> dict:
    """Extract exported signature and all extern "C" fn/static declarations from Rust source."""
    clean = _strip_comments(source)

    # 1. Exported function definition for fn_name (supports both `fn func_...` and `#[export_name = "func_..."] ... fn readable_name`)
    exported = None
    pat_export = re.compile(
        r"\bpub\s+(?:unsafe\s+)?extern\s+\"C\"\s+fn\s+" + re.escape(fn_name) + r"\s*\("
    )
    m = pat_export.search(clean)
    if not m:
        pat_alias = re.compile(
            r'#\[\s*export_name\s*=\s*"' + re.escape(fn_name) + r'"\s*\]'
            r'(?:\s*#\[[^\]]*\])*'
            r'\s*pub\s+(?:unsafe\s+)?extern\s+"C"\s+fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(',
            re.DOTALL,
        )
        m = pat_alias.search(clean)
    if m:
        p_end = _find_matching_delim(clean, m.end() - 1, "(", ")")
        if p_end != -1:
            params_str = clean[m.end() : p_end]
            rest = clean[p_end + 1 :]
            brace_idx = rest.find("{")
            head = rest[:brace_idx] if brace_idx != -1 else rest[:200]
            ret_m = re.search(r"->\s*(.+)", head, re.DOTALL)
            ret_str = ret_m.group(1).strip() if ret_m else None
            exported = _parse_fn_sig(params_str, ret_str)

    # 2. All extern "C" { ... } blocks
    extern_fns: dict[str, dict] = {}
    extern_statics: dict[str, dict] = {}
    for em in re.finditer(r'\bextern\s+"C"\s*\{', clean):
        b_end = _find_matching_delim(clean, em.end() - 1, "{", "}")
        if b_end == -1:
            continue
        block = clean[em.end() : b_end]
        # Parse fn declarations inside extern "C" block
        pos = 0
        while pos < len(block):
            fm = re.search(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", block[pos:])
            sm = re.search(r"\bstatic\s+(mut\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([^;]+);", block[pos:])
            next_f = pos + fm.start() if fm else len(block) + 1
            next_s = pos + sm.start() if sm else len(block) + 1
            if next_f > len(block) and next_s > len(block):
                break
            if next_f < next_s:
                pre_f = block[pos:next_f]
                lm_f = re.search(r'#\[\s*link_name\s*=\s*"([^"]+)"\s*\]', pre_f)
                rust_ident = fm.group(1)
                cname = lm_f.group(1) if lm_f else rust_ident
                paren_open = pos + fm.end() - 1
                paren_close = _find_matching_delim(block, paren_open, "(", ")")
                if paren_close == -1:
                    break
                semi = block.find(";", paren_close)
                if semi == -1:
                    break
                params_str = block[paren_open + 1 : paren_close]
                tail = block[paren_close + 1 : semi]
                ret_m = re.search(r"->\s*(.+)", tail, re.DOTALL)
                ret_str = ret_m.group(1).strip() if ret_m else None
                sig = _parse_fn_sig(params_str, ret_str)
                # Detect fn foo(...) used via transmute(foo as *const ()) or inline asm!(... sym foo ...)
                is_transmuted = bool(
                    re.search(r"\b" + re.escape(rust_ident) + r"\s+as\s+\*const\b", clean)
                    or re.search(r"\bsym\s+" + re.escape(rust_ident) + r"\b", clean)
                )
                sig["transmuted"] = is_transmuted
                if rust_ident != cname:
                    sig["rust_ident"] = rust_ident
                extern_fns[cname] = sig
                pos = semi + 1
            else:
                pre_s = block[pos:next_s]
                lm_s = re.search(r'#\[\s*link_name\s*=\s*"([^"]+)"\s*\]', pre_s)
                is_mut = bool(sm.group(1))
                rust_sident = sm.group(2)
                sname = lm_s.group(1) if lm_s else rust_sident
                sty = re.sub(r"\s+", " ", sm.group(3).strip())
                extern_statics[sname] = dict(mutable=is_mut, rust_type=sty)
                pos = pos + sm.end()

    return dict(exported=exported, extern_fns=extern_fns, extern_statics=extern_statics)


def _check_abi_pair(caller_sig: dict, callee_sig: dict) -> tuple[bool, str | None]:
    """Compare a caller's extern "C" declaration against the verified callee's exported ABI.

    Distinguishes SysV x86-64 safe register-only extra args (callee ignores unused caller-saved
    registers rdi..r9 / xmm0..xmm7) from critical crash-risk ABI bugs (under-passed args,
    stack-arg mismatches, return-class mismatches, or GP/XMM register-class swaps).
    """
    if caller_sig.get("transmuted"):
        return True, "transmuted"
    c_gp, t_gp = caller_sig["gp_count"], callee_sig["gp_count"]
    c_xmm, t_xmm = caller_sig["xmm_count"], callee_sig["xmm_count"]

    # Check return value first
    c_ret = caller_sig["abi_ret"]
    t_ret = callee_sig["abi_ret"]
    ret_note = None
    if c_ret != t_ret:
        if c_ret == "void":
            ret_note = "caller_ignores_return"
        else:
            return False, f"Return ABI mismatch: caller expects {c_ret} ({caller_sig['raw_ret']}), callee returns {t_ret} ({callee_sig['raw_ret']})"

    # Critical: callee expects MORE GP or XMM args than caller provides -> reads uninitialized registers!
    if c_gp < t_gp:
        return False, f"CRITICAL under-passed GP args: caller passes {c_gp}, callee expects {t_gp}"
    if c_xmm < t_xmm:
        return False, f"CRITICAL under-passed XMM args: caller passes {c_xmm}, callee expects {t_xmm}"

    # Critical: stack arguments (>6 GP or >8 XMM) must match strictly
    if (c_gp > 6 or t_gp > 6) and c_gp != t_gp:
        return False, f"CRITICAL stack GP arg count mismatch: caller passes {c_gp}, callee expects {t_gp}"
    if (c_xmm > 8 or t_xmm > 8) and c_xmm != t_xmm:
        return False, f"CRITICAL stack XMM arg count mismatch: caller passes {c_xmm}, callee expects {t_xmm}"

    # Verify per-class sequences match on the callee's consumed registers
    c_gps = [x for x in caller_sig["abi_params"] if x == "gp"]
    t_gps = [x for x in callee_sig["abi_params"] if x == "gp"]
    c_xmms = [x for x in caller_sig["abi_params"] if x.startswith("xmm_")]
    t_xmms = [x for x in callee_sig["abi_params"] if x.startswith("xmm_")]
    c_others = [x for x in caller_sig["abi_params"] if x != "gp" and not x.startswith("xmm_")]
    t_others = [x for x in callee_sig["abi_params"] if x != "gp" and not x.startswith("xmm_")]
    if c_others != t_others:
        return False, f"CRITICAL non-register param ABI mismatch: caller={caller_sig['abi_params']} vs callee={callee_sig['abi_params']}"
    if c_xmms[: len(t_xmms)] != t_xmms:
        return False, f"CRITICAL XMM param width mismatch: caller={c_xmms} vs callee={t_xmms}"
    if len(c_gps) > len(t_gps) or len(c_xmms) > len(t_xmms):
        return True, "benign_extra_reg_args"
    return True, ret_note


def _classify_global_segment(
    elf: elf_image.ElfImage,
    addr: int,
    size: int = 64,
) -> tuple[str, bytes | None, int]:
    """Classify a retail virtual address into ELF segment kind, read up to `size` initial bytes,
    and return `(segment, initial_bytes, segment_bytes_remaining)`."""
    for lo, hi in elf.relro:
        if lo <= addr < hi:
            rem = max(0, hi - addr)
            raw = elf.read(addr, min(size, rem))
            return "relro", raw, rem
    for vstart, fend, mend, foff, flags in elf.segments:
        if vstart <= addr < mend:
            rem = max(0, mend - addr)
            if addr >= fend:
                return "bss", None, rem
            avail = min(size, fend - addr)
            raw = elf.data[foff + (addr - vstart) : foff + (addr - vstart) + avail]
            if flags & elf_image.PF_W:
                return "data", raw, rem
            if flags & elf_image.PF_X:
                return "text", raw, rem
            return "rodata", raw, rem
    return "unknown", None, 0


_GLOBAL_OFF_RE = re.compile(
    r"\b(D_[0-9A-Fa-f]{4,16})\b[^\n;]{0,72}?"
    r"(?:(?:wrapping_)?(?:byte_)?(?:add|offset)\s*\(\s*(0x[0-9A-Fa-f]+|\d+)|\[\s*(0x[0-9A-Fa-f]+|\d+)\s*\])"
)


def _estimate_global_sizes(
    elf: elf_image.ElfImage,
    verified_sources: dict[str, str],
    all_statics: dict[str, set[str]],
    all_static_names: list[str],
    *,
    min_size: int = 64,
    max_size: int = 65536,
) -> dict[str, int]:
    """Estimate non-truncated byte sizes for retail `D_XXXXXXXX` globals from caller offsets,
    adjacent symbol spacing, and ELF segment bounds."""
    observed_max: dict[str, int] = {}
    for sym in all_static_names:
        if not _HEX_GLOBAL_RE.match(sym):
            continue
        users = all_statics.get(sym, ())
        best = 0
        for fn in users:
            src = verified_sources.get(fn)
            if not src or sym not in src:
                continue
            for m in _GLOBAL_OFF_RE.finditer(src):
                if m.group(1) != sym:
                    continue
                val_s = m.group(2) or m.group(3)
                if not val_s:
                    continue
                try:
                    off = int(val_s, 0)
                except ValueError:
                    continue
                if 0 < off <= max_size:
                    best = max(best, off + 16)
        if best:
            observed_max[sym] = best

    # Sort all known retail global addresses so non-overlapping tables can use exact spacing too
    addr_syms: list[tuple[int, str]] = []
    for sym in all_static_names:
        m = _HEX_GLOBAL_RE.match(sym)
        if m:
            addr_syms.append((int(m.group(1), 16), sym))
    addr_syms.sort()

    sizes: dict[str, int] = {}
    for i, (addr, sym) in enumerate(addr_syms):
        _seg, _raw, seg_rem = _classify_global_segment(elf, addr, 1)
        need = max(min_size, observed_max.get(sym, min_size))
        # Round up to 16-byte alignment
        need = (need + 15) & ~15
        if i + 1 < len(addr_syms):
            gap = addr_syms[i + 1][0] - addr
            if gap > 0 and sym not in observed_max:
                # For symbols with no large explicit offset, keep at least min_size (64) unless tiny gap
                need = min(need, max(min_size, min(gap, 256)))
            elif gap > min_size and need > gap:
                # Still honor observed caller offset up to max_size (arrays/structs spanning symbols)
                need = min(need, max_size)
        if seg_rem > 0:
            need = min(need, max(min_size, seg_rem))
        sizes[sym] = max(min_size, min(need, max_size))
    return sizes


def _scan_relocations(
    elf: elf_image.ElfImage,
    verified_by_addr: dict[int, str],
    elf_path: Path | None = None,
) -> list[dict]:
    """Scan retail .rodata / PT_SCE_RELRO / .data segments for 8-byte function pointers to verified Rust routines."""
    if not verified_by_addr:
        return []
    rs_bin = _export_rs_bin()
    if rs_bin is not None and elf_path is not None and Path(elf_path).is_file():
        tmp_path = None
        try:
            with tempfile.NamedTemporaryFile("w", suffix=".tsv", delete=False) as tf:
                tmp_path = Path(tf.name)
                for addr, sym in verified_by_addr.items():
                    tf.write(f"{addr}\t{sym}\n")
            proc = subprocess.run(
                [str(rs_bin), "--scan-relocs", str(elf_path), str(tmp_path)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if proc.returncode == 0 and proc.stdout:
                return json.loads(proc.stdout)
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
        finally:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)
    min_fn = min(verified_by_addr)
    max_fn = max(verified_by_addr)
    relro_ranges = list(elf.relro)
    seen_slots: set[int] = set()
    relocs: list[dict] = []

    for vstart, fend, _mend, foff, flags in elf.segments:
        # Skip executable code segment; scan non-executable data / rodata / RELRO segments
        if flags & elf_image.PF_X:
            continue
        size = fend - vstart
        if size < 8:
            continue
        blob = elf.data[foff : foff + size]
        # Align start to 8 bytes
        rem = vstart & 7
        off = (8 - rem) & 7
        end = len(blob) - 7
        while off < end:
            val = struct.unpack_from("<Q", blob, off)[0]
            if min_fn <= val <= max_fn:
                fn_name = verified_by_addr.get(val)
                if fn_name is not None:
                    slot_vaddr = vstart + off
                    if slot_vaddr not in seen_slots:
                        seen_slots.add(slot_vaddr)
                        if any(lo <= slot_vaddr < hi for lo, hi in relro_ranges):
                            seg = "relro"
                        elif flags & elf_image.PF_W:
                            seg = "data"
                        else:
                            seg = "rodata"
                        relocs.append(
                            dict(
                                slot_vaddr=slot_vaddr,
                                slot_hex=f"0x{slot_vaddr:x}",
                                target_vaddr=val,
                                target_hex=f"0x{val:x}",
                                symbol=fn_name,
                                segment=seg,
                            )
                        )
            off += 8
    relocs.sort(key=lambda r: r["slot_vaddr"])
    return relocs


def _scan_data_relocations(elf: elf_image.ElfImage) -> list[dict]:
    """Scan retail non-executable segments (.rodata / PT_SCE_RELRO / .data) for 8-byte
    data-to-data pointers (RTTI, string tables, static descriptor chains) needed when
    rebasing the retail data image on standalone platforms (e.g. Windows x86-64)."""
    data_ranges = [(vstart, mend) for vstart, _fend, mend, _foff, flags in elf.segments if not (flags & elf_image.PF_X)]
    if not data_ranges:
        return []
    min_d = min(lo for lo, _ in data_ranges)
    max_d = max(hi for _, hi in data_ranges)
    relro_ranges = list(elf.relro)
    seen_slots: set[int] = set()
    drelocs: list[dict] = []
    for vstart, fend, _mend, foff, flags in elf.segments:
        if flags & elf_image.PF_X:
            continue
        size = fend - vstart
        if size < 8:
            continue
        blob = elf.data[foff : foff + size]
        rem = vstart & 7
        off = (8 - rem) & 7
        end = len(blob) - 7
        while off < end:
            val = struct.unpack_from("<Q", blob, off)[0]
            if min_d <= val < max_d and any(lo <= val < hi for lo, hi in data_ranges):
                slot_vaddr = vstart + off
                if slot_vaddr not in seen_slots:
                    seen_slots.add(slot_vaddr)
                    if any(lo <= slot_vaddr < hi for lo, hi in relro_ranges):
                        seg = "relro"
                    elif flags & elf_image.PF_W:
                        seg = "data"
                    else:
                        seg = "rodata"
                    drelocs.append(
                        dict(
                            slot_vaddr=slot_vaddr,
                            target_vaddr=val,
                            segment=seg,
                        )
                    )
            off += 8
    drelocs.sort(key=lambda r: r["slot_vaddr"])
    return drelocs


def _split_top_level_commas(s: str) -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    for ch in s:
        if ch in "([{<":
            depth += 1
        elif ch in ")]}>":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            item = "".join(cur).strip()
            if item:
                parts.append(item)
            cur = []
            continue
        cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def _widen_narrow_return_export(cleaned: str, fn_name: str) -> str:
    """Wrap exported `-> u8`/`bool`/`u16`/`i8`/`i16` functions so `rax` upper bits are
    always cleanly zero- or sign-extended (prevents SysV dirty-upper-bits bugs when a wide
    `-> u64`/`-> u32` caller tests `!= 0` on a narrow-return callee like `func_005BF780`)."""
    if "naked)" in cleaned or "__decomp_wide_export" in cleaned:
        return cleaned
    # Match attributes block immediately preceding `pub unsafe extern "C" fn <ident>(<params>) -> <narrow> {`
    pat = re.compile(
        r"(?m)((?:^[ \t]*#\[[^\n]+\][ \t]*\n)+)"
        r"([ \t]*pub\s+unsafe\s+extern\s+\"C\"\s+fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*"
        r"\(([^)]*)\)\s*->\s*(u8|bool|u16|i8|i16)\s*\{)"
    )
    target_m = None
    for m in pat.finditer(cleaned):
        attrs, _sig, ident, _params, _ret = m.groups()
        if (f'export_name = "{fn_name}"' in attrs or f"export_name=\"{fn_name}\"" in attrs) or (
            ident == fn_name and "no_mangle" in attrs
        ):
            target_m = m
            break
    if target_m is None:
        return cleaned
    attrs, sig, ident, params_raw, ret_ty = target_m.groups()
    params = _split_top_level_commas(params_raw)
    wrap_params: list[str] = []
    call_args: list[str] = []
    for idx, p in enumerate(params):
        if ":" not in p or p.strip() == "...":
            return cleaned
        lhs, rhs = p.split(":", 1)
        lhs_clean = re.sub(r"^\s*mut\s+", "", lhs).strip()
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", lhs_clean):
            return cleaned
        ty = rhs.strip()
        wrap_params.append(f"__p{idx}: {ty}")
        call_args.append(f"__p{idx}")

    # Strip #[no_mangle] and #[export_name = "..."] from the inner function only
    inner_attrs = re.sub(r'(?m)^[ \t]*#\[(?:no_mangle|export_name\s*=\s*"[^"]+")\]\s*\n', "", attrs)
    if ret_ty in ("u8", "bool"):
        wide_ret, expr = "u64", f"({ident}({', '.join(call_args)}) as u8) as u64"
    elif ret_ty == "u16":
        wide_ret, expr = "u64", f"({ident}({', '.join(call_args)}) as u16) as u64"
    elif ret_ty == "i8":
        wide_ret, expr = "i64", f"({ident}({', '.join(call_args)}) as i8) as i64"
    else:
        wide_ret, expr = "i64", f"({ident}({', '.join(call_args)}) as i16) as i64"

    wrapper = (
        f'\n#[export_name = "{fn_name}"]\n'
        f'pub unsafe extern "C" fn __decomp_wide_export({", ".join(wrap_params)}) -> {wide_ret} {{\n'
        f"    {expr}\n"
        f"}}\n"
    )
    updated = cleaned[: target_m.start()] + inner_attrs + sig + cleaned[target_m.end() :] + wrapper
    return updated


def _rewrite_tls_derefs(cleaned: str, tls_ptr_fn: str, tls_val_fn: str) -> str:
    """Replace `DECOMP_THREAD_BASE` references (including `#[link_name = "DECOMP_THREAD_BASE"]`
    aliases and bare by-value reads like `DECOMP_THREAD_BASE.wrapping_add(...)`) with
    `tls_ptr_fn()` / `tls_val_fn::<T>()` so every compiled Rust function performs exactly ONE
    `fs:[0]` TCB load (eliminating both zero-global reads and double-deref `mov rax, [rax]`)."""
    m_ln = re.search(
        r'#\[\s*link_name\s*=\s*"DECOMP_THREAD_BASE"\s*\]\s*static\s+(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([^;=]+);',
        cleaned,
    )
    if m_ln:
        sym_ident = m_ln.group(1).strip()
        dt_ty = m_ln.group(2).strip()
    else:
        m_dt = re.search(r"\bstatic\s+(?:mut\s+)?DECOMP_THREAD_BASE\s*:\s*([^;=]+);", cleaned)
        sym_ident = "DECOMP_THREAD_BASE"
        dt_ty = m_dt.group(1).strip() if m_dt else "u8"
    sym_re = re.escape(sym_ident)
    TOK = "__DTBP_ADDR__"
    s = cleaned
    s = re.sub(r"\b(?:(?:core|std)::)?(?:ptr::)?addr_of!\(\s*" + sym_re + r"\s*\)", TOK, s)
    s = re.sub(r"\b(?:(?:core|std)::)?(?:ptr::)?addr_of_mut!\(\s*" + sym_re + r"\s*\)", TOK, s)
    s = re.sub(r"&raw\s+(?:const|mut)\s+" + sym_re + r"\b", TOK, s)
    s = re.sub(r"&(?:mut\s+)?" + sym_re + r"\b", TOK, s)

    def _val_for_chain(chain: str, explicit_ty: str | None = None, default_ty: str | None = None) -> str:
        ty = (explicit_ty or "").strip()
        if not ty:
            # Extract the LAST explicit `.cast::<T>()` or `as *(const|mut) T` from the pointer chain
            casts = list(re.finditer(r"\.cast::<\s*([^>]+?)\s*>\(\)", chain))
            as_ptrs = list(re.finditer(r"\bas\s+\*(?:const|mut)\s+((?:\*(?:const|mut)\s+)?[A-Za-z_][A-Za-z0-9_:]*)", chain))
            best = None
            if casts:
                best = (casts[-1].end(), casts[-1].group(1).strip())
            if as_ptrs:
                cand = (as_ptrs[-1].end(), as_ptrs[-1].group(1).strip())
                if best is None or cand[0] > best[0]:
                    best = cand
            if best is not None:
                ty = best[1]
        if not ty and default_ty:
            ty = default_ty
        if ty:
            return f"{tls_val_fn}::<{ty}>()"
        return f"{tls_val_fn}()"

    def _balanced_val(raw_inner: str, explicit_ty: str | None = None, default_ty: str | None = None) -> str:
        # Preserve any unmatched outer '(' or ')' that belonged to an enclosing expression
        lead_open = 0
        while lead_open < len(raw_inner) and raw_inner[lead_open] == "(":
            lead_open += 1
        trail_close = 0
        while trail_close < len(raw_inner) - lead_open and raw_inner[len(raw_inner) - 1 - trail_close] == ")":
            trail_close += 1
        inner_core = raw_inner[lead_open : len(raw_inner) - trail_close if trail_close else len(raw_inner)]
        # Count internal balance of inner_core
        bal = inner_core.count("(") - inner_core.count(")")
        # Total parens inside raw_inner: lead_open + bal - trail_close
        # Any excess '(' stays before replacement; any excess ')' stays after replacement
        net = lead_open + bal - trail_close
        prefix = "(" * max(0, net)
        suffix = ")" * max(0, -net)
        return prefix + _val_for_chain(raw_inner, explicit_ty, default_ty) + suffix

    # 1. Single-expression offset-0 dereferences of TOK -> `tls_val_fn::<T>()`
    # 1a. `read_unaligned::<T>(TOK.cast())` / `read_unaligned(TOK.cast::<T>())` / `read_unaligned(TOK as *const T)`
    s = re.sub(
        r"(?<!\.)\b(?:(?:core|std)::)?(?:ptr::)?read(?:_unaligned|_volatile)?(?:::<([^>]+)>)?\(\s*(\(*\s*" + TOK
        + r"(?:\s*\.cast(?:::<[^>]+>)?\(\)|\s*\.cast_mut\(\)|\s+as\s+\*(?:const|mut)\s+(?:\*(?:const|mut)\s+)?[A-Za-z_][A-Za-z0-9_:]*|\s*\))*)\s*\)",
        lambda m: _balanced_val(m.group(2), m.group(1), default_ty=(None if ".cast()" in m.group(2) else dt_ty)),
        s,
    )
    # 1b. `TOK.cast::<T>().read_unaligned()` / `TOK.cast().read_unaligned()` / `(TOK as *const T).read_unaligned()`
    s = re.sub(
        r"(\(*[ \t]*" + TOK
        + r"(?:\s*\.cast(?:::<[^>]+>)?\(\)|\s*\.cast_mut\(\)|\s+as\s+(?:\*(?:const|mut)\s+(?:\*(?:const|mut)\s+)?[A-Za-z_][A-Za-z0-9_:]*|usize|u64))*\s*\)*)"
        + r"\s*\.read(?:_unaligned|_volatile)?\(\)",
        lambda m: _balanced_val(m.group(1), default_ty=(None if ".cast()" in m.group(1) else dt_ty)),
        s,
    )
    # 1c. `*(TOK as *const T)` / `*(TOK.cast::<T>())`
    s = re.sub(
        r"\*\s*\(\s*(\(*[ \t]*" + TOK
        + r"(?:\s*\.cast(?:::<[^>]+>)?\(\)|\s+as\s+(?:\*(?:const|mut)\s+(?:\*(?:const|mut)\s+)?[A-Za-z_][A-Za-z0-9_:]*|usize|u64))*\s*\)*)\s*\)",
        lambda m: _balanced_val(m.group(1)),
        s,
    )
    # 1d. Helper calls at explicit offset 0: `read/load/load_ptr/field(TOK..., 0)`
    s = re.sub(
        r"(?<!\.)\b(read|load|load_ptr|field)(?:::<([^>]+)>)?\(\s*(" + TOK
        + r"(?:\.cast_mut\(\)|\.cast(?:::<[^>]+>)?\(\)|\s+as\s+\*(?:const|mut)\s+[^,]+)?)\s*,\s*0(?:usize|isize|u64|i64|i32)?\s*\)",
        lambda m: _val_for_chain("", m.group(2), default_ty="*mut u8" if m.group(1) == "load_ptr" else None),
        s,
    )
    # 1e. Single-arg 64-bit reader helpers: `rd(TOK...)` / `rd64(...)` / `r64(...)` / `rd_u64(...)` / `r(TOK as *const u64)`
    def _helper_ret_val(m) -> str:
        hname, inner = m.group(1), m.group(2)
        if hname == "read_ptr":
            return f"{tls_val_fn}::<*mut u8>()"
        if hname in ("rd64", "r64", "rd_u64", "read_u64"):
            return f"{tls_val_fn}::<u64>()"
        # Look up local helper definition return type (e.g. `fn rd(p: *const u8) -> u64`)
        mh = re.search(rf"\bfn\s+{re.escape(hname)}\s*\([^)]*\)\s*->\s*([A-Za-z0-9_* ]+?)\s*\{{", s)
        if mh:
            hrt = mh.group(1).strip()
            if hrt in ("u64", "usize", "i64", "isize", "*const u8", "*mut u8"):
                return f"{tls_val_fn}::<{hrt}>()"
        if "as *const u8" in inner or "as *mut u8" in inner or inner.strip() == TOK:
            return f"{tls_val_fn}()"
        return _val_for_chain(inner)

    s = re.sub(
        r"(?<!\.)\b(rd|r|rd64|r64|rd_u64|read_u64|read_ptr)\(\s*(" + TOK
        + r"(?:\s*\.cast(?:::<[^>]+>)?\(\)|\s+as\s+\*(?:const|mut)\s+(?:\*(?:const|mut)\s+)?[A-Za-z_][A-Za-z0-9_:]*)*)\s*\)",
        _helper_ret_val,
        s,
    )

    # 2. Multi-line `let <var> = TOK ...;` where <var> is then dereferenced at offset 0
    for m_var in list(re.finditer(
        r"\blet\s+(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)(?:\s*:\s*[^=]+)?\s*=\s*" + TOK
        + r"((?:\s*\.cast(?:::<[^>]+>)?\(\)|\s+as\s+(?:\*(?:const|mut)\s+(?:\*(?:const|mut)\s+)?[A-Za-z_][A-Za-z0-9_:]*|usize|u64))*)\s*;",
        s,
    )):
        var = m_var.group(1)
        if var == "_":
            continue
        var_chain = m_var.group(2) or ""
        v_esc = re.escape(var)
        s = re.sub(
            r"\b(?:(?:core|std)::)?(?:ptr::)?read(?:_unaligned|_volatile)?\(\s*(\(*\s*" + v_esc
            + r"(?:\s*\.cast(?:::<[^>]+>)?\(\)|\s+as\s+\*(?:const|mut)\s+(?:\*(?:const|mut)\s+)?[A-Za-z_][A-Za-z0-9_:]*)*\s*\)*)\s*\)",
            lambda m, vc=var_chain: _val_for_chain(vc + " " + m.group(1)),
            s,
        )
        s = re.sub(
            r"(\(*\s*" + v_esc
            + r"(?:\s*\.cast(?:::<[^>]+>)?\(\)|\s+as\s+(?:\*(?:const|mut)\s+(?:\*(?:const|mut)\s+)?[A-Za-z_][A-Za-z0-9_:]*|usize|u64))*\s*\)*)"
            + r"\s*\.read(?:_unaligned|_volatile)?\(\)",
            lambda m, vc=var_chain: _val_for_chain(vc + " " + m.group(1)),
            s,
        )
        s = re.sub(
            r"\*\s*\(\s*(\(*\s*" + v_esc
            + r"(?:\s*\.cast(?:::<[^>]+>)?\(\)|\s+as\s+(?:\*(?:const|mut)\s+(?:\*(?:const|mut)\s+)?[A-Za-z_][A-Za-z0-9_:]*|usize|u64))*\s*\)*)\s*\)",
            lambda m, vc=var_chain: _val_for_chain(vc + " " + m.group(1)),
            s,
        )

    # 3. Disambiguate any untyped `tls_val_fn() as ...` casts (always usize before cast)
    s = s.replace(f"{tls_val_fn}() as ", f"{tls_val_fn}::<usize>() as ")
    # 4. Any remaining bare TOK (Pattern B direct-offset uses like `TOK.wrapping_offset(off)`):
    s = s.replace(TOK, f"({tls_ptr_fn}() as *const {dt_ty})")
    # 5. Any remaining bare by-value reads of `sym_ident` outside `static` decl / comments / strings
    #    (e.g. `static DECOMP_THREAD_BASE: usize; ... DECOMP_THREAD_BASE.wrapping_add(...)`):
    out_lines: list[str] = []
    ident_pat = re.compile(r"\b" + sym_re + r"\b")
    val_expr = f"{tls_val_fn}::<{dt_ty}>()"
    for ln in s.splitlines():
        ls = ln.strip()
        if ls.startswith("//") or re.search(r"\bstatic\s+(?:mut\s+)?" + sym_re + r"\s*:", ln):
            out_lines.append(ln)
            continue
        code_p, comm_p = ln, ""
        cm = ln.find("//")
        if cm != -1 and ln[:cm].count('"') % 2 == 0:
            code_p, comm_p = ln[:cm], ln[cm:]
        if ident_pat.search(code_p):
            def _repl_bare(m: re.Match[str], cp: str = code_p) -> str:
                if cp[: m.start()].count('"') % 2 == 1:
                    return m.group(0)
                return val_expr
            code_p = ident_pat.sub(_repl_bare, code_p)
        out_lines.append(code_p + comm_p)
    return "\n".join(out_lines)


_PIE_HEX_LIT_RE = re.compile(r"\b0x([0-9a-fA-F_]{5,16})(u64|usize|u32|i64|isize|i32)?\b")
_PIE_RIP_DISP_RE = re.compile(r"\[rip\s*([+-])\s*0x([0-9a-fA-F]+)\]")
_PIE_ANCHOR_HELPER_RE = re.compile(
    r"addr_of(?:_mut)?!\(\s*D_[0-9A-Fa-f]+\s*\)\s*(?:\.wrapping_(?:sub|offset)\s*\(|-\s*0x)"
)
_PIE_CONST_LINE_RE = re.compile(
    r"^(\s*)(?:pub\s+)?const\s+([A-Z_][A-Z0-9_]*)\s*:\s*([^=]+?)\s*=\s*(.+?);\s*(//.*)?$"
)
_CAPSTONE_MD = None


def _rewrite_pie_rva_literals(
    cleaned: str,
    fn_name: str,
    retail_bytes: bytes,
    vaddr: int,
    size: int,
    rva_fn: str,
) -> str:
    """Lower hardcoded retail RVA integer literals (e.g. `let v = 0x00cd99c0u64;`,
    `0x1d0da60usize as *mut u8`, `const VTABLE: u64 = 0x00d6_8648;`, or
    `transmute(0x63cec0usize)`) into PIE-relocated `retail_rva(...)` calls.

    Zero-false-positive cross-check: only rewrites literals that match an actual
    RIP-relative instruction target `[rip +- disp]` (within `+0..=0x200` for C++
    vtable address points) or direct `call`/`jmp` target (inside `transmute(...)`)
    of the retail function in `eboot.elf`, while skipping jump-table offset math,
    RVA subtractions, comments, and inline-asm strings.
    """
    global _CAPSTONE_MD
    if not _PIE_HEX_LIT_RE.search(cleaned):
        return cleaned
    if _PIE_ANCHOR_HELPER_RE.search(cleaned):
        return cleaned
    if size <= 0 or 0x4000 + vaddr + size > len(retail_bytes):
        return cleaned
    if _CAPSTONE_MD is None:
        from capstone import Cs, CS_ARCH_X86, CS_MODE_64
        _CAPSTONE_MD = Cs(CS_ARCH_X86, CS_MODE_64)

    rip_targets: list[int] = []
    call_targets: set[int] = set()
    for ins in _CAPSTONE_MD.disasm(retail_bytes[0x4000 + vaddr : 0x4000 + vaddr + size], vaddr):
        if "rip" in ins.op_str:
            rm = _PIE_RIP_DISP_RE.search(ins.op_str)
            if rm:
                sign = 1 if rm.group(1) == "+" else -1
                tgt = ins.address + ins.size + sign * int(rm.group(2), 16)
                if 0x10000 <= tgt <= 0x07FFFFFF:
                    rip_targets.append(tgt)
        elif ins.mnemonic in ("call", "jmp") and ins.op_str.startswith("0x"):
            try:
                tgt = int(ins.op_str, 16)
                if 0x10000 <= tgt <= 0x07FFFFFF:
                    call_targets.add(tgt)
            except ValueError:
                pass
    if not rip_targets and not call_targets:
        return cleaned

    def _matches_rip(val: int) -> bool:
        for rt in rip_targets:
            diff = val - rt
            if 0 <= diff <= 0x200:
                return True
        return False

    def _is_jtbl_or_safe_line(code_part: str) -> bool:
        if any(
            k in code_part
            for k in (
                " - 0x",
                "wrapping_sub(",
                "match ",
                "matches!",
                "jump_target(",
                "switch_target(",
                "table_target(",
                "table_destination(",
                "dispatch(",
                " => ",
                " == 0x",
                " != 0x",
                ".quad ",
            )
        ):
            return True
        if re.search(r"addr_of(?:_mut)?!\(\s*D_[0-9A-Fa-f]+\s*\)", code_part):
            return True
        if ("wrapping_add(" in code_part or " + " in code_part) and any(
            w in code_part for w in ("offset", "off", "disp", "rel", "entry", "read_unaligned")
        ):
            if "as *" not in code_part and "write_" not in code_part:
                return True
        return False

    def _rewrite_expr_lits(code: str, *, allow_call: bool, default_ty: str | None = None) -> tuple[str, bool]:
        changed = False

        def _repl(m: re.Match[str]) -> str:
            nonlocal changed
            raw = m.group(1).replace("_", "")
            if len(raw) > 8:
                return m.group(0)
            val = int(raw, 16)
            if not (0x10000 <= val <= 0x07FFFFFF):
                return m.group(0)
            suf = m.group(2) or ""
            if suf in ("i32", "u32", "i64"):
                return m.group(0)
            hit = _matches_rip(val) or (allow_call and val in call_targets)
            if not hit:
                return m.group(0)
            # Do not rewrite inside a string literal (odd count of unescaped quotes before match)
            prefix = code[: m.start()]
            if prefix.count('"') % 2 == 1:
                return m.group(0)
            after = code[m.end() :]
            lit = m.group(0)
            changed = True
            if suf:
                return f"{rva_fn}({lit})"
            if re.match(r"\s+as\s+(?:\*|_|u64|usize|i64|isize)", after) or re.match(
                r"\s*\.\s*(?:wrapping_|add\b|sub\b|cast\b)", after
            ):
                ty = default_ty if default_ty in ("u64", "usize", "isize") else "usize"
                return f"{rva_fn}({lit}{ty})"
            if default_ty in ("u64", "usize", "isize"):
                return f"{rva_fn}({lit}{default_ty})"
            return f"{rva_fn}({lit})"

        out = _PIE_HEX_LIT_RE.sub(_repl, code)
        return out, changed

    lines = cleaned.splitlines()
    out_lines: list[str] = []
    promoted_consts: list[str] = []
    in_block_comment = False
    in_raw_asm = False

    for line in lines:
        stripped = line.strip()
        if "/*" in stripped and "*/" not in stripped:
            in_block_comment = True
        if in_block_comment:
            out_lines.append(line)
            if "*/" in stripped:
                in_block_comment = False
            continue
        if 'r#"' in stripped or 'r##"' in stripped:
            in_raw_asm = True
        if in_raw_asm:
            out_lines.append(line)
            if '"#' in stripped or '"##' in stripped:
                in_raw_asm = False
            continue
        if stripped.startswith("//"):
            out_lines.append(line)
            continue

        # Split trailing `//` comment (outside strings)
        code_part, comment_part = line, ""
        cm = line.find("//")
        if cm != -1 and line[:cm].count('"') % 2 == 0:
            code_part, comment_part = line[:cm], line[cm:]

        # Rule A: `const NAME: TY = EXPR;` -> `#[inline(always)] fn __pie_NAME() -> TY { EXPR }`
        cm_const = _PIE_CONST_LINE_RE.match(code_part)
        if cm_const:
            indent, cname, cty, crhs = cm_const.group(1), cm_const.group(2), cm_const.group(3).strip(), cm_const.group(4).strip()
            is_jtbl_cname = bool(re.search(r"(?:^|_)(?:JUMP|DISPATCH|SWITCH|SECTOR|STATE|HANDLER)?_?TABLE(?:_|$)", cname))
            if cty not in ("i32", "u32", "i64") and not is_jtbl_cname and not _is_jtbl_or_safe_line(crhs):
                def_ty = cty if cty in ("u64", "usize", "isize") else "usize"
                new_rhs, chg = _rewrite_expr_lits(crhs, allow_call=False, default_ty=def_ty)
                if chg:
                    promoted_consts.append(cname)
                    out_lines.append(
                        f"{indent}#[inline(always)] fn __pie_{cname}() -> {cty} {{ {new_rhs} }}{comment_part}"
                    )
                    continue
            out_lines.append(line)
            continue

        # Replace any previously promoted const references on this line
        if promoted_consts:
            for cname in promoted_consts:
                code_part = re.sub(r"\b" + re.escape(cname) + r"\b", f"__pie_{cname}()", code_part)

        # Rule B: runtime expressions (skip static decls & jump-table lines)
        if not re.match(r"^\s*(?:pub\s+)?static\b", code_part) and not _is_jtbl_or_safe_line(code_part):
            allow_call = "transmute" in code_part
            new_code, _chg = _rewrite_expr_lits(code_part, allow_call=allow_call)
            out_lines.append(new_code + comment_part)
        else:
            out_lines.append(code_part + comment_part)

    return "\n".join(out_lines)


def _sanitize_module_source(
    source: str,
    fn_name: str | None = None,
    *,
    tls_ptr_fn: str | None = None,
    retail_bytes: bytes | None = None,
    vaddr: int | None = None,
    size: int | None = None,
    rva_fn: str | None = None,
) -> str:
    """Make an individual verified candidate.rs safe to embed inside a private submodule."""
    cleaned = _FORBIDDEN_INNER_ATTR_RE.sub("", source)
    if tls_ptr_fn and "DECOMP_THREAD_BASE" in cleaned:
        tls_val_fn = tls_ptr_fn.rsplit("::", 1)[0] + "::decomp_thread_base_val"
        cleaned = _rewrite_tls_derefs(cleaned, tls_ptr_fn, tls_val_fn)
    if rva_fn and fn_name and retail_bytes is not None and vaddr is not None and size is not None:
        cleaned = _rewrite_pie_rva_literals(cleaned, fn_name, retail_bytes, vaddr, size, rva_fn)
    # rustc >= 1.90 rejects x86 inline-asm numeric labels made only of 0/1 (LLVM #99547).
    if "asm!" in cleaned and re.search(r"^\s*[01]+:\s*$", cleaned, re.MULTILINE):
        binary_labels = sorted(set(re.findall(r"^\s*([01]+):\s*$", cleaned, re.MULTILINE)), key=len, reverse=True)
        for lbl in binary_labels:
            repl = "2" + lbl
            cleaned = re.sub(r"(?m)^(\s*)" + re.escape(lbl) + r":(\s*)$", r"\g<1>" + repl + r":\g<2>", cleaned)
            cleaned = re.sub(r"\b" + re.escape(lbl) + r"([fb])\b", repl + r"\1", cleaned)
    if "asm!" in cleaned and fn_name:
        # Namespace local .L* assembly labels per function so inline-asm blocks across
        # multiple verified functions in the same codegen unit never collide (e.g. .Lreturn:).
        local_labels = sorted(set(re.findall(r"(\.L[A-Za-z0-9_]+)\s*:", cleaned)), key=len, reverse=True)
        if local_labels:
            for lbl in local_labels:
                if lbl.startswith(f".L_{fn_name}_"):
                    continue
                repl = f".L_{fn_name}_{lbl[2:]}"
                cleaned = re.sub(re.escape(lbl) + r"(?![A-Za-z0-9_])", repl, cleaned)
            # Prevent LLVM from duplicating named asm labels by inlining this function into a caller
            # (skip #[naked] / #[unsafe(naked)] functions, which are never inlined and reject #[inline(never)]).
            if "#[inline(never)]" not in cleaned and "naked)" not in cleaned:
                cleaned = re.sub(
                    r"(?m)^(\s*#\[no_mangle\]\s*)$",
                    r"\1\n#[inline(never)]",
                    cleaned,
                    count=1,
                )
    if fn_name:
        cleaned = _widen_narrow_return_export(cleaned, fn_name)
    return cleaned.strip() + "\n"


def _format_byte_array(raw: bytes | None, size: int = 64) -> str:
    buf = bytearray(size)
    if raw:
        n = min(len(raw), size)
        buf[:n] = raw[:n]
    if not any(buf):
        return f"[0u8; {size}]"
    elems = ", ".join(f"0x{b:02x}" for b in buf)
    return f"[{elems}]"


def export_crate(project, dest_dir: Path, *, shards: int = 64, crate_name: str = "infamous_second_son_rebuilt") -> dict:
    """Export all verified Rust functions into a single compilable Rust crate with ABI & relocation reports."""
    dest = Path(dest_dir)
    src_dir = dest / "src"
    src_dir.mkdir(parents=True, exist_ok=True)

    elf = elf_image.ElfImage.cached(project.data)
    nid_imports = gen9_synth.resolve_all_ps4_imports(project.data)

    # 1. Harvest latest verified candidate.rs for every verified function
    st = project.status()
    verified_names = sorted(fn for fn, row in st.items() if row["status"] == "verified")
    verified_sources: dict[str, str] = {}
    verified_by_addr: dict[int, str] = {}
    parsed: dict[str, dict] = {}

    fast_cand_paths: dict[str, str] = {}
    rs_bin = _export_rs_bin()
    if rs_bin is not None and verified_names:
        tmp_path = None
        try:
            with tempfile.NamedTemporaryFile("w", suffix=".tsv", delete=False) as tf:
                tmp_path = Path(tf.name)
                for fn in verified_names:
                    vruns = st[fn].get("verified_runs") or []
                    if vruns:
                        tf.write(f"{fn}\t{','.join(vruns)}\n")
            proc = subprocess.run(
                [str(rs_bin), "--harvest-runs", str(project.root), str(tmp_path)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if proc.returncode == 0 and proc.stdout:
                fast_cand_paths = json.loads(proc.stdout)
        except (OSError, ValueError, subprocess.SubprocessError):
            fast_cand_paths = {}
        finally:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)

    for fn in verified_names:
        source = None
        cpath = fast_cand_paths.get(fn)
        if cpath:
            try:
                source = Path(cpath).read_text()
            except OSError:
                source = None
        if source is None:
            info = verifier._verified_source(project, fn)
            if not info:
                continue
            source = info[1]
        verified_sources[fn] = source
        parsed[fn] = parse_candidate_signatures(fn, source)
        m_hex = _HEX_FUNC_RE.match(fn)
        if m_hex:
            verified_by_addr[int(m_hex.group(1), 16)] = fn
        else:
            sym_info = elf._by_name.get(fn)
            if sym_info:
                verified_by_addr[sym_info[0]] = fn

    verified_set = set(verified_sources)
    asm_defined_symbols: set[str] = set()
    for src in verified_sources.values():
        for m in re.finditer(r"\.(?:globa?l|hidden|type)\s+([A-Za-z_][A-Za-z0-9_]*)", src):
            asm_defined_symbols.add(m.group(1))
        for m in re.finditer(r'export_name\s*=\s*"([A-Za-z_][A-Za-z0-9_]*)"', src):
            asm_defined_symbols.add(m.group(1))
    already_defined = verified_set | asm_defined_symbols

    # 2. Cross-function ABI consistency checker & symbol collection
    abi_compatible = 0
    abi_transmuted = 0
    abi_ignored_ret = 0
    abi_benign_decl = 0
    abi_benign_extra_args = 0
    abi_mismatches = []
    unresolved_fns: dict[str, set[str]] = {}
    all_statics: dict[str, set[str]] = {}
    extern_fn_names_all: set[str] = set()

    for caller, info in sorted(parsed.items()):
        clean_caller = _strip_comments(verified_sources[caller])
        caller_body = re.sub(r'extern\s+"C"\s*\{[^}]*\}', "", clean_caller, flags=re.DOTALL)
        for sname in info["extern_statics"]:
            if sname in already_defined:
                continue
            if _HEX_FUNC_RE.match(sname):
                unresolved_fns.setdefault(sname, set()).add(caller)
            else:
                all_statics.setdefault(sname, set()).add(caller)
        # Also collect retail globals referenced directly via inline asm! (e.g. `lea rax, [rip + D_00989610]`)
        if "D_" in clean_caller:
            for gm in re.finditer(r"\b(D_[0-9A-Fa-f]{6,16})\b", clean_caller):
                gsym = gm.group(1)
                if gsym not in already_defined:
                    all_statics.setdefault(gsym, set()).add(caller)
        for callee, csig in info["extern_fns"].items():
            extern_fn_names_all.add(callee)
            if callee in verified_set:
                tsig = parsed[callee].get("exported")
                if tsig is None:
                    continue
                ok, note = _check_abi_pair(csig, tsig)
                if ok:
                    if note == "transmuted":
                        abi_transmuted += 1
                    elif note == "benign_extra_reg_args":
                        abi_benign_extra_args += 1
                        abi_compatible += 1
                    elif note == "caller_ignores_return":
                        abi_ignored_ret += 1
                        abi_compatible += 1
                    else:
                        abi_compatible += 1
                else:
                    # Distinguish unused extern skeleton decls & discarded return values from active ABI bugs
                    is_called = bool(re.search(r"\b" + re.escape(callee) + r"\s*\(", caller_body))
                    is_benign_ret = False
                    if is_called and note and note.startswith("Return ABI mismatch"):
                        if tsig["abi_ret"] == "void":
                            is_benign_ret = True
                        else:
                            calls = re.findall(r"[^\n;]*" + re.escape(callee) + r"\s*\([^\n;]*;", caller_body)
                            if calls and all(
                                re.match(r"^\s*(?:unsafe\s*\{\s*)?(?:let\s+_\s*=\s*)?" + re.escape(callee) + r"\s*\(", c)
                                for c in calls
                            ):
                                is_benign_ret = True
                    if not is_called or is_benign_ret:
                        abi_benign_decl += 1
                    else:
                        abi_mismatches.append(
                            dict(
                                caller=caller,
                                callee=callee,
                                reason=note,
                                caller_params=csig["raw_params"],
                                caller_ret=csig["raw_ret"],
                                callee_params=tsig["raw_params"],
                                callee_ret=tsig["raw_ret"],
                            )
                        )
            elif callee not in STANDARD_LIBC_FUNCS and callee not in already_defined:
                unresolved_fns.setdefault(callee, set()).add(caller)

    # 2b. Also harvest any D_XXXXXXXX globals or func_XXXXXXXX symbols referenced outside standard
    #     extern "C" blocks (e.g. inline `asm!(... sym D_00989610 ...)` or `#[link_name = "D_..."]`)
    #     so retail_links.ld binds 100% of referenced retail addresses (0 undefined D_* globals!).
    for caller, src in verified_sources.items():
        if "D_" in src:
            for gm in re.finditer(r"\b(D_[0-9A-Fa-f]{6,16})\b", src):
                gsym = gm.group(1)
                if gsym not in all_statics:
                    all_statics.setdefault(gsym, set()).add(caller)
        if "sym " in src and "func_" in src:
            for fm in re.finditer(r"\bsym\s+(func_[0-9A-Fa-f]{8})\b", src):
                fsym = fm.group(1)
                if fsym not in verified_set and fsym not in already_defined and fsym not in STANDARD_LIBC_FUNCS:
                    unresolved_fns.setdefault(fsym, set()).add(caller)

    # 3. Build globals.rs & globals.json
    globals_meta = []
    globals_lines = [
        "// Auto-generated retail global data table mapped from eboot.elf segments.",
        "// Wrapped in 32-byte aligned `AlignedBytes` so SSE (`vmovaps`/`vmovdqa`) and AVX2 loads never GPF.",
        "#![allow(non_upper_case_globals, dead_code)]",
        "",
        "#[repr(C, align(32))]",
        "pub struct AlignedBytes<const N: usize>(pub [u8; N]);",
        "",
    ]
    non_hex_externals: list[str] = []
    all_static_names = sorted((set(all_statics) - {"DECOMP_THREAD_BASE"}) - already_defined)
    global_sizes = _estimate_global_sizes(elf, verified_sources, all_statics, all_static_names)
    expanded_globals = 0
    seg_counts: dict[str, int] = {"tls": 1}
    globals_meta.append(
        dict(symbol="DECOMP_THREAD_BASE", address=None, segment="tls", size=4096, users=len(all_statics.get("DECOMP_THREAD_BASE", ())))
    )
    for sname in all_static_names:
        m_hex = _HEX_GLOBAL_RE.match(sname)
        if m_hex:
            addr = int(m_hex.group(1), 16)
            gsz = global_sizes.get(sname, 64)
            if gsz > 64:
                expanded_globals += 1
            seg, raw, _rem = _classify_global_segment(elf, addr, gsz)
            seg_counts[seg] = seg_counts.get(seg, 0) + 1
            globals_meta.append(
                dict(
                    symbol=sname,
                    address=addr,
                    address_hex=f"0x{addr:x}",
                    segment=seg,
                    size=gsz,
                    align=32,
                    users=len(all_statics.get(sname, ())),
                )
            )
            init_expr = _format_byte_array(raw, gsz)
            globals_lines.append(f"// {seg} @ 0x{addr:x} ({gsz} bytes, 32B-aligned, referenced by {len(all_statics.get(sname, ()))} fn(s))")
            globals_lines.append("#[no_mangle]")
            globals_lines.append(f"pub static mut {sname}: AlignedBytes<{gsz}> = AlignedBytes({init_expr});")
        else:
            seg = "external"
            seg_counts[seg] = seg_counts.get(seg, 0) + 1
            non_hex_externals.append(sname)
            globals_meta.append(dict(symbol=sname, address=None, segment=seg, size=256, align=32, users=len(all_statics.get(sname, ()))))
            globals_lines.append("#[no_mangle]")
            globals_lines.append(f"pub static mut {sname}: AlignedBytes<256> = AlignedBytes([0u8; 256]);")

    (src_dir / "globals.rs").write_text("\n".join(globals_lines) + "\n")

    # 4. Build retail_stubs.rs & unresolved_callees.json
    unresolved_meta = []
    stub_lines = [
        "// Auto-generated stub trampolines for not-yet-converted retail callees & PS4 PRX imports.",
        "#![allow(non_snake_case, dead_code)]",
        "",
    ]
    prx_stub_count = 0
    for callee in sorted(unresolved_fns):
        if callee in all_static_names:
            continue
        addr = None
        prx_name = None
        m_hex = _HEX_FUNC_RE.match(callee)
        if m_hex:
            addr = int(m_hex.group(1), 16)
            prx_name = nid_imports.get(addr) or elf.import_name(addr)
        if prx_name:
            prx_stub_count += 1
        callers_sorted = sorted(unresolved_fns[callee])
        unresolved_meta.append(
            dict(
                symbol=callee,
                address=addr,
                address_hex=f"0x{addr:x}" if addr is not None else None,
                ps4_import=prx_name,
                caller_count=len(callers_sorted),
                sample_callers=callers_sorted[:5],
            )
        )
        note = f"PS4 PRX import: {prx_name}" if prx_name else f"unconverted retail callee ({len(callers_sorted)} caller(s))"
        stub_lines.append(f"// {note}")
        stub_lines.append("#[no_mangle]")
        stub_lines.append(f'pub unsafe extern "C" fn {callee}() -> u64 {{ 0 }}')

    (src_dir / "retail_stubs.rs").write_text("\n".join(stub_lines) + "\n")

    # 5. Build sharded function modules
    sym_addr_size: dict[str, tuple[int, int]] = {}
    proj_db = project.root / "project.sqlite"
    if proj_db.is_file():
        import sqlite3
        from contextlib import closing
        try:
            with closing(sqlite3.connect(proj_db, timeout=15)) as _db:
                for _nm, _va, _sz in _db.execute("SELECT name, address, size FROM symbols"):
                    sym_addr_size[str(_nm)] = (int(_va), int(_sz))
        except sqlite3.Error:
            pass

    num_shards = max(1, min(shards, len(verified_sources) or 1))
    shard_buckets: list[list[str]] = [[] for _ in range(num_shards)]
    for idx, fn in enumerate(sorted(verified_sources)):
        shard_buckets[idx % num_shards].append(fn)

    shard_mod_names = []
    for sidx, fns in enumerate(shard_buckets):
        if not fns:
            continue
        sname = f"shard_{sidx:02d}"
        shard_mod_names.append(sname)
        lines = [
            f"// Auto-generated shard {sidx:02d} ({len(fns)} verified Rust functions).",
            "#![allow(warnings)]",
            "",
        ]
        for fn in fns:
            mod_ident = f"m_{fn}"
            va_sz = sym_addr_size.get(fn)
            if va_sz is None:
                sym_info = elf._by_name.get(fn)
                if sym_info:
                    va_sz = (int(sym_info[0]), int(sym_info[1]))
            body = _sanitize_module_source(
                verified_sources[fn],
                fn_name=fn,
                tls_ptr_fn="crate::retail_runtime::decomp_thread_base_ptr",
                retail_bytes=project.data,
                vaddr=va_sz[0] if va_sz is not None else None,
                size=va_sz[1] if va_sz is not None else None,
                rva_fn="crate::retail_runtime::retail_rva",
            )
            # Never allow a function module to define a rogue `static [mut] D_XXXXXXXX = ...;`
            # that shadows `PROVIDE(D_XXXXXXXX = __retail_image_base + 0x...)` in retail_links.ld!
            body = re.sub(
                r"(?:#\[(?:no_mangle|export_name\s*=\s*\"[^\"]+\")\]\s*)?"
                r"(?:pub(?:\([^)]*\))?\s+)?static\s+(?:mut\s+)?(D_[0-9A-Fa-f]{6,16})\s*:(?:[^\n;=]|\[[^\]]*\])+=\s*(?:\[[^\]]*\]|[^;]+);",
                r'extern "C" { static mut \1: u8; }',
                body,
            )
            lines.append(f"pub mod {mod_ident} {{")
            for bline in body.splitlines():
                lines.append(("    " + bline) if bline else "")
            lines.append("}")
            lines.append("")
        (src_dir / f"{sname}.rs").write_text("\n".join(lines))

    # 6. Scan retail .rodata / RELRO / .data for vtable & function-pointer relocations
    relocations = _scan_relocations(elf, verified_by_addr, elf_path=project.image)
    reloc_lines = [
        "// Auto-generated retail vtable & function-pointer relocation table.",
        "#![allow(non_snake_case, dead_code)]",
        "",
        "#[repr(C)]",
        "pub struct Relocation {",
        "    pub slot_vaddr: u64,",
        "    pub target_vaddr: u64,",
        "    pub rust_fn: *const (),",
        "    pub symbol: &'static str,",
        "    pub segment: &'static str,",
        "}",
        "",
        "unsafe impl Sync for Relocation {}",
        "",
    ]
    # Declare extern "C" symbols referenced by relocations so relocations.rs needs no shard path lookup
    reloc_syms = sorted({r["symbol"] for r in relocations})
    if reloc_syms:
        reloc_lines.append('extern "C" {')
        for sym in reloc_syms:
            reloc_lines.append(f"    fn {sym}();")
        reloc_lines.append("}")
        reloc_lines.append("")
    reloc_lines.append("pub static RELOCATIONS: &[Relocation] = &[")
    for r in relocations:
        reloc_lines.append(
            f'    Relocation {{ slot_vaddr: 0x{r["slot_vaddr"]:x}, target_vaddr: 0x{r["target_vaddr"]:x}, '
            f'rust_fn: {r["symbol"]} as *const (), symbol: "{r["symbol"]}", segment: "{r["segment"]}" }},'
        )
    reloc_lines.append("];")
    (src_dir / "relocations.rs").write_text("\n".join(reloc_lines) + "\n")

    # 6a2. Scan & emit retail data-to-data relocations (for standalone Windows/host rebasing)
    data_relocations = _scan_data_relocations(elf)
    drel_lines = [
        "// Auto-generated retail data-to-data pointer relocation table (RTTI, string tables, descriptor chains).",
        "#![allow(non_snake_case, dead_code)]",
        "",
        "#[repr(C)]",
        "pub struct DataRelocation {",
        "    pub slot_vaddr: u64,",
        "    pub target_vaddr: u64,",
        "}",
        "",
        "pub static DATA_RELOCATIONS: &[DataRelocation] = &[",
    ]
    for dr in data_relocations:
        drel_lines.append(
            f"    DataRelocation {{ slot_vaddr: 0x{dr['slot_vaddr']:x}, target_vaddr: 0x{dr['target_vaddr']:x} }},"
        )
    drel_lines.append("];")
    (src_dir / "data_relocations.rs").write_text("\n".join(drel_lines) + "\n")

    # 6b. Build src/retail_runtime.rs (hybrid runtime bridge, sorted dispatch table, & bisect vtable patcher)
    sorted_verified_addrs = sorted(verified_by_addr.items())
    rt_lines = [
        "// Auto-generated hybrid runtime bridge for PS4 Orbis / drop-in retail linking.",
        "#![allow(non_snake_case, non_upper_case_globals, dead_code)]",
        "",
        "// Link-compatibility fallback for raw inline-asm references; Rust callers use per-thread `decomp_thread_base_ptr()`.",
        "#[no_mangle]",
        "pub static mut DECOMP_THREAD_BASE: [u8; 4096] = [0u8; 4096];",
        "",
        "/// True per-thread TLS base pointer (reads hardware x86-64 `%fs:0` TCB on PS4/Linux",
        "/// unless `single_thread_tls_stub` is explicitly enabled).",
        "#[inline(always)]",
        "#[allow(unreachable_code)]",
        "#[no_mangle]",
        "pub unsafe extern \"C\" fn decomp_thread_base_ptr() -> *mut u8 {",
        "    #[cfg(all(target_arch = \"x86_64\", not(feature = \"single_thread_tls_stub\")))]",
        "    {",
        "        let base: *mut u8;",
        "        core::arch::asm!(\"mov {}, fs:[0]\", out(reg) base, options(nostack, preserves_flags, readonly));",
        "        return base;",
        "    }",
        "    core::ptr::addr_of_mut!(DECOMP_THREAD_BASE) as *mut u8",
        "}",
        "",
        "/// Type-inferred wrapper returning the raw `%fs:0` TCB value directly (zero extra dereference).",
        "#[inline(always)]",
        "pub unsafe fn decomp_thread_base_val<T: Copy>() -> T {",
        "    let p = decomp_thread_base_ptr() as usize;",
        "    core::mem::transmute_copy(&p)",
        "}",
        "",
        '#[cfg(feature = "orbis_hybrid")]',
        'extern "C" {',
        "    pub static __retail_image_base: u8;",
        "}",
        "",
        "/// PIE-relocated retail RVA helper: adds runtime `__retail_image_base` to a retail RVA.",
        "pub trait RetailRvaInt: Copy {",
        "    fn add_retail_base(self) -> Self;",
        "}",
        "#[inline(always)]",
        "fn _retail_base_addr() -> usize {",
        '    #[cfg(feature = "orbis_hybrid")]',
        "    {",
        "        return unsafe { core::ptr::addr_of!(__retail_image_base) as usize };",
        "    }",
        '    #[cfg(not(feature = "orbis_hybrid"))]',
        "    {",
        "        unsafe { RETAIL_IMAGE_BASE }",
        "    }",
        "}",
        "impl RetailRvaInt for u64 {",
        "    #[inline(always)]",
        "    fn add_retail_base(self) -> Self { (_retail_base_addr() as u64).wrapping_add(self) }",
        "}",
        "impl RetailRvaInt for usize {",
        "    #[inline(always)]",
        "    fn add_retail_base(self) -> Self { _retail_base_addr().wrapping_add(self) }",
        "}",
        "impl RetailRvaInt for i64 {",
        "    #[inline(always)]",
        "    fn add_retail_base(self) -> Self { (_retail_base_addr() as i64).wrapping_add(self) }",
        "}",
        "impl RetailRvaInt for isize {",
        "    #[inline(always)]",
        "    fn add_retail_base(self) -> Self { (_retail_base_addr() as isize).wrapping_add(self) }",
        "}",
        "impl RetailRvaInt for i32 {",
        "    #[inline(always)]",
        "    fn add_retail_base(self) -> Self { self }",
        "}",
        "impl RetailRvaInt for u32 {",
        "    #[inline(always)]",
        "    fn add_retail_base(self) -> Self { self }",
        "}",
        "#[inline(always)]",
        "pub fn retail_rva<T: RetailRvaInt>(rva: T) -> T {",
        "    rva.add_retail_base()",
        "}",
        "",
        "#[no_mangle]",
        "pub static mut RETAIL_IMAGE_BASE: usize = 0;",
        "",
        "/// Orbis hybrid C/libm runtime shims for symbols emitted by LLVM/Rust that have no",
        "/// direct PLT import in retail eboot.elf (prevents NULL-pointer calls under PIE).",
        '#[cfg(feature = "orbis_hybrid")]',
        "pub mod orbis_libc_shims {",
        '    extern "C" {',
        "        fn func_002FF6E0() -> *mut u8;",
        "        fn func_002FF690(alloc: *mut u8, size: usize, align: usize) -> *mut u8;",
        "        fn func_002FF6B0(alloc: *mut u8, ptr: *mut u8, size: usize, align: usize) -> *mut u8;",
        "    }",
        "    #[no_mangle]",
        "    #[inline(never)]",
        '    pub unsafe extern "C" fn memmove(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {',
        "        let d = dst as usize;",
        "        let s = src as usize;",
        "        if d < s || d >= s.wrapping_add(n) {",
        "            let mut i = 0usize;",
        "            while i < n {",
        "                core::ptr::write_volatile(dst.add(i), core::ptr::read_volatile(src.add(i)));",
        "                i += 1;",
        "            }",
        "        } else {",
        "            let mut i = n;",
        "            while i > 0 {",
        "                i -= 1;",
        "                core::ptr::write_volatile(dst.add(i), core::ptr::read_volatile(src.add(i)));",
        "            }",
        "        }",
        "        dst",
        "    }",
        "    #[no_mangle]",
        '    pub unsafe extern "C" fn floorf(mut x: f32) -> f32 {',
        '        core::arch::asm!("roundss {0}, {0}, 0x09", inout(xmm_reg) x, options(pure, nomem, nostack, preserves_flags));',
        "        x",
        "    }",
        "    #[no_mangle]",
        '    pub unsafe extern "C" fn ceilf(mut x: f32) -> f32 {',
        '        core::arch::asm!("roundss {0}, {0}, 0x0a", inout(xmm_reg) x, options(pure, nomem, nostack, preserves_flags));',
        "        x",
        "    }",
        "    #[no_mangle]",
        '    pub unsafe extern "C" fn truncf(mut x: f32) -> f32 {',
        '        core::arch::asm!("roundss {0}, {0}, 0x0b", inout(xmm_reg) x, options(pure, nomem, nostack, preserves_flags));',
        "        x",
        "    }",
        "    #[no_mangle]",
        '    pub unsafe extern "C" fn floor(mut x: f64) -> f64 {',
        '        core::arch::asm!("roundsd {0}, {0}, 0x09", inout(xmm_reg) x, options(pure, nomem, nostack, preserves_flags));',
        "        x",
        "    }",
        "    #[no_mangle]",
        '    pub unsafe extern "C" fn ceil(mut x: f64) -> f64 {',
        '        core::arch::asm!("roundsd {0}, {0}, 0x0a", inout(xmm_reg) x, options(pure, nomem, nostack, preserves_flags));',
        "        x",
        "    }",
        "    #[no_mangle]",
        '    pub unsafe extern "C" fn trunc(mut x: f64) -> f64 {',
        '        core::arch::asm!("roundsd {0}, {0}, 0x0b", inout(xmm_reg) x, options(pure, nomem, nostack, preserves_flags));',
        "        x",
        "    }",
        "    #[no_mangle]",
        '    pub unsafe extern "C" fn malloc(size: usize) -> *mut u8 {',
        "        func_002FF690(func_002FF6E0(), size.max(1), 16)",
        "    }",
        "    #[no_mangle]",
        '    pub unsafe extern "C" fn calloc(nmemb: usize, size: usize) -> *mut u8 {',
        "        let total = nmemb.saturating_mul(size);",
        "        let p = malloc(total);",
        "        if !p.is_null() && total > 0 {",
        "            let mut i = 0usize;",
        "            while i < total { core::ptr::write_volatile(p.add(i), 0); i += 1; }",
        "        }",
        "        p",
        "    }",
        "    #[no_mangle]",
        '    pub unsafe extern "C" fn realloc(ptr: *mut u8, size: usize) -> *mut u8 {',
        "        func_002FF6B0(func_002FF6E0(), ptr, size.max(1), 16)",
        "    }",
        "    #[no_mangle]",
        '    pub unsafe extern "C" fn abort() -> ! {',
        '        core::arch::asm!("ud2", options(noreturn))',
        "    }",
        "}",
        "",
        "#[repr(C)]",
        "pub struct SymbolEntry {",
        "    pub vaddr: u64,",
        "    pub rust_fn: *const (),",
        "}",
        "",
        "unsafe impl Sync for SymbolEntry {}",
        "",
    ]
    if non_hex_externals:
        rt_lines.append('#[cfg(feature = "no_stub_globals")]')
        rt_lines.append("pub mod external_statics {")
        for sname in sorted(non_hex_externals):
            rt_lines.append("    #[no_mangle]")
            rt_lines.append(f"    pub static mut {sname}: [u8; 256] = [0u8; 256];")
        rt_lines.append("}")
        rt_lines.append("")
    if sorted_verified_addrs:
        rt_lines.append('extern "C" {')
        for _addr, sym in sorted_verified_addrs:
            rt_lines.append(f"    fn {sym}();")
        rt_lines.append("}")
        rt_lines.append("")
    rt_lines.append("pub static VERIFIED_SYMBOLS: &[SymbolEntry] = &[")
    for addr, sym in sorted_verified_addrs:
        rt_lines.append(f"    SymbolEntry {{ vaddr: 0x{addr:x}, rust_fn: {sym} as *const () }},")
    rt_lines.append("];")
    rt_lines.extend([
        "",
        "#[no_mangle]",
        "pub unsafe extern \"C\" fn decomp_resolve_symbol(vaddr: u64) -> *const () {",
        "    let mut lo = 0usize;",
        "    let mut hi = VERIFIED_SYMBOLS.len();",
        "    while lo < hi {",
        "        let mid = lo + ((hi - lo) >> 1);",
        "        let cur = VERIFIED_SYMBOLS[mid].vaddr;",
        "        if cur == vaddr {",
        "            return VERIFIED_SYMBOLS[mid].rust_fn;",
        "        }",
        "        if cur < vaddr { lo = mid + 1; } else { hi = mid; }",
        "    }",
        "    core::ptr::null()",
        "}",
        "",
        "/// Initialize hybrid runtime base address and optionally patch vtable/function-pointer slots",
        "/// whose target retail vaddr falls in [filter_lo, filter_hi] (for <=15-boot binary-search bisection).",
        "#[no_mangle]",
        "pub unsafe extern \"C\" fn decomp_init_hybrid(",
        "    image_base: usize,",
        "    patch_vtables: bool,",
        "    filter_lo: u64,",
        "    filter_hi: u64,",
        ") -> u64 {",
        "    RETAIL_IMAGE_BASE = image_base;",
        "    if !patch_vtables || image_base == 0 {",
        "        return 0;",
        "    }",
        "    let mut patched: u64 = 0;",
        "    for r in crate::relocations::RELOCATIONS {",
        "        if r.target_vaddr < filter_lo || r.target_vaddr > filter_hi {",
        "            continue;",
        "        }",
        "        let slot = (image_base as u64).wrapping_add(r.slot_vaddr) as *mut usize;",
        "        core::ptr::write_volatile(slot, r.rust_fn as usize);",
        "        patched += 1;",
        "    }",
        "    patched",
        "}",
        "",
    ])
    (src_dir / "retail_runtime.rs").write_text("\n".join(rt_lines))

    # 6c. Build PS4 Orbis Hybrid Linker Script (retail_links.ld) & verified_symbols.json
    max_retail_vaddr = max((mend for _vs, _fe, mend, _fo, _fl in elf.segments), default=0x8000000)
    payload_vaddr = ((max_retail_vaddr + 0xFFFFF) // 0x100000) * 0x100000
    if payload_vaddr < 0x8000000:
        payload_vaddr = 0x8000000

    # Reverse-map PS4 NID PLT imports by symbol name for standard libc/libm resolution
    libc_plt_by_name: dict[str, int] = {}
    for plt_addr, imp_name in sorted(nid_imports.items()):
        if imp_name in STANDARD_LIBC_FUNCS and imp_name not in libc_plt_by_name:
            libc_plt_by_name[imp_name] = plt_addr

    ld_lines = [
        "/* Auto-generated PS4 Orbis Hybrid Linker Script (PIE-relocatable, 16KB page-aligned).",
        f" * Places compiled Rust .text/.rodata/.rw at 0x{payload_vaddr:x} (16KB PS4-page aligned above retail BSS 0x{max_retail_vaddr:x}).",
        " * Anchors all retail globals (D_XXXXXXXX), unconverted callees, and PS4 PRX/libc PLT stubs inside",
        " * section `.retail_base` at vaddr 0x0 (NOLOAD) so `rust-lld -pie -Bsymbolic` treats them as",
        " * section-relative (NOT SHN_ABS) and emits R_X86_64_RELATIVE entries for every .got/.data.rel.ro/.data pointer.",
        " */",
        "SECTIONS {",
        "    . = 0x0;",
        "    .retail_base 0x0 (NOLOAD) : {",
        "        __retail_image_base = .;",
        "        /* Retail globals (eboot.elf .rodata / PT_SCE_RELRO / .data / .bss) */",
    ]
    for g in globals_meta:
        if g.get("address") is not None:
            ld_lines.append(f'        PROVIDE({g["symbol"]} = __retail_image_base + 0x{g["address"]:x});')
    ld_lines.append("        /* PS4 PRX PLT imports & unconverted retail callees */")
    for u in unresolved_meta:
        if u.get("address") is not None:
            note = f' /* {u["ps4_import"]} */' if u.get("ps4_import") else ""
            ld_lines.append(f'        PROVIDE({u["symbol"]} = __retail_image_base + 0x{u["address"]:x});{note}')
    ld_lines.append("        /* Standard libc/libm resolved to retail PS4 PLT stubs */")
    for cname, caddr in sorted(libc_plt_by_name.items()):
        if cname not in already_defined:
            ld_lines.append(f"        PROVIDE({cname} = __retail_image_base + 0x{caddr:x});")
    ld_lines.extend([
        "        . += 1;",
        "    }",
        f"    . = 0x{payload_vaddr:x};",
        "    __rust_payload_start = .;",
        "    .text : ALIGN(0x4000) {",
        "        *(.text .text.*)",
        "    }",
        "    . = ALIGN(0x4000);",
        "    .rodata : ALIGN(0x4000) {",
        "        *(.rodata .rodata.*)",
        "        *(.eh_frame .eh_frame.*)",
        "        *(.gcc_except_table .gcc_except_table.*)",
        "    }",
        "    .rela.dyn : ALIGN(0x8) {",
        "        *(.rela.dyn .rela.got .rela.data .rela.data.rel.ro .rela.init_array)",
        "    }",
        "    __rust_rx_end = .;",
        "    . = ALIGN(0x4000);",
        "    __rust_rw_start = .;",
        "    .tdata : ALIGN(0x4000) {",
        "        *(.tdata .tdata.*)",
        "    }",
        "    .tbss : ALIGN(0x8) {",
        "        *(.tbss .tbss.*)",
        "    }",
        "    .dynamic : ALIGN(0x8) {",
        "        *(.dynamic)",
        "    }",
        "    .init_array : ALIGN(0x8) {",
        "        *(.init_array .init_array.*)",
        "    }",
        "    .fini_array : ALIGN(0x8) {",
        "        *(.fini_array .fini_array.*)",
        "    }",
        "    .data.rel.ro : ALIGN(0x1000) {",
        "        *(.data.rel.ro .data.rel.ro.*)",
        "    }",
        "    .got : ALIGN(0x8) {",
        "        *(.got .got.plt)",
        "    }",
        "    .data : ALIGN(0x1000) {",
        "        *(.data .data.*)",
        "    }",
        "    __rust_data_end = .;",
        "    .bss : ALIGN(0x1000) {",
        "        *(.bss .bss.* COMMON)",
        "    }",
        "    __rust_rw_end = .;",
        "}",
        "",
    ])
    (dest / "retail_links.ld").write_text("\n".join(ld_lines))

    # Fast bulk function-size lookup from assignments.sqlite:inventory_check (10ms vs 21k fixture JSON reads)
    inv_sizes_by_name: dict[str, int] = {}
    for db_name, sql in (
        ("assignments.sqlite", "SELECT name, size FROM inventory_check WHERE size > 0"),
        ("c-matches.sqlite", "SELECT name, size FROM symbols WHERE size > 0"),
    ):
        db_p = project.root / db_name
        if db_p.is_file():
            try:
                import sqlite3
                with sqlite3.connect(f"file:{db_p.resolve()}?mode=ro", uri=True) as sdb:
                    for nm, sz in sdb.execute(sql):
                        inv_sizes_by_name.setdefault(str(nm), int(sz))
            except Exception:
                pass
    verified_symbols_meta = []
    for addr, sym in sorted_verified_addrs:
        fsize = inv_sizes_by_name.get(sym)
        if fsize is None:
            try:
                fsize = int(project.profile(sym).get("size", 0))
            except Exception:
                fsize = 0
        verified_symbols_meta.append(dict(symbol=sym, vaddr=addr, vaddr_hex=f"0x{addr:x}", size=fsize))
    (dest / "verified_symbols.json").write_text(
        json.dumps(
            dict(
                payload_vaddr=payload_vaddr,
                payload_vaddr_hex=f"0x{payload_vaddr:x}",
                max_retail_vaddr=max_retail_vaddr,
                count=len(verified_symbols_meta),
                symbols=verified_symbols_meta,
            ),
            indent=2,
        )
        + "\n"
    )

    # 7. Write src/lib.rs & Cargo.toml
    lib_lines = [
        f"//! Reconstructed Rust crate ({len(verified_sources)} verified functions).",
        "#![allow(warnings)]",
        "",
        "#[cfg(not(feature = \"no_stub_globals\"))]",
        "pub mod globals;",
        "#[cfg(not(feature = \"no_retail_stubs\"))]",
        "pub mod retail_stubs;",
        "pub mod relocations;",
        "pub mod data_relocations;",
        "pub mod retail_runtime;",
        "",
    ]
    for sname in shard_mod_names:
        lib_lines.append(f"pub mod {sname};")
    (src_dir / "lib.rs").write_text("\n".join(lib_lines) + "\n")

    cargo_toml = f"""[package]
name = "{crate_name}"
version = "0.1.0"
edition = "2021"

[lib]
crate-type = ["rlib", "cdylib", "staticlib"]

[features]
default = []
no_retail_stubs = []
no_stub_globals = []
orbis_hybrid = ["no_retail_stubs", "no_stub_globals"]

[profile.release]
opt-level = 2
codegen-units = 16
panic = "abort"
"""
    (dest / "Cargo.toml").write_text(cargo_toml)

    # 8. Write JSON reports
    abi_report = dict(
        verified_functions=len(verified_sources),
        verified_call_edges=abi_compatible + abi_transmuted + abi_benign_decl + len(abi_mismatches),
        abi_compatible=abi_compatible,
        abi_transmuted=abi_transmuted,
        abi_benign_decl=abi_benign_decl,
        abi_benign_extra_reg_args=abi_benign_extra_args,
        abi_caller_ignores_return=abi_ignored_ret,
        abi_mismatch_count=len(abi_mismatches),
        mismatches=abi_mismatches,
    )
    (dest / "abi_report.json").write_text(json.dumps(abi_report, indent=2) + "\n")
    (dest / "globals.json").write_text(json.dumps(dict(count=len(globals_meta), segments=seg_counts, globals=globals_meta), indent=2) + "\n")
    (dest / "unresolved_callees.json").write_text(
        json.dumps(dict(count=len(unresolved_meta), ps4_prx_imports=prx_stub_count, callees=unresolved_meta), indent=2) + "\n"
    )
    (dest / "relocations.json").write_text(
        json.dumps(
            dict(
                count=len(relocations),
                unique_functions=len(reloc_syms),
                by_segment={
                    seg: sum(1 for r in relocations if r["segment"] == seg)
                    for seg in sorted({r["segment"] for r in relocations})
                },
                relocations=relocations,
            ),
            indent=2,
        )
        + "\n"
    )

    (dest / "data_relocations.json").write_text(
        json.dumps(
            dict(
                count=len(data_relocations),
                by_segment={
                    seg: sum(1 for r in data_relocations if r["segment"] == seg)
                    for seg in sorted({r["segment"] for r in data_relocations})
                },
            ),
            indent=2,
        )
        + "\n"
    )

    summary = dict(
        dest=str(dest),
        crate_name=crate_name,
        verified_functions=len(verified_sources),
        shards=len(shard_mod_names),
        globals_count=len(globals_meta),
        globals_expanded_gt_64=expanded_globals,
        globals_by_segment=seg_counts,
        unresolved_callees=len(unresolved_meta),
        ps4_prx_imports=prx_stub_count,
        relocations_count=len(relocations),
        data_relocations_count=len(data_relocations),
        relocations_unique_functions=len(reloc_syms),
        abi_verified_edges=abi_report["verified_call_edges"],
        abi_compatible=abi_compatible,
        abi_transmuted=abi_transmuted,
        abi_benign_decl=abi_benign_decl,
        abi_mismatches=len(abi_mismatches),
        payload_vaddr=payload_vaddr,
        payload_vaddr_hex=f"0x{payload_vaddr:x}",
        libc_plt_bindings=len(libc_plt_by_name),
    )
    (dest / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    return summary
