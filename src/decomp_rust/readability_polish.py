"""Post-100% Code Readability & Decompilation Polish Layer.

Transforms replay-verified mechanical Rust (transpiled C, lifted x86, inline asm, raw offset
casts) into an organized, annotated, human-readable Rust workspace while strictly preserving
binary ABI and 100% replay-verified semantics.

Two complementary tiers:
  1. Zero-Token Deterministic Readability Layer (runs automatically as Phase 3 Stage 5 at $0):
     - Scores every verified function (0..100) across concrete readability dimensions
       (inline asm, lifter register style, goto dispatch loops, raw pointer casts, opaque globals).
     - Organizes all verified functions into meaningful subsystem modules (`gnm_graphics`, `audio`,
       `input_pad`, `fios_io`, `threading_kernel`, `network`, `save_system`, `memory_alloc`,
       `libc_strings`, `math_simd`, and spatially grouped `engine_XX` translation-unit modules).
     - Recovers typed `#[repr(C)]` struct layout views from `project.sqlite`'s `fields` table
       into `src/types.rs` with compile-time offset assertions.
     - Annotates every function with Rustdoc headers (retail address/size, readability tier,
       subsystem, PS4 PRX import names, `.rodata` string previews for `D_XXXXXXXX` globals,
       and IEEE-754 float literal comments like `0x3f800000 /* 1.0f32 */`).
     - Emits `.decomp-rust/readable-crate/` + `readability_report.json` with a prioritized
       refactor queue ranked by lowest readability & highest call-graph centrality.
  2. Optional Replay-Gated Solver Readability Refactor Queue (opt-in):
     - Queues the lowest-readability verified functions (raw lifter, inline asm, goto loops) into
       `assignments.sqlite:readability_queue` so idle post-100% solvers refactor them into clean
       idiomatic Rust, gated by official `rust_verify` replay verification (zero regressions).
"""
from __future__ import annotations

import json
import math
import os
import re
import sqlite3
import struct
import subprocess
import tempfile
import time
from contextlib import closing
from pathlib import Path
from typing import Callable

from . import crate_export, elf_image, gen9_synth, verifier

_HEX_FUNC_RE = re.compile(r"\bfunc_([0-9A-Fa-f]{8})\b")
_HEX_GLOBAL_RE = re.compile(r"\bD_([0-9A-Fa-f]{6,16})\b")
_FLOAT_BITS_RE = re.compile(r"\bf32::from_bits\(\s*(0x[0-9a-fA-F]{8})(?:u32)?\s*\)")
_RAW_CAST_RE = re.compile(r"\bas\s+\*(?:const|mut)\b")
_PTR_ADD_RE = re.compile(r"\.(?:wrapping_)?(?:byte_)?add\(\s*0x[0-9a-fA-F]+")
_REG_VAR_RE = re.compile(r"\b(?:r(?:ax|bx|cx|dx|si|di|bp|sp|8|9|10|11|12|13|14|15)|xmm[0-9]|ymm[0-9]|v[0-9]+|t[0-9]+)\b")
_VALID_IDENT_RE = re.compile(r"^[a-z][a-z0-9_]{2,79}$")
_VALID_GLOBAL_IDENT_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{2,79}$")
_RESERVED_RUST_KW = {
    "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else", "enum", "extern",
    "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod", "move", "mut", "pub",
    "ref", "return", "self", "static", "struct", "super", "trait", "true", "type", "unsafe", "use",
    "where", "while", "abstract", "become", "box", "do", "final", "macro", "override", "priv", "try",
    "typeof", "unsized", "virtual", "yield",
}


def extract_symbol_naming(fn_name: str, source: str) -> dict | None:
    """Parse human-readable function name, module, doc summary, and parameter names from a verified Rust candidate."""
    readable_name = None
    params_raw = ""

    # 1. Preferred: `#[export_name = "func_XXXXXXXX"] ... pub unsafe extern "C" fn <readable_name>(...)`
    m_exp = re.search(
        r'#\[\s*export_name\s*=\s*"' + re.escape(fn_name) + r'"\s*\]'
        r'(?:\s*#\[[^\]]*\])*'
        r'\s*pub\s+(?:unsafe\s+)?extern\s+"(?:C|sysv64)"\s+fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)',
        source,
        re.DOTALL,
    )
    if m_exp:
        cand = m_exp.group(1).strip()
        params_raw = m_exp.group(2)
        if cand != fn_name and not cand.startswith("func_") and _VALID_IDENT_RE.fullmatch(cand) and cand not in _RESERVED_RUST_KW:
            readable_name = cand

    # 2. Fallback: `// @name: <readable_name>` annotation
    if not readable_name:
        m_tag = re.search(r"//\s*@name\s*:\s*([a-z][a-z0-9_]{2,79})\b", source)
        if m_tag:
            cand = m_tag.group(1).strip()
            if cand != fn_name and not cand.startswith("func_") and cand not in _RESERVED_RUST_KW:
                readable_name = cand
        m_fn = re.search(
            r'\bpub\s+(?:unsafe\s+)?extern\s+"(?:C|sysv64)"\s+fn\s+' + re.escape(fn_name) + r'\s*\(([^)]*)\)',
            source,
            re.DOTALL,
        )
        if m_fn:
            params_raw = m_fn.group(1)

    if not readable_name:
        return None

    m_mod = re.search(r"//\s*@module\s*:\s*([a-z][a-z0-9_]{1,39})\b", source)
    module = m_mod.group(1).strip() if m_mod else ""

    doc_lines: list[str] = []
    for ln in source.splitlines():
        s = ln.strip()
        if s.startswith("///"):
            txt = s[3:].strip()
            if txt:
                doc_lines.append(txt)
        elif doc_lines and not s.startswith(("#[", "//")):
            break
    summary = " ".join(doc_lines)[:240]

    param_names: list[str] = []
    for part in params_raw.split(","):
        p = part.strip()
        if ":" in p:
            pname = p.split(":", 1)[0].strip()
            if pname.startswith("mut "):
                pname = pname[4:].strip()
            if pname:
                param_names.append(pname)

    return {
        "function": fn_name,
        "readable_name": readable_name,
        "module": module,
        "summary": summary,
        "param_names": param_names,
    }


def _ensure_symbol_names_table(db: sqlite3.Connection) -> None:
    db.execute(
        """CREATE TABLE IF NOT EXISTS symbol_names(
            function TEXT PRIMARY KEY,
            readable_name TEXT NOT NULL,
            module TEXT DEFAULT '',
            summary TEXT DEFAULT '',
            param_names TEXT DEFAULT '[]',
            updated REAL
        )"""
    )


def capture_symbol_naming(project_root: Path, fn_name: str, source: str) -> dict | None:
    """Extract and durably record a function's human-readable name & summary into `assignments.sqlite:symbol_names`."""
    meta = extract_symbol_naming(fn_name, source)
    if not meta:
        return None
    root = Path(project_root)
    db_path = root / "assignments.sqlite"
    if not db_path.is_file():
        return meta
    rname = meta["readable_name"]
    try:
        with closing(sqlite3.connect(db_path, timeout=15)) as db, db:
            _ensure_symbol_names_table(db)
            clash = db.execute(
                "SELECT function FROM symbol_names WHERE readable_name=? AND function!=?",
                (rname, fn_name),
            ).fetchone()
            if clash:
                suffix = fn_name[-4:].lower()
                rname = f"{rname}_{suffix}"
                meta["readable_name"] = rname
            db.execute(
                "INSERT OR REPLACE INTO symbol_names(function, readable_name, module, summary, param_names, updated) "
                "VALUES(?,?,?,?,?,?)",
                (fn_name, rname, meta["module"], meta["summary"], json.dumps(meta["param_names"]), time.time()),
            )
    except sqlite3.Error:
        pass
    return meta


def load_symbol_names(project_root: Path) -> dict[str, dict]:
    """Load all learned human-readable function & global names from `assignments.sqlite:symbol_names`."""
    db_path = Path(project_root) / "assignments.sqlite"
    if not db_path.is_file():
        return {}
    out: dict[str, dict] = {}
    try:
        with closing(sqlite3.connect(f"file:{db_path.resolve()}?mode=ro", uri=True)) as db:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE name='symbol_names'").fetchone():
                return {}
            for fn, rname, mod, summ, pjson in db.execute(
                "SELECT function, readable_name, module, summary, param_names FROM symbol_names"
            ):
                try:
                    pnames = json.loads(pjson) if pjson else []
                except ValueError:
                    pnames = []
                out[str(fn)] = {
                    "readable_name": str(rname),
                    "module": str(mod or ""),
                    "summary": str(summ or ""),
                    "param_names": pnames,
                    "kind": "global" if str(fn).startswith("D_") else "func",
                }
    except sqlite3.Error:
        return {}
    return out


def extract_global_namings(source: str) -> list[dict]:
    """Extract any `#[link_name = "D_XXXXXXXX"] static [mut] <NAME>:` global renames from verified source."""
    found: list[dict] = []
    seen: set[str] = set()
    for m in re.finditer(
        r'#\[\s*link_name\s*=\s*"(D_[0-9A-Fa-f]{6,16})"\s*\]\s*static\s+(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*:',
        source,
    ):
        gsym = m.group(1)
        gname = m.group(2)
        if gsym in seen or gname == gsym or gname in _RESERVED_RUST_KW or not _VALID_GLOBAL_IDENT_RE.fullmatch(gname):
            continue
        seen.add(gsym)
        found.append({"function": gsym, "readable_name": gname, "module": "", "summary": "", "param_names": []})
    return found


def _tokenize_rust_spans(src: str) -> list[tuple[str, str]]:
    """Tokenize Rust source into (kind, text) spans so comments, strings, and attributes are never corrupted."""
    spans: list[tuple[str, str]] = []
    n = len(src)
    i = 0
    while i < n:
        ch = src[i]
        # Line comment
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            j = src.find("\n", i)
            end = n if j == -1 else j + 1
            spans.append(("comment", src[i:end]))
            i = end
            continue
        # Nested block comment
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                if src[j] == "/" and j + 1 < n and src[j + 1] == "*":
                    depth += 1
                    j += 2
                elif src[j] == "*" and j + 1 < n and src[j + 1] == "/":
                    depth -= 1
                    j += 2
                else:
                    j += 1
            spans.append(("comment", src[i:j]))
            i = j
            continue
        # Raw string literal: r#"..."# or br#"..."#
        if (ch == "r" or (ch == "b" and i + 1 < n and src[i + 1] == "r")) and i + 1 < n:
            j = i + (2 if ch == "b" else 1)
            hashes = 0
            while j < n and src[j] == "#":
                hashes += 1
                j += 1
            if j < n and src[j] == '"':
                j += 1
                close_seq = '"' + ("#" * hashes)
                k = src.find(close_seq, j)
                end = n if k == -1 else k + len(close_seq)
                spans.append(("string", src[i:end]))
                i = end
                continue
        # Regular or byte string literal
        if ch == '"' or (ch == "b" and i + 1 < n and src[i + 1] == '"'):
            j = i + (2 if ch == "b" else 1)
            while j < n:
                if src[j] == "\\":
                    j += 2
                elif src[j] == '"':
                    j += 1
                    break
                else:
                    j += 1
            spans.append(("string", src[i:j]))
            i = j
            continue
        # Char literal (distinguish from Rust lifetimes `'a` / loop labels `'outer:`)
        if ch == "'" and i + 2 < n:
            m_ch = re.match(r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]+\}|.)|[^'\\])'", src[i : i + 16])
            if m_ch:
                spans.append(("string", m_ch.group(0)))
                i += len(m_ch.group(0))
                continue
        # Outer/inner attribute `#[...]` or `#![...]`
        if ch == "#" and ((i + 1 < n and src[i + 1] == "[") or (i + 2 < n and src[i + 1] == "!" and src[i + 2] == "[")):
            j = i + (3 if src[i + 1] == "!" else 2)
            depth = 1
            in_s = False
            while j < n and depth > 0:
                cj = src[j]
                if in_s:
                    if cj == "\\":
                        j += 2
                        continue
                    if cj == '"':
                        in_s = False
                else:
                    if cj == '"':
                        in_s = True
                    elif cj == "[":
                        depth += 1
                    elif cj == "]":
                        depth -= 1
                j += 1
            spans.append(("attr", src[i:j]))
            i = j
            continue
        # Identifier
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (src[j].isalnum() or src[j] == "_"):
                j += 1
            spans.append(("ident", src[i:j]))
            i = j
            continue
        # Whitespace
        if ch.isspace():
            j = i + 1
            while j < n and src[j].isspace():
                j += 1
            spans.append(("ws", src[i:j]))
            i = j
            continue
        # Single punctuation/digit token
        spans.append(("punct", ch))
        i += 1
    return spans


def _prev_sig_idx(spans: list[tuple[str, str]], idx: int) -> int:
    j = idx - 1
    while j >= 0 and spans[j][0] in ("ws", "comment"):
        j -= 1
    return j


def _next_sig_idx(spans: list[tuple[str, str]], idx: int) -> int:
    j = idx + 1
    while j < len(spans) and spans[j][0] in ("ws", "comment"):
        j += 1
    return j


def rewrite_symbol_in_rust_source(
    src: str,
    retail_sym: str,
    new_name: str,
    *,
    kind: str = "func",
    prev_name: str | None = None,
) -> tuple[str, int]:
    """Token-safely rename `retail_sym` (or its previous readable alias `prev_name`) to `new_name`
    across a Rust source file, automatically adding `#[link_name = "<retail_sym>"]` on `extern`
    declarations and `#[export_name = "<retail_sym>"]` on definitions so binary ABI is 100% preserved."""
    targets = {retail_sym}
    if prev_name and prev_name != new_name:
        targets.add(prev_name)
    if not any(t in src for t in targets):
        return src, 0

    spans = _tokenize_rust_spans(src)
    n = len(spans)

    # Track brace nesting to know when we are directly inside an `extern "..." { ... }` block
    extern_brace_depths: list[int] = []
    brace_depth = 0
    in_extern_header = False
    replaced = 0
    out_parts: list[str] = []

    # Pre-scan span indices that are `#[no_mangle]` right before `pub [unsafe] extern "..." fn <target>`
    # OR `pub static [mut] <target>: ... =` (so global definitions also keep their exact retail ABI symbol!)
    replace_no_mangle_idx: set[int] = set()
    for idx, (sk, st) in enumerate(spans):
        if sk != "ident" or st not in targets:
            continue
        p1 = _prev_sig_idx(spans, idx)
        p2 = _prev_sig_idx(spans, p1) if p1 >= 0 else -1
        if kind == "func" and p1 >= 0 and spans[p1] == ("ident", "fn"):
            is_fn_def = False
            nx = _next_sig_idx(spans, idx)
            if nx < n and spans[nx] == ("punct", "("):
                pdepth = 1
                scan = nx + 1
                while scan < n and pdepth > 0:
                    if spans[scan] == ("punct", "("):
                        pdepth += 1
                    elif spans[scan] == ("punct", ")"):
                        pdepth -= 1
                    scan += 1
                while scan < n and spans[scan][1] not in ("{", ";"):
                    scan += 1
                if scan < n and spans[scan][1] == "{":
                    is_fn_def = True
            if is_fn_def:
                k = _prev_sig_idx(spans, p1)
                for _ in range(10):
                    if k < 0 or (spans[k][0] == "punct" and spans[k][1] in (";", "{", "}")):
                        break
                    if spans[k][0] == "attr" and "no_mangle" in spans[k][1]:
                        replace_no_mangle_idx.add(k)
                        break
                    k = _prev_sig_idx(spans, k)
        elif kind == "global" and (
            (p1 >= 0 and spans[p1] == ("ident", "static"))
            or (p1 >= 0 and spans[p1] == ("ident", "mut") and p2 >= 0 and spans[p2] == ("ident", "static"))
        ):
            static_idx = p1 if spans[p1] == ("ident", "static") else p2
            # Distinguish global definition (`= ...;`) from extern declaration (`: T;`)
            scan = _next_sig_idx(spans, idx)
            is_def = False
            while scan < n and spans[scan][1] != ";":
                if spans[scan][1] == "=":
                    is_def = True
                    break
                scan += 1
            if is_def:
                k = _prev_sig_idx(spans, static_idx)
                for _ in range(8):
                    if k < 0 or (spans[k][0] == "punct" and spans[k][1] in (";", "{", "}")):
                        break
                    if spans[k][0] == "attr" and "no_mangle" in spans[k][1]:
                        replace_no_mangle_idx.add(k)
                        break
                    k = _prev_sig_idx(spans, k)

    for idx, (sk, st) in enumerate(spans):
        if sk == "ident" and st == "extern":
            # Look ahead for `extern "C" {` or `extern "sysv64" {`
            j = _next_sig_idx(spans, idx)
            if j < n and spans[j][0] == "string":
                j2 = _next_sig_idx(spans, j)
                if j2 < n and spans[j2] == ("punct", "{"):
                    in_extern_header = True
        elif sk == "punct" and st == "{":
            brace_depth += 1
            if in_extern_header:
                extern_brace_depths.append(brace_depth)
                in_extern_header = False
        elif sk == "punct" and st == "}":
            if extern_brace_depths and extern_brace_depths[-1] == brace_depth:
                extern_brace_depths.pop()
            brace_depth = max(0, brace_depth - 1)

        if idx in replace_no_mangle_idx:
            out_parts.append(f'#[export_name = "{retail_sym}"]')
            continue

        if sk == "ident" and st in targets:
            p1 = _prev_sig_idx(spans, idx)
            p2 = _prev_sig_idx(spans, p1) if p1 >= 0 else -1
            in_extern_block = bool(extern_brace_depths and extern_brace_depths[-1] == brace_depth)

            # Preserve `use <readable_name> as func_XXXXXXXX;` alias target (do not turn into `use x as x;`)
            if st == retail_sym and p1 >= 0 and spans[p1] == ("ident", "as"):
                # Check if this `as` belongs to a `use` statement
                k = _prev_sig_idx(spans, p1)
                is_use_alias = False
                for _ in range(8):
                    if k < 0 or spans[k][1] in (";", "{", "}"):
                        break
                    if spans[k] == ("ident", "use"):
                        is_use_alias = True
                        break
                    k = _prev_sig_idx(spans, k)
                if is_use_alias:
                    out_parts.append(st)
                    continue

            # Do not rewrite member access `.foo` (struct field) unless global/func shouldn't be after `.`
            if p1 >= 0 and spans[p1] == ("punct", "."):
                out_parts.append(st)
                continue

            # Case A: Inside `extern "C" { ... }` declaration -> attach `#[link_name = "<retail_sym>"]`
            if in_extern_block and kind == "func" and p1 >= 0 and spans[p1] == ("ident", "fn"):
                has_link = p2 >= 0 and spans[p2][0] == "attr" and "link_name" in spans[p2][1]
                if not has_link:
                    # Insert `#[link_name = "..."] ` right before `fn` in out_parts
                    # Find where `p1` sits in out_parts (it is out_parts[p1])
                    out_parts[p1] = f'#[link_name = "{retail_sym}"] ' + out_parts[p1]
                out_parts.append(new_name)
                replaced += 1
                continue

            if in_extern_block and kind == "global" and (
                (p1 >= 0 and spans[p1] == ("ident", "static"))
                or (p1 >= 0 and spans[p1] == ("ident", "mut") and p2 >= 0 and spans[p2] == ("ident", "static"))
            ):
                static_idx = p1 if spans[p1] == ("ident", "static") else p2
                pre_static = _prev_sig_idx(spans, static_idx)
                has_link = pre_static >= 0 and spans[pre_static][0] == "attr" and "link_name" in spans[pre_static][1]
                if not has_link:
                    out_parts[static_idx] = f'#[link_name = "{retail_sym}"] ' + out_parts[static_idx]
                out_parts.append(new_name)
                replaced += 1
                continue

            # Case B: Regular reference / call site / function definition / `use prev_name as retail_sym;`
            out_parts.append(new_name)
            replaced += 1
            continue

        out_parts.append(st)

    return "".join(out_parts), replaced


def _write_symbol_map_rs(readable_dest: Path, symbol_names: dict[str, dict]) -> None:
    src_dir = readable_dest / "src"
    if not src_dir.is_dir():
        return
    smap_lines = [
        "//! Human-readable symbol naming registry produced by readability polish passes.",
        "#![allow(dead_code)]",
        "",
        "pub static SYMBOL_NAMES: &[(&str, &str, &str, &str)] = &[",
    ]
    for fn_k, sm in sorted(symbol_names.items()):
        esc_sum = sm["summary"].replace("\\", "\\\\").replace('"', '\\"')
        smap_lines.append(f'    ("{fn_k}", "{sm["readable_name"]}", "{sm["module"]}", "{esc_sum}"),')
    smap_lines.append("];")
    target = src_dir / "symbol_map.rs"
    with tempfile.NamedTemporaryFile(dir=src_dir, mode="w", delete=False) as tf:
        tf.write("\n".join(smap_lines) + "\n")
        tmp_n = tf.name
    os.replace(tmp_n, target)


def propagate_symbol_rename(
    project_root: Path,
    symbol: str,
    readable_name: str,
    *,
    module: str = "",
    summary: str = "",
    param_names: list[str] | None = None,
    workspaces: tuple[str, ...] = ("readable-crate", "windows-vulkan-crate"),
) -> dict:
    """Register a human-readable name for a function (`func_XXXXXXXX`) or global (`D_XXXXXXXX`)
    and automatically propagate it (with `#[link_name]` / `#[export_name]`) across every caller
    and reference in the readable and Windows/Vulkan workspaces."""
    root = Path(project_root)
    is_global = bool(re.fullmatch(r"D_[0-9A-Fa-f]{6,16}", symbol))
    is_func = bool(re.fullmatch(r"func_[0-9A-Fa-f]{8}", symbol))
    if not (is_func or is_global):
        raise ValueError(f"Symbol must be `func_XXXXXXXX` or `D_XXXXXXXX`, got {symbol!r}")
    kind = "global" if is_global else "func"

    rname = readable_name.strip()
    if kind == "func":
        if not _VALID_IDENT_RE.fullmatch(rname) or rname in _RESERVED_RUST_KW or rname.startswith("func_"):
            raise ValueError(f"Function name must be a valid snake_case Rust identifier, got {rname!r}")
    else:
        if not _VALID_GLOBAL_IDENT_RE.fullmatch(rname) or rname in _RESERVED_RUST_KW or rname.startswith("D_"):
            raise ValueError(f"Global name must be a valid Rust identifier, got {rname!r}")

    existing = load_symbol_names(root)
    prev_entry = existing.get(symbol)
    prev_name = prev_entry["readable_name"] if prev_entry else None

    # Deduplicate name collisions against other distinct retail symbols
    used_by_other = {v["readable_name"]: k for k, v in existing.items() if k != symbol}
    if rname in used_by_other:
        rname = f"{rname}_{symbol[-4:].lower()}"

    db_path = root / "assignments.sqlite"
    if db_path.is_file():
        with closing(sqlite3.connect(db_path, timeout=15)) as db, db:
            _ensure_symbol_names_table(db)
            eff_mod = module or (prev_entry["module"] if prev_entry else "")
            eff_sum = summary or (prev_entry["summary"] if prev_entry else "")
            eff_params = param_names if param_names is not None else (prev_entry["param_names"] if prev_entry else [])
            db.execute(
                "INSERT OR REPLACE INTO symbol_names(function, readable_name, module, summary, param_names, updated) "
                "VALUES(?,?,?,?,?,?)",
                (symbol, rname, eff_mod, eff_sum[:240], json.dumps(eff_params), time.time()),
            )

    # Propagate token-safely across all `.rs` files in exported workspaces
    updated_files: list[str] = []
    total_replaced = 0
    ws_dirs = [str(root / ws / "src") for ws in workspaces if (root / ws / "src").is_dir()]
    rs_done = False
    if ws_dirs:
        from . import crate_export as _ce
        rs_bin = _ce._export_rs_bin()
        if rs_bin is not None:
            try:
                cmd = [str(rs_bin), "--rename-symbol", ",".join(ws_dirs), symbol, rname, kind]
                if prev_name and prev_name != rname:
                    cmd.append(prev_name)
                rproc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
                if rproc.returncode == 0 and rproc.stdout:
                    rd = json.loads(rproc.stdout)
                    if rd.get("ok"):
                        total_replaced = int(rd.get("occurrences_replaced", 0))
                        for fp in rd.get("updated_files") or []:
                            try:
                                updated_files.append(str(Path(fp).relative_to(root)))
                            except ValueError:
                                updated_files.append(str(fp))
                        rs_done = True
            except Exception:
                rs_done = False

    if not rs_done:
        skip_names = {"symbol_map.rs", "prx_imports.rs", "prx_bridge.rs"}
        search_tokens = [symbol] + ([prev_name] if prev_name and prev_name != rname else [])
        for ws in workspaces:
            ws_src = root / ws / "src"
            if not ws_src.is_dir():
                continue
            for rs_path in sorted(ws_src.rglob("*.rs")):
                if rs_path.name in skip_names:
                    continue
                try:
                    raw = rs_path.read_text(errors="ignore")
                except OSError:
                    continue
                if not any(tok in raw for tok in search_tokens):
                    continue
                rewritten, count = rewrite_symbol_in_rust_source(
                    raw, symbol, rname, kind=kind, prev_name=prev_name
                )
                if count > 0 and rewritten != raw:
                    with tempfile.NamedTemporaryFile(dir=rs_path.parent, mode="w", delete=False) as tf:
                        tf.write(rewritten)
                        tmp_n = tf.name
                    os.replace(tmp_n, rs_path)
                    updated_files.append(str(rs_path.relative_to(root)))
                    total_replaced += count

    all_names = load_symbol_names(root)
    if (root / "readable-crate" / "src").is_dir():
        _write_symbol_map_rs(root / "readable-crate", all_names)

    return {
        "ok": True,
        "symbol": symbol,
        "readable_name": rname,
        "previous_name": prev_name,
        "kind": kind,
        "files_updated": len(updated_files),
        "occurrences_replaced": total_replaced,
        "updated_files": updated_files[:30],
    }


def propagate_all_symbol_names(
    project_root: Path,
    *,
    workspaces: tuple[str, ...] = ("readable-crate", "windows-vulkan-crate"),
) -> dict:
    """Batch-apply every registered function & global name in `symbol_names` across the workspaces."""
    t0 = time.monotonic()
    root = Path(project_root)
    all_names = load_symbol_names(root)
    if not all_names:
        return {"ok": True, "symbols": 0, "files_updated": 0, "occurrences_replaced": 0, "elapsed_s": 0.0}

    files_updated = 0
    total_replaced = 0
    ws_dirs = [str(root / ws / "src") for ws in workspaces if (root / ws / "src").is_dir()]
    rs_done = False
    if ws_dirs:
        from . import crate_export as _ce
        rs_bin = _ce._export_rs_bin()
        if rs_bin is not None:
            tmp_tsv = None
            try:
                with tempfile.NamedTemporaryFile("w", suffix=".tsv", delete=False) as tf:
                    tmp_tsv = Path(tf.name)
                    for sym, meta in sorted(all_names.items()):
                        tf.write(f"{sym}\t{meta['readable_name']}\t{meta['kind']}\t\n")
                rproc = subprocess.run(
                    [str(rs_bin), "--apply-renames", ",".join(ws_dirs), str(tmp_tsv)],
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
                if rproc.returncode == 0 and rproc.stdout:
                    rd = json.loads(rproc.stdout)
                    if rd.get("ok"):
                        files_updated = int(rd.get("files_updated", 0))
                        total_replaced = int(rd.get("occurrences_replaced", 0))
                        rs_done = True
            except Exception:
                rs_done = False
            finally:
                if tmp_tsv is not None:
                    tmp_tsv.unlink(missing_ok=True)

    if not rs_done:
        skip_names = {"symbol_map.rs", "prx_imports.rs", "prx_bridge.rs"}
        for ws in workspaces:
            ws_src = root / ws / "src"
            if not ws_src.is_dir():
                continue
            for rs_path in sorted(ws_src.rglob("*.rs")):
                if rs_path.name in skip_names:
                    continue
                try:
                    raw = rs_path.read_text(errors="ignore")
                except OSError:
                    continue
                # Fast pre-filter: find all func_XXXXXXXX / D_XXXXXXXX tokens present in this file
                present = {f"func_{m.group(1).upper()}" for m in _HEX_FUNC_RE.finditer(raw)}
                present.update(f"D_{m.group(1).upper()}" for m in _HEX_GLOBAL_RE.finditer(raw))
                matches = [sym for sym in sorted(present) if sym in all_names]
                if not matches:
                    continue
                cur = raw
                file_reps = 0
                for sym in matches:
                    meta = all_names[sym]
                    cur, cnt = rewrite_symbol_in_rust_source(cur, sym, meta["readable_name"], kind=meta["kind"])
                    file_reps += cnt
                if file_reps > 0 and cur != raw:
                    with tempfile.NamedTemporaryFile(dir=rs_path.parent, mode="w", delete=False) as tf:
                        tf.write(cur)
                        tmp_n = tf.name
                    os.replace(tmp_n, rs_path)
                    files_updated += 1
                    total_replaced += file_reps

    if (root / "readable-crate" / "src").is_dir():
        _write_symbol_map_rs(root / "readable-crate", all_names)

    return {
        "ok": True,
        "symbols": len(all_names),
        "files_updated": files_updated,
        "occurrences_replaced": total_replaced,
        "elapsed_s": round(time.monotonic() - t0, 2),
    }

_PRX_SUBSYSTEM_RULES: list[tuple[str, tuple[str, ...]]] = [
    ("gnm_graphics", ("sceGnm", "sceVideoOut", "sceRazor", "Gnm", "VideoOut")),
    ("audio", ("sceAudioOut", "sceAudioIn", "sceAjm", "sceNgs2", "Audio")),
    ("input_pad", ("scePad", "sceMove", "sceUserService", "Pad")),
    ("fios_io", ("sceFios", "sceKernelOpen", "sceKernelRead", "sceKernelWrite", "sceKernelStat", "Fios")),
    ("save_system", ("sceSaveData", "sceNpTrophy", "sceSystemService", "sceCommonDialog", "SaveData")),
    ("network", ("sceNet", "sceHttp", "sceSsl", "sceNp", "NetCtl")),
    ("threading_kernel", ("scePthread", "sceKernelCreate", "sceKernelWait", "sceKernelSignal", "sceKernelSleep", "sceKernelClock", "sceKernelGettime", "pthread_")),
    ("memory_alloc", ("sceKernelMap", "sceKernelAllocate", "malloc", "calloc", "realloc", "free", "mmap")),
    ("libc_strings", ("memcpy", "memset", "memmove", "memcmp", "strlen", "strcmp", "strncmp", "strcpy", "strncpy", "snprintf", "vsnprintf", "sprintf", "strchr", "strstr")),
    ("math_simd", ("sinf", "cosf", "tanf", "asinf", "acosf", "atan2f", "sqrtf", "powf", "expf", "logf", "fmaf", "sin", "cos", "sqrt", "pow")),
]

_RODATA_KEYWORD_SUBSYSTEMS: list[tuple[str, tuple[str, ...]]] = [
    ("gnm_graphics", ("shader", "texture", "render", "vertex", "pixel", "gnm", "shadow", "bloom", "light", "mesh", "material", "particle")),
    ("audio", ("sound", "audio", "voice", "music", "sfx", "wwise", "bank", "reverb")),
    ("physics_anim", ("physics", "ragdoll", "collision", "havok", "anim", "skeleton", "bone", "ik_", "capsule", "raycast")),
    ("ui_hud", ("hud", "menu", "widget", "font", "subtitle", "dialog", "button", "scaleform", "flash")),
    ("ai_gameplay", ("actor", "player", "camera", "mission", "quest", "enemy", "spawn", "power", "smoke", "neon", "video", "concrete")),
    ("fios_io", ("archive", "pack", "stream", "file", "cache", "fios", "load")),
]


def score_function_readability(fn_name: str, source: str) -> dict:
    """Compute a 0..100 readability score and diagnostic tags for a verified Rust function."""
    lines = [l for l in source.splitlines() if l.strip()]
    n_lines = max(1, len(lines))
    score = 100.0
    tags: list[str] = []

    has_naked = bool(re.search(r"\b(?:core::arch::|std::arch::)?naked_asm!", source)) or "#[naked]" in source or "#[unsafe(naked)]" in source
    has_global = bool(re.search(r"\b(?:core::arch::|std::arch::)?global_asm!", source))
    has_asm = bool(re.search(r"(?<![A-Za-z0-9_])(?:core::arch::|std::arch::)?asm!", source))
    if has_naked:
        score -= 95.0
        tags.append("naked_asm")
    elif has_global:
        score -= 95.0
        tags.append("global_asm")
    elif has_asm:
        score -= 48.0
        tags.append("inline_asm")

    has_goto_loop = bool(re.search(r"'(?:dispatch|bb|cfg|goto)\w*:\s*loop\b", source)) or (
        "match _pc" in source or "match pc " in source or "let mut _pc" in source
    )
    if has_goto_loop:
        score -= 22.0
        tags.append("goto_state_machine")

    raw_casts = len(_RAW_CAST_RE.findall(source))
    ptr_adds = len(_PTR_ADD_RE.findall(source))
    cast_density = (raw_casts + ptr_adds) / n_lines
    if cast_density > 0.35:
        score -= min(24.0, cast_density * 28.0)
        tags.append("raw_ptr_heavy")
    elif raw_casts >= 4:
        score -= min(10.0, raw_casts * 0.6)

    reg_vars = len(_REG_VAR_RE.findall(source))
    reg_density = reg_vars / n_lines
    if reg_density > 0.8:
        score -= min(22.0, reg_density * 14.0)
        tags.append("lifter_register_style")

    if "transmute" in source:
        score -= 8.0
        tags.append("transmute")

    if _FLOAT_BITS_RE.search(source):
        score -= 4.0
        tags.append("magic_float_bits")

    if _HEX_GLOBAL_RE.search(source):
        score -= 4.0
        tags.append("opaque_globals")

    if n_lines > 140:
        score -= min(12.0, (n_lines - 140) / 30.0)
        tags.append("long_function")

    if "///" in source or "// " in source:
        score += 3.0

    final = max(0, min(100, int(round(score))))
    if final >= 80:
        tier = "clean"
    elif final >= 50:
        tier = "fair"
    elif final >= 25:
        tier = "mechanical"
    else:
        tier = "needs_refactor"

    return dict(
        function=fn_name,
        score=final,
        tier=tier,
        lines=n_lines,
        raw_casts=raw_casts,
        ptr_adds=ptr_adds,
        has_asm=has_asm,
        has_goto_loop=has_goto_loop,
        tags=tags,
    )


def _preview_rodata_global(elf: elf_image.ElfImage, addr: int) -> str | None:
    """Return a concise human-readable preview (ASCII string or f32/f64 constant) for a retail global."""
    raw = elf.read(addr, 64)
    if not raw:
        return None
    # Check for null-terminated printable ASCII string (>=4 chars)
    nul = raw.find(b"\x00")
    if nul >= 4:
        cand = raw[:nul]
        if all(32 <= b < 127 for b in cand):
            s = cand.decode("ascii", errors="ignore")
            if len(s) > 48:
                s = s[:45] + "..."
            return f'str "{s}"'
    # Check for clean f32 constant in .rodata
    if len(raw) >= 4:
        fval = struct.unpack_from("<f", raw, 0)[0]
        if math.isfinite(fval) and fval != 0.0 and 1e-6 <= abs(fval) <= 1e7:
            return f"f32≈{fval:.6g}"
    return None


def _classify_subsystem(
    fn_name: str,
    addr: int | None,
    source: str,
    prx_names_called: list[str],
    rodata_previews: list[str],
) -> str:
    """Assign a verified function to a readable game/engine subsystem module."""
    # 1. Direct PS4 PRX import classification
    for subsys, prefixes in _PRX_SUBSYSTEM_RULES:
        for pname in prx_names_called:
            if any(p in pname for p in prefixes):
                return subsys

    # 2. Referenced .rodata string keyword hints
    low_str = " ".join(rodata_previews).lower()
    if low_str:
        for subsys, kws in _RODATA_KEYWORD_SUBSYSTEMS:
            if any(kw in low_str for kw in kws):
                return subsys

    # 3. Pure SIMD / vector math heuristic
    if "__m128" in source or "_mm_" in source or "sqrtf" in source:
        return "math_simd"

    # 4. Spatial translation-unit bank by retail address (every 512KB of .text)
    if addr is not None:
        bank = min(31, max(0, addr // 0x80000))
        return f"engine_{bank:02d}"
    return "engine_misc"


def _annotate_magic_floats(source: str) -> str:
    """Append human-readable float comments next to `f32::from_bits(0xXXXXXXXX)` literals."""
    def _repl(m: re.Match) -> str:
        full = m.group(0)
        bits = int(m.group(1), 16)
        val = struct.unpack("<f", struct.pack("<I", bits))[0]
        if math.isfinite(val) and (val == 0.0 or 1e-7 <= abs(val) <= 1e9):
            return f"{full} /* {val:.6g}f32 */"
        return full

    return _FLOAT_BITS_RE.sub(_repl, source)


def _safe_local_simplify(source: str) -> str:
    """Apply strictly semantics-preserving syntactic cleanups for readability."""
    out = source
    out = re.sub(r"\.wrapping_add\(\s*0(?:u32|u64|usize|i32|i64)?\s*\)", "", out)
    out = re.sub(r"\.wrapping_sub\(\s*0(?:u32|u64|usize|i32|i64)?\s*\)", "", out)
    for ty in ("u8", "i8", "u16", "i16", "u32", "i32", "u64", "i64", "usize", "isize", "f32", "f64"):
        out = re.sub(rf"\bas\s+{ty}\s+as\s+{ty}\b", f"as {ty}", out)
    out = _annotate_magic_floats(out)
    return out


def _load_field_layouts(project_root: Path) -> dict[str, list[tuple[int, int, str]]]:
    """Load recovered struct field accesses from project.sqlite's `fields` table."""
    db_path = project_root / "project.sqlite"
    if not db_path.is_file():
        return {}
    layouts: dict[str, list[tuple[int, int, str]]] = {}
    try:
        with closing(sqlite3.connect(f"file:{db_path.resolve()}?mode=ro", uri=True)) as db:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE name='fields'").fetchone():
                return {}
            for name, offset, width, access in db.execute(
                "SELECT name, offset, width, access FROM fields ORDER BY name, offset, width"
            ):
                layouts.setdefault(str(name), []).append((int(offset), int(width), str(access)))
    except sqlite3.Error:
        return {}
    return layouts


def _rust_type_for_width(bits: int) -> str:
    return {8: "u8", 16: "u16", 32: "u32", 64: "u64", 128: "[u8; 16]"}.get(bits, f"[u8; {max(1, bits // 8)}]")


def _emit_types_rs(layouts: dict[str, list[tuple[int, int, str]]], verified_set: set[str], dest_src: Path) -> int:
    """Generate `src/types.rs` with recovered #[repr(C)] struct layout views & offset assertions."""
    lines = [
        "//! Auto-recovered `#[repr(C)]` object/struct layout views from retail field access traces.",
        "#![allow(non_camel_case_types, non_snake_case, dead_code)]",
        "",
    ]
    emitted = 0
    for fn in sorted(layouts):
        if fn not in verified_set:
            continue
        entries = layouts[fn]
        # Deduplicate overlapping offsets keeping widest access
        by_off: dict[int, tuple[int, set[str]]] = {}
        for off, width, acc in entries:
            if off < 0 or off > 0x4000 or width not in (8, 16, 32, 64, 128):
                continue
            cur = by_off.get(off)
            if cur is None or width > cur[0]:
                accs = set(cur[1]) if cur else set()
                accs.add(acc)
                by_off[off] = (width, accs)
            else:
                cur[1].add(acc)
        if len(by_off) < 2:
            continue
        struct_name = f"Obj_{fn}"
        lines.append(f"/// Recovered field accesses observed in `{fn}` ({len(by_off)} fields).")
        lines.append("#[repr(C)]")
        lines.append(f"pub struct {struct_name} {{")
        cursor = 0
        pad_idx = 0
        checks: list[tuple[str, int]] = []
        valid = True
        for off in sorted(by_off):
            width, accs = by_off[off]
            nbytes = width // 8
            if off < cursor:
                # Overlapping union-like access; document as comment
                lines.append(f"    // overlapping access @ +0x{off:x} ({width}-bit {'/'.join(sorted(accs))})")
                continue
            if off > cursor:
                gap = off - cursor
                lines.append(f"    pub _pad_{pad_idx}: [u8; 0x{gap:x}],")
                pad_idx += 1
                cursor = off
            # Check natural alignment; fall back to raw byte array if unaligned
            if off % min(nbytes, 8) != 0:
                fname = f"field_0x{off:x}"
                lines.append(f"    pub {fname}: [u8; {nbytes}], // unaligned {width}-bit {'/'.join(sorted(accs))}")
            else:
                fname = f"field_0x{off:x}"
                rty = _rust_type_for_width(width)
                lines.append(f"    pub {fname}: {rty}, // {'/'.join(sorted(accs))}")
            checks.append((fname, off))
            cursor = off + nbytes
        if not checks:
            valid = False
        lines.append("}")
        if valid and checks:
            for fname, off in checks[:6]:
                lines.append(f"const _: () = assert!(core::mem::offset_of!({struct_name}, {fname}) == 0x{off:x});")
            emitted += 1
        lines.append("")
    (dest_src / "types.rs").write_text("\n".join(lines))
    return emitted


def run_readability_pass(
    project,
    *,
    dest_dir: Path | None = None,
    progress: Callable[[str], None] | None = None,
) -> dict:
    """Run the zero-token Post-100% Code Readability & Subsystem Organization pass."""
    t0 = time.monotonic()
    dest = Path(dest_dir) if dest_dir is not None else (project.root / "readable-crate")
    src_dir = dest / "src"
    subsys_dir = src_dir / "subsystems"
    subsys_dir.mkdir(parents=True, exist_ok=True)

    if progress:
        progress("Readability · Harvesting verified Rust sources & PS4 metadata…")

    elf = elf_image.ElfImage.cached(project.data)
    nid_imports = gen9_synth.resolve_all_ps4_imports(project.data)
    field_layouts = _load_field_layouts(project.root)
    symbol_names = load_symbol_names(project.root)

    inv_sizes_by_name: dict[str, int] = {}
    for db_name, sql in (
        ("assignments.sqlite", "SELECT name, size FROM inventory_check WHERE size > 0"),
        ("c-matches.sqlite", "SELECT name, size FROM symbols WHERE size > 0"),
    ):
        db_p = project.root / db_name
        if db_p.is_file():
            try:
                with closing(sqlite3.connect(f"file:{db_p.resolve()}?mode=ro", uri=True)) as sdb:
                    for nm, sz in sdb.execute(sql):
                        inv_sizes_by_name.setdefault(str(nm), int(sz))
            except sqlite3.Error:
                pass

    st = project.status()
    verified_names = sorted(fn for fn, row in st.items() if row["status"] == "verified")
    verified_sources: dict[str, str] = {}
    for fn in verified_names:
        info = verifier._verified_source(project, fn)
        if info:
            verified_sources[fn] = info[1]
    verified_set = set(verified_sources)

    # Compute caller fan-in so refactor priority boosts high-impact functions
    fan_in: dict[str, int] = {}
    for fn, src in verified_sources.items():
        for m in _HEX_FUNC_RE.finditer(src):
            cal = f"func_{m.group(1).upper()}"
            if cal != fn and cal in verified_set:
                fan_in[cal] = fan_in.get(cal, 0) + 1

    # Score, classify, and annotate every verified function
    if progress:
        progress(f"Readability · Scoring & organizing {len(verified_sources):,} functions into subsystems…")

    rodata_cache: dict[int, str | None] = {}
    by_subsystem: dict[str, list[tuple[str, str]]] = {}
    scores_list: list[dict] = []
    tier_counts = dict(clean=0, fair=0, mechanical=0, needs_refactor=0)
    total_score = 0

    for fn in sorted(verified_sources):
        raw_src = verified_sources[fn]
        m_hex = re.fullmatch(r"func_([0-9A-Fa-f]{8})", fn)
        addr = int(m_hex.group(1), 16) if m_hex else None
        fsize = inv_sizes_by_name.get(fn, 0)

        # Resolve PS4 PRX calls inside this function
        prx_called: list[str] = []
        for cm in _HEX_FUNC_RE.finditer(raw_src):
            caddr = int(cm.group(1), 16)
            pname = nid_imports.get(caddr) or elf.import_name(caddr)
            if pname and pname not in prx_called:
                prx_called.append(pname)

        # Preview referenced .rodata globals
        ro_previews: list[str] = []
        for gm in _HEX_GLOBAL_RE.finditer(raw_src):
            gaddr = int(gm.group(1), 16)
            if gaddr not in rodata_cache:
                rodata_cache[gaddr] = _preview_rodata_global(elf, gaddr)
            prev = rodata_cache[gaddr]
            if prev:
                tag = f"D_{gaddr:08X}={prev}"
                if tag not in ro_previews:
                    ro_previews.append(tag)

        sc = score_function_readability(fn, raw_src)
        sym_meta = symbol_names.get(fn)
        subsys = (sym_meta["module"] if sym_meta and sym_meta.get("module") else None) or _classify_subsystem(
            fn, addr, raw_src, prx_called, ro_previews
        )
        sc["subsystem"] = subsys
        sc["readable_name"] = sym_meta["readable_name"] if sym_meta else None
        sc["named"] = bool(sym_meta)
        sc["fan_in"] = fan_in.get(fn, 0)
        sc["size"] = fsize
        sc["prx_calls"] = prx_called[:8]
        # Priority for optional solver refactor: lower score + unnamed boost + higher fan-in
        sc["refactor_priority"] = round((100 - sc["score"] + (0 if sym_meta else 20)) * (1.0 + math.log1p(sc["fan_in"])), 2)
        scores_list.append(sc)
        tier_counts[sc["tier"]] += 1
        total_score += sc["score"]

        # Build clean doc-commented module entry with cross-caller readable names
        clean_body = _safe_local_simplify(crate_export._sanitize_module_source(raw_src, fn_name=fn))
        named_callees: list[str] = []
        for cm in _HEX_FUNC_RE.finditer(raw_src):
            cfn = f"func_{cm.group(1).upper()}"
            if cfn != fn and cfn in symbol_names:
                cname = symbol_names[cfn]["readable_name"]
                entry_lbl = f"`{cname}` (`{cfn}`)"
                if entry_lbl not in named_callees:
                    named_callees.append(entry_lbl)
        title_name = f"`{sym_meta['readable_name']}` (retail `{fn}`)" if sym_meta else f"Retail `{fn}`"
        doc_lines = [
            f"/// {title_name}" + (f" (`0x{addr:08X}`, {fsize} B)" if addr is not None else "")
            + f" · subsystem: `{subsys}` · readability: {sc['score']}/100 ({sc['tier']})",
        ]
        if sym_meta and sym_meta.get("summary"):
            doc_lines.append(f"/// {sym_meta['summary']}")
        if named_callees:
            doc_lines.append(f"/// Named callees: {', '.join(named_callees[:10])}")
        if prx_called:
            doc_lines.append(f"/// PS4 PRX calls: {', '.join(f'`{p}`' for p in prx_called[:8])}")
        if ro_previews:
            doc_lines.append(f"/// Retail data refs: {', '.join(ro_previews[:6])}")
        if fn in field_layouts:
            offs = sorted({o for o, _w, _a in field_layouts[fn]})[:10]
            doc_lines.append("/// Observed struct offsets: " + ", ".join(f"`+0x{o:x}`" for o in offs))
        by_subsystem.setdefault(subsys, []).append((fn, "\n".join(doc_lines) + "\n" + clean_body))

    # Emit src/types.rs
    if progress:
        progress("Readability · Emitting recovered struct layouts (`src/types.rs`) & subsystem modules…")
    structs_emitted = _emit_types_rs(field_layouts, verified_set, src_dir)

    # Emit src/prx_imports.rs catalog
    prx_lines = [
        "//! Resolved PlayStation 4 (Orbis) PRX import catalog from `PT_SCE_DYNLIBDATA`.",
        "#![allow(dead_code)]",
        "",
        "pub static PS4_PRX_IMPORTS: &[(u64, &str)] = &[",
    ]
    for paddr, pname in sorted(nid_imports.items()):
        prx_lines.append(f'    (0x{paddr:08x}, "{pname}"),')
    prx_lines.append("];")
    (src_dir / "prx_imports.rs").write_text("\n".join(prx_lines) + "\n")

    # Emit subsystem modules
    subsys_mod_lines = ["//! Subsystem-organized verified Rust modules.", "#![allow(warnings)]", ""]
    subsys_counts: dict[str, int] = {}
    for subsys in sorted(by_subsystem):
        entries = by_subsystem[subsys]
        subsys_counts[subsys] = len(entries)
        subsys_mod_lines.append(f"pub mod {subsys};")
        mod_lines = [
            f"//! Subsystem `{subsys}` ({len(entries)} verified Rust functions).",
            "#![allow(warnings)]",
            "",
        ]
        for fn, body in entries:
            mod_lines.append(f"pub mod m_{fn} {{")
            for bl in body.splitlines():
                mod_lines.append(("    " + bl) if bl else "")
            mod_lines.append("}")
            mod_lines.append("")
        (subsys_dir / f"{subsys}.rs").write_text("\n".join(mod_lines))
    (subsys_dir / "mod.rs").write_text("\n".join(subsys_mod_lines) + "\n")

    # Emit src/symbol_map.rs catalog mapping retail func_XXXXXXXX <-> human-readable names & summaries
    smap_lines = [
        "//! Human-readable symbol naming registry produced by readability polish passes.",
        "#![allow(dead_code)]",
        "",
        "pub static SYMBOL_NAMES: &[(&str, &str, &str, &str)] = &[",
    ]
    for fn_k, sm in sorted(symbol_names.items()):
        esc_sum = sm["summary"].replace("\\", "\\\\").replace('"', '\\"')
        smap_lines.append(f'    ("{fn_k}", "{sm["readable_name"]}", "{sm["module"]}", "{esc_sum}"),')
    smap_lines.append("];")
    (src_dir / "symbol_map.rs").write_text("\n".join(smap_lines) + "\n")

    # Emit readable-crate src/lib.rs & Cargo.toml
    (src_dir / "lib.rs").write_text(
        f"""//! Human-readable, subsystem-organized Rust reconstruction ({len(verified_sources):,} verified functions; {len(symbol_names):,} named).
#![allow(warnings)]

pub mod prx_imports;
pub mod subsystems;
pub mod symbol_map;
pub mod types;
"""
    )
    (dest / "Cargo.toml").write_text(
        """[package]
name = "infamous_second_son_readable"
version = "0.1.0"
edition = "2021"

[lib]
crate-type = ["rlib"]
"""
    )

    # Auto-propagate all learned function & global names across the newly generated readable-crate
    prop = propagate_all_symbol_names(project.root, workspaces=(dest.name,)) if dest.parent == project.root else None

    # Build prioritized refactor & naming queue (lowest readability / unnamed + highest call-graph impact first)
    refactor_candidates = [s for s in scores_list if s["score"] < 65 or not s.get("named")]
    refactor_candidates.sort(key=lambda s: (-s["refactor_priority"], s["score"], s["function"]))

    avg_score = round(total_score / max(1, len(scores_list)), 1)
    report = dict(
        ok=True,
        dest=str(dest),
        elapsed_s=round(time.monotonic() - t0, 2),
        verified_functions=len(scores_list),
        named_functions=len(symbol_names),
        propagated_renames=prop,
        average_score=avg_score,
        tiers=tier_counts,
        subsystems=subsys_counts,
        recovered_structs=structs_emitted,
        prx_imports_cataloged=len(nid_imports),
        refactor_candidates_count=len(refactor_candidates),
        top_refactor_queue=refactor_candidates[:1000],
    )
    (dest / "readability_report.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


def queue_readability_refactors(
    project,
    board,
    *,
    limit: int = 200,
    max_score: int = 100,
    include_unnamed: bool = True,
    report_path: Path | None = None,
) -> dict:
    """Enqueue verified functions into `assignments.sqlite:readability_queue` for replay-gated
    LLM readability refactoring AND human-readable function/parameter/variable naming."""
    rpath = report_path or (project.root / "readable-crate" / "readability_report.json")
    if not rpath.is_file():
        run_readability_pass(project)
    rep = json.loads(rpath.read_text())
    cands = [
        c for c in rep.get("top_refactor_queue", [])
        if int(c.get("score", 100)) <= max_score or (include_unnamed and not c.get("named"))
    ][:limit]
    queued = 0
    with closing(board.connect()) as db, db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS readability_queue("
            "function TEXT PRIMARY KEY, score INTEGER, priority REAL, reason TEXT, status TEXT DEFAULT 'pending')"
        )
        for item in cands:
            tags = list(item.get("tags") or [])
            if not item.get("named"):
                tags.append("unnamed_function")
            reason = ", ".join(tags) or f"score={item.get('score')}"
            cur = db.execute(
                "INSERT OR IGNORE INTO readability_queue(function, score, priority, reason, status) "
                "VALUES(?,?,?,?, 'pending')",
                (item["function"], int(item["score"]), float(item["refactor_priority"]), reason),
            )
            if cur.rowcount:
                queued += 1
        pending_total = db.execute("SELECT COUNT(*) FROM readability_queue WHERE status='pending'").fetchone()[0]
    return dict(queued=queued, pending_total=pending_total, max_score=max_score)


def queue_early_polish_batch(
    project,
    board,
    *,
    limit: int = 250,
    max_score: int = 100,
) -> dict:
    """Fast, non-blocking readability & semantic-naming queue refill for mid-run polishing
    (triggered automatically once verified Rust coverage reaches >= 75%).

    Unlike `run_readability_pass()`, this does NOT rewrite the entire `readable-crate/`
    on disk; it harvests verified runs via `decomp_export_rs --harvest-runs`, scores
    unnamed verified functions in memory (~1-2s), and enqueues the top `limit` highest-value
    targets into `assignments.sqlite:readability_queue` with `priority < 185` (keeping
    critical `priority >= 190` audit fixes strictly ahead).
    """
    t0 = time.monotonic()
    st = project.status()
    verified_names = sorted(fn for fn, row in st.items() if row["status"] == "verified")
    if not verified_names:
        return dict(queued=0, pending_total=0, elapsed_s=0.0)

    symbol_names = load_symbol_names(project.root)
    with closing(board.connect()) as db, db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS readability_queue("
            "function TEXT PRIMARY KEY, score INTEGER, priority REAL, reason TEXT, status TEXT DEFAULT 'pending')"
        )
        already_queued = {
            r[0]
            for r in db.execute(
                "SELECT function FROM readability_queue WHERE status='pending' OR priority < 190"
            ).fetchall()
        }
        already_all = {
            r[0] for r in db.execute("SELECT function FROM readability_queue").fetchall()
        }

    # Prefer verified functions that are neither named nor yet queued for polish
    pool = [fn for fn in verified_names if fn not in symbol_names and fn not in already_queued]
    if not pool:
        with closing(board.connect()) as db:
            pending_total = db.execute(
                "SELECT COUNT(*) FROM readability_queue WHERE status='pending'"
            ).fetchone()[0]
        return dict(queued=0, pending_total=pending_total, elapsed_s=round(time.monotonic() - t0, 2))

    # Harvest candidate.rs paths via native 12-thread Rust harvester
    fast_cand_paths: dict[str, str] = {}
    rs_bin = crate_export._export_rs_bin()
    if rs_bin is not None:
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

    # Read sources & compute caller fan-in across the verified corpus
    pool_set = set(pool)
    pool_sources: dict[str, str] = {}
    fan_in: dict[str, int] = {}
    for fn in verified_names:
        cpath = fast_cand_paths.get(fn)
        src = None
        if cpath:
            try:
                src = Path(cpath).read_text(errors="ignore")
            except OSError:
                src = None
        if src is None and fn in pool_set:
            info = verifier._verified_source(project, fn)
            if info:
                src = info[1]
        if not src:
            continue
        for m in _HEX_FUNC_RE.finditer(src):
            cal = f"func_{m.group(1).upper()}"
            if cal != fn and cal in pool_set:
                fan_in[cal] = fan_in.get(cal, 0) + 1
        if fn in pool_set:
            pool_sources[fn] = src

    scored: list[tuple[float, int, str, str]] = []
    for fn, src in pool_sources.items():
        # Skip if source already carries a descriptive #[export_name = "func_XXXXXXXX"]
        if extract_symbol_naming(fn, src):
            continue
        sc = score_function_readability(fn, src)
        score = int(sc["score"])
        if score > max_score:
            continue
        fi = fan_in.get(fn, 0)
        # Keep priority strictly below 185 so critical audit fixes (>=190) stay at the front
        prio = min(184.0, round((100.0 - score) + min(35.0, math.log2(fi + 1) * 7.0) + 12.0, 1))
        tags = list(sc.get("tags") or [])
        tags.append("unnamed_function")
        if fi >= 4:
            tags.append(f"high_fan_in({fi})")
        reason = ", ".join(tags) or f"score={score}"
        scored.append((prio, score, fn, reason))

    scored.sort(key=lambda t: (-t[0], t[1], t[2]))
    chosen = scored[:limit]

    queued = 0
    with closing(board.connect()) as db, db:
        for prio, score, fn, reason in chosen:
            if fn in already_all:
                # Was previously done as a >=190 audit fix, still unnamed -> transition to polish
                cur = db.execute(
                    "UPDATE readability_queue SET score=?, priority=?, reason=?, status='pending' "
                    "WHERE function=? AND status='done' AND priority >= 190",
                    (score, prio, reason, fn),
                )
            else:
                cur = db.execute(
                    "INSERT OR IGNORE INTO readability_queue(function, score, priority, reason, status) "
                    "VALUES(?,?,?,?, 'pending')",
                    (fn, score, prio, reason),
                )
            if cur.rowcount:
                queued += 1
        pending_total = db.execute(
            "SELECT COUNT(*) FROM readability_queue WHERE status='pending'"
        ).fetchone()[0]

    return dict(
        queued=queued,
        pending_total=pending_total,
        candidates_scanned=len(pool_sources),
        elapsed_s=round(time.monotonic() - t0, 2),
    )


def _sorted_passing_runs(project_root: Path, fn_name: str) -> list[dict]:
    """Return all replay_passed/binary_verified runs for `fn_name` ordered chronologically (oldest -> newest)."""
    rdir = Path(project_root) / "runs" / fn_name
    if not rdir.is_dir():
        return []
    entries: list[tuple[int, str, Path, Path, dict]] = []
    for res_p in rdir.glob("run-*/result.json"):
        cand_p = res_p.parent / "candidate.rs"
        if not cand_p.is_file():
            continue
        try:
            st = res_p.stat()
            doc = json.loads(res_p.read_text())
        except (OSError, ValueError):
            continue
        if doc.get("verdict") not in ("replay_passed", "binary_verified"):
            continue
        entries.append((st.st_mtime_ns, res_p.parent.name, cand_p, res_p, doc))
    entries.sort(key=lambda t: (t[0], t[1]))
    out: list[dict] = []
    for mtime_ns, run_id, cand_p, _res_p, doc in entries:
        out.append(
            {
                "run": run_id,
                "verdict": doc.get("verdict", ""),
                "revision": doc.get("revision", ""),
                "mtime": round(mtime_ns / 1e9, 3),
                "cand_path": cand_p,
            }
        )
    return out


def recent_polished_summary(project_root: Path, *, limit: int = 150) -> dict:
    """Return recently renamed & polished functions/globals and queue statistics for the Polish & Rename UI tab."""
    root = Path(project_root)
    db_path = root / "assignments.sqlite"
    fn_rows: list[dict] = []
    global_rows: list[dict] = []
    stats = {
        "named_functions": 0,
        "named_globals": 0,
        "queue_pending": 0,
        "queue_done": 0,
        "audit_pending": 0,
        "audit_done": 0,
    }
    if not db_path.is_file():
        return {"stats": stats, "functions": fn_rows, "globals": global_rows}

    rq_scores: dict[str, tuple[int, str]] = {}
    with closing(sqlite3.connect(db_path, timeout=15)) as db:
        has_sn = bool(db.execute("SELECT 1 FROM sqlite_master WHERE name='symbol_names'").fetchone())
        has_rq = bool(db.execute("SELECT 1 FROM sqlite_master WHERE name='readability_queue'").fetchone())
        if has_rq:
            for st_val, is_aud, cnt in db.execute(
                "SELECT status, CASE WHEN priority >= 190 THEN 1 ELSE 0 END, COUNT(*) "
                "FROM readability_queue GROUP BY 1, 2"
            ).fetchall():
                if is_aud:
                    if st_val == "pending":
                        stats["audit_pending"] = int(cnt)
                    elif st_val == "done":
                        stats["audit_done"] = int(cnt)
                else:
                    if st_val == "pending":
                        stats["queue_pending"] = int(cnt)
                    elif st_val == "done":
                        stats["queue_done"] = int(cnt)
            for rfn, rsc, rrea in db.execute(
                "SELECT function, score, reason FROM readability_queue WHERE priority < 190"
            ).fetchall():
                rq_scores[str(rfn)] = (int(rsc or 0), str(rrea or ""))

        if has_sn:
            stats["named_functions"] = int(
                db.execute("SELECT COUNT(*) FROM symbol_names WHERE function LIKE 'func_%'").fetchone()[0]
            )
            stats["named_globals"] = int(
                db.execute("SELECT COUNT(*) FROM symbol_names WHERE function LIKE 'D_%'").fetchone()[0]
            )
            raw_fns = db.execute(
                "SELECT function, readable_name, module, summary, param_names, updated "
                "FROM symbol_names WHERE function LIKE 'func_%' "
                "ORDER BY updated DESC LIMIT ?",
                (max(1, min(int(limit), 500)),),
            ).fetchall()
            for fn, rname, mod, summary, pjson, upd in raw_fns:
                try:
                    params = json.loads(pjson or "[]")
                except ValueError:
                    params = []
                before_score = rq_scores[fn][0] if fn in rq_scores else None
                issues = rq_scores[fn][1] if fn in rq_scores else ""
                after_score = None
                passing = _sorted_passing_runs(root, fn)
                has_prev = len(passing) >= 2
                if passing:
                    try:
                        latest_src = passing[-1]["cand_path"].read_text(errors="ignore")
                        after_score = int(score_function_readability(fn, latest_src)["score"])
                        if before_score is None and len(passing) >= 2:
                            prev_src = passing[-2]["cand_path"].read_text(errors="ignore")
                            before_score = int(score_function_readability(fn, prev_src)["score"])
                    except OSError:
                        pass
                fn_rows.append(
                    {
                        "function": fn,
                        "readable_name": rname,
                        "module": mod or "",
                        "summary": summary or "",
                        "param_names": params,
                        "updated": float(upd or 0.0),
                        "before_score": before_score,
                        "after_score": after_score,
                        "issues": issues,
                        "has_previous": has_prev,
                        "passing_runs": len(passing),
                    }
                )

            raw_globs = db.execute(
                "SELECT function, readable_name, module, summary, updated "
                "FROM symbol_names WHERE function LIKE 'D_%' "
                "ORDER BY updated DESC LIMIT 120"
            ).fetchall()
            for sym, rname, mod, summary, upd in raw_globs:
                global_rows.append(
                    {
                        "symbol": sym,
                        "readable_name": rname,
                        "module": mod or "",
                        "summary": summary or "",
                        "updated": float(upd or 0.0),
                    }
                )

    return {"stats": stats, "functions": fn_rows, "globals": global_rows}


def polish_diff(
    project_root: Path,
    function: str,
    *,
    before_run: str | None = None,
    after_run: str | None = None,
) -> dict:
    """Return previous verified source vs latest renamed/polished verified source for `function`."""
    if not re.fullmatch(r"func_[0-9A-Fa-f]{8}", function or ""):
        raise ValueError(f"Invalid function symbol: {function!r}")
    fn = f"func_{function[5:].upper()}"
    root = Path(project_root)
    passing = _sorted_passing_runs(root, fn)
    if not passing:
        raise ValueError(f"No verified runs found for {fn}")

    by_id = {p["run"]: p for p in passing}
    after = by_id.get(after_run) if after_run else passing[-1]
    if after is None:
        raise ValueError(f"Unknown run {after_run!r} for {fn}")

    before = by_id.get(before_run) if before_run else None
    if before is None:
        after_idx = passing.index(after)
        earlier = passing[:after_idx]
        if earlier:
            # Prefer the most recent earlier verified run that did NOT yet carry a semantic rename
            for cand in reversed(earlier):
                try:
                    csrc = cand["cand_path"].read_text(errors="ignore")
                except OSError:
                    continue
                if not extract_symbol_naming(fn, csrc):
                    before = cand
                    break
            if before is None:
                before = earlier[-1]

    after_src = after["cand_path"].read_text(errors="ignore")
    after_sc = score_function_readability(fn, after_src)
    before_src = before["cand_path"].read_text(errors="ignore") if before else ""
    before_sc = score_function_readability(fn, before_src) if before else None

    sym_meta = load_symbol_names(root).get(fn) or extract_symbol_naming(fn, after_src) or {}
    return {
        "function": fn,
        "readable_name": sym_meta.get("readable_name", ""),
        "module": sym_meta.get("module", ""),
        "summary": sym_meta.get("summary", ""),
        "param_names": sym_meta.get("param_names", []),
        "updated": sym_meta.get("updated", after["mtime"]),
        "before": (
            {
                "run": before["run"],
                "verdict": before["verdict"],
                "mtime": before["mtime"],
                "lines": len(before_src.splitlines()),
                "score": int(before_sc["score"]),
                "tags": list(before_sc.get("tags") or []),
                "source": before_src,
            }
            if before
            else None
        ),
        "after": {
            "run": after["run"],
            "verdict": after["verdict"],
            "mtime": after["mtime"],
            "lines": len(after_src.splitlines()),
            "score": int(after_sc["score"]),
            "tags": list(after_sc.get("tags") or []),
            "source": after_src,
        },
        "runs": [
            {"run": p["run"], "verdict": p["verdict"], "mtime": p["mtime"]}
            for p in passing
        ],
    }
