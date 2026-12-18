"""Direct C-Donor Native Differential Verifier (`c_donor_diff.py`).

For blocked/no-fixture functions that ALREADY have 100% byte-matched C source in
`.decomp-rust/c-matches.sqlite` (opened strictly read-only `?mode=ro`):
  1. Classifies trivial empty `void func_XXXXXXXX(void){}` stubs and verifies
     their retail ELF bytes are genuinely pure no-op `ret` sequences.
  2. Compiles non-trivial C donors natively with `clang -O2 -shared -fPIC`
     (fallback `gcc`) and differential-tests candidate Rust `.so` exports
     directly against the compiled C donor on host x86-64 silicon via
     `native_hw_runner.diff_so_vs_so` (128 hardware cases, zero Unicorn).

Zero edits to frozen runner files -> zero revision drift.
"""
from __future__ import annotations

import json
import re
import shutil
import sqlite3
import subprocess
import tempfile
import time
from contextlib import closing
from pathlib import Path
from typing import Any

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

from . import abi_oracle, elf_image, native_hw_runner

_EMPTY_VOID_C_RE = re.compile(
    r"^(?:__attribute__\s*\(\([^)]*\)\)\s*)*void\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*(?:void)?\s*\)\s*\{\s*\}$"
)
_C_PREAMBLE = """#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <math.h>
#include <immintrin.h>
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32; typedef uint64_t u64;
typedef int8_t s8; typedef int16_t s16; typedef int32_t s32; typedef int64_t s64;
typedef float f32; typedef double f64;
"""


def _connect_c_matches_ro(root: Path) -> sqlite3.Connection:
    p = Path(root) / "c-matches.sqlite"
    if not p.is_file():
        raise FileNotFoundError(f"c-matches.sqlite not found: {p}")
    return sqlite3.connect(f"file:{p.resolve()}?mode=ro", uri=True)


def is_retail_pure_noop(elf: elf_image.ElfImage, fn_name: str) -> bool:
    """Verify retail ELF bytes at `fn_name` execute nothing observable before `ret`."""
    addr = int(fn_name[5:], 16)
    fentry = elf.functions().get(addr)
    if not fentry:
        return False
    sz = int(fentry[0])
    if sz <= 0 or sz > 32:
        return False
    raw = elf.read(addr, sz)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    insns = list(md.disasm(raw, addr))
    if not insns:
        return False
    allowed = {"nop", "ret", "push", "pop", "mov", "endbr64"}
    saw_ret = False
    for i in insns:
        m = i.mnemonic.lower()
        if m == "ret":
            saw_ret = True
            break
        if m not in allowed:
            return False
        if m == "mov" and (i.op_str or "").lower() != "rbp, rsp":
            return False
    return saw_ret


def _find_c_compiler() -> str | None:
    for cc in ("clang", "gcc"):
        p = shutil.which(cc)
        if p:
            return p
    return None


def compile_c_donor_cdylib(fn_name: str, c_source: str, out_so: Path) -> tuple[bool, str]:
    """Compile a standalone byte-matched C donor into a native x86-64 shared library."""
    cc = _find_c_compiler()
    if not cc:
        return False, "Neither clang nor gcc found on PATH"
    c_path = out_so.with_suffix(".c")
    # Provide dummy definitions for any referenced D_XXXXXXXX globals so leaf C donors link cleanly
    globals_ref = sorted(set(re.findall(r"\b(D_[0-9A-Fa-f]{6,16})\b", c_source)))
    g_decls = "\n".join(f"static unsigned char {g}[4096] __attribute__((aligned(16)));" for g in globals_ref)
    full_c = f"{_C_PREAMBLE}\n{g_decls}\n{c_source}\n"
    c_path.write_text(full_c, encoding="utf-8")
    cmd = [
        cc,
        "-O2",
        "-shared",
        "-fPIC",
        "-fno-stack-protector",
        "-mavx2",
        "-mfma",
        "-Wno-everything",
        str(c_path),
        "-o",
        str(out_so),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    return proc.returncode == 0, (proc.stderr or "")[-1500:]


def diff_rust_vs_c_donor(
    project,
    fn_name: str,
    rust_source: str,
    *,
    count: int = 128,
) -> dict[str, Any]:
    """Compile byte-matched C donor + candidate Rust and run 128 native x86-64 hardware diff cases."""
    with closing(_connect_c_matches_ro(project.root)) as cm:
        row = cm.execute("SELECT source FROM matches WHERE name=?", (fn_name,)).fetchone()
    if not row:
        return {"ok": False, "function": fn_name, "error": "No C match found in c-matches.sqlite"}
    c_source = row[0]

    oracle = abi_oracle.load_oracle(project, build_if_missing=False) or {}
    finfo = (oracle.get("functions") or {}).get(fn_name) or {}
    gp_in = int(finfo.get("gp_in") or 0x3F)
    ret_kind = str(finfo.get("ret") or "gp_or_void")

    with tempfile.TemporaryDirectory(prefix=f"cdiff_{fn_name}_") as tmp:
        tdir = Path(tmp)
        c_so = tdir / "c_donor.so"
        r_so = tdir / "rust_cand.so"
        ok_c, err_c = compile_c_donor_cdylib(fn_name, c_source, c_so)
        if not ok_c:
            return {"ok": False, "function": fn_name, "stage": "compile_c", "error": err_c}
        ok_r, err_r = native_hw_runner.compile_rust_cdylib(rust_source, r_so)
        if not ok_r:
            return {"ok": False, "function": fn_name, "stage": "compile_rust", "error": err_r}
        res = native_hw_runner.diff_so_vs_so(
            c_so, r_so, fn_name, gp_ptr_mask=gp_in, ret_kind=ret_kind, count=count
        )
        return {"function": fn_name, **res}


def audit_unverified_c_donors(project) -> dict[str, Any]:
    """Classify all unverified no-fixture C-matched game functions into verified pure no-ops
    vs compile-ready leaf C donors vs callee-dependent C donors, saving `c_donor_diff_report.json`."""
    t0 = time.monotonic()
    st = project.status()
    verified = {fn for fn, info in st.items() if info.get("status") == "verified"}
    open_fns = {fn for fn, info in st.items() if info.get("status") == "open"}
    elf = elf_image.ElfImage.cached(project.data)

    pure_noops: list[str] = []
    compile_ready_leaves: list[str] = []
    needs_mocks: list[str] = []

    with closing(_connect_c_matches_ro(project.root)) as cm:
        rows = cm.execute("SELECT name, source FROM matches").fetchall()

    with tempfile.TemporaryDirectory(prefix="cdiff_audit_") as tmp:
        tdir = Path(tmp)
        for fn, src in rows:
            if fn in verified or fn in open_fns:
                continue
            if not (fn.startswith("func_") and int(fn[5:], 16) < 0x980000):
                continue
            compact = re.sub(r"\s+", " ", (src or "").strip())
            if _EMPTY_VOID_C_RE.fullmatch(compact) and is_retail_pure_noop(elf, fn):
                pure_noops.append(fn)
                continue
            # Check if C donor references any external func_XXXXXXXX callees
            callees = {c for c in re.findall(r"\b(func_[0-9A-Fa-f]{8})\b", src or "") if c != fn}
            if callees:
                needs_mocks.append(fn)
                continue
            ok_c, _ = compile_c_donor_cdylib(fn, src or "", tdir / f"{fn}.so")
            if ok_c:
                compile_ready_leaves.append(fn)
            else:
                needs_mocks.append(fn)

    report = {
        "ok": True,
        "elapsed_s": round(time.monotonic() - t0, 2),
        "pure_noop_count": len(pure_noops),
        "compile_ready_leaf_count": len(compile_ready_leaves),
        "needs_mocks_count": len(needs_mocks),
        "pure_noops": sorted(pure_noops),
        "compile_ready_leaves": sorted(compile_ready_leaves),
        "needs_mocks": sorted(needs_mocks),
    }
    (project.root / "c_donor_diff_report.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


def register_cli(subs) -> None:
    sub = subs.add_parser(
        "c-donor-diff",
        help="Audit unverified C-matched game functions or differential-test a Rust file against its byte-matched C donor",
    )
    sub.add_argument("--audit", action="store_true", help="Classify all unverified C-matched game functions")
    sub.add_argument("--function", default=None, help="Function to differential-test against its C donor")
    sub.add_argument("--rust", type=Path, default=None, help="Path to candidate Rust source file")
    sub.add_argument("--cases", type=int, default=128)
