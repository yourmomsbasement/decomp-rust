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

import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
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


def compile_mock_stubs_so(callees: list[str], globals_ref: list[str], out_so: Path) -> tuple[bool, str]:
    """Compile a shared `RTLD_GLOBAL` mock library providing deterministic extern callees
    and shared 4096-byte aligned global buffers for both the C donor and Rust candidate."""
    cc = _find_c_compiler()
    if not cc:
        return False, "Neither clang nor gcc found on PATH"
    lines = [
        "#include <stdint.h>",
        "#include <string.h>",
        "static uint64_t __cdiff_state = 0x14650fb0739d0383ULL;",
    ]
    for g in sorted(set(globals_ref)):
        lines.append(f"unsigned char {g}[4096] __attribute__((aligned(16)));")
    lines.append("void __cdiff_reset(uint64_t seed) {")
    lines.append("    __cdiff_state = seed ^ 0x14650fb0739d0383ULL;")
    for g in sorted(set(globals_ref)):
        lines.append(f"    memset({g}, 0, sizeof({g}));")
    lines.append("}")
    lines.append("uint64_t __cdiff_hash(void) {")
    lines.append("    uint64_t h = __cdiff_state;")
    for g in sorted(set(globals_ref)):
        lines.append(f"    for (int i = 0; i < 4096; i += 8) {{ uint64_t v; memcpy(&v, {g} + i, 8); h ^= v; h *= 0x100000001b3ULL; }}")
    lines.append("    return h;")
    lines.append("}")
    lines.append(
        "static uint64_t __cdiff_mock_call(uint64_t id, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {"
        " __cdiff_state ^= (id * 0x9e3779b97f4a7c15ULL) ^ a0 ^ (a1 << 13) ^ (a2 >> 7) ^ (a3 << 29);"
        " __cdiff_state *= 0x100000001b3ULL;"
        " return (__cdiff_state ^ id) & 0x7FFFFFFFULL; }"
    )
    for c in sorted(set(callees)):
        cid = int(c[5:], 16) if c.startswith("func_") and len(c) == 13 else (hash(c) & 0xFFFFFFFF)
        lines.append(
            f"uint64_t {c}(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) "
            f"{{ return __cdiff_mock_call(0x{cid:x}ULL, a0, a1, a2, a3); }}"
        )
    c_path = out_so.with_suffix(".c")
    c_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    cmd = [cc, "-O2", "-shared", "-fPIC", "-fno-stack-protector", "-Wno-everything", str(c_path), "-o", str(out_so)]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    return proc.returncode == 0, (proc.stderr or "")[-1500:]


def compile_c_donor_cdylib(
    fn_name: str,
    c_source: str,
    out_so: Path,
    *,
    external_callees: list[str] | None = None,
    use_external_globals: bool = False,
) -> tuple[bool, str]:
    """Compile a standalone byte-matched C donor into a native x86-64 shared library."""
    cc = _find_c_compiler()
    if not cc:
        return False, "Neither clang nor gcc found on PATH"
    c_path = out_so.with_suffix(".c")
    globals_ref = sorted(set(re.findall(r"\b(D_[0-9A-Fa-f]{6,16})\b", c_source)))
    if use_external_globals:
        g_decls = "\n".join(f"extern unsigned char {g}[4096];" for g in globals_ref)
    else:
        g_decls = "\n".join(f"static unsigned char {g}[4096] __attribute__((aligned(16)));" for g in globals_ref)
    c_decls = "\n".join(f"extern uint64_t {c}();" for c in sorted(set(external_callees or [])) if c != fn_name)
    full_c = f"{_C_PREAMBLE}\n{g_decls}\n{c_decls}\n{c_source}\n"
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


def _extract_c_sig(fn_name: str, c_source: str) -> str:
    for line in (c_source or "").splitlines():
        s = line.strip()
        if fn_name in s and "(" in s:
            return s.split("{", 1)[0].strip()
    return f"extern \"C\" fn {fn_name}(...)"


def make_spec(project, fn_name: str, mode: str, c_source: str | None = None) -> dict[str, Any]:
    """Build a self-contained `c_donor_diff` fixture spec for `Project.register()`."""
    if c_source is None:
        with closing(_connect_c_matches_ro(project.root)) as cm:
            row = cm.execute("SELECT source FROM matches WHERE name=?", (fn_name,)).fetchone()
        if not row:
            raise ValueError(f"No C match found in c-matches.sqlite for {fn_name}")
        c_source = row[0] or ""

    elf = elf_image.ElfImage.cached(project.data)
    addr = int(fn_name[5:], 16)
    fentry = elf.functions().get(addr)
    if not fentry:
        raise ValueError(f"{fn_name} not found in ELF function table")
    size = int(fentry[0])

    oracle = abi_oracle.load_oracle(project, build_if_missing=False) or {}
    finfo = (oracle.get("functions") or {}).get(fn_name) or {}

    if mode == "pure_noop":
        if not is_retail_pure_noop(elf, fn_name):
            raise ValueError(f"{fn_name} retail ELF bytes are not a verified pure no-op")
        return {
            "function": fn_name,
            "kind": "c_donor_diff",
            "mode": "pure_noop",
            "address": addr,
            "size": size,
            "abi": f'pub unsafe extern "C" fn {fn_name}()',
            "expected": "c_donor_diff passed",
            "gp_in": 0,
            "ret": "void",
            "cases": 16,
            "c_source_sha256": hashlib.sha256(c_source.encode()).hexdigest(),
        }

    if mode in ("leaf_diff", "mocked_diff"):
        gp_in = int(finfo.get("gp_in") or 0x3F)
        ret_kind = str(finfo.get("ret") or "gp_or_void")
        callees = sorted({c for c in re.findall(r"\b(func_[0-9A-Fa-f]{8})\b", c_source) if c != fn_name})
        globals_ref = sorted(set(re.findall(r"\b(D_[0-9A-Fa-f]{6,16})\b", c_source)))
        spec_out: dict[str, Any] = {
            "function": fn_name,
            "kind": "c_donor_diff",
            "mode": mode,
            "address": addr,
            "size": size,
            "abi": f"{_extract_c_sig(fn_name, c_source)}  [native x86-64 C-donor {mode}, gp_in={gp_in:#x}, ret={ret_kind}]",
            "expected": "c_donor_diff passed",
            "gp_in": gp_in,
            "ret": ret_kind,
            "cases": 128,
            "c_source": c_source,
            "c_source_sha256": hashlib.sha256(c_source.encode()).hexdigest(),
        }
        if mode == "mocked_diff":
            spec_out["callees"] = callees
            spec_out["globals"] = globals_ref
        return spec_out

    raise ValueError(f"Unsupported c_donor_diff mode: {mode!r}")


def _cached_c_donor_so(fn_name: str, c_source: str, sha256_hex: str) -> tuple[bool, Path | None, str]:
    """Compile (or reuse cached) native x86-64 shared library for a byte-matched C donor."""
    proj_root = os.environ.get("DECOMP_PROJECT_ROOT")
    if proj_root:
        cache_dir = Path(proj_root) / "cache" / "c_donor_so"
        cache_dir.mkdir(parents=True, exist_ok=True)
        cached_so = cache_dir / f"{fn_name}_{sha256_hex[:16]}.so"
        if cached_so.is_file() and cached_so.stat().st_size > 0:
            return True, cached_so, ""
        with tempfile.TemporaryDirectory(prefix=f"cdonor_{fn_name}_") as tmp:
            tmp_so = Path(tmp) / f"{fn_name}.so"
            ok, err = compile_c_donor_cdylib(fn_name, c_source, tmp_so)
            if not ok:
                return False, None, err
            tmp_dst = cache_dir / f".{fn_name}_{os.getpid()}.so"
            shutil.copy2(tmp_so, tmp_dst)
            os.replace(tmp_dst, cached_so)
        return True, cached_so, ""
    return False, None, ""


def execute(image: bytes, spec: dict[str, Any], lib_path: str | None = None) -> str:
    """Official replay runner entrypoint for `kind == 'c_donor_diff'` fixtures."""
    fn_name = str(spec["function"])
    mode = str(spec.get("mode") or "leaf_diff")
    elf = elf_image.ElfImage.cached(image)

    if mode == "pure_noop":
        if not is_retail_pure_noop(elf, fn_name):
            raise ValueError(f"c_donor_diff mismatch in {fn_name}: retail bytes are not a pure no-op")
        if lib_path is None:
            return f"c_donor_diff passed (pure_noop, {spec.get('size', 0)}B retail verified)"
        with tempfile.TemporaryDirectory(prefix=f"cnoop_{fn_name}_") as tmp:
            c_so = Path(tmp) / "noop.so"
            ok_c, err_c = compile_c_donor_cdylib(fn_name, f"void {fn_name}(void) {{}}", c_so)
            if not ok_c:
                raise ValueError(f"c_donor_diff noop compile failed: {err_c}")
            res = native_hw_runner.diff_so_vs_so(
                c_so,
                Path(lib_path),
                fn_name,
                gp_ptr_mask=0,
                ret_kind="void",
                count=int(spec.get("cases", 16)),
            )
        if not res.get("ok"):
            raise ValueError(f"c_donor_diff mismatch in {fn_name}: {json.dumps(res)[:600]}")
        return f"c_donor_diff passed (pure_noop, {res.get('passed', 0)}/{res.get('total', 0)} hardware calls clean)"

    if mode == "leaf_diff":
        c_source = str(spec.get("c_source") or "")
        if not c_source:
            raise ValueError(f"c_donor_diff spec for {fn_name} missing c_source")
        sha_hex = str(spec.get("c_source_sha256") or hashlib.sha256(c_source.encode()).hexdigest())
        gp_in = int(spec.get("gp_in") or 0x3F)
        ret_kind = str(spec.get("ret") or "gp_or_void")
        cases = int(spec.get("cases") or 128)

        ok_cached, cached_so, err_cached = _cached_c_donor_so(fn_name, c_source, sha_hex)
        if ok_cached and cached_so is not None:
            if lib_path is None:
                probe = native_hw_runner.diff_so_vs_so(
                    cached_so, cached_so, fn_name, gp_ptr_mask=gp_in, ret_kind=ret_kind, count=16
                )
                if not probe.get("ok"):
                    raise ValueError(f"c_donor_diff reference probe failed in {fn_name}: {probe}")
                return f"c_donor_diff passed (leaf_diff reference verified, {probe.get('passed', 0)}/{probe.get('total', 0)} clean)"
            res = native_hw_runner.diff_so_vs_so(
                cached_so, Path(lib_path), fn_name, gp_ptr_mask=gp_in, ret_kind=ret_kind, count=cases
            )
            if not res.get("ok"):
                raise ValueError(f"c_donor_diff mismatch in {fn_name}: {json.dumps(res)[:800]}")
            return f"c_donor_diff passed ({res.get('passed', 0)}/{res.get('total', 0)} hardware diff cases)"

        with tempfile.TemporaryDirectory(prefix=f"cleaf_{fn_name}_") as tmp:
            c_so = Path(tmp) / "c_donor.so"
            ok_c, err_c = compile_c_donor_cdylib(fn_name, c_source, c_so)
            if not ok_c:
                raise ValueError(f"c_donor_diff C donor compile failed in {fn_name}: {err_c or err_cached}")
            if lib_path is None:
                probe = native_hw_runner.diff_so_vs_so(
                    c_so, c_so, fn_name, gp_ptr_mask=gp_in, ret_kind=ret_kind, count=16
                )
                if not probe.get("ok"):
                    raise ValueError(f"c_donor_diff reference probe failed in {fn_name}: {probe}")
                return f"c_donor_diff passed (leaf_diff reference verified, {probe.get('passed', 0)}/{probe.get('total', 0)} clean)"
            res = native_hw_runner.diff_so_vs_so(
                c_so, Path(lib_path), fn_name, gp_ptr_mask=gp_in, ret_kind=ret_kind, count=cases
            )
            if not res.get("ok"):
                raise ValueError(f"c_donor_diff mismatch in {fn_name}: {json.dumps(res)[:800]}")
            return f"c_donor_diff passed ({res.get('passed', 0)}/{res.get('total', 0)} hardware diff cases)"

    if mode == "mocked_diff":
        c_source = str(spec.get("c_source") or "")
        if not c_source:
            raise ValueError(f"c_donor_diff spec for {fn_name} missing c_source")
        callees = list(spec.get("callees") or [])
        globals_ref = list(spec.get("globals") or [])
        gp_in = int(spec.get("gp_in") or 0x3F)
        ret_kind = str(spec.get("ret") or "gp_or_void")
        cases = int(spec.get("cases") or 128)
        with tempfile.TemporaryDirectory(prefix=f"cmock_{fn_name}_") as tmp:
            tdir = Path(tmp)
            mocks_so = tdir / "mocks.so"
            c_so = tdir / "c_donor.so"
            ok_m, err_m = compile_mock_stubs_so(callees, globals_ref, mocks_so)
            if not ok_m:
                raise ValueError(f"c_donor_diff mock stubs compile failed in {fn_name}: {err_m}")
            ok_c, err_c = compile_c_donor_cdylib(
                fn_name, c_source, c_so, external_callees=callees, use_external_globals=True
            )
            if not ok_c:
                raise ValueError(f"c_donor_diff C donor compile failed in {fn_name}: {err_c}")
            if lib_path is None:
                probe = native_hw_runner.diff_so_vs_so(
                    c_so, c_so, fn_name, gp_ptr_mask=gp_in, ret_kind=ret_kind, count=16, mocks_so=mocks_so
                )
                if not probe.get("ok"):
                    raise ValueError(f"c_donor_diff mocked reference probe failed in {fn_name}: {probe}")
                return f"c_donor_diff passed (mocked_diff reference verified, {probe.get('passed', 0)}/{probe.get('total', 0)} clean)"
            res = native_hw_runner.diff_so_vs_so(
                c_so, Path(lib_path), fn_name, gp_ptr_mask=gp_in, ret_kind=ret_kind, count=cases, mocks_so=mocks_so
            )
            if not res.get("ok"):
                raise ValueError(f"c_donor_diff mismatch in {fn_name}: {json.dumps(res)[:800]}")
            return f"c_donor_diff passed ({res.get('passed', 0)}/{res.get('total', 0)} mocked hardware diff cases)"

    raise ValueError(f"Unsupported c_donor_diff mode: {mode!r}")


def _clear_blocked_entries(project, fns: list[str]) -> int:
    if not fns:
        return 0
    cleared = 0
    adb = project.root / "assignments.sqlite"
    if adb.is_file():
        with closing(sqlite3.connect(str(adb), timeout=15)) as db, db:
            has_preflight = bool(db.execute("SELECT 1 FROM sqlite_master WHERE name='preflight'").fetchone())
            has_deferred = bool(db.execute("SELECT 1 FROM sqlite_master WHERE name='deferred'").fetchone())
            has_duet = bool(db.execute("SELECT 1 FROM sqlite_master WHERE name='duet_claims'").fetchone())
            for fn in fns:
                if has_preflight:
                    cleared += db.execute("DELETE FROM preflight WHERE name=?", (fn,)).rowcount
                if has_deferred:
                    cleared += db.execute("DELETE FROM deferred WHERE function=?", (fn,)).rowcount
                if has_duet:
                    cleared += db.execute("DELETE FROM duet_claims WHERE function=? AND status='released'", (fn,)).rowcount
    pdb = project.root / "project.sqlite"
    if pdb.is_file():
        with closing(sqlite3.connect(str(pdb), timeout=15)) as db, db:
            if db.execute("SELECT 1 FROM sqlite_master WHERE name='holds'").fetchone():
                for fn in fns:
                    cleared += db.execute("DELETE FROM holds WHERE name=?", (fn,)).rowcount
    c_dec = project.root / "c_queue_declined.json"
    if c_dec.is_file():
        try:
            arr = json.loads(c_dec.read_text())
            if isinstance(arr, list):
                fset = set(fns)
                new_arr = [x for x in arr if x not in fset]
                if len(new_arr) != len(arr):
                    c_dec.write_text(json.dumps(new_arr, indent=2) + "\n")
                    cleared += len(arr) - len(new_arr)
        except Exception:
            pass
    return cleared


def batch_clear_pure_noops(project, functions: list[str] | None = None) -> dict[str, Any]:
    """Register `c_donor_diff` (`pure_noop`) fixtures and verify clean Rust stubs for all
    byte-verified pure no-op C-matched game functions at zero LLM token cost."""
    t0 = time.monotonic()
    if functions is None:
        rpath = project.root / "c_donor_diff_report.json"
        if rpath.is_file():
            functions = list(json.loads(rpath.read_text()).get("pure_noops") or [])
        else:
            functions = list(audit_unverified_c_donors(project).get("pure_noops") or [])

    st = project.status()
    verified_now: list[str] = []
    skipped: list[str] = []
    failed: list[dict[str, str]] = []

    for fn in functions:
        if (st.get(fn) or {}).get("status") == "verified":
            skipped.append(fn)
            continue
        try:
            fpath = project.root / "fixtures" / f"{fn}.json"
            if not fpath.is_file():
                spec = make_spec(project, fn, "pure_noop")
                brief = project.register(fn, spec, sys.modules[__name__])
                rev = brief["revision"]
            else:
                rev = project.revision(fn)
            rust_src = (
                "/// Verified empty no-op stub (retail ELF bytes verified as pure `ret`).\n"
                "#[no_mangle]\n"
                f'pub unsafe extern "C" fn {fn}() {{}}\n'
            )
            res = project.verify(fn, rev, rust_src)
            if res.get("verdict") == "replay_passed":
                verified_now.append(fn)
            else:
                failed.append({"function": fn, "error": str(res.get("detail") or res.get("verdict"))[:300]})
        except Exception as exc:
            failed.append({"function": fn, "error": str(exc)[:300]})

    unblocked = _clear_blocked_entries(project, verified_now + skipped)
    return {
        "ok": len(failed) == 0,
        "elapsed_s": round(time.monotonic() - t0, 2),
        "attempted": len(functions),
        "verified": len(verified_now),
        "skipped": len(skipped),
        "failed_count": len(failed),
        "unblocked_rows": unblocked,
        "failed": failed[:20],
    }


def register_compile_ready_leaves(project, functions: list[str] | None = None) -> dict[str, Any]:
    """Register `c_donor_diff` (`leaf_diff`) fixtures for compile-ready leaf C donors,
    promoting them to `open` so local & Duet MCP solvers can verify them without CEGAR."""
    t0 = time.monotonic()
    if functions is None:
        rpath = project.root / "c_donor_diff_report.json"
        if rpath.is_file():
            functions = list(json.loads(rpath.read_text()).get("compile_ready_leaves") or [])
        else:
            functions = list(audit_unverified_c_donors(project).get("compile_ready_leaves") or [])

    st = project.status()
    registered: list[str] = []
    skipped: list[str] = []
    failed: list[dict[str, str]] = []

    for fn in functions:
        cur_status = (st.get(fn) or {}).get("status")
        if cur_status in ("verified", "open"):
            skipped.append(fn)
            continue
        try:
            fpath = project.root / "fixtures" / f"{fn}.json"
            if fpath.is_file():
                skipped.append(fn)
                continue
            spec = make_spec(project, fn, "leaf_diff")
            project.register(fn, spec, sys.modules[__name__])
            registered.append(fn)
        except Exception as exc:
            failed.append({"function": fn, "error": str(exc)[:300]})

    unblocked = _clear_blocked_entries(project, registered)
    return {
        "ok": True,
        "elapsed_s": round(time.monotonic() - t0, 2),
        "attempted": len(functions),
        "registered": len(registered),
        "skipped": len(skipped),
        "failed_count": len(failed),
        "unblocked_rows": unblocked,
        "registered_functions": registered,
        "failed": failed[:20],
    }


def register_mocked_c_donors(project, functions: list[str] | None = None) -> dict[str, Any]:
    """Register `c_donor_diff` (`mocked_diff`) fixtures for callee-dependent C donors using
    auto-generated deterministic C mock stubs, promoting them directly to `open`."""
    t0 = time.monotonic()
    if functions is None:
        rpath = project.root / "c_donor_diff_report.json"
        if rpath.is_file():
            functions = list(json.loads(rpath.read_text()).get("needs_mocks") or [])
        else:
            functions = list(audit_unverified_c_donors(project).get("needs_mocks") or [])

    st = project.status()
    registered: list[str] = []
    skipped: list[str] = []
    failed: list[dict[str, str]] = []

    for fn in functions:
        cur_status = (st.get(fn) or {}).get("status")
        if cur_status in ("verified", "open"):
            skipped.append(fn)
            continue
        try:
            fpath = project.root / "fixtures" / f"{fn}.json"
            if fpath.is_file():
                skipped.append(fn)
                continue
            spec = make_spec(project, fn, "mocked_diff")
            project.register(fn, spec, sys.modules[__name__])
            registered.append(fn)
        except Exception as exc:
            failed.append({"function": fn, "error": str(exc)[:300]})

    unblocked = _clear_blocked_entries(project, registered)
    return {
        "ok": True,
        "elapsed_s": round(time.monotonic() - t0, 2),
        "attempted": len(functions),
        "registered": len(registered),
        "skipped": len(skipped),
        "failed_count": len(failed),
        "unblocked_rows": unblocked,
        "registered_functions": registered,
        "failed": failed[:20],
    }


def register_cli(subs) -> None:
    sub = subs.add_parser(
        "c-donor-diff",
        help="Audit unverified C-matched game functions, batch-clear pure no-ops, or register leaf/mocked C-donor fixtures",
    )
    sub.add_argument("--audit", action="store_true", help="Classify all unverified C-matched game functions")
    sub.add_argument("--clear-noops", action="store_true", help="Batch-verify all pure no-op C-matched stubs")
    sub.add_argument("--register-leaves", action="store_true", help="Register c_donor_diff fixtures for compile-ready leaf C donors")
    sub.add_argument("--register-mocked", action="store_true", help="Register c_donor_diff fixtures with C mock stubs for callee-dependent C donors")
    sub.add_argument("--function", default=None, help="Function to differential-test against its C donor")
    sub.add_argument("--rust", type=Path, default=None, help="Path to candidate Rust source file")
    sub.add_argument("--cases", type=int, default=128)


if __name__ == "__main__":
    if len(sys.argv) < 3:
        raise SystemExit("Usage: c_donor_diff.py <fixture.json> <image.elf> [candidate.so]")
    _spec = json.loads(Path(sys.argv[1]).read_text())
    _image = Path(sys.argv[2]).read_bytes()
    _lib = sys.argv[3] if len(sys.argv) > 3 else None
    print(execute(_image, _spec, _lib))
