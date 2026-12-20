"""Native x86-64 Hardware Differential Runner (`libnative_runner.so`).

Bypasses Unicorn/VEX instruction decoding completely by executing retail x86-64
machine code and compiled Rust `.so` exports directly on host x86-64 silicon
(full AVX/AVX2/FMA3/BMI2/IEEE-754) with `sigaltstack` + `sigsetjmp` fault
isolation and microsecond timeout enforcement.

Zero edits to frozen runner files -> zero revision drift.
"""
from __future__ import annotations

import ctypes
import json
import os
import random
import struct
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from . import abi_oracle, elf_image, polish_linker

_PKG_DIR = Path(__file__).resolve().parent
_LIB_PATH = _PKG_DIR / "libnative_runner.so"


class NativeCallState(ctypes.Structure):
    _fields_ = [
        ("gp_in", ctypes.c_uint64 * 6),
        ("xmm_in", (ctypes.c_uint8 * 16) * 8),
        ("rax_out", ctypes.c_uint64),
        ("rdx_out", ctypes.c_uint64),
        ("xmm0_out", ctypes.c_uint8 * 16),
        ("xmm1_out", ctypes.c_uint8 * 16),
        ("signal_caught", ctypes.c_int32),
        ("_pad", ctypes.c_uint32),
        ("fault_addr", ctypes.c_uint64),
    ]


_LIB_CACHE: ctypes.CDLL | None = None


def load_native_lib() -> ctypes.CDLL:
    global _LIB_CACHE
    if _LIB_CACHE is not None:
        return _LIB_CACHE
    if not _LIB_PATH.is_file():
        raise FileNotFoundError(f"libnative_runner.so not found at {_LIB_PATH}")
    lib = ctypes.CDLL(str(_LIB_PATH))
    lib.native_alloc_rx.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    lib.native_alloc_rx.restype = ctypes.c_void_p
    lib.native_alloc_rw.argtypes = [ctypes.c_size_t]
    lib.native_alloc_rw.restype = ctypes.c_void_p
    lib.native_free_mem.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    lib.native_free_mem.restype = None
    lib.native_call.argtypes = [ctypes.c_void_p, ctypes.POINTER(NativeCallState), ctypes.c_int]
    lib.native_call.restype = ctypes.c_int
    _LIB_CACHE = lib
    return lib


def _seed_state(
    rng: random.Random,
    buf_ptrs: list[int],
    gp_ptr_mask: int,
    case_idx: int,
) -> NativeCallState:
    st = NativeCallState()
    edge_ints = (0, 1, 2, 3, 4, 7, 8, 16, 32, 64, 255, 0xFFFF, 0xFFFFFFFF, 0x7FFFFFFF)
    edge_f32 = (0.0, -0.0, 1.0, -1.0, 0.5, 2.0, -3.25, 100.0, 1e-4, 1e4)
    for i in range(6):
        if (gp_ptr_mask & (1 << i)) and i < len(buf_ptrs):
            st.gp_in[i] = buf_ptrs[i]
        elif case_idx < len(edge_ints):
            st.gp_in[i] = edge_ints[(case_idx + i) % len(edge_ints)]
        else:
            st.gp_in[i] = rng.choice(edge_ints) if (rng.random() < 0.4) else rng.getrandbits(32)
    for i in range(8):
        vals = [
            edge_f32[(case_idx + i + lane) % len(edge_f32)]
            if case_idx < 16
            else rng.uniform(-100.0, 100.0)
            for lane in range(4)
        ]
        packed = struct.pack("<4f", *vals)
        for b_i, b_v in enumerate(packed):
            st.xmm_in[i][b_i] = b_v
    return st


def _fill_buf(ptr: int, size: int, rng: random.Random, case_idx: int) -> bytes:
    if case_idx == 0:
        data = b"\x00" * size
    elif case_idx == 1:
        data = struct.pack("<4f", 1.0, 2.0, -0.5, 0.25) * (size // 16)
    else:
        floats = [rng.uniform(-50.0, 50.0) for _ in range(size // 4)]
        data = struct.pack(f"<{len(floats)}f", *floats)
    ctypes.memmove(ptr, data, size)
    return data


def is_native_leaf_candidate(elf: elf_image.ElfImage, fn_name: str) -> tuple[bool, dict]:
    """Check if a retail function is a self-contained x86-64 leaf (no direct `call` or RIP-relative globals)."""
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64

    addr = int(fn_name[5:], 16)
    fentry = elf.functions().get(addr)
    if not fentry:
        return False, {"reason": "symbol not in ELF"}
    sz = int(fentry[0])
    if sz <= 0 or sz > 4096:
        return False, {"reason": f"size {sz} out of leaf range"}
    raw = elf.read(addr, sz)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    insns = list(md.disasm(raw, addr))
    if not insns:
        return False, {"reason": "no instructions decoded"}
    has_call = any(i.mnemonic == "call" for i in insns)
    has_rip = any("rip" in (i.op_str or "").lower() for i in insns)
    has_fs = any("fs:" in (i.op_str or "").lower() for i in insns)
    ok = (not has_call) and (not has_rip) and (not has_fs)
    return ok, {
        "size": sz,
        "decoded_insns": len(insns),
        "has_call": has_call,
        "has_rip": has_rip,
        "has_fs": has_fs,
    }


def probe_native_leaf(project, fn_name: str, *, cases: int = 32, timeout_us: int = 50_000) -> dict:
    """Execute a retail leaf function directly on host x86-64 silicon across `cases` inputs."""
    elf = elf_image.ElfImage.cached(project.data)
    ok_leaf, meta = is_native_leaf_candidate(elf, fn_name)
    if not ok_leaf:
        return {"ok": False, "function": fn_name, **meta}

    lib = load_native_lib()
    addr = int(fn_name[5:], 16)
    sz = meta["size"]
    raw = elf.read(addr, sz)
    code_buf = ctypes.create_string_buffer(raw, len(raw))
    rx_ptr = lib.native_alloc_rx(code_buf, len(raw))
    if not rx_ptr:
        return {"ok": False, "function": fn_name, "reason": "mmap RX failed"}

    oracle = abi_oracle.load_oracle(project, build_if_missing=False) or {}
    finfo = (oracle.get("functions") or {}).get(fn_name) or {}
    gp_in = int(finfo.get("gp_in") or 0)
    buf_sz = 4096
    bufs = [lib.native_alloc_rw(buf_sz) for _ in range(6)]
    try:
        rng = random.Random(0x4E4154 ^ addr)
        clean = 0
        faults = 0
        signals: dict[int, int] = {}
        for i in range(cases):
            for b in bufs:
                _fill_buf(b, buf_sz, rng, i)
            st = _seed_state(rng, bufs, gp_in, i)
            lib.native_call(rx_ptr, ctypes.byref(st), timeout_us)
            if st.signal_caught == 0:
                clean += 1
            else:
                faults += 1
                signals[st.signal_caught] = signals.get(st.signal_caught, 0) + 1
        return {
            "ok": clean >= max(8, cases // 2),
            "function": fn_name,
            "size": sz,
            "clean_cases": clean,
            "fault_cases": faults,
            "signals": signals,
        }
    finally:
        lib.native_free_mem(rx_ptr, len(raw))
        for b in bufs:
            if b:
                lib.native_free_mem(b, buf_sz)


def diff_so_vs_so(
    so_a: Path,
    so_b: Path,
    symbol: str,
    *,
    gp_ptr_mask: int = 0x3F,
    ret_kind: str = "gp_or_void",
    count: int = 128,
    timeout_us: int = 50_000,
    seed: int = 0xD1FF00,
    mocks_so: Path | None = None,
) -> dict:
    """Differential-test two native x86-64 shared libraries exporting `symbol` on host silicon."""
    lib = load_native_lib()
    lm = None
    if mocks_so is not None:
        lm = ctypes.CDLL(str(mocks_so), mode=ctypes.RTLD_GLOBAL)
        lm.__cdiff_reset.argtypes = [ctypes.c_uint64]
        lm.__cdiff_reset.restype = None
        lm.__cdiff_hash.argtypes = []
        lm.__cdiff_hash.restype = ctypes.c_uint64
    la = ctypes.CDLL(str(so_a))
    lb = ctypes.CDLL(str(so_b))
    fn_a = ctypes.cast(getattr(la, symbol), ctypes.c_void_p).value
    fn_b = ctypes.cast(getattr(lb, symbol), ctypes.c_void_p).value

    buf_sz = 4096
    bufs_a = [lib.native_alloc_rw(buf_sz) for _ in range(6)]
    bufs_b = [lib.native_alloc_rw(buf_sz) for _ in range(6)]
    try:
        rng = random.Random(seed)
        passed = 0
        for i in range(count):
            for ba, bb in zip(bufs_a, bufs_b):
                snap = _fill_buf(ba, buf_sz, rng, i)
                ctypes.memmove(bb, snap, buf_sz)
            st_a = _seed_state(rng, bufs_a, gp_ptr_mask, i)
            st_b = NativeCallState()
            ctypes.memmove(ctypes.byref(st_b), ctypes.byref(st_a), ctypes.sizeof(NativeCallState))
            for k in range(6):
                if gp_ptr_mask & (1 << k):
                    st_b.gp_in[k] = bufs_b[k]

            case_seed = (seed ^ (i * 0x9E3779B97F4A7C15)) & 0xFFFFFFFFFFFFFFFF
            if lm is not None:
                lm.__cdiff_reset(case_seed)
            lib.native_call(fn_a, ctypes.byref(st_a), timeout_us)
            hash_a = lm.__cdiff_hash() if lm is not None else 0

            if lm is not None:
                lm.__cdiff_reset(case_seed)
            lib.native_call(fn_b, ctypes.byref(st_b), timeout_us)
            hash_b = lm.__cdiff_hash() if lm is not None else 0

            if st_a.signal_caught != st_b.signal_caught:
                return {
                    "ok": False,
                    "case": i,
                    "error": f"signal mismatch: ref={st_a.signal_caught} cand={st_b.signal_caught}",
                }
            if st_a.signal_caught != 0:
                passed += 1
                continue
            if lm is not None and hash_a != hash_b:
                return {
                    "ok": False,
                    "case": i,
                    "error": f"callee/global trace mismatch: ref=0x{hash_a:x} cand=0x{hash_b:x}",
                }
            if ret_kind in ("gp", "gp_or_void") and st_a.rax_out != st_b.rax_out:
                if ret_kind == "gp":
                    return {
                        "ok": False,
                        "case": i,
                        "error": f"rax mismatch: ref=0x{st_a.rax_out:x} cand=0x{st_b.rax_out:x}",
                    }
            if ret_kind == "xmm" and bytes(st_a.xmm0_out) != bytes(st_b.xmm0_out):
                return {
                    "ok": False,
                    "case": i,
                    "error": f"xmm0 mismatch: ref={bytes(st_a.xmm0_out).hex()} cand={bytes(st_b.xmm0_out).hex()}",
                }
            for k in range(6):
                if not (gp_ptr_mask & (1 << k)):
                    continue
                out_a = ctypes.string_at(bufs_a[k], buf_sz)
                out_b = ctypes.string_at(bufs_b[k], buf_sz)
                if out_a != out_b:
                    diff_off = next(j for j in range(buf_sz) if out_a[j] != out_b[j])
                    return {
                        "ok": False,
                        "case": i,
                        "error": f"arg{k}+0x{diff_off:x} memory mismatch: ref={out_a[diff_off:diff_off+8].hex()} cand={out_b[diff_off:diff_off+8].hex()}",
                    }
            passed += 1
        return {"ok": True, "passed": passed, "total": count}
    finally:
        for b in bufs_a + bufs_b:
            if b:
                lib.native_free_mem(b, buf_sz)


def compile_rust_cdylib(rust_source: str, out_so: Path, *, extra_flags: list[str] | None = None) -> tuple[bool, str]:
    tc = polish_linker.find_toolchain()
    rustc = tc.get("rustc")
    if not rustc:
        return False, "rustc not found"
    src_path = out_so.with_suffix(".rs")
    src_path.write_text("#![allow(warnings)]\n" + rust_source, encoding="utf-8")
    cmd = [
        rustc,
        "--edition=2021",
        "--crate-type=cdylib",
        "-C",
        "opt-level=2",
        "-C",
        "target-feature=+avx2,+fma",
        *(extra_flags or []),
        str(src_path),
        "-o",
        str(out_so),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    return proc.returncode == 0, (proc.stderr or "")[-2000:]


def register_cli(subs) -> None:
    sub = subs.add_parser(
        "native-hw-probe",
        help="Probe decode-blocked leaf functions directly on host x86-64 hardware via libnative_runner.so",
    )
    sub.add_argument("functions", nargs="+", help="Canonical func_XXXXXXXX symbols to probe")
    sub.add_argument("--cases", type=int, default=32)
