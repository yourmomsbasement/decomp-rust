"""Python ctypes wrapper for the native x86-64 SIGSEGV/AVX2/FMA3 differential runner.

Executes pure / leaf / SIMD retail x86-64 code and compiled Rust .so exports directly
on host x86-64 silicon at 10,000+ cases/sec with hardware-exact AVX/AVX2/FMA3/IEEE-754
and sigaltstack fault + timeout isolation.
"""
from __future__ import annotations

import ctypes
import platform
import random
import subprocess
from pathlib import Path

if __package__:
    from . import general_synth as gs, universal_binary as ubin
else:
    import general_synth as gs, universal_binary as ubin

_HERE = Path(__file__).resolve().parent
_C_SRC = _HERE / "native_runner.c"
_SO_PATH = _HERE / "libnative_runner.so"
_LIB = None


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


def _load_lib():
    global _LIB
    if _LIB is not None:
        return _LIB
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise RuntimeError("Native x86-64 runner requires Linux x86_64")
    if not _SO_PATH.is_file() or (_C_SRC.is_file() and _C_SRC.stat().st_mtime > _SO_PATH.stat().st_mtime):
        subprocess.run(
            ["gcc", "-O2", "-shared", "-fPIC", str(_C_SRC), "-o", str(_SO_PATH)],
            check=True,
            capture_output=True,
            text=True,
        )
    lib = ctypes.CDLL(str(_SO_PATH))
    lib.native_alloc_rx.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    lib.native_alloc_rx.restype = ctypes.c_void_p
    lib.native_alloc_rw.argtypes = [ctypes.c_size_t]
    lib.native_alloc_rw.restype = ctypes.c_void_p
    lib.native_free_mem.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    lib.native_free_mem.restype = None
    lib.native_call.argtypes = [ctypes.c_void_p, ctypes.POINTER(NativeCallState), ctypes.c_int]
    lib.native_call.restype = ctypes.c_int
    _LIB = lib
    return lib


def run_native_code(
    code: bytes,
    gp_args: list[int] | tuple[int, ...] = (),
    xmm_args: list[int] | tuple[int, ...] = (),
    *,
    timeout_us: int = 5000,
) -> dict:
    """Execute raw x86-64 machine code natively on CPU silicon with fault & timeout isolation."""
    lib = _load_lib()
    rx = lib.native_alloc_rx(code, len(code))
    if not rx:
        raise OSError("native_alloc_rx failed")
    try:
        st = NativeCallState()
        for i, v in enumerate(gp_args[:6]):
            st.gp_in[i] = v & ((1 << 64) - 1)
        for i, v in enumerate(xmm_args[:8]):
            raw = (v & ((1 << 128) - 1)).to_bytes(16, "little")
            for b in range(16):
                st.xmm_in[i][b] = raw[b]
        sig = lib.native_call(rx, ctypes.byref(st), int(timeout_us))
        return dict(
            signal=int(sig),
            fault_addr=int(st.fault_addr),
            rax=int(st.rax_out),
            rdx=int(st.rdx_out),
            xmm0=int.from_bytes(bytes(st.xmm0_out), "little"),
            xmm1=int.from_bytes(bytes(st.xmm1_out), "little"),
        )
    finally:
        lib.native_free_mem(rx, len(code))


def _ret_mask(ret_type: str) -> tuple[bool, int]:
    if ret_type in gs.FLOAT_BITS:
        return True, (1 << gs.FLOAT_BITS[ret_type]) - 1
    if ret_type in gs.INT_BITS:
        return False, (1 << gs.INT_BITS[ret_type]) - 1
    return False, 0


def differential_fuzz_leaf(image: bytes, spec: dict, rust_so: str | Path, *, count: int = 256) -> dict:
    """Run fast hardware-native differential fuzzing for pure/leaf functions (zero external calls/globals)."""
    lib = _load_lib()
    fn_name = spec["function"]
    img = ubin.load_binary(image)
    _addr, _nm, code, ops = img.inspect(fn_name, spec["size"], limit=32768)
    # Refuse functions with RIP-relative memory accesses (code is relocated when mapped into RX page)
    for op in ops:
        for a in op.operands:
            if a.type == 3 and a.mem.base and op.reg_name(a.mem.base) == "rip":
                return dict(tested=0, skipped="rip_relative")
        if op.mnemonic in ("call", "syscall", "int"):
            return dict(tested=0, skipped="has_call")

    rx = lib.native_alloc_rx(code, len(code))
    if not rx:
        return dict(tested=0, skipped="mmap_failed")

    rust_dll = ctypes.CDLL(str(rust_so))
    rust_sym = getattr(rust_dll, fn_name, None)
    if rust_sym is None:
        lib.native_free_mem(rx, len(code))
        return dict(tested=0, skipped="missing_symbol")
    rust_ptr = ctypes.cast(rust_sym, ctypes.c_void_p).value

    sig = spec["routines"][fn_name]
    gp_types = [t for t in sig["args"] if t not in gs.FLOAT_BITS]
    fl_types = [t for t in sig["args"] if t in gs.FLOAT_BITS]
    ret_is_fp, ret_mask = _ret_mask(sig["returns"])

    # Allocate isolated 64 KiB RW buffers per pointer argument (with 8 KiB negative guard cushion!)
    buf_sz = 65536
    neg_off = 8192
    ptr_slots = [i for i, t in enumerate(gp_types) if t == "ptr"]
    ref_bufs = [lib.native_alloc_rw(buf_sz) for _ in ptr_slots]
    rst_bufs = [lib.native_alloc_rw(buf_sz) for _ in ptr_slots]
    rng = random.Random(0x4A71F022 ^ int(spec["address"]))
    tested = 0
    edge_ints = (0, 1, 2, 3, 4, 7, 8, 15, 16, 32, 64, 0xFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF)

    try:
        for i in range(count):
            seed_bytes = [rng.randbytes(buf_sz) for _ in ptr_slots]
            for k, raw in enumerate(seed_bytes):
                ctypes.memmove(ref_bufs[k], raw, buf_sz)
                ctypes.memmove(rst_bufs[k], raw, buf_sz)

            gp_ref = [0] * 6
            gp_rst = [0] * 6
            p_cursor = 0
            for j, t in enumerate(gp_types[:6]):
                if t == "ptr":
                    gp_ref[j] = ref_bufs[p_cursor] + neg_off
                    gp_rst[j] = rst_bufs[p_cursor] + neg_off
                    p_cursor += 1
                else:
                    mask = (1 << gs.INT_BITS[t]) - 1
                    val = (rng.choice(edge_ints) if i % 3 == 0 else rng.getrandbits(gs.INT_BITS[t])) & mask
                    gp_ref[j] = val
                    gp_rst[j] = val

            fl_vals = [gs._float_bits(t, i + 200, j + rng.randrange(16)) for j, t in enumerate(fl_types[:8])]

            st_ref = NativeCallState()
            st_rst = NativeCallState()
            for j in range(6):
                st_ref.gp_in[j] = gp_ref[j]
                st_rst.gp_in[j] = gp_rst[j]
            for j, fv in enumerate(fl_vals):
                raw = (fv & ((1 << 128) - 1)).to_bytes(16, "little")
                for b in range(16):
                    st_ref.xmm_in[j][b] = raw[b]
                    st_rst.xmm_in[j][b] = raw[b]

            sig_ref = lib.native_call(rx, ctypes.byref(st_ref), 5000)
            if sig_ref != 0:
                continue  # Retail faulted on random input; skip non-domain input
            sig_rst = lib.native_call(rust_ptr, ctypes.byref(st_rst), 5000)
            if sig_rst != 0:
                raise ValueError(
                    f"CEGAR native mismatch (fuzz {i}): Rust crashed with signal {sig_rst} "
                    f"(fault={st_rst.fault_addr:#x}) while retail exited cleanly | gp={[hex(x) for x in gp_ref[:len(gp_types)]]}"
                )
            if ret_mask:
                if ret_is_fp:
                    r_a = int.from_bytes(bytes(st_ref.xmm0_out), "little") & ret_mask
                    r_b = int.from_bytes(bytes(st_rst.xmm0_out), "little") & ret_mask
                else:
                    r_a = st_ref.rax_out & ret_mask
                    r_b = st_rst.rax_out & ret_mask
                if r_a != r_b:
                    raise ValueError(
                        f"CEGAR native return mismatch (fuzz {i}): retail={r_a:#x} rust={r_b:#x} | "
                        f"gp={[hex(x) for x in gp_ref[:len(gp_types)]]} floats={[hex(x) for x in fl_vals]}"
                    )
            for k in range(len(ptr_slots)):
                b_ref = ctypes.string_at(ref_bufs[k], buf_sz)
                b_rst = ctypes.string_at(rst_bufs[k], buf_sz)
                if b_ref != b_rst:
                    raise ValueError(
                        f"CEGAR native memory mismatch in ptr arg #{ptr_slots[k]} (fuzz {i}) | "
                        f"gp={[hex(x) for x in gp_ref[:len(gp_types)]]}"
                    )
            tested += 1
    finally:
        lib.native_free_mem(rx, len(code))
        for p in ref_bufs:
            lib.native_free_mem(p, buf_sz)
        for p in rst_bufs:
            lib.native_free_mem(p, buf_sz)

    return dict(tested=tested, requested=count)
