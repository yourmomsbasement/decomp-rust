"""Native x86-64 Hardware Differential Verification Engine (`native_diff_v2.py`).

Clean, drop-in verification backend designed for any x86-64 ELF (PS4 / Linux) binary:
  1. Maps retail PT_LOAD segments at a fixed 4 GiB-aligned virtual base (`0x8_0000_0000`)
     via `memfd_create` + `MAP_PRIVATE` so RIP-relative `.rodata`/`.data`/`.bss` work
     natively at host silicon speed and `madvise(MADV_DONTNEED)` resets dirty CoW pages
     in microseconds.
  2. Executes retail machine code and compiled Rust `.so` candidates directly on host
     x86-64 hardware (full SSE/AVX/AVX2/FMA3/F16C/BMI2, zero Unicorn, zero step/size/
     stack-arg limits) with `sigsetjmp` fault isolation and async-signal-safe `SIGSEGV`
     demand-paged arena recovery.
  3. Patches direct `call` / PLT targets in the mapped retail `.text` to a shared
     `RTLD_GLOBAL` mock library (`mocks.so`) that also binds `D_XXXXXXXX` globals via
     ELF `SHN_ABS` (`--defsym`) directly to `RETAIL_BASE + 0xXXXXXXXX`, so retail and
     Rust read/write the exact same retail `.rodata`/`.data`/`.bss` memory.
  4. Pure-data schema-versioned fixtures (`kind == "native_diff_v2"`, `schema == 1`):
     `Project.revision()` hashes only `(reference_sha1, schema, spec)` — never runner
     code — permanently eliminating runner-edit revision drift.
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
import random
import re
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
from contextlib import closing
from pathlib import Path
from typing import Any

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

from . import abi_oracle, elf_image, native_hw_runner

SCHEMA_VERSION = 1
RETAIL_BASE_CANDIDATES = (0x0000_0008_0000_0000, 0x0000_0009_0000_0000, 0x0000_000A_0000_0000)
ARENA_HINT = 0x0000_2000_0000_0000
ARENA_SIZE = 64 * 1024 * 1024  # 64 MiB demand-paged arena
BUF_SIZE = 4096
DEFAULT_TIMEOUT_US = 100_000  # 100 ms per hardware call

_PROT_READ = 1
_PROT_WRITE = 2
_PROT_EXEC = 4

_RE_FUNC_SYM = re.compile(r"\bfunc_([0-9A-Fa-f]{8})\b")
_RE_GLOBAL_SYM = re.compile(r"\bD_([0-9A-Fa-f]{6,16})\b")


class NativeCallStateEx(ctypes.Structure):
    _fields_ = [
        ("gp_in", ctypes.c_uint64 * 6),
        ("xmm_in", (ctypes.c_uint8 * 16) * 8),
        ("rax_out", ctypes.c_uint64),
        ("rdx_out", ctypes.c_uint64),
        ("xmm0_out", ctypes.c_uint8 * 16),
        ("xmm1_out", ctypes.c_uint8 * 16),
        ("signal_caught", ctypes.c_int32),
        ("stack_argc", ctypes.c_uint32),
        ("fault_addr", ctypes.c_uint64),
        ("stack_in", ctypes.c_uint64 * 16),
        ("fault_rip", ctypes.c_uint64),
        ("arena_base", ctypes.c_uint64),
        ("arena_size", ctypes.c_uint64),
        ("arena_fill_seed", ctypes.c_uint64),
        ("demand_pages_hit", ctypes.c_uint32),
        ("_pad2", ctypes.c_uint32),
    ]


_LIB_EX = None


def _load_lib_ex() -> ctypes.CDLL:
    global _LIB_EX
    if _LIB_EX is not None:
        return _LIB_EX
    lib = native_hw_runner.load_native_lib()
    lib.native_call_ex.argtypes = [ctypes.c_void_p, ctypes.POINTER(NativeCallStateEx), ctypes.c_int]
    lib.native_call_ex.restype = ctypes.c_int
    lib.native_memfd_create_buf.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    lib.native_memfd_create_buf.restype = ctypes.c_int
    lib.native_close_fd.argtypes = [ctypes.c_int]
    lib.native_close_fd.restype = None
    lib.native_mmap_fixed_memfd.argtypes = [
        ctypes.c_uint64, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_size_t
    ]
    lib.native_mmap_fixed_memfd.restype = ctypes.c_void_p
    lib.native_reset_cow.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    lib.native_reset_cow.restype = ctypes.c_int
    lib.native_patch_abs_jmp.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    lib.native_patch_abs_jmp.restype = ctypes.c_int
    lib.native_reserve_arena.argtypes = [ctypes.c_uint64, ctypes.c_size_t]
    lib.native_reserve_arena.restype = ctypes.c_void_p
    lib.native_reset_arena.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    lib.native_reset_arena.restype = ctypes.c_int
    _LIB_EX = lib
    return lib


def _apply_elf_relocations(image: bytes, flat: bytearray, base_addr: int, guard_addr: int) -> int:
    """Apply R_X86_64_RELATIVE (type 8) and seed unresolved R_X86_64_GLOB_DAT/64 (types 6, 1)
    from standard Linux DT_RELA or PS4 DT_SCE_RELA directly into the flat memfd image."""
    if len(image) < 64 or image[:4] != b"\x7fELF" or image[4] != 2:
        return 0
    e_phoff = struct.unpack_from("<Q", image, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", image, 54)
    dyn_off = dyn_sz = 0
    sce_dynlib_off = 0
    load_segs: list[tuple[int, int, int]] = []  # (va, filesz, foff)
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if off + 56 > len(image):
            break
        p_type, _fl, p_offset, p_vaddr, _pa, p_filesz, _msz, _al = struct.unpack_from("<IIQQQQQQ", image, off)
        if p_type == 1:
            load_segs.append((p_vaddr, p_filesz, p_offset))
        elif p_type == 2:
            dyn_off, dyn_sz = p_offset, p_filesz
        elif p_type == 0x61000000:  # PT_SCE_DYNLIBDATA
            sce_dynlib_off = p_offset
    if not dyn_off or dyn_off + dyn_sz > len(image):
        return 0

    dyn: dict[int, int] = {}
    for pos in range(dyn_off, dyn_off + dyn_sz, 16):
        tag, val = struct.unpack_from("<qQ", image, pos)
        if tag == 0:
            break
        dyn[tag] = val

    rela_tables: list[tuple[int, int, int]] = []  # (file_off, size, entsize)
    # Standard Linux DT_RELA (7/8/9)
    if 7 in dyn and 8 in dyn:
        rela_va = dyn[7]
        for va, fsz, foff in load_segs:
            if va <= rela_va < va + fsz:
                rela_tables.append((foff + (rela_va - va), dyn[8], dyn.get(9, 24) or 24))
                break
    # PS4 DT_SCE_RELA (0x6100002f / 0x61000031 / 0x61000033)
    if sce_dynlib_off and 0x6100002F in dyn and 0x61000031 in dyn:
        rela_tables.append(
            (sce_dynlib_off + dyn[0x6100002F], dyn[0x61000031], dyn.get(0x61000033, 24) or 24)
        )

    applied = 0
    flat_len = len(flat)
    for foff, rsz, rent in rela_tables:
        if rent < 24 or foff < 0 or foff + rsz > len(image):
            continue
        for pos in range(foff, foff + rsz, rent):
            r_off, r_info, r_add = struct.unpack_from("<QQq", image, pos)
            if r_off + 8 > flat_len:
                continue
            rtype = r_info & 0xFFFFFFFF
            if rtype == 8:  # R_X86_64_RELATIVE
                struct.pack_into("<Q", flat, r_off, (base_addr + r_add) & 0xFFFFFFFFFFFFFFFF)
                applied += 1
            elif rtype in (1, 6) and guard_addr:  # R_X86_64_64 / R_X86_64_GLOB_DAT (e.g. __stack_chk_guard)
                cur = struct.unpack_from("<Q", flat, r_off)[0]
                if cur == 0:
                    struct.pack_into("<Q", flat, r_off, guard_addr)
                    applied += 1
    return applied


class RetailImageMapper:
    """Maps all retail ELF PT_LOAD segments into a fixed-base memfd MAP_PRIVATE image."""

    _CACHE: dict[str, "RetailImageMapper"] = {}

    @classmethod
    def cached(cls, image: bytes) -> "RetailImageMapper":
        key = hashlib.sha1(image[:65536]).hexdigest() + f":{len(image)}"
        inst = cls._CACHE.get(key)
        if inst is not None:
            return inst
        inst = cls(image)
        cls._CACHE[key] = inst
        return inst

    def __init__(self, image: bytes):
        self.lib = _load_lib_ex()
        self.elf = elf_image.ElfImage.cached(image)
        self.base: int = 0
        self.fd: int = -1
        self.mappings: list[tuple[int, int, int]] = []  # (addr, size, prot)
        self.rw_mappings: list[tuple[int, int]] = []
        self.rx_mappings: list[tuple[int, int]] = []
        self.arena_base: int = 0
        self.guard_page: int = 0
        self.relocs_applied: int = 0
        self._build_memfd_and_map(image)

    def _build_memfd_and_map(self, image: bytes) -> None:
        segs = list(self.elf.segments)
        if not segs:
            raise ValueError("ELF has no PT_LOAD segments")
        # elf.segments tuples are (va_start, file_end_va, mem_end_va, file_off, p_flags)
        max_end = max(max(f_end, m_end) for _va, f_end, m_end, _off, _fl in segs)
        total_span = (max_end + 4095) & ~4095

        # Dedicated RW guard page (filled with 0x5a) for unresolved GOT data imports (__stack_chk_guard, etc.)
        self.guard_page = int(self.lib.native_alloc_rw(4096) or 0)
        if self.guard_page:
            ctypes.memset(self.guard_page, 0x5A, 4096)

        # Build contiguous flat image buffer (file bytes + zero-filled .bss)
        flat = bytearray(total_span)
        for va, f_end, _m_end, foff, _fl in segs:
            fsz = max(0, f_end - va)
            if fsz > 0 and foff + fsz <= len(image):
                flat[va : va + fsz] = image[foff : foff + fsz]

        mapped_base = 0
        for cand_base in RETAIL_BASE_CANDIDATES:
            reloc_buf = bytearray(flat)
            applied = _apply_elf_relocations(image, reloc_buf, cand_base, self.guard_page)
            fd = self.lib.native_memfd_create_buf(bytes(reloc_buf), total_span)
            if fd < 0:
                raise OSError("native_memfd_create_buf failed")
            ok_all = True
            cur_maps: list[tuple[int, int, int]] = []
            for va, f_end, m_end, _foff, fl in segs:
                seg_start = va & ~4095
                seg_end = (max(f_end, m_end) + 4095) & ~4095
                seg_len = seg_end - seg_start
                if seg_len <= 0:
                    continue
                # ELF p_flags: PF_X=1, PF_W=2, PF_R=4 -> Linux PROT_R=1, PROT_W=2, PROT_X=4
                prot = 0
                if fl & 4:
                    prot |= _PROT_READ
                if fl & 2:
                    prot |= _PROT_WRITE
                if fl & 1:
                    prot |= _PROT_EXEC
                if prot == 0:
                    prot = _PROT_READ
                ptr = self.lib.native_mmap_fixed_memfd(cand_base + seg_start, seg_len, prot, fd, seg_start)
                if not ptr:
                    ok_all = False
                    break
                cur_maps.append((cand_base + seg_start, seg_len, prot))
            if ok_all:
                mapped_base = cand_base
                self.fd = fd
                self.mappings = cur_maps
                self.relocs_applied = applied
                break
            for a, sz, _ in cur_maps:
                self.lib.native_free_mem(a, sz)
            self.lib.native_close_fd(fd)

        if not mapped_base:
            raise OSError("Failed to mmap retail ELF at any fixed 4 GiB-aligned base")

        self.base = mapped_base
        self.rw_mappings = [(a, sz) for a, sz, pr in self.mappings if pr & _PROT_WRITE]
        self.rx_mappings = [(a, sz) for a, sz, pr in self.mappings if pr & _PROT_EXEC]

        arena = self.lib.native_reserve_arena(ARENA_HINT, ARENA_SIZE)
        self.arena_base = int(arena) if arena else 0

    def reset_rw(self) -> None:
        for a, sz in self.rw_mappings:
            self.lib.native_reset_cow(a, sz)

    def reset_text(self) -> None:
        for a, sz in self.rx_mappings:
            self.lib.native_reset_cow(a, sz)

    def reset_arena(self) -> None:
        if self.arena_base:
            self.lib.native_reset_arena(self.arena_base, ARENA_SIZE)


_LIB_DL = None


def _dlclose(handle: int | None) -> None:
    """Explicitly unload a dlopen'd shared library so RTLD_GLOBAL symbols never leak across calls."""
    global _LIB_DL
    if not handle:
        return
    try:
        if _LIB_DL is None:
            _LIB_DL = ctypes.CDLL(None)
            _LIB_DL.dlclose.argtypes = [ctypes.c_void_p]
            _LIB_DL.dlclose.restype = ctypes.c_int
        _LIB_DL.dlclose(ctypes.c_void_p(handle))
    except Exception:
        pass


def _find_c_compiler() -> str | None:
    for cc in ("clang", "gcc"):
        p = shutil.which(cc)
        if p:
            return p
    return None


def _analyze_retail_function(elf: elf_image.ElfImage, fn_name: str) -> dict[str, Any]:
    """Disassemble a retail function and extract its direct callees, RIP-relative globals,
    indirect-call presence, and FS/GS TLS usage."""
    addr = int(fn_name[5:], 16)
    fentry = elf.functions().get(addr)
    if not fentry:
        raise ValueError(f"{fn_name} not found in ELF function table")
    size = int(fentry[0])
    raw = elf.read(addr, size)
    if not raw:
        raise ValueError(f"Unmapped code for {fn_name}")

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    insns = list(md.disasm(raw, addr))
    callees: set[str] = set()
    callee_addrs: dict[str, int] = {}
    has_indirect_call = False
    uses_fs_tls = False
    deref_gp_mask = 0
    _GP_REG_NAMES = (
        ("rdi", "edi"),
        ("rsi", "esi"),
        ("rdx", "edx"),
        ("rcx", "ecx"),
        ("r8", "r8d"),
        ("r9", "r9d"),
    )

    for ins in insns:
        mn = ins.mnemonic.lower()
        os_s = (ins.op_str or "").lower()
        if "fs:[" in os_s or "gs:[" in os_s:
            uses_fs_tls = True
        if "[" in os_s and mn != "lea":
            bracket_part = os_s[os_s.find("["):os_s.rfind("]") + 1]
            for idx_r, names in enumerate(_GP_REG_NAMES):
                if any(re.search(rf"\b{rn}\b", bracket_part) for rn in names):
                    deref_gp_mask |= 1 << idx_r
        if mn == "call":
            if os_s.startswith("0x"):
                try:
                    tgt = int(os_s, 16)
                    if not (addr <= tgt < addr + size):
                        cname = f"func_{tgt:08X}"
                        callees.add(cname)
                        callee_addrs[cname] = tgt
                except ValueError:
                    has_indirect_call = True
            else:
                has_indirect_call = True
        elif mn == "jmp" and os_s.startswith("0x"):
            try:
                tgt = int(os_s, 16)
                if not (addr <= tgt < addr + size):
                    cname = f"func_{tgt:08X}"
                    callees.add(cname)
                    callee_addrs[cname] = tgt
            except ValueError:
                pass

    return {
        "address": addr,
        "size": size,
        "insns_count": len(insns),
        "callees": sorted(callees),
        "callee_addrs": callee_addrs,
        "has_indirect_call": has_indirect_call,
        "uses_fs_tls": uses_fs_tls,
        "deref_gp_mask": deref_gp_mask,
    }


def _compile_v2_mocks_so(
    callees: list[str],
    globals_ref: list[str],
    retail_base: int,
    out_so: Path,
    callee_gp_argc: dict[str, int] | None = None,
) -> tuple[bool, str]:
    """Compile an `RTLD_GLOBAL` mock library exporting:
      - `__v2_reset(uint64_t seed)` / `__v2_hash(void)`
      - Deterministic `func_XXXXXXXX` mock stubs (ABI-arity-exact + stack-pointer-normalized call hashing!)
      - `SHN_ABS` `--defsym` bindings for every `D_XXXXXXXX` global -> `retail_base + 0xXXXXXXXX`
    """
    cc = _find_c_compiler()
    if not cc:
        return False, "Neither clang nor gcc found on PATH"

    lines = [
        "#include <stdint.h>",
        "static uint64_t __v2_state = 0x14650fb0739d0383ULL;",
        "static uint64_t __v2_calls = 0;",
        "void __v2_reset(uint64_t seed) { __v2_state = seed ^ 0x14650fb0739d0383ULL; __v2_calls = 0; }",
        "uint64_t __v2_hash(void) { return __v2_state ^ (__v2_calls * 0x9e3779b97f4a7c15ULL); }",
        "uint64_t __v2_call_count(void) { return __v2_calls; }",
        "static inline uint64_t __v2_norm(uint64_t v) {",
        "    /* Normalize host stack pointers (>= 0x700000000000) so retail/Rust frame layout differs cleanly */",
        "    if (v >= 0x700000000000ULL) return 0x57AC4000ULL;",
        "    return v;",
        "}",
        "static uint64_t __v2_mock(uint64_t id, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {",
        "    __v2_calls++;",
        "    __v2_state ^= (id * 0x9e3779b97f4a7c15ULL) ^ __v2_norm(a0) ^ (__v2_norm(a1) << 11) ^ (__v2_norm(a2) >> 5) ^ (__v2_norm(a3) << 23);",
        "    __v2_state *= 0x100000001b3ULL;",
        "    return (__v2_state ^ id) & 0x7FFFFFFFULL;",
        "}",
    ]
    arity_map = callee_gp_argc or {}
    for c in sorted(set(callees)):
        cid = int(c[5:], 16) if c.startswith("func_") and len(c) == 13 else (hash(c) & 0xFFFFFFFF)
        argc = int(arity_map.get(c, 4))
        p_args = ", ".join(f"a{k}" if k < argc else "0ULL" for k in range(4))
        lines.append(
            f"uint64_t {c}(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) "
            f"{{ return __v2_mock(0x{cid:x}ULL, {p_args}); }}"
        )
    # 64-entry deterministic mock vtable so indirect virtual calls `call [rax + off]` work natively!
    for vi in range(64):
        lines.append(
            f"static uint64_t __v2_vt_{vi}(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) "
            f"{{ return __v2_mock(0xF0000000ULL + {vi}ULL, a0, a1, a2, a3); }}"
        )
    vt_entries = ", ".join(f"(void*)__v2_vt_{vi}" for vi in range(64))
    lines.append(f"void *__v2_mock_vtable[64] = {{ {vt_entries} }};")
    lines.append("void *__v2_get_mock_vtable(void) { return (void*)__v2_mock_vtable; }")

    c_path = out_so.with_suffix(".c")
    c_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    cmd = [cc, "-O2", "-shared", "-fPIC", "-fno-stack-protector", "-Wno-everything", str(c_path), "-o", str(out_so)]
    for g in sorted(set(globals_ref)):
        m = _RE_GLOBAL_SYM.fullmatch(g)
        if m:
            g_addr = retail_base + int(m.group(1), 16)
            cmd.append(f"-Wl,--defsym={g}=0x{g_addr:x}")

    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    return proc.returncode == 0, (proc.stderr or "")[-1500:]


def _fill_buf_deterministic(
    buf_ptr: int,
    size: int,
    rng: random.Random,
    zero_bg: bool,
    *,
    ptr_rich: bool = False,
    arena_base: int = 0,
    vtable_ptr: int = 0,
    buf_index: int = 0,
) -> bytes:
    if ptr_rich and arena_base:
        # Every 8-byte slot gets a 64 KiB-spaced 32-byte-aligned pointer into the 64 MiB demand-paged arena;
        # slot 0 gets the mock vtable pointer when available so virtual dispatch `call [rax + off]` works natively!
        qwords = []
        base_off = (buf_index * 0x800000) & 0x3FFFFFF  # 8 MiB stride per arg buffer
        for q in range(size // 8):
            if q == 0 and vtable_ptr:
                qwords.append(vtable_ptr)
            else:
                qwords.append(arena_base + ((base_off + q * 0x20000) % (ARENA_SIZE - 0x20000)))
        data = struct.pack(f"<{len(qwords)}Q", *qwords)
    elif zero_bg:
        data = bytes(size)
    else:
        # Float-safe & small-int friendly deterministic bytes (aligned 4-byte lanes)
        words = []
        for _ in range(size // 4):
            r = rng.randrange(16)
            if r < 6:
                words.append(0)
            elif r < 9:
                words.append(rng.choice((1, 2, 3, 4, 8, 16, 0x3F800000, 0xBF800000, 0x40000000)))
            else:
                words.append(rng.getrandbits(32) & 0x3FFFFFFF)
        data = struct.pack(f"<{len(words)}I", *words)
    ctypes.memmove(buf_ptr, data, size)
    return data


def _seed_state_ex(
    case: dict[str, Any],
    bufs: list[int],
    gp_ptr_mask: int,
    stack_argc: int,
    arena_base: int,
) -> NativeCallStateEx:
    st = NativeCallStateEx()
    seed = int(case.get("seed", 1))
    rng = random.Random(seed)
    zero_bg = bool(case.get("zero_bg", False))

    explicit_gp = case.get("gp_in")
    for k in range(6):
        if explicit_gp is not None and k < len(explicit_gp) and explicit_gp[k] is not None:
            st.gp_in[k] = int(explicit_gp[k]) & 0xFFFFFFFFFFFFFFFF
        elif gp_ptr_mask & (1 << k):
            st.gp_in[k] = bufs[k]
        else:
            st.gp_in[k] = 0 if zero_bg else rng.choice((0, 1, 2, 3, 4, 8, 16, 32, rng.randrange(0, 256)))

    explicit_xmm = case.get("xmm_in")
    for k in range(8):
        if explicit_xmm is not None and k < len(explicit_xmm) and explicit_xmm[k]:
            raw = bytes.fromhex(str(explicit_xmm[k]))[:16].ljust(16, b"\x00")
        elif zero_bg:
            raw = b"\x00" * 16
        else:
            vals = [rng.choice((0.0, 1.0, -1.0, 0.5, 2.0, 3.5, -0.25)) for _ in range(4)]
            raw = struct.pack("<4f", *vals)
        for j in range(16):
            st.xmm_in[k][j] = raw[j]

    st.stack_argc = min(max(0, int(stack_argc)), 16)
    explicit_stk = case.get("stack_in")
    for k in range(16):
        if explicit_stk is not None and k < len(explicit_stk) and explicit_stk[k] is not None:
            st.stack_in[k] = int(explicit_stk[k]) & 0xFFFFFFFFFFFFFFFF
        elif k < st.stack_argc:
            # Point extra stack args to valid RW buffers or small ints
            st.stack_in[k] = bufs[k % 6] if (not zero_bg and (k % 2 == 0)) else (0 if zero_bg else rng.randrange(0, 64))
        else:
            st.stack_in[k] = 0

    st.arena_base = arena_base
    st.arena_size = ARENA_SIZE if arena_base else 0
    ptr_rich = bool(case.get("ptr_rich", False))
    st.arena_fill_seed = 0 if (zero_bg or ptr_rich) else ((seed ^ 0x5A17C0DE) & 0xFFFFFFFFFFFFFFFF)
    return st


def _extract_globals_from_so(so_path: Path) -> list[str]:
    """Read undefined `D_XXXXXXXX` symbols from a compiled Rust `.so` via `nm -D -u`."""
    try:
        proc = subprocess.run(["nm", "-D", "-u", str(so_path)], capture_output=True, text=True, timeout=10)
        if proc.returncode == 0:
            return sorted(set(_RE_GLOBAL_SYM.findall(proc.stdout)))
    except Exception:
        pass
    return []


def _infer_abi(project, fn_name: str, analysis: dict[str, Any]) -> dict[str, Any]:
    oracle = abi_oracle.load_oracle(project, build_if_missing=False) or {}
    funcs_map = oracle.get("functions") or {}
    finfo = funcs_map.get(fn_name) or {}
    gp_in = int(finfo.get("gp_in") if finfo.get("gp_in") is not None else 0x3F)
    xmm_in = int(finfo.get("xmm_in") or 0)
    ret_kind = str(finfo.get("ret") or "gp_or_void")
    # Count active GP args (high bit + 1)
    gp_argc = 0
    for k in range(6):
        if gp_in & (1 << k):
            gp_argc = k + 1
    stack_argc = int(finfo.get("stk_n") or finfo.get("stack_args") or 0)
    # For pure leaves (no direct or indirect calls), only treat GP args that are actually
    # dereferenced in retail as pointers — scalar leaves (e.g. half_bits: u16) get clean scalars!
    gp_ptr_mask = gp_in & 0x3F
    if not analysis.get("callees") and not analysis.get("has_indirect_call"):
        gp_ptr_mask &= int(analysis.get("deref_gp_mask", 0x3F))
    # Collect exact GP arity for every direct callee so mocks never hash dead caller-saved regs
    callee_gp_argc: dict[str, int] = {}
    for cname in analysis.get("callees") or ():
        cinfo = funcs_map.get(cname) or {}
        if cinfo.get("gp_n") is not None:
            callee_gp_argc[cname] = max(0, min(6, int(cinfo["gp_n"])))
        elif cinfo.get("gp_in") is not None:
            cm = int(cinfo["gp_in"])
            callee_gp_argc[cname] = max((k + 1 for k in range(6) if cm & (1 << k)), default=0)
        else:
            callee_gp_argc[cname] = 4
    # Build human-readable ABI string for solvers
    arg_s = ", ".join(f"a{i}: *mut u8" if (gp_ptr_mask & (1 << i)) else f"a{i}: u64" for i in range(gp_argc))
    if stack_argc > 0:
        arg_s += (", " if arg_s else "") + ", ".join(f"s{i}: u64" for i in range(stack_argc))
    ret_s = "f32" if ret_kind == "xmm" else ("()" if ret_kind == "void" else "u64")
    return {
        "gp_ptr_mask": gp_ptr_mask,
        "gp_argc": gp_argc,
        "xmm_mask": xmm_in & 0xFF,
        "stack_argc": min(16, max(0, stack_argc)),
        "ret_kind": ret_kind,
        "callee_gp_argc": callee_gp_argc,
        "abi": f'pub unsafe extern "C" fn {fn_name}({arg_s}) -> {ret_s}  [native_diff_v2 x86-64 hardware]',
    }


def synthesize(project, fn_name: str, *, num_cases: int = 24, trace_cases: list[dict] | None = None) -> dict[str, Any]:
    """Synthesize a pure-data `native_diff_v2` fixture by running retail machine code directly
    on host x86-64 silicon and selecting deterministic, non-faulting, observable cases."""
    mapper = RetailImageMapper.cached(project.data)
    analysis = _analyze_retail_function(mapper.elf, fn_name)
    if analysis["uses_fs_tls"]:
        raise ValueError(f"native_diff_v2: {fn_name} uses FS/GS TLS segment register")

    abi_info = _infer_abi(project, fn_name, analysis)
    callees = analysis["callees"]
    callee_addrs = analysis["callee_addrs"]
    has_indirect = bool(analysis["has_indirect_call"])

    lib = mapper.lib
    bufs = [lib.native_alloc_rw(BUF_SIZE) for _ in range(6)]
    if any(not b for b in bufs):
        raise OSError("native_alloc_rw failed")

    selected: list[dict[str, Any]] = []
    observable_any = False

    with tempfile.TemporaryDirectory(prefix=f"nv2_synth_{fn_name}_") as tmp:
        mocks_so = Path(tmp) / "mocks.so"
        lm = None
        vtable_ptr = 0
        if callees or has_indirect:
            ok_m, err_m = _compile_v2_mocks_so(
                callees, [], mapper.base, mocks_so, callee_gp_argc=abi_info.get("callee_gp_argc")
            )
            if not ok_m:
                raise ValueError(f"native_diff_v2 mock compile failed: {err_m}")
            lm = ctypes.CDLL(str(mocks_so), mode=ctypes.RTLD_GLOBAL)
            lm.__v2_reset.argtypes = [ctypes.c_uint64]
            lm.__v2_reset.restype = None
            lm.__v2_hash.argtypes = []
            lm.__v2_hash.restype = ctypes.c_uint64
            lm.__v2_call_count.argtypes = []
            lm.__v2_call_count.restype = ctypes.c_uint64
            lm.__v2_get_mock_vtable.argtypes = []
            lm.__v2_get_mock_vtable.restype = ctypes.c_void_p
            vtable_ptr = int(lm.__v2_get_mock_vtable()) if has_indirect else 0

        try:
            # Patch direct callees in mapped retail text
            mapper.reset_text()
            if lm is not None and callees:
                for cname in callees:
                    c_va = callee_addrs[cname]
                    sym_ptr = ctypes.cast(getattr(lm, cname), ctypes.c_void_p).value
                    if lib.native_patch_abs_jmp(mapper.base + c_va, sym_ptr) != 0:
                        raise ValueError(f"native_diff_v2: failed to patch callee {cname} at {c_va:#x}")

            fn_ptr = mapper.base + analysis["address"]
            gp_mask = abi_info["gp_ptr_mask"]
            stack_argc = abi_info["stack_argc"]
            ret_kind = abi_info["ret_kind"]

            # Candidate seeds: mix of zero_bg, diverse scalar/float, and pointer-rich demand-arena inputs
            candidates: list[dict[str, Any]] = list(trace_cases or [])
            for i in range(max(num_cases * 2, 48)):
                if i % 3 == 0:
                    candidates.append({"seed": 20000 + i, "zero_bg": False, "ptr_rich": True})
                else:
                    candidates.append({"seed": 20000 + i, "zero_bg": (i < 4 or i % 5 == 0), "ptr_rich": False})

            for cand in candidates:
                if len(selected) >= num_cases:
                    break
                seed = int(cand.get("seed", 1))
                zero_bg = bool(cand.get("zero_bg", False))
                ptr_rich = bool(cand.get("ptr_rich", False))

                # Run twice to prove 100% determinism
                snaps_before = []
                outs = []
                faulted = False
                for _rep in range(2):
                    mapper.reset_rw()
                    mapper.reset_arena()
                    rng = random.Random(seed)
                    buf_init = [
                        _fill_buf_deterministic(
                            b, BUF_SIZE, rng, zero_bg,
                            ptr_rich=ptr_rich, arena_base=mapper.arena_base, vtable_ptr=vtable_ptr, buf_index=bi,
                        )
                        for bi, b in enumerate(bufs)
                    ]
                    if _rep == 0:
                        snaps_before = buf_init
                    st = _seed_state_ex(cand, bufs, gp_mask, stack_argc, mapper.arena_base)
                    if lm is not None:
                        lm.__v2_reset(seed)
                    sig = lib.native_call_ex(fn_ptr, ctypes.byref(st), DEFAULT_TIMEOUT_US)
                    if sig != 0:
                        faulted = True
                        break
                    after = [ctypes.string_at(b, BUF_SIZE) for b in bufs]
                    chash = int(lm.__v2_hash()) if lm is not None else 0
                    ccnt = int(lm.__v2_call_count()) if lm is not None else 0
                    outs.append((int(st.rax_out), bytes(st.xmm0_out), after, chash, ccnt))

                if faulted or len(outs) != 2 or outs[0] != outs[1]:
                    continue

                rax0, xmm0, after0, _chash, ccnt = outs[0]
                mem_changed = any(a != b for a, b in zip(after0, snaps_before))
                ret_obs = (
                    (ret_kind == "xmm" and xmm0 != b"\x00" * 16)
                    or (ret_kind != "void" and rax0 != 0)
                )
                if mem_changed or ret_obs or ccnt > 0:
                    observable_any = True
                selected.append(cand)

        finally:
            mapper.reset_text()
            mapper.reset_rw()
            mapper.reset_arena()
            if lm is not None:
                _dlclose(getattr(lm, "_handle", None))
                lm = None
            for b in bufs:
                lib.native_free_mem(b, BUF_SIZE)

    if len(selected) < 8:
        raise ValueError(f"native_diff_v2: only {len(selected)}/8 clean deterministic hardware cases for {fn_name}")
    if not observable_any:
        raise ValueError(f"native_diff_v2: no observable effect across {len(selected)} hardware cases for {fn_name}")

    return {
        "schema": SCHEMA_VERSION,
        "kind": "native_diff_v2",
        "function": fn_name,
        "address": analysis["address"],
        "size": analysis["size"],
        "abi": abi_info["abi"],
        "expected": "native_diff_v2 passed",
        "gp_ptr_mask": abi_info["gp_ptr_mask"],
        "gp_argc": abi_info["gp_argc"],
        "xmm_mask": abi_info["xmm_mask"],
        "stack_argc": abi_info["stack_argc"],
        "ret_kind": abi_info["ret_kind"],
        "callees": callees,
        "callee_gp_argc": abi_info.get("callee_gp_argc") or {},
        "has_indirect_call": has_indirect,
        "cases": selected,
    }


def execute(image: bytes, spec: dict[str, Any], lib_path: str | None = None) -> str:
    """Official replay runner entrypoint for `kind == 'native_diff_v2'` fixtures."""
    if spec.get("kind") != "native_diff_v2":
        raise ValueError("Expected kind == 'native_diff_v2'")
    fn_name = str(spec["function"])
    cases = list(spec.get("cases") or [])
    if len(cases) < 1:
        raise ValueError(f"native_diff_v2 spec for {fn_name} has no cases")

    mapper = RetailImageMapper.cached(image)
    lib = mapper.lib
    callees = list(spec.get("callees") or [])
    gp_mask = int(spec.get("gp_ptr_mask", 0x3F))
    stack_argc = int(spec.get("stack_argc", 0))
    ret_kind = str(spec.get("ret_kind", "gp_or_void"))
    fn_addr = int(spec["address"])

    # Discover undefined D_XXXXXXXX globals from candidate .so so we bind them to RETAIL_BASE + RVA!
    globals_ref: list[str] = []
    if lib_path is not None:
        globals_ref = [f"D_{hx}" for hx in _extract_globals_from_so(Path(lib_path))]

    # Identify RW global addresses to diff (64-byte window each)
    rw_global_addrs: list[tuple[str, int]] = []
    for gname in globals_ref:
        g_va = int(gname[2:], 16)
        g_abs = mapper.base + g_va
        for rw_start, rw_sz in mapper.rw_mappings:
            if rw_start <= g_abs and g_abs + 64 <= rw_start + rw_sz:
                rw_global_addrs.append((gname, g_abs))
                break

    # Reuse the EXACT SAME 6 buffer addresses for retail and candidate so pointer-valued
    # arguments (and pointer-to-self fields or mock call args) match bit-for-bit!
    bufs = [lib.native_alloc_rw(BUF_SIZE) for _ in range(6)]
    if any(not b for b in bufs):
        raise OSError("native_alloc_rw failed")

    with tempfile.TemporaryDirectory(prefix=f"nv2_exec_{fn_name}_") as tmp:
        mocks_so = Path(tmp) / "mocks.so"
        lm = None
        has_indirect = bool(spec.get("has_indirect_call", False))
        vtable_ptr = 0
        if callees or globals_ref or has_indirect:
            ok_m, err_m = _compile_v2_mocks_so(
                callees, globals_ref, mapper.base, mocks_so, callee_gp_argc=spec.get("callee_gp_argc")
            )
            if not ok_m:
                raise ValueError(f"native_diff_v2 mock/global link failed: {err_m}")
            lm = ctypes.CDLL(str(mocks_so), mode=ctypes.RTLD_GLOBAL)
            lm.__v2_reset.argtypes = [ctypes.c_uint64]
            lm.__v2_reset.restype = None
            lm.__v2_hash.argtypes = []
            lm.__v2_hash.restype = ctypes.c_uint64
            lm.__v2_get_mock_vtable.argtypes = []
            lm.__v2_get_mock_vtable.restype = ctypes.c_void_p
            vtable_ptr = int(lm.__v2_get_mock_vtable()) if has_indirect else 0

        cand_ptr = None
        lb = None
        if lib_path is not None:
            lb = ctypes.CDLL(str(lib_path))
            cand_ptr = ctypes.cast(getattr(lb, fn_name), ctypes.c_void_p).value

        try:
            mapper.reset_text()
            if lm is not None and callees:
                for cname in callees:
                    c_va = int(cname[5:], 16)
                    sym_ptr = ctypes.cast(getattr(lm, cname), ctypes.c_void_p).value
                    if lib.native_patch_abs_jmp(mapper.base + c_va, sym_ptr) != 0:
                        raise ValueError(f"native_diff_v2: failed to patch callee {cname}")

            retail_ptr = mapper.base + fn_addr
            passed = 0
            for idx, case in enumerate(cases):
                seed = int(case.get("seed", 1))
                zero_bg = bool(case.get("zero_bg", False))
                ptr_rich = bool(case.get("ptr_rich", False))

                # 1. Run retail on pristine mapped image + bufs
                mapper.reset_rw()
                mapper.reset_arena()
                rng = random.Random(seed)
                snaps = [
                    _fill_buf_deterministic(
                        b, BUF_SIZE, rng, zero_bg,
                        ptr_rich=ptr_rich, arena_base=mapper.arena_base, vtable_ptr=vtable_ptr, buf_index=bi,
                    )
                    for bi, b in enumerate(bufs)
                ]

                st_a = _seed_state_ex(case, bufs, gp_mask, stack_argc, mapper.arena_base)
                if lm is not None:
                    lm.__v2_reset(seed)
                sig_a = lib.native_call_ex(retail_ptr, ctypes.byref(st_a), DEFAULT_TIMEOUT_US)
                if sig_a != 0:
                    raise ValueError(f"native_diff_v2 reference faulted in {fn_name} case {idx}: sig={sig_a} addr={st_a.fault_addr:#x}")
                hash_a = int(lm.__v2_hash()) if lm is not None else 0
                out_a = [ctypes.string_at(b, BUF_SIZE) for b in bufs]
                glob_a = [ctypes.string_at(addr, 64) for _gn, addr in rw_global_addrs]

                if cand_ptr is None:
                    passed += 1
                    continue

                # 2. Run Rust candidate on EXACT same pristine mapped image + SAME buffer addresses!
                mapper.reset_rw()
                mapper.reset_arena()
                for b, s in zip(bufs, snaps):
                    ctypes.memmove(b, s, BUF_SIZE)
                st_b = _seed_state_ex(case, bufs, gp_mask, stack_argc, mapper.arena_base)
                if lm is not None:
                    lm.__v2_reset(seed)
                sig_b = lib.native_call_ex(cand_ptr, ctypes.byref(st_b), DEFAULT_TIMEOUT_US)
                if sig_b != 0:
                    raise ValueError(
                        f"native_diff_v2 candidate faulted in {fn_name} case {idx}: sig={sig_b} fault_addr={st_b.fault_addr:#x}"
                    )
                hash_b = int(lm.__v2_hash()) if lm is not None else 0
                out_b = [ctypes.string_at(b, BUF_SIZE) for b in bufs]
                glob_b = [ctypes.string_at(addr, 64) for _gn, addr in rw_global_addrs]

                if lm is not None and hash_a != hash_b:
                    raise ValueError(
                        f"native_diff_v2 mismatch in calls ({fn_name} case {idx}): ref_hash={hash_a:#x} cand_hash={hash_b:#x}"
                    )
                if ret_kind == "gp" and st_a.rax_out != st_b.rax_out:
                    raise ValueError(
                        f"native_diff_v2 mismatch in return ({fn_name} case {idx}): expected {st_a.rax_out:#x}, got {st_b.rax_out:#x}"
                    )
                if ret_kind == "xmm" and bytes(st_a.xmm0_out) != bytes(st_b.xmm0_out):
                    raise ValueError(
                        f"native_diff_v2 mismatch in xmm0 ({fn_name} case {idx}): expected {bytes(st_a.xmm0_out).hex()}, got {bytes(st_b.xmm0_out).hex()}"
                    )
                for k in range(6):
                    if not (gp_mask & (1 << k)):
                        continue
                    if out_a[k] != out_b[k]:
                        off = next(j for j in range(BUF_SIZE) if out_a[k][j] != out_b[k][j])
                        raise ValueError(
                            f"native_diff_v2 mismatch in memory ({fn_name} case {idx}): arg{k}+{off:#x} "
                            f"expected {out_a[k][off:off+8].hex()}, got {out_b[k][off:off+8].hex()}"
                        )
                for (gname, _addr), ga, gb in zip(rw_global_addrs, glob_a, glob_b):
                    if ga != gb:
                        off = next(j for j in range(64) if ga[j] != gb[j])
                        raise ValueError(
                            f"native_diff_v2 mismatch in global {gname}+{off:#x} ({fn_name} case {idx}): "
                            f"expected {ga[off:off+8].hex()}, got {gb[off:off+8].hex()}"
                        )
                passed += 1

            return f"native_diff_v2 passed ({passed}/{len(cases)} hardware cases)"
        finally:
            mapper.reset_text()
            mapper.reset_rw()
            mapper.reset_arena()
            if lb is not None:
                _dlclose(getattr(lb, "_handle", None))
                lb = None
            if lm is not None:
                _dlclose(getattr(lm, "_handle", None))
                lm = None
            for b in bufs:
                lib.native_free_mem(b, BUF_SIZE)


def negative(spec: dict[str, Any]) -> str:
    """Emit a deliberately wrong Rust candidate that must fail `execute()`."""
    fn = spec["function"]
    ret_kind = spec.get("ret_kind", "gp_or_void")
    gp_mask = int(spec.get("gp_ptr_mask", 0))
    mutate = "if !p.is_null() { *p ^= 0x55AA55AA55AA55AA; } " if (gp_mask & 1) else ""
    if ret_kind == "xmm":
        return f'#[no_mangle]\npub unsafe extern "C" fn {fn}(p: *mut u64) -> f32 {{ {mutate}123456.75 }}\n'
    if ret_kind == "void":
        return f'#[no_mangle]\npub unsafe extern "C" fn {fn}(p: *mut u64) {{ {mutate}}}\n'
    return f'#[no_mangle]\npub unsafe extern "C" fn {fn}(p: *mut u64) -> u64 {{ {mutate}0xDEADBEEFCAFEBABE }}\n'


def register_and_promote(project, functions: list[str], *, overwrite_existing: bool = False) -> dict[str, Any]:
    """Synthesize, negative-control verify, register, and promote `native_diff_v2` fixtures."""
    t0 = time.monotonic()
    st = project.status()
    promoted: list[str] = []
    skipped: list[str] = []
    failed: list[dict[str, str]] = []

    for fn in functions:
        if (st.get(fn) or {}).get("status") == "verified":
            skipped.append(fn)
            continue
        fx_path = project.root / "fixtures" / f"{fn}.json"
        if fx_path.is_file() and not overwrite_existing:
            skipped.append(fn)
            continue
        try:
            spec = synthesize(project, fn)
            # Negative control check: wrong Rust MUST fail!
            with tempfile.TemporaryDirectory(prefix=f"nv2_neg_{fn}_") as tmp:
                neg_so = Path(tmp) / "neg.so"
                ok_r, err_r = native_hw_runner.compile_rust_cdylib(negative(spec), neg_so)
                if not ok_r:
                    raise ValueError(f"negative compile failed: {err_r[:120]}")
                rejected = False
                try:
                    execute(project.data, spec, str(neg_so))
                except ValueError:
                    rejected = True
                if not rejected:
                    raise ValueError("negative control was not rejected by native_diff_v2")
            if overwrite_existing and fx_path.is_file():
                fx_path.unlink()
            project.register(fn, spec, sys.modules[__name__])
            promoted.append(fn)
        except Exception as exc:
            failed.append({"function": fn, "error": str(exc)[:220]})

    # Clear preflight/deferred/holds for promoted functions
    if promoted:
        from . import c_donor_diff
        c_donor_diff._clear_blocked_entries(project, promoted)

    return {
        "ok": True,
        "elapsed_s": round(time.monotonic() - t0, 2),
        "attempted": len(functions),
        "promoted": len(promoted),
        "skipped": len(skipped),
        "failed_count": len(failed),
        "promoted_functions": promoted,
        "failed": failed[:25],
    }


def import_runtime_traces(
    project,
    fn_name: str,
    trace_cases: list[dict[str, Any]],
    *,
    register: bool = True,
    overwrite_existing: bool = True,
) -> dict[str, Any]:
    """Import real runtime trace snapshots (e.g. from `tlg-probe.exe` or an emulator hook)
    directly into a `native_diff_v2` pure-data fixture. Each trace case may specify:
    `seed`, `gp_in` (list of 6 ints/None), `xmm_in` (list of 8 hex strings), `stack_in` (list of ints),
    `zero_bg`, and `ptr_rich`."""
    spec = synthesize(project, fn_name, trace_cases=trace_cases)
    with tempfile.TemporaryDirectory(prefix=f"nv2_tr_{fn_name}_") as tmp:
        neg_so = Path(tmp) / "neg.so"
        ok_r, err_r = native_hw_runner.compile_rust_cdylib(negative(spec), neg_so)
        if not ok_r:
            raise ValueError(f"negative compile failed: {err_r[:120]}")
        rejected = False
        try:
            execute(project.data, spec, str(neg_so))
        except ValueError:
            rejected = True
        if not rejected:
            raise ValueError("negative control was not rejected after runtime trace import")
    if register:
        fx_path = project.root / "fixtures" / f"{fn_name}.json"
        if overwrite_existing and fx_path.is_file():
            fx_path.unlink()
        project.register(fn_name, spec, sys.modules[__name__])
        from . import c_donor_diff
        c_donor_diff._clear_blocked_entries(project, [fn_name])
    return {"ok": True, "function": fn_name, "cases": len(spec["cases"]), "registered": register}


def register_cli(subs) -> None:
    sub = subs.add_parser(
        "native-diff-v2",
        help="Pure-data native x86-64 hardware differential verifier (memfd ELF + direct call mocks + zero drift)",
    )
    sub.add_argument("--synthesize", default=None, help="Synthesize and register a single function")
    sub.add_argument("--sweep-blocked", action="store_true", help="Sweep all remaining blocked reachable functions")
    sub.add_argument("--import-trace", default=None, help="Path to JSON file with {function, cases} runtime traces")
    sub.add_argument("--limit", type=int, default=0, help="Optional cap on functions to sweep")
    sub.add_argument("--overwrite", action="store_true", help="Overwrite existing open fixtures")


if __name__ == "__main__":
    if len(sys.argv) < 3:
        raise SystemExit("Usage: native_diff_v2.py <fixture.json> <image.elf> [candidate.so]")
    _spec = json.loads(Path(sys.argv[1]).read_text())
    _image = Path(sys.argv[2]).read_bytes()
    _lib = sys.argv[3] if len(sys.argv) > 3 else None
    print(execute(_image, _spec, _lib))
