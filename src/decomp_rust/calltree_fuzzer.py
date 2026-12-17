"""Linked-payload un-mocked call-tree differential fuzzer (`rust_payload.elf` vs retail `eboot.elf`).

Executes verified Rust functions *together with all of their real linked Rust callees*
against retail `eboot.elf` inside Unicorn + VEX AVX2/FMA3 fallback with ZERO mocks,
catching multi-function integration bugs locally on Linux before uploading to Windows.

Zero frozen-runner edits, zero revision drift.
"""
from __future__ import annotations

import io
import json
import random
import struct
import time
from pathlib import Path
from typing import Any

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_INSN_INVALID, UcError
import unicorn.x86_const as X

STACK_BASE = 0x2000_0000
STACK_SIZE = 0x10_0000
STACK_RSP = 0x2008_0000
ARENA_BASE = 0x2100_0000
ARENA_STRIDE = 0x4000
ARENA_SLOTS = 6
ARENA_TOTAL = 0x3_0000  # includes canary page at 0x21028000
CANARY_PTR_VA = 0x00D9_DE00
CANARY_SLOT_VA = 0x2102_8000
RET_TRAMP_VA = 0x2200_0000

GP_ARG_REGS = (
    X.UC_X86_REG_RDI,
    X.UC_X86_REG_RSI,
    X.UC_X86_REG_RDX,
    X.UC_X86_REG_RCX,
    X.UC_X86_REG_R8,
    X.UC_X86_REG_R9,
)
XMM_ARG_REGS = (
    X.UC_X86_REG_XMM0,
    X.UC_X86_REG_XMM1,
    X.UC_X86_REG_XMM2,
    X.UC_X86_REG_XMM3,
)

SCALAR_POOL = (0, 1, 2, 4, 8, 16, 32, 64, 128, 0xE, 0x10, 0x14, 1920, 1080, 0xFFFF_FFFF)


class LinkedDiffVM:
    """Dual Unicorn VM comparing retail `eboot.elf` against linked `rust_payload.elf`."""

    def __init__(self, project):
        from . import abi_oracle, elf_image, vex_emu

        self.project = project
        self.retail = elf_image.ElfImage.cached(project.data)
        pl_path = project.root / "linked-crate" / "build" / "rust_payload.elf"
        sym_path = project.root / "linked-crate" / "build" / "linked_symbols.json"
        if not pl_path.is_file() or not sym_path.is_file():
            raise FileNotFoundError("Build linked-crate first (missing rust_payload.elf / linked_symbols.json)")
        self.payload = elf_image.ElfImage(pl_path.read_bytes())
        self.lsyms: dict[str, int] = json.loads(sym_path.read_text())
        self.oracle = abi_oracle.load_oracle(project, build_if_missing=True)
        self.md = Cs(CS_ARCH_X86, CS_MODE_64)
        self.md.detail = True
        self.vex = vex_emu.VexEmulator()

        self.uc_ref = self._make_vm(use_rust=False)
        self.uc_rust = self._make_vm(use_rust=True)

    def _on_insn_invalid(self, uc, _user_data):
        rip = uc.reg_read(X.UC_X86_REG_RIP)
        code = bytes(uc.mem_read(rip, 16))
        ins = next(self.md.disasm(code, rip), None)
        if ins is None:
            return False
        try:
            self.vex.step(uc, ins)
            uc.reg_write(X.UC_X86_REG_RIP, rip + ins.size)
            return True
        except Exception:
            return False

    def _make_vm(self, use_rust: bool) -> Uc:
        uc = Uc(UC_ARCH_X86, UC_MODE_64)
        uc.ctl_set_cpu_model(X.UC_CPU_X86_HASWELL)
        uc.hook_add(UC_HOOK_INSN_INVALID, self._on_insn_invalid)

        all_segs = list(self.retail.segments) + (list(self.payload.segments) if use_rust else [])
        ranges = sorted((s[0] & ~0xFFF, (s[2] + 0xFFF) & ~0xFFF) for s in all_segs)
        merged: list[tuple[int, int]] = []
        for lo, hi in ranges:
            if merged and lo <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
            else:
                merged.append((lo, hi))
        for lo, hi in merged:
            uc.mem_map(lo, hi - lo)

        for v_start, v_fend, _v_mend, foff, _flags in self.retail.segments:
            if v_fend > v_start:
                uc.mem_write(v_start, self.project.data[foff:foff + (v_fend - v_start)])

        if use_rust:
            pl_bytes = self.payload.data
            for v_start, v_fend, _v_mend, foff, _flags in self.payload.segments:
                if v_fend > v_start:
                    uc.mem_write(v_start, pl_bytes[foff:foff + (v_fend - v_start)])
            elf = ELFFile(io.BytesIO(pl_bytes))
            rela = elf.get_section_by_name(".rela.dyn")
            if rela:
                for r in rela.iter_relocations():
                    if r["r_info_type"] == 8:  # R_X86_64_RELATIVE
                        uc.mem_write(r["r_offset"], struct.pack("<Q", r["r_addend"]))

        uc.mem_map(STACK_BASE, STACK_SIZE)
        uc.mem_map(ARENA_BASE, ARENA_TOTAL)
        uc.mem_map(RET_TRAMP_VA, 0x1000)
        uc.mem_write(RET_TRAMP_VA, b"\x90\x90\x90\x90")
        try:
            uc.mem_write(CANARY_PTR_VA, struct.pack("<Q", CANARY_SLOT_VA))
        except UcError:
            pass
        uc.mem_write(CANARY_SLOT_VA, struct.pack("<Q", 0x1122334455667788))
        return uc

    def _run_one(
        self,
        uc: Uc,
        entry: int,
        gp_vals: list[int],
        xmm_vals: list[int],
        arena_init: bytes,
        max_insns: int,
    ) -> tuple[bool, int, int, bytes, str | None]:
        uc.mem_write(ARENA_BASE, arena_init)
        uc.mem_write(STACK_RSP - 0x400, b"\x00" * 0x440)
        uc.mem_write(STACK_RSP, struct.pack("<Q", RET_TRAMP_VA))
        uc.reg_write(X.UC_X86_REG_RSP, STACK_RSP)
        uc.reg_write(X.UC_X86_REG_RBP, STACK_RSP + 0x100)
        uc.reg_write(X.UC_X86_REG_RAX, 0)
        for reg, val in zip(GP_ARG_REGS, gp_vals):
            uc.reg_write(reg, val)
        for reg, val in zip(XMM_ARG_REGS, xmm_vals):
            uc.reg_write(reg, val)
        try:
            uc.emu_start(entry, RET_TRAMP_VA, count=max_insns)
            rip = uc.reg_read(X.UC_X86_REG_RIP)
            if rip != RET_TRAMP_VA:
                return False, 0, 0, b"", f"timeout@0x{rip:x}"
            rax = uc.reg_read(X.UC_X86_REG_RAX)
            xmm0 = uc.reg_read(X.UC_X86_REG_XMM0)
            mem = bytes(uc.mem_read(ARENA_BASE, ARENA_SLOTS * ARENA_STRIDE))
            return True, rax, xmm0, mem, None
        except UcError as exc:
            rip = uc.reg_read(X.UC_X86_REG_RIP)
            return False, 0, 0, b"", f"{exc}@0x{rip:x}"

    def fuzz_function(self, fn_name: str, cases: int = 12, max_insns: int = 50000, seed: int = 1337) -> dict[str, Any]:
        """Run `cases` un-mocked differential inputs on `fn_name` (retail vs linked Rust)."""
        if fn_name not in self.lsyms:
            return {"function": fn_name, "error": "not_in_linked_symbols"}
        fn_info = (self.oracle.get("functions") or {}).get(fn_name)
        if not fn_info:
            return {"function": fn_name, "error": "not_in_oracle"}

        ref_entry = int(fn_info["va"])
        rust_entry = int(self.lsyms[fn_name])
        gp_n = max(1, min(6, int(fn_info.get("gp_n", 1))))
        ret_k = fn_info.get("ret", "gp_or_void")

        rng = random.Random(seed ^ ref_entry)
        completed = 0
        mismatches: list[dict[str, Any]] = []

        for ci in range(cases):
            # Build arena buffer: first 2 cases zeroed, then structured small ints/floats
            if ci == 0:
                arena = b"\x00" * (ARENA_SLOTS * ARENA_STRIDE)
            else:
                buf = bytearray(ARENA_SLOTS * ARENA_STRIDE)
                for s in range(ARENA_SLOTS):
                    base = s * ARENA_STRIDE
                    # Seed first 128 bytes of each slot with small valid ints / pointers
                    for off in range(0, 128, 4):
                        v = rng.choice(SCALAR_POOL) if rng.random() < 0.7 else rng.randint(0, 255)
                        struct.pack_into("<I", buf, base + off, v & 0xFFFF_FFFF)
                arena = bytes(buf)

            gp_vals = []
            for ai in range(6):
                if ai < gp_n:
                    if ci % 2 == 0 or ai == 0:
                        gp_vals.append(ARENA_BASE + ai * ARENA_STRIDE)
                    else:
                        gp_vals.append(rng.choice(SCALAR_POOL))
                else:
                    gp_vals.append(0)
            xmm_vals = [0] * 4

            ok1, rax1, xmm1, mem1, err1 = self._run_one(self.uc_ref, ref_entry, gp_vals, xmm_vals, arena, max_insns)
            if not ok1:
                continue  # Retail itself faulted on random input (invalid struct layout)
            ok2, rax2, xmm2, mem2, err2 = self._run_one(self.uc_rust, rust_entry, gp_vals, xmm_vals, arena, max_insns)
            completed += 1

            if not ok2:
                mismatches.append({"case": ci, "kind": "rust_fault", "detail": err2, "args": [hex(x) for x in gp_vals[:gp_n]]})
                continue
            if ret_k == "gp" and (rax1 & 0xFFFF_FFFF) != (rax2 & 0xFFFF_FFFF):
                mismatches.append({"case": ci, "kind": "rax_mismatch", "retail": hex(rax1), "rust": hex(rax2), "args": [hex(x) for x in gp_vals[:gp_n]]})
                continue
            if ret_k == "xmm" and xmm1 != xmm2:
                mismatches.append({"case": ci, "kind": "xmm0_mismatch", "retail": hex(xmm1), "rust": hex(xmm2), "args": [hex(x) for x in gp_vals[:gp_n]]})
                continue
            if mem1 != mem2:
                # Find first differing byte
                diff_off = next(k for k in range(len(mem1)) if mem1[k] != mem2[k])
                mismatches.append({
                    "case": ci,
                    "kind": "mem_mismatch",
                    "offset": hex(diff_off),
                    "retail_bytes": mem1[diff_off:diff_off + 8].hex(),
                    "rust_bytes": mem2[diff_off:diff_off + 8].hex(),
                    "args": [hex(x) for x in gp_vals[:gp_n]],
                })

        return {
            "function": fn_name,
            "cases_attempted": cases,
            "cases_completed": completed,
            "mismatches_count": len(mismatches),
            "mismatches": mismatches[:5],
        }


def sweep_subsystem_roots(
    project,
    roots: list[str] | None = None,
    cases: int = 10,
    limit: int = 60,
) -> dict[str, Any]:
    """Run un-mocked linked-payload differential fuzzing across subsystem root functions."""
    t0 = time.monotonic()
    vm = LinkedDiffVM(project)
    fns_meta = vm.oracle.get("functions") or {}

    if roots is None:
        # Select multi-callee, high-fan-in verified functions (best integration coverage)
        cands = []
        for fn, info in fns_meta.items():
            if fn not in vm.lsyms:
                continue
            n_callees = len(info.get("callees") or {})
            n_callers = int(info.get("callers", 0))
            if n_callees >= 1 and n_callers >= 3 and int(info.get("sz", 0)) <= 4096:
                cands.append((n_callers * (1 + n_callees), fn))
        cands.sort(reverse=True)
        roots = [fn for _, fn in cands[:limit]]

    results = []
    failing = []
    tested_completed = 0
    for fn in roots:
        r = vm.fuzz_function(fn, cases=cases)
        results.append(r)
        if r.get("cases_completed", 0) > 0:
            tested_completed += 1
        if r.get("mismatches_count", 0) > 0:
            failing.append(r)

    report = {
        "elapsed_s": round(time.monotonic() - t0, 2),
        "roots_attempted": len(roots),
        "roots_with_valid_inputs": tested_completed,
        "failing_roots_count": len(failing),
        "failing": failing,
    }
    (project.root / "calltree_fuzz_report.json").write_text(json.dumps(report, indent=2) + "\n")
    return report
