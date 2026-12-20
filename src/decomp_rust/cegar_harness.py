"""Freely upgradable Harness-First Differential CEGAR discovery engine (generation 16).

Intentionally decoupled from the frozen `replay_runtime.py`:
  - Modifying this module NEVER changes the revision hash of any existing or
    newly verified generation-16 fixture!
  - Instead of stalling solvers behind an undecidable upfront 100% static branch
    coverage wall, generates a fast, diverse, deterministic, mutation-checked
    execution harness (12-24+ cases in ~1-6s), then relies on `replay_runtime`'s
    heavy CEGAR differential fuzzing (128 Unicorn cases + 256 native x86-64 AVX2/FMA
    cases + actionable counterexamples) to verify solver Rust implementations.

Upgrades (zero revision drift):
  - ABI sanitization in `plan()` (fixes `KeyError: 0` when static ABI returns int 0)
  - Dynamic import-mock arity trimming on `poison=31` vs `poison=799` divergence
  - Scalar-to-pointer argument promotion when a `u64` parameter is dereferenced
  - Intrusive linked-list cycle closing when pointer-chasing loops exhaust hops
  - Dedicated effect-seeking pass (global gates, non-zero bg, concolic early-exit flip,
    and mock-drained loop synthesis via `mock_out_writes`)
"""
from __future__ import annotations

import random
import re
import threading
import time

from unicorn import (
    UcError,
    UC_HOOK_MEM_READ,
    UC_MEM_READ_UNMAPPED,
    UC_MEM_WRITE_UNMAPPED,
    UC_MEM_FETCH_UNMAPPED,
    x86_const as X,
)

if __package__:
    from . import (
        cegar_kb,
        cegar_rules,
        gen9_synth as g9,
        gen11_synth as g11,
        gen12_synth as g12,
        gen13_synth as g13,
        gen15_synth as g15,
        general_synth as gs,
        replay_runtime as rrt,
        universal_concolic as uconc,
        universal_fuzzer as ufuzz,
    )
else:
    import cegar_kb, cegar_rules, gen9_synth as g9, gen11_synth as g11, gen12_synth as g12, gen13_synth as g13, gen15_synth as g15, general_synth as gs, replay_runtime as rrt, universal_concolic as uconc, universal_fuzzer as ufuzz


def _imp(mod_name: str):
    """Package-safe sibling import (works both inside `decomp_rust` and standalone `-E` script mode)."""
    import importlib
    return importlib.import_module(f"{__package__}.{mod_name}" if __package__ else mod_name)


_RULE_STATS_LOCK = threading.Lock()
_RULE_STATS: dict = {"calls": {}, "hits": {}, "errors": []}


def reset_rule_stats() -> None:
    with _RULE_STATS_LOCK:
        _RULE_STATS["calls"] = {}
        _RULE_STATS["hits"] = {}
        _RULE_STATS["errors"] = []


def get_rule_stats() -> dict:
    with _RULE_STATS_LOCK:
        return {
            "calls": dict(_RULE_STATS["calls"]),
            "hits": dict(_RULE_STATS["hits"]),
            "errors": list(_RULE_STATS["errors"]),
        }


def _record_rule_call(hook: str, hit: bool = False, exc: Exception | None = None) -> None:
    with _RULE_STATS_LOCK:
        _RULE_STATS["calls"][hook] = _RULE_STATS["calls"].get(hook, 0) + 1
        if hit:
            _RULE_STATS["hits"][hook] = _RULE_STATS["hits"].get(hook, 0) + 1
        if exc is not None and len(_RULE_STATS["errors"]) < 12:
            tb = exc.__traceback__
            ln = tb.tb_lineno if tb else 0
            while tb and tb.tb_next:
                tb = tb.tb_next
                ln = tb.tb_lineno
            msg = f"{hook} (line {ln}): {type(exc).__name__}: {str(exc)[:180]}"
            if msg not in _RULE_STATS["errors"]:
                _RULE_STATS["errors"].append(msg)

_PLAN_LOCK = threading.Lock()
_DISCOVER_LOCK = threading.Lock()

# Thread-local / module handoff for pages discovered during a single subprocess discovery call
last_arena_pages: set[int] = set()
last_global_pages: set[int] = set()

CEGAR_DISCOVERY_BUDGET_S = 3.8

_GP_ARG_REGS = (
    X.UC_X86_REG_RDI,
    X.UC_X86_REG_RSI,
    X.UC_X86_REG_RDX,
    X.UC_X86_REG_RCX,
    X.UC_X86_REG_R8,
    X.UC_X86_REG_R9,
)

_REG_UC_MAP = {
    "rax": (X.UC_X86_REG_RAX, 64), "eax": (X.UC_X86_REG_RAX, 32), "ax": (X.UC_X86_REG_RAX, 16), "al": (X.UC_X86_REG_RAX, 8),
    "rbx": (X.UC_X86_REG_RBX, 64), "ebx": (X.UC_X86_REG_RBX, 32), "bx": (X.UC_X86_REG_RBX, 16), "bl": (X.UC_X86_REG_RBX, 8),
    "rcx": (X.UC_X86_REG_RCX, 64), "ecx": (X.UC_X86_REG_RCX, 32), "cx": (X.UC_X86_REG_RCX, 16), "cl": (X.UC_X86_REG_RCX, 8),
    "rdx": (X.UC_X86_REG_RDX, 64), "edx": (X.UC_X86_REG_RDX, 32), "dx": (X.UC_X86_REG_RDX, 16), "dl": (X.UC_X86_REG_RDX, 8),
    "rsi": (X.UC_X86_REG_RSI, 64), "esi": (X.UC_X86_REG_RSI, 32), "si": (X.UC_X86_REG_RSI, 16), "sil": (X.UC_X86_REG_RSI, 8),
    "rdi": (X.UC_X86_REG_RDI, 64), "edi": (X.UC_X86_REG_RDI, 32), "di": (X.UC_X86_REG_RDI, 16), "dil": (X.UC_X86_REG_RDI, 8),
    "rbp": (X.UC_X86_REG_RBP, 64), "ebp": (X.UC_X86_REG_RBP, 32),
    "rsp": (X.UC_X86_REG_RSP, 64), "esp": (X.UC_X86_REG_RSP, 32),
    "r8":  (X.UC_X86_REG_R8, 64),  "r8d":  (X.UC_X86_REG_R8, 32),  "r8w":  (X.UC_X86_REG_R8, 16),  "r8b":  (X.UC_X86_REG_R8, 8),
    "r9":  (X.UC_X86_REG_R9, 64),  "r9d":  (X.UC_X86_REG_R9, 32),  "r9w":  (X.UC_X86_REG_R9, 16),  "r9b":  (X.UC_X86_REG_R9, 8),
    "r10": (X.UC_X86_REG_R10, 64), "r10d": (X.UC_X86_REG_R10, 32), "r10w": (X.UC_X86_REG_R10, 16), "r10b": (X.UC_X86_REG_R10, 8),
    "r11": (X.UC_X86_REG_R11, 64), "r11d": (X.UC_X86_REG_R11, 32), "r11w": (X.UC_X86_REG_R11, 16), "r11b": (X.UC_X86_REG_R11, 8),
    "r12": (X.UC_X86_REG_R12, 64), "r12d": (X.UC_X86_REG_R12, 32), "r12w": (X.UC_X86_REG_R12, 16), "r12b": (X.UC_X86_REG_R12, 8),
    "r13": (X.UC_X86_REG_R13, 64), "r13d": (X.UC_X86_REG_R13, 32), "r13w": (X.UC_X86_REG_R13, 16), "r13b": (X.UC_X86_REG_R13, 8),
    "r14": (X.UC_X86_REG_R14, 64), "r14d": (X.UC_X86_REG_R14, 32), "r14w": (X.UC_X86_REG_R14, 16), "r14b": (X.UC_X86_REG_R14, 8),
    "r15": (X.UC_X86_REG_R15, 64), "r15d": (X.UC_X86_REG_R15, 32), "r15w": (X.UC_X86_REG_R15, 16), "r15b": (X.UC_X86_REG_R15, 8),
}


def _eval_mem_operand(vm, op) -> tuple[int | None, list[tuple[str, int]], int]:
    """Decode `[base + index*scale + disp]` from Capstone `op` using live Unicorn registers.
    Returns `(effective_addr, [(reg_name, reg_val), ...], access_bytes)`."""
    import re as _re
    op_str = getattr(op, "op_str", "") or ""
    m = _re.search(r"\[([^\]]+)\]", op_str)
    if not m:
        return None, [], 8
    expr = m.group(1).strip()
    # Access width hint
    low = op_str.lower()
    if "ymmword ptr" in low:
        width = 32
    elif "xmmword ptr" in low:
        width = 16
    elif "qword ptr" in low:
        width = 8
    elif "dword ptr" in low:
        width = 4
    elif "word ptr" in low:
        width = 2
    elif "byte ptr" in low:
        width = 1
    else:
        width = 8

    # Tokenize signed terms (`+ term` or `- term`)
    norm = expr.replace(" ", "")
    terms = _re.findall(r"[+-]?[^+-]+", norm)
    ea = 0
    regs_used: list[tuple[str, int]] = []
    for t in terms:
        sign = -1 if t.startswith("-") else 1
        body = t.lstrip("+-")
        if not body:
            continue
        if "*" in body:
            parts = body.split("*", 1)
            rname = parts[0].lower()
            try:
                scale = int(parts[1], 0)
            except ValueError:
                return None, regs_used, width
            if rname not in _REG_UC_MAP:
                return None, regs_used, width
            uc_r, bits = _REG_UC_MAP[rname]
            rval = vm.reg_read(uc_r) & ((1 << bits) - 1)
            regs_used.append((rname, rval))
            ea += sign * rval * scale
        elif body.lower() == "rip":
            ea += sign * (op.address + op.size)
        elif body.lower() in _REG_UC_MAP:
            rname = body.lower()
            uc_r, bits = _REG_UC_MAP[rname]
            rval = vm.reg_read(uc_r) & ((1 << bits) - 1)
            regs_used.append((rname, rval))
            ea += sign * rval
        else:
            try:
                ea += sign * int(body, 0)
            except ValueError:
                return None, regs_used, width
    return ea & ((1 << 64) - 1), regs_used, width


# Known VEX mnemonics still unsupported even in additive `gen17_runner` (gather ops only).
# All 26 previously blocked integer/insert/extract/load/mxcsr VEX ops now route cleanly to `gen17_runner`!
UNSUPPORTED_VEX_MNEMONICS = frozenset({
    "vgatherdps", "vgatherqps", "vgatherdpd", "vgatherqpd",
    "vpgatherdd", "vpgatherqd", "vpgatherdq", "vpgatherqq",
})

GEN17_VEX_MNEMONICS = frozenset({
    "vpminsd", "vpmaxsd", "vpminud", "vpmaxud",
    "vpminsw", "vpmaxsw", "vpminuw", "vpmaxuw",
    "vpminsb", "vpmaxsb", "vpminub", "vpmaxub",
    "vpaddq", "vpsubq", "vpcmpeqq", "vpcmpgtq",
    "vpinsrb", "vpinsrw", "vpinsrd", "vpinsrq",
    "vpextrb", "vpextrw", "vpextrd", "vpextrq",
    "vlddqu", "vmovntdqa",
    "vldmxcsr", "vstmxcsr",
})


def _uses_gen17_vex(image, name: str, size: int | None = None) -> bool:
    try:
        from capstone import Cs, CS_ARCH_X86, CS_MODE_64
        elf_image = _imp("elf_image")
        elf = elf_image.ElfImage.cached(image)
        if name.startswith("func_") and len(name) == 13:
            addr = int(name[5:], 16)
            fsize = size or (elf.functions().get(addr, (0,))[0])
        else:
            sym = elf.resolve_symbol(name)
            if not sym:
                return False
            addr, fsize = sym[0], (size or sym[1])
        if not fsize or fsize > 65536:
            return False
        blob = elf.read(addr, fsize)
        if not blob:
            return False
        for op in Cs(CS_ARCH_X86, CS_MODE_64).disasm(blob, addr):
            if op.mnemonic.lower() in GEN17_VEX_MNEMONICS:
                return True
        return False
    except Exception:
        return False


def static_fast_check(image, name: str, size: int | None = None) -> str | None:
    """<1ms static Capstone check for known frozen-runner unsupported VEX opcodes.
    Returns a structured blocker string or None if clear."""
    try:
        from capstone import Cs, CS_ARCH_X86, CS_MODE_64
        elf_image = _imp("elf_image")
        elf = elf_image.ElfImage.cached(image)
        if name.startswith("func_") and len(name) == 13:
            addr = int(name[5:], 16)
            fsize = size or (elf.functions().get(addr, (0,))[0])
        else:
            sym = elf.resolve_symbol(name)
            if not sym:
                return None
            addr, fsize = sym[0], (size or sym[1])
        if not fsize or fsize > 65536:
            return None
        blob = elf.read(addr, fsize)
        if not blob:
            return None
        for op in Cs(CS_ARCH_X86, CS_MODE_64).disasm(blob, addr):
            mn = op.mnemonic.lower()
            if mn in UNSUPPORTED_VEX_MNEMONICS:
                return f"CEGAR declined: unsupported VEX ({mn})"
        return None
    except Exception:
        return None


def _classify_uc_fault(exc: Exception, fault, last_op) -> str:
    mn = last_op.mnemonic.lower() if last_op is not None else "?"
    msg = str(exc)
    if "WRITE_PROT" in msg:
        return f"UC_ERR_WRITE_PROT @ {mn}"
    if "READ_UNMAPPED" in msg or "WRITE_UNMAPPED" in msg:
        kind = "READ_UNMAPPED" if "READ_UNMAPPED" in msg else "WRITE_UNMAPPED"
        if fault is not None:
            faddr = int(fault[1])
            if faddr < 0x10000:
                return f"{kind} (near-NULL) @ {mn}"
            if 0x3FF00000 <= faddr <= 0x40020000:
                return f"{kind} (stack) @ {mn}"
            if rrt.is_arena_addr(faddr):
                return f"{kind} (arena) @ {mn}"
            if faddr >= 0x4000 and faddr < 0x20000000:
                return f"{kind} (global) @ {mn}"
        return f"{kind} @ {mn}"
    if "FETCH_UNMAPPED" in msg:
        return f"UC_ERR_FETCH_UNMAPPED (indirect/bad target) @ {mn}"
    if "INSN_INVALID" in msg:
        return f"UC_ERR_INSN_INVALID @ {mn}"
    return f"{type(exc).__name__}: {msg[:48]} @ {mn}"


class CegarDemandPager(g15.DemandPager15):
    """Upgraded DemandPager for gen-16 CEGAR (zero frozen-file edits):
    - Recovers Python-emulated VEX/AVX memory faults (`universal_vex` bypasses UC_HOOK_MEM_UNMAPPED!)
    - Recovers `#DE` divide-by-zero exceptions on `div`/`idiv` instructions
    - Inherits indirect-call trampoline synthesis and normal Unicorn fault paging from DemandPager15
    - Records structured root-cause diagnostics for Blocker Triage."""

    def __init__(self, *args, protected_pages: set[int] | None = None, **kwargs):
        super().__init__(*args, **kwargs)
        self.last_vex_error: str | None = None
        self.last_uc_error: str | None = None
        self.last_val_error: str | None = None
        self.last_poison_diff: str | None = None
        self._dec_cache: dict[int, object] = {}
        self._protected_pages: set[int] = set(protected_pages or ())
        # Always protect root function pages and installed mock pages so global-page mapping never clobbers 0xC3!
        ref = self.ref
        spec = getattr(ref, "spec", None) or {}
        rlo = int(spec.get("address") or 0)
        rsz = int(spec.get("size") or 0)
        if rlo and rsz:
            for pg in range(rlo & ~4095, ((rlo + rsz - 1) & ~4095) + 1, 4096):
                self._protected_pages.add(pg)
        for maddr in getattr(ref, "mock_addrs", ()):
            self._protected_pages.add(int(maddr) & ~4095)

    def _get_op(self, pc: int | None):
        if pc is None:
            return None
        op = (
            self.op_by_pc.get(pc)
            or (getattr(self.ref, "_op_by_pc", None) or {}).get(pc)
            or self._dec_cache.get(pc)
        )
        if op is not None:
            return op
        try:
            raw_b = self.ref.elf.read(pc, 15)
            if raw_b:
                from capstone import Cs, CS_ARCH_X86, CS_MODE_64
                for _dec in Cs(CS_ARCH_X86, CS_MODE_64).disasm(raw_b, pc, count=1):
                    self._dec_cache[pc] = _dec
                    return _dec
        except Exception:
            pass
        return None

    def play_and_repair(self, case: dict, *, max_hops: int = 16):
        ref = self.ref
        tried_loop_fixes: set[tuple] = set()
        for _hop in range(max_hops):
            try:
                out, _ = ref.play(case, poison=31, observe=True)
                return out, list(ref.trace_log)
            except ValueError as vexc:
                vmsg = str(vexc)
                if vmsg.startswith(("Unaligned vector", "Unaligned 256-bit")):
                    # Auto-repair unaligned SIMD pointer/offset (vmovaps / movaps / vmovdqa)
                    align = 32 if ("256-bit" in vmsg or "ymm" in vmsg.lower()) else 16
                    m_ua = re.search(r"at 0x([0-9a-fA-F]+)", vmsg)
                    repaired_align = False
                    if m_ua:
                        faddr = int(m_ua.group(1), 16)
                        mis = faddr & (align - 1)
                        # 1. Check recently loaded 64-bit pointers that feed faddr
                        for laddr, lval in reversed(ref.recent_loads8[-16:]):
                            if lval >= 0x10000 and 0 <= faddr - lval < 0x1000 and (lval & (align - 1)) != 0 and self._writable(laddr, 8):
                                aligned_v = (lval + align - 1) & ~(align - 1)
                                key = ("uaptr", laddr, aligned_v)
                                if key not in tried_loop_fixes:
                                    tried_loop_fixes.add(key)
                                    case["writes"] = [w for w in case.get("writes", []) if w[0] != laddr]
                                    case["writes"].append([laddr, 8, aligned_v])
                                    repaired_align = True
                                    break
                        # 2. Check scalar/pointer arguments in case["args"]
                        if not repaired_align and isinstance(case.get("args"), list):
                            for ai, av in enumerate(case["args"]):
                                if isinstance(av, int) and av > 0 and (av & (align - 1)) == mis:
                                    aligned_a = av & ~(align - 1)
                                    key = ("uaarg", ai, aligned_a)
                                    if key not in tried_loop_fixes:
                                        tried_loop_fixes.add(key)
                                        case["args"][ai] = aligned_a
                                        repaired_align = True
                                        break
                        # 3. Check if a recent mocked return fed an unaligned address
                        if not repaired_align and ref.recorded_calls:
                            for _, call_sl, _ in reversed(ref.recorded_calls[-4:]):
                                sk = str(call_sl)
                                cur_ret = case.get("tramp_rets", {}).get(sk, 0)
                                cur_v = cur_ret[-1] if isinstance(cur_ret, list) and cur_ret else (cur_ret if isinstance(cur_ret, int) else 0)
                                if cur_v >= 0x10000 and 0 <= faddr - cur_v < 0x1000 and (cur_v & (align - 1)) != 0:
                                    aligned_r = (cur_v + align - 1) & ~(align - 1)
                                    key = ("uaret", sk, aligned_r)
                                    if key not in tried_loop_fixes:
                                        tried_loop_fixes.add(key)
                                        case.setdefault("tramp_rets", {})[sk] = aligned_r
                                        repaired_align = True
                                        break
                    if repaired_align:
                        continue
                    self.last_vex_error = vmsg[:80]
                    return None, []
                if any(
                    vmsg.startswith(pfx)
                    for pfx in ("Unsupported VEX", "Unsupported YMM", "AVX-512", "Segmented vector")
                ):
                    self.last_vex_error = vmsg[:80]
                    return None, []
                self.last_val_error = vmsg[:80]
                # Break infinite / bound-exceeding loops on `Instruction bound` or `Step budget`!
                if "Instruction bound" in vmsg or "Step budget" in vmsg:
                    patched_loop = False
                    # (a) Mocked/indirect call loop (`while (mock() != sentinel)` or `while (p->head) pop(p)`)
                    if len(ref.recorded_calls) >= 4:
                        _, last_sl, last_gps = ref.recorded_calls[-1]
                        _, prev_sl, prev_gps = ref.recorded_calls[-2]
                        if last_sl == prev_sl:
                            # (a1) Try draining a loaded non-zero pointer field via `mock_out_writes` first
                            if last_gps == prev_gps:
                                for laddr, lval in reversed(ref.recent_loads8[-24:]):
                                    if lval == 0:
                                        continue
                                    for ai, bp in enumerate(last_gps):
                                        if bp >= 0x10000 and 0 <= laddr - bp < 0x400:
                                            key = ("mow", last_sl, ai, laddr - bp)
                                            if key in tried_loop_fixes:
                                                continue
                                            tried_loop_fixes.add(key)
                                            mow = case.setdefault("mock_out_writes", {})
                                            entries = mow.setdefault(str(last_sl), [])
                                            entry = [ai, laddr - bp, 8, 0]
                                            if entry not in entries:
                                                entries.append(entry)
                                                patched_loop = True
                                                break
                                    if patched_loop:
                                        break
                            # (a2) Try flipping/sequencing `tramp_rets[last_sl]` using recent `cmp reg, IMM` sentinels (e.g. `cmp rax, -2`)
                            if not patched_loop:
                                sk = str(last_sl)
                                cur_ret = case.get("tramp_rets", {}).get(sk, 0)
                                cur_v = cur_ret[-1] if isinstance(cur_ret, list) and cur_ret else (cur_ret if isinstance(cur_ret, int) else 0)
                                cand_rets: list[int] = []
                                for pc_l in reversed(ref.trace_log[-24:]):
                                    op_l = self._get_op(pc_l)
                                    if op_l is None:
                                        continue
                                    if op_l.mnemonic.lower() in ("cmp", "sub") and "," in (op_l.op_str or ""):
                                        rhs = op_l.op_str.split(",")[-1].strip()
                                        try:
                                            iv = int(rhs, 0) & ((1 << 64) - 1)
                                            if iv != cur_v and iv not in cand_rets:
                                                cand_rets.append(iv)
                                        except ValueError:
                                            pass
                                for dv in (0, 1, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFF):
                                    if dv != cur_v and dv not in cand_rets:
                                        cand_rets.append(dv)
                                for nv in cand_rets:
                                    key = ("ret", sk, nv)
                                    if key in tried_loop_fixes:
                                        continue
                                    tried_loop_fixes.add(key)
                                    case.setdefault("tramp_rets", {})[sk] = [cur_v, nv] if cur_v != nv else nv
                                    patched_loop = True
                                    break
                    # (b) Unmocked sequential-zero array/table scan (`while (tbl[i] == 0) i++`)
                    if not patched_loop and not ref.recorded_calls and len(ref.recent_loads8) >= 6:
                        tail6 = ref.recent_loads8[-6:]
                        if all(v == 0 for _, v in tail6):
                            strides = {tail6[i + 1][0] - tail6[i][0] for i in range(5)}
                            if len(strides) == 1 and 1 <= abs(next(iter(strides))) <= 64:
                                target_a = ref.recent_loads8[0][0]
                                if self._writable(target_a, 8):
                                    key = ("seq0", target_a)
                                    if key not in tried_loop_fixes:
                                        tried_loop_fixes.add(key)
                                        fresh_s = self._alloc_fresh() or 1
                                        case["writes"] = [w for w in case["writes"] if w[0] != target_a] + [[target_a, 8, fresh_s]]
                                        patched_loop = True
                    if patched_loop:
                        continue
                return None, []
            except UcError as exc:
                fault = ref.last_fault
                last_pc = ref.trace_log[-1] if ref.trace_log else None
                last_op = self._get_op(last_pc)
                self.last_uc_error = _classify_uc_fault(exc, fault, last_op)

                # 1. Handle Python-emulated VEX memory faults, `int3` assertion traps, AND `#DE` divide-by-zero!
                if fault is None and last_op is not None:
                    mn = last_op.mnemonic.lower()
                    # 1a. Divide-by-zero (`div` / `idiv`) — handles both writable memory AND stack/register divisors!
                    if mn in ("div", "idiv"):
                        ea, regs_used, width = _eval_mem_operand(ref.vm, last_op)
                        patched_div = False
                        if ea is not None and width in (1, 2, 4, 8):
                            pg = ea & ~4095
                            if rrt.is_arena_addr(ea) and pg not in ref.arena_pages:
                                try:
                                    ref.ensure_arena_page(pg)
                                except (UcError, ValueError):
                                    pass
                            if self._writable(ea, width):
                                case["writes"] = [w for w in case["writes"] if w[0] != ea]
                                case["writes"].append([ea, width, 1])
                                patched_div = True
                        if not patched_div:
                            # Stack or register divisor == 0: patch recent 0-load or flip zero_bg / scalar args
                            for laddr, lval in reversed(ref.recent_loads8):
                                if lval == 0 and self._writable(laddr, 4):
                                    case["writes"] = [w for w in case["writes"] if w[0] != laddr]
                                    case["writes"].append([laddr, 4, 1])
                                    patched_div = True
                                    break
                            if not patched_div and case.get("zero_bg", True):
                                case["zero_bg"] = False
                                patched_div = True
                            if not patched_div:
                                for j, av in enumerate(case.get("args", [])):
                                    if av == 0 and not rrt.is_arena_addr(av):
                                        case["args"][j] = 3
                                        patched_div = True
                        if patched_div:
                            continue

                    # 1a2. `int3` debug assertion trap: flip mock return value or recent guard load!
                    if mn == "int3":
                        patched_int3 = False
                        if ref.recorded_calls:
                            last_sidx = str(ref.recorded_calls[-1][1])
                            cur_ret = case.get("tramp_rets", {}).get(last_sidx, 0)
                            if cur_ret != 0:
                                case.setdefault("tramp_rets", {})[last_sidx] = 0
                                patched_int3 = True
                            else:
                                case.setdefault("tramp_rets", {})[last_sidx] = 1
                                patched_int3 = True
                        if not patched_int3:
                            for laddr, lval in reversed(ref.recent_loads8):
                                if self._writable(laddr, 8):
                                    new_v = (self._alloc_fresh() or 1) if lval == 0 else 0
                                    if not any(w[0] == laddr and w[2] == new_v for w in case.get("writes", [])):
                                        case["writes"] = [w for w in case["writes"] if w[0] != laddr]
                                        case["writes"].append([laddr, 8, new_v])
                                        patched_int3 = True
                                        break
                        if not patched_int3 and case.get("zero_bg", True):
                            case["zero_bg"] = False
                            patched_int3 = True
                        if patched_int3:
                            continue

                    # 1b. VEX / SIMD memory operand fault (Python `uc.mem_read`/`uc.mem_write` skips UC_HOOK_MEM_UNMAPPED!)
                    if "[" in (last_op.op_str or ""):
                        ea, regs_used, width = _eval_mem_operand(ref.vm, last_op)
                        if ea is not None:
                            # (i) Unmapped arena page(s)
                            if rrt.is_arena_addr(ea):
                                mapped_any = False
                                for off in (0, max(0, width - 1)):
                                    pg = (ea + off) & ~4095
                                    if rrt.is_arena_addr(ea + off) and pg not in ref.arena_pages:
                                        try:
                                            ref.ensure_arena_page(pg)
                                            mapped_any = True
                                        except (UcError, ValueError):
                                            pass
                                if mapped_any:
                                    continue

                            # (ii) Unmapped ELF global page(s) (e.g. RIP-relative or computed global table)
                            if ea >= 0x4000 and not rrt.is_arena_addr(ea):
                                mapped_g = False
                                for off in (0, max(0, width - 1)):
                                    pg = (ea + off) & ~4095
                                    if (
                                        pg >= 0x4000
                                        and pg not in ref.global_pages
                                        and pg not in self._protected_pages
                                        and ref.elf.read(pg, 16) is not None
                                        and (ref.uses_tls or not ref.elf.is_tls(pg, 4096))
                                    ):
                                        try:
                                            ref.ensure_global_page(pg)
                                            mapped_g = True
                                        except (UcError, ValueError):
                                            pass
                                if mapped_g:
                                    continue

                            # (iii) NULL / near-NULL / sentinel (-1) / bogus pointer loaded into base register!
                            #       Check mocked callee returns (up to 80 steps back), 47-bit non-canonical loads, AND args!
                            mask47_v = (1 << 47) - 1
                            bad_vals = {rv for _rn, rv in regs_used if not rrt.is_arena_addr(rv)}
                            if ea < 0x100000:
                                bad_vals.add(0)
                            patched_ptr = False
                            if ref.recorded_calls:
                                for call_t, call_sl, _ in reversed(ref.recorded_calls[-4:]):
                                    if len(ref.trace_log) - call_t > 80:
                                        break
                                    sk = str(call_sl)
                                    cur_ret = case.get("tramp_rets", {}).get(sk, 0)
                                    cur_v = cur_ret[-1] if isinstance(cur_ret, list) and cur_ret else (cur_ret if isinstance(cur_ret, int) else -1)
                                    d47 = (ea - cur_v) & mask47_v
                                    if cur_v >= 0 and (cur_v in bad_vals or cur_v == 0 or d47 < 0x10000 or d47 >= mask47_v - 0x10000):
                                        fresh = self._alloc_fresh()
                                        if fresh:
                                            case.setdefault("tramp_rets", {})[sk] = fresh
                                            patched_ptr = True
                                            break
                            if not patched_ptr:
                                for laddr, lval in reversed(ref.recent_loads8):
                                    d47 = (ea - lval) & mask47_v
                                    near_v = (
                                        lval in bad_vals
                                        or (not rrt.is_arena_addr(lval) and (lval == ea or d47 < 0x10000 or d47 >= mask47_v - 0x10000))
                                    )
                                    if near_v and laddr not in self.slot_by_addr and self._writable(laddr, 8):
                                        fresh = self._alloc_fresh()
                                        if fresh:
                                            case["writes"] = [w for w in case["writes"] if w[0] != laddr]
                                            case["writes"].append([laddr, 8, fresh])
                                            patched_ptr = True
                                            break
                            if not patched_ptr:
                                for j, aval in enumerate(case.get("args", [])):
                                    d47 = (ea - aval) & mask47_v
                                    if (aval in bad_vals or (not rrt.is_arena_addr(aval) and (d47 < 0x10000 or d47 >= mask47_v - 0x10000))):
                                        fresh = self._alloc_fresh()
                                        if fresh:
                                            case["args"][j] = fresh
                                            patched_ptr = True
                                            break
                            if not patched_ptr and ref.recorded_calls:
                                # Also check mocked stack-object out-params (`lea rdi, [rbp-off]; call mock; mov rax, [rbp-off]; vmovss [rax+4]`)
                                stack_calls_v = [
                                    (sidx, ai, bp)
                                    for _, sidx, gp_vals in reversed(ref.recorded_calls[-4:])
                                    for ai, bp in enumerate(gp_vals)
                                    if gs.rt.STACK_BASE <= bp < gs.rt.STACK_BASE + 65536
                                ]
                                if stack_calls_v:
                                    for pc_b in reversed(ref.trace_log[-14:]):
                                        op_b = self._get_op(pc_b)
                                        if op_b is None:
                                            continue
                                        mn_b = op_b.mnemonic.lower()
                                        os_b = (op_b.op_str or "").lower()
                                        if mn_b not in ("mov", "movsxd", "movsx", "movzx") or "[" not in os_b:
                                            continue
                                        if "rbp" not in os_b and "rsp" not in os_b:
                                            continue
                                        parts_b = [p.strip() for p in os_b.split(",")]
                                        if len(parts_b) < 2 or "[" not in parts_b[1]:
                                            continue
                                        ea_b, _, w_b = _eval_mem_operand(ref.vm, op_b)
                                        if ea_b is None or w_b not in (1, 2, 4, 8):
                                            continue
                                        for sidx, ai, bp in stack_calls_v:
                                            off_b = ea_b - bp
                                            if 0 <= off_b < 0x400:
                                                mow = case.setdefault("mock_out_writes", {})
                                                entries = mow.setdefault(str(sidx), [])
                                                if any(e[0] == ai and e[1] == off_b for e in entries):
                                                    continue
                                                fill_v = (self._alloc_fresh() or 0) if w_b == 8 else 0
                                                entries.append([ai, off_b, w_b, fill_v])
                                                patched_ptr = True
                                                break
                                        if patched_ptr:
                                            break
                            if patched_ptr:
                                continue

                # 2. High-precision fault recovery BEFORE frozen DemandPager:
                #    2a. Protect root/mock code pages from being mapped as global_pages (which would overwrite 0xC3!)
                #    2b. Distinguish `call [vtable + off]` DATA READ faults (allocate fresh vtable!) from
                #        `call reg` / `call [vtable + off]` CODE FETCH faults (install indirect trampoline or mock!).
                #    2c. Match non-canonical 64-bit random loads (`zero_bg=False`) via 47-bit low-mask.
                #    2d. Auto-zero uninitialized stack-object fields after a mocked stack constructor call.
                if fault is not None:
                    _acc, faddr, _fsz, fpc = fault
                    mask47 = (1 << 47) - 1
                    fop = self._get_op(fpc)
                    prev_pc = ref.trace_log[-1] if ref.trace_log else None
                    prev_op = self._get_op(prev_pc)

                    # 2b-i. `call/jmp [reg + disp]` DATA READ fault (`_acc == UC_MEM_READ_UNMAPPED`):
                    #        reg is a VTABLE POINTER, NOT a function pointer! Allocate fresh vtable object
                    #        instead of letting frozen DemandPager smash a trampoline (0xC3) into `this->vptr`!
                    if (
                        _acc == UC_MEM_READ_UNMAPPED
                        and faddr != fpc
                        and fop is not None
                        and fop.mnemonic in ("call", "jmp")
                        and "[" in (fop.op_str or "")
                    ):
                        fresh_vt = self._alloc_fresh()
                        if fresh_vt:
                            patched_vt = False
                            if ref.recorded_calls:
                                last_t, last_sl, _ = ref.recorded_calls[-1]
                                sk = str(last_sl)
                                cur_ret = case.get("tramp_rets", {}).get(sk, 0)
                                cur_v = cur_ret[-1] if isinstance(cur_ret, list) and cur_ret else (cur_ret if isinstance(cur_ret, int) else -1)
                                d47 = (faddr - cur_v) & mask47
                                if cur_v >= 0 and (cur_v == 0 or d47 < 0x10000 or d47 >= mask47 - 0x10000) and len(ref.trace_log) - last_t <= 14:
                                    case.setdefault("tramp_rets", {})[sk] = fresh_vt
                                    patched_vt = True
                            if not patched_vt:
                                for laddr, lval in reversed(ref.recent_loads8):
                                    d47 = (faddr - lval) & mask47
                                    near = (lval == 0 and faddr < 0x10000) or (
                                        not rrt.is_arena_addr(lval) and (d47 < 0x10000 or d47 >= mask47 - 0x10000)
                                    )
                                    if near and laddr not in self.slot_by_addr and self._writable(laddr, 8):
                                        case["writes"] = [w for w in case["writes"] if w[0] != laddr]
                                        case["writes"].append([laddr, 8, fresh_vt])
                                        patched_vt = True
                                        break
                            if not patched_vt:
                                for j, aval in enumerate(case.get("args", [])):
                                    d47 = (faddr - aval) & mask47
                                    if (aval == 0 and faddr < 0x10000) or (
                                        not rrt.is_arena_addr(aval) and (d47 < 0x10000 or d47 >= mask47 - 0x10000)
                                    ):
                                        case["args"][j] = fresh_vt
                                        patched_vt = True
                                        break
                            if patched_vt:
                                continue

                    # 2b-ii. Indirect call/jmp CODE FETCH fault (`_acc == UC_MEM_FETCH_UNMAPPED` / `faddr == fpc`):
                    if (
                        (_acc == UC_MEM_FETCH_UNMAPPED or faddr == fpc)
                        and prev_op is not None
                        and prev_op.mnemonic in ("call", "jmp")
                        and len(self.slots) < g15.MAX_SLOTS
                    ):
                        patched_call = False
                        # (1) Match writable slot in `recent_loads8` (exact OR 47-bit non-canonical match)
                        for laddr, lval in reversed(ref.recent_loads8):
                            if (lval == faddr or ((lval & mask47) == (faddr & mask47) and not rrt.is_arena_addr(lval))) and self._writable(laddr, 8):
                                k = self.slot_by_addr.get(laddr)
                                if k is None:
                                    k = len(self.slots)
                                    widths = (64, 64, 64, 64, 64, 64)
                                    ref.install_slot(k, widths)
                                    self.slots.append(dict(slot=len(self.slots), kind="indirect", addr=laddr, widths=widths))
                                    self.slot_by_addr[laddr] = k
                                taddr = rrt.TRAMPOLINE_BASE + (2 * k) * 0x1000
                                case["writes"] = [w for w in case["writes"] if w[0] != laddr]
                                case["writes"].append([laddr, 8, taddr])
                                patched_call = True
                                break
                        # (2) Read-only ELF function-pointer table target (valid executable .text function not yet mocked!)
                        if not patched_call and faddr >= 0x4000 and not rrt.is_arena_addr(faddr):
                            pg_f = faddr & ~4095
                            pinfo = ref.elf.page(pg_f)
                            spec_r = getattr(ref, "spec", None) or {}
                            rlo = int(spec_r.get("address") or 0)
                            rhi = rlo + int(spec_r.get("size") or 0)
                            if (
                                pinfo is not None
                                and pinfo[2]  # executable .text page
                                and pg_f not in ref.global_pages
                                and not (rlo <= faddr < rhi)
                                and faddr not in ref.mock_addrs
                            ):
                                try:
                                    k = len(self.slots)
                                    widths = (64, 64, 64, 64, 64, 64)
                                    ref.install_mock(faddr, k, widths, is_import=False)
                                    self.slots.append(dict(slot=len(self.slots), kind="mock", name=f"func_{faddr:08X}", addr=faddr, widths=widths, is_import=False))
                                    self._protected_pages.add(pg_f)
                                    patched_call = True
                                except (UcError, ValueError):
                                    pass
                        if patched_call:
                            continue

                    # 2c. Non-canonical 64-bit random load dereference (`zero_bg=False`): Unicorn masks high bits of `faddr`!
                    if (
                        _acc in (UC_MEM_READ_UNMAPPED, UC_MEM_WRITE_UNMAPPED)
                        and not rrt.is_arena_addr(faddr)
                        and ref.elf.find_segment(faddr, 1) is None
                        and not (gs.rt.STACK_BASE <= faddr < gs.rt.STACK_BASE + 65536)
                    ):
                        patched_nc = False
                        for laddr, lval in reversed(ref.recent_loads8):
                            if lval and (lval >> 47) != 0 and not rrt.is_arena_addr(lval):
                                d47 = (faddr - lval) & mask47
                                if (d47 < 0x10000 or d47 >= mask47 - 0x10000) and laddr not in self.slot_by_addr and self._writable(laddr, 8):
                                    fresh_nc = self._alloc_fresh()
                                    if fresh_nc:
                                        case["writes"] = [w for w in case["writes"] if w[0] != laddr]
                                        case["writes"].append([laddr, 8, fresh_nc])
                                        patched_nc = True
                                        break
                        if patched_nc:
                            continue

                    # 2d. Mocked stack-object constructor field auto-zero (e.g. `lea rdi, [rbp-0xb0]; call ctor_mock;
                    #     movsxd rax, dword ptr [rbp-0x40]; shl rax, 4; mov [rbp+rax-0xb0], -1` -> WRITE_UNMAPPED!)
                    if (
                        _acc in (UC_MEM_READ_UNMAPPED, UC_MEM_WRITE_UNMAPPED)
                        and ref.recorded_calls
                        and not rrt.is_arena_addr(faddr)
                        and ref.elf.find_segment(faddr, 1) is None
                    ):
                        stack_calls = []
                        for call_t, sidx, gp_vals in reversed(ref.recorded_calls):
                            for ai, bp in enumerate(gp_vals):
                                if gs.rt.STACK_BASE <= bp < gs.rt.STACK_BASE + 65536:
                                    stack_calls.append((call_t, sidx, ai, bp))
                        if stack_calls:
                            patched_stk = False
                            recent_pcs = ref.trace_log[-14:]
                            min_call_t = min(sc[0] for sc in stack_calls)
                            for idx_back in range(len(recent_pcs) - 1, -1, -1):
                                pc_b = recent_pcs[idx_back]
                                op_b = self._get_op(pc_b)
                                if op_b is None:
                                    continue
                                mn_b = op_b.mnemonic.lower()
                                os_b = (op_b.op_str or "").lower()
                                if mn_b not in ("mov", "movsxd", "movsx", "movzx") or "[" not in os_b:
                                    continue
                                if "rbp" not in os_b and "rsp" not in os_b:
                                    continue
                                # Source operand must be the memory read (not destination store)
                                parts_b = [p.strip() for p in os_b.split(",")]
                                if len(parts_b) < 2 or "[" not in parts_b[1]:
                                    continue
                                ea_b, _r_b, w_b = _eval_mem_operand(ref.vm, op_b)
                                if ea_b is None or w_b not in (1, 2, 4, 8):
                                    continue
                                for _ct, sidx, ai, bp in stack_calls:
                                    off_b = ea_b - bp
                                    if 0 <= off_b < 0x400:
                                        mow = case.setdefault("mock_out_writes", {})
                                        entries = mow.setdefault(str(sidx), [])
                                        if any(e[0] == ai and e[1] == off_b for e in entries):
                                            continue
                                        fill_v = 0
                                        if w_b == 8 and fop is not None and parts_b[0] in (fop.op_str or "").lower():
                                            fill_v = self._alloc_fresh() or 0
                                        entries.append([ai, off_b, w_b, fill_v])
                                        patched_stk = True
                                        break
                                if patched_stk:
                                    break
                            if patched_stk:
                                continue

                    # 2a. Never let frozen DemandPager map a protected root/mock code page into `global_pages`!
                    if (faddr & ~4095) in self._protected_pages and ref.elf.find_segment(faddr, 1) is not None:
                        return None, None

                    # 2e. Extended 80-step mock-return near-NULL recovery across the last 4 calls
                    #     (frozen DemandPager only checks `recorded_calls[-1]` within <= 14 steps!)
                    is_near_null_f = (0 <= faddr < 0x10000) or (faddr >= 0xFFFFFFFFFFFF0000)
                    if (
                        _acc in (UC_MEM_READ_UNMAPPED, UC_MEM_WRITE_UNMAPPED)
                        and is_near_null_f
                        and ref.recorded_calls
                    ):
                        patched_mr = False
                        for last_t, last_sl, _ in reversed(ref.recorded_calls[-4:]):
                            if len(ref.trace_log) - last_t > 80:
                                break
                            sk = str(last_sl)
                            cur_ret = case.get("tramp_rets", {}).get(sk, 0)
                            cur_v = cur_ret[-1] if isinstance(cur_ret, list) and cur_ret else (cur_ret if isinstance(cur_ret, int) else -1)
                            delta_r = (faddr - cur_v) & ((1 << 64) - 1)
                            if cur_v >= 0 and (cur_v == 0 or delta_r < 0x10000 or delta_r >= 0xFFFFFFFFFFFF0000):
                                fresh_mr = self._alloc_fresh()
                                if fresh_mr:
                                    case.setdefault("tramp_rets", {})[sk] = fresh_mr
                                    patched_mr = True
                                    break
                        if patched_mr:
                            continue

                # Snapshot fresh fault + opcode BEFORE super().play_and_repair potentially mutates ref state!
                saved_fault = fault
                saved_op = last_op
                # Let DemandPager handle 1 normal fault hop (global page, arena page, NULL field), then continue!
                before_w = len(case.get("writes", []))
                before_ap = len(ref.arena_pages)
                before_gp = len(ref.global_pages)
                before_mow = sum(len(v) for v in (case.get("mock_out_writes") or {}).values())
                out_sub, tr_sub = super().play_and_repair(case, max_hops=2)
                if out_sub is not None and tr_sub:
                    return out_sub, tr_sub
                # If parent made progress (mapped page or patched a write) and then hit a VEX/div0 fault, keep looping!
                if (
                    len(case.get("writes", [])) != before_w
                    or len(ref.arena_pages) != before_ap
                    or len(ref.global_pages) != before_gp
                    or sum(len(v) for v in (case.get("mock_out_writes") or {}).values()) != before_mow
                ):
                    continue
                # Invoke fail-safe hot-swappable rule plugin (`cegar_rules.on_fault`) as final recovery hook!
                try:
                    # Prefer the latest fault if super() produced one, else fall back to pre-super saved_fault.
                    hook_fault = getattr(ref, "last_fault", None) or saved_fault
                    hook_op = self._get_op(hook_fault[3]) if hook_fault else saved_op
                    patched_rule = bool(cegar_rules.on_fault(self, ref, case, hook_fault, hook_op, exc))
                    _record_rule_call("on_fault", hit=patched_rule)
                    if patched_rule:
                        continue
                except Exception as rule_exc:
                    _record_rule_call("on_fault", hit=False, exc=rule_exc)
                return None, None
            except ValueError:
                return super().play_and_repair(case, max_hops=max(1, max_hops - _hop))
        return None, None


def _extract_direct_call_names(image, name, size=None) -> tuple[str, ...]:
    """Fallback direct-call extractor used when static ABI analysis hits KeyError on an unanalyzed callee."""
    try:
        import re as _re
        from capstone import Cs, CS_ARCH_X86, CS_MODE_64
        elf_image = _imp("elf_image")
        elf = elf_image.ElfImage.cached(image)
        if name.startswith("func_") and len(name) == 13:
            addr = int(name[5:], 16)
            fsize = size or (elf.functions().get(addr, (0,))[0])
        else:
            sym = elf.resolve_symbol(name)
            if not sym:
                return ()
            addr, fsize = sym[0], (size or sym[1])
        if not fsize:
            return ()
        blob = elf.read(addr, fsize)
        if not blob:
            return ()
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        callees = set()
        for op in md.disasm(blob, addr):
            if op.mnemonic in ("call", "jmp"):
                m = _re.fullmatch(r"0x([0-9a-fA-F]+)", op.op_str.strip())
                if m:
                    tgt = int(m.group(1), 16)
                    if not (addr <= tgt < addr + fsize):
                        fn_entry = elf.functions().get(tgt)
                        cname = fn_entry[1] if fn_entry and fn_entry[1] else f"func_{tgt:08X}"
                        if cname != name:
                            callees.add(cname)
        return tuple(sorted(callees))
    except Exception:
        return ()


def _sanitize_return_type(image, name: str, rinfo: dict) -> None:
    """Correct false `__m128`/`f32`/`f64` return inference when XMM0 is only used as a scratch
    comparison (`ucomiss`/`vucomiss`) or stored to memory (`vmov* [mem], xmm0`) before `ret`."""
    ret_ty = rinfo.get("returns")
    if not isinstance(ret_ty, str):
        rinfo["returns"] = "void"
        return
    if ret_ty not in ("__m128", "f32", "f64"):
        return
    addr = rinfo.get("address")
    fsize = rinfo.get("size")
    if not addr or not fsize:
        return
    try:
        from capstone import Cs, CS_ARCH_X86, CS_MODE_64
        elf_image = _imp("elf_image")
        elf = elf_image.ElfImage.cached(image)
        blob = elf.read(addr, fsize)
        if not blob:
            return
        ops = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(blob, addr))
        if not ops:
            return
    except Exception:
        return

    ret_idxs = [i for i, o in enumerate(ops) if o.mnemonic.lower() == "ret"]
    if not ret_idxs:
        return

    xmm0_live_return = False
    writes_eax = False
    writes_rax = False
    for ridx in ret_idxs:
        # Walk backwards within the epilogue window (up to 40 insns, stopping at another ret)
        xmm0_consumed_by_cmp_or_store = False
        xmm0_produced_after = False
        for k in range(ridx - 1, max(-1, ridx - 45), -1):
            op = ops[k]
            mn = op.mnemonic.lower()
            s = (op.op_str or "").lower()
            if mn == "ret":
                break
            parts = [p.strip() for p in s.split(",")]
            dst = parts[0] if parts else ""
            # Check integer return register writes
            if dst == "eax" and mn in ("mov", "xor", "movzx", "movsx", "lea", "setne", "sete", "add", "sub", "or", "and"):
                writes_eax = True
            elif dst == "rax" and mn in ("mov", "xor", "movsxd", "lea", "add", "sub"):
                writes_rax = True
            elif mn == "cmp" and len(parts) == 2 and parts[1] == "eax":
                writes_eax = True
            # Track xmm0 last-use before ret (reverse order: first event we hit is closest to ret!)
            if not xmm0_produced_after and not xmm0_consumed_by_cmp_or_store:
                if mn in ("ucomiss", "vucomiss", "comiss", "vcomiss", "ucomisd", "vucomisd", "comisd", "vcomisd") and "xmm0" in s:
                    xmm0_consumed_by_cmp_or_store = True
                elif "[" in dst and len(parts) >= 2 and parts[1] == "xmm0":
                    xmm0_consumed_by_cmp_or_store = True
                elif dst in ("xmm0", "ymm0") and mn not in ("pxor", "vpxor", "xorps", "vxorps", "xorpd", "vxorpd"):
                    xmm0_produced_after = True
                elif dst in ("xmm0", "ymm0") and len(parts) >= 2 and parts[0] == parts[1]:
                    # Zeroing xmm0 right before ret is a real float 0.0 return
                    xmm0_produced_after = True
            if mn == "call":
                break
        if xmm0_produced_after:
            xmm0_live_return = True

    if not xmm0_live_return:
        # Also check any non-ret block for explicit `xor eax, eax` / `mov eax, ...` return setup
        for op in ops:
            mn = op.mnemonic.lower()
            s = (op.op_str or "").lower()
            if mn == "xor" and s == "eax, eax":
                writes_eax = True
                break
        if writes_rax:
            rinfo["returns"] = "u64"
        elif writes_eax:
            rinfo["returns"] = "u32"
        else:
            rinfo["returns"] = "void"


def plan(image, name, size=None, *, force_mock=()):
    """Plan a generation-16 (or additive generation-17) Harness-First CEGAR fixture."""
    gen17_runner = _imp("gen17_runner")
    needs_gen17 = _uses_gen17_vex(image, name, size)
    trimmed_code_size = None
    full_sym_size = None
    with _PLAN_LOCK:
        try:
            spec = g15.plan(image, name, size, force_mock=force_mock)
        except KeyError:
            if force_mock:
                raise
            callees = _extract_direct_call_names(image, name, size)
            if not callees:
                raise
            spec = g15.plan(image, name, size, force_mock=callees)
        except ValueError as exc:
            emsg = str(exc).lower()
            is_ext_eligible = (
                "incomplete instruction decode" in emsg
                or "outside limit" in emsg
                or "too many mocked callees" in emsg
                or "external conditional branch" in emsg
            )
            if not is_ext_eligible:
                raise
            # Try Gen-17 extended planner first (handles <=64 KiB, mid-function inline jump tables, <=128 mock slots)
            full_ext = gen17_runner.resolve_full_symbol_size(image, name, size)
            if full_ext is not None:
                full_sym_size = full_ext
                trimmed_code_size = full_ext
                needs_gen17 = True
                try:
                    spec = gen17_runner.plan_gen17_extended(image, name, full_ext, force_mock=force_mock)
                except (KeyError, ValueError):
                    if not force_mock:
                        callees = _extract_direct_call_names(image, name, full_ext)
                        if callees:
                            spec = gen17_runner.plan_gen17_extended(image, name, full_ext, force_mock=callees)
                        else:
                            trimmed = gen17_runner.trim_trailing_jumptable_size(image, name, size)
                            if not trimmed:
                                raise
                            full_sym_size, trimmed_code_size = trimmed
                            spec = gen17_runner.plan_with_jumptable(image, name, full_sym_size, trimmed_code_size, force_mock=force_mock)
                    else:
                        trimmed = gen17_runner.trim_trailing_jumptable_size(image, name, size)
                        if not trimmed:
                            raise
                        full_sym_size, trimmed_code_size = trimmed
                        spec = gen17_runner.plan_with_jumptable(image, name, full_sym_size, trimmed_code_size, force_mock=force_mock)
            else:
                raise
    # Sanitize malformed static ABI returns (e.g. int 0 -> "void", scratch xmm0 -> "u32"/"void")
    for rname, rinfo in spec.get("routines", {}).items():
        if isinstance(rinfo, dict):
            if rname == name:
                _sanitize_return_type(image, rname, rinfo)
            elif not isinstance(rinfo.get("returns"), str):
                rinfo["returns"] = "void"
    _inherit_tail_call_arity(image, name, spec)
    if trimmed_code_size is not None and full_sym_size is not None:
        spec["code_size"] = trimmed_code_size
        spec["size"] = full_sym_size
        if name in spec.get("routines", {}) and isinstance(spec["routines"][name], dict):
            spec["routines"][name]["size"] = full_sym_size
    spec["generation"] = 17 if needs_gen17 else 16
    spec["synthesis"] = "cegar_differential"
    return spec


def _inherit_tail_call_arity(image: Path, name: str, spec: dict) -> None:
    """Propagate pass-through GP argument arity for tail-jmp wrappers (`jmp <callee/PLT>`)
    and pass-through call wrappers (e.g. `func_00657850` writing `r8/r9` while forwarding `rsi/rdx/rcx`).
    Prevents `_trim_poisoned_mock_widths` from mistaking live-in pass-through regs for poison."""
    rinfo = (spec.get("routines") or {}).get(name)
    if not isinstance(rinfo, dict):
        return
    va = int(rinfo.get("address") or spec.get("address") or 0)
    sz = int(rinfo.get("size") or spec.get("size") or 0)
    if not va or sz < 5 or sz > 256:
        return
    mock_callees = (spec.get("contract") or {}).get("mock_callees") or {}
    if not mock_callees:
        return
    _KNOWN_PLT_GP = {
        0x9843A0: 3, 0x9843B0: 3, 0x984420: 3, 0x984450: 1,
        0x9846B0: 2, 0x9846D0: 2, 0x9847B0: 2, 0x9847C0: 3,
        0x9848A0: 3, 0x9849D0: 2, 0x984EC0: 2, 0x984F00: 3,
        0x984F10: 4, 0x985310: 3, 0x985550: 2,
    }
    _GP_REGS = (
        ("rdi", "edi", "di", "dil"),
        ("rsi", "esi", "si", "sil"),
        ("rdx", "edx", "dx", "dl"),
        ("rcx", "ecx", "cx", "cl"),
        ("r8", "r8d", "r8w", "r8b"),
        ("r9", "r9d", "r9w", "r9b"),
    )
    try:
        from capstone import Cs, CS_ARCH_X86, CS_MODE_64
        elf = elf_image.ElfImage(image.read_bytes())
        raw = elf.read(va, sz)
        insns = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(raw, va))
    except Exception:
        return
    if not insns:
        return

    mock_by_addr = {int(mi["address"]): (mn, mi) for mn, mi in mock_callees.items() if mi.get("address")}
    need_passthrough_max = -1

    # Case 1: Tail-jmp wrapper (`sz <= 80`, ends in `jmp 0x...`)
    if sz <= 80 and insns[-1].mnemonic == "jmp" and insns[-1].op_str.startswith("0x"):
        try:
            tgt = int(insns[-1].op_str, 16)
        except ValueError:
            tgt = 0
        need_gp = _KNOWN_PLT_GP.get(tgt, 0)
        if not need_gp and tgt in mock_by_addr:
            _mn, mi = mock_by_addr[tgt]
            need_gp = min(6, len(mi.get("widths") or []))
        if need_gp > 0:
            written = set()
            for ins in insns[:-1]:
                op0 = (ins.op_str.split(",")[0] if ins.op_str else "").strip().lower()
                for idx_r, names_r in enumerate(_GP_REGS):
                    if op0 in names_r:
                        written.add(idx_r)
            for idx_r in range(need_gp):
                if idx_r not in written:
                    need_passthrough_max = max(need_passthrough_max, idx_r)
            if tgt in mock_by_addr:
                _mn, mi = mock_by_addr[tgt]
                w = list(mi.get("widths") or [])
                while len(w) < need_gp:
                    w.append(64)
                mi["widths"] = w

    # Case 2: First direct call writes a higher GP arg (e.g. r8/r9) while forwarding untouched lower GP args
    if need_passthrough_max < 0:
        written_before_call = set()
        for ins in insns:
            if ins.mnemonic == "call":
                if ins.op_str.startswith("0x"):
                    try:
                        tgt = int(ins.op_str, 16)
                    except ValueError:
                        tgt = 0
                    if tgt in mock_by_addr and written_before_call:
                        _mn, mi = mock_by_addr[tgt]
                        need_gp = min(6, len(mi.get("widths") or []))
                        hi_written = max(written_before_call)
                        if hi_written >= 2 and need_gp > hi_written:
                            for idx_r in range(min(need_gp, hi_written)):
                                if idx_r not in written_before_call:
                                    need_passthrough_max = max(need_passthrough_max, idx_r)
                break
            op0 = (ins.op_str.split(",")[0] if ins.op_str else "").strip().lower()
            for idx_r, names_r in enumerate(_GP_REGS):
                if op0 in names_r:
                    written_before_call.add(idx_r)

    if need_passthrough_max < 0:
        return
    cur_args = list(rinfo.get("args") or [])
    gp_indices = [i for i, a in enumerate(cur_args) if a not in ("f32", "f64", "__m128", "xmm", "vec")]
    if len(gp_indices) <= need_passthrough_max:
        fl_args = [a for a in cur_args if a in ("f32", "f64", "__m128", "xmm", "vec")]
        gp_args = [a for a in cur_args if a not in ("f32", "f64", "__m128", "xmm", "vec")]
        while len(gp_args) <= need_passthrough_max:
            gp_args.append("u64")
        rinfo["args"] = gp_args + fl_args


def _trim_poisoned_mock_widths(ref, slots, o1, o2) -> bool:
    """Trim over-inferred mock AND indirect trampoline GP widths when `poison=31` vs `poison=799`
    diverge only on unused tail argument registers."""
    evs1, evs2 = o1[1], o2[1]
    if len(evs1) != len(evs2):
        return False
    slot_by_mock_addr = {
        sl["addr"]: (k, sl)
        for k, sl in enumerate(slots)
        if sl.get("kind") == "mock"
    }
    changed = False
    for e1, e2 in zip(evs1, evs2):
        if e1 == e2:
            continue
        if len(e1) < 3 or len(e2) < 3 or e1[0] != e2[0] or e1[1] != e2[1]:
            continue
        kind = e1[1]
        if kind == "mock":
            hit = slot_by_mock_addr.get(e1[0])
            if hit is None:
                continue
            k, sl = hit
        elif kind == "indirect":
            off = e1[0] - rrt.TRAMPOLINE_BASE
            if off < 0:
                continue
            k = off // 0x2000
            if not (0 <= k < len(slots)) or slots[k].get("kind", "indirect") != "indirect":
                continue
            sl = slots[k]
        else:
            continue
        a1, a2 = e1[2], e2[2]
        if not isinstance(a1, tuple) or not isinstance(a2, tuple) or len(a1) != len(a2):
            continue
        keep = 0
        for v1, v2 in zip(a1, a2):
            if v1 == v2:
                keep += 1
            else:
                break
        if keep < len(sl["widths"]):
            new_w = tuple(sl["widths"][:keep])
            sl["widths"] = new_w
            if kind == "mock":
                ref.install_mock(sl["addr"], k, new_w, is_import=sl.get("is_import", False))
            else:
                ref.install_slot(k, new_w)
            changed = True
    return changed


def _verify_deterministic(ref, slots, cand, required, edges, cmov_wanted):
    """Run poison=31 vs poison=799+invert_stack; auto-trim poisoned import mocks or repair stack out-params."""
    try:
        o1, obs1 = ref.play(cand, poison=31, observe=False)
        tr1 = list(ref.trace_log)
        calls1 = list(ref.recorded_calls)
        o2, _ = ref.play(cand, poison=799, observe=False, invert_stack=True)
    except (UcError, ValueError):
        return None, None, None, False

    if o1 == o2 and ref.trace_log == tr1:
        return cand, o1, tr1, bool(obs1)

    # 1. Dynamic mock & indirect-slot arity trimming (if divergence is solely on uninitialized poison args!)
    if ref.trace_log == tr1 and _trim_poisoned_mock_widths(ref, slots, o1, o2):
        try:
            o1b, obs1b = ref.play(cand, poison=31, observe=False)
            tr1b = list(ref.trace_log)
            calls1 = list(ref.recorded_calls) or calls1
            o2b, _ = ref.play(cand, poison=799, observe=False, invert_stack=True)
            if o1b == o2b and ref.trace_log == tr1b:
                return cand, o1b, tr1b, bool(obs1b)
        except (UcError, ValueError):
            pass

    # 2. Stack out-param mock_out_writes repair (single-arg AND simultaneous multi-out-param!)
    if calls1:
        try:
            rcand, ro1, rtr1 = g15._auto_repair_stack_outparam15(
                ref, cand, calls1, required, edges, cmov_wanted, set(), set(), set()
            )
            if rcand is not None and ro1 is not None:
                o_chk, obs_chk = ref.play(rcand, poison=31, observe=False)
                return rcand, o_chk, rtr1, bool(obs_chk)
        except (UcError, ValueError):
            pass
        # 2b. Simultaneous multi-out-param repair (e.g. `sincosf(x, &sin, &cos)` / `get_bounds(&min, &max)`)
        stack_args = []
        seen_sa = set()
        for _, sidx, gp_vals in reversed(calls1):
            for ai, bp in enumerate(gp_vals):
                if 0x3FF00000 <= bp <= 0x40010000 and (sidx, ai) not in seen_sa:
                    seen_sa.add((sidx, ai))
                    stack_args.append((sidx, ai))
        if len(stack_args) >= 2:
            for width_bytes in (4, 8, 16, 32, 64):
                trial_mow = {k: [list(x) for x in v] for k, v in (cand.get("mock_out_writes") or {}).items()}
                for sidx, ai in stack_args[:4]:
                    if width_bytes in (4, 8):
                        patch = [[ai, 0, width_bytes, 0x3F800000]]
                    else:
                        patch = [[ai, off, 8, 0x3F8000003F000000 ^ (off * 0x01010101)] for off in range(0, width_bytes, 8)]
                    trial_mow.setdefault(str(sidx), []).extend(patch)
                trial_case = dict(cand, mock_out_writes=trial_mow)
                try:
                    to1, tobs1 = ref.play(trial_case, poison=31, observe=False)
                    ttr1 = list(ref.trace_log)
                    to2, _ = ref.play(trial_case, poison=799, observe=False, invert_stack=True)
                    if to1 == to2 and ref.trace_log == ttr1:
                        return trial_case, to1, ttr1, bool(tobs1)
                except (UcError, ValueError):
                    continue

    # 3. Hot-swappable `cegar_rules.on_poison_divergence` hook!
    _pd_hook = getattr(cegar_rules, "on_poison_divergence", None)
    if callable(_pd_hook):
        try:
            pd_cands = _pd_hook(ref, slots, cand, o1, o2, tr1, calls1) or []
            _record_rule_call("on_poison_divergence", hit=bool(pd_cands))
            for pcand in list(pd_cands)[:4]:
                if not isinstance(pcand, dict):
                    continue
                try:
                    po1, pobs1 = ref.play(pcand, poison=31, observe=False)
                    ptr1 = list(ref.trace_log)
                    po2, _ = ref.play(pcand, poison=799, observe=False, invert_stack=True)
                    if po1 == po2 and ref.trace_log == ptr1:
                        return pcand, po1, ptr1, bool(pobs1)
                except (UcError, ValueError):
                    continue
        except Exception as rule_exc:
            _record_rule_call("on_poison_divergence", hit=False, exc=rule_exc)

    diffs = []
    if o1[0] != o2[0]:
        diffs.append("return")
    if o1[1] != o2[1]:
        diffs.append("calls")
    if o1[2] != o2[2]:
        diffs.append("mem")
    if ref.trace_log != tr1:
        diffs.append("trace")
    ref._last_poison_diff = "+".join(diffs) or "state"
    return None, None, None, False


def _play_repair_smart(ref, pager, slots, cand, gp_types, op_by_pc, required, edges, cmov_wanted):
    """Run CegarDemandPager plus scalar->ptr arg promotion, stack out-param recovery, and cycle closing."""
    out, tr = pager.play_and_repair(cand, max_hops=16)
    if out is not None and tr:
        return _verify_deterministic(ref, slots, cand, required, edges, cmov_wanted)

    # If the seed hit an `int3` assertion trap, try zeroing all mock returns (trylock/init == 0)
    # and concolic-flipping the conditional branch right before `int3`!
    last_pc_0 = ref.trace_log[-1] if ref.trace_log else None
    last_op_0 = op_by_pc.get(last_pc_0) if last_pc_0 is not None else None
    if last_op_0 is not None and last_op_0.mnemonic.lower() == "int3":
        if slots:
            for tr_v in (0, 1):
                cand_i = ufuzz._clone_case(cand)
                cand_i["tramp_rets"] = {str(k): tr_v for k in range(len(slots))}
                out_i, tr_i = pager.play_and_repair(cand_i, max_hops=10)
                if out_i is not None and tr_i:
                    res = _verify_deterministic(ref, slots, cand_i, required, edges, cmov_wanted)
                    if res[0] is not None:
                        return res
        # Find the last conditional branch before `int3` and concolic-flip it to bypass the assertion!
        tr_snap = list(ref.trace_log)
        jcc_edge = None
        for idx_t in range(len(tr_snap) - 2, max(-1, len(tr_snap) - 40), -1):
            pc_t = tr_snap[idx_t]
            op_t = op_by_pc.get(pc_t)
            if op_t is not None and op_t.mnemonic.lower().startswith("j") and op_t.mnemonic.lower() != "jmp":
                taken_nxt = tr_snap[idx_t + 1]
                alt = [dst for src, dst in edges if src == pc_t and dst != taken_nxt]
                if alt:
                    jcc_edge = (pc_t, alt[0])
                    break
        if jcc_edge is not None:
            try:
                slot_by_addr_tmp = {sl["addr"]: k for k, sl in enumerate(slots) if sl.get("kind", "indirect") == "indirect"}
                fl_types_tmp = [t for t in ref.sig["args"] if t in gs.FLOAT_BITS]
                cprops, _ = uconc.solve_full_path_branch_flips(
                    ref, op_by_pc, cand, tr_snap, {jcc_edge},
                    gp_types, fl_types_tmp, slot_by_addr_tmp, pager._writable, pager._alloc_fresh() or 0,
                    abi=ref.uni_img.abi, max_targets=2, max_trace_len=200, z3_timeout_ms=80,
                )
                for _, (_par, ov_w, ov_t, ov_a, ov_f, ov_mow) in cprops[:4]:
                    cand_c = ufuzz._clone_case(cand)
                    if ov_w:
                        ov_addrs = {w[0] for w in ov_w}
                        cand_c["writes"] = [w for w in cand_c["writes"] if w[0] not in ov_addrs] + list(ov_w)
                    if ov_a:
                        for j, v in ov_a.items():
                            if 0 <= j < len(cand_c["args"]):
                                cand_c["args"][j] = v
                    if ov_f:
                        for j, v in ov_f.items():
                            if 0 <= j < len(cand_c["floats"]):
                                cand_c["floats"][j] = v
                    if ov_t:
                        cand_c["tramp_rets"].update(ov_t)
                    out_c, tr_c = pager.play_and_repair(cand_c, max_hops=10)
                    if out_c is not None and tr_c:
                        res = _verify_deterministic(ref, slots, cand_c, required, edges, cmov_wanted)
                        if res[0] is not None:
                            return res
            except Exception:
                pass

    # If the seed hit an infinite loop (>=4000 steps), try fast loop-termination repairs before bailing!
    if len(ref.trace_log) >= 4000:
        # 1. If a mock returned non-zero in a `while (next())` / `while (trylock())` loop, zero tramp_rets!
        if slots and any(v != 0 for v in cand.get("tramp_rets", {}).values()):
            cand_z = ufuzz._clone_case(cand)
            cand_z["tramp_rets"] = {str(k): 0 for k in range(len(slots))}
            out_z, tr_z = pager.play_and_repair(cand_z, max_hops=8)
            if out_z is not None and tr_z:
                res = _verify_deterministic(ref, slots, cand_z, required, edges, cmov_wanted)
                if res[0] is not None:
                    return res
        # 2. If `zero_bg=False` put huge garbage (0x1f1f1f1f) in a loop counter, retry with zero_bg=True!
        if not cand.get("zero_bg", True):
            cand_zb = ufuzz._clone_case(cand)
            cand_zb["zero_bg"] = True
            cand_zb["writes"] = []
            out_zb, tr_zb = pager.play_and_repair(cand_zb, max_hops=8)
            if out_zb is not None and tr_zb:
                res = _verify_deterministic(ref, slots, cand_zb, required, edges, cmov_wanted)
                if res[0] is not None:
                    return res
        # 2b. Self-pointer / mock-drained loop (`while (*p != 0) mock(*p);`, e.g. func_001BABF0):
        #     Run ONLY when `zero_bg=True` and explicit non-zero writes triggered a mock loop (0ms overhead otherwise)!
        if slots and ref.recorded_calls and cand.get("zero_bg", True) and cand.get("writes"):
            first_slot = ref.recorded_calls[0][1]
            gp0 = ref.recorded_calls[0][2]
            hot_pcs_m = list(dict.fromkeys(ref.trace_log[-32:]))
            loop_r_m: list[tuple[int, int]] = []
            seen_lrm: set[tuple[int, int]] = set()
            for hpc in hot_pcs_m:
                hop = op_by_pc.get(hpc)
                if hop is not None and "[" in (hop.op_str or ""):
                    ea_l, _, w_l = _eval_mem_operand(ref.vm, hop)
                    if ea_l is not None and w_l in (1, 2, 4, 8) and (ea_l, w_l) not in seen_lrm and pager._writable(ea_l, w_l):
                        seen_lrm.add((ea_l, w_l))
                        loop_r_m.append((ea_l, w_l))
            for ea_l, w_l in loop_r_m[:2]:
                # Case 1: mock directly received a base pointer near `ea_l` -> drain [base + delta] = 0
                for ai_m, b_m in enumerate(gp0):
                    if b_m >= 0x10000 and 0 <= (ea_l - b_m) < 0x1000:
                        cand_dm = ufuzz._clone_case(cand)
                        mow_dm = {k: [list(x) for x in v] for k, v in (cand_dm.get("mock_out_writes") or {}).items()}
                        mow_dm.setdefault(str(first_slot), []).append([ai_m, int(ea_l - b_m), int(w_l), 0])
                        cand_dm["mock_out_writes"] = mow_dm
                        out_dm, tr_dm = pager.play_and_repair(cand_dm, max_hops=4)
                        if out_dm is not None and tr_dm:
                            res = _verify_deterministic(ref, slots, cand_dm, required, edges, cmov_wanted)
                            if res[0] is not None and res[3]:
                                return res
                # Case 2: self-pointer drain (`while (*rbx != 0) mock(*rbx)`): `[ea_l] = ea_l` + mock writes `[arg0+0] = 0`
                if w_l == 8 and rrt.is_arena_addr(ea_l):
                    cand_sd = ufuzz._clone_case(cand)
                    cand_sd["writes"] = [w for w in cand_sd["writes"] if w[0] != ea_l] + [[ea_l, 8, ea_l]]
                    mow_sd = {k: [list(x) for x in v] for k, v in (cand_sd.get("mock_out_writes") or {}).items()}
                    mow_sd.setdefault(str(first_slot), []).append([0, 0, 8, 0])
                    cand_sd["mock_out_writes"] = mow_sd
                    out_sd, tr_sd = pager.play_and_repair(cand_sd, max_hops=4)
                    if out_sd is not None and tr_sd:
                        res = _verify_deterministic(ref, slots, cand_sd, required, edges, cmov_wanted)
                        if res[0] is not None and res[3]:
                            return res
        # 3. Sentinel-terminated indexed/linked loops (e.g. `cmp rdx, 0xffff` / `0xffffffff` / `0xff` / `-1`!):
        #    Inspect hot-loop instructions for sentinel immediates & read addresses, and write the sentinel!
        hot_pcs = list(dict.fromkeys(ref.trace_log[-32:]))
        sentinels: list[int] = []
        import re as _re
        for hpc in hot_pcs:
            hop = op_by_pc.get(hpc)
            if hop is not None and hop.mnemonic.lower() in ("cmp", "sub", "test"):
                for im in _re.findall(r"0x[0-9a-fA-F]+|\b\d+\b", hop.op_str):
                    val = int(im, 0)
                    if val in (0xFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0, 1) and val not in sentinels:
                        sentinels.append(val)
        if not sentinels:
            sentinels = [0xFFFF, 0xFFFFFFFF, 0xFF]
        loop_reads: list[tuple[int, int]] = []
        seen_lr: set[tuple[int, int]] = set()
        for hpc in hot_pcs:
            hop = op_by_pc.get(hpc)
            if hop is not None and "[" in (hop.op_str or ""):
                ea_l, _, w_l = _eval_mem_operand(ref.vm, hop)
                if ea_l is not None and w_l in (1, 2, 4, 8) and (ea_l, w_l) not in seen_lr and pager._writable(ea_l, w_l):
                    seen_lr.add((ea_l, w_l))
                    loop_reads.append((ea_l, w_l))
        for ea_l, w_l in loop_reads[:6]:
            mask = (1 << (8 * w_l)) - 1
            for sv in sentinels[:4]:
                sv_m = sv & mask
                cand_sl = ufuzz._clone_case(cand)
                cand_sl["writes"] = [w for w in cand_sl["writes"] if w[0] != ea_l] + [[ea_l, w_l, sv_m]]
                out_sl, tr_sl = pager.play_and_repair(cand_sl, max_hops=8)
                if out_sl is not None and tr_sl:
                    res = _verify_deterministic(ref, slots, cand_sl, required, edges, cmov_wanted)
                    if res[0] is not None:
                        return res
        # 4. C++ `for (p = obj->begin; p != obj->end; p += stride)` iterator loop:
        #    if `begin` was patched to `ptr` while adjacent `end` (`laddr + 8`) stayed 0, set `end = ptr + stride`!
        ptr_writes = [w for w in cand.get("writes", []) if len(w) == 3 and w[1] == 8 and rrt.is_arena_addr(w[2])]
        for pw in ptr_writes[:2]:
            for stride in (8, 16, 32, 64):
                cand_it = ufuzz._clone_case(cand)
                end_addr = pw[0] + 8
                if pager._writable(end_addr, 8):
                    cand_it["writes"] = [w for w in cand_it["writes"] if w[0] != end_addr] + [[end_addr, 8, pw[2] + stride]]
                    out_it, tr_it = pager.play_and_repair(cand_it, max_hops=6)
                    if out_it is not None and tr_it:
                        res = _verify_deterministic(ref, slots, cand_it, required, edges, cmov_wanted)
                        if res[0] is not None:
                            return res
        # 5. Hot-swappable `cegar_rules.on_loop_bound` hook!
        _lb_hook = getattr(cegar_rules, "on_loop_bound", None)
        if callable(_lb_hook):
            try:
                lb_cands = _lb_hook(pager, ref, cand, op_by_pc, slots) or []
                _record_rule_call("on_loop_bound", hit=bool(lb_cands))
                for lcand in list(lb_cands)[:4]:
                    if not isinstance(lcand, dict):
                        continue
                    out_lb, tr_lb = pager.play_and_repair(lcand, max_hops=8)
                    if out_lb is not None and tr_lb:
                        res = _verify_deterministic(ref, slots, lcand, required, edges, cmov_wanted)
                        if res[0] is not None:
                            return res
            except Exception as rule_exc:
                _record_rule_call("on_loop_bound", hit=False, exc=rule_exc)
        if len(ptr_writes) < 2:
            return None, None, None, False

    # Pass A: Scalar-to-pointer promotion!
    # Many x86-64 functions pass pointers in `u64` args (missed by static `infer_abi`);
    # if execution faulted with UcError and any u64 arg holds a small scalar, promote it to an arena pointer.
    scalar_u64_idxs = [
        j for j, t in enumerate(gp_types)
        if t == "u64" and j < len(cand["args"]) and not rrt.is_arena_addr(cand["args"][j]) and cand["args"][j] < 0x10000
    ]
    if scalar_u64_idxs:
        # First try promoting all small u64 args at once (fast 1-shot when multiple pointers are typed u64)
        cand_p = ufuzz._clone_case(cand)
        cand_p["writes"] = []
        promoted_any = False
        for j in scalar_u64_idxs:
            ptr = pager._alloc_fresh()
            if ptr:
                cand_p["args"][j] = ptr
                promoted_any = True
        if promoted_any:
            out_p, tr_p = pager.play_and_repair(cand_p, max_hops=16)
            if out_p is not None and tr_p:
                res = _verify_deterministic(ref, slots, cand_p, required, edges, cmov_wanted)
                if res[0] is not None:
                    return res
            # Also try with zero_bg=False if zero_bg=True hit a stack/reg divide-by-zero!
            if cand_p.get("zero_bg", True):
                cand_pf = ufuzz._clone_case(cand_p)
                cand_pf["zero_bg"] = False
                cand_pf["writes"] = []
                out_pf, tr_pf = pager.play_and_repair(cand_pf, max_hops=16)
                if out_pf is not None and tr_pf:
                    res = _verify_deterministic(ref, slots, cand_pf, required, edges, cmov_wanted)
                    if res[0] is not None:
                        return res
        # Next try promoting one u64 arg at a time (in case another u64 arg really is a count/index!)
        if len(scalar_u64_idxs) > 1:
            for j in scalar_u64_idxs[:4]:
                cand_p1 = ufuzz._clone_case(cand)
                cand_p1["writes"] = []
                ptr = pager._alloc_fresh()
                if not ptr:
                    break
                cand_p1["args"][j] = ptr
                out_p1, tr_p1 = pager.play_and_repair(cand_p1, max_hops=12)
                if out_p1 is not None and tr_p1:
                    res = _verify_deterministic(ref, slots, cand_p1, required, edges, cmov_wanted)
                    if res[0] is not None:
                        return res

    # Pass A2: Mock/trampoline return-pointer promotion!
    # If a mocked getter/allocator returned 0 (`tramp_rets[k] = 0`) and the caller dereferenced `[rax + off]`,
    # populate all mock/trampoline return slots with fresh arena pointers and retry!
    if slots:
        cand_tr = ufuzz._clone_case(cand)
        cand_tr["writes"] = []
        changed_tr = False
        for k in range(len(slots)):
            tr_val = cand_tr["tramp_rets"].get(str(k), 0)
            if isinstance(tr_val, int) and not rrt.is_arena_addr(tr_val):
                ptr = pager._alloc_fresh()
                if ptr:
                    cand_tr["tramp_rets"][str(k)] = ptr
                    changed_tr = True
        if changed_tr:
            out_tr, tr_tr = pager.play_and_repair(cand_tr, max_hops=12)
            if out_tr is not None and tr_tr:
                res = _verify_deterministic(ref, slots, cand_tr, required, edges, cmov_wanted)
                if res[0] is not None:
                    return res
            # Also try combining scalar-to-ptr arg promotion + mock return-pointer promotion!
            if scalar_u64_idxs:
                cand_both = ufuzz._clone_case(cand_tr)
                cand_both["writes"] = []
                for j in scalar_u64_idxs:
                    ptr = pager._alloc_fresh()
                    if ptr:
                        cand_both["args"][j] = ptr
                out_b, tr_b = pager.play_and_repair(cand_both, max_hops=12)
                if out_b is not None and tr_b:
                    res = _verify_deterministic(ref, slots, cand_both, required, edges, cmov_wanted)
                    if res[0] is not None:
                        return res

        # Pass A2b: RTTI / Magic-constant mock return injection (e.g. `cmp eax, 0x1ec; cmove rcx, rbx; [rcx+off]`)!
        # Only run when a mock/indirect call executed, a `cmov*` ran in the last 12 ops, and fault was near-NULL!
        lf_m = getattr(ref, "last_fault", None)
        recent_ops_m = [op_by_pc.get(pc) for pc in ref.trace_log[-14:]]
        has_recent_cmov = any(o is not None and o.mnemonic.lower().startswith("cmov") for o in recent_ops_m)
        if ref.recorded_calls and has_recent_cmov and lf_m is not None and lf_m[1] < 0x10000:
            import re as _re_magic
            magic_consts: list[int] = []
            for mpc in list(dict.fromkeys(ref.trace_log[-24:])):
                mop = op_by_pc.get(mpc)
                if mop is not None and mop.mnemonic.lower() in ("cmp", "sub"):
                    ops_p = [p.strip() for p in (mop.op_str or "").split(",")]
                    if len(ops_p) == 2 and "[" not in ops_p[1] and _re_magic.fullmatch(r"(?:0x[0-9a-fA-F]+|\d+)", ops_p[1]):
                        mv = int(ops_p[1], 0)
                        if 2 <= mv <= 0xFFFFFF and mv not in magic_consts:
                            magic_consts.append(mv)
                            if len(magic_consts) >= 3:
                                break
            for mv in magic_consts:
                cand_m = ufuzz._clone_case(cand)
                for k in range(len(slots) + 4):
                    cand_m["tramp_rets"][str(k)] = mv
                out_m, tr_m = pager.play_and_repair(cand_m, max_hops=6)
                if out_m is not None and tr_m:
                    res = _verify_deterministic(ref, slots, cand_m, required, edges, cmov_wanted)
                    if res[0] is not None:
                        return res

    # Pass A3: C++ RAII / Stack out-parameter crash recovery!
    # Many functions pass `&local_var` (`lea rdi, [rbp - 0x20]`) to a mocked constructor/getter,
    # then dereference `*(rbp - 0x20)` which still holds stack poison (0x1f1f1f1f1f1f1f1f) -> UcError!
    # Detect any mock/trampoline call that received a stack pointer and initialize [stack_arg + 0/8/16]!
    if slots:
        try:
            ref.play(cand, poison=31, observe=False)
        except (UcError, ValueError):
            pass
        rec_calls = list(ref.recorded_calls)
        stack_args: list[tuple[int, int]] = []
        seen_sa: set[tuple[int, int]] = set()
        zeroed_arena_args: list[tuple[int, int]] = []
        seen_aa: set[tuple[int, int]] = set()
        for _tidx, sidx, gp_vals in rec_calls:
            for ai, val in enumerate(gp_vals):
                if 0x3FF00000 <= val <= 0x40010000 and (sidx, ai) not in seen_sa:
                    seen_sa.add((sidx, ai))
                    stack_args.append((sidx, ai))
                elif rrt.is_arena_addr(val) and (sidx, ai) not in seen_aa:
                    seen_aa.add((sidx, ai))
                    try:
                        if int.from_bytes(ref.vm.mem_read(val, 8), "little") == 0:
                            zeroed_arena_args.append((sidx, ai))
                    except UcError:
                        pass
        if stack_args:
            # Try two initializations: (1) valid arena object at +0 (and 0 at +8/+16), (2) NULL at +0/+8/+16
            fresh_obj = pager._alloc_fresh() or 0
            variants = []
            if fresh_obj:
                variants.append(fresh_obj)
            variants.append(0)
            for fill0 in variants:
                cand_s = ufuzz._clone_case(cand)
                cand_s["writes"] = []
                mow = cand_s.setdefault("mock_out_writes", {})
                # Write ONLY 8 bytes at [ai + 0] so we never clobber an adjacent __stack_chk_guard canary at [ai + 8]!
                for sidx, ai in stack_args[:4]:
                    mow[str(sidx)] = [[ai, 0, 8, fill0]]
                out_s, tr_s = pager.play_and_repair(cand_s, max_hops=12)
                if out_s is not None and tr_s:
                    res = _verify_deterministic(ref, slots, cand_s, required, edges, cmov_wanted)
                    if res[0] is not None:
                        return res
        # Pass A3b: Zeroed arena out-parameter allocator/init recovery (`func_00915E90`: sets `[obj+0x20]=0`,
        # passes `rsi=obj+0x20` to allocator mock, then derefs `*[obj+0x20]` -> NULL crash unless mock writes ptr!)
        lf_a = getattr(ref, "last_fault", None)
        if zeroed_arena_args and lf_a is not None and lf_a[1] < 0x10000:
            fresh_a = pager._alloc_fresh() or 0
            if fresh_a:
                cand_a = ufuzz._clone_case(cand)
                mow_a = {k: [list(x) for x in v] for k, v in (cand_a.get("mock_out_writes") or {}).items()}
                for sidx, ai in zeroed_arena_args[-3:]:
                    mow_a.setdefault(str(sidx), []).append([ai, 0, 8, fresh_a])
                cand_a["mock_out_writes"] = mow_a
                out_a, tr_a = pager.play_and_repair(cand_a, max_hops=6)
                if out_a is not None and tr_a:
                    res = _verify_deterministic(ref, slots, cand_a, required, edges, cmov_wanted)
                    if res[0] is not None:
                        return res

    # Pass A4: Fast 1-hop near-NULL guard / pointer-needle recovery (only on short traces, 150ms cap)
    lf_g = getattr(ref, "last_fault", None)
    if lf_g is not None and lf_g[1] < 0x10000 and 0 < len(ref.trace_log) < 120:
        a4_deadline = time.monotonic() + 0.15
        cand_g = ufuzz._clone_case(cand)
        arena_arg_vals = [a for a in cand_g.get("args", []) if rrt.is_arena_addr(a)]
        import re as _re_g
        guard_writes: list[tuple[int, int, int]] = []
        seen_gw: set[int] = set()
        for gpc in reversed(ref.trace_log[-20:]):
            gop = op_by_pc.get(gpc)
            if gop is None or gop.mnemonic.lower() not in ("cmp", "test") or "[" not in (gop.op_str or ""):
                continue
            ea_g, _, w_g = _eval_mem_operand(ref.vm, gop)
            if ea_g is None or w_g not in (1, 2, 4, 8) or ea_g in seen_gw or not pager._writable(ea_g, w_g):
                continue
            seen_gw.add(ea_g)
            ops_parts = [p.strip() for p in (gop.op_str or "").split(",")]
            if len(ops_parts) == 2:
                other = ops_parts[1] if "[" in ops_parts[0] else ops_parts[0]
                if _re_g.fullmatch(r"(?:0x[0-9a-fA-F]+|\d+)", other):
                    iv = int(other, 0)
                    guard_writes.append((ea_g, w_g, iv if iv != 0 else 1))
                elif w_g == 8 and arena_arg_vals:
                    needle = arena_arg_vals[1] if len(arena_arg_vals) > 1 else arena_arg_vals[0]
                    guard_writes.append((ea_g, 8, needle))
        for ea_g, w_g, val_g in guard_writes[:2]:
            if time.monotonic() >= a4_deadline:
                break
            trial = ufuzz._clone_case(cand_g)
            trial["writes"] = [w for w in trial["writes"] if w[0] != ea_g] + [[ea_g, w_g, val_g]]
            out_g, tr_ng = pager.play_and_repair(trial, max_hops=4)
            if out_g is not None and tr_ng:
                res = _verify_deterministic(ref, slots, trial, required, edges, cmov_wanted)
                if res[0] is not None:
                    return res

    # Pass B: Circular / intrusive linked-list cycle closing!
    # Prefer closing back to arg0 (`rdi`) / arg1 (`rsi`) before 0 so traversal hits its body (`obs_ok=True`)!
    ptr_writes = [w for w in cand.get("writes", []) if len(w) == 3 and w[1] == 8 and rrt.is_arena_addr(w[2])]
    if len(ptr_writes) >= 2:
        last_addr = ptr_writes[-1][0]
        close_vals = []
        for a in cand.get("args", [])[:3]:
            if rrt.is_arena_addr(a) and a not in close_vals:
                close_vals.append(a)
        close_vals.append(0)
        best_res = None
        for cv in close_vals:
            cand_c = ufuzz._clone_case(cand)
            cand_c["writes"] = [
                [w[0], w[1], cv if (w[0] == last_addr and w[1] == 8) else w[2]]
                for w in cand_c["writes"]
            ]
            out_c, tr_c = pager.play_and_repair(cand_c, max_hops=8)
            if out_c is not None and tr_c:
                res = _verify_deterministic(ref, slots, cand_c, required, edges, cmov_wanted)
                if res[0] is not None:
                    if res[3]:
                        return res
                    if best_res is None:
                        best_res = res
        if best_res is not None:
            return best_res

    return None, None, None, False


def _try_mock_drained_loop(ref, pager, slots, cand, write_addr, write_width, required, edges, cmov_wanted):
    """If flipping `[write_addr]` to non-zero loops through a mock `k`, attach `mock_out_writes` to drain it to 0."""
    try:
        ref.play(cand, poison=31, observe=False)
    except (UcError, ValueError):
        pass
    calls = list(ref.recorded_calls)
    if len(calls) < 2:
        return None, None, None, False
    # Check if the same mock slot was called repeatedly with a base pointer near `write_addr`
    first_slot = calls[0][1]
    gp_vals = calls[0][2]
    for arg_i, base in enumerate(gp_vals):
        if base >= 0x10000:
            delta = write_addr - base
            if 0 <= delta < 0x1000:
                cand_d = ufuzz._clone_case(cand)
                mow = cand_d.setdefault("mock_out_writes", {})
                mow.setdefault(str(first_slot), []).append([arg_i, int(delta), int(write_width), 0])
                out_d, tr_d = pager.play_and_repair(cand_d, max_hops=6)
                if out_d is not None and tr_d:
                    return _verify_deterministic(ref, slots, cand_d, required, edges, cmov_wanted)
    # Self-pointer fallback: `while (*rbx != 0) mock(*rbx);` (write `[write_addr] = write_addr` + drain `[arg0+0] = 0`)
    if write_width == 8 and rrt.is_arena_addr(write_addr):
        cand_sd = ufuzz._clone_case(cand)
        cand_sd["writes"] = [w for w in cand_sd["writes"] if w[0] != write_addr] + [[write_addr, 8, write_addr]]
        mow_sd = {k: [list(x) for x in v] for k, v in (cand_sd.get("mock_out_writes") or {}).items()}
        mow_sd.setdefault(str(first_slot), []).append([0, 0, 8, 0])
        cand_sd["mock_out_writes"] = mow_sd
        out_sd, tr_sd = pager.play_and_repair(cand_sd, max_hops=6)
        if out_sd is not None and tr_sd:
            return _verify_deterministic(ref, slots, cand_sd, required, edges, cmov_wanted)
    return None, None, None, False


def _seek_observable_effect(
    ref, pager, slots, selected, selected_traces, op_by_pc,
    gp_types, fl_types, slot_by_addr, required, edges, cmov_wanted,
    seen, taken, cmov_seen, tramp_hits, deadline,
) -> bool:
    """Dedicated pass when all initial cases hit early-exit (`obs == False`): break global/mem/loop gates."""
    fresh_ptr = pager._alloc_fresh() or 0
    base_src = selected[0]

    def _accept(cand_ok, o_ok, tr_ok, obs_ok):
        seen.update(tr_ok)
        taken.update(set(zip(tr_ok, tr_ok[1:])) & edges)
        cmov_seen.update(ref.cmov_hits & cmov_wanted)
        for ev in o_ok[1]:
            if ev[1] == "indirect":
                tramp_hits.add(ev[0])
        selected.append(cand_ok)
        selected_traces.append(tr_ok)
        return obs_ok

    # Stage A0: Promote `u64` args to arena pointers! (Functions like `if (!arg0) return 0;` exit cleanly
    # without faulting when a `u64`-typed pointer arg is 0/1, so Pass A never fires until we try here!)
    u64_idxs = [
        j for j, t in enumerate(gp_types)
        if t == "u64" and j < len(base_src.get("args", [])) and not rrt.is_arena_addr(base_src["args"][j])
    ]
    if u64_idxs and time.monotonic() < deadline:
        cand_u = ufuzz._clone_case(base_src, seed=17990)
        for j in u64_idxs:
            p_u = pager._alloc_fresh()
            if p_u:
                cand_u["args"][j] = p_u
        cand_ok, o_ok, tr_ok, obs_ok = _play_repair_smart(
            ref, pager, slots, cand_u, gp_types, op_by_pc, required, edges, cmov_wanted
        )
        if cand_ok is not None:
            if _accept(cand_ok, o_ok, tr_ok, obs_ok):
                return True
            if len(tr_ok) > len(selected_traces[0]):
                base_src = cand_ok

    # Stage A0b: Pointer-aliasing (`args[j] == args[i]`) & needle-in-memory probes!
    # Unlocks pointer-identity / linked-list containment (`if (node == target) return 1`)
    # and linear/array search (`if (arr[i] == needle) return ...`) functions that return 0 on random distinct pointers.
    ptr_like = [
        j for j, t in enumerate(gp_types)
        if t in ("ptr", "u64") and j < len(base_src.get("args", []))
    ]
    if len(ptr_like) >= 2 and time.monotonic() < deadline:
        alias_idx = 0
        for ii in range(len(ptr_like)):
            for jj in range(ii + 1, len(ptr_like)):
                if time.monotonic() >= deadline or alias_idx >= 6:
                    break
                i, j = ptr_like[ii], ptr_like[jj]
                ai_val = base_src["args"][i]
                if not rrt.is_arena_addr(ai_val):
                    ai_val = fresh_ptr or pager._alloc_fresh() or 0
                if not ai_val:
                    continue
                alias_idx += 1
                cand_al = ufuzz._clone_case(base_src, seed=17991 + alias_idx)
                cand_al["args"][i] = ai_val
                cand_al["args"][j] = ai_val
                cand_ok, o_ok, tr_ok, obs_ok = _play_repair_smart(
                    ref, pager, slots, cand_al, gp_types, op_by_pc, required, edges, cmov_wanted
                )
                if cand_ok is not None and _accept(cand_ok, o_ok, tr_ok, obs_ok):
                    return True
        # Needle-in-memory probe: write args[j] into recently loaded writable 8-byte slots
        if ref.recent_loads8 and time.monotonic() < deadline:
            needle = base_src["args"][ptr_like[1]]
            if needle:
                cand_nd = ufuzz._clone_case(base_src, seed=17998)
                patched_nd = 0
                for laddr, _ in reversed(ref.recent_loads8[-12:]):
                    if pager._writable(laddr, 8) and laddr not in pager.slot_by_addr:
                        cand_nd["writes"] = [w for w in cand_nd.get("writes", []) if w[0] != laddr]
                        cand_nd["writes"].append([laddr, 8, needle])
                        patched_nd += 1
                        if patched_nd >= 3:
                            break
                if patched_nd:
                    cand_ok, o_ok, tr_ok, obs_ok = _play_repair_smart(
                        ref, pager, slots, cand_nd, gp_types, op_by_pc, required, edges, cmov_wanted
                    )
                    if cand_ok is not None and _accept(cand_ok, o_ok, tr_ok, obs_ok):
                        return True

    # Stage A: Fast non-zero global_mode / zero_bg=False / diverse arg, float & tramp_ret sweep
    probes = [
        (False, 1, 0, 1, 0x3F800000),
        (False, 2, 1, 1, 0xBF800000),
        (True, 1, 0, 0, 0x40000000),
        (True, 2, 1, 0, 0x3F000000),
        (False, 0, 0, fresh_ptr or 1, 0x42C80000),
        (False, 1, 2, fresh_ptr or 1, 0xC2C80000),
        (True, 0, 0xFFFFFFFF, 1, 0x00000000),
        (False, 2, 0x10, 0xFFFFFFFFFFFFFFFF, 0x3F800000),
        (True, 0, 1, 0xFFFFFFFFFFFFFFFF, 0xBF800000),
        (False, 1, 0x7FFFFFFF, fresh_ptr or 1, 0x3F000000),
    ]
    stage_a_deadline = min(deadline, time.monotonic() + 1.0)
    for idx, (zbg, gm, sc_val, tr_val, fl_bits) in enumerate(probes):
        if time.monotonic() >= stage_a_deadline:
            break
        cand = ufuzz._clone_case(base_src, seed=18000 + idx)
        cand["zero_bg"] = zbg
        cand["global_mode"] = gm
        for j, t in enumerate(gp_types):
            if t != "ptr" and j < len(cand["args"]) and not rrt.is_arena_addr(cand["args"][j]):
                cand["args"][j] = sc_val & ((1 << gs.INT_BITS[t]) - 1)
        for j, t in enumerate(fl_types):
            if j < len(cand["floats"]):
                cand["floats"][j] = fl_bits if t == "f32" else gs._float_bits(t, idx + 11, j)
        for k in range(len(slots)):
            cand["tramp_rets"][str(k)] = tr_val
        cand_ok, o_ok, tr_ok, obs_ok = _play_repair_smart(
            ref, pager, slots, cand, gp_types, op_by_pc, required, edges, cmov_wanted
        )
        if cand_ok is not None and _accept(cand_ok, o_ok, tr_ok, obs_ok):
            return True

    # Stage A5: Small-count struct fields + .bss global table lookup seeding!
    # Unlocks buffer/vector/string loops (`[rdi+8]=len`, `[rdi+0x4d8]=count`) where bg=0 early-exits
    # and bg=1 yields 0x01010101 (16.8M iterations), AND .bss indexed table lookups (`lea rdx,[rip+d]; cmp [rcx+rdx],esi`).
    if time.monotonic() < deadline:
        import re as _re_a5
        ops_sorted = [op_by_pc[pc] for pc in sorted(op_by_pc)]
        arg_reg_idx = {"rdi": 0, "rsi": 1, "rdx": 2, "rcx": 3, "r8": 4, "r9": 5}
        count_offsets: list[tuple[int, int]] = []  # (arg_idx, offset)
        ptr_offsets: list[tuple[int, int]] = []    # (arg_idx, offset)
        rip_tables: list[int] = []
        for idx_o, op in enumerate(ops_sorted):
            mn = op.mnemonic.lower()
            s = (op.op_str or "").lower()
            # 1) Struct dword count load from a pointer arg: `mov r32, dword ptr [rdi + 0x8]` / `movsxd ...`
            if mn in ("mov", "movsxd") and "dword ptr [" in s:
                m_c = _re_a5.search(r"dword ptr \[(rdi|rsi|rdx|rcx|r8|r9)(?:\s*\+\s*(0x[0-9a-f]+|\d+))?\]", s)
                if m_c:
                    ai = arg_reg_idx[m_c.group(1)]
                    off = int(m_c.group(2), 0) if m_c.group(2) else 0
                    if ai < len(gp_types) and gp_types[ai] == "ptr" and off <= 0x1000:
                        pair = (ai, off)
                        if pair not in count_offsets:
                            count_offsets.append(pair)
            elif mn == "mov" and "qword ptr [" in s:
                m_p = _re_a5.search(r"qword ptr \[(rdi|rsi|rdx|rcx|r8|r9)(?:\s*\+\s*(0x[0-9a-f]+|\d+))?\]", s)
                if m_p:
                    ai = arg_reg_idx[m_p.group(1)]
                    off = int(m_p.group(2), 0) if m_p.group(2) else 0
                    if ai < len(gp_types) and gp_types[ai] == "ptr" and off <= 0x1000:
                        pair = (ai, off)
                        if pair not in ptr_offsets:
                            ptr_offsets.append(pair)
            elif mn == "lea" and "[rip" in s:
                m_r = _re_a5.search(r"\[rip\s*([+-])\s*(0x[0-9a-f]+|\d+)\]", s)
                if m_r:
                    disp = int(m_r.group(2), 0)
                    if m_r.group(1) == "-":
                        disp = -disp
                    tgt = op.address + op.size + disp
                    if tgt >= 0x4000 and tgt not in rip_tables:
                        rip_tables.append(tgt)

        # Try seeding detected struct count fields with small positive length (8) + valid data pointers + small scalar args
        if count_offsets and time.monotonic() < deadline:
            for cnt_val, sc_val in ((8, 2), (4, 1)):
                if time.monotonic() >= deadline:
                    break
                cand_c = ufuzz._clone_case(base_src, seed=18500 + cnt_val)
                cand_c["zero_bg"] = True
                w_map = {w[0]: w for w in cand_c.get("writes", [])}
                for ai, off in count_offsets[:4]:
                    base_p = cand_c["args"][ai]
                    if rrt.is_arena_addr(base_p):
                        ea = base_p + off
                        pg = ea & ~4095
                        if pg not in ref.arena_pages:
                            try:
                                ref.ensure_arena_page(pg)
                            except (UcError, ValueError):
                                pass
                        w_map[ea] = [ea, 4, cnt_val]
                for ai, off in ptr_offsets[:3]:
                    base_p = cand_c["args"][ai]
                    if rrt.is_arena_addr(base_p):
                        ea = base_p + off
                        if ea not in w_map:
                            arr_p = pager._alloc_fresh()
                            if arr_p:
                                w_map[ea] = [ea, 8, arr_p]
                                # Seed non-zero element & needle match in array
                                w_map[arr_p] = [arr_p, 8, sc_val]
                                if len(cand_c["args"]) >= 2:
                                    w_map[arr_p + 0xa0] = [arr_p + 0xa0, 8, cand_c["args"][1]]
                cand_c["writes"] = list(w_map.values())
                for j, t in enumerate(gp_types):
                    if t != "ptr" and j < len(cand_c["args"]) and not rrt.is_arena_addr(cand_c["args"][j]):
                        cand_c["args"][j] = sc_val if j % 2 == 0 else (sc_val + 2)
                cand_ok, o_ok, tr_ok, obs_ok = _play_repair_smart(
                    ref, pager, slots, cand_c, gp_types, op_by_pc, required, edges, cmov_wanted
                )
                if cand_ok is not None and _accept(cand_ok, o_ok, tr_ok, obs_ok):
                    return True

        # Try seeding .bss global table headers (`[gaddr+0]=count(4)`, `[gaddr+8]=array_ptr`)
        if rip_tables and time.monotonic() < deadline:
            for gaddr in rip_tables[:3]:
                if time.monotonic() >= deadline:
                    break
                pg = gaddr & ~4095
                if pg not in ref.global_pages and ref.elf.read(pg, 16) is not None:
                    try:
                        ref.ensure_global_page(pg)
                    except (UcError, ValueError):
                        continue
                if not pager._writable(gaddr, 16):
                    continue
                arr_p = pager._alloc_fresh()
                if not arr_p:
                    continue
                cand_g = ufuzz._clone_case(base_src, seed=18600)
                cand_g["zero_bg"] = True
                w_map = {w[0]: w for w in cand_g.get("writes", [])}
                w_map[gaddr] = [gaddr, 4, 4]
                w_map[gaddr + 8] = [gaddr + 8, 8, arr_p]
                w_map[arr_p] = [arr_p, 4, 0x12345678]
                w_map[arr_p + 4] = [arr_p + 4, 4, 0x23456789]
                cand_g["writes"] = list(w_map.values())
                for j, t in enumerate(gp_types):
                    if t != "ptr" and j < len(cand_g["args"]) and not rrt.is_arena_addr(cand_g["args"][j]):
                        cand_g["args"][j] = 0
                cand_ok, o_ok, tr_ok, obs_ok = _play_repair_smart(
                    ref, pager, slots, cand_g, gp_types, op_by_pc, required, edges, cmov_wanted
                )
                if cand_ok is not None and _accept(cand_ok, o_ok, tr_ok, obs_ok):
                    return True

    # Stage B: Concolic branch-flip specifically targeting early-exit edges (including mock-drained loops!)
    missing_edges = edges - taken
    stage_b_deadline = min(deadline, time.monotonic() + 0.9)
    if missing_edges and time.monotonic() < stage_b_deadline:
        cprops, _ = uconc.solve_full_path_branch_flips(
            ref, op_by_pc, base_src, selected_traces[0], missing_edges,
            gp_types, fl_types, slot_by_addr, pager._writable, fresh_ptr,
            abi=ref.uni_img.abi,
            max_targets=6,
            max_trace_len=250,
            z3_timeout_ms=100,
        )
        for _, (parent, ov_w, ov_t, ov_a, ov_f, ov_mow) in cprops:
            if time.monotonic() >= stage_b_deadline:
                break
            cand = ufuzz._clone_case(parent, seed=parent["seed"] + 900)
            if ov_w:
                ov_addrs = {w[0] for w in ov_w}
                cand["writes"] = [w for w in cand["writes"] if w[0] not in ov_addrs] + list(ov_w)
            if ov_a:
                for j, v in ov_a.items():
                    if 0 <= j < len(cand["args"]):
                        cand["args"][j] = v
            if ov_f:
                for j, v in ov_f.items():
                    if 0 <= j < len(cand["floats"]):
                        cand["floats"][j] = v
            if ov_t:
                cand["tramp_rets"].update(ov_t)
            if ov_mow:
                mow = cand.setdefault("mock_out_writes", {})
                for k, v in ov_mow.items():
                    mow.setdefault(k, []).extend(list(x) for x in v)
            cand_ok, o_ok, tr_ok, obs_ok = _play_repair_smart(
                ref, pager, slots, cand, gp_types, op_by_pc, required, edges, cmov_wanted
            )
            if cand_ok is not None and _accept(cand_ok, o_ok, tr_ok, obs_ok):
                return True
            # If flipping a memory write caused a mock-drained loop (e.g. `while([rbx+off]!=0) mock(rbx);`), repair!
            if cand_ok is None and ov_w and slots:
                w0 = ov_w[0]
                cand_ok, o_ok, tr_ok, obs_ok = _try_mock_drained_loop(
                    ref, pager, slots, cand, w0[0], w0[1], required, edges, cmov_wanted
                )
                if cand_ok is not None and _accept(cand_ok, o_ok, tr_ok, obs_ok):
                    return True

    # Stage C: Multi-round greedy memory-guard chaining!
    # Many functions have 2-4 sequential early-exit guards (e.g. `if (!obj->ptr) return; if (!(obj->flags & 1)) return;`).
    # Whenever a poke passes one guard (covers a brand-new edge, cmov, read address, or deeper trace) without yet
    # producing an effect, promote it as the new frontier `cur_cand` and chain up to 4 rounds!
    imm_hints_1: list[int] = []
    imm_hints_4: list[int] = []
    for _op in op_by_pc.values():
        _mn = _op.mnemonic.lower()
        if _mn in ("cmp", "sub", "test") and "," in (_op.op_str or ""):
            _rhs = _op.op_str.split(",")[-1].strip()
            try:
                _iv = int(_rhs, 0)
            except ValueError:
                continue
            if 0 < _iv <= 0xFF and _iv not in (1, 2, 4, 8) and _iv not in imm_hints_1:
                imm_hints_1.append(_iv)
            if 0 < _iv <= 0xFFFF and _iv not in (1, 2, 4, 8) and _iv not in imm_hints_4:
                imm_hints_4.append(_iv)
    imm_hints_1 = imm_hints_1[:8]
    imm_hints_4 = imm_hints_4[:10]

    cur_cand = base_src
    cur_tr = selected_traces[0]
    best_depth = len(cur_tr)
    seen_read_addrs: set[int] = set()
    for _round in range(4):
        if time.monotonic() >= deadline:
            break
        reads = []
        def _on_read(_uc, _access, addr, size, _val, _ud):
            if len(reads) < 96 and size in (1, 2, 4, 8):
                reads.append((addr, size))
        hk = ref.vm.hook_add(UC_HOOK_MEM_READ, _on_read)
        try:
            ref.play(cur_cand, poison=31, observe=True)
        except (UcError, ValueError):
            pass
        finally:
            ref.vm.hook_del(hk)
        seen_read_addrs.update(a for a, _ in reads)
        seen_r = set()
        already_written = {w[0] for w in cur_cand.get("writes", [])}
        poke_targets = []
        for raddr, rsz in reads:
            if (raddr, rsz) not in seen_r and raddr not in already_written:
                pg = raddr & ~4095
                if rrt.is_arena_addr(raddr) or (pg in ref.global_pages and ref.global_pages[pg][1]):
                    seen_r.add((raddr, rsz))
                    poke_targets.append((raddr, rsz))
        if not poke_targets:
            break
        arena_args_c = [a for a in cur_cand.get("args", []) if rrt.is_arena_addr(a)]
        next_frontier = None
        next_frontier_tr = None
        next_frontier_score = 0
        # Fast-first pass: include `1, 2` (safe small loop counts) + top cmp-hints so enum guards unlock quickly!
        def _vals_for(rsz: int, fast: bool):
            if rsz == 1:
                return ([1, 0, *imm_hints_1[:3]] if fast else [2, 0xFF, 0x80, *imm_hints_1[3:]])
            if rsz == 2:
                return ([1, 2, *imm_hints_4[:3]] if fast else [0, 4, 5, 0xFFFF, *imm_hints_4[3:]])
            if rsz == 4:
                return ([1, 2, 0x3F800000, *imm_hints_4[:4]] if fast else [4, 8, 0xBF800000, 0xFFFFFFFF, 0, *imm_hints_4[4:]])
            if fast:
                return ([fresh_ptr, 1] if fresh_ptr else [1, 0])
            out_v = [a for a in arena_args_c[:3] if a]
            out_v.extend([0xFFFFFFFFFFFFFFFF, 0])
            return out_v

        for fast_pass in (True, False):
            if next_frontier is not None and not fast_pass:
                break
            for raddr, rsz in poke_targets[:18]:
                if time.monotonic() >= deadline:
                    break
                vals = list(_vals_for(rsz, fast_pass))
                if not fast_pass:
                    try:
                        extra_vs = cegar_rules.extra_effect_values(op_by_pc, raddr, rsz) or ()
                        _record_rule_call("extra_effect_values", hit=bool(extra_vs))
                        for ev_x in extra_vs:
                            if isinstance(ev_x, int) and ev_x not in vals:
                                vals.append(ev_x)
                    except Exception as rule_exc:
                        _record_rule_call("extra_effect_values", hit=False, exc=rule_exc)
                for pv in vals:
                    if time.monotonic() >= deadline:
                        break
                    cand = ufuzz._clone_case(cur_cand, seed=cur_cand["seed"] + 1200 + _round * 50)
                    cand["writes"] = [w for w in cand["writes"] if w[0] != raddr] + [[raddr, rsz, pv]]
                    cand_ok, o_ok, tr_ok, obs_ok = _play_repair_smart(
                        ref, pager, slots, cand, gp_types, op_by_pc, required, edges, cmov_wanted
                    )
                    if cand_ok is not None:
                        new_edges = (set(zip(tr_ok, tr_ok[1:])) & edges) - taken
                        new_cmovs = (ref.cmov_hits & cmov_wanted) - cmov_seen
                        new_obs_r = (getattr(ref, "obs_reads", set()) - seen_read_addrs)
                        if _accept(cand_ok, o_ok, tr_ok, obs_ok):
                            return True
                        score = len(new_edges) * 100 + len(new_cmovs) * 40 + len(new_obs_r) * 10 + max(0, len(tr_ok) - best_depth)
                        if score > next_frontier_score:
                            next_frontier = cand_ok
                            next_frontier_tr = tr_ok
                            next_frontier_score = score
                        continue
                    if cand_ok is None and slots:
                        cand_ok, o_ok, tr_ok, obs_ok = _try_mock_drained_loop(
                            ref, pager, slots, cand, raddr, rsz, required, edges, cmov_wanted
                        )
                        if cand_ok is not None and _accept(cand_ok, o_ok, tr_ok, obs_ok):
                            return True
        if next_frontier is None:
            break
        cur_cand = next_frontier
        cur_tr = next_frontier_tr
        best_depth = max(best_depth, len(cur_tr))
        fresh_ptr = pager._alloc_fresh() or fresh_ptr
    return False


def discover_cegar(image, spec, required, edges, cmov_wanted, root_ops):
    """Fast, diverse Harness-First discovery (1-5.5s budget) for CEGAR differential verification."""
    global last_arena_pages, last_global_pages
    deadline = time.monotonic() + CEGAR_DISCOVERY_BUDGET_S
    op_by_pc = {o.address: o for o in root_ops}
    if spec.get("generation") == 17:
        gen17_runner = _imp("gen17_runner")
        ref = gen17_runner.Gen17DiscoveryGuest(image, spec, None, op_by_pc=op_by_pc)
    else:
        ref = g15.Guest15(image, spec, None, op_by_pc=op_by_pc)
    gp_types = [t for t in ref.sig["args"] if t not in gs.FLOAT_BITS]
    fl_types = [t for t in ref.sig["args"] if t in gs.FLOAT_BITS]

    # Build set of protected code pages (root function + all mocked callees) that MUST NEVER be
    # mapped into `global_pages` (otherwise `Guest.play()` resets them from ELF bytes and wipes 0xC3 mocks!).
    protected_pages: set[int] = set()
    rlo_p = int(spec.get("address") or 0)
    rsz_p = int(spec.get("size") or 0)
    if rlo_p and rsz_p:
        for pg_r in range(rlo_p & ~4095, ((rlo_p + rsz_p - 1) & ~4095) + 1, 4096):
            protected_pages.add(pg_r)
    for minfo in spec["contract"].get("mock_callees", {}).values():
        protected_pages.add(int(minfo["address"]) & ~4095)

    # 0. Pre-map RIP-relative global DATA pages referenced by root instructions (fixes VEX instructions
    #    like `vmovss xmm1, [rip+disp]` / `vmovd xmm0, [rax+4]` where Python uc.mem_read bypasses UC_HOOK_MEM_UNMAPPED!)
    #    Strictly skip executable (.text) pages and `protected_pages` so `lea reg, [rip + func]` never clobbers mocks!
    try:
        import re as _re
        pre_pages: list[int] = []
        seen_pg: set[int] = set()
        for idx_r, op in enumerate(root_ops):
            m_rip = _re.search(r"\[rip\s*([+-])\s*(0x[0-9a-fA-F]+|\d+)\]", getattr(op, "op_str", ""))
            if m_rip:
                disp = int(m_rip.group(2), 0)
                if m_rip.group(1) == "-":
                    disp = -disp
                tgt = op.address + op.size + disp
                extra_offs = [0, 64]
                # Also pre-map large table offset when followed by `[reg + 0x13718]`
                for nxt in root_ops[idx_r + 1 : idx_r + 4]:
                    m_big = _re.search(r"\+\s*(0x[0-9a-fA-F]{4,6})\s*\]", getattr(nxt, "op_str", ""))
                    if m_big:
                        extra_offs.append(int(m_big.group(1), 16))
                for off in extra_offs:
                    pg = (tgt + off) & ~4095
                    if pg not in seen_pg and pg >= 0x4000 and pg not in protected_pages:
                        seen_pg.add(pg)
                        pre_pages.append(pg)
        for pg in pre_pages[:40]:
            try:
                pinfo = ref.elf.page(pg)
                if (
                    pinfo is not None
                    and not pinfo[2]  # never pre-map executable .text pages!
                    and pg not in ref.global_pages
                    and (ref.uses_tls or not ref.elf.is_tls(pg, 4096))
                ):
                    ref.ensure_global_page(pg)
            except (UcError, ValueError):
                pass
    except Exception:
        pass

    # 1. Instant mock slot setup + Layer-1 Callee Knowledge Base lookup
    selected = []
    slots = []
    rel_fields = []
    kb_hints: dict[int, dict] = {}
    for mname, minfo in sorted(spec["contract"].get("mock_callees", {}).items()):
        k = len(slots)
        w = tuple(minfo.get("widths") or (64,) * 6)
        kh = cegar_kb.get_callee_hint(mname)
        if kh:
            kb_hints[k] = kh
        ref.install_mock(minfo["address"], k, w, is_import=minfo.get("is_import", False))
        slots.append(dict(slot=len(slots), kind="mock", name=mname, addr=minfo["address"], widths=w, is_import=minfo.get("is_import", False)))

    slot_by_addr = {sl["addr"]: k for k, sl in enumerate(slots) if sl.get("kind", "indirect") == "indirect"}
    spare_idx = min(g15.MAX_OBJECTS - 4, max(16, len(ref.arena_pages) + 6))
    pager = CegarDemandPager(ref, op_by_pc, slots, slot_by_addr, spare_idx, protected_pages=protected_pages)

    # 1b. Native Rust CEGAR Fast-Path (10-40x faster Unicorn seed + edge-guided mutation fuzzing!)
    #     Every Rust-discovered candidate is verified through `_verify_deterministic()` against
    #     frozen `replay_runtime` (zero revision drift); falls back seamlessly on VEX/RAII/TLS edge cases.
    rs_seeded = 0
    try:
        rust_accel = _imp("rust_accel")
        rs_res = rust_accel.discover_fast(
            image,
            spec["address"],
            spec["size"],
            gp_types,
            len(fl_types),
            slots,
            sorted(ref.global_pages),
            spec["contract"].get("hints") or [0, 1, 2, 4, 8, 16, 255],
            target_cases=12,
            budget_ms=140,
        )
        if rs_res and rs_res.get("cases"):
            for pg in rs_res.get("arena_pages", ()):
                try:
                    ref.ensure_arena_page(int(pg))
                except (UcError, ValueError):
                    pass
            for pg in rs_res.get("global_pages", ()):
                try:
                    ipg = int(pg)
                    pinfo = ref.elf.page(ipg)
                    if (
                        ipg not in ref.global_pages
                        and ipg not in protected_pages
                        and pinfo is not None
                        and not pinfo[2]
                        and (ref.uses_tls or not ref.elf.is_tls(ipg, 4096))
                    ):
                        ref.ensure_global_page(ipg)
                except (UcError, ValueError):
                    pass
            seen_rs = 0
            for rcand in rs_res["cases"]:
                if len(selected) >= 12 or time.monotonic() >= deadline:
                    break
                norm_args = []
                for a_val, t in zip(rcand.get("args", ()), gp_types):
                    if t == "ptr":
                        norm_args.append(int(a_val))
                    else:
                        norm_args.append(int(a_val) & ((1 << gs.INT_BITS[t]) - 1))
                cand_norm = dict(
                    seed=int(rcand.get("seed", 26000 + seen_rs)),
                    zero_bg=bool(rcand.get("zero_bg", True)),
                    global_mode=int(rcand.get("global_mode", 0)),
                    args=norm_args,
                    floats=[int(f) & 0xFFFFFFFF for f in rcand.get("floats", ())],
                    writes=[[int(w[0]), int(w[1]), int(w[2])] for w in rcand.get("writes", ())],
                    tramp_rets={str(k): int(v) for k, v in (rcand.get("tramp_rets") or {}).items()},
                )
                seen_rs += 1
                cand_ok, _, _, _ = _verify_deterministic(ref, slots, cand_norm, required, edges, cmov_wanted)
                if cand_ok is not None:
                    selected.append(cand_ok)
                    rs_seeded += 1
    except Exception:
        pass

    # 2. Demand-paged bidirectional-guarded seed recovery (capped at 1.4s so effect-seeking & padding always run!)
    step2_deadline = min(deadline, time.monotonic() + 1.4)
    target_init = 8
    if len(selected) < target_init and time.monotonic() < step2_deadline:
        scalar_vals = (0, 1, 2, 4, 8, 0xFF, 0xFFFFFFFF, 0, 3, 16, 64, 0)
        float_seeds = (
            0x00000000,  # 0.0
            0x3F800000,  # 1.0
            0xBF800000,  # -1.0
            0x3F000000,  # 0.5
            0x40000000,  # 2.0
            0x42C80000,  # 100.0
            0xC2C80000,  # -100.0
            0x3A83126F,  # 0.001
            0x3F800000,
            0x00000000,
            0x40800000,  # 4.0
            0xBF000000,  # -0.5
        )
        for seed_i in range(12):
            if len(selected) >= target_init or time.monotonic() >= step2_deadline:
                break
            args = []
            for t in gp_types:
                if t == "ptr":
                    p = pager._alloc_fresh()
                    args.append(p if p else 0)
                else:
                    args.append(scalar_vals[seed_i] & ((1 << gs.INT_BITS[t]) - 1))
            floats = [float_seeds[seed_i] for _ in fl_types]
            if seed_i % 4 == 0:
                tr_default = 0
            elif seed_i % 4 == 1:
                tr_default = 1
            elif seed_i % 4 == 2:
                tr_default = 0xFFFFFFFFFFFFFFFF
            else:
                tr_default = pager._alloc_fresh() or 1
            tramp_rets = {str(k): tr_default for k in range(len(slots))}
            mock_out_writes = {}
            # Pre-seed known callee pointer returns & constructor out-writes from Layer-1 Callee KB on even seeds!
            if kb_hints and (seed_i % 3 != 2):
                for k_kb, kh in kb_hints.items():
                    sk_kb = str(k_kb)
                    if kh.get("returns_ptr"):
                        fp_kb = pager._alloc_fresh()
                        if fp_kb:
                            tramp_rets[sk_kb] = fp_kb
                    elif seed_i >= 4 and kh.get("common_rets"):
                        tramp_rets[sk_kb] = kh["common_rets"][seed_i % len(kh["common_rets"])]
                    if kh.get("out_writes"):
                        ow_list = []
                        for ai, off, ww, val in kh["out_writes"]:
                            if val == cegar_kb.FRESH_PTR_SENTINEL:
                                fv_kb = pager._alloc_fresh()
                                if fv_kb:
                                    ow_list.append([ai, off, ww, fv_kb])
                            else:
                                ow_list.append([ai, off, ww, int(val)])
                        if ow_list:
                            mock_out_writes[sk_kb] = ow_list
            cand = dict(
                seed=16000 + seed_i,
                zero_bg=(seed_i % 2 == 0),
                global_mode=seed_i % 3,
                args=args,
                floats=floats,
                writes=[],
                tramp_rets=tramp_rets,
            )
            if mock_out_writes:
                cand["mock_out_writes"] = mock_out_writes
            try:
                before_sig = (len(cand.get("writes", [])), len(cand.get("tramp_rets", {})), len(cand.get("mock_out_writes", {})), tuple(cand.get("args", [])))
                cegar_rules.pre_seed_case(ref, spec, slots, cand, pager)
                after_sig = (len(cand.get("writes", [])), len(cand.get("tramp_rets", {})), len(cand.get("mock_out_writes", {})), tuple(cand.get("args", [])))
                _record_rule_call("pre_seed_case", hit=(after_sig != before_sig))
            except Exception as rule_exc:
                _record_rule_call("pre_seed_case", hit=False, exc=rule_exc)
            cand_ok, _, _, _ = _play_repair_smart(
                ref, pager, slots, cand, gp_types, op_by_pc, required, edges, cmov_wanted
            )
            if cand_ok is not None:
                selected.append(cand_ok)

    # 2a. Strict-superset fallback ONLY if Step 2 yielded 0 cases (e.g. func_008543F0):
    #     run g9.discover9 + g12 null-deref recovery on <=256B functions so we never regress any prior CEGAR unlock!
    if not selected and (spec.get("size") or 0) <= 256 and time.monotonic() < deadline:
        with _DISCOVER_LOCK:
            o9_obj, o9_sl, o9_ap = g9.MAX_OBJECTS, g9.MAX_SLOTS, g9.MAX_ARENA_PAGES
            o12_obj = g12.MAX_OBJECTS
            g9.MAX_OBJECTS = g15.MAX_OBJECTS
            g9.MAX_SLOTS = g15.MAX_SLOTS
            g9.MAX_ARENA_PAGES = g15.MAX_ARENA_PAGES
            g12.MAX_OBJECTS = g15.MAX_OBJECTS
            try:
                # Fresh Guest15 so g9.discover9 installs slots cleanly from 0
                ref2 = g15.Guest15(image, spec, None, op_by_pc=op_by_pc)
                sel9, sl9, rf9 = g9.discover9(ref2, spec, required, edges, cmov_wanted)
                if len(sel9) < 4 and time.monotonic() < deadline:
                    for rc in g12._seed_repair_null_derefs(ref2, spec, sl9):
                        sel9.append(rc)
                if sel9:
                    ref = ref2
                    selected = sel9
                    slots = sl9
                    rel_fields = rf9
                    slot_by_addr = {sl["addr"]: k for k, sl in enumerate(slots) if sl.get("kind", "indirect") == "indirect"}
                    spare_idx = min(g15.MAX_OBJECTS - 4, max(16, len(ref.arena_pages) + 6))
                    pager = CegarDemandPager(ref, op_by_pc, slots, slot_by_addr, spare_idx)
            except (UcError, ValueError):
                pass
            finally:
                g9.MAX_OBJECTS = o9_obj
                g9.MAX_SLOTS = o9_sl
                g9.MAX_ARENA_PAGES = o9_ap
                g12.MAX_OBJECTS = o12_obj

    if not selected:
        last_arena_pages = set(ref.arena_pages)
        last_global_pages = set(ref.global_pages)
        if pager.last_vex_error:
            raise ValueError(f"CEGAR declined: {pager.last_vex_error}")
        pdiff = getattr(ref, "_last_poison_diff", None)
        if pdiff:
            raise ValueError(f"CEGAR declined: poison divergence ({pdiff})")
        if pager.last_val_error:
            raise ValueError(f"CEGAR declined: {pager.last_val_error}")
        if pager.last_uc_error:
            raise ValueError(f"CEGAR declined: {pager.last_uc_error}")
        raise ValueError("CEGAR declined: no deterministic seed")

    seen, taken, cmov_seen, tramp_hits = set(), set(), set(), set()
    selected_traces = []
    has_effect = False
    for case in selected:
        try:
            out, obs = ref.play(case, poison=31, observe=False)
        except (UcError, ValueError):
            selected_traces.append([])
            continue
        tr = list(ref.trace_log)
        selected_traces.append(tr)
        seen.update(tr)
        taken.update(set(zip(tr, tr[1:])) & edges)
        cmov_seen.update(ref.cmov_hits & cmov_wanted)
        has_effect |= bool(obs)
        for ev in out[1]:
            if ev[1] == "indirect":
                tramp_hits.add(ev[0])

    # 2b. Priority Effect-Seeking Pass BEFORE fuzz/concolic can exhaust the deadline!
    if not has_effect and selected and time.monotonic() < deadline:
        has_effect = _seek_observable_effect(
            ref, pager, slots, selected, selected_traces, op_by_pc,
            gp_types, fl_types, slot_by_addr, required, edges, cmov_wanted,
            seen, taken, cmov_seen, tramp_hits, deadline,
        )

    # 3. Fast coverage-guided greybox fuzz burst (trimmed when Rust accelerator already delivered rich edge cases)
    if edges - taken and time.monotonic() < deadline:
        fuzz_cap = 0.16 if (rs_seeded >= 8 and has_effect) else 0.55
        fuzz_iters = 24 if (rs_seeded >= 8 and has_effect) else 72
        ufuzz.run_greybox_burst(
            ref, pager, selected, selected_traces, required, edges, cmov_wanted,
            seen, taken, cmov_seen, tramp_hits, op_by_pc, gp_types, fl_types,
            budget_s=min(fuzz_cap, max(0.06, deadline - time.monotonic())),
            max_iters=fuzz_iters,
            seed_salt=spec["address"],
        )

    # 4. Crisp concolic Z3 pass (1 round when Rust already seeded rich cases, 2 rounds otherwise)
    if edges - taken and time.monotonic() < deadline:
        fresh_ptr = pager._alloc_fresh() or 0
        seen_keys = set()
        for rnd in range(1 if (rs_seeded >= 8 and has_effect) else 2):
            missing_edges = edges - taken
            if not missing_edges or len(selected) >= 64 or time.monotonic() >= deadline:
                break
            missing_pcs = {s for s, _ in missing_edges}
            frontier_parents = [
                (parent, tr) for parent, tr in zip(selected, selected_traces)
                if tr and (set(tr) & missing_pcs)
            ]
            frontier_parents.sort(key=lambda pair: len(pair[1]))
            proposals = []
            for parent, tr in frontier_parents[:4]:
                if time.monotonic() >= deadline or len(proposals) >= 18:
                    break
                cprops, _ = uconc.solve_full_path_branch_flips(
                    ref, op_by_pc, parent, tr, missing_edges,
                    gp_types, fl_types, slot_by_addr, pager._writable, fresh_ptr,
                    abi=ref.uni_img.abi,
                    max_targets=4,
                    max_trace_len=450,
                    z3_timeout_ms=80,
                )
                for key, item in cprops:
                    if key not in seen_keys:
                        seen_keys.add(key)
                        proposals.append(item)
                if rnd == 0 and len(proposals) < 24:
                    for key, item in g13._solve_mock_outparam_flips(ref, op_by_pc, parent, tr, missing_edges, fresh_ptr):
                        if key not in seen_keys:
                            seen_keys.add(key)
                            proposals.append(item)
                    for key, item in g13._solve_tagged_ptr_and_call_seq_flips(ref, op_by_pc, parent, tr, missing_edges, gp_types, fresh_ptr):
                        if key not in seen_keys:
                            seen_keys.add(key)
                            proposals.append(item)
            added_any = False
            for parent, ov_w, ov_t, ov_a, ov_f, ov_mow in proposals:
                if time.monotonic() >= deadline or not (edges - taken) or len(selected) >= 64:
                    break
                cand = ufuzz._clone_case(parent)
                if ov_w:
                    ov_addrs = {w[0] for w in ov_w}
                    cand["writes"] = [w for w in cand["writes"] if w[0] not in ov_addrs] + list(ov_w)
                if ov_a:
                    for j, v in ov_a.items():
                        if 0 <= j < len(cand["args"]):
                            cand["args"][j] = v
                if ov_f:
                    for j, v in ov_f.items():
                        if 0 <= j < len(cand["floats"]):
                            cand["floats"][j] = v
                if ov_t:
                    cand["tramp_rets"].update(ov_t)
                if ov_mow:
                    mow = cand.setdefault("mock_out_writes", {})
                    for k, v in ov_mow.items():
                        mow.setdefault(k, []).extend(list(x) for x in v)
                cand_ok, o1, tr1, obs1 = _play_repair_smart(
                    ref, pager, slots, cand, gp_types, op_by_pc, required, edges, cmov_wanted
                )
                if cand_ok is None and ov_w and slots:
                    w0 = ov_w[0]
                    cand_ok, o1, tr1, obs1 = _try_mock_drained_loop(
                        ref, pager, slots, cand, w0[0], w0[1], required, edges, cmov_wanted
                    )
                if cand_ok is None:
                    continue
                hits = set(zip(tr1, tr1[1:])) & edges
                if not ((hits - taken) or ((set(tr1) & required) - seen) or (obs1 and not has_effect)):
                    continue
                seen.update(tr1)
                taken.update(hits)
                cmov_seen.update(ref.cmov_hits & cmov_wanted)
                has_effect |= bool(obs1)
                for ev in o1[1]:
                    if ev[1] == "indirect":
                        tramp_hits.add(ev[0])
                selected.append(cand_ok)
                selected_traces.append(tr1)
                added_any = True
            if not added_any:
                break

    # 4b. Dedicated Effect-Seeking Pass if every selected case still hit an early-exit (`obs == False`)!
    if not has_effect and selected and time.monotonic() < deadline:
        # Re-check whether fuzzing added an observable case
        for c in selected[len(selected_traces):]:
            try:
                _, obs = ref.play(c, poison=31, observe=False)
                if obs:
                    has_effect = True
                    break
            except (UcError, ValueError):
                pass
        if not has_effect:
            has_effect = _seek_observable_effect(
                ref, pager, slots, selected, selected_traces, op_by_pc,
                gp_types, fl_types, slot_by_addr, required, edges, cmov_wanted,
                seen, taken, cmov_seen, tramp_hits, deadline,
            )

    # 5. Ensure at least 12 diverse deterministic cases (always allow a 0.9s grace window so padding isn't starved!)
    pad_deadline = max(deadline, time.monotonic() + 0.9)
    rng = random.Random(0xCE6A16 ^ int(spec["address"]))
    if 0 < len(selected) < 12:
        base_n = len(selected)
        repair_tries = 0
        # 5a. Safe perturbation pass first: vary float args / small non-pointer scalars / safe seed bump (on zero_bg=True)
        #     without corrupting large-integer indices or random heaps!
        for k in range(56):
            if len(selected) >= 12 or time.monotonic() >= pad_deadline:
                break
            src = selected[k % base_n]
            is_zbg = src.get("zero_bg", True)
            keep_seed = (not is_zbg) and (k < 28)
            cand = ufuzz._clone_case(src, seed=src["seed"] if keep_seed else (src["seed"] + 400 + k))
            cand["zero_bg"] = is_zbg if k < 36 else (k % 2 == 0)
            cand["global_mode"] = src.get("global_mode", 0) if k < 24 else (k % 3)
            if k < 16:
                # Ultra-safe pass: keep scalar args exact (only bump seed / float / non-arena tramp_ret) so 1-7 valid cases
                # reliably expand to >=8 deterministic cases without tripping bounds checks!
                for j, t in enumerate(fl_types):
                    if j < len(cand["floats"]):
                        cand["floats"][j] = gs._float_bits(t, k + 50, j)
                if not fl_types and keep_seed:
                    for sk_p, sv_p in list(cand.get("tramp_rets", {}).items()):
                        if isinstance(sv_p, int) and not rrt.is_arena_addr(sv_p) and not (rrt.TRAMPOLINE_BASE <= sv_p < rrt.TRAMPOLINE_BASE + 0x200000):
                            cand["tramp_rets"][sk_p] = (sv_p + k + 1) & 0xFF
                            break
            else:
                for j, t in enumerate(gp_types):
                    if t != "ptr" and j < len(cand["args"]) and not rrt.is_arena_addr(cand["args"][j]) and rng.random() < 0.6:
                        cand["args"][j] = (k % 9) if k < 32 else rng.getrandbits(gs.INT_BITS[t])
                for j, t in enumerate(fl_types):
                    if j < len(cand["floats"]) and rng.random() < 0.6:
                        cand["floats"][j] = gs._float_bits(t, k + 50, j)
            try:
                o1, _ = ref.play(cand, poison=31, observe=False)
                tr1 = list(ref.trace_log)
                o2, _ = ref.play(cand, poison=799, observe=False, invert_stack=True)
                if o1 == o2 and ref.trace_log == tr1:
                    selected.append(cand)
                    for ev in o1[1]:
                        if ev[1] == "indirect":
                            tramp_hits.add(ev[0])
                    continue
            except (UcError, ValueError):
                pass
            if len(selected) < 8 and repair_tries < 3 and time.monotonic() < pad_deadline:
                repair_tries += 1
                cand_ok, o_ok, _, _ = _play_repair_smart(
                    ref, pager, slots, cand, gp_types, op_by_pc, required, edges, cmov_wanted
                )
                if cand_ok is not None:
                    selected.append(cand_ok)
                    for ev in o_ok[1]:
                        if ev[1] == "indirect":
                            tramp_hits.add(ev[0])

    # 6. Flip missing indirect trampoline parities (preserve `src["seed"]` first so `zero_bg=False` heaps stay valid,
    #    and run `_verify_deterministic` / `play_and_repair` if needed!)
    for k, sl in enumerate(slots):
        if sl.get("kind", "indirect") != "indirect":
            continue
        t0 = rrt.TRAMPOLINE_BASE + (2 * k) * 0x1000
        t1 = t0 + 0x1000
        if (t0 in tramp_hits) == (t1 in tramp_hits):
            continue
        src_t, dst_t = (t0, t1) if t0 in tramp_hits else (t1, t0)
        for src in list(selected):
            has_in_writes = any(w[1] == 8 and w[2] == src_t for w in src.get("writes", []))
            if not has_in_writes:
                continue
            done_parity = False
            for seed_cand in (src["seed"], src["seed"] + 700 + k):
                cand = ufuzz._clone_case(src, seed=seed_cand)
                cand["writes"] = [[w[0], w[1], dst_t if (w[1] == 8 and w[2] == src_t) else w[2]] for w in cand["writes"]]
                cand_ok, o1, _, _ = _verify_deterministic(ref, slots, cand, required, edges, cmov_wanted)
                if cand_ok is None:
                    cand_ok, o1, _, _ = _play_repair_smart(
                        ref, pager, slots, cand, gp_types, op_by_pc, required, edges, cmov_wanted
                    )
                if cand_ok is not None:
                    selected.append(cand_ok)
                    for ev in o1[1]:
                        if ev[1] == "indirect":
                            tramp_hits.add(ev[0])
                    if dst_t in tramp_hits:
                        done_parity = True
                        break
            if done_parity:
                break

    last_arena_pages = set(ref.arena_pages)
    last_global_pages = set(ref.global_pages)
    if not has_effect:
        raise ValueError(f"CEGAR declined: no observable effect ({len(selected)} early-exit cases)")
    if len(selected) < 8:
        raise ValueError(f"CEGAR declined: partial cases ({len(selected)}/8 deterministic)")
    exercised_tramps = {
        rrt.TRAMPOLINE_BASE + (2 * k + p) * 0x1000
        for k, sl in enumerate(slots)
        if sl.get("kind", "indirect") == "indirect"
        and any((rrt.TRAMPOLINE_BASE + (2 * k + q) * 0x1000) in tramp_hits for q in (0, 1))
        for p in (0, 1)
    }
    if not (exercised_tramps <= tramp_hits):
        raise ValueError("CEGAR declined: missing indirect trampoline parity")
    # 7. Populate exact `mock_out_writes` for any uninitialized stack out-parameter buffers
    #    passed to mocked callees and subsequently read by retail (prevents retail-vs-Rust
    #    stack-layout poison divergence on scalar/SIMD out-params that don't fault Unicorn).
    _populate_uninit_stack_out_params(ref, selected, op_by_pc)
    # Feed newly proven mock-callee profiles back into the Layer-1 Callee KB ($0 tokens)
    cegar_kb.record_success(spec, slots, selected)
    return selected, slots, rel_fields


def _populate_uninit_stack_out_params(ref, selected: list[dict], op_by_pc: dict | None = None) -> None:
    """Detect stack out-parameter buffers passed to mocked callees that retail reads
    without prior initialization, and attach deterministic `mock_out_writes` so retail
    and Rust observe identical bytes independent of stack frame layout."""
    from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE

    stk_lo = gs.rt.STACK_BASE
    stk_hi = stk_lo + 65536
    # Deterministic float-safe (1.0f32 pair) & non-zero integer pattern
    _FLOAT_SAFE_64 = 0x3F8000003F800000
    ops_map = dict(op_by_pc or getattr(ref, '_op_by_pc', None) or {})
    cs_dis = None

    def _lookup_op(pc: int):
        nonlocal cs_dis
        if pc in ops_map:
            return ops_map[pc]
        if 0x4000 <= pc < 0x20000000:
            try:
                raw_b = ref.elf.read(pc, 15)
                if raw_b:
                    if cs_dis is None:
                        from capstone import Cs, CS_ARCH_X86, CS_MODE_64
                        cs_dis = Cs(CS_ARCH_X86, CS_MODE_64)
                    for dec in cs_dis.disasm(raw_b, pc, count=1):
                        ops_map[pc] = dec
                        return dec
            except Exception:
                pass
        ops_map[pc] = None
        return None

    for idx, case in enumerate(selected):
        for _pass in range(2):
            written: set[int] = set()
            uninit_reads: list[tuple[int, int, int]] = []

            def _on_write(_uc, _acc, addr, size, _val, _ud):
                if stk_lo <= addr < stk_hi:
                    for b in range(addr, min(addr + size, stk_hi)):
                        written.add(b)

            def _on_read(_uc, _acc, addr, size, _val, _ud):
                if stk_lo <= addr < stk_hi - 0x40 and size > 0:
                    if any(b not in written for b in range(addr, min(addr + size, stk_hi - 0x40))):
                        uninit_reads.append((len(ref.trace_log), addr, size))

            def _on_code(uc, address, _size, _ud):
                op = _lookup_op(address)
                if op is None:
                    return
                mn = op.mnemonic.lower()
                if not mn.startswith('v') or mn in ('vzeroall', 'vzeroupper') or mn.startswith('vprefetch'):
                    return
                os_s = op.op_str or ''
                if '[' not in os_s:
                    return
                ea, _, width = _eval_mem_operand(uc, op)
                if ea is None or width <= 0 or not (stk_lo <= ea < stk_hi):
                    return
                dst = os_s.split(',', 1)[0].strip()
                is_store = (',' in os_s and '[' in dst) or mn == 'vstmxcsr'
                end_ea = min(ea + width, stk_hi)
                if is_store:
                    for b in range(ea, end_ea):
                        written.add(b)
                elif any(b not in written for b in range(ea, end_ea)):
                    uninit_reads.append((len(ref.trace_log), ea, width))

            h_w = ref.vm.hook_add(UC_HOOK_MEM_WRITE, _on_write, begin=stk_lo, end=stk_hi - 1)
            h_r = ref.vm.hook_add(UC_HOOK_MEM_READ, _on_read, begin=stk_lo, end=stk_hi - 1)
            h_c = ref.vm.hook_add(UC_HOOK_CODE, _on_code)
            try:
                ref.play(case, poison=31, observe=True)
                calls_snap = list(ref.recorded_calls)
            except (UcError, ValueError):
                break
            finally:
                for h in (h_c, h_w, h_r):
                    try:
                        ref.vm.hook_del(h)
                    except Exception:
                        pass

            if not uninit_reads or not calls_snap:
                break

            # Collect stack-pointer arguments passed to mocked callees
            stack_args: list[tuple[int, int, int, int]] = []  # (call_t, sidx, arg_idx, ptr)
            for call_t, sidx, gp_vals in calls_snap:
                for ai, bp in enumerate(gp_vals):
                    if stk_lo <= bp < stk_hi:
                        stack_args.append((call_t, sidx, ai, bp))
            if not stack_args:
                break

            # Match each uninitialized stack read to the nearest preceding mock stack-arg base
            new_entries: dict[str, list[tuple[int, int, int]]] = {}  # sidx_str -> [(ai, off, width)]
            existing_mow = case.get("mock_out_writes") or {}
            for r_step, ea, r_sz in uninit_reads:
                best = None
                for call_t, sidx, ai, bp in stack_args:
                    if call_t <= r_step and bp <= ea < bp + 0x200:
                        off = ea - bp
                        if best is None or (off, -call_t) < (best[0], -best[1]):
                            best = (off, call_t, sidx, ai)
                if best is None:
                    continue
                off0, _ct, sidx, ai = best
                sk = str(sidx)
                cur_list = existing_mow.get(sk) or []
                # Split wide SIMD reads (16/32B) into valid 8-byte mock_out_writes chunks
                rem = r_sz
                cur_off = off0
                while rem > 0:
                    w = 8 if rem >= 8 else (4 if rem >= 4 else (2 if rem >= 2 else 1))
                    already = any(
                        e[0] == ai and e[1] <= cur_off and (e[1] + e[2]) >= (cur_off + w)
                        for e in cur_list
                    )
                    if not already:
                        bucket = new_entries.setdefault(sk, [])
                        if (ai, cur_off, w) not in bucket:
                            bucket.append((ai, cur_off, w))
                    cur_off += w
                    rem -= w

            if not new_entries:
                break

            # Try float-safe deterministic values first, falling back to 0 if needed
            applied = False
            for fill_mode in ("float_safe", "zero"):
                trial = ufuzz._clone_case(case)
                mow = trial.setdefault("mock_out_writes", {})
                for sk, specs in new_entries.items():
                    lst = mow.setdefault(sk, [])
                    for ai, off, w in specs:
                        mask = (1 << (8 * w)) - 1
                        val = (_FLOAT_SAFE_64 & mask) if fill_mode == "float_safe" else 0
                        lst.append([ai, off, w, val])
                try:
                    o1, _ = ref.play(trial, poison=31, observe=False)
                    tr1 = list(ref.trace_log)
                    o2, _ = ref.play(trial, poison=799, observe=False, invert_stack=True)
                    if o1 == o2 and ref.trace_log == tr1:
                        selected[idx] = trial
                        case = trial
                        applied = True
                        break
                except (UcError, ValueError):
                    continue
            if not applied:
                break


def _enrich_with_abi_oracle(name: str, fix: dict) -> dict:
    """Extend newly synthesized Gen16 fixture args & mock widths for retail pass-through
    GP registers that flow directly into mocked callees (per `.decomp-rust/abi_oracle.json`)."""
    try:
        from . import abi_oracle
        oracle = abi_oracle.load_oracle_from_env()
        if not oracle:
            return fix
        fn_info = (oracle.get("functions") or {}).get(name)
        if not fn_info:
            return fix
        rt = (fix.get("routines") or {}).get(name)
        mc = (fix.get("contract") or {}).get("mock_callees") or {}
        if not rt or not mc:
            return fix
        pt_gp = 0
        for cname, cmeta in (fn_info.get("callees") or {}).items():
            if cname in mc:
                pt_gp |= int(cmeta.get("pt_gp", 0))
        if not pt_gp:
            return fix
        needed_n = pt_gp.bit_length()
        cur_args = list(rt.get("args") or [])
        if needed_n > len(cur_args) and needed_n <= 6:
            while len(cur_args) < needed_n:
                cur_args.append("u64")
            rt["args"] = cur_args
            for ci, case in enumerate(fix.get("cases") or []):
                cargs = list(case.get("args") or [])
                while len(cargs) < needed_n:
                    idx = len(cargs)
                    cargs.append(0x30000000 + (idx + 1) * 0x1000 + ci * 0x10)
                case["args"] = cargs
        for cname, cmeta in (fn_info.get("callees") or {}).items():
            if cname in mc:
                c_pt = int(cmeta.get("pt_gp", 0))
                if c_pt:
                    w = list(mc[cname].get("widths") or [])
                    while len(w) < c_pt.bit_length():
                        w.append(64)
                    mc[cname]["widths"] = w
    except Exception:
        pass
    return fix


def synthesize(image, name, size=None):
    """Synthesize a generation-16 (or additive generation-17) Harness-First CEGAR fixture."""
    gen17_runner = _imp("gen17_runner")
    fast_err = static_fast_check(image, name, size)
    if fast_err:
        raise ValueError(fast_err)
    spec = plan(image, name, size)
    direct_callees = set(_extract_direct_call_names(image, name, spec.get("code_size") or size))
    callees = tuple(sorted({k for k in spec["routines"] if k != name} | direct_callees))

    def _run_spec(sp):
        runner = gen17_runner if sp.get("generation") == 17 else rrt
        try:
            return _enrich_with_abi_oracle(name, runner.execute(image, sp))
        except ValueError as exc:
            msg = str(exc)
            if sp.get("generation") != 17 and (
                "Oversize memset" in msg or "Unsupported VEX" in msg
            ):
                sp17 = dict(sp, generation=17)
                return _enrich_with_abi_oracle(name, gen17_runner.execute(image, sp17))
            if "Instruction bound" in msg and not sp.get("step_limit"):
                sp17 = dict(sp, generation=17, step_limit=400_000)
                return _enrich_with_abi_oracle(name, gen17_runner.execute(image, sp17))
            gp_n = sum(1 for t in (sp.get("routines", {}).get(name, {}).get("args") or []) if t in ("ptr", "u8", "u16", "u32", "u64"))
            if ("READ_UNMAPPED (stack)" in msg or ("READ_UNMAPPED" in msg and gp_n >= 10)) and not sp.get("extended_stack_args"):
                full_ext = gen17_runner.resolve_full_symbol_size(image, name, size)
                if full_ext is not None:
                    f_mock = tuple(sp.get("contract", {}).get("force_mock") or callees)
                    sp17 = gen17_runner.plan_gen17_extended(image, name, full_ext, force_mock=f_mock)
                    for rname, rinfo in sp17.get("routines", {}).items():
                        if isinstance(rinfo, dict):
                            if rname == name:
                                _sanitize_return_type(image, rname, rinfo)
                            elif not isinstance(rinfo.get("returns"), str):
                                rinfo["returns"] = "void"
                    _inherit_tail_call_arity(image, name, sp17)
                    sp17["generation"] = 17
                    sp17["synthesis"] = "cegar_differential"
                    sp17["extended_stack_args"] = True
                    sp17["code_size"] = full_ext
                    return _enrich_with_abi_oracle(name, gen17_runner.execute(image, sp17))
            raise

    if callees and ((spec.get("size") or 0) > 512 or len(callees) >= 4):
        spec = plan(image, name, size, force_mock=callees)
        return _run_spec(spec)
    try:
        return _run_spec(spec)
    except ValueError:
        if callees and not spec["contract"].get("force_mock"):
            spec2 = plan(image, name, size, force_mock=callees)
            return _run_spec(spec2)
        raise
