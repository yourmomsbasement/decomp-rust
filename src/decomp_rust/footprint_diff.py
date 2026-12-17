"""Call-set & memory-effect footprint diff between retail and verified Rust (read-only).

For every verified function this compares what the *retail* routine can touch against what the
*compiled Rust* candidate can touch, independent of which paths the replay fixture exercised:

  * direct callees (call / tail-jmp, PLT imports resolved by NID or address range, jmp-thunks
    followed so wrapper aliases match),
  * indirect calls,
  * writable globals read / written (absolute address + width; Rust `D_XXXXXXXX` GOT anchors are
    tracked through `[reg+disp]` so `addr_of!(D_A).add(n)` resolves to `A+n`),
  * `lock`/`xchg` atomics,
  * stores through the six SysV argument registers (arg index, offset, width), tracked through
    register copies and stack spills.

Rust facts come from `rustc --emit=obj -O` of the latest verified `candidate.rs` (same flags as the
verify compile, but no link step: ~40 ms and the relocations name `func_*`/`D_*` directly). The
`.so` from `cache/compiled` is not used: it holds only a few hundred entries and each `.so` carries
~4 MB of libstd.

Findings carry a confidence (`high`/`medium`/`low`) and known false-positive shapes are suppressed
(inlined trivial callees, libc mem* folding, tail-call thunks, `__stack_chk_fail`, PLT vs wrapper
aliases). A retail callee that the replay fixture *reached* (`coverage.targets`) but that is
"missing" from Rust is almost certainly a tool false positive (replay compares call events), so it
is reported at `low` and also counted as a built-in false-positive calibration.

Cache: `.decomp-rust/cache/footprint/<fn>.json` keyed by source sha + revision + tool version.
Output: `.decomp-rust/footprint_audit.json`. Nothing is enqueued unless `enqueue=True`.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import random
import re
import sqlite3
import subprocess
import tempfile
import time
from contextlib import closing
from pathlib import Path

TOOL_VERSION = 13
_ARG_REGS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
_CALLER_SAVED = ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11")
_LIBC_FOLD = frozenset({"memcpy", "memset", "memmove", "bzero", "bcmp", "memcmp"})
_ALWAYS_SUPPRESS = frozenset({"__stack_chk_fail", "__stack_chk_guard", "abort", "__assert_fail"})
_TRIVIAL_CALLEE_BYTES = 24
_ARG_OFF_LIMIT = 0x10000
_NEAR = 0x100

# ---------------------------------------------------------------------------
# Register normalisation
# ---------------------------------------------------------------------------
_REG64: dict[str, str] = {}
for _r64, _subs in {
    "rax": ("eax", "ax", "al", "ah"), "rbx": ("ebx", "bx", "bl", "bh"), "rcx": ("ecx", "cx", "cl", "ch"),
    "rdx": ("edx", "dx", "dl", "dh"), "rsi": ("esi", "si", "sil"), "rdi": ("edi", "di", "dil"),
    "rbp": ("ebp", "bp", "bpl"), "rsp": ("esp", "sp", "spl"),
}.items():
    _REG64[_r64] = _r64
    for _s in _subs:
        _REG64[_s] = _r64
for _i in range(8, 16):
    for _s in (f"r{_i}", f"r{_i}d", f"r{_i}w", f"r{_i}b"):
        _REG64[_s] = f"r{_i}"


def _r64(name: str | None) -> str | None:
    return _REG64.get(name or "")


def _norm_func(name: str) -> str:
    m = re.fullmatch(r"func_([0-9A-Fa-f]{1,16})", name)
    return f"func_{int(m.group(1), 16):08X}" if m else name


# ---------------------------------------------------------------------------
# Linear-sweep effect tracker shared by retail and Rust analysis
# ---------------------------------------------------------------------------
class _Effects:
    __slots__ = ("calls", "tails", "fnrefs", "indirect_calls", "gread", "gwrite", "grefs", "atomics",
                 "arg_writes", "local_calls", "unresolved_calls", "fences", "indirect_jumps")

    def __init__(self):
        self.calls: set[str] = set()
        self.tails: set[str] = set()
        self.fnrefs: set[str] = set()
        self.indirect_calls = 0
        self.gread: set[tuple[int, int]] = set()
        self.gwrite: set[tuple[int, int]] = set()
        self.grefs: set[int] = set()
        self.atomics = 0
        self.arg_writes: set[tuple[int, int, int]] = set()
        self.local_calls: set = set()
        self.unresolved_calls = 0
        self.fences = 0
        self.indirect_jumps = 0


def _sweep(insns, eff: _Effects, *, rip_target, reloc_at=None, body_range=None, track_args=True):
    """Linear sweep over capstone instructions (detail=True).

    rip_target(ins, disp_mem_op) -> ("abs", addr) | ("got", kind, name_or_addr) | None
    reloc_at(ins) -> (sym_name, kind) for call/jmp relocations (Rust objects) or None
    """
    from capstone import x86 as X

    insns = list(insns)
    # Pre-pass: registers written at most once in the whole body keep their tracked value across
    # unrelated blocks (a callee-saved copy like `mov rbx, rdi` stays valid after branches).
    writes: dict[str, int] = {}
    has_call = False
    for ins in insns:
        if ins.mnemonic == "call":
            has_call = True
            continue
        try:
            _rr, written = ins.regs_access()
        except Exception:
            written = ()
        for w in written:
            w64 = _r64(ins.reg_name(w))
            if w64:
                writes[w64] = writes.get(w64, 0) + 1
    stable = {r for r in ("rbx", "rbp", "r12", "r13", "r14", "r15") if writes.get(r, 0) <= 1}
    if not has_call:
        stable |= {r for r in _ARG_REGS if writes.get(r, 0) == 0}

    def clear_block():
        for r in list(state):
            if r not in stable:
                del state[r]

    state: dict[str, tuple] = {}
    if track_args:
        for i, r in enumerate(_ARG_REGS):
            state[r] = ("arg", i, 0)
    slots: dict[tuple[str, int], tuple] = {}

    for ins in insns:
        mn = ins.mnemonic
        ops = ins.operands
        is_lock = bool(ins.prefix and ins.prefix[0] == 0xF0)
        has_mem = any(o.type == X.X86_OP_MEM for o in ops)
        if mn in ("mfence", "sfence", "lfence"):
            eff.fences += 1
        elif is_lock and has_mem and any(o.type == X.X86_OP_MEM and o.mem.base == X.X86_REG_RSP for o in ops):
            eff.fences += 1  # `lock or [rsp], 0` is LLVM's SeqCst fence idiom, not an RMW on shared data
        elif is_lock or (mn == "xchg" and has_mem):
            eff.atomics += 1

        # ---- control flow --------------------------------------------------
        if mn == "call" or mn == "jmp":
            is_call = mn == "call"
            tgt_name = None
            if reloc_at is not None:
                rel = reloc_at(ins)
                if rel is not None:
                    tgt_name = rel
            if tgt_name is None and ops and ops[0].type == X.X86_OP_IMM:
                tgt_name = ("imm", ops[0].imm)
            elif tgt_name is None and ops and ops[0].type == X.X86_OP_MEM and ops[0].mem.base == X.X86_REG_RIP:
                rt = rip_target(ins, ops[0])
                if rt and rt[0] == "got":
                    tgt_name = ("sym", rt[2])
            if tgt_name is None:
                if is_call:
                    eff.indirect_calls += 1
                else:
                    eff.indirect_jumps += 1  # jump table or indirect tail call
            else:
                kind, val = tgt_name
                if kind == "imm":
                    if body_range and body_range[0] <= val < body_range[1]:
                        pass  # intra-function branch
                    else:
                        (eff.calls if is_call else eff.tails).add(("addr", val))
                elif kind == "local":
                    eff.local_calls.add(val)
                else:
                    (eff.calls if is_call else eff.tails).add(("sym", val))
            if is_call:
                for r in _CALLER_SAVED:
                    state.pop(r, None)
                slots.clear()  # the callee may overwrite spilled values whose address escaped
            else:
                clear_block()  # fall-through after an unconditional jmp starts an unrelated block
            continue
        if mn in ("ret", "retq", "ud2", "int3", "hlt"):
            clear_block()
            continue

        # ---- memory accesses -------------------------------------------------
        if mn != "lea" and mn != "nop" and not mn.startswith("prefetch"):
            for o in ops:
                if o.type != X.X86_OP_MEM:
                    continue
                m = o.mem
                width = o.size or 0
                acc = o.access
                base = ins.reg_name(m.base) if m.base else None
                idx = ins.reg_name(m.index) if m.index else None
                is_w = bool(acc & 2)
                is_r = bool(acc & 1) or not acc
                if base == "rip":
                    rt = rip_target(ins, o)
                    if rt and rt[0] == "abs":
                        a = rt[1]
                        eff.grefs.add(a)
                        if is_w:
                            eff.gwrite.add((a, width))
                        if is_r:
                            eff.gread.add((a, width))
                    elif rt and rt[0] == "got":
                        if rt[1] == "func":
                            eff.fnrefs.add(rt[2])
                    continue
                b64 = _r64(base)
                v = state.get(b64) if b64 else None
                if v is None or idx:
                    if v is not None and v[0] == "abs":
                        eff.grefs.add(v[1])
                    continue
                if v[0] == "abs":
                    a = v[1] + m.disp
                    eff.grefs.add(a)
                    if is_w:
                        eff.gwrite.add((a, width))
                    if is_r:
                        eff.gread.add((a, width))
                elif v[0] == "arg" and is_w:
                    off = v[2] + m.disp
                    if 0 <= off < _ARG_OFF_LIMIT and width:
                        eff.arg_writes.add((v[1], off, width))

        # ---- register state update -------------------------------------------
        dst = ops[0] if ops else None
        handled = False
        if dst is not None and dst.type == X.X86_OP_REG:
            d64 = _r64(ins.reg_name(dst.reg))
            dname = ins.reg_name(dst.reg)
            full = dname == d64  # only 64-bit writes keep a pointer value
            if d64 and len(ops) >= 2:
                src = ops[1]
                if mn == "mov" and src.type == X.X86_OP_REG and full:
                    s64 = _r64(ins.reg_name(src.reg))
                    if s64 in state and ins.reg_name(src.reg) == s64:
                        state[d64] = state[s64]
                    else:
                        state.pop(d64, None)
                    handled = True
                elif mn == "lea" and src.type == X.X86_OP_MEM and full:
                    m = src.mem
                    base = ins.reg_name(m.base) if m.base else None
                    if base == "rip":
                        rt = rip_target(ins, src)
                        if rt and rt[0] == "abs":
                            state[d64] = ("abs", rt[1])
                            eff.grefs.add(rt[1])
                        else:
                            state.pop(d64, None)
                    elif not m.index and _r64(base) in state:
                        v = state[_r64(base)]
                        state[d64] = (v[0], v[1] + m.disp) if v[0] == "abs" else (v[0], v[1], v[2] + m.disp)
                    else:
                        state.pop(d64, None)
                    handled = True
                elif mn == "mov" and src.type == X.X86_OP_MEM and full:
                    m = src.mem
                    base = ins.reg_name(m.base) if m.base else None
                    if base == "rip":
                        rt = rip_target(ins, src)
                        if rt and rt[0] == "got" and rt[1] == "data":
                            state[d64] = ("abs", rt[2])
                            eff.grefs.add(rt[2])
                        else:
                            state.pop(d64, None)
                    elif base in ("rsp", "rbp") and not m.index and (base, m.disp) in slots:
                        state[d64] = slots[(base, m.disp)]
                    else:
                        state.pop(d64, None)
                    handled = True
                elif mn in ("add", "sub") and src.type == X.X86_OP_IMM and full and d64 in state:
                    v = state[d64]
                    delta = src.imm if mn == "add" else -src.imm
                    state[d64] = (v[0], v[1] + delta) if v[0] == "abs" else (v[0], v[1], v[2] + delta)
                    handled = True
        elif (dst is not None and dst.type == X.X86_OP_MEM and mn == "mov" and len(ops) >= 2
              and ops[1].type == X.X86_OP_REG):
            m = dst.mem
            base = ins.reg_name(m.base) if m.base else None
            if base in ("rsp", "rbp") and not m.index:
                sreg = ins.reg_name(ops[1].reg)
                s64 = _r64(sreg)
                if s64 in state and sreg == s64:
                    slots[(base, m.disp)] = state[s64]
                else:
                    slots.pop((base, m.disp), None)
        if not handled:
            try:
                _rr, written = ins.regs_access()
            except Exception:
                written = ()
            for w in written:
                w64 = _r64(ins.reg_name(w))
                if w64 and w64 not in ("rsp",):
                    state.pop(w64, None)
    return eff


# ---------------------------------------------------------------------------
# Retail side
# ---------------------------------------------------------------------------
def resolve_imports_extended(image: bytes) -> dict[int, str]:
    """{plt_stub_vaddr: name} like `ps4_nids.resolve_plt_imports`, but matching NIDs against every
    libc/libm name in `crate_export.STANDARD_LIBC_FUNCS` (ps4_nids itself only knows 9 names and is a
    frozen module, so the parsing is repeated here)."""
    import struct
    from elftools.elf.elffile import ELFFile
    from . import crate_export, ps4_nids

    names = set(crate_export.STANDARD_LIBC_FUNCS) | set(ps4_nids.KNOWN_SYMBOLS) | {
        "strcasecmp", "strncasecmp", "sceLibcMspaceFree", "sceLibcMspaceMemalign", "sceLibcMspaceReallocalign",
        "sceLibcMspaceMalloc", "sceLibcMspaceCalloc", "sceLibcMspaceRealloc", "wcslen", "wcscpy", "wcscmp",
        "snprintf", "vsnprintf", "vsprintf", "atoi", "atof", "strtol", "strtoul", "strtod", "strtof",
        "tolower", "toupper", "isspace", "isdigit", "isalpha", "sincosf", "sincos", "lrintf", "lroundf"}
    nid_to_name = {ps4_nids.compute_nid(n): n for n in names}
    result: dict[int, str] = {}
    try:
        ef = ELFFile(io.BytesIO(image))
        dyn_seg = dynlib_seg = None
        rx_segs = []
        for seg in ef.iter_segments():
            pt = seg["p_type"]
            if pt == "PT_DYNAMIC":
                dyn_seg = seg
            elif pt == ps4_nids._PT_SCE_DYNLIBDATA:
                dynlib_seg = seg
            elif pt == "PT_LOAD" and (seg["p_flags"] & 1):
                rx_segs.append((seg["p_vaddr"], seg["p_offset"], seg["p_filesz"]))
        if dyn_seg is None or dynlib_seg is None:
            return result
        ddata = image[dynlib_seg["p_offset"]: dynlib_seg["p_offset"] + dynlib_seg["p_filesz"]]
        raw_dyn = image[dyn_seg["p_offset"]: dyn_seg["p_offset"] + dyn_seg["p_filesz"]]
        tags = {}
        for off in range(0, len(raw_dyn) - 15, 16):
            tag, val = struct.unpack_from("<qQ", raw_dyn, off)
            if tag == 0:
                break
            tags[tag] = val
        strtab, symtab = tags.get(ps4_nids._DT_SCE_STRTAB), tags.get(ps4_nids._DT_SCE_SYMTAB)
        jmprel, pltrelsz = tags.get(ps4_nids._DT_SCE_JMPREL), tags.get(ps4_nids._DT_SCE_PLTRELSZ, 0)
        if None in (strtab, symtab, jmprel) or not pltrelsz:
            return result
        got_to_name = {}
        for off in range(jmprel, min(jmprel + pltrelsz, len(ddata) - 23), 24):
            r_offset, r_info, _ = struct.unpack_from("<QQq", ddata, off)
            sym_off = symtab + (r_info >> 32) * 24
            if sym_off + 4 > len(ddata):
                continue
            s_start = strtab + struct.unpack_from("<I", ddata, sym_off)[0]
            s_end = ddata.find(b"\x00", s_start, min(len(ddata), s_start + 128))
            if s_start >= len(ddata) or s_end < 0:
                continue
            nid = ddata[s_start:s_end].decode("ascii", "ignore").split("#", 1)[0]
            if nid in nid_to_name:
                got_to_name[r_offset] = nid_to_name[nid]
        for base, off0, sz in rx_segs:
            code = image[off0: off0 + sz]
            idx = 0
            while True:
                pos = code.find(b"\xff\x25", idx)
                if pos < 0 or pos + 6 > len(code):
                    break
                idx = pos + 1
                tgt = base + pos + 6 + struct.unpack_from("<i", code, pos + 2)[0]
                if tgt in got_to_name:
                    result[base + pos] = got_to_name[tgt]
    except Exception:
        return {}
    return result


class RetailContext:
    """Immutable retail facts shared by all workers (built once in the parent, inherited on fork)."""

    def __init__(self, root: Path, image: Path):
        from elftools.elf.elffile import ELFFile
        from . import accuracy_audit, ps4_nids

        self.root = Path(root)
        self.data = Path(image).read_bytes()
        self.elf_sha1 = hashlib.sha1(self.data).hexdigest()
        ef = ELFFile(io.BytesIO(self.data))
        self.segments = []  # (vaddr, memsz, filesz, offset, writable, exec)
        for seg in ef.iter_segments():
            if seg["p_type"] == "PT_LOAD":
                f = seg["p_flags"]
                self.segments.append((seg["p_vaddr"], seg["p_memsz"], seg["p_filesz"], seg["p_offset"],
                                      bool(f & 2), bool(f & 1)))
        self.sym_by_name: dict[str, tuple[int, int]] = {}
        self.sym_by_addr: dict[int, str] = {}
        with closing(sqlite3.connect((self.root / "project.sqlite").resolve().as_uri() + "?mode=ro", uri=True)) as db:
            for name, addr, size in db.execute("SELECT name, address, size FROM symbols"):
                self.sym_by_name[str(name)] = (int(addr), int(size or 0))
                self.sym_by_addr[int(addr)] = str(name)
        plt = dict(ps4_nids.resolve_plt_imports(self.data))
        for a, nm in resolve_imports_extended(self.data).items():
            plt.setdefault(a, nm)
        for a, (nm, _ar) in accuracy_audit._KNOWN_PLT_ARITY.items():
            plt.setdefault(a, nm)
        self.plt_named = plt
        self._thunk_cache: dict[int, int | None] = {}
        self._import_cache: dict[int, bool] = {}
        self._callee_facts: dict[int, dict] = {}

    # -- memory ---------------------------------------------------------------
    def read(self, va: int, size: int) -> bytes:
        for vaddr, memsz, filesz, off, _w, _x in self.segments:
            if vaddr <= va < vaddr + filesz:
                n = min(size, vaddr + filesz - va)
                return self.data[off + va - vaddr: off + va - vaddr + n]
        return b""

    def writable(self, va: int) -> bool:
        for vaddr, memsz, _fs, _off, w, _x in self.segments:
            if vaddr <= va < vaddr + memsz:
                return w
        return False

    # -- naming ---------------------------------------------------------------
    def is_import_stub(self, addr: int) -> bool:
        if addr in self.plt_named:
            return True
        c = self._import_cache.get(addr)
        if c is None:
            nm = self.sym_by_addr.get(addr)
            size = self.sym_by_name.get(nm, (0, 0))[1] if nm else 0
            raw = self.read(addr, 6)
            c = bool(raw[:2] == b"\xff\x25" and (size == 0 or size <= 16))
            self._import_cache[addr] = c
        return c

    def callee_name(self, addr: int) -> str:
        if addr in self.plt_named:
            return "import:" + self.plt_named[addr]
        if self.is_import_stub(addr):
            return f"import@{addr:08X}"
        nm = self.sym_by_addr.get(addr)
        return _norm_func(nm) if nm else f"func_{addr:08X}"

    def thunk_target(self, addr: int) -> int | None:
        """If `addr` starts with an unconditional `jmp imm` (optionally after nops), return the target."""
        if addr in self._thunk_cache:
            return self._thunk_cache[addr]
        from capstone import Cs, CS_ARCH_X86, CS_MODE_64
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        tgt = None
        for ins in md.disasm(self.read(addr, 16), addr):
            if ins.mnemonic in ("nop", "endbr64"):
                continue
            if ins.mnemonic == "jmp" and ins.op_str.startswith("0x"):
                try:
                    tgt = int(ins.op_str, 16)
                except ValueError:
                    tgt = None
            break
        self._thunk_cache[addr] = tgt
        return tgt

    def aliases(self, addr: int) -> set[str]:
        """Names equivalent to calling `addr` (jmp-thunk chain, depth 3)."""
        out = {self.callee_name(addr)}
        cur = addr
        for _ in range(3):
            t = self.thunk_target(cur)
            if t is None or t == cur:
                break
            out.add(self.callee_name(t))
            cur = t
        return out

    def name_to_addr(self, name: str) -> int | None:
        if name.startswith("import:"):
            want = name[7:]
            for a, n in self.plt_named.items():
                if n == want:
                    return a
            return None
        if name.startswith("import@") or name.startswith("sub_"):
            return int(name.split("@" if "@" in name else "_", 1)[1], 16)
        m = re.fullmatch(r"func_([0-9A-Fa-f]+)", name)
        return int(m.group(1), 16) if m else None

    # -- analysis -------------------------------------------------------------
    def _md(self):
        from capstone import Cs, CS_ARCH_X86, CS_MODE_64
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        md.detail = True
        return md

    def analyze(self, va: int, size: int) -> _Effects:
        raw = self.read(va, size)
        eff = _Effects()

        def rip_target(ins, op):
            return ("abs", ins.address + ins.size + op.mem.disp)

        _sweep(self._md().disasm(raw, va), eff, rip_target=rip_target, body_range=(va, va + size))
        return eff

    def callee_summary(self, addr: int) -> dict:
        """Cheap facts about a retail callee: size, whether it is a leaf without side effects."""
        if addr in self._callee_facts:
            return self._callee_facts[addr]
        nm = self.sym_by_addr.get(addr)
        size = self.sym_by_name.get(nm, (0, 0))[1] if nm else 0
        out = {"size": size, "trivial": False, "callees": set(), "indirect": 0}
        if size and size <= 4096:
            eff = self.analyze(addr, size)
            out["callees"] = {self.callee_name(v) for k, v in eff.calls | eff.tails if k == "addr"}
            out["indirect"] = eff.indirect_calls + eff.indirect_jumps
            out["trivial"] = (size <= _TRIVIAL_CALLEE_BYTES and not eff.calls and not eff.tails
                              and not eff.gwrite and not eff.atomics)
        self._callee_facts[addr] = out
        return out


def retail_facts(ctx: RetailContext, fn: str) -> dict | None:
    loc = ctx.sym_by_name.get(fn)
    if not loc or not loc[1]:
        return None
    va, size = loc
    eff = ctx.analyze(va, size)
    callees: dict[str, list] = {}
    for kind, v in sorted(eff.calls | eff.tails):
        if kind != "addr":
            continue
        name = ctx.callee_name(v)
        callees.setdefault(name, [v, "call" if (kind, v) in eff.calls else "tail"])
    return {
        "address": va,
        "size": size,
        "callees": callees,  # name -> [addr, call|tail]
        "indirect_calls": eff.indirect_calls,
        "gread": sorted({(a, w) for a, w in eff.gread if ctx.writable(a)}),
        "gwrite": sorted({(a, w) for a, w in eff.gwrite if ctx.writable(a)}),
        "grefs": sorted({a for a in eff.grefs if ctx.writable(a)}),
        "atomics": eff.atomics,
        "fences": eff.fences,
        "arg_writes": sorted(eff.arg_writes),
    }


# ---------------------------------------------------------------------------
# Rust side (rustc --emit=obj)
# ---------------------------------------------------------------------------
def _rustc() -> str:
    return os.environ.get("RUSTC", "rustc")


def compile_obj(source: str, work: Path, *, timeout: int = 90) -> Path:
    (work / "candidate.rs").write_text(source)
    cmd = [_rustc(), "--edition=2021", "--crate-name", "candidate", "--crate-type=cdylib", "-O",
           "--emit=obj", "--cap-lints", "allow", "candidate.rs", "-o", "candidate.o"]
    proc = subprocess.run(cmd, cwd=work, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0 or not (work / "candidate.o").is_file():
        raise RuntimeError("rustc failed: " + (proc.stderr or proc.stdout)[-400:])
    return work / "candidate.o"


def rust_facts(obj_path: Path, fn: str) -> dict:
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection

    blob = obj_path.read_bytes()
    ef = ELFFile(io.BytesIO(blob))
    symtab = ef.get_section_by_name(".symtab")
    syms = list(symtab.iter_symbols()) if symtab else []
    funcs: dict[tuple[int, int], dict] = {}  # (shndx, value) -> {name, size}
    by_name: dict[str, tuple[int, int]] = {}
    for s in syms:
        if s["st_info"]["type"] == "STT_FUNC" and isinstance(s["st_shndx"], int):
            key = (s["st_shndx"], s["st_value"])
            funcs[key] = {"name": s.name, "size": s["st_size"], "bind": s["st_info"]["bind"]}
            by_name[s.name] = key
    # relocations per target section: offset -> (symbol, type, addend)
    relocs: dict[int, dict[int, tuple]] = {}
    for sec in ef.iter_sections():
        if not isinstance(sec, RelocationSection):
            continue
        tgt_idx = sec["sh_info"]
        table = relocs.setdefault(tgt_idx, {})
        for r in sec.iter_relocations():
            s = syms[r["r_info_sym"]] if r["r_info_sym"] < len(syms) else None
            table[r["r_offset"]] = (s, r["r_info_type"], r["r_addend"])

    R_PC32, R_PLT32, R_GOTPCREL, R_GOTPCRELX, R_REX_GOTPCRELX = 2, 4, 9, 41, 42
    GOT_TYPES = (R_GOTPCREL, R_GOTPCRELX, R_REX_GOTPCRELX)

    def sym_class(s):
        if s is None:
            return None, None
        name = s.name
        if s["st_info"]["type"] == "STT_SECTION":
            return "section", s["st_shndx"]
        if re.fullmatch(r"D_[0-9A-Fa-f]{6,16}", name):
            return "data", int(name[2:], 16)
        if isinstance(s["st_shndx"], int) and s["st_info"]["type"] == "STT_FUNC":
            return "localfn", (s["st_shndx"], s["st_value"])
        return "ext", name

    roots = []
    if fn in by_name:
        roots.append(by_name[fn])
    else:
        roots = [k for k, v in funcs.items() if v["bind"] == "STB_GLOBAL"]
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    ext_calls: set[str] = set()
    ext_tails: set[str] = set()
    fnrefs: set[str] = set()
    data_refs: set[int] = set()
    eff_total = _Effects()
    seen: set = set()
    work = list(roots)
    root_set = set(roots)
    panics = 0
    while work:
        key = work.pop()
        if key in seen or key not in funcs:
            continue
        seen.add(key)
        shndx, value = key
        sec = ef.get_section(shndx)
        size = funcs[key]["size"] or (sec["sh_size"] - value)
        code = sec.data()[value:value + size]
        rtab = relocs.get(shndx, {})

        def find_rel(ins):
            for off in range(ins.address, ins.address + ins.size):
                if off in rtab:
                    return off, rtab[off]
            return None, None

        def rip_target(ins, op, _find=find_rel):
            off, rel = _find(ins)
            if rel is None:
                return None
            s, rtype, addend = rel
            cls, val = sym_class(s)
            if rtype in GOT_TYPES:
                if cls == "data":
                    data_refs.add(val)
                    return ("got", "data", val)
                if cls in ("ext", "localfn"):
                    return ("got", "func", val if cls == "ext" else funcs.get(val, {}).get("name"))
                return None
            if rtype == R_PC32 and cls == "data":
                a = val + addend + (ins.address + ins.size - off)
                data_refs.add(val)
                return ("abs", a)
            return None

        def reloc_at(ins, _find=find_rel):
            off, rel = _find(ins)
            if rel is None:
                return None
            s, rtype, addend = rel
            cls, val = sym_class(s)
            if cls == "section":
                tgt = (val, addend + (ins.address + ins.size - off))
                return ("local", tgt) if tgt in funcs else None
            if cls == "localfn":
                return ("local", val)
            if cls == "ext":
                return ("sym", val)
            if cls == "data":
                return ("sym", s.name)
            return None

        eff = _Effects()
        _sweep(md.disasm(code, value), eff, rip_target=rip_target, reloc_at=reloc_at,
               track_args=key in root_set)
        for kind, v in eff.calls:
            if kind == "sym":
                ext_calls.add(v)
        for kind, v in eff.tails:
            if kind == "sym":
                ext_tails.add(v)
        fnrefs |= {f for f in eff.fnrefs if f}
        for lc in eff.local_calls:
            work.append(lc)
        eff_total.indirect_calls += eff.indirect_calls
        eff_total.gread |= eff.gread
        eff_total.gwrite |= eff.gwrite
        eff_total.grefs |= eff.grefs
        eff_total.atomics += eff.atomics
        eff_total.fences += eff.fences
        eff_total.indirect_jumps += eff.indirect_jumps
        if key in root_set:
            eff_total.arg_writes |= eff.arg_writes
    # Function pointers stored in Rust statics (e.g. `static F: unsafe extern "C" fn() = func_X;` then
    # `read_volatile(&F)()`) are referenced from data-section relocations, not from code.
    for shndx, table in relocs.items():
        sec = ef.get_section(shndx)
        if sec is None or (sec["sh_flags"] & 0x4):  # skip executable sections
            continue
        for s_, _t, _a in table.values():
            if s_ is not None and re.fullmatch(r"func_[0-9A-Fa-f]+", s_.name or ""):
                fnrefs.add(s_.name)
    # Local #[no_mangle] func_* definitions reached through calls count as present callees.
    local_defs = {funcs[k]["name"] for k in seen if k not in root_set}

    def norm(n):
        from . import crate_export
        if n in _LIBC_FOLD or n in _ALWAYS_SUPPRESS or n in crate_export.STANDARD_LIBC_FUNCS:
            return "import:" + n
        return _norm_func(n)

    calls = {norm(n) for n in ext_calls}
    tails = {norm(n) for n in ext_tails}
    panic_calls = {n for n in calls | tails if "panicking" in n or "panic" in n}
    return {
        "callees": sorted((calls | tails) - panic_calls),
        "local_defs": sorted(_norm_func(n) for n in local_defs if n.startswith("func_")),
        "fnrefs": sorted(norm(n) for n in fnrefs if "panic" not in n),
        "panic_paths": len(panic_calls),
        "indirect_calls": eff_total.indirect_calls,
        "gread": sorted(eff_total.gread),
        "gwrite": sorted(eff_total.gwrite),
        "grefs": sorted(eff_total.grefs | data_refs),
        "atomics": eff_total.atomics,
        "fences": eff_total.fences,
        "indirect_jumps": eff_total.indirect_jumps,
        "arg_writes": sorted(eff_total.arg_writes),
        "functions_analyzed": len(seen),
    }


# ---------------------------------------------------------------------------
# Comparison
# ---------------------------------------------------------------------------
_CONF_ORDER = {"high": 3, "medium": 2, "low": 1, "suppressed": 0}


def _bytes(pairs) -> set[int]:
    out = set()
    for a, w in pairs:
        out.update(range(a, a + max(1, w)))
    return out


def _ranges(byteset: set[int]) -> list[str]:
    out = []
    for b in sorted(byteset):
        if out and out[-1][1] == b:
            out[-1][1] = b + 1
        else:
            out.append([b, b + 1])
    return [f"+0x{a:x}..0x{e:x}" for a, e in out[:6]]


def compare(ctx: RetailContext, fn: str, rf: dict, rs: dict, *, coverage: dict, source: str,
            verdict: str) -> list[dict]:
    findings: list[dict] = []
    reached: set[int] = set()
    for t in coverage.get("targets") or []:  # ints in most fixtures, `func_XXXXXXXX` names in some
        if isinstance(t, int):
            reached.add(t)
        elif isinstance(t, str):
            a_t = ctx.name_to_addr(_norm_func(t))
            if a_t is not None:
                reached.add(a_t)
    partial = bool(coverage.get("partial"))
    full_cov = (not partial and coverage.get("visited") is not None
                and int(coverage.get("visited") or 0) >= int(coverage.get("instructions") or 1 << 30))
    asm_src = "asm!" in source
    cap_low = verdict == "binary_verified"

    def rnorm(n: str) -> set[str]:
        """Rust symbol -> retail naming (+ thunk aliases) so `func_00984410` == `import@00984410`."""
        a = ctx.name_to_addr(n) if n.startswith("func_") else None
        if a is not None and (a in ctx.sym_by_addr or ctx.is_import_stub(a)):
            return ctx.aliases(a)
        return {n}

    rust_callees: set[str] = set()
    for n in rs["callees"]:
        rust_callees |= rnorm(n)
    rust_names = set(rust_callees)
    for n in list(rs["local_defs"]) + list(rs["fnrefs"]):
        rust_names |= rnorm(n)
    # Retail callees with alias sets
    retail_alias: dict[str, set[str]] = {}
    retail_names: set[str] = set()
    for name, (addr, _kind) in rf["callees"].items():
        al = ctx.aliases(addr)
        retail_alias[name] = al
        retail_names |= al
    retail_second: set[str] = set()
    for name, (addr, _kind) in rf["callees"].items():
        retail_second |= ctx.callee_summary(addr)["callees"]

    def add(kind, conf, detail, **kw):
        if cap_low and conf in ("high", "medium"):
            conf = "low"
            kw["note"] = (kw.get("note", "") + " binary_verified (byte-identical) source").strip()
        if asm_src and conf == "high":
            conf = "medium"
            kw["note"] = (kw.get("note", "") + " source uses asm!").strip()
        findings.append(dict(kind=kind, confidence=conf, detail=detail, **kw))

    # ---- missing callees ----------------------------------------------------
    for name, (addr, ckind) in sorted(rf["callees"].items()):
        al = retail_alias[name]
        if al & rust_names:
            continue
        base = name[7:] if name.startswith("import:") else None
        if base in _ALWAYS_SUPPRESS:
            continue
        declared = bool(re.search(r"\b" + re.escape(name) + r"\b", source))
        if base in _LIBC_FOLD:
            add("missing_callee", "suppressed", f"retail calls {base}; rustc commonly folds mem* into inline moves",
                callee=name, reason="libc_fold")
            continue
        if name.startswith("import"):
            in_replay_i = addr in reached
            add("missing_callee", "low" if in_replay_i else "medium",
                f"retail {ckind}s import {name}{' (reached in replay)' if in_replay_i else ' on a path the fixture never reached'}; "
                f"Rust never calls it", callee=name, reason="import", calibration=in_replay_i or None)
            continue
        summ = ctx.callee_summary(addr)
        in_replay = addr in reached or any(ctx.name_to_addr(a) in reached for a in al)
        if summ["trivial"] and summ["indirect"] and not (rs["indirect_calls"] or rs.get("indirect_jumps")):
            add("missing_callee", "medium", f"retail {ckind}s tiny virtual-dispatch thunk {name} ({summ['size']}B); "
                f"Rust has no indirect call at all, so the dispatch was not inlined either",
                callee=name, reason="dispatch_thunk_dropped")
        elif summ["trivial"]:
            add("missing_callee", "low", f"retail {ckind}s trivial leaf {name} ({summ['size']}B); likely inlined by hand",
                callee=name, reason="trivial_inlined")
        elif in_replay:
            add("missing_callee", "low",
                f"retail {ckind}s {name}, the replay fixture reached it and passed; likely a tool false positive",
                callee=name, reason="reached_in_replay", calibration=True)
        else:
            conf = "high" if partial or not reached else "medium"
            why = ("declared in source but rustc folded the call away (dead path in Rust)" if declared
                   else "never referenced by the Rust build")
            add("missing_callee", conf,
                f"retail {ckind}s {name} ({summ['size']}B) on a path the fixture never reached; {why}",
                callee=name, reason="unreached_untested", declared=declared)

    # ---- extra callees ---------------------------------------------------------
    for raw_name in sorted(rs["callees"]):
        al = rnorm(raw_name)
        if al & retail_names:
            continue
        name = sorted(al, key=lambda x: (not x.startswith("import"), x))[0]
        if name.startswith("import"):
            continue  # imports Rust adds (mem*, libc) are codegen/ABI choices, not behavioural callees
        if not name.startswith("func_"):
            add("extra_callee", "low", f"Rust calls external symbol {name} that retail never calls", callee=name)
            continue
        if name in retail_second:
            add("extra_callee", "low", f"Rust calls {name}, which retail reaches one level deeper (inlined callee?)",
                callee=name, reason="second_level")
        elif rf["indirect_calls"]:
            add("extra_callee", "low", f"Rust calls {name} directly; retail only has indirect calls there "
                f"(devirtualized?)", callee=name, reason="devirtualized")
        else:
            add("extra_callee", "medium", f"Rust calls {name}, which retail never calls (directly, via thunk, or one level deep)",
                callee=name)

    # ---- indirect calls ------------------------------------------------------
    if rf["indirect_calls"] and not rs["indirect_calls"] and not rs.get("indirect_jumps"):
        extra_direct = rust_callees - retail_names
        conf = "low" if extra_direct else "medium"
        add("missing_indirect_call", conf,
            f"retail makes {rf['indirect_calls']} indirect call(s); the Rust build makes none", count=rf["indirect_calls"])

    # ---- atomics ---------------------------------------------------------------
    if rf["atomics"] and not rs["atomics"]:
        add("missing_atomic", "high", f"retail executes {rf['atomics']} lock/xchg atomic op(s); Rust build has none",
            count=rf["atomics"])
    elif rs["atomics"] and not rf["atomics"]:
        add("extra_atomic", "medium", f"Rust build executes {rs['atomics']} lock/xchg op(s); retail has none",
            count=rs["atomics"])

    if rf.get("fences") and not rs.get("fences") and not rs["atomics"]:
        add("missing_fence", "medium", f"retail executes {rf['fences']} memory fence(s) (mfence); Rust build has none",
            count=rf["fences"])

    # ---- globals (writable segments only) -------------------------------------
    rust_wbytes = _bytes(rs["gwrite"])
    rust_refs = set(rs["grefs"]) | {a for a, _ in rs["gread"]} | {a for a, _ in rs["gwrite"]}
    retail_refs = set(rf["grefs"]) | {a for a, _ in rf["gread"]} | {a for a, _ in rf["gwrite"]}
    retail_wbytes = _bytes(rf["gwrite"])

    def near(addr, refs):
        return any(abs(addr - r) <= _NEAR for r in refs)

    seen_w = set()
    for a, w in rf["gwrite"]:
        if a in seen_w:
            continue
        seen_w.add(a)
        if set(range(a, a + max(1, w))) & rust_wbytes:
            continue
        if near(a, rust_refs):
            add("missing_global_write", "low", f"retail writes {w}B at 0x{a:08X}; Rust references the area but no "
                f"write was tracked there", address=f"0x{a:08X}", width=w)
        elif full_cov:
            add("missing_global_write", "low", f"retail writes {w}B at 0x{a:08X}; Rust never references it, but the "
                f"fixture has full coverage and compares memory (likely written through an untracked pointer)",
                address=f"0x{a:08X}", width=w)
        else:
            add("missing_global_write", "high", f"retail writes {w}B at 0x{a:08X}; Rust never references it",
                address=f"0x{a:08X}", width=w)
    seen_r = set()
    for a, w in rf["gread"]:
        if a in seen_r or a in seen_w or near(a, rust_refs):
            continue
        seen_r.add(a)
        add("missing_global_read", "medium", f"retail reads {w}B global at 0x{a:08X}; Rust never references it",
            address=f"0x{a:08X}", width=w)
    for a, w in rs["gwrite"]:
        if not ctx.writable(a):
            add("extra_global_write", "high", f"Rust writes {w}B at 0x{a:08X}, which is not in a writable retail segment",
                address=f"0x{a:08X}", width=w)
            continue
        if set(range(a, a + max(1, w))) & retail_wbytes:
            continue
        if near(a, retail_refs):
            add("extra_global_write", "low", f"Rust writes {w}B at 0x{a:08X}; retail touches the area but never writes it",
                address=f"0x{a:08X}", width=w)
        else:
            add("extra_global_write", "medium", f"Rust writes {w}B at 0x{a:08X}; retail never references it",
                address=f"0x{a:08X}", width=w)

    # ---- stores through argument registers --------------------------------------
    for i in range(6):
        rb = _bytes((o, w) for a, o, w in rf["arg_writes"] if a == i)
        sb = _bytes((o, w) for a, o, w in rs["arg_writes"] if a == i)
        miss = rb - sb
        if miss:
            if not sb and not rs["callees"] and not rs["indirect_calls"] and rs.get("functions_analyzed", 1) == 1:
                conf = "medium"
            else:
                conf = "low"
            add("missing_arg_store", conf, f"retail stores {len(miss)}B through arg{i} that Rust never stores "
                f"({', '.join(_ranges(miss))})", arg=i, bytes=len(miss))
        extra = sb - rb
        if extra and rb:
            add("extra_arg_store", "low", f"Rust stores {len(extra)}B through arg{i} that retail never stores "
                f"({', '.join(_ranges(extra))})", arg=i, bytes=len(extra))
    return findings


# ---------------------------------------------------------------------------
# Driver
# ---------------------------------------------------------------------------
_CTX: RetailContext | None = None


def _cache_dir(root: Path) -> Path:
    d = Path(root) / "cache" / "footprint"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _verified_rows(root: Path) -> list[tuple[str, str, str, str, str]]:
    """(name, run, revision, verdict, source) of the latest verified build per function."""
    with closing(sqlite3.connect((Path(root) / "project.sqlite").resolve().as_uri() + "?mode=ro", uri=True)) as db:
        return db.execute(
            "SELECT name, run, revision, verdict, source FROM builds WHERE verdict IN ('replay_passed','binary_verified') "
            "GROUP BY name HAVING finished = MAX(finished)").fetchall()


def _fixture(root: Path, fn: str) -> dict:
    try:
        return json.loads((Path(root) / "fixtures" / f"{fn}.json").read_text())
    except (OSError, ValueError):
        return {}


def _worker_init():
    try:
        os.nice(10)
    except OSError:
        pass


def _analyze_one(args) -> dict:
    fn, run, revision, verdict, source = args
    ctx = _CTX
    assert ctx is not None
    started = time.perf_counter()
    src_sha = hashlib.sha256(source.encode()).hexdigest()
    key = f"v{TOOL_VERSION}:{src_sha}:{revision}:{ctx.elf_sha1}"
    cpath = _cache_dir(ctx.root) / f"{fn}.json"
    try:
        old = json.loads(cpath.read_text())
        if old.get("key") == key and old.get("status") == "ok":
            old["cached"] = True
            return old
    except (OSError, ValueError):
        pass
    spec = _fixture(ctx.root, fn)
    cov = spec.get("coverage") or {}
    rec = {"function": fn, "run": run, "revision": revision, "verdict": verdict, "key": key,
           "partial": bool(cov.get("partial")), "mocks": len(((spec.get("contract") or {}).get("mock_callees") or {})),
           "status": "ok", "findings": []}
    try:
        rf = retail_facts(ctx, fn)
        if rf is None:
            raise RuntimeError("no retail symbol")
        with tempfile.TemporaryDirectory(prefix="fp_") as tmp:
            obj = compile_obj(source, Path(tmp))
            rs = rust_facts(obj, fn)
        rec["findings"] = compare(ctx, fn, rf, rs, coverage=cov, source=source, verdict=verdict)
        rec["facts"] = {
            "retail": {"callees": sorted(rf["callees"]), "indirect_calls": rf["indirect_calls"],
                       "gwrite": len(rf["gwrite"]), "gread": len(rf["gread"]), "atomics": rf["atomics"],
                       "arg_writes": len(rf["arg_writes"]), "size": rf["size"]},
            "rust": {"callees": rs["callees"], "indirect_calls": rs["indirect_calls"], "gwrite": len(rs["gwrite"]),
                     "gread": len(rs["gread"]), "atomics": rs["atomics"], "arg_writes": len(rs["arg_writes"]),
                     "panic_paths": rs["panic_paths"], "functions_analyzed": rs["functions_analyzed"]},
        }
    except subprocess.TimeoutExpired:
        rec["status"] = "timeout"
    except Exception as exc:
        rec["status"] = "error"
        rec["error"] = f"{type(exc).__name__}: {exc}"[-400:]
    rec["elapsed_ms"] = round(1000 * (time.perf_counter() - started), 1)
    try:
        with tempfile.NamedTemporaryFile("w", dir=cpath.parent, delete=False, suffix=".tmp") as tf:
            json.dump(rec, tf)
        os.replace(tf.name, cpath)
    except OSError:
        pass
    return rec


def run_footprint_audit(project, *, functions: list[str] | None = None, sample: int | None = None,
                        partial_only: bool = False, workers: int = 8, seed: int = 1234,
                        enqueue: bool = False, out_path: Path | None = None, progress=None) -> dict:
    """Audit verified functions (partial-coverage first). Resumable via the per-function cache."""
    global _CTX
    from multiprocessing import get_context

    root = Path(project.root)
    started = time.time()
    _CTX = RetailContext(root, project.image)
    rows = _verified_rows(root)
    by_name = {r[0]: r for r in rows}
    partial_of = {}
    for r in rows:
        cov = (_fixture(root, r[0]).get("coverage") or {})
        partial_of[r[0]] = bool(cov.get("partial"))
    if functions:
        todo = [by_name[f] for f in functions if f in by_name]
    else:
        todo = list(rows)
        if partial_only or sample:
            pool_rows = [r for r in todo if partial_of.get(r[0])] if partial_only else todo
            if sample:
                rnd = random.Random(seed)
                pool_rows = sorted(pool_rows, key=lambda r: r[0])
                rnd.shuffle(pool_rows)
                pool_rows = pool_rows[:sample]
            todo = pool_rows
        todo.sort(key=lambda r: (not partial_of.get(r[0]), r[0]))
    results: list[dict] = []
    ctx = get_context("fork")
    with ctx.Pool(max(1, workers), initializer=_worker_init) as pool:
        for i, rec in enumerate(pool.imap_unordered(_analyze_one, todo, chunksize=4), 1):
            results.append(rec)
            if progress and (i % 250 == 0 or i == len(todo)):
                progress(i, len(todo))
    report = summarize(results, elapsed=time.time() - started)
    report["scope"] = {"requested": len(todo), "partial_only": partial_only, "sample": sample,
                       "functions": bool(functions), "verified_total": len(rows)}
    out = out_path or (root / "footprint_audit.json")
    if enqueue:
        report["enqueued"] = _enqueue_high(project, report)
    with tempfile.NamedTemporaryFile("w", dir=out.parent, delete=False, suffix=".tmp") as tf:
        json.dump(report, tf, indent=1)
    os.replace(tf.name, out)
    return report


def summarize(results: list[dict], *, elapsed: float) -> dict:
    status: dict[str, int] = {}
    kinds: dict[str, dict[str, int]] = {}
    conf_tot: dict[str, int] = {}
    fn_with: dict[str, int] = {}
    calib_total = 0
    missing_callee_pairs = 0
    times = []
    flagged = []
    for r in results:
        status[r["status"]] = status.get(r["status"], 0) + 1
        if not r.get("cached") and r.get("elapsed_ms") is not None:
            times.append(r["elapsed_ms"])
        best = "suppressed"
        for f in r.get("findings") or []:
            k = kinds.setdefault(f["kind"], {})
            k[f["confidence"]] = k.get(f["confidence"], 0) + 1
            conf_tot[f["confidence"]] = conf_tot.get(f["confidence"], 0) + 1
            if f["kind"] == "missing_callee" and f["confidence"] != "suppressed":
                missing_callee_pairs += 1
                if f.get("calibration"):
                    calib_total += 1
            if _CONF_ORDER[f["confidence"]] > _CONF_ORDER[best]:
                best = f["confidence"]
        fn_with[best] = fn_with.get(best, 0) + 1
        if best in ("high", "medium"):
            flagged.append({"function": r["function"], "run": r.get("run"), "partial": r.get("partial"),
                            "max_confidence": best,
                            "findings": [f for f in r["findings"] if f["confidence"] in ("high", "medium")]})
    flagged.sort(key=lambda x: (-_CONF_ORDER[x["max_confidence"]], -len(x["findings"]), x["function"]))
    times.sort()
    return {
        "tool": "footprint_diff",
        "version": TOOL_VERSION,
        "updated": round(time.time(), 2),
        "elapsed_s": round(elapsed, 1),
        "functions": len(results),
        "status": status,
        "per_function_ms": ({"p50": times[len(times) // 2], "p90": times[int(len(times) * .9)],
                             "mean": round(sum(times) / len(times), 1), "fresh": len(times)} if times else {}),
        "functions_by_max_confidence": fn_with,
        "findings_by_kind": kinds,
        "findings_by_confidence": conf_tot,
        "calibration": {
            "missing_callee_findings": missing_callee_pairs,
            "missing_callee_reached_in_replay": calib_total,
            "note": "callees the replay fixture reached (and whose call events matched) yet the tool calls missing; "
                    "an upper bound on the tool's missing-callee false-positive rate. Reported at low confidence.",
        },
        "flagged": flagged,
        "errors": [{"function": r["function"], "status": r["status"], "error": r.get("error", "")}
                   for r in results if r["status"] != "ok"][:200],
    }


def _enqueue_high(project, report: dict) -> int:
    """Opt-in (`--enqueue`): queue functions with HIGH-confidence findings into `readability_queue`
    (priority 200), never lowering an existing pending entry of higher priority."""
    from .team import WorkBoard
    n = 0
    with closing(WorkBoard(project.root).connect()) as bdb, bdb:
        bdb.execute(
            """CREATE TABLE IF NOT EXISTS readability_queue(
                function TEXT PRIMARY KEY,
                score INTEGER,
                priority INTEGER,
                reason TEXT,
                status TEXT DEFAULT 'pending'
            )"""
        )
        for item in report.get("flagged") or []:
            highs = [f for f in item["findings"] if f["confidence"] == "high"]
            if not highs:
                continue
            fn = item["function"]
            existing = bdb.execute("SELECT priority, status FROM readability_queue WHERE function=?", (fn,)).fetchone()
            if existing and existing[1] == "pending" and (existing[0] or 0) >= 200:
                continue
            reason = "Footprint diff vs retail: " + " | ".join(f["detail"] for f in highs[:3])
            bdb.execute(
                "INSERT OR REPLACE INTO readability_queue(function, score, priority, reason, status) "
                "VALUES(?, 10, 200, ?, 'pending')", (fn, reason[:600]))
            n += 1
    return n


# ---------------------------------------------------------------------------
# CLI (`decomp-rust footprint-audit`)
# ---------------------------------------------------------------------------
def register_cli(subs) -> None:
    cmd = subs.add_parser("footprint-audit", help="Diff retail vs compiled-Rust call sets, global/arg-store "
                          "effects and atomics for verified functions (read-only, resumable)")
    cmd.add_argument("functions", nargs="*")
    cmd.add_argument("--sample", type=int, default=None, help="Random sample size (default: all)")
    cmd.add_argument("--partial-only", action="store_true", help="Only coverage.partial verified functions")
    cmd.add_argument("--workers", type=int, default=8)
    cmd.add_argument("--seed", type=int, default=1234)
    cmd.add_argument("--out", type=Path, default=None)
    cmd.add_argument("--enqueue", action="store_true",
                     help="Queue functions with high-confidence findings into readability_queue (off by default)")


def cli_run(project, a) -> dict:
    import sys
    rep = run_footprint_audit(
        project, functions=a.functions or None, sample=a.sample, partial_only=a.partial_only,
        workers=a.workers, seed=a.seed, enqueue=a.enqueue, out_path=a.out,
        progress=lambda i, n: print(f"footprint-audit: {i}/{n}", file=sys.stderr, flush=True))
    out = {k: v for k, v in rep.items() if k not in ("flagged", "errors")}
    out["flagged_functions"] = len(rep.get("flagged") or [])
    out["top_flagged"] = rep.get("flagged", [])[:10]
    out["errors"] = rep.get("errors", [])[:10]
    out["output"] = str(a.out or (Path(project.root) / "footprint_audit.json"))
    return out
