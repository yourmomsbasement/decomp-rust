"""Static CFG reachability/trap pruning, jump-table recovery, and bottom-up call-graph analysis.

Standalone module powering generation-14 synthesis across any x86-64 binary:
  1. Post-dominator noreturn / trap / crashing-null-deref block pruning (`dead_pcs`, `dead_edges`)
  2. Static `.rodata`/`.rdata` jump-table target recovery (PIC 32-bit offsets & 64-bit absolute)
  3. Bottom-up call-graph signature & noreturn propagation (`CallGraphAnalyzer`)
"""
from __future__ import annotations

from dataclasses import dataclass
import struct
import threading

if __package__:
    from . import general_synth as gs, universal_binary as ubin
else:
    import general_synth as gs, universal_binary as ubin

GP_MAP = gs.GP_MAP

NORETURN_IMPORTS = frozenset({
    "__stack_chk_fail", "___stack_chk_fail",
    "abort", "_abort", "exit", "_exit", "_Exit", "quick_exit",
    "__assert_fail", "__assert_rtn", "_wassert",
    "__cxa_throw", "__cxa_rethrow", "__cxa_pure_virtual", "__cxa_bad_cast", "__cxa_bad_typeid",
    "_Unwind_Resume", "_Unwind_RaiseException",
    "longjmp", "_longjmp", "siglongjmp",
    "TerminateProcess", "ExitProcess", "RaiseException", "_CxxThrowException",
    "__fastfail", "_invoke_watson",
    "sceKernelExitProcess", "sceKernelStopUnloadModule",
})

_TRAP_MNEMONICS = frozenset({"ud2", "ud1", "ud0", "int3", "hlt", "icebp"})

_COND_JUMPS = frozenset({
    "je", "jz", "jne", "jnz", "jl", "jnge", "jle", "jng",
    "jg", "jnle", "jge", "jnl", "jb", "jnae", "jc", "jbe", "jna",
    "ja", "jnbe", "jae", "jnb", "jnc", "js", "jns", "jp", "jpe", "jnp", "jpo",
    "jrcxz", "jecxz",
})


@dataclass(frozen=True)
class CalleeSummary:
    address: int
    gp_live_in: int      # bitmask of ABI GP arg indices read before written
    xmm_live_in: int     # bitmask of ABI XMM arg indices read before written
    returns_int: bool
    returns_int128: bool
    returns_fp: bool
    noreturn: bool
    out_param_mask: int  # bitmask of GP arg indices written through memory `[arg + off]`


class CallGraphAnalyzer:
    """Memoized bottom-up call-graph signature, noreturn, and out-param analyzer."""

    _instances: dict[str, "CallGraphAnalyzer"] = {}
    _lock = threading.Lock()

    def __init__(self, img: ubin.UniversalImage):
        self.img = img
        self.cache: dict[int, CalleeSummary] = {}
        self._in_progress: set[int] = set()

    @classmethod
    def for_image(cls, img: ubin.UniversalImage) -> "CallGraphAnalyzer":
        with cls._lock:
            inst = cls._instances.get(img.sha1)
            if inst is None:
                inst = cls(img)
                cls._instances[img.sha1] = inst
            return inst

    def is_noreturn_target(self, addr: int, *, depth: int = 0) -> bool:
        imp = self.img.import_name(addr)
        if imp and (imp in NORETURN_IMPORTS or any(k in imp for k in ("stack_chk_fail", "cxa_throw", "assert_fail", "abort"))):
            return True
        if depth >= 2:
            return False
        s = self.summarize(addr, depth=depth + 1)
        return bool(s and s.noreturn)

    def summarize(self, addr: int, *, depth: int = 0) -> CalleeSummary | None:
        if addr in self.cache:
            return self.cache[addr]
        if addr in self._in_progress or depth > 3:
            return None
        imp = self.img.import_name(addr)
        if imp:
            nr = imp in NORETURN_IMPORTS or any(k in imp for k in ("stack_chk_fail", "cxa_throw", "assert_fail", "abort"))
            res = CalleeSummary(addr, 0x3F, 0, not nr, False, False, nr, 0)
            self.cache[addr] = res
            return res

        self._in_progress.add(addr)
        try:
            try:
                faddr, _nm, fcode, ops = self.img.inspect(addr, None, limit=8192)
                fsz = len(fcode)
            except ValueError:
                return None
            if not ops:
                return None

            abi = self.img.abi
            arg_idx_by_canon = {nm: i for i, nm in enumerate(abi.gp_arg_names)}
            gp_read = 0
            gp_written = 0
            xmm_read = 0
            xmm_written = 0
            out_mask = 0
            has_ret = False
            has_tail = False
            ret_rax = False
            ret_rdx = False
            ret_xmm0 = False
            last_non_nop = None

            lo, hi = faddr, faddr + fsz
            for op in ops:
                m = op.mnemonic
                if m in ("nop", "endbr64"):
                    continue
                last_non_nop = op
                if m == "ret":
                    has_ret = True
                    continue
                if m == "jmp" and op.operands and op.operands[0].type == 2:
                    tgt = op.operands[0].imm
                    if not (lo <= tgt < hi):
                        has_tail = True
                        if self.is_noreturn_target(tgt, depth=depth + 1):
                            has_tail = False
                        continue
                # Track GP/XMM live-ins (reads before writes) and pointer writes `[arg + disp]`
                try:
                    regs_r, regs_w = op.regs_access()
                except Exception:
                    regs_r, regs_w = (), ()
                for r in regs_r:
                    rn = op.reg_name(r)
                    if rn in GP_MAP:
                        c = GP_MAP[rn][0]
                        if c in arg_idx_by_canon:
                            bit = 1 << arg_idx_by_canon[c]
                            if not (gp_written & bit):
                                gp_read |= bit
                    elif rn.startswith("xmm") and rn[3:].isdigit():
                        xi = int(rn[3:])
                        if xi < abi.xmm_arg_count:
                            bit = 1 << xi
                            if not (xmm_written & bit):
                                xmm_read |= bit
                # Out-param detection: store to `[arg_reg + disp]` before arg_reg is clobbered
                if op.operands and op.operands[0].type == 3 and m not in ("cmp", "test", "lea", "ucomiss", "ucomisd"):
                    base_r = op.operands[0].mem.base
                    if base_r:
                        bn = op.reg_name(base_r)
                        if bn in GP_MAP:
                            c = GP_MAP[bn][0]
                            if c in arg_idx_by_canon:
                                bit = 1 << arg_idx_by_canon[c]
                                if not (gp_written & bit):
                                    out_mask |= bit
                for r in regs_w:
                    rn = op.reg_name(r)
                    if rn in GP_MAP:
                        c = GP_MAP[rn][0]
                        if c == "rax":
                            ret_rax = True
                        elif c == "rdx":
                            ret_rdx = True
                        if c in arg_idx_by_canon:
                            gp_written |= 1 << arg_idx_by_canon[c]
                    elif rn == "xmm0":
                        ret_xmm0 = True
                        xmm_written |= 1
                    elif rn.startswith("xmm") and rn[3:].isdigit():
                        xi = int(rn[3:])
                        if xi < abi.xmm_arg_count:
                            xmm_written |= 1 << xi

            # Function is noreturn if it has no `ret`, no non-noreturn tail jump, and ends in trap or noreturn call!
            is_nr = False
            if not has_ret and not has_tail and last_non_nop is not None:
                lm = last_non_nop.mnemonic
                if lm in _TRAP_MNEMONICS:
                    is_nr = True
                elif lm in ("call", "jmp") and last_non_nop.operands and last_non_nop.operands[0].type == 2:
                    if self.is_noreturn_target(last_non_nop.operands[0].imm, depth=depth + 1):
                        is_nr = True

            res = CalleeSummary(
                address=addr,
                gp_live_in=gp_read,
                xmm_live_in=xmm_read,
                returns_int=ret_rax,
                returns_int128=ret_rax and ret_rdx,
                returns_fp=ret_xmm0,
                noreturn=is_nr,
                out_param_mask=out_mask,
            )
            self.cache[addr] = res
            return res
        finally:
            self._in_progress.discard(addr)


def recover_jump_tables(img: ubin.UniversalImage, root_ops: list) -> dict[int, list[int]]:
    """Recover static jump-table targets for indirect `jmp reg` / `jmp [base + idx*8]` switches."""
    if not root_ops:
        return {}
    lo = root_ops[0].address
    hi = root_ops[-1].address + root_ops[-1].size
    valid_pcs = {o.address for o in root_ops}
    tables: dict[int, list[int]] = {}

    for i, op in enumerate(root_ops):
        if op.mnemonic != "jmp" or not op.operands or op.operands[0].type == 2:
            continue
        # Look backward up to 14 instructions for `cmp r, N` (upper bound) + RIP-relative `lea tbl, [rip+disp]`
        max_cases = None
        tbl_addr = None
        is_pic32 = False
        for j in range(max(0, i - 14), i):
            p = root_ops[j]
            if p.mnemonic == "cmp" and len(p.operands) == 2 and p.operands[1].type == 2:
                imm = p.operands[1].imm
                if 1 <= imm <= 256:
                    max_cases = imm + 1
            elif p.mnemonic == "lea" and len(p.operands) == 2 and p.operands[1].type == 3:
                if p.operands[1].mem.base and p.reg_name(p.operands[1].mem.base) == "rip":
                    tbl_addr = (p.address + p.size + p.operands[1].mem.disp) & ((1 << 64) - 1)
            elif p.mnemonic in ("movsxd", "movsx") and len(p.operands) == 2 and p.operands[1].type == 3 and p.operands[1].size == 4:
                is_pic32 = True

        if tbl_addr is None or max_cases is None:
            continue
        targets = set()
        if is_pic32:
            raw = img.read_vaddr(tbl_addr, 4 * max_cases)
            if raw and len(raw) == 4 * max_cases:
                for k in range(max_cases):
                    rel, = struct.unpack_from("<i", raw, 4 * k)
                    tgt = (tbl_addr + rel) & ((1 << 64) - 1)
                    if lo <= tgt < hi and tgt in valid_pcs:
                        targets.add(tgt)
        else:
            raw = img.read_vaddr(tbl_addr, 8 * max_cases)
            if raw and len(raw) == 8 * max_cases:
                for k in range(max_cases):
                    tgt, = struct.unpack_from("<Q", raw, 8 * k)
                    if lo <= tgt < hi and tgt in valid_pcs:
                        targets.add(tgt)
        if len(targets) >= 2:
            tables[op.address] = sorted(targets)
    return tables


def prune_dead_cfg(
    img: ubin.UniversalImage,
    root_ops: list,
    edges: set[tuple[int, int]],
    existing_dead_pcs: set[int] | None = None,
    existing_dead_edges: set[tuple[int, int]] | None = None,
) -> tuple[set[int], set[tuple[int, int]]]:
    """Prune noreturn/trap/abort/assert blocks and provably-crashing null-deref edges via CFG post-dominance."""
    dead_pcs = set(existing_dead_pcs or ())
    dead_edges = set(existing_dead_edges or ())
    if not root_ops:
        return dead_pcs, dead_edges

    lo = root_ops[0].address
    hi = root_ops[-1].address + root_ops[-1].size
    idx_by_pc = {o.address: i for i, o in enumerate(root_ops)}
    cg = CallGraphAnalyzer.for_image(img)

    # 1. Build basic block boundaries
    leaders = {root_ops[0].address}
    for i, op in enumerate(root_ops):
        m = op.mnemonic
        if m in _COND_JUMPS or m == "jmp":
            if op.operands and op.operands[0].type == 2:
                tgt = op.operands[0].imm
                if tgt in idx_by_pc:
                    leaders.add(tgt)
            if i + 1 < len(root_ops):
                leaders.add(root_ops[i + 1].address)
        elif m in ("ret", *_TRAP_MNEMONICS):
            if i + 1 < len(root_ops):
                leaders.add(root_ops[i + 1].address)
    for src, dst in edges:
        if dst in idx_by_pc:
            leaders.add(dst)

    sorted_leaders = sorted(leaders)
    blocks: dict[int, list] = {}
    pc_to_block: dict[int, int] = {}
    for bi, bstart in enumerate(sorted_leaders):
        si = idx_by_pc[bstart]
        ei = idx_by_pc[sorted_leaders[bi + 1]] if bi + 1 < len(sorted_leaders) else len(root_ops)
        bops = root_ops[si:ei]
        blocks[bstart] = bops
        for o in bops:
            pc_to_block[o.address] = bstart

    # 2. Identify direct trap / noreturn blocks and CFG successors
    succs: dict[int, set[int]] = {b: set() for b in blocks}
    trap_blocks: set[int] = set()
    entry_block = root_ops[0].address

    for bstart, bops in blocks.items():
        if not bops:
            continue
        # Scan instructions inside block for traps or noreturn calls
        is_trap = False
        for o in bops:
            m = o.mnemonic
            if m in _TRAP_MNEMONICS:
                is_trap = True
                break
            if m in ("call", "jmp") and o.operands and o.operands[0].type == 2:
                tgt = o.operands[0].imm
                if not (lo <= tgt < hi) and cg.is_noreturn_target(tgt):
                    is_trap = True
                    break
        if is_trap:
            trap_blocks.add(bstart)
            continue

        last = bops[-1]
        lm = last.mnemonic
        next_i = idx_by_pc[last.address] + 1
        fallthrough = root_ops[next_i].address if next_i < len(root_ops) else None

        if lm == "ret":
            pass  # normal exit (NOT a trap!)
        elif lm == "jmp":
            if last.operands and last.operands[0].type == 2:
                tgt = last.operands[0].imm
                if tgt in blocks:
                    succs[bstart].add(tgt)
                # else: external tail-call (normal exit)
        elif lm in _COND_JUMPS:
            if last.operands and last.operands[0].type == 2:
                tgt = last.operands[0].imm
                if tgt in blocks:
                    succs[bstart].add(tgt)
            if fallthrough in blocks:
                succs[bstart].add(fallthrough)
        else:
            if fallthrough in blocks:
                succs[bstart].add(fallthrough)

    # 3. Fixed-point backward post-dominator propagation: if ALL outgoing succs are traps, block is a trap!
    changed = True
    while changed:
        changed = False
        for bstart, sset in succs.items():
            if bstart == entry_block or bstart in trap_blocks:
                continue
            if sset and all(s in trap_blocks for s in sset):
                trap_blocks.add(bstart)
                changed = True

    trap_blocks.discard(entry_block)

    for tb in trap_blocks:
        for o in blocks[tb]:
            dead_pcs.add(o.address)
    for src, dst in edges:
        if pc_to_block.get(src) in trap_blocks or pc_to_block.get(dst) in trap_blocks:
            dead_edges.add((src, dst))

    # 4. Also prune provably-crashing `xor reg, reg; ...; je L` where L immediately dereferences `[reg+disp]`
    for i, op in enumerate(root_ops):
        if op.mnemonic not in ("je", "jz") or not op.operands or op.operands[0].type != 2:
            continue
        tgt = op.operands[0].imm
        ti = idx_by_pc.get(tgt)
        if ti is None:
            continue
        zeroed = set()
        for j in range(max(0, i - 4), i):
            p = root_ops[j]
            if (
                p.mnemonic == "xor"
                and len(p.operands) == 2
                and p.operands[0].type == 1
                and p.operands[1].type == 1
                and p.reg_name(p.operands[0].reg) == p.reg_name(p.operands[1].reg)
            ):
                c = GP_MAP.get(p.reg_name(p.operands[0].reg), (None,))[0]
                if c:
                    zeroed.add(c)
        if not zeroed:
            continue
        top = root_ops[ti]
        if top.mnemonic != "lea":
            for a in top.operands:
                if a.type == 3 and a.mem.base and not a.mem.index:
                    bn = GP_MAP.get(top.reg_name(a.mem.base), (None,))[0]
                    if bn in zeroed and 0 <= a.mem.disp < 0x10000:
                        if (op.address, tgt) in edges:
                            dead_edges.add((op.address, tgt))
                        break

    return dead_pcs, dead_edges
