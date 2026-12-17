"""Fast COW-snapshot greybox fuzzer and fault-driven demand-pager for universal x86-64 synthesis.

Provides:
  1. `CowSnapshot`: Dirty-page copy-on-write Unicorn memory rollback so fuzz bursts
     only restore modified 4 KiB pages instead of re-seeding the entire arena.
  2. `DemandPager`: Multi-hop fault-driven pointer/memory/trampoline/mock-return repair
     supporting bidirectional negative-offset guard cushions (`base + NEG_GUARD`),
     extended 64-bit arena objects, post-mock heap out-param writes, and loop breaking.
  3. `GreyboxFuzzer`: Coverage-guided edge-bitmap corpus fuzzer with `cmp`-log operand
     harvesting feeding the Driller-style hybrid loop alongside `universal_concolic`.
"""
from __future__ import annotations

import random
import struct
import time

from unicorn import UC_HOOK_MEM_WRITE, UcError, x86_const as X

if __package__:
    from . import family_runtime as rt, general_synth as gs
else:
    import family_runtime as rt, general_synth as gs

ARENA_BASE = gs.ARENA_BASE
OBJ_STRIDE = gs.OBJ_STRIDE
TRAMPOLINE_BASE = gs.TRAMPOLINE_BASE
TLS_DATA_BASE = gs.TLS_DATA_BASE
TLS_DATA_SIZE = gs.TLS_DATA_SIZE
INT_BITS = gs.INT_BITS
FLOAT_BITS = gs.FLOAT_BITS

# Extended 64-bit arena above any ELF/PE/Mach-O image base (128 GiB mark)
EXT_ARENA_BASE = 0x2000000000
EXT_OBJ_STRIDE = 0x200000  # 2 MiB per object
NEG_GUARD = 0x10000        # 64 KiB negative-offset cushion inside each object
MAX_OBJECTS = 256
MAX_SLOTS = 128
MAX_ARENA_PAGES = 512

_EDGE_F32 = (
    0x00000000, 0x80000000, 0x3F800000, 0xBF800000, 0x3F000000,
    0x40000000, 0x42C80000, 0x3A83126F, 0x7F800000, 0xFF800000, 0x7FC00000,
)
_EDGE_F64 = (
    0x0000000000000000, 0x8000000000000000, 0x3FF0000000000000,
    0xBFF0000000000000, 0x3FE0000000000000, 0x4000000000000000,
    0x4059000000000000, 0x7FF0000000000000, 0x7FF8000000000000,
)


def is_arena_addr(addr: int) -> bool:
    return (
        (ARENA_BASE <= addr < ARENA_BASE + 64 * OBJ_STRIDE)
        or (EXT_ARENA_BASE <= addr < EXT_ARENA_BASE + MAX_OBJECTS * EXT_OBJ_STRIDE)
    )


def alloc_guarded_ptr(idx: int) -> int:
    """Allocate an arena object address with a 64 KiB negative-offset cushion.

    Indices 0..61 live in the classic 32-bit arena (`ARENA_BASE`) for maximum
    compatibility with compact 32-bit sign/zero-extended pointer code; indices
    62..255 spill seamlessly into the high 64-bit extended arena (`EXT_ARENA_BASE`).
    """
    if idx < 62:
        return ARENA_BASE + idx * OBJ_STRIDE + NEG_GUARD
    ext_i = idx - 62
    return EXT_ARENA_BASE + ext_i * EXT_OBJ_STRIDE + NEG_GUARD


class CowSnapshot:
    """Dirty-page Copy-on-Write snapshot helper for rapid Unicorn fuzzing."""

    def __init__(self, guest):
        self.guest = guest
        self.vm = guest.vm
        self.dirty_pages: set[int] = set()
        self.page_backups: dict[int, bytes] = {}
        self.ctx = None
        self._hook = None

    def _on_write(self, vm, access, addr, size, value, user_data):
        p0 = addr & ~4095
        p1 = (addr + max(1, size) - 1) & ~4095
        p = p0
        while p <= p1:
            self.dirty_pages.add(p)
            p += 4096

    def capture(self, pages: list[int]):
        self.page_backups = {}
        for p in pages:
            try:
                self.page_backups[p] = bytes(self.vm.mem_read(p, 4096))
            except UcError:
                pass
        self.ctx = self.vm.context_save()
        self.dirty_pages.clear()
        if self._hook is None:
            self._hook = self.vm.hook_add(UC_HOOK_MEM_WRITE, self._on_write)

    def restore(self):
        for p in self.dirty_pages:
            raw = self.page_backups.get(p)
            if raw is not None:
                try:
                    self.vm.mem_write(p, raw)
                except UcError:
                    pass
        self.dirty_pages.clear()
        if self.ctx is not None:
            self.vm.context_restore(self.ctx)

    def close(self):
        if self._hook is not None:
            try:
                self.vm.hook_del(self._hook)
            except UcError:
                pass
            self._hook = None
        self.page_backups.clear()
        self.dirty_pages.clear()


class DemandPager:
    """Fault-driven demand pager that repairs NULL/unmapped/indirect-call/loop faults."""

    def __init__(self, ref, op_by_pc: dict, slots: list, slot_by_addr: dict, spare_idx: int):
        self.ref = ref
        self.op_by_pc = op_by_pc
        self.slots = slots
        self.slot_by_addr = slot_by_addr
        self.spare_idx = spare_idx

    def _writable(self, addr: int, width: int) -> bool:
        page = addr & ~4095
        if self.ref.uses_tls and TLS_DATA_BASE <= addr <= TLS_DATA_BASE + TLS_DATA_SIZE - width:
            return True
        if page in self.ref.arena_pages:
            return True
        ginfo = self.ref.global_pages.get(page)
        return bool(ginfo and ginfo[1])

    def _alloc_fresh(self) -> int | None:
        if self.spare_idx >= MAX_OBJECTS - 2:
            return None
        self.spare_idx += 1
        ptr = alloc_guarded_ptr(self.spare_idx)
        try:
            self.ref.ensure_arena_page(ptr & ~4095)
            # Also map one page below ptr so negative header reads (`[ptr - 0x10]`) succeed cleanly
            self.ref.ensure_arena_page((ptr - 4096) & ~4095)
        except (ValueError, UcError):
            return None
        return ptr

    def play_and_repair(self, case: dict, *, max_hops: int = 10):
        """Play `case`, iteratively repairing unmapped pages, NULL derefs, indirect calls, and loops."""
        ref = self.ref
        for _hop in range(max_hops):
            try:
                out, _ = ref.play(case, poison=31, observe=True)
                return out, list(ref.trace_log)
            except ValueError as exc:
                msg = str(exc)
                # 1. Break infinite loops after repeated identical mocked/indirect calls (`while (p->head) pop(p)`)
                if "Step budget" in msg and len(ref.recorded_calls) >= 4:
                    _, last_sl, last_gps = ref.recorded_calls[-1]
                    _, prev_sl, prev_gps = ref.recorded_calls[-2]
                    if last_sl == prev_sl and last_gps == prev_gps:
                        patched_loop = False
                        for laddr, lval in reversed(ref.recent_loads8):
                            if lval == 0:
                                continue
                            for ai, bp in enumerate(last_gps):
                                if bp >= 0x10000 and 0 <= laddr - bp < 0x400:
                                    mow = case.setdefault("mock_out_writes", {})
                                    entries = mow.setdefault(str(last_sl), [])
                                    entry = [ai, laddr - bp, 8, 0]
                                    if entry not in entries:
                                        entries.append(entry)
                                        patched_loop = True
                                        break
                            if patched_loop:
                                break
                        if patched_loop:
                            continue
                return None, None
            except UcError:
                fault = ref.last_fault
                if not fault:
                    return None, None
                _acc, faddr, _fsz, fpc = fault

                # 2. Demand-map binary global/rodata pages
                if faddr >= 0x10000 and ref.elf.find_segment(faddr, 1) is not None:
                    page = faddr & ~4095
                    if page not in ref.global_pages:
                        try:
                            ref.ensure_global_page(page)
                            continue
                        except (ValueError, UcError):
                            return None, None

                # 3. Demand-map arena pages (including negative-offset guard pages!)
                if is_arena_addr(faddr):
                    page = faddr & ~4095
                    if page not in ref.arena_pages:
                        try:
                            ref.ensure_arena_page(page)
                            continue
                        except (ValueError, UcError):
                            return None, None

                # 4. Newly-discovered indirect call jumping to 0
                fop = self.op_by_pc.get(fpc)
                is_call_fetch = (faddr == 0 and (fpc == 0 or (fop is not None and fop.mnemonic == "call")))
                if is_call_fetch and len(self.slots) < MAX_SLOTS:
                    patched_call = False
                    for laddr, lval in reversed(ref.recent_loads8):
                        if lval == 0 and self._writable(laddr, 8):
                            k = self.slot_by_addr.get(laddr)
                            if k is None:
                                k = len(self.slots)
                                widths = (64, 64, 64, 64, 64, 64)
                                ref.install_slot(k, widths)
                                self.slots.append(dict(kind="indirect", addr=laddr, widths=widths))
                                self.slot_by_addr[laddr] = k
                            taddr = TRAMPOLINE_BASE + (2 * k) * 0x1000
                            case["writes"] = [w for w in case["writes"] if w[0] != laddr]
                            case["writes"].append([laddr, 8, taddr])
                            patched_call = True
                            break
                    if patched_call:
                        continue

                # 5. NULL, near-NULL, OR bogus non-arena pointer dereference (e.g. Z3 solved `ptr != 0` with `1`!)
                is_near_null = (0 <= faddr < 0x10000) or (faddr >= 0xFFFFFFFFFFFF0000)
                is_bogus_ptr = (not is_arena_addr(faddr)) and (ref.elf.find_segment(faddr, 1) is None) and not (rt.STACK_BASE <= faddr < rt.STACK_BASE + 65536)
                if is_near_null or is_bogus_ptr:
                    new_ptr = self._alloc_fresh()
                    if new_ptr is None:
                        return None, None

                    # 5a. Check if a recent mocked/indirect call returned 0 or bogus ptr that got dereferenced!
                    if ref.recorded_calls:
                        last_t, last_sl, last_gps = ref.recorded_calls[-1]
                        sk = str(last_sl)
                        cur_ret = case["tramp_rets"].get(sk, 0)
                        cur_v = cur_ret[-1] if isinstance(cur_ret, list) and cur_ret else (cur_ret if isinstance(cur_ret, int) else -1)
                        delta_ret = (faddr - cur_v) & ((1 << 64) - 1)
                        near_ret = (delta_ret < 0x10000) or (delta_ret >= 0xFFFFFFFFFFFF0000)
                        if cur_v >= 0 and (cur_v == 0 or near_ret) and len(ref.trace_log) - last_t <= 14:
                            case["tramp_rets"][sk] = new_ptr
                            continue

                    # 5b. Check recent 8-byte memory loads (matching 0 OR bogus value close to faddr!)
                    patched = False
                    load_counts = {}
                    for la, lv in ref.recent_loads8:
                        load_counts[la] = load_counts.get(la, 0) + 1
                    for laddr, lval in reversed(ref.recent_loads8):
                        delta_l = (faddr - lval) & ((1 << 64) - 1)
                        matches_fault = (lval == 0 and is_near_null) or (
                            not is_arena_addr(lval)
                            and (delta_l < 0x10000 or delta_l >= 0xFFFFFFFFFFFF0000)
                        )
                        if matches_fault and laddr not in self.slot_by_addr and self._writable(laddr, 8):
                            # Preserve pre-call `if (!p->x)` branch via mock_out_writes if explicitly 0 OR loaded >=2 times across a call
                            used_mow = False
                            if ref.recorded_calls and (
                                any(w[0] == laddr and w[2] == 0 for w in case["writes"])
                                or (lval == 0 and load_counts.get(laddr, 0) >= 2)
                            ):
                                for _, sidx, gp_vals in reversed(ref.recorded_calls):
                                    for ai, bp in enumerate(gp_vals):
                                        if bp >= 0x10000 and 0 <= laddr - bp < 0x2000:
                                            mow = case.setdefault("mock_out_writes", {})
                                            mow.setdefault(str(sidx), []).append([ai, laddr - bp, 8, new_ptr])
                                            used_mow = True
                                            break
                                    if used_mow:
                                        break
                            if not used_mow:
                                case["writes"] = [w for w in case["writes"] if w[0] != laddr]
                                case["writes"].append([laddr, 8, new_ptr])
                                zero_loads8 = {a for a, v in ref.recent_loads8 if v == 0}
                                for adj in (laddr - 8, laddr + 8):
                                    if adj in zero_loads8 and adj not in self.slot_by_addr and self._writable(adj, 8):
                                        if not any(w[0] == adj for w in case["writes"]):
                                            case["writes"].append([adj, 8, new_ptr])
                            patched = True
                            break
                    if patched:
                        continue

                    # 5c. Check if an entry argument was 0 or bogus ptr near faddr!
                    patched_arg = False
                    for j, aval in enumerate(case["args"]):
                        delta_a = (faddr - aval) & ((1 << 64) - 1)
                        if (aval == 0 and is_near_null) or (
                            not is_arena_addr(aval)
                            and (delta_a < 0x10000 or delta_a >= 0xFFFFFFFFFFFF0000)
                        ):
                            case["args"][j] = new_ptr
                            patched_arg = True
                            break
                    if patched_arg:
                        continue

                return None, None
        return None, None


def _clone_case(src: dict, *, seed: int | None = None) -> dict:
    c = dict(
        seed=src["seed"] if seed is None else seed,
        zero_bg=src["zero_bg"],
        global_mode=src["global_mode"],
        args=list(src["args"]),
        floats=list(src["floats"]),
        writes=[list(w) for w in src["writes"]],
        tramp_rets={k: (list(v) if isinstance(v, list) else v) for k, v in src["tramp_rets"].items()},
    )
    if src.get("mock_out_writes"):
        c["mock_out_writes"] = {k: [list(x) for x in v] for k, v in src["mock_out_writes"].items()}
    return c


def harvest_cmp_dictionary(ref, op_by_pc: dict, traces: list[list[int]]) -> tuple[list[int], list[int]]:
    """Harvest integer and float immediate/operand constants from function code & cmp_records."""
    int_dict: set[int] = {0, 1, 2, 3, 4, 7, 8, 15, 16, 32, 64, 0xFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF}
    f32_dict: set[int] = set(_EDGE_F32)

    for op in op_by_pc.values():
        for a in op.operands:
            if a.type == 2:
                v = a.imm & 0xFFFFFFFFFFFFFFFF
                int_dict.add(v)
                int_dict.add((v + 1) & 0xFFFFFFFFFFFFFFFF)
                int_dict.add((v - 1) & 0xFFFFFFFFFFFFFFFF)

    for rec in getattr(ref, "cmp_records", ()):
        if len(rec) >= 3:
            for item in rec[1:3]:
                if isinstance(item, int):
                    int_dict.add(item & 0xFFFFFFFFFFFFFFFF)
                    int_dict.add((item + 1) & 0xFFFFFFFFFFFFFFFF)
                    int_dict.add((item - 1) & 0xFFFFFFFFFFFFFFFF)
                    if 0 < (item & 0xFFFFFFFF) < 0x7F800000:
                        f32_dict.add(item & 0xFFFFFFFF)

    return sorted(int_dict)[:192], sorted(f32_dict)[:64]


def run_greybox_burst(
    ref,
    pager: DemandPager,
    selected: list[dict],
    selected_traces: list[list[int]],
    required: set[int],
    edges: set[tuple[int, int]],
    cmov_wanted: set[tuple[int, int]],
    seen: set[int],
    taken: set[tuple[int, int]],
    cmov_seen: set[tuple[int, int]],
    tramp_hits: set[int],
    op_by_pc: dict,
    gp_types: list[str],
    fl_types: list[str],
    *,
    budget_s: float = 0.45,
    max_iters: int = 80,
    seed_salt: int = 0,
) -> int:
    """Fast coverage-guided greybox fuzz burst using cmp-log constants and frontier weighting."""
    if not selected or not (edges - taken):
        return 0
    deadline = time.monotonic() + budget_s
    int_dict, f32_dict = harvest_cmp_dictionary(ref, op_by_pc, selected_traces)
    rng = random.Random(0xF02214 ^ seed_salt ^ len(edges))
    added = 0

    for it in range(max_iters):
        if time.monotonic() >= deadline or not (edges - taken) or len(selected) >= 128:
            break
        missing_pcs = {s for s, _ in (edges - taken)}
        # Prefer parents that reach a missing frontier branch!
        frontier_idx = [i for i, tr in enumerate(selected_traces) if set(tr) & missing_pcs]
        parent_i = rng.choice(frontier_idx) if frontier_idx else rng.randrange(len(selected))
        cand = _clone_case(selected[parent_i], seed=selected[parent_i]["seed"] + 500 + it)

        # Pick 1-2 targeted mutations
        mut_kind = rng.randrange(6)
        if mut_kind == 0 and cand["args"]:
            j = rng.randrange(len(cand["args"]))
            if j < len(gp_types) and gp_types[j] != "ptr" and not is_arena_addr(cand["args"][j]):
                mask = (1 << INT_BITS.get(gp_types[j], 64)) - 1
                cand["args"][j] = rng.choice(int_dict) & mask
            elif j < len(gp_types) and gp_types[j] == "ptr" and cand["args"][j]:
                if rng.random() < 0.35:
                    cand["args"][j] = 0
                else:
                    cand["args"][j] = (cand["args"][j] & ~7) | rng.choice((0, 1, 2, 3))
        elif mut_kind == 1 and cand["writes"]:
            for _ in range(rng.choice((1, 2))):
                w = cand["writes"][rng.randrange(len(cand["writes"]))]
                addr, width, val = w[0], w[1], w[2]
                if width == 8 and (is_arena_addr(val) or TRAMPOLINE_BASE <= val < TRAMPOLINE_BASE + 0x200000):
                    if rng.random() < 0.25:
                        w[2] = 0
                    elif rng.random() < 0.4:
                        w[2] = (val & ~7) | rng.choice((1, 2, 3))
                    continue
                mask = (1 << (8 * width)) - 1
                if width == 4 and rng.random() < 0.35:
                    w[2] = rng.choice(f32_dict) & mask
                else:
                    pick = rng.random()
                    if pick < 0.55:
                        w[2] = rng.choice(int_dict) & mask
                    elif pick < 0.8:
                        w[2] = (val + rng.choice((-2, -1, 1, 2, 4, 8))) & mask
                    else:
                        w[2] = (val ^ (1 << rng.randrange(8 * width))) & mask
        elif mut_kind == 2 and cand["floats"]:
            j = rng.randrange(len(cand["floats"]))
            t = fl_types[j] if j < len(fl_types) else "f32"
            if t == "f32":
                cand["floats"][j] = rng.choice(f32_dict)
            elif t == "f64":
                cand["floats"][j] = rng.choice(_EDGE_F64)
            else:
                lanes = [rng.choice(f32_dict) for _ in range(4)]
                cand["floats"][j] = sum(v << (32 * l) for l, v in enumerate(lanes))
        elif mut_kind == 3 and cand["tramp_rets"]:
            sk = rng.choice(list(cand["tramp_rets"].keys()))
            pick = rng.random()
            if pick < 0.35:
                cand["tramp_rets"][sk] = rng.choice(int_dict)
            elif pick < 0.70:
                cand["tramp_rets"][sk] = rng.choice(([0, 1], [1, 0], [1, 1, 0], [0, 0, 1]))
            else:
                fp = pager._alloc_fresh()
                if fp:
                    cand["tramp_rets"][sk] = rng.choice((fp, [fp, 0], [0, fp]))
        elif mut_kind == 4:
            cand["zero_bg"] = not cand["zero_bg"]
            cand["global_mode"] = (cand["global_mode"] + 1) % 3
        elif mut_kind == 5 and len(cand["writes"]) >= 2:
            # Pairwise tie/untie two memory fields of identical width (`two_mem_field_compare`!)
            w1 = cand["writes"][rng.randrange(len(cand["writes"]))]
            same_w = [w for w in cand["writes"] if w[1] == w1[1] and w[0] != w1[0]]
            if same_w:
                w2 = rng.choice(same_w)
                if rng.random() < 0.5:
                    w2[2] = w1[2]
                else:
                    w2[2] = (w1[2] + rng.choice((-1, 1, 8, 16))) & ((1 << (8 * w1[1])) - 1)

        out, tr = pager.play_and_repair(cand, max_hops=4)
        if out is None or tr is None:
            continue
        hits = set(zip(tr, tr[1:])) & edges
        chits = ref.cmov_hits & cmov_wanted
        if not ((hits - taken) or ((set(tr) & required) - seen) or (chits - cmov_seen)):
            continue
        try:
            out_c, _ = ref.play(cand, poison=31, observe=False)
            tr_c = list(ref.trace_log)
            out2, _ = ref.play(cand, poison=799, observe=False, invert_stack=True)
            if out2 != out_c or ref.trace_log != tr_c:
                continue
        except (UcError, ValueError):
            continue
        seen.update(tr_c)
        taken.update(set(zip(tr_c, tr_c[1:])) & edges)
        cmov_seen.update(ref.cmov_hits & cmov_wanted)
        for ev in out_c[1]:
            if ev[1] == "indirect":
                tramp_hits.add(ev[0])
        selected.append(cand)
        selected_traces.append(tr_c)
        added += 1

    return added
