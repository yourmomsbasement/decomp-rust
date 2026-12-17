"""Generation-7 coverage-guided deterministic replay synthesis.

Builds on general_synth (generation 6) without modifying it — guaranteeing zero
revision drift on all existing generation-6 fixtures — while adding:
  - Per-call-index mock/indirect return sequences and non-pointer test/cmp flipping
  - Uncovered cmov targeting and wider cmp->branch lookback (48 bytes)
  - Per-PC bounded cmp recording so tight loops never starve post-loop branches
  - Systematic switch jump-table arm sweeping
  - Frontier-parent guided mutation and scaled budgets for 513-4096B functions
"""
from collections import Counter, deque
import json
import random
import struct
import sys
from pathlib import Path

from unicorn import UC_PROT_READ, UcError, x86_const as X

if __package__:
    from . import elf_image, family_runtime as rt, general_synth as gs, vex_emu
else:
    import elf_image, family_runtime as rt, general_synth as gs, vex_emu

modules = (sys.modules[__name__], gs, vex_emu, elf_image, rt)

ARENA_BASE = gs.ARENA_BASE
OBJ_STRIDE = gs.OBJ_STRIDE
MAX_OBJECTS = gs.MAX_OBJECTS
TRAMPOLINE_BASE = gs.TRAMPOLINE_BASE
TLS_DATA_BASE = gs.TLS_DATA_BASE
TLS_DATA_SIZE = gs.TLS_DATA_SIZE
INT_BITS = gs.INT_BITS
FLOAT_BITS = gs.FLOAT_BITS
GP_MAP = gs.GP_MAP
GP_UC = gs.GP_UC
MAX_ROOT_SIZE = gs.MAX_ROOT_SIZE
MAX_SLOTS = 32
MAX_ARENA_PAGES = 128
MAX_GLOBAL_PAGES = 64
MAX_LINKS = 24
require = gs.require
negative = gs.negative
check_type = gs.check_type


def plan(image, name, size=None, *, force_mock=()):
    spec = gs.plan(image, name, size, force_mock=force_mock)
    spec["generation"] = 7
    return spec


class Guest7(gs.Guest):
    """Extended Guest with per-call mock return sequences, loop-safe cmp recording, and larger page budgets."""

    def ensure_arena_page(self, page):
        page &= ~4095
        if page in self.arena_pages:
            return
        require(len(self.arena_pages) < MAX_ARENA_PAGES, "Arena page budget exceeded")
        self.map(page, 4096, rt.RW)
        self.arena_pages.add(page)

    def ensure_global_page(self, page):
        page &= ~4095
        if page in self.global_pages:
            return
        require(len(self.global_pages) < MAX_GLOBAL_PAGES, "Global page budget exceeded")
        info = self.elf.page(page)
        require(info is not None, f"Unmapped ELF page {page:#x}")
        data, writable, executable = info
        if not writable and self.got_slots:
            buf = bytearray(data)
            patched = False
            for loc, target in self.got_slots.items():
                if page <= loc <= page + 4088:
                    buf[loc - page : loc - page + 8] = struct.pack("<Q", target)
                    patched = True
            if patched:
                data = bytes(buf)
        flags = rt.RW if writable else (rt.RX if executable else UC_PROT_READ)
        self.map(page, 4096, flags)
        self.vm.mem_write(page, data)
        self.global_pages[page] = (data, writable)

    def _next_ret(self, slot_idx):
        seq = self.tramp_rets.get(slot_idx, 0)
        idx = self._tramp_call_counts.get(slot_idx, 0)
        self._tramp_call_counts[slot_idx] = idx + 1
        if isinstance(seq, list):
            val = seq[idx] if idx < len(seq) else (seq[-1] if seq else 0)
        else:
            val = seq
        return val, idx

    def _on_mock(self, guest, addr):
        slot_idx, is_import = self.mock_addrs[addr]
        if is_import:
            require(self.vm.reg_read(X.UC_X86_REG_RSP) % 16 == 8, "Import call stack alignment")
        else:
            require(self.vm.reg_read(X.UC_X86_REG_RSP) % 8 == 0, "Mock call stack alignment")
        widths = self.slot_widths[slot_idx]
        norm_args, snaps = self._capture_args(widths)
        if self.observe_detail:
            self.tramp_reg_snap.setdefault(slot_idx, []).append(norm_args)
        ret_val, call_idx = self._next_ret(slot_idx)
        self.events.append((addr, "mock", norm_args, ret_val, self.snapshot()))
        self.event_stack_snaps.append(snaps)
        self.vm.reg_write(X.UC_X86_REG_RAX, ret_val & ((1 << 64) - 1))
        self.vm.reg_write(X.UC_X86_REG_XMM0, ret_val & ((1 << 128) - 1))
        self.tramp_ret_log.append((slot_idx, ret_val, call_idx))

    def _on_trampoline(self, guest, addr):
        slot_idx = self.trampolines[addr]
        require(self.vm.reg_read(X.UC_X86_REG_RSP) % 16 == 8, "Indirect call stack alignment")
        widths = self.slot_widths[slot_idx]
        norm_args, snaps = self._capture_args(widths)
        if self.observe_detail:
            self.tramp_reg_snap.setdefault(slot_idx, []).append(norm_args)
        ret_val, call_idx = self._next_ret(slot_idx)
        self.events.append((addr, "indirect", norm_args, ret_val, self.snapshot()))
        self.event_stack_snaps.append(snaps)
        self.vm.reg_write(X.UC_X86_REG_RAX, ret_val & ((1 << 64) - 1))
        self.vm.reg_write(X.UC_X86_REG_XMM0, ret_val & ((1 << 128) - 1))
        self.tramp_ret_log.append((slot_idx, ret_val, call_idx))

    def _record_cmp(self, vm, op):
        if len(self.cmp_records) >= 512:
            return
        cnt = self._cmp_pc_counts.get(op.address, 0)
        if cnt >= 6:
            return
        self._cmp_pc_counts[op.address] = cnt + 1
        if len(self.cmp_records) < 128:
            super()._record_cmp(vm, op)
            return
        saved = self.cmp_records
        self.cmp_records = []
        super()._record_cmp(vm, op)
        saved.extend(self.cmp_records)
        self.cmp_records = saved

    def trace(self, vm, addr, size, data):
        if addr in self.is_root_code and self.observe_detail:
            op = self.decode.get(addr)
            if op and len(op.operands) == 2 and op.mnemonic in ("and", "sub", "or", "bt"):
                nxt = self.decode.get(addr + op.size)
                if nxt and (nxt.mnemonic.startswith("cmov") or (nxt.mnemonic.startswith("j") and nxt.mnemonic != "jmp")):
                    self._record_cmp(vm, op)
        return super().trace(vm, addr, size, data)

    def play(self, case, poison=31, observe=False, invert_stack=False):
        self._tramp_call_counts = {}
        self._cmp_pc_counts = {}
        # Parent's play() converts tramp_rets with `{int(k): v}` which preserves both int and list[int].
        return super().play(case, poison=poison, observe=observe, invert_stack=invert_stack)


def _set_tramp_at(cur_val, call_idx, new_val):
    """Build a per-call return sequence setting call #call_idx to new_val."""
    if call_idx == 0 and not isinstance(cur_val, list):
        return new_val
    if isinstance(cur_val, list):
        seq = list(cur_val)
    else:
        seq = [cur_val] * (call_idx + 1)
    while len(seq) <= call_idx:
        seq.append(seq[-1] if seq else 0)
    seq[call_idx] = new_val
    # Collapse uniform list back to scalar for compact specs
    if all(x == seq[0] for x in seq):
        return seq[0]
    return seq[:16]


def discover7(ref, spec, required, edges, cmov_wanted):
    """Coverage-guided discovery with non-pointer mock flipping, switch sweeps, cmov targeting, and frontier mutation."""
    sig = ref.sig
    gp_types = [t for t in sig["args"] if t not in FLOAT_BITS]
    fl_types = [t for t in sig["args"] if t in FLOAT_BITS]
    hints = list(dict.fromkeys([0, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 127, 255, 0xFFFF, -1, 0x7FFFFFFF, *spec["contract"]["hints"]]))
    jump_tables = spec["contract"].get("jump_tables", {})
    for jt in jump_tables.values():
        mv = jt.get("min_val", 0)
        for arm in range(min(jt.get("count", 0) + 2, 48)):
            if (mv + arm) not in hints:
                hints.append(mv + arm)

    obj_bases = []
    ptr_arg_bases = {}
    for j, t in enumerate(gp_types):
        if t == "ptr":
            base = ARENA_BASE + len(obj_bases) * OBJ_STRIDE
            obj_bases.append(base)
            ptr_arg_bases[j] = base
            ref.ensure_arena_page(base)

    links = {}
    slots = []
    slot_by_addr = {}
    fields = set()
    small_fields = set()
    nonzero_fields = set()
    targeted = deque()

    for mname, minfo in sorted(spec["contract"].get("mock_callees", {}).items()):
        k = len(slots)
        sites = minfo.get("sites", [])
        if minfo.get("widths") is not None:
            widths = list(minfo["widths"])
        else:
            widths = gs._infer_slot_widths(spec, sites[0]) if sites else [64]
        ref.install_mock(minfo["address"], k, widths, is_import=minfo.get("is_import", False))
        slots.append(dict(
            kind="mock",
            name=mname,
            addr=minfo["address"],
            is_import=minfo.get("is_import", False),
            site_pc=sites[0] if sites else 0,
            widths=widths,
            returns_ptr=False,
            ret_obj=0,
        ))

    seen = set()
    taken = set()
    cmov_seen = set()
    tramp_hits = set()
    selected = []
    selected_traces = []
    effect = False

    def alloc_obj(extra_offset=0):
        require(len(obj_bases) < MAX_OBJECTS, "Object allocation limit")
        base = ARENA_BASE + len(obj_bases) * OBJ_STRIDE
        obj_bases.append(base)
        ref.ensure_arena_page(base)
        if 0 <= extra_offset < 0x100000:
            ref.ensure_arena_page(base + extra_offset)
        return base

    has_jts = bool(jump_tables)
    jt_span = sum(jt["count"] + 2 for jt in jump_tables.values())

    def make_case(i, override_writes=None, override_tramp=None, override_args=None):
        if override_args is not None:
            args = list(override_args)
        else:
            args = []
            nh = len(hints)
            scalar_idx = 0
            for j, t in enumerate(gp_types):
                if t == "ptr":
                    null_arg = (i >= 4 and (i % (len(gp_types) + 5) == j) and (i % 2 == 0))
                    args.append(0 if null_arg else ptr_arg_bases[j])
                else:
                    if has_jts and i < min(64, jt_span + 6):
                        v = hints[i % nh]
                    elif i < 2:
                        v = hints[(i + scalar_idx) % nh]
                    elif i % 3 == 0:
                        v = [0, 1, 3, 7, 15, 255][((i // 3) // (3 ** min(scalar_idx, 3)) + scalar_idx) % 6]
                    else:
                        v = hints[(i * (scalar_idx + 1) + scalar_idx * 5 + (i // nh)) % nh]
                    scalar_idx += 1
                    args.append(v & ((1 << INT_BITS[t]) - 1))
        floats = [gs._float_bits(t, i, j) for j, t in enumerate(fl_types)]
        writes = []
        written_addrs = set()

        for j, (src_addr, dst_base) in enumerate(sorted(links.items())):
            null_this = (i >= 4 and (i % (len(links) + 3) == j) and (i % 2 == 1))
            writes.append([src_addr, 8, 0 if null_this else dst_base])
            written_addrs.add(src_addr)

        tramp_rets = {}
        for k, sl in enumerate(slots):
            if sl.get("kind", "indirect") == "indirect":
                parity = (i + k) % 2
                taddr = TRAMPOLINE_BASE + (2 * k + parity) * 0x1000
                writes.append([sl["addr"], 8, taddr])
                written_addrs.add(sl["addr"])
            if override_tramp and k in override_tramp:
                tramp_rets[str(k)] = override_tramp[k]
            elif sl["returns_ptr"]:
                tramp_rets[str(k)] = 0 if (i % 3 == 0) else sl["ret_obj"]
            else:
                # Cycle booleans (0/1) frequently on early cases alongside hints
                if i % 4 == 0:
                    tramp_rets[str(k)] = 0
                elif i % 4 == 1:
                    tramp_rets[str(k)] = 1
                else:
                    tramp_rets[str(k)] = hints[(i + k) % len(hints)] & ((1 << 64) - 1)

        has_fp = bool(fl_types) or ref.sig["returns"] in FLOAT_BITS
        for j, (faddr, fw) in enumerate(sorted(fields)):
            if faddr in written_addrs:
                continue
            if (faddr, fw) in nonzero_fields:
                v = [1, 2, 3, 4, 7][(i + j) % 5]
            elif (faddr, fw) in small_fields:
                v = [0, 1, 2, 3][(i + j) % 4]
            elif has_fp and fw in (4, 8) and i >= 2 and i % 3 != 2:
                v = gs._float_bits("f64" if fw == 8 else "f32", i, j)
            elif i < 2:
                v = i
            elif i % 5 == 4:
                continue
            else:
                v = hints[(i + j) % len(hints)]
            writes.append([faddr, fw, v & ((1 << (8 * fw)) - 1)])
            written_addrs.add(faddr)

        if override_writes:
            ov_addrs = {w[0] for w in override_writes}
            writes = [w for w in writes if w[0] not in ov_addrs]
            writes.extend(override_writes)

        return dict(
            seed=2000 + i,
            zero_bg=(i < 2),
            global_mode=0 if i in (0, 2, 6, 12) else (1 if i == 1 else 2),
            args=args,
            floats=floats,
            writes=writes,
            tramp_rets=tramp_rets,
        )

    def try_repair(case, exc):
        pc = ref.vm.reg_read(X.UC_X86_REG_RIP)
        msg = str(exc)

        # 1. Code fetch fault -> indirect call / tail jump through slot
        if "FETCH_UNMAPPED" in msg:
            src_addr = next((a for a, v in reversed(ref.recent_loads8) if v == pc), None)
            if src_addr is None or len(slots) >= MAX_SLOTS:
                return False
            site_pc = ref.prev_pc
            site_op = ref.decode.get(site_pc)
            if not site_op or site_op.mnemonic not in ("call", "jmp", "notrack call", "notrack jmp"):
                return False
            if src_addr not in slot_by_addr:
                k = len(slots)
                widths = gs._infer_slot_widths(spec, site_pc)
                ref.install_slot(k, widths)
                sl = dict(kind="indirect", addr=src_addr, site_pc=site_pc, widths=widths, returns_ptr=False, ret_obj=0)
                slots.append(sl)
                slot_by_addr[src_addr] = k
            k = slot_by_addr[src_addr]
            taddr = TRAMPOLINE_BASE + (2 * k) * 0x1000
            case["writes"] = [w for w in case["writes"] if w[0] != src_addr] + [[src_addr, 8, taddr]]
            case["tramp_rets"].setdefault(str(k), 0)
            return True

        op = ref.decode.get(pc)
        if op is None:
            return False

        # 2. Divide-by-zero / arithmetic exception
        if "EXCEPTION" in msg and op.mnemonic in ("div", "idiv"):
            if op.operands and op.operands[0].type == 3:
                try:
                    maddr = ref.vex.mem_addr(ref.vm, op, op.operands[0])
                    w = op.operands[0].size
                    nonzero_fields.add((maddr, w))
                    case["writes"] = [x for x in case["writes"] if x[0] != maddr] + [[maddr, w, 3]]
                    return True
                except (ValueError, KeyError):
                    return False
            if ref.recent_scalars:
                maddr, w, _ = ref.recent_scalars[-1]
                nonzero_fields.add((maddr, w))
                case["writes"] = [x for x in case["writes"] if x[0] != maddr] + [[maddr, w, 3]]
                return True
            return False

        # 3. Unmapped memory read/write
        if "READ_UNMAPPED" in msg or "WRITE_UNMAPPED" in msg:
            mem_ops = [a for a in op.operands if a.type == 3]
            if not mem_ops:
                return False
            mop = mem_ops[0]
            try:
                fault_addr = ref.vex.mem_addr(ref.vm, op, mop)
            except (ValueError, KeyError):
                return False

            base_val = None
            index_val = None
            is_rip = False
            if mop.mem.base:
                bn = op.reg_name(mop.mem.base)
                if bn == "rip":
                    is_rip = True
                elif bn in GP_MAP:
                    base_val = ref.vm.reg_read(GP_UC[GP_MAP[bn][0]])
            if mop.mem.index:
                inm = op.reg_name(mop.mem.index)
                if inm in GP_MAP:
                    index_val = ref.vm.reg_read(GP_UC[GP_MAP[inm][0]])

            has_nonzero_ptr = (base_val is not None and base_val >= 0x1000) or (index_val is not None and index_val >= 0x1000)
            if (
                fault_addr >= 0x1000
                and (is_rip or has_nonzero_ptr)
                and ref.elf.find_segment(fault_addr, 1) is not None
                and (ref.uses_tls or not ref.elf.is_tls(fault_addr, max(1, mop.size)))
            ):
                if (fault_addr & ~4095) not in ref.global_pages and len(ref.global_pages) < MAX_GLOBAL_PAGES:
                    ref.ensure_global_page(fault_addr & ~4095)
                    return True

            for ob in obj_bases:
                if ob - 0x1000 <= fault_addr < ob + 0x100000:
                    if (fault_addr & ~4095) not in ref.arena_pages and len(ref.arena_pages) < MAX_ARENA_PAGES:
                        ref.ensure_arena_page(fault_addr & ~4095)
                        return True

            if base_val is not None:
                for entry in reversed(ref.tramp_ret_log):
                    k, rval = entry[0], entry[1]
                    if rval == base_val and not slots[k]["returns_ptr"]:
                        off = (fault_addr - base_val) & ((1 << 64) - 1)
                        if off >= 0x100000:
                            off = 0
                        ret_obj = alloc_obj(off)
                        slots[k]["returns_ptr"] = True
                        slots[k]["ret_obj"] = ret_obj
                        case["tramp_rets"][str(k)] = ret_obj
                        return True

            if base_val is not None and len(links) < MAX_LINKS:
                src_addr = next((a for a, v in reversed(ref.recent_loads8) if v == base_val and a not in links), None)
                if src_addr is not None:
                    off = (fault_addr - base_val) & ((1 << 64) - 1)
                    if off >= 0x100000:
                        off = 0
                    dst_base = alloc_obj(off)
                    links[src_addr] = dst_base
                    case["writes"] = [w for w in case["writes"] if w[0] != src_addr] + [[src_addr, 8, dst_base]]
                    return True

            if mop.mem.index or any(a.size in (1, 2, 4) for a in op.operands):
                for saddr, sw, sval in reversed(ref.recent_scalars):
                    if (saddr, sw) not in small_fields and sval > 8:
                        small_fields.add((saddr, sw))
                        case["writes"] = [w for w in case["writes"] if w[0] != saddr] + [[saddr, sw, 0]]
                        return True
        return False

    def _clone_case(parent, seed, override_writes=None, override_tramp=None, override_args=None, override_floats=None):
        writes = [list(w) for w in parent["writes"]]
        if override_writes:
            ov_addrs = {w[0] for w in override_writes}
            writes = [w for w in writes if w[0] not in ov_addrs]
            writes.extend(override_writes)
        tramp_rets = {k: (list(v) if isinstance(v, list) else v) for k, v in parent["tramp_rets"].items()}
        if override_tramp:
            for k, v in override_tramp.items():
                tramp_rets[str(k)] = list(v) if isinstance(v, list) else v
        for k, sl in enumerate(slots):
            if sl.get("kind", "indirect") == "indirect" and not any(w[0] == sl["addr"] for w in writes):
                taddr = TRAMPOLINE_BASE + (2 * k + (seed % 2)) * 0x1000
                writes.append([sl["addr"], 8, taddr])
            tramp_rets.setdefault(str(k), sl["ret_obj"] if sl["returns_ptr"] else 0)
        args = list(parent["args"])
        if override_args:
            for j, v in override_args.items():
                if 0 <= j < len(args):
                    args[j] = v
        floats = list(parent["floats"])
        if override_floats:
            for j, v in override_floats.items():
                if 0 <= j < len(floats):
                    floats[j] = v
        return dict(
            seed=parent["seed"],
            zero_bg=parent["zero_bg"],
            global_mode=parent["global_mode"],
            args=args,
            floats=floats,
            writes=writes,
            tramp_rets=tramp_rets,
        )

    queued_keys = set()

    def _enqueue(key, item, *, front=False):
        if key not in queued_keys and len(targeted) < 1024:
            queued_keys.add(key)
            if front:
                targeted.appendleft(item)
            else:
                targeted.append(item)

    def _writable_addr(addr, width):
        page = addr & ~4095
        if ref.uses_tls and TLS_DATA_BASE <= addr <= TLS_DATA_BASE + TLS_DATA_SIZE - width:
            return True
        return page in ref.arena_pages or (page in ref.global_pages and ref.global_pages[page][1])

    def _float_neighbors(bits, fsize):
        fmt = "<d" if fsize == 8 else "<f"
        try:
            fv = struct.unpack(fmt, bits.to_bytes(fsize, "little"))[0]
        except (OverflowError, struct.error):
            return []
        cands = [fv, fv - 1.0, fv + 1.0, -fv, 0.0, float("nan")]
        out = []
        for x in cands:
            try:
                out.append(int.from_bytes(struct.pack(fmt, x), "little"))
            except (OverflowError, struct.error):
                pass
        return out

    # Pre-index jump-table sites so cmp before a jump table triggers full 0..count-1 sweeps
    jt_pcs = {int(k): jt for k, jt in jump_tables.items()}

    def harvest_cmp_feedback(case):
        """Clone parent case with targeted cmp/test/ucomis/switch/mock values to flip uncovered branches & cmovs."""
        for cmp_pc, mnem, v0, v1 in ref.cmp_records:
            if mnem in ("ucomiss", "ucomisd", "comiss", "comisd", "vucomiss", "vucomisd", "vcomiss", "vcomisd"):
                for op_a, op_b in ((v0, v1), (v1, v0)):
                    if op_a[0] == "xmm":
                        b_bits, fsize = op_b[1], op_b[2]
                        fmt = "<d" if fsize == 8 else "<f"
                        try:
                            fv = struct.unpack(fmt, b_bits.to_bytes(fsize, "little"))[0]
                        except (OverflowError, struct.error):
                            continue
                        if fv == fv and fv != 0.0 and abs(fv) < 1e30:
                            fmask = (1 << (8 * fsize)) - 1
                            for fi, fbits in enumerate(case["floats"]):
                                if (fbits & fmask) == op_a[1]:
                                    _enqueue(("feq_once", cmp_pc, fi), (case, None, None, None, {fi: b_bits}))

        missing_pcs = {src for src, _ in (edges - taken)} | {pc for pc, _ in (cmov_wanted - cmov_seen)}
        if not missing_pcs:
            return

        # Identify which jump tables still have uncovered target edges
        uncovered_jts = []
        for jpc, jt in jt_pcs.items():
            if any((jpc, tgt) in (edges - taken) for tgt in jt["targets"]):
                uncovered_jts.append((jpc, jt))

        for cmp_pc, mnem, v0, v1 in ref.cmp_records:
            near_missing = any(0 < bpc - cmp_pc <= 48 for bpc in missing_pcs)
            near_jt = next((jt for jpc, jt in uncovered_jts if 0 < jpc - cmp_pc <= 96), None)
            if not near_missing and not near_jt:
                continue

            # A. Floating-point comparisons
            if mnem in ("ucomiss", "ucomisd", "comiss", "comisd", "vucomiss", "vucomisd", "vcomiss", "vcomisd"):
                for op_a, op_b in ((v0, v1), (v1, v0)):
                    if op_a[0] == "xmm" and op_a[3] is not None and op_a[3] < len(fl_types):
                        fi = op_a[3]
                        for nb in _float_neighbors(op_b[1], op_b[2]):
                            _enqueue(("farg", cmp_pc, fi, nb), (case, None, None, None, {fi: nb}))
                    elif op_a[0] == "fmem" and _writable_addr(op_a[3], op_a[2]):
                        maddr, mw = op_a[3], op_a[2]
                        if maddr not in links and maddr not in slot_by_addr:
                            for nb in _float_neighbors(op_b[1], op_b[2]):
                                _enqueue(("fmem", cmp_pc, maddr, nb), (case, [[maddr, mw, nb]], None, None, None))
                    elif op_a[0] == "xmm":
                        # Check if xmm matched a mocked callee float return
                        for k, trv, cidx in reversed(ref.tramp_ret_log):
                            fmask = (1 << (8 * op_a[2])) - 1
                            if not slots[k]["returns_ptr"] and (trv & fmask) == op_a[1]:
                                cur = case["tramp_rets"].get(str(k), 0)
                                for nb in _float_neighbors(op_b[1], op_b[2]):
                                    seq = _set_tramp_at(cur, cidx, nb)
                                    _enqueue(("fmock", cmp_pc, k, cidx, nb), (case, None, {k: seq}, None, None))
                                break
                continue

            # B. Bitmask `test`/`and`/`or`/`bt` instructions (including non-pointer mock/indirect returns!)
            if mnem in ("test", "and", "or", "bt"):
                if mnem == "bt":
                    # bt op0, bit_idx -> convert bit_idx to bitmask
                    if v1[0] in ("imm", "reg"):
                        v1 = (v1[0], 1 << (v1[1] & 63), v1[2], v1[3])
                if v0[0] == "reg" and v1[0] == "reg" and v0[3] == v1[3]:
                    rval = v0[1]
                    rmask = (1 << (8 * v0[2])) - 1
                    for j, ob in ptr_arg_bases.items():
                        if case["args"][j] == rval:
                            nv = 0 if rval else ob
                            _enqueue(("pnull", cmp_pc, j, nv), (case, None, None, {j: nv}, None))
                    for src_addr, dst_base in links.items():
                        if rval == dst_base:
                            _enqueue(("lnull", cmp_pc, src_addr, 0), (case, [[src_addr, 8, 0]], None, None, None))
                        elif rval == 0 and any(w[0] == src_addr and w[2] == 0 for w in case["writes"]):
                            _enqueue(("lnull", cmp_pc, src_addr, dst_base), (case, [[src_addr, 8, dst_base]], None, None, None))
                    for k, trv, cidx in reversed(ref.tramp_ret_log):
                        if (trv & rmask) == rval:
                            cur = case["tramp_rets"].get(str(k), 0)
                            if slots[k]["returns_ptr"]:
                                cands = [0 if rval else slots[k]["ret_obj"]]
                            else:
                                cands = [0, 1, (-1) & rmask] if rval else [1, (-1) & rmask, 2]
                            for nv in cands:
                                seq = _set_tramp_at(cur, cidx, nv)
                                _enqueue(("tflip", cmp_pc, k, cidx, nv), (case, None, {k: seq}, None, None))
                for op_a, op_b in ((v0, v1), (v1, v0)):
                    mask_val = op_b[1]
                    if op_a[0] == "mem" and _writable_addr(op_a[3], op_a[2]):
                        maddr, mw = op_a[3], op_a[2]
                        if maddr not in links and maddr not in slot_by_addr:
                            m = (1 << (8 * mw)) - 1
                            for nv in (0, mask_val & m, (op_a[1] | mask_val) & m, (op_a[1] & ~mask_val) & m):
                                _enqueue(("tmem", cmp_pc, maddr, nv), (case, [[maddr, mw, nv]], None, None, None))
                    elif op_a[0] == "reg":
                        rval = op_a[1]
                        rmask = (1 << (8 * op_a[2])) - 1
                        for j, t in enumerate(gp_types):
                            if t != "ptr" and (case["args"][j] & rmask) == rval:
                                m = (1 << INT_BITS[t]) - 1
                                for nv in (0, mask_val & m, (rval | mask_val) & m, (rval & ~mask_val) & m, (-1) & m):
                                    _enqueue(("targ", cmp_pc, j, nv), (case, None, None, {j: nv}, None))
                        for saddr, sw, sval in reversed(ref.recent_scalars):
                            if (sval & rmask) == rval and saddr not in links and saddr not in slot_by_addr and _writable_addr(saddr, sw):
                                m = (1 << (8 * sw)) - 1
                                for nv in (0, mask_val & m, (sval | mask_val) & m, (sval & ~mask_val) & m, (-1) & m):
                                    _enqueue(("tsreg", cmp_pc, saddr, nv), (case, [[saddr, sw, nv]], None, None, None))
                                break
                        for k, trv, cidx in reversed(ref.tramp_ret_log):
                            if not slots[k]["returns_ptr"] and (trv & rmask) == rval:
                                cur = case["tramp_rets"].get(str(k), 0)
                                for nv in (0, mask_val & rmask, (rval | mask_val) & rmask, (rval & ~mask_val) & rmask):
                                    seq = _set_tramp_at(cur, cidx, nv)
                                    _enqueue(("tmock", cmp_pc, k, cidx, nv), (case, None, {k: seq}, None, None))
                                break
                continue

            # C. Integer `cmp` instructions (plus switch arm sweeping!)
            sweep_vals = None
            if near_jt is not None:
                mv = near_jt.get("min_val", 0)
                cnt = min(near_jt.get("count", 0), 48)
                sweep_vals = [mv + arm for arm in range(cnt)] + [mv - 1, mv + cnt]

            for mem_op, other_op in ((v0, v1), (v1, v0)):
                if mem_op[0] == "mem" and _writable_addr(mem_op[3], mem_op[2]):
                    _, _, mw, maddr = mem_op
                    target_val = other_op[1]
                    if maddr not in links and maddr not in slot_by_addr:
                        m = (1 << (8 * mw)) - 1
                        vals = sweep_vals if sweep_vals is not None else [target_val, target_val + 1, target_val - 1]
                        for raw_v in vals:
                            nv = raw_v & m
                            _enqueue(("mem", cmp_pc, maddr, nv), (case, [[maddr, mw, nv]], None, None, None))

            for reg_op, other_op in ((v0, v1), (v1, v0)):
                if reg_op[0] != "reg":
                    continue
                rval, other_val = reg_op[1], other_op[1]
                rmask = (1 << (8 * reg_op[2])) - 1
                if other_val == 0:
                    for j, ob in ptr_arg_bases.items():
                        if case["args"][j] == rval:
                            nv = 0 if rval else ob
                            _enqueue(("pcmp0", cmp_pc, j, nv), (case, None, None, {j: nv}, None))
                    for src_addr, dst_base in links.items():
                        if rval == dst_base:
                            _enqueue(("lcmp0", cmp_pc, src_addr, 0), (case, [[src_addr, 8, 0]], None, None, None))
                        elif rval == 0 and any(w[0] == src_addr and w[2] == 0 for w in case["writes"]):
                            _enqueue(("lcmp0", cmp_pc, src_addr, dst_base), (case, [[src_addr, 8, dst_base]], None, None, None))
                vals = sweep_vals if sweep_vals is not None else [other_val, other_val + 1, other_val - 1]
                for j, t in enumerate(gp_types):
                    if t != "ptr" and (case["args"][j] & rmask) == rval:
                        m = (1 << INT_BITS[t]) - 1
                        for raw_v in vals:
                            nv = raw_v & m
                            _enqueue(("arg", cmp_pc, j, nv), (case, None, None, {j: nv}, None), front=(sweep_vals is not None))
                for saddr, sw, sval in reversed(ref.recent_scalars):
                    if (sval & rmask) == rval and saddr not in links and saddr not in slot_by_addr and _writable_addr(saddr, sw):
                        m = (1 << (8 * sw)) - 1
                        for raw_v in vals:
                            nv = raw_v & m
                            _enqueue(("sreg", cmp_pc, saddr, nv), (case, [[saddr, sw, nv]], None, None, None))
                        break
                # Match ANY recent mock/indirect return (not just last_k and not just imm!)
                for k, trv, cidx in reversed(ref.tramp_ret_log):
                    if slots[k]["returns_ptr"]:
                        if other_val == 0 and trv == rval:
                            nv = 0 if rval else slots[k]["ret_obj"]
                            cur = case["tramp_rets"].get(str(k), 0)
                            _enqueue(("mpcmp0", cmp_pc, k, cidx, nv), (case, None, {k: _set_tramp_at(cur, cidx, nv)}, None, None))
                    elif (trv & rmask) == rval:
                        cur = case["tramp_rets"].get(str(k), 0)
                        for raw_v in vals:
                            nv = raw_v & rmask
                            _enqueue(("mcmp", cmp_pc, k, cidx, nv), (case, None, {k: _set_tramp_at(cur, cidx, nv)}, None, None))
                        break

            # Fallback shifted mock return (e.g. `add eax, -3; cmp eax, 5`)
            if ref.tramp_ret_log and (v0[0] == "imm" or v1[0] == "imm"):
                imm_val = v0[1] if v0[0] == "imm" else v1[1]
                last_k, last_ret, last_cidx = ref.tramp_ret_log[-1]
                if not slots[last_k]["returns_ptr"]:
                    reg_val = v0[1] if v0[0] == "reg" else (v1[1] if v1[0] == "reg" else last_ret)
                    shift = (reg_val - last_ret) & 0xFFFFFFFF
                    cur = case["tramp_rets"].get(str(last_k), 0)
                    cands = [imm_val, imm_val + 1, imm_val - 1, (imm_val - shift) & 0xFFFFFFFF, (0 - shift) & 0xFFFFFFFF]
                    if sweep_vals is not None:
                        cands.extend((sv - shift) & 0xFFFFFFFF for sv in sweep_vals[:24])
                    for nv in cands:
                        nv &= (1 << 64) - 1
                        seq = _set_tramp_at(cur, last_cidx, nv)
                        _enqueue(("tramp", cmp_pc, last_k, last_cidx, nv), (case, None, {last_k: seq}, None, None))

    def enqueue_frontier_mutations(round_idx):
        """When targeted queue dries up, clone parents that reached an uncovered branch and mutate."""
        missing_pcs = {src for src, _ in (edges - taken)} | {pc for pc, _ in (cmov_wanted - cmov_seen)}
        if not missing_pcs or not selected:
            return
        frontier = []
        for idx, tr in enumerate(selected_traces):
            if tr & missing_pcs:
                frontier.append(selected[idx])
        if not frontier:
            frontier = selected[-4:]
        rng = random.Random(7000 + round_idx)
        for p_idx, parent in enumerate(frontier[:4]):
            # Mutate one scalar arg with a hint
            scalar_js = [j for j, t in enumerate(gp_types) if t != "ptr"]
            if scalar_js:
                j = scalar_js[(round_idx + p_idx) % len(scalar_js)]
                nv = hints[(round_idx * 7 + p_idx * 3) % len(hints)] & ((1 << INT_BITS[gp_types[j]]) - 1)
                _enqueue(("fmut_a", round_idx, p_idx, j, nv), (parent, None, None, {j: nv}, None))
            # Mutate one mock return
            if slots:
                k = (round_idx + p_idx) % len(slots)
                if slots[k]["returns_ptr"]:
                    nv = 0 if (round_idx % 2 == 0) else slots[k]["ret_obj"]
                else:
                    nv = hints[(round_idx * 5 + k) % len(hints)] & ((1 << 64) - 1)
                _enqueue(("fmut_m", round_idx, p_idx, k, nv), (parent, None, {k: nv}, None, None))
            # Mutate one writable field
            cand_fields = [(fa, fw) for fa, fw in sorted(fields) if fa not in links and fa not in slot_by_addr and _writable_addr(fa, fw)]
            if cand_fields:
                fa, fw = cand_fields[rng.randrange(len(cand_fields))]
                nv = hints[(round_idx * 11 + p_idx) % len(hints)] & ((1 << (8 * fw)) - 1)
                _enqueue(("fmut_w", round_idx, p_idx, fa, nv), (parent, [[fa, fw, nv]], None, None, None))

    def prune_slot_widths(case):
        if not slots:
            return
        snap1 = {k: list(v) for k, v in ref.tramp_reg_snap.items()}
        try:
            ref.play(case, poison=799, observe=True)
        except (UcError, ValueError):
            return
        snap2 = ref.tramp_reg_snap
        for k, calls1 in snap1.items():
            calls2 = snap2.get(k, [])
            if len(calls1) != len(calls2) or not calls1:
                continue
            cur = ref.slot_widths[k]
            keep = 0
            for idx in range(min(len(cur), len(calls1[0]), len(calls2[0]))):
                if all(c1[idx] == c2[idx] for c1, c2 in zip(calls1, calls2)):
                    keep = idx + 1
                else:
                    break
            if keep < len(cur):
                ref.slot_widths[k] = cur[:keep]
                slots[k]["widths"] = cur[:keep]

    total_steps = 0
    max_iters = max(320, min(720, len(edges) * 24 + len(cmov_wanted) * 8))
    max_steps = 900_000 if len(edges) > 16 else 500_000
    max_cases = min(128, max(64, len(edges) * 2 + 16))
    frontier_round = 0

    for i in range(max_iters):
        want_tramps = {
            TRAMPOLINE_BASE + (2 * k + p) * 0x1000
            for k, sl in enumerate(slots)
            if sl.get("kind", "indirect") == "indirect"
            for p in (0, 1)
        }
        if (
            len(selected) >= 16
            and effect
            and required <= seen
            and taken == edges
            and cmov_seen == cmov_wanted
            and want_tramps <= tramp_hits
        ):
            break
        if total_steps >= max_steps:
            break

        if i >= 4 and not targeted and selected and (edges - taken or cmov_wanted - cmov_seen):
            if frontier_round < 64:
                enqueue_frontier_mutations(frontier_round)
                frontier_round += 1

        if i >= 4 and targeted:
            parent_case, ov_w, ov_t, ov_a, ov_f = targeted.popleft()
            case = _clone_case(
                parent_case, 2000 + i,
                override_writes=ov_w, override_tramp=ov_t, override_args=ov_a, override_floats=ov_f,
            )
        else:
            case = make_case(i)

        ok = False
        for _ in range(16):
            try:
                out, observable = ref.play(case, poison=31, observe=True)
                total_steps += len(ref.trace_log) + 1
                ok = True
                break
            except (UcError, ValueError) as exc:
                total_steps += len(ref.trace_log) + 16
                fields.update(ref.obs_reads)
                if total_steps >= max_steps or not try_repair(case, exc):
                    break

        fields.update(ref.obs_reads)
        if not ok:
            continue

        if ref.tramp_reg_snap:
            prune_slot_widths(case)
            try:
                out, observable = ref.play(case, poison=31, observe=True)
            except (UcError, ValueError):
                continue

        trace = ref.trace_log
        trace_set = set(trace)
        hits = set(zip(trace, trace[1:])) & edges
        chits = ref.cmov_hits & cmov_wanted
        thits = {e[0] for e in out[1] if e[1] == "indirect"}

        harvest_cmp_feedback(case)

        adds_cov = bool(
            (hits - taken)
            or ((trace_set & required) - seen)
            or (chits - cmov_seen)
            or (thits - tramp_hits)
            or (observable and not effect)
        )
        if len(selected) >= 16 and not adds_cov:
            continue
        if len(selected) >= max_cases:
            break

        try:
            out2, _ = ref.play(case, poison=799, observe=False)
        except (UcError, ValueError):
            continue
        if out2 != out or ref.trace_log != trace:
            continue

        seen.update(trace_set)
        taken.update(hits)
        cmov_seen.update(chits)
        tramp_hits.update(thits)
        effect |= observable
        selected.append(case)
        selected_traces.append(trace_set)

    rel_fields = []
    for faddr, fw in sorted(fields):
        for j, ob in ptr_arg_bases.items():
            if ob <= faddr < ob + 0x100000:
                rel_fields.append([j, faddr - ob, fw])
                break
    return selected, slots, rel_fields[:48]


def execute(image, spec, lib=None):
    name = spec["function"]
    force_mock = tuple(spec["contract"].get("force_mock", ()))
    built = plan(image, name, spec["size"], force_mock=force_mock)
    require(
        built == {k: v for k, v in spec.items() if k not in ("cases", "coverage")},
        "Synthesis plan changed",
    )

    elf = elf_image.ElfImage.cached(image)
    _, _, _, root_ops = elf.inspect(name, spec["size"], limit=MAX_ROOT_SIZE)
    dead_pcs = set(spec["contract"].get("dead_pcs", []))
    required = {o.address for o in root_ops if o.mnemonic not in ("nop", "endbr64") and o.address not in dead_pcs}
    edges = set(map(tuple, spec["contract"]["edges"]))
    cmov_wanted = {(pc, bit) for pc in spec["contract"]["cmovs"] for bit in (0, 1)}

    ref = Guest7(image, built, None)
    if "cases" in spec:
        cov = spec["coverage"]
        gs._setup_guest_from_spec(ref, spec)
        cases = spec["cases"]
        slots_meta = cov["indirect_slots"]
        mocks_meta = cov.get("mock_slots", [])
        rel_fields = cov.get("discovered_fields", [])
    else:
        cases, slots, rel_fields = discover7(ref, built, required, edges, cmov_wanted)
        slots_meta = [dict(id=k, widths=sl["widths"]) for k, sl in enumerate(slots) if sl.get("kind", "indirect") == "indirect"]
        mocks_meta = [
            dict(id=k, name=sl["name"], address=sl["addr"], widths=sl["widths"], is_import=sl.get("is_import", False))
            for k, sl in enumerate(slots)
            if sl.get("kind") == "mock"
        ]

    rust = None
    if lib:
        rust = Guest7(image, built, lib)
        for p in sorted(ref.arena_pages):
            rust.ensure_arena_page(p)
        for p in sorted(ref.global_pages):
            rust.ensure_global_page(p)
        for sl in slots_meta:
            rust.install_slot(sl["id"], sl["widths"])
        for mk in mocks_meta:
            rust.install_mock(mk["address"], mk["id"], mk["widths"], is_import=mk.get("is_import", False))

    seen = set()
    taken = set()
    cmov_seen = set()
    targets = set()
    tramp_hits = set()
    call_count = 0
    effect = False

    for i, case in enumerate(cases):
        out, observable = ref.play(case, poison=31, observe=False)
        snaps1 = list(ref.event_stack_snaps)
        trace = ref.trace_log
        out2, _ = ref.play(case, poison=799, observe=False, invert_stack=True)
        snaps2 = list(ref.event_stack_snaps)
        require(out2 == out and ref.trace_log == trace, "Unmodeled entry state")
        seen.update(trace)
        taken.update(set(zip(trace, trace[1:])) & edges)
        cmov_seen.update(ref.cmov_hits & cmov_wanted)
        effect |= observable
        for ev in out[1]:
            if ev[1] in ("call", "indirect", "mock", "intrinsic"):
                call_count += 1
                targets.add(ev[0])
                if ev[1] == "indirect":
                    tramp_hits.add(ev[0])
        if rust:
            actual, _ = rust.play(case, poison=987, observe=False)
            for a, b, label in zip(out, actual, ("return", "calls", "memory")):
                if a != b:
                    detail = gs._describe_mismatch(ref, built, case, label, a, b)
                    raise ValueError(f"Generated mismatch in {label}, case {i}: {detail}")
            gs._check_stack_snaps(snaps1, snaps2, rust.event_stack_snaps, f"Generated mismatch in calls, case {i}")

    want_tramps = {TRAMPOLINE_BASE + (2 * sl["id"] + p) * 0x1000 for sl in slots_meta for p in (0, 1)}
    require(
        len(cases) >= 8
        and required <= seen
        and taken == edges
        and cmov_seen == cmov_wanted
        and want_tramps <= tramp_hits
        and effect,
        "Insufficient replay coverage",
    )

    coverage = dict(
        cases=len(cases),
        instructions=len(required),
        visited=len(required),
        branches=len(taken) + len(cmov_seen),
        edges=len(edges) + len(cmov_wanted),
        calls=call_count,
        targets=sorted(targets),
        arena_pages=sorted(ref.arena_pages),
        global_pages=sorted(ref.global_pages),
        indirect_slots=slots_meta,
        mock_slots=mocks_meta,
        discovered_fields=rel_fields,
    )
    built.update(cases=cases, coverage=coverage)
    if "cases" in spec:
        require(built == spec, "Coverage changed")
    return built


def stress(image, spec, lib, count=64):
    """Post-pass deterministic differential stress fuzzing for generation-7 fixtures."""
    require("cases" in spec and "coverage" in spec, "Stress replay requires a materialized generation-7 fixture")
    ref = Guest7(image, spec, None)
    rust = Guest7(image, spec, lib)
    gs._setup_guest_from_spec(ref, spec)
    gs._setup_guest_from_spec(rust, spec)

    base_cases = spec["cases"]
    gp_types = [t for t in ref.sig["args"] if t not in FLOAT_BITS]
    fl_types = [t for t in ref.sig["args"] if t in FLOAT_BITS]
    rng = random.Random(0xC0DEC0DE ^ int(spec["address"]))
    tested = 0

    for i in range(count):
        src = base_cases[i % len(base_cases)]
        args = list(src["args"])
        for j, t in enumerate(gp_types):
            if t != "ptr" and rng.random() < 0.7:
                if rng.random() < 0.3:
                    args[j] = (args[j] + rng.choice([-2, -1, 0, 1, 2, 4])) & ((1 << INT_BITS[t]) - 1)
                else:
                    args[j] = rng.getrandbits(INT_BITS[t])
        floats = list(src["floats"])
        for j, t in enumerate(fl_types):
            if rng.random() < 0.7:
                floats[j] = gs._float_bits(t, i + 100, j + rng.randrange(16))
        writes = []
        for w in src["writes"]:
            addr, width, val = w[0], w[1], w[2]
            if width == 8 and (ARENA_BASE <= val < ARENA_BASE + MAX_OBJECTS * OBJ_STRIDE or TRAMPOLINE_BASE <= val < TRAMPOLINE_BASE + 0x100000):
                writes.append([addr, width, val])
            elif rng.random() < 0.4:
                writes.append([addr, width, rng.getrandbits(8 * width)])
            else:
                writes.append([addr, width, val])
        tramp_rets = {}
        for k, v in src["tramp_rets"].items():
            if isinstance(v, list):
                tramp_rets[k] = list(v)
            elif ARENA_BASE <= v < ARENA_BASE + MAX_OBJECTS * OBJ_STRIDE:
                tramp_rets[k] = v
            elif rng.random() < 0.4:
                tramp_rets[k] = rng.choice([0, 1, rng.getrandbits(32)])
            else:
                tramp_rets[k] = v
        case = dict(
            seed=90000 + i,
            zero_bg=False,
            global_mode=src["global_mode"],
            args=args,
            floats=floats,
            writes=writes,
            tramp_rets=tramp_rets,
        )
        try:
            out, _ = ref.play(case, poison=31, observe=False)
            snaps1 = list(ref.event_stack_snaps)
            trace = ref.trace_log
            out2, _ = ref.play(case, poison=799, observe=False, invert_stack=True)
            snaps2 = list(ref.event_stack_snaps)
            if out2 != out or ref.trace_log != trace:
                continue
        except (UcError, ValueError):
            continue
        actual, _ = rust.play(case, poison=987, observe=False)
        for a, b, label in zip(out, actual, ("return", "calls", "memory")):
            if a != b:
                detail = gs._describe_mismatch(ref, spec, case, label, a, b)
                raise ValueError(f"Stress mismatch in {label}, fuzz case {i}: {detail}")
        gs._check_stack_snaps(snaps1, snaps2, rust.event_stack_snaps, f"Stress mismatch in calls, fuzz case {i}")
        tested += 1

    return dict(tested=tested, requested=count)


def mixed_replay(image, spec, replacements):
    """Compositional replay for generation-7 fixtures with selected routines replaced by Rust .so files."""
    require("cases" in spec and "coverage" in spec, "Mixed replay requires a materialized generation-7 fixture")
    require(replacements, "No Rust replacements selected")
    for rname in replacements:
        require(rname in spec["routines"], f"Unknown routine in spec: {rname}")

    ref = Guest7(image, spec, None)
    mix = Guest7(image, spec, None, replacements=replacements)
    gs._setup_guest_from_spec(ref, spec)
    gs._setup_guest_from_spec(mix, spec)

    for i, case in enumerate(spec["cases"]):
        out, _ = ref.play(case, poison=31, observe=False)
        snaps1 = list(ref.event_stack_snaps)
        out2, _ = ref.play(case, poison=799, observe=False, invert_stack=True)
        snaps2 = list(ref.event_stack_snaps)
        require(out2 == out, "Unmodeled entry state")
        actual, _ = mix.play(case, poison=987, observe=False)
        for a, b, label in zip(out, actual, ("return", "calls", "memory")):
            if a != b:
                detail = gs._describe_mismatch(ref, spec, case, label, a, b)
                raise ValueError(f"Mixed replay mismatch in {label}, case {i}: {detail}")
        gs._check_stack_snaps(snaps1, snaps2, mix.event_stack_snaps, f"Mixed replay mismatch in calls, case {i}")

    entries = {
        rname: dict(
            implementation="rust" if rname in replacements else "retail",
            count=mix.entry_counts.get(rname, 0),
        )
        for rname in sorted(spec["routines"])
    }
    for rname in replacements:
        require(entries[rname]["count"] > 0, f"Replaced routine {rname} was never entered during mixed replay")
    return dict(
        function=spec["function"],
        kind="generated",
        generation=7,
        cases=len(spec["cases"]),
        replaced=sorted(replacements),
        entries=entries,
        calls=spec["coverage"]["calls"],
    )


def synthesize(image, name, size=None):
    spec = plan(image, name, size)
    try:
        return execute(image, spec)
    except ValueError as exc:
        if (
            str(exc) in ("Insufficient replay coverage", "Unmodeled entry state")
            and len(spec["routines"]) > 1
            and not spec["contract"].get("force_mock")
        ):
            callees = tuple(sorted(k for k in spec["routines"] if k != name))
            spec2 = plan(image, name, size, force_mock=callees)
            return execute(image, spec2)
        raise


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "--stress":
        count = int(sys.argv[2])
        spec = json.loads(Path(sys.argv[3]).read_text())
        report = stress(Path(sys.argv[4]).read_bytes(), spec, sys.argv[5], count=count)
        print(json.dumps(report))
    else:
        spec = json.loads(Path(sys.argv[1]).read_text())
        result = execute(Path(sys.argv[2]).read_bytes(), spec, *sys.argv[3:])
        if "cases" in spec:
            print(f"{len(result['cases'])} generated replays passed, {result['coverage']['calls']} traced calls")
        else:
            print(json.dumps(result))
