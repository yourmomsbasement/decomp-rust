"""Whole-binary C++ vtable, virtual-override ABI unification, and struct-field mapper.

Scans read-only data segments of retail `eboot.elf` to discover C++ vtables,
groups derived/base vtables into inheritance hierarchies (via shared base-method
slots), unifies `(gp_in, xmm_in, ret_kind)` across all virtual overrides of each
slot using `abi_oracle.json`, and aggregates `[this + offset]` struct field widths.

Outputs `.decomp-rust/vtable_oracle.json`. Zero frozen-runner edits, zero drift.
"""
from __future__ import annotations

import json
import os
import re
import struct
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

VTABLE_ORACLE_VERSION = 1

_VTABLE_CACHE: dict[str, dict[str, Any]] = {}

_THIS_OFF_RE = re.compile(r"\[(rdi|rbx|r12|r13|r14|r15)\s*\+\s*0x([0-9a-fA-F]+)\]")
_MEM_WIDTHS = (
    ("ymmword ptr", 32),
    ("xmmword ptr", 16),
    ("qword ptr", 8),
    ("dword ptr", 4),
    ("word ptr", 2),
    ("byte ptr", 1),
)


def _find_vtables(elf, data: bytes, known_vaddrs: dict[int, tuple[int, str, int]]) -> list[dict[str, Any]]:
    """Scan non-executable readable segments for runs of >= 3 consecutive function pointers."""
    vtables: list[dict[str, Any]] = []
    for v_start, v_fend, _v_mend, foff, flags in elf.segments:
        # Skip executable segments (PF_X = 1)
        if flags & 1:
            continue
        seg_len = v_fend - v_start
        if seg_len < 24:
            continue
        seg_bytes = data[foff:foff + seg_len]
        n_qwords = seg_len // 8
        qwords = struct.unpack_from(f"<{n_qwords}Q", seg_bytes, 0)
        i = 0
        while i < n_qwords:
            if qwords[i] in known_vaddrs:
                j = i
                while j < n_qwords and qwords[j] in known_vaddrs:
                    j += 1
                if j - i >= 3:
                    vt_va = v_start + i * 8
                    slots = [known_vaddrs[qwords[k]][1] for k in range(i, j)]
                    vtables.append({
                        "va": vt_va,
                        "sym": f"D_{vt_va:08X}",
                        "slot_count": len(slots),
                        "slots": slots,
                    })
                i = j
            else:
                i += 1
    return vtables


def _extract_this_fields(elf, data: bytes, fn_vaddrs: list[tuple[int, int]], md: Cs) -> dict[str, list[int]]:
    """Sample `[this + off]` accesses across a vtable's methods to infer struct field layout."""
    fields: dict[int, set[int]] = defaultdict(set)
    for va, sz in fn_vaddrs[:12]:
        foff = elf.vaddr_to_offset(va)
        if foff is None or sz <= 0:
            continue
        this_regs = {"rdi"}
        for ins in md.disasm(data[foff:foff + min(sz, 256)], va):
            mn = ins.mnemonic
            op = ins.op_str
            # Track `mov rbx, rdi` / `mov r12, rdi` etc.
            if mn == "mov" and ", " in op:
                dst, src = [x.strip() for x in op.split(",", 1)]
                if src in this_regs and dst in ("rbx", "r12", "r13", "r14", "r15"):
                    this_regs.add(dst)
                elif dst in this_regs:
                    this_regs.discard(dst)
            if "[" in op:
                m = _THIS_OFF_RE.search(op)
                if m and m.group(1) in this_regs:
                    off = int(m.group(2), 16)
                    if off <= 0x4000:
                        w = None
                        for pref, wb in _MEM_WIDTHS:
                            if pref in op:
                                w = wb
                                break
                        if w is None and "xmm" in op:
                            w = 16
                        if w is not None:
                            fields[off].add(w)
            if mn == "call":
                this_regs.discard("rdi")
    return {f"0x{off:x}": sorted(ws) for off, ws in sorted(fields.items())[:48]}


def build_vtable_oracle(project) -> dict[str, Any]:
    """Build `.decomp-rust/vtable_oracle.json` from retail `eboot.elf` + `abi_oracle.json`."""
    from . import abi_oracle, elf_image

    t0 = time.monotonic()
    elf = elf_image.ElfImage.cached(project.data)
    known = elf.functions()  # {vaddr: (size, name, fde_off)}
    oracle = abi_oracle.load_oracle(project, build_if_missing=True)
    fns_abi = oracle.get("functions") or {}

    vtables = _find_vtables(elf, project.data, known)

    # Union-Find to group vtables into inheritance hierarchies:
    # Two vtables sharing >= 2 non-trivial methods at the same slot index belong to the same hierarchy.
    parent = list(range(len(vtables)))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[ra] = rb

    # Index (slot_idx, fn_name) -> list of vtable indices
    slot_fn_to_vts: dict[tuple[int, str], list[int]] = defaultdict(list)
    for vi, vt in enumerate(vtables):
        for si, fn in enumerate(vt["slots"]):
            slot_fn_to_vts[(si, fn)].append(vi)

    # Count shared (slot_idx, fn_name) pairs between vtables (skip huge stub functions shared by >200 vtables)
    pair_shared: dict[tuple[int, int], int] = defaultdict(int)
    for (_si, _fn), vlist in slot_fn_to_vts.items():
        if len(vlist) < 2 or len(vlist) > 200:
            continue
        # Connect sequentially via first element if big, or pairwise if small
        if len(vlist) <= 32:
            for a_i in range(len(vlist)):
                for b_i in range(a_i + 1, len(vlist)):
                    key = (vlist[a_i], vlist[b_i])
                    pair_shared[key] += 1
                    if pair_shared[key] == 2:
                        union(vlist[a_i], vlist[b_i])

    # Group vtables by hierarchy root
    hierarchies: dict[int, list[int]] = defaultdict(list)
    for vi in range(len(vtables)):
        hierarchies[find(vi)].append(vi)

    # Unify per-slot ABI across all overrides in each hierarchy
    fn_unified: dict[str, dict[str, Any]] = {}
    hierarchy_summaries: list[dict[str, Any]] = []
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    name_to_va_sz = {name: (va, sz) for va, (sz, name, _fde) in known.items()}

    for h_id, v_idxs in hierarchies.items():
        max_slots = max(vtables[vi]["slot_count"] for vi in v_idxs)
        slot_overrides: dict[int, set[str]] = defaultdict(set)
        for vi in v_idxs:
            for si, fn in enumerate(vtables[vi]["slots"]):
                slot_overrides[si].add(fn)

        for si in range(max_slots):
            ov = slot_overrides.get(si)
            if not ov or len(ov) < 2:
                continue
            # Compute unified ABI across overrides in this slot
            u_gp = 0
            u_xmm = 0
            u_ret_gp = False
            u_ret_xmm = False
            for fn in ov:
                ab = fns_abi.get(fn)
                if not ab:
                    continue
                u_gp |= int(ab.get("gp_in", 0))
                u_xmm |= int(ab.get("xmm_in", 0))
                if ab.get("ret") == "gp" and int(ab.get("cr_gp", 0)) > 0:
                    u_ret_gp = True
                if ab.get("ret") == "xmm" and int(ab.get("cr_xmm", 0)) > 0:
                    u_ret_xmm = True
            u_ret = "gp_or_xmm" if (u_ret_gp and u_ret_xmm) else ("gp" if u_ret_gp else ("xmm" if u_ret_xmm else "any"))
            for fn in ov:
                cur = fn_unified.get(fn)
                if cur is None:
                    fn_unified[fn] = {
                        "slot": si,
                        "hierarchy_size": len(v_idxs),
                        "peers": len(ov),
                        "unified_gp_in": u_gp,
                        "unified_gp_n": u_gp.bit_length(),
                        "unified_xmm_in": u_xmm,
                        "unified_xmm_n": u_xmm.bit_length(),
                        "unified_ret": u_ret,
                    }
                else:
                    cur["unified_gp_in"] |= u_gp
                    cur["unified_gp_n"] = cur["unified_gp_in"].bit_length()
                    cur["unified_xmm_in"] |= u_xmm
                    cur["unified_xmm_n"] = cur["unified_xmm_in"].bit_length()
                    cur["peers"] = max(cur["peers"], len(ov))

        # Extract struct fields for multi-vtable hierarchies
        if len(v_idxs) >= 2:
            sample_fns = []
            seen_f: set[str] = set()
            for vi in v_idxs[:4]:
                for fn in vtables[vi]["slots"][:8]:
                    if fn not in seen_f and fn in name_to_va_sz:
                        seen_f.add(fn)
                        sample_fns.append(name_to_va_sz[fn])
            fields = _extract_this_fields(elf, project.data, sample_fns, md)
            hierarchy_summaries.append({
                "root_vtable": vtables[v_idxs[0]]["sym"],
                "vtable_count": len(v_idxs),
                "max_slots": max_slots,
                "fields": fields,
            })

    hierarchy_summaries.sort(key=lambda x: -x["vtable_count"])
    elapsed = round(time.monotonic() - t0, 2)
    out = {
        "version": VTABLE_ORACLE_VERSION,
        "elf_sha1": project.reference_sha1,
        "built_s": elapsed,
        "vtable_count": len(vtables),
        "hierarchy_count": len(hierarchy_summaries),
        "virtual_method_count": len(fn_unified),
        "methods": fn_unified,
        "top_hierarchies": hierarchy_summaries[:150],
    }
    out_path = project.root / "vtable_oracle.json"
    tmp_path = project.root / f"vtable_oracle.json.tmp.{os.getpid()}"
    tmp_path.write_text(json.dumps(out, separators=(",", ":")))
    os.replace(tmp_path, out_path)
    _VTABLE_CACHE[str(project.root)] = out
    return out


def load_vtable_oracle(project, build_if_missing: bool = False) -> dict[str, Any] | None:
    key = str(project.root)
    cached = _VTABLE_CACHE.get(key)
    if cached is not None:
        return cached
    path = project.root / "vtable_oracle.json"
    if path.is_file():
        try:
            data = json.loads(path.read_text())
            if (
                data.get("version") == VTABLE_ORACLE_VERSION
                and data.get("elf_sha1") == getattr(project, "reference_sha1", None)
            ):
                _VTABLE_CACHE[key] = data
                return data
        except Exception:
            pass
    if build_if_missing:
        return build_vtable_oracle(project)
    return None


def audit_rust_vtables(project) -> dict[str, Any]:
    """Audit all verified Rust virtual methods against unified vtable-slot return ABIs."""
    from . import crate_export

    vo = load_vtable_oracle(project, build_if_missing=True)
    methods = vo.get("methods") or {}
    mod_re = re.compile(r"^pub mod m_(func_[0-9A-Fa-f]+) \{", re.M)
    ret_mismatches: list[dict[str, Any]] = []
    checked = 0

    for rs in sorted((project.root / "linked-crate" / "src").glob("shard_*.rs")):
        txt = rs.read_text()
        matches = list(mod_re.finditer(txt))
        for i, m in enumerate(matches):
            fn = m.group(1)
            vmeta = methods.get(fn)
            if not vmeta:
                continue
            checked += 1
            start = m.start()
            end = matches[i + 1].start() if i + 1 < len(matches) else len(txt)
            src = txt[start:end]
            parsed = crate_export.parse_candidate_signatures(fn, src)
            own = parsed.get("own") or {}
            abi_ret = own.get("abi_ret")
            u_ret = vmeta.get("unified_ret")
            if u_ret == "gp" and abi_ret in ("xmm", "f32", "f64", "m128", "m256"):
                ret_mismatches.append({"function": fn, "rust_ret": abi_ret, "unified_ret": u_ret, "slot": vmeta["slot"], "peers": vmeta["peers"]})
            elif u_ret == "xmm" and abi_ret in ("gp", "u8", "u16", "u32", "u64", "i8", "i16", "i32", "i64", "ptr", "void"):
                ret_mismatches.append({"function": fn, "rust_ret": abi_ret, "unified_ret": u_ret, "slot": vmeta["slot"], "peers": vmeta["peers"]})

    return {
        "vtables": vo["vtable_count"],
        "hierarchies": vo["hierarchy_count"],
        "virtual_methods_checked": checked,
        "ret_class_mismatches": len(ret_mismatches),
        "mismatches": ret_mismatches[:50],
    }
