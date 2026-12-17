"""Read-only frontier-mining & clustering tool for blocked replay synthesis functions.

Probes declined functions across size tiers with gen11_synth in isolated worker processes,
extracts exact uncovered frontier instructions & normalized opcode templates, and groups
them into ranked actionable clusters to guide targeted gen12+ synthesis improvements.
"""
from __future__ import annotations

import json
import re
import sqlite3
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

from . import elf_image, gen10_synth, gen15_synth, general_synth as gs

_MEM_RE = re.compile(r"\[([^\]]+)\]")
_HEX_IMM_RE = re.compile(r"\b0x[0-9a-fA-F]+\b")
_DEC_IMM_RE = re.compile(r"\b-?\d+\b")
_GP_REG_RE = re.compile(
    r"\b(?:r(?:1[0-5]|[89])[dwb]?|e?[abcd]x|e?[sd]i|e?[bs]p|[abcd][lh]|sil|dil|bpl|spl)\b"
)
_XMM_REG_RE = re.compile(r"\b[xyz]mm(?:1[0-5]|[0-9])\b")


def _normalize_op(op, mock_addrs: set[int]) -> str:
    m = op.mnemonic
    s = op.op_str
    if m == "call":
        if op.operands and op.operands[0].type == 2:
            return "call mock" if op.operands[0].imm in mock_addrs else "call direct"
        return "call indirect"
    if m.startswith("j") and m != "jmp":
        return m
    if m == "jmp":
        return "jmp direct" if (op.operands and op.operands[0].type == 2) else "jmp indirect"

    def _norm_mem(match):
        inner = match.group(1)
        if "rip" in inner:
            return "[rip+off]"
        if "rbp" in inner or "rsp" in inner:
            return "[stk+off]"
        if "*" in inner:
            return "[reg+idx*s+off]"
        if "+" in inner or "-" in inner:
            return "[reg+off]"
        return "[reg]"

    s = _MEM_RE.sub(_norm_mem, s)
    s = re.sub(r"\b(?:byte|word|dword|qword|xmmword|ymmword)\s+ptr\s+", "", s)
    s = _XMM_REG_RE.sub("xmm", s)
    s = _GP_REG_RE.sub("reg", s)
    s = _HEX_IMM_RE.sub("imm", s)
    s = _DEC_IMM_RE.sub("imm", s)
    return f"{m} {s}".strip()


def _classify_frontier(ctx_ops, mock_addrs: set[int], reg_mem_count: int) -> tuple[str, str]:
    """Return (cluster_label, normalized_template) from the 4-6 instructions ending at the frontier branch."""
    norm = " ; ".join(_normalize_op(o, mock_addrs) for o in ctx_ops)
    body = ctx_ops[:-1]
    mset = {o.mnemonic for o in body}
    full_s = " ".join(f"{o.mnemonic} {o.op_str}" for o in body)

    # Check call-adjacent patterns first
    call_idx = -1
    for i, o in enumerate(body):
        if o.mnemonic == "call":
            call_idx = i
    if call_idx >= 0:
        after_call = body[call_idx + 1 :]
        after_s = " ".join(f"{o.mnemonic} {o.op_str}" for o in after_call)
        if any(x in after_s for x in ("[rbp", "[rsp")):
            return "after_call_stack_outparam", norm
        if any(x in after_s for x in ("rax", "eax", "al")):
            return "after_call_return_guard", norm
        return "after_call_side_effect_guard", norm

    if any(x in mset for x in ("movmskps", "vmovmskps", "movmskpd", "vmovmskpd", "ptest", "vptest")):
        return "simd_mask_branch", norm
    if any(x in mset for x in ("ucomiss", "vucomiss", "comiss", "vcomiss", "ucomisd", "vucomisd", "comisd", "vcomisd")):
        return "float_scalar_compare", norm
    if "fs:" in full_s:
        return "tls_fs_guard", norm
    if "[rip" in norm:
        return "rip_global_or_rodata_guard", norm
    if "[stk+off]" in norm:
        return "stack_local_guard", norm
    if "[reg+idx*s+off]" in norm:
        return "indexed_array_guard", norm
    if reg_mem_count >= 2:
        return "two_mem_field_compare", norm
    if any(x in mset for x in ("bt", "bts", "btr", "shr", "sar", "shl", "and")) and "[reg" in norm:
        return "mem_bitfield_or_mask_guard", norm
    if "[reg" in norm:
        if any(r in full_s for r in ("[r12", "[r13", "[r14", "[r15", "[rbx")):
            return "callee_saved_mem_guard", norm
        return "arg_ptr_mem_guard", norm
    if any(x in mset for x in ("bt", "shr", "sar", "shl", "and", "test")):
        return "reg_bitfield_or_mask_guard", norm
    return "reg_arithmetic_or_range_guard", norm


_WORKER_IMAGE: bytes | None = None
_WORKER_ELF: elf_image.ElfImage | None = None
_WORKER_NIDS: dict[int, str] | None = None


def _init_worker(image_path: str):
    global _WORKER_IMAGE, _WORKER_ELF, _WORKER_NIDS
    _WORKER_IMAGE = Path(image_path).read_bytes()
    _WORKER_ELF = elf_image.ElfImage.cached(_WORKER_IMAGE)
    _WORKER_NIDS = gen10_synth.resolve_gen10_ps4_imports(_WORKER_IMAGE)


def _size_tier(sz: int) -> str:
    if sz <= 256:
        return "<=256B"
    if sz <= 512:
        return "257-512B"
    if sz <= 2048:
        return "513-2048B"
    return ">2048B"


def _probe_one(item: tuple[str, int, str]) -> dict:
    fn, sz, old_reason = item
    image = _WORKER_IMAGE
    elf = _WORKER_ELF
    assert image is not None and elf is not None
    tier = _size_tier(sz)
    t0 = time.monotonic()

    try:
        spec = gen15_synth.plan(image, fn, sz)
    except Exception as exc:
        msg = (str(exc).strip().splitlines() or ["Plan error"])[-1][:140]
        return dict(
            function=fn, size=sz, tier=tier, cluster="plan_rejected",
            sub_reason=msg, proximity="plan_error", elapsed=round(time.monotonic() - t0, 2),
        )

    callees = tuple(sorted(k for k in spec["routines"] if k != fn))
    if callees and (sz > 512 or len(callees) >= 4):
        try:
            spec = gen15_synth.plan(image, fn, sz, force_mock=callees)
        except Exception:
            pass

    _, _, _, root_ops = elf.inspect(fn, spec["size"], limit=gen15_synth.MAX_ROOT_SIZE)
    dead_pcs = set(spec["contract"].get("dead_pcs", []))
    dead_edges = {tuple(e) for e in spec["contract"].get("dead_edges", [])}
    req = {o.address for o in root_ops if o.mnemonic not in ("nop", "endbr64") and o.address not in dead_pcs}
    edges = set(map(tuple, spec["contract"]["edges"])) - dead_edges
    cmov_w = {(pc, bit) for pc in spec["contract"]["cmovs"] for bit in (0, 1)}

    ref = gen15_synth.Guest15(image, spec, None)
    try:
        cases, slots, _ = gen15_synth.discover15(ref, spec, req, edges, cmov_w, root_ops)
    except Exception as exc:
        msg = (str(exc).strip().splitlines() or ["Discovery error"])[-1][:140]
        return dict(
            function=fn, size=sz, tier=tier, cluster="discovery_exception",
            sub_reason=msg, proximity="crash", elapsed=round(time.monotonic() - t0, 2),
        )

    seen, taken, cmov_s, tramp_h = set(), set(), set(), set()
    eff = False
    for c in cases:
        try:
            out, obs = ref.play(c, poison=31, observe=False)
            out2, _ = ref.play(c, poison=799, observe=False, invert_stack=True)
            if out2 != out:
                continue
        except Exception:
            continue
        tr = ref.trace_log
        seen.update(tr)
        taken.update(set(zip(tr, tr[1:])) & edges)
        cmov_s.update(ref.cmov_hits & cmov_w)
        eff |= obs
        for ev in out[1]:
            if ev[1] == "indirect":
                tramp_h.add(ev[0])

    slots_meta = [dict(id=k, widths=sl["widths"]) for k, sl in enumerate(slots) if sl.get("kind", "indirect") == "indirect"]
    want_tramps = {gen15_synth.TRAMPOLINE_BASE + (2 * sl["id"] + p) * 0x1000 for sl in slots_meta for p in (0, 1)}
    visited_req = len(req & seen)
    total_req = len(req)
    covered_edges = len(taken) + len(cmov_s)
    total_edges = len(edges) + len(cmov_w)
    v_ratio = (visited_req / total_req) if total_req else 0.0
    e_ratio = (covered_edges / total_edges) if total_edges else 1.0

    full_ok = (
        len(cases) >= 8 and req <= seen and taken == edges and cmov_s == cmov_w and want_tramps <= tramp_h and eff
    )
    partial_ok = (
        not full_ok and total_req > 0 and want_tramps <= tramp_h and eff and (
            (spec["size"] >= 513 and len(cases) >= 16 and v_ratio >= 0.85 and e_ratio >= 0.75)
            or (256 <= spec["size"] < 513 and len(cases) >= 16 and v_ratio >= 0.92 and e_ratio >= 0.85)
        )
    )
    if full_ok or partial_ok:
        return dict(
            function=fn, size=sz, tier=tier, cluster="unlocked_by_gen15",
            visited_ratio=round(v_ratio, 3), edge_ratio=round(e_ratio, 3), cases=len(cases),
            partial=partial_ok, proximity="unlocked", elapsed=round(time.monotonic() - t0, 2),
        )

    if len(cases) == 0:
        proximity = "zero_cases"
        cluster = "zero_cases_crash_or_unmodeled"
        template = ""
        ctx_raw = ""
        blocking_callee = None
    elif not eff:
        proximity = "near_miss" if v_ratio >= 0.85 else "mid_stuck"
        cluster = "no_observable_effect"
        template = ""
        ctx_raw = ""
        blocking_callee = None
    elif req <= seen and taken == edges and cmov_s == cmov_w and not (want_tramps <= tramp_h):
        proximity = "near_miss"
        cluster = "tramp_parity_miss"
        template = ""
        ctx_raw = ""
        blocking_callee = None
    elif req <= seen and taken == edges and not (cmov_s == cmov_w):
        proximity = "near_miss"
        cluster = "uncovered_cmov_only"
        template = ""
        ctx_raw = ""
        blocking_callee = None
    elif req <= seen and taken == edges and len(cases) < 8:
        proximity = "near_miss"
        cluster = "too_few_cases"
        template = ""
        ctx_raw = ""
        blocking_callee = None
    else:
        proximity = "near_miss" if v_ratio >= 0.85 else ("mid_stuck" if v_ratio >= 0.35 else "early_gate")
        miss_e = edges - taken
        frontier = [(s, d) for s, d in sorted(miss_e) if s in seen]
        if not frontier:
            cluster = "no_frontier_unreachable_entry"
            template = ""
            ctx_raw = ""
            blocking_callee = None
        else:
            idx_by_pc = {o.address: i for i, o in enumerate(root_ops)}
            s0, _d0 = frontier[0]
            oi = idx_by_pc.get(s0, 0)
            ctx = root_ops[max(0, oi - 4) : oi + 1]
            mock_addrs = set(ref.mock_addrs.keys())
            reg_mem_cnt = sum(1 for o in ctx[:-1] if any(a.type == 3 and a.mem.base for a in o.operands) and o.mnemonic != "lea")
            cluster, template = _classify_frontier(ctx, mock_addrs, reg_mem_cnt)
            ctx_raw = " ; ".join(f"{o.mnemonic} {o.op_str}".strip() for o in ctx)
            blocking_callee = None
            for o in ctx[:-1]:
                if o.mnemonic == "call" and o.operands and o.operands[0].type == 2:
                    tgt = o.operands[0].imm
                    nid_name = (_WORKER_NIDS or {}).get(tgt)
                    blocking_callee = f"0x{tgt:08X} ({nid_name})" if nid_name else f"func_{tgt:08X}"

    return dict(
        function=fn,
        size=sz,
        tier=tier,
        cluster=cluster,
        proximity=proximity,
        visited=visited_req,
        instructions=total_req,
        visited_ratio=round(v_ratio, 3),
        branches=covered_edges,
        edges=total_edges,
        edge_ratio=round(e_ratio, 3),
        cases=len(cases),
        template=template,
        frontier_asm=ctx_raw,
        blocking_callee=blocking_callee,
        elapsed=round(time.monotonic() - t0, 2),
    )


def analyze_blockers(
    project,
    *,
    limit: int = 320,
    workers: int = 4,
    out_path: Path | None = None,
    only_coverage: bool = True,
) -> dict:
    """Stratified parallel blocker-clustering analysis across currently blocked functions."""
    board_db = project.root / "assignments.sqlite"
    if not board_db.is_file():
        raise ValueError("Missing assignments.sqlite")
    db = sqlite3.connect(f"file:{board_db.resolve()}?mode=ro", uri=True)

    # Full SQL census of all blocked functions
    all_blockers = Counter()
    for _n, reason in db.execute(
        """SELECT p.name, coalesce(s.reason, p.error) FROM preflight p
           LEFT JOIN synthesis s USING(name)
           WHERE p.error IS NOT NULL"""
    ):
        lbl = (reason.splitlines()[-1][:90] if reason else "Pending")
        if "coverage" in lbl.lower():
            lbl = "Insufficient replay coverage"
        all_blockers[lbl] += 1

    # Stratified sample across 4 size tiers from blocked functions not yet having a fixture
    existing_fx = {p.stem for p in (project.root / "fixtures").glob("*.json")}
    where_clause = "coalesce(s.reason, p.error) LIKE '%coverage%'" if only_coverage else "p.error IS NOT NULL"
    tier_defs = [
        ("<=256B", "i.size BETWEEN 1 AND 256"),
        ("257-512B", "i.size BETWEEN 257 AND 512"),
        ("513-2048B", "i.size BETWEEN 513 AND 2048"),
        (">2048B", "i.size > 2048"),
    ]
    per_tier = max(10, limit // 4)
    sample: list[tuple[str, int, str]] = []
    tier_totals: dict[str, int] = {}
    for tname, size_cond in tier_defs:
        rows = [
            (n, sz, r or "")
            for n, sz, r in db.execute(
                f"""SELECT p.name, i.size, coalesce(s.reason, p.error)
                    FROM preflight p
                    JOIN inventory_check i USING(name)
                    LEFT JOIN synthesis s USING(name)
                    WHERE p.error IS NOT NULL AND i.kind IN ('body','caller','leaf')
                      AND {where_clause} AND {size_cond}
                    ORDER BY i.size, p.name"""
            )
            if n not in existing_fx
        ]
        tier_totals[tname] = len(rows)
        if len(rows) <= per_tier:
            picked = rows
        else:
            step = len(rows) / per_tier
            picked = [rows[int(i * step)] for i in range(per_tier)]
        sample.extend(picked)
    db.close()

    t0 = time.monotonic()
    records: list[dict] = []
    with ProcessPoolExecutor(
        max_workers=max(1, workers),
        initializer=_init_worker,
        initargs=(str(project.image),),
    ) as pool:
        futs = [pool.submit(_probe_one, item) for item in sample]
        for fut in as_completed(futs):
            records.append(fut.result())

    # Aggregate into ranked clusters
    clusters: dict[str, dict] = {}
    callee_counts = Counter()
    for rec in records:
        cl = rec["cluster"]
        g = clusters.setdefault(
            cl,
            dict(
                cluster=cl,
                count=0,
                by_tier=Counter(),
                by_proximity=Counter(),
                visited_ratios=[],
                templates=Counter(),
                examples=[],
            ),
        )
        g["count"] += 1
        g["by_tier"][rec["tier"]] += 1
        g["by_proximity"][rec["proximity"]] += 1
        if "visited_ratio" in rec:
            g["visited_ratios"].append(rec["visited_ratio"])
        if rec.get("template"):
            g["templates"][rec["template"]] += 1
        if rec.get("blocking_callee"):
            callee_counts[rec["blocking_callee"]] += 1
        if len(g["examples"]) < 5:
            g["examples"].append(
                dict(
                    function=rec["function"],
                    size=rec["size"],
                    tier=rec["tier"],
                    visited_ratio=rec.get("visited_ratio"),
                    edge_ratio=rec.get("edge_ratio"),
                    cases=rec.get("cases"),
                    frontier_asm=rec.get("frontier_asm") or rec.get("sub_reason", ""),
                )
            )

    ranked = []
    for cl, g in sorted(clusters.items(), key=lambda kv: (-kv[1]["count"], kv[0])):
        vrs = g["visited_ratios"]
        ranked.append(
            dict(
                cluster=cl,
                count=g["count"],
                pct=round(100.0 * g["count"] / max(1, len(records)), 1),
                near_miss=g["by_proximity"].get("near_miss", 0),
                mid_stuck=g["by_proximity"].get("mid_stuck", 0),
                early_gate=g["by_proximity"].get("early_gate", 0),
                avg_visited_ratio=round(sum(vrs) / len(vrs), 3) if vrs else None,
                by_tier=dict(g["by_tier"]),
                top_templates=[dict(template=t, count=c) for t, c in g["templates"].most_common(4)],
                examples=g["examples"],
            )
        )

    report = dict(
        sampled=len(records),
        elapsed_s=round(time.monotonic() - t0, 1),
        pool_totals_by_tier=tier_totals,
        total_coverage_blocked_pool=sum(tier_totals.values()),
        sql_top_blockers=[dict(label=k, count=v) for k, v in all_blockers.most_common(12)],
        top_blocking_callees=[dict(callee=k, count=v) for k, v in callee_counts.most_common(15)],
        clusters=ranked,
    )
    if out_path is not None:
        Path(out_path).write_text(json.dumps(report, indent=2) + "\n")
    return report
