"""Frozen, immutable replay runtime for generation-16 (CEGAR differential) fixtures.

Design invariant (ends genN file proliferation permanently):
  - `modules` hashes ONLY this frozen runtime and frozen low-level guest primitives.
  - Discovery, fuzzing, concolic Z3, and CFG analysis live in separate, freely
    upgradable modules (`cegar_harness.py`, `native_runner.py`) that are NOT part of
    `modules` and are NEVER called during Rust replay verification (`"cases" in spec`).
  - Therefore, discovery can be improved indefinitely with ZERO revision drift on any
    verified generation-16 fixture!
"""
from __future__ import annotations

import json
import random
import sys
from pathlib import Path

from unicorn import UC_HOOK_MEM_FETCH_UNMAPPED, UcError, x86_const as X

if __package__:
    from . import (
        elf_image,
        family_runtime as rt,
        gen7_synth as g7,
        gen8_synth as g8,
        gen9_synth as g9,
        gen10_synth as g10,
        gen11_synth as g11,
        gen12_synth as g12,
        gen13_synth as g13,
        general_synth as gs,
        ps4_nids,
        universal_binary as ubin,
        universal_vex as uvex,
        vex_emu,
    )
else:
    import elf_image, family_runtime as rt, gen7_synth as g7, gen8_synth as g8, gen9_synth as g9, gen10_synth as g10, gen11_synth as g11, gen12_synth as g12, gen13_synth as g13, general_synth as gs, ps4_nids, universal_binary as ubin, universal_vex as uvex, vex_emu

# Strictly frozen runtime dependency set — discovery modules are intentionally excluded!
modules = (
    sys.modules[__name__],
    uvex,
    ubin,
    g13,
    g12,
    g11,
    g10,
    g9,
    g8,
    ps4_nids,
    g7,
    gs,
    vex_emu,
    elf_image,
    rt,
)

ARENA_BASE = gs.ARENA_BASE
OBJ_STRIDE = gs.OBJ_STRIDE
EXT_ARENA_BASE = 0x2000000000
EXT_OBJ_STRIDE = 0x200000
MAX_OBJECTS = 256
MAX_SLOTS = 128
MAX_ARENA_PAGES = 512
TRAMPOLINE_BASE = gs.TRAMPOLINE_BASE
TLS_DATA_BASE = gs.TLS_DATA_BASE
TLS_DATA_SIZE = gs.TLS_DATA_SIZE
INT_BITS = gs.INT_BITS
FLOAT_BITS = gs.FLOAT_BITS
MAX_ROOT_SIZE = 32768
require = gs.require
negative = gs.negative
check_type = gs.check_type


def is_arena_addr(addr: int) -> bool:
    return (
        (ARENA_BASE <= addr < ARENA_BASE + 64 * OBJ_STRIDE)
        or (EXT_ARENA_BASE <= addr < EXT_ARENA_BASE + MAX_OBJECTS * EXT_OBJ_STRIDE)
    )


class ReplayGuest(g13.Guest13):
    """Frozen deterministic x86-64 guest supporting 64-bit arena, 93 intrinsics, and AVX2/FMA3."""

    def __init__(self, image, spec, lib=None, *, replacements=None):
        self.uni_img = ubin.load_binary(image)
        orig_objs = gs.MAX_OBJECTS
        orig_slots = gs.MAX_SLOTS
        orig_root = gs.MAX_ROOT_SIZE
        orig_pure = gs.PURE_INTRINSICS
        gs.MAX_OBJECTS = MAX_OBJECTS
        gs.MAX_SLOTS = MAX_SLOTS
        gs.MAX_ROOT_SIZE = MAX_ROOT_SIZE
        gs.PURE_INTRINSICS = set(orig_pure) | set(ubin.ALL_UNIVERSAL_INTRINSICS)
        try:
            super().__init__(image, spec, lib, replacements=replacements)
        finally:
            gs.MAX_OBJECTS = orig_objs
            gs.MAX_SLOTS = orig_slots
            gs.MAX_ROOT_SIZE = orig_root
            gs.PURE_INTRINSICS = orig_pure
        self.vex = uvex.UniversalVexEmulator()
        self.vm.hook_add(UC_HOOK_MEM_FETCH_UNMAPPED, self._on_fetch_unmapped)

    def _on_fetch_unmapped(self, vm, access, addr, size, value, user_data):
        self.last_fault = (access, addr, size, vm.reg_read(X.UC_X86_REG_RIP))
        return False

    def ensure_arena_page(self, page):
        page &= ~4095
        if page in self.arena_pages:
            return
        require(len(self.arena_pages) < MAX_ARENA_PAGES, "Arena page budget exceeded")
        self.map(page, 4096, rt.RW)
        self.arena_pages.add(page)

    def _ensure_span(self, addr, length):
        if not self.observe_detail or length <= 0:
            return
        end = addr + length - 1
        p = addr & ~4095
        end_p = end & ~4095
        while p <= end_p:
            if is_arena_addr(p):
                if p not in self.arena_pages:
                    self.ensure_arena_page(p)
            elif p >= 0x1000 and self.elf.find_segment(p, 1) is not None:
                if p not in self.global_pages and (self.uses_tls or not self.elf.is_tls(p, 4096)):
                    self.ensure_global_page(p)
            p += 4096

    def _on_intrinsic(self, guest, addr):
        kind = self.intrinsic_addrs.get(addr)
        if kind and kind in ubin.ALL_UNIVERSAL_INTRINSICS:
            require(self.vm.reg_read(X.UC_X86_REG_RSP) % 8 == 0, "Intrinsic stack alignment")
            if ubin.emulate_universal_intrinsic(self, kind, self.uni_img.abi):
                return
        super()._on_intrinsic(guest, addr)


def _format_counterexample(ref, spec, case, label, expected, actual, idx_label) -> str:
    """Format a concise, actionable CEGAR counterexample for the solver."""
    detail = gs._describe_mismatch(ref, spec, case, label, expected, actual)
    gp_preview = [hex(a) for a in case.get("args", [])[:6]]
    fl_preview = [hex(f) for f in case.get("floats", [])[:4]]
    tr_preview = {k: v for k, v in list((case.get("tramp_rets") or {}).items())[:4]}
    return (
        f"Generated mismatch in {label} ({idx_label}): {detail} | "
        f"CEGAR counterexample args={gp_preview} floats={fl_preview} tramp_rets={tr_preview}"
    )


def plan(image, name, size=None, *, force_mock=()):
    """Delegate planning to the freely upgradable `cegar_harness` discovery module."""
    if __package__:
        from . import cegar_harness
    else:
        import cegar_harness
    return cegar_harness.plan(image, name, size, force_mock=force_mock)


def execute(image, spec, lib=None):
    """Execute or materialize a generation-16 CEGAR differential fixture.

    - When `"cases" in spec`: runs strictly inside this frozen runtime (NEVER calls discovery/plan),
      guaranteeing permanent zero revision drift even as discovery evolves!
    - When `"cases" not in spec`: delegates discovery to `cegar_harness.discover_cegar`.
    """
    require(spec.get("generation") == 16, "Expected generation-16 CEGAR fixture")
    name = spec["function"]
    img = ubin.load_binary(image)
    _, _, _, root_ops = img.inspect(name, spec["size"], limit=MAX_ROOT_SIZE)
    dead_pcs = set(spec["contract"].get("dead_pcs", []))
    dead_edges = {tuple(e) for e in spec["contract"].get("dead_edges", [])}
    required = {o.address for o in root_ops if o.mnemonic not in ("nop", "endbr64") and o.address not in dead_pcs}
    edges = set(map(tuple, spec["contract"]["edges"])) - dead_edges
    cmov_wanted = {(pc, bit) for pc in spec["contract"]["cmovs"] for bit in (0, 1)}

    built = {k: v for k, v in spec.items() if k not in ("cases", "coverage")}
    ref = ReplayGuest(image, built, None)

    if "cases" in spec:
        cov = spec["coverage"]
        gs._setup_guest_from_spec(ref, spec)
        cases = spec["cases"]
        slots_meta = cov["indirect_slots"]
        mocks_meta = cov.get("mock_slots", [])
        rel_fields = cov.get("discovered_fields", [])
    else:
        if __package__:
            from . import cegar_harness
        else:
            import cegar_harness
        cases, slots, rel_fields = cegar_harness.discover_cegar(image, built, required, edges, cmov_wanted, root_ops)
        # Re-hydrate `ref` with all discovered pages, slots, and mocks
        for p in sorted(cegar_harness.last_arena_pages):
            ref.ensure_arena_page(p)
        for p in sorted(cegar_harness.last_global_pages):
            ref.ensure_global_page(p)
        slots_meta = [dict(id=k, widths=sl["widths"]) for k, sl in enumerate(slots) if sl.get("kind", "indirect") == "indirect"]
        mocks_meta = [
            dict(id=k, name=sl["name"], address=sl["addr"], widths=sl["widths"], is_import=sl.get("is_import", False))
            for k, sl in enumerate(slots)
            if sl.get("kind") == "mock"
        ]
        for sl in slots_meta:
            ref.install_slot(sl["id"], sl["widths"])
        for mk in mocks_meta:
            ref.install_mock(mk["address"], mk["id"], mk["widths"], is_import=mk.get("is_import", False))

    rust = None
    if lib:
        rust = ReplayGuest(image, built, lib)
        for p in sorted(ref.arena_pages):
            rust.ensure_arena_page(p)
        for p in sorted(ref.global_pages):
            rust.ensure_global_page(p)
        for sl in slots_meta:
            rust.install_slot(sl["id"], sl["widths"])
        for mk in mocks_meta:
            rust.install_mock(mk["address"], mk["id"], mk["widths"], is_import=mk.get("is_import", False))

    seen, taken, cmov_seen, targets, tramp_hits = set(), set(), set(), set(), set()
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
                    raise ValueError(_format_counterexample(ref, built, case, label, a, b, f"case {i}"))
            gs._check_stack_snaps(snaps1, snaps2, rust.event_stack_snaps, f"Generated mismatch in calls, case {i}")

    # Require both trampoline parities (0 and 1) for every indirect slot actually exercised by the harness
    exercised_tramps = {
        TRAMPOLINE_BASE + (2 * sl["id"] + p) * 0x1000
        for sl in slots_meta
        if any((TRAMPOLINE_BASE + (2 * sl["id"] + q) * 0x1000) in tramp_hits for q in (0, 1))
        for p in (0, 1)
    }
    visited_req = len(required & seen)
    total_req = len(required)
    covered_edges = len(taken) + len(cmov_seen)
    total_edges = len(edges) + len(cmov_wanted)

    # Harness-First CEGAR admission gate: requires >=8 deterministic cases, real observable
    # behavior (mutation-checked by project.reject_control), and both parities on exercised trampolines.
    require(
        len(cases) >= 8 and visited_req > 0 and exercised_tramps <= tramp_hits and effect,
        "Insufficient CEGAR harness cases",
    )

    coverage = dict(
        cases=len(cases),
        instructions=total_req,
        visited=visited_req,
        branches=covered_edges,
        edges=total_edges,
        calls=call_count,
        targets=sorted(targets),
        arena_pages=sorted(ref.arena_pages),
        global_pages=sorted(ref.global_pages),
        indirect_slots=slots_meta,
        mock_slots=mocks_meta,
        discovered_fields=rel_fields,
        mode="cegar_differential",
    )
    if visited_req < total_req or covered_edges < total_edges:
        coverage["partial"] = True
    built.update(cases=cases, coverage=coverage)
    if "cases" in spec:
        require(built == spec, "Coverage changed")
    return built


def stress(image, spec, lib, count=128):
    """Heavy CEGAR differential fuzzing (128 Unicorn cases + optional native AVX2 burst)."""
    require("cases" in spec and "coverage" in spec, "Stress replay requires a materialized generation-16 fixture")
    ref = ReplayGuest(image, spec, None)
    rust = ReplayGuest(image, spec, lib)
    gs._setup_guest_from_spec(ref, spec)
    gs._setup_guest_from_spec(rust, spec)

    base_cases = spec["cases"]
    gp_types = [t for t in ref.sig["args"] if t not in FLOAT_BITS]
    fl_types = [t for t in ref.sig["args"] if t in FLOAT_BITS]
    rng = random.Random(0xCE6A716 ^ int(spec["address"]))
    tested = 0
    edge_ints = (0, 1, 2, 3, 4, 7, 8, 15, 16, 32, 64, 0xFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF)

    for i in range(count):
        src = base_cases[i % len(base_cases)]
        args = list(src["args"])
        for j, t in enumerate(gp_types):
            if t != "ptr" and rng.random() < 0.72:
                if is_arena_addr(args[j]):
                    continue
                pick = rng.random()
                if pick < 0.30:
                    args[j] = (args[j] + rng.choice((-2, -1, 0, 1, 2, 4))) & ((1 << INT_BITS[t]) - 1)
                elif pick < 0.55:
                    args[j] = rng.choice(edge_ints) & ((1 << INT_BITS[t]) - 1)
                else:
                    args[j] = rng.getrandbits(INT_BITS[t])
        floats = list(src["floats"])
        for j, t in enumerate(fl_types):
            if rng.random() < 0.72:
                floats[j] = gs._float_bits(t, i + 100, j + rng.randrange(16))
        writes = []
        for w in src["writes"]:
            addr, width, val = w[0], w[1], w[2]
            if width == 8 and (is_arena_addr(val) or TRAMPOLINE_BASE <= val < TRAMPOLINE_BASE + 0x200000):
                writes.append([addr, width, val])
            elif rng.random() < 0.45:
                if rng.random() < 0.4:
                    writes.append([addr, width, rng.choice(edge_ints) & ((1 << (8 * width)) - 1)])
                else:
                    writes.append([addr, width, rng.getrandbits(8 * width)])
            else:
                writes.append([addr, width, val])
        tramp_rets = {}
        for k, v in src["tramp_rets"].items():
            if isinstance(v, list):
                tramp_rets[k] = list(v)
            elif is_arena_addr(v):
                tramp_rets[k] = v
            elif rng.random() < 0.45:
                tramp_rets[k] = rng.choice((0, 1, 2, 0xFFFFFFFF, rng.getrandbits(32)))
            else:
                tramp_rets[k] = v
        case = dict(
            seed=160000 + i,
            zero_bg=(i % 3 == 0),
            global_mode=src["global_mode"],
            args=args,
            floats=floats,
            writes=writes,
            tramp_rets=tramp_rets,
        )
        if src.get("mock_out_writes"):
            case["mock_out_writes"] = {k2: [list(x) for x in v2] for k2, v2 in src["mock_out_writes"].items()}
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
                raise ValueError(_format_counterexample(ref, spec, case, label, a, b, f"differential fuzz {i}"))
        gs._check_stack_snaps(snaps1, snaps2, rust.event_stack_snaps, f"CEGAR stress mismatch in calls, fuzz {i}")
        tested += 1

    # Bonus: run native hardware AVX2/FMA differential burst when pure leaf / no mocks / no globals!
    native_tested = 0
    if (
        not spec["coverage"].get("mock_slots")
        and not spec["coverage"].get("indirect_slots")
        and not spec["contract"].get("intrinsics")
        and not spec["contract"].get("tls")
        and not spec["coverage"].get("global_pages")
        and len(spec.get("routines", {})) == 1
    ):
        try:
            if __package__:
                from . import native_runner
            else:
                import native_runner
            nres = native_runner.differential_fuzz_leaf(image, spec, lib, count=256)
            native_tested = nres.get("tested", 0)
        except ImportError:
            pass

    return dict(tested=tested, native_tested=native_tested, requested=count)


def mixed_replay(image, spec, replacements):
    require("cases" in spec and "coverage" in spec, "Mixed replay requires a materialized generation-16 fixture")
    require(replacements, "No Rust replacements selected")
    for rname in replacements:
        require(rname in spec["routines"], f"Unknown routine in spec: {rname}")

    ref = ReplayGuest(image, spec, None)
    mix = ReplayGuest(image, spec, None, replacements=replacements)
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
                raise ValueError(_format_counterexample(ref, spec, case, label, a, b, f"mixed replay case {i}"))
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
        generation=16,
        cases=len(spec["cases"]),
        replaced=sorted(replacements),
        entries=entries,
        calls=spec["coverage"]["calls"],
    )


def synthesize(image, name, size=None):
    if __package__:
        from . import cegar_harness
    else:
        import cegar_harness
    return cegar_harness.synthesize(image, name, size)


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
