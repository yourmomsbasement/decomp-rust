"""Generation-8 deterministic replay synthesis with verified PS4/ELF memory intrinsics.

Builds on gen7_synth (generation 7) and general_synth (generation 6) without
modifying either — guaranteeing zero revision drift on all existing fixtures —
while resolving cryptographically verified PS4 NID PLT stubs (memcpy, memset,
memmove, memcmp, strlen, __stack_chk_fail) and executing pure memory/string
intrinsics transparently on both retail and Rust candidate code.
"""
import json
import random
import sys
import threading
from pathlib import Path

from unicorn import UcError, x86_const as X

if __package__:
    from . import elf_image, family_runtime as rt, gen7_synth as g7, general_synth as gs, ps4_nids, vex_emu
else:
    import elf_image, family_runtime as rt, gen7_synth as g7, general_synth as gs, ps4_nids, vex_emu

modules = (sys.modules[__name__], ps4_nids, g7, gs, vex_emu, elf_image, rt)

ARENA_BASE = gs.ARENA_BASE
OBJ_STRIDE = gs.OBJ_STRIDE
MAX_OBJECTS = gs.MAX_OBJECTS
TRAMPOLINE_BASE = gs.TRAMPOLINE_BASE
INTRINSIC_STUB_BASE = 0x39020000
INT_BITS = gs.INT_BITS
FLOAT_BITS = gs.FLOAT_BITS
MAX_ROOT_SIZE = gs.MAX_ROOT_SIZE
require = gs.require
negative = gs.negative
check_type = gs.check_type

PURE_MEM_INTRINSICS = ("memcpy", "memset", "memmove", "memcmp", "bcmp", "strlen")
_PLAN_LOCK = threading.Lock()


def plan(image, name, size=None, *, force_mock=()):
    """Plan a generation-8 fixture with verified PS4 NID PLT intrinsics resolved."""
    elf = elf_image.ElfImage.cached(image)
    nid_imports = ps4_nids.resolve_plt_imports(image)
    with _PLAN_LOCK:
        orig_import_name = elf.import_name
        if nid_imports:
            def _patched_import_name(addr):
                return orig_import_name(addr) or nid_imports.get(addr)
            elf.import_name = _patched_import_name
        try:
            spec = gs.plan(image, name, size, force_mock=force_mock)
        finally:
            elf.import_name = orig_import_name
    spec["generation"] = 8
    return spec


class Guest8(g7.Guest7):
    """Extended Guest7 with transparent memory/string intrinsic execution and candidate libc stub linking."""

    def __init__(self, image, spec, lib=None, *, replacements=None):
        # Provide bindings for LLVM-emitted libc intrinsics (memcpy/memset/memmove/memcmp/bcmp/strlen)
        # as well as retail PLT intrinsic names so both Rust copy_nonoverlapping/[0;N] and extern calls link.
        extra_bindings = dict(spec.get("bindings", {}))
        existing_by_kind = {}
        for iname, iinfo in spec["contract"].get("intrinsics", {}).items():
            existing_by_kind[iinfo["kind"]] = iinfo["address"]
            extra_bindings.setdefault(iname, iinfo["address"])
            extra_bindings.setdefault(f"func_{iinfo['address']:08X}", iinfo["address"])
        extra_stubs = {}
        for idx, kind in enumerate(PURE_MEM_INTRINSICS):
            if kind in existing_by_kind:
                extra_bindings.setdefault(kind, existing_by_kind[kind])
            else:
                stub_addr = INTRINSIC_STUB_BASE + idx * 0x100
                extra_bindings.setdefault(kind, stub_addr)
                extra_stubs[stub_addr] = kind
        if "bcmp" not in existing_by_kind and "memcmp" in existing_by_kind:
            extra_bindings["bcmp"] = existing_by_kind["memcmp"]
        patched_spec = dict(spec, bindings=extra_bindings)
        self._extra_intrinsic_stubs = extra_stubs
        super().__init__(image, patched_spec, lib, replacements=replacements)
        # Map fallback stub addresses for any LLVM-emitted libc intrinsics not already in spec["contract"]["intrinsics"]
        for stub_addr, kind in self._extra_intrinsic_stubs.items():
            if stub_addr not in self.intrinsic_addrs:
                self.map(stub_addr, 0x100, rt.RX)
                self.vm.mem_write(stub_addr, b"\xc3")
                self.intrinsic_addrs[stub_addr] = kind
                self.watch[stub_addr] = self._on_intrinsic
        # Re-save initial VM context with fallback stubs mapped
        self.initial = self.vm.context_save()

    def _ensure_span(self, addr, length):
        """Auto-map touched arena or ELF pages during discovery so multi-page memcpy/memset succeed."""
        if not self.observe_detail or length <= 0:
            return
        end = addr + length - 1
        p = addr & ~4095
        end_p = end & ~4095
        while p <= end_p:
            if ARENA_BASE <= p < ARENA_BASE + MAX_OBJECTS * OBJ_STRIDE:
                if p not in self.arena_pages:
                    self.ensure_arena_page(p)
            elif p >= 0x1000 and self.elf.find_segment(p, 1) is not None:
                if p not in self.global_pages and (self.uses_tls or not self.elf.is_tls(p, 4096)):
                    self.ensure_global_page(p)
            p += 4096

    def _on_intrinsic(self, guest, addr):
        require(self.vm.reg_read(X.UC_X86_REG_RSP) % 8 == 0, "Intrinsic stack alignment")
        kind = self.intrinsic_addrs[addr]
        rdi = self.vm.reg_read(X.UC_X86_REG_RDI)
        rsi = self.vm.reg_read(X.UC_X86_REG_RSI)
        rdx = self.vm.reg_read(X.UC_X86_REG_RDX)
        if kind == "memset":
            require(rdx <= 65536, "Oversize memset")
            if rdx:
                self._ensure_span(rdi, rdx)
                self.vm.mem_write(rdi, bytes([rsi & 0xFF]) * rdx)
            ret = rdi
        elif kind in ("memcpy", "memmove"):
            require(rdx <= 65536, f"Oversize {kind}")
            if rdx:
                self._ensure_span(rsi, rdx)
                self._ensure_span(rdi, rdx)
                buf = bytes(self.vm.mem_read(rsi, rdx))
                self.vm.mem_write(rdi, buf)
            ret = rdi
        elif kind in ("memcmp", "bcmp"):
            require(rdx <= 65536, f"Oversize {kind}")
            if rdx:
                self._ensure_span(rdi, rdx)
                self._ensure_span(rsi, rdx)
            a = bytes(self.vm.mem_read(rdi, rdx)) if rdx else b""
            b = bytes(self.vm.mem_read(rsi, rdx)) if rdx else b""
            ret = 0
            for x, y in zip(a, b):
                if x != y:
                    ret = (x - y) & 0xFFFFFFFF
                    break
        elif kind == "strlen":
            self._ensure_span(rdi, 1)
            n = 0
            while n < 4096:
                if ((rdi + n) & 4095) == 0:
                    self._ensure_span(rdi + n, 1)
                if self.vm.mem_read(rdi + n, 1)[0] == 0:
                    break
                n += 1
            ret = n
        else:
            raise ValueError(f"Unsupported intrinsic {kind}")
        # Pure memory/string intrinsics are transparent: their effects are verified via
        # memory snapshots, return values, and downstream external calls, so retail call memcpy
        # and Rust copy_nonoverlapping / [0; N] / inlined loops are semantically equivalent.
        self.vm.reg_write(X.UC_X86_REG_RAX, ret & ((1 << 64) - 1))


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

    ref = Guest8(image, built, None)
    if "cases" in spec:
        cov = spec["coverage"]
        gs._setup_guest_from_spec(ref, spec)
        cases = spec["cases"]
        slots_meta = cov["indirect_slots"]
        mocks_meta = cov.get("mock_slots", [])
        rel_fields = cov.get("discovered_fields", [])
    else:
        cases, slots, rel_fields = g7.discover7(ref, built, required, edges, cmov_wanted)
        slots_meta = [dict(id=k, widths=sl["widths"]) for k, sl in enumerate(slots) if sl.get("kind", "indirect") == "indirect"]
        mocks_meta = [
            dict(id=k, name=sl["name"], address=sl["addr"], widths=sl["widths"], is_import=sl.get("is_import", False))
            for k, sl in enumerate(slots)
            if sl.get("kind") == "mock"
        ]

    rust = None
    if lib:
        rust = Guest8(image, built, lib)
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
    """Post-pass deterministic differential stress fuzzing for generation-8 fixtures."""
    require("cases" in spec and "coverage" in spec, "Stress replay requires a materialized generation-8 fixture")
    ref = Guest8(image, spec, None)
    rust = Guest8(image, spec, lib)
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
    """Compositional replay for generation-8 fixtures with selected routines replaced by Rust .so files."""
    require("cases" in spec and "coverage" in spec, "Mixed replay requires a materialized generation-8 fixture")
    require(replacements, "No Rust replacements selected")
    for rname in replacements:
        require(rname in spec["routines"], f"Unknown routine in spec: {rname}")

    ref = Guest8(image, spec, None)
    mix = Guest8(image, spec, None, replacements=replacements)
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
        generation=8,
        cases=len(spec["cases"]),
        replaced=sorted(replacements),
        entries=entries,
        calls=spec["coverage"]["calls"],
    )


def synthesize(image, name, size=None):
    spec = plan(image, name, size)
    callees = tuple(sorted(k for k in spec["routines"] if k != name))
    if callees and ((spec.get("size") or 0) > 512 or len(callees) >= 4):
        spec = plan(image, name, size, force_mock=callees)
        return execute(image, spec)
    try:
        return execute(image, spec)
    except ValueError as exc:
        if (
            str(exc) in ("Insufficient replay coverage", "Unmodeled entry state")
            and callees
            and not spec["contract"].get("force_mock")
        ):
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
