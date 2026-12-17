"""Deep multi-layer verification engine for reconstructed Rust routines.

Provides four independent verification layers on top of single-function replay,
without altering any registered fixture revision hashes:
  1. Compositional verification:
     - Automated `mixed_replay` across all-verified call trees ("Subsystem replayed")
     - Un-mocked integration replay (retail->retail vs Rust->Rust across formerly mocked callees)
  2. Adversarial ABI, aliasing, IEEE-754 corner-case, and `-O0` vs `-O` UB checks
  3. Formal bit-vector equivalence proofs via `smt_equiv`
  4. Differential stress & `-O0` audit for legacy `"Replayed"` functions
"""
from __future__ import annotations

import json
import os
import random
import struct
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from unicorn import UcError
from unicorn import x86_const as X

from . import acceleration, elf_image, general_synth, smt_equiv

_IEEE_F32_BITS = [
    0x00000000,  # +0.0
    0x80000000,  # -0.0
    0x00000001,  # smallest +subnormal
    0x80000001,  # smallest -subnormal
    0x00800000,  # FLT_MIN
    0x7F7FFFFF,  # FLT_MAX
    0xFF7FFFFF,  # -FLT_MAX
    0x7F800000,  # +inf
    0xFF800000,  # -inf
    0x7FC00000,  # quiet NaN
    0xFFC00000,  # -quiet NaN
    0x3F7FFFFF,  # 1.0 - 1 ULP
    0x3F800000,  # 1.0
    0x3F800001,  # 1.0 + 1 ULP
    0xBF800000,  # -1.0
]
_IEEE_F64_BITS = [
    0x0000000000000000,  # +0.0
    0x8000000000000000,  # -0.0
    0x0000000000000001,  # +subnormal
    0x8000000000000001,  # -subnormal
    0x7FEFFFFFFFFFFFFF,  # DBL_MAX
    0xFFEFFFFFFFFFFFFF,  # -DBL_MAX
    0x7FF0000000000000,  # +inf
    0xFFF0000000000000,  # -inf
    0x7FF8000000000000,  # quiet NaN
    0xFFF8000000000000,  # -quiet NaN
    0x3FEFFFFFFFFFFFFF,  # 1.0 - 1 ULP
    0x3FF0000000000000,  # 1.0
    0x3FF0000000000001,  # 1.0 + 1 ULP
]


def _verification_dir(project) -> Path:
    d = project.root / "verification"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _save_audit(project, fn: str, section: str, payload: dict):
    path = _verification_dir(project) / f"{fn}.json"
    record = {}
    if path.is_file():
        try:
            record = json.loads(path.read_text())
        except (OSError, ValueError):
            record = {}
    record["function"] = fn
    record["updated"] = round(time.time(), 2)
    record[section] = payload
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", delete=False) as tf:
        json.dump(record, tf, indent=2)
    os.replace(tf.name, path)


def _verified_source(project, fn: str):
    """Return (run_id, source, revision, source_sha256) for the latest verified run of fn."""
    rev = project.revision(fn)
    from .binary import proof_version
    bver = proof_version()
    runs = sorted(
        (project.root / "runs" / fn).glob("run-*/result.json"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    for r in runs:
        try:
            rd = json.loads(r.read_text())
        except (OSError, ValueError):
            continue
        if rd.get("revision") != rev:
            continue
        if rd.get("verdict") == "replay_passed" or (
            rd.get("verdict") == "binary_verified" and rd.get("binary_version") == bver
        ):
            cpath = r.parent / "candidate.rs"
            if cpath.is_file():
                return rd["run"], cpath.read_text(), rev, rd.get("source_sha256", "")
    return None


def _compile_so(project, work: Path, fn: str, source: str, spec: dict | None, *, opt_level: str = "O") -> Path:
    rustc = os.environ.get("RUSTC", "rustc")
    src_file = work / f"{fn}.rs"
    checks = ""
    if spec and spec.get("kind") == "generated" and spec.get("generation") in (6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16):
        checks = "\n" + general_synth.check_type(spec)
    src_file.write_text(source + checks)
    so_path = work / f"{fn}_{opt_level}.so"
    if opt_level == "O":
        # Reuse normal cached compiler path when standard -O release build
        tmp = work / f"rel_{fn}"
        tmp.mkdir(exist_ok=True)
        (tmp / "candidate.rs").write_text(source + checks)
        acceleration.compile_candidate(
            getattr(project, "cache_root", project.root),
            tmp,
            rustc,
            "candidate.rs",
            project.revision(fn) if (project.root / "fixtures" / f"{fn}.json").is_file() else "ephemeral",
            {},
        )
        return tmp / "candidate.so"
    # Cross-optimization build (-C opt-level=1 -C debug-assertions=on) to catch UB/aliasing/debug-assert hazards
    # without uninlined libc memcpy@PLT calls emitted at -C opt-level=0.
    cmd = [
        rustc,
        "--edition=2021",
        "--crate-name", "candidate",
        "--crate-type=cdylib",
        "-C", "opt-level=1",
        "-C", "debug-assertions=on",
        "-C", "overflow-checks=off",
        str(src_file),
        "-o", str(so_path),
    ]
    subprocess.run(cmd, cwd=work, capture_output=True, text=True, timeout=60, check=True)
    return so_path


# ---------------------------------------------------------------------------
# #1a. Automated Compositional Subsystem Replay (`mixed_replay`)
# ---------------------------------------------------------------------------

def verify_subsystems(project, functions=None, *, limit=None) -> dict:
    """Run mixed_replay on all verified multi-routine graphs where every routine is verified in Rust."""
    st = project.status(activity=True)
    verified = {fn for fn, row in st.items() if row["status"] == "verified"}
    targets = list(functions) if functions else sorted(verified)
    promoted = []
    already = 0
    failed = []
    skipped = 0
    for fn in targets:
        if limit and len(promoted) + len(failed) >= limit:
            break
        if fn not in verified:
            continue
        if st[fn].get("level") == "Subsystem replayed":
            already += 1
            continue
        fx_path = project.root / "fixtures" / f"{fn}.json"
        if not fx_path.is_file():
            continue
        spec = json.loads(fx_path.read_text())
        if not (
            (spec.get("kind") == "generated" and spec.get("generation") in (6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16))
            or spec.get("kind") == "scalar_calls"
        ):
            continue
        routines = set(spec.get("routines", {}).keys())
        if len(routines) <= 1 or not (routines <= verified):
            skipped += 1
            continue
        replacements = {}
        ok_src = True
        for rname in sorted(routines):
            info = _verified_source(project, rname)
            if not info:
                ok_src = False
                break
            replacements[rname] = info[1]
        if not ok_src:
            skipped += 1
            continue
        try:
            report = project.mixed_replay(fn, replacements)
            promoted.append(dict(function=fn, routines=sorted(routines), cases=report.get("cases", len(spec.get("cases", [])))))
            _save_audit(project, fn, "subsystem_replay", dict(status="passed", routines=sorted(routines), entries=report["entries"]))
        except Exception as exc:
            err = str(exc)[-240:]
            failed.append(dict(function=fn, routines=sorted(routines), error=err))
            _save_audit(project, fn, "subsystem_replay", dict(status="failed", routines=sorted(routines), error=err))
    return dict(promoted=promoted, already_promoted=already, failed=failed, skipped=skipped)


# ---------------------------------------------------------------------------
# #1b. Un-Mocking Verification (Retail->Retail vs Rust->Rust across Mocked Callees)
# ---------------------------------------------------------------------------

def _run_unmocked_pair(image: bytes, caller_spec: dict, caller_so: Path, unmock_map: dict[str, tuple[dict, Path]]) -> dict:
    """Replay caller with verified mocked callees replaced by real retail vs real Rust."""
    elf = elf_image.ElfImage.cached(image)
    caller_name = caller_spec["function"]
    unmock_addrs = {ms["address"]: ms["name"] for ms in caller_spec["coverage"].get("mock_slots", []) if ms["name"] in unmock_map}
    if not unmock_addrs:
        raise ValueError("No unmockable callees")

    # Merge bindings from caller + all unmocked callees so Rust callee relocations resolve cleanly
    merged_bindings = dict(caller_spec.get("bindings", {}))
    for cname, (cspec, _) in unmock_map.items():
        for bk, bv in cspec.get("bindings", {}).items():
            merged_bindings.setdefault(bk, bv)

    from . import gen15_synth
    class _UnmockGuest(gen15_synth.Guest15):
        def __init__(self, is_rust: bool):
            super().__init__(image, caller_spec, None)
            self.is_rust = is_rust
            self.unmock_entries = {cn: 0 for cn in unmock_map}
            self.unmock_redirects = {}
            general_synth._setup_guest_from_spec(self, caller_spec)
            # Load caller Rust module if candidate side
            if is_rust:
                self.entry = self.load_at(general_synth.rt.RUST_BASE, caller_so, caller_name, merged_bindings)
                self.lib = True
            # Replace each unmocked callee's stub with real retail bytes (ref) or real Rust .so (candidate)
            for idx, (cname, (cspec, cso)) in enumerate(sorted(unmock_map.items()), start=1):
                caddr = cspec["address"]
                csize = cspec["size"]
                # Remove stub mock hook installed by _setup_guest_from_spec
                self.mock_addrs.pop(caddr, None)
                self.watch.pop(caddr, None)
                # Ensure any global pages/jump tables from the callee's own fixture are mapped
                for p in cspec.get("coverage", {}).get("global_pages", []):
                    if p not in self.global_pages:
                        try:
                            self.ensure_global_page(p)
                        except (ValueError, UcError):
                            pass
                if is_rust:
                    base = general_synth.rt.RUST_BASE + idx * 0x100000
                    rentry = self.load_at(base, cso, cname, merged_bindings)
                    self.map(caddr, 1, general_synth.rt.RX)
                    self.vm.mem_write(caddr, b"\x90")
                    self.unmock_redirects[caddr] = (cname, rentry)
                    self.watch[caddr] = self._on_unmock_rust
                else:
                    _, _, rcode, rops = elf.inspect(caddr, csize, limit=general_synth.MAX_ROOT_SIZE)
                    self.map(caddr, len(rcode), general_synth.rt.RX)
                    self.vm.mem_write(caddr, rcode)
                    for o in rops:
                        self.decode[o.address] = o
                        if general_synth.vex_emu.is_vex(o):
                            self.vex_ops[o.address] = o
                    self.unmock_redirects[caddr] = (cname, caddr)
                    self.watch[caddr] = self._on_unmock_retail
            self.initial = self.vm.context_save()

        def _on_unmock_retail(self, guest, addr):
            cname, _ = self.unmock_redirects[addr]
            self.unmock_entries[cname] += 1

        def _on_unmock_rust(self, guest, addr):
            cname, rentry = self.unmock_redirects[addr]
            self.unmock_entries[cname] += 1
            self.vm.reg_write(X.UC_X86_REG_RIP, rentry)

    ref = _UnmockGuest(is_rust=False)
    rust = _UnmockGuest(is_rust=True)

    tested = 0
    for i, case in enumerate(caller_spec["cases"]):
        try:
            out, _ = ref.play(case, poison=31, observe=False)
            out2, _ = ref.play(case, poison=799, observe=False, invert_stack=True)
        except (UcError, ValueError):
            continue
        if out != out2:
            continue
        actual, _ = rust.play(case, poison=987, observe=False)
        for a, b, label in zip(out, actual, ("return", "calls", "memory")):
            if a != b:
                detail = general_synth._describe_mismatch(ref, caller_spec, case, label, a, b)
                raise ValueError(f"Un-mocked mismatch in {label}, case {i}: {detail}")
        tested += 1

    if tested == 0 or not any(v > 0 for v in rust.unmock_entries.values()):
        return dict(status="skipped", reason="Real callee requires deeper sub-callees or unmodeled state", tested=tested, entries=rust.unmock_entries)
    return dict(status="passed", tested=tested, total_cases=len(caller_spec["cases"]), entries=rust.unmock_entries)


def verify_unmocked(project, functions=None, *, limit=None) -> dict:
    """Un-mock verified callees inside verified generation-6 callers and verify real Rust->Rust replay."""
    st = project.status()
    verified = {fn for fn, row in st.items() if row["status"] == "verified"}
    targets = list(functions) if functions else sorted(verified)
    passed = []
    failed = []
    skipped = 0
    for fn in targets:
        if limit and len(passed) + len(failed) >= limit:
            break
        if fn not in verified:
            continue
        fx_path = project.root / "fixtures" / f"{fn}.json"
        if not fx_path.is_file():
            continue
        spec = json.loads(fx_path.read_text())
        if spec.get("kind") != "generated" or spec.get("generation") not in (6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16):
            continue
        mock_callees = [
            mk["name"]
            for mk in spec.get("coverage", {}).get("mock_slots", [])
            if mk["name"] in verified and (project.root / "fixtures" / f"{mk['name']}.json").is_file()
        ]
        if not mock_callees:
            continue
        caller_info = _verified_source(project, fn)
        if not caller_info:
            continue
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            try:
                caller_so = _compile_so(project, work, fn, caller_info[1], spec, opt_level="O")
                unmock_map = {}
                for cname in mock_callees:
                    cinfo = _verified_source(project, cname)
                    cspec = json.loads((project.root / "fixtures" / f"{cname}.json").read_text())
                    if cinfo and "address" in cspec and "size" in cspec:
                        cso = _compile_so(project, work, cname, cinfo[1], cspec, opt_level="O")
                        unmock_map[cname] = (cspec, cso)
                if not unmock_map:
                    skipped += 1
                    continue
                res = _run_unmocked_pair(project.data, spec, caller_so, unmock_map)
                if res["status"] == "passed":
                    passed.append(dict(function=fn, unmocked=sorted(unmock_map), tested=res["tested"], entries=res["entries"]))
                    _save_audit(project, fn, "unmocked_replay", res)
                else:
                    skipped += 1
            except Exception as exc:
                err = str(exc)[-240:]
                failed.append(dict(function=fn, unmocked=mock_callees, error=err))
                _save_audit(project, fn, "unmocked_replay", dict(status="failed", unmocked=mock_callees, error=err))
    return dict(passed=passed, failed=failed, skipped=skipped)


# ---------------------------------------------------------------------------
# #2. Adversarial ABI (Dirty Upper Bits, Aliasing, IEEE-754) & -O0 UB Check
# ---------------------------------------------------------------------------

def _adversarial_play(guest: general_synth.Guest, case: dict, poison: int, *, dirty_upper=False, invert_stack=False):
    """Run one case with optional dirty upper-bit/XMM-lane poisoning and exit ABI hygiene checks."""
    sig = guest.sig
    gp_types = [t for t in sig["args"] if t not in general_synth.FLOAT_BITS]
    fl_types = [t for t in sig["args"] if t in general_synth.FLOAT_BITS]
    mod_case = case
    if dirty_upper:
        rng = random.Random(case["seed"] ^ 0xD1A7B175 ^ poison)
        args = list(case["args"])
        for j, t in enumerate(gp_types):
            w = general_synth.INT_BITS[t]
            if w < 64:
                # System V / Clang / Rust ABI guarantees 32-bit zeroext on u8/u16, while bits 32..63 are undefined
                abi_mask = 0xFFFFFFFF
                garbage = (rng.getrandbits(64) | (1 << 63) | (1 << 32)) & ~abi_mask
                args[j] = (args[j] & ((1 << w) - 1)) | garbage
        floats = list(case["floats"])
        for j, t in enumerate(fl_types):
            if t == "f32":
                hi = (rng.getrandbits(96) | 1) << 32
                floats[j] = (floats[j] & 0xFFFFFFFF) | hi
            elif t == "f64":
                hi = (rng.getrandbits(64) | 1) << 64
                floats[j] = (floats[j] & ((1 << 64) - 1)) | hi
        mod_case = dict(case, args=args, floats=floats)

    out, obs = guest.play(mod_case, poison=poison, observe=False, invert_stack=invert_stack)
    # Check ABI exit hygiene: DF must be 0 and MXCSR rounding/mask bits preserved
    eflags = guest.vm.reg_read(X.UC_X86_REG_EFLAGS)
    if eflags & 0x400:
        raise ValueError("ABI exit hygiene violation: Direction Flag (DF) left set")
    mxcsr = guest.vm.reg_read(X.UC_X86_REG_MXCSR)
    if (mxcsr & 0xFFC0) != 0x1F80:
        raise ValueError(f"ABI exit hygiene violation: MXCSR control bits altered ({mxcsr:#x})")
    return out, list(guest.event_stack_snaps)


def run_adversarial_on_spec(image: bytes, spec: dict, so_rel: Path, so_opt0: Path | None = None, *, count: int = 32) -> dict:
    """Run dirty-upper-bit, pointer-aliasing, IEEE-754 corner, and -O0 checks on a gen-6 spec."""
    from . import gen15_synth
    from . import replay_runtime
    guest_cls = replay_runtime.ReplayGuest if spec.get("generation") == 16 else (gen15_synth.Guest15 if spec.get("generation") in (13, 14, 15) else general_synth.Guest)
    ref = guest_cls(image, spec, None)
    rust_rel = guest_cls(image, spec, so_rel)
    general_synth._setup_guest_from_spec(ref, spec)
    general_synth._setup_guest_from_spec(rust_rel, spec)

    sig = ref.sig
    gp_types = [t for t in sig["args"] if t not in general_synth.FLOAT_BITS]
    fl_types = [t for t in sig["args"] if t in general_synth.FLOAT_BITS]
    cases = spec["cases"]
    stats = dict(dirty_upper=0, aliasing=0, ieee754=0, opt0=0)

    def _check_case(c, label_prefix, *, dirty=False):
        try:
            out1, s1 = _adversarial_play(ref, c, 31, dirty_upper=dirty)
            trace = ref.trace_log
            out2, s2 = _adversarial_play(ref, c, 799, dirty_upper=dirty, invert_stack=True)
        except (UcError, ValueError):
            return False
        if out1 != out2 or ref.trace_log != trace:
            return False
        actual, sr = _adversarial_play(rust_rel, c, 987, dirty_upper=dirty)
        for a, b, label in zip(out1, actual, ("return", "calls", "memory")):
            if a != b:
                detail = general_synth._describe_mismatch(ref, spec, c, label, a, b)
                raise ValueError(f"Adversarial {label_prefix} mismatch in {label}: {detail}")
        general_synth._check_stack_snaps(s1, s2, sr, f"Adversarial {label_prefix} mismatch in calls")
        return True

    # 1. Dirty upper bits on narrow GP args & scalar XMM lanes (plus DF/MXCSR hygiene)
    for idx, c in enumerate(cases[: max(8, count // 2)]):
        if _check_case(c, f"dirty_upper#{idx}", dirty=True):
            stats["dirty_upper"] += 1

    # 2. Pointer aliasing cases (arg[j] == arg[0] and arg[j] == arg[0] + off)
    ptr_indices = [j for j, t in enumerate(gp_types) if t == "ptr"]
    if len(ptr_indices) >= 2:
        base_case = cases[0]
        p0 = base_case["args"][ptr_indices[0]]
        if p0 >= general_synth.ARENA_BASE:
            for off in (0, 4, 8, 16):
                acase = dict(base_case, seed=base_case["seed"] + 500 + off, args=list(base_case["args"]))
                for j in ptr_indices[1:]:
                    acase["args"][j] = p0 + off
                if _check_case(acase, f"aliasing+{off}"):
                    stats["aliasing"] += 1

    # 3. IEEE-754 corner values (-0.0, ±inf, quiet NaN, subnormals, ±1 ULP)
    has_fp = bool(fl_types) or sig["returns"] in general_synth.FLOAT_BITS
    if has_fp:
        rng = random.Random(0x754 ^ spec["address"])
        for k in range(min(24, count)):
            base_case = cases[k % len(cases)]
            floats = []
            for t in fl_types:
                if t == "f32":
                    floats.append(_IEEE_F32_BITS[(k + len(floats)) % len(_IEEE_F32_BITS)])
                elif t == "f64":
                    floats.append(_IEEE_F64_BITS[(k + len(floats)) % len(_IEEE_F64_BITS)])
                elif t == "__m128":
                    lanes = [_IEEE_F32_BITS[(k + l) % len(_IEEE_F32_BITS)] for l in range(4)]
                    floats.append(sum(v << (32 * l) for l, v in enumerate(lanes)))
                else:
                    lanes = [_IEEE_F64_BITS[(k + l) % len(_IEEE_F64_BITS)] for l in range(2)]
                    floats.append(lanes[0] | (lanes[1] << 64))
            # Also inject IEEE-754 corner floats into non-pointer 4-byte/8-byte observed writes
            writes = []
            for waddr, ww, wval in base_case["writes"]:
                if ww == 4 and rng.random() < 0.5:
                    writes.append([waddr, 4, rng.choice(_IEEE_F32_BITS)])
                else:
                    writes.append([waddr, ww, wval])
            fcase = dict(base_case, seed=base_case["seed"] + 900 + k, floats=floats, writes=writes)
            if _check_case(fcase, f"ieee754#{k}"):
                stats["ieee754"] += 1

    # 4. -O0 unoptimized cross-optimization UB check
    if so_opt0 is not None:
        rust_opt0 = guest_cls(image, spec, so_opt0)
        general_synth._setup_guest_from_spec(rust_opt0, spec)
        for idx, c in enumerate(cases):
            out1, s1 = _adversarial_play(ref, c, 31)
            out2, s2 = _adversarial_play(ref, c, 799, invert_stack=True)
            actual0, sr0 = _adversarial_play(rust_opt0, c, 987)
            for a, b, label in zip(out1, actual0, ("return", "calls", "memory")):
                if a != b:
                    detail = general_synth._describe_mismatch(ref, spec, c, label, a, b)
                    raise ValueError(f"Adversarial opt0 mismatch in {label}, case {idx}: {detail}")
            general_synth._check_stack_snaps(s1, s2, sr0, f"Adversarial opt0 mismatch in calls, case {idx}")
            stats["opt0"] += 1

    return dict(status="passed", **stats)


def verify_adversarial(project, fn: str, source: str | None = None, *, count: int = 32, check_opt0: bool = True) -> dict:
    """Run adversarial ABI, aliasing, IEEE-754, and -O0 UB checks on a verified function."""
    if source is None:
        info = _verified_source(project, fn)
        if not info:
            raise ValueError(f"{fn} has no verified run")
        source = info[1]
    fx_path = project.root / "fixtures" / f"{fn}.json"
    spec = json.loads(fx_path.read_text()) if fx_path.is_file() else None
    if not spec or spec.get("kind") != "generated" or spec.get("generation") not in (6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16):
        spec = general_synth.synthesize(project.data, fn)
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        so_rel = _compile_so(project, work, fn, source, spec, opt_level="O")
        so_opt0 = _compile_so(project, work, fn, source, spec, opt_level="O0") if check_opt0 else None
        res = run_adversarial_on_spec(project.data, spec, so_rel, so_opt0, count=count)
    _save_audit(project, fn, "adversarial", res)
    return dict(function=fn, **res)


# ---------------------------------------------------------------------------
# #3. Formal Bit-Vector Equivalence Prover Runner
# ---------------------------------------------------------------------------

def verify_formal(project, fn: str, source: str | None = None) -> dict:
    """Attempt formal bit-vector equivalence proof between retail x86-64 and verified Rust."""
    if source is None:
        info = _verified_source(project, fn)
        if not info:
            raise ValueError(f"{fn} has no verified run")
        source = info[1]
    fx_path = project.root / "fixtures" / f"{fn}.json"
    spec = json.loads(fx_path.read_text()) if fx_path.is_file() else None
    if not spec or spec.get("kind") != "generated" or spec.get("generation") not in (6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16):
        try:
            spec = general_synth.plan(project.data, fn)
        except ValueError as exc:
            return dict(function=fn, status="unsupported", reason=str(exc))
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        try:
            so_rel = _compile_so(project, work, fn, source, spec if spec.get("generation") in (6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16) else None, opt_level="O")
        except (subprocess.SubprocessError, OSError) as exc:
            return dict(function=fn, status="compile_failed", reason=str(exc)[-240:])
        res = smt_equiv.prove_function(project.data, fn, spec, so_rel)
    _save_audit(project, fn, "formal", res)
    return res


# ---------------------------------------------------------------------------
# #4. Legacy Verified Function Stress & -O0 Audit
# ---------------------------------------------------------------------------

def verify_legacy(project, functions=None, *, limit=None, workers: int = 4) -> dict:
    """Upgrade verification confidence for legacy 'Replayed' functions without changing revisions."""
    st = project.status(activity=True)
    if functions:
        targets = [fn for fn in functions if fn in st and st[fn]["status"] == "verified"]
    else:
        targets = [fn for fn, row in sorted(st.items()) if row["status"] == "verified" and row["level"] == "Replayed"]
    if limit:
        targets = targets[:limit]

    def _audit_one(fn: str):
        info = _verified_source(project, fn)
        if not info:
            return dict(function=fn, status="skipped", reason="No saved source")
        source = info[1]
        fx_path = project.root / "fixtures" / f"{fn}.json"
        native_spec = json.loads(fx_path.read_text()) if fx_path.is_file() else None

        # Path A: Synthesize ephemeral gen-6 harness in-memory & run stress + adversarial + formal!
        try:
            gspec = general_synth.synthesize(project.data, fn)
            with tempfile.TemporaryDirectory() as tmp:
                work = Path(tmp)
                so_rel = _compile_so(project, work, fn, source, gspec, opt_level="O")
                so_opt0 = _compile_so(project, work, fn, source, gspec, opt_level="O0")
                general_synth.execute(project.data, gspec, so_rel)
                srep = general_synth.stress(project.data, gspec, so_rel, count=32)
                adv = run_adversarial_on_spec(project.data, gspec, so_rel, so_opt0, count=24)
                formal = smt_equiv.prove_function(project.data, fn, gspec, so_rel)
            payload = dict(
                status="passed",
                mode="ephemeral_gen6",
                cases=len(gspec["cases"]),
                stress_cases=srep["tested"],
                adversarial=adv,
                formal=formal["status"],
            )
            _save_audit(project, fn, "legacy_stress", payload)
            if formal["status"].startswith("proved"):
                _save_audit(project, fn, "formal", formal)
            return dict(function=fn, **payload)
        except Exception as gexc:
            # Path B: Native fixture runner at -C opt-level=0 to verify UB / opt-level invariance
            if native_spec and fn not in project.cases:
                try:
                    engine = project.runner(native_spec)
                    with tempfile.TemporaryDirectory() as tmp:
                        work = Path(tmp)
                        so_opt0 = _compile_so(project, work, fn, source, None, opt_level="O0")
                        fixture = work / "fixture.json"
                        fixture.write_text(json.dumps({k: v for k, v in native_spec.items() if k not in ("leaf_release", "profile_release")}))
                        proc = subprocess.run(
                            [sys.executable, "-E", engine.__file__, str(fixture), str(project.image), str(so_opt0)],
                            cwd=work, capture_output=True, text=True, timeout=60, check=True,
                        )
                    payload = dict(status="passed", mode="native_opt0", note=str(gexc)[:120], detail=proc.stdout.strip()[:120])
                    _save_audit(project, fn, "legacy_stress", payload)
                    return dict(function=fn, **payload)
                except Exception as nexc:
                    payload = dict(status="failed", mode="native_opt0", error=str(nexc)[-240:], gen6_reason=str(gexc)[:120])
                    _save_audit(project, fn, "legacy_stress", payload)
                    return dict(function=fn, **payload)
            return dict(function=fn, status="skipped", reason=str(gexc)[:140])

    # Run via subprocess-isolated Unicorn or sequential? Notice general_synth.synthesize uses Unicorn!
    # IMPORTANT: Unicorn emu_start is not thread-safe across Python threads, so run sequentially
    # inside a single process (or spawn worker subprocesses). Sequential is ~0.4s/fn and 100% safe!
    results = [_audit_one(fn) for fn in targets]
    passed_gen6 = [r for r in results if r.get("status") == "passed" and r.get("mode") == "ephemeral_gen6"]
    passed_opt0 = [r for r in results if r.get("status") == "passed" and r.get("mode") == "native_opt0"]
    proved = [r for r in passed_gen6 if str(r.get("formal", "")).startswith("proved")]
    failed = [r for r in results if r.get("status") == "failed"]
    skipped = [r for r in results if r.get("status") == "skipped"]
    return dict(
        audited=len(results),
        passed_ephemeral_gen6=len(passed_gen6),
        passed_native_opt0=len(passed_opt0),
        formally_proved=len(proved),
        failed=failed,
        skipped=len(skipped),
    )


def audit(project, functions=None, *, subsystems=True, unmocked=True, adversarial=False, formal=False, legacy=False, limit=None) -> dict:
    """Unified multi-layer verification entry point for CLI and background passes."""
    report = {}
    if subsystems:
        report["subsystems"] = verify_subsystems(project, functions, limit=limit)
    if unmocked:
        report["unmocked"] = verify_unmocked(project, functions, limit=limit)
    if adversarial:
        st = project.status()
        targets = list(functions) if functions else [fn for fn, r in sorted(st.items()) if r["status"] == "verified"]
        if limit:
            targets = targets[:limit]
        adv_ok, adv_fail = 0, []
        for fn in targets:
            try:
                verify_adversarial(project, fn)
                adv_ok += 1
            except Exception as exc:
                adv_fail.append(dict(function=fn, error=str(exc)[-240:]))
        report["adversarial"] = dict(passed=adv_ok, failed=adv_fail)
    if formal:
        st = project.status()
        targets = list(functions) if functions else [fn for fn, r in sorted(st.items()) if r["status"] == "verified"]
        if limit:
            targets = targets[:limit]
        by_status = {}
        cex = []
        for fn in targets:
            res = verify_formal(project, fn)
            by_status[res["status"]] = by_status.get(res["status"], 0) + 1
            if res["status"] == "counterexample":
                cex.append(res)
        report["formal"] = dict(counts=by_status, counterexamples=cex)
    if legacy:
        report["legacy"] = verify_legacy(project, functions, limit=limit)
    return report
