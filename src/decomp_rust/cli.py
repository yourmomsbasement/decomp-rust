"""Local Rust behavior project, replay judge and agent tools."""
import argparse
import hashlib
import json
import os
import platform
import subprocess
import sys
import tempfile
import threading
import uuid
import time
from pathlib import Path

from . import authored, call_fixture, internal_fixture

FIXTURES = Path(__file__).with_name("fixtures")
REFERENCE = "614c3949a11a2bb3504207159cabbef492af1b9d"
# Title-specific fixtures are kept locally and not distributed; a fresh clone has none.
_CASES_FILE = FIXTURES / "second-son.json"
CASES = json.loads(_CASES_FILE.read_text()) if _CASES_FILE.is_file() else {}

_FILE_SHA_CACHE = {}
_REVISION_CACHE = {}
_STATUS_CACHE = {}
_MOD_STAT_CACHE = {}
_STATUS_SNAP_CACHE = {}
_STATUS_SNAP_LOCK = threading.RLock()


def _patch_status_snap(root: Path, function: str, status_val: str | None = None, run_id: str | None = None) -> None:
    """Update cached status snapshots (both activity=False and activity=True) in O(1)
    instead of forcing a full 21k-file directory re-scan on every registration or verification."""
    root_s = str(root)
    now_ms = int(time.time() * 1000)
    with _STATUS_SNAP_LOCK:
        for (rk, activity), snap in list(_STATUS_SNAP_CACHE.items()):
            if rk != root_s:
                continue
            _ts, data = snap
            if status_val == "open":
                if activity:
                    data.setdefault(
                        function,
                        {
                            "status": "open",
                            "verified_runs": [],
                            "level": "Open",
                            "attempts": 0,
                            "latest_verdict": None,
                            "matched_at": 0,
                        },
                    )
                else:
                    data.setdefault(function, {"status": "open", "verified_runs": []})
            elif status_val == "verified":
                cur = data.get(function)
                runs = list(cur["verified_runs"]) if cur else []
                if run_id and run_id not in runs:
                    runs.append(run_id)
                if activity:
                    item = dict(cur) if cur else {
                        "status": "verified",
                        "verified_runs": runs,
                        "level": "Replayed",
                        "attempts": 0,
                        "latest_verdict": "replay_passed",
                        "matched_at": now_ms,
                    }
                    item["status"] = "verified"
                    item["verified_runs"] = runs
                    if item.get("level", "Open") == "Open":
                        item["level"] = "Replayed"
                    item["attempts"] = int(item.get("attempts", 0)) + 1
                    item["latest_verdict"] = "replay_passed"
                    item["matched_at"] = now_ms
                    data[function] = item
                else:
                    data[function] = {"status": "verified", "verified_runs": runs}
            elif status_val == "failed":
                cur = data.get(function)
                if activity and cur is not None:
                    item = dict(cur)
                    item["attempts"] = int(item.get("attempts", 0)) + 1
                    data[function] = item
            else:
                _STATUS_SNAP_CACHE.pop((rk, activity), None)


def _mod_stat(mp: Path):
    now = time.monotonic()
    k = str(mp)
    cached = _MOD_STAT_CACHE.get(k)
    if cached and (now - cached[0]) < 2.0:
        return cached[1]
    st = mp.stat()
    val = (st.st_mtime_ns, st.st_size)
    _MOD_STAT_CACHE[k] = (now, val)
    return val


def _file_sha(path: Path) -> str:
    p = str(path)
    st = path.stat()
    key = (st.st_mtime_ns, st.st_size)
    cached = _FILE_SHA_CACHE.get(p)
    if cached and cached[0] == key:
        return cached[1]
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if len(_FILE_SHA_CACHE) > 2048:
        _FILE_SHA_CACHE.clear()
    _FILE_SHA_CACHE[p] = (key, digest)
    return digest


def _dir_sig(path: Path):
    try:
        st = path.stat()
        return (st.st_mtime_ns, st.st_nlink, st.st_size)
    except OSError:
        return None


def fixture_runner(spec):
    if spec.get("kind")=="generated":
        if spec.get("synthesis"):
            if spec.get("generation")==17:
                from . import gen17_runner
                return gen17_runner
            if spec.get("generation")==16:
                from . import replay_runtime
                return replay_runtime
            if spec.get("generation")==15:
                from . import gen15_synth
                return gen15_synth
            if spec.get("generation")==14:
                from . import gen14_synth
                return gen14_synth
            if spec.get("generation")==13:
                from . import gen13_synth
                return gen13_synth
            if spec.get("generation")==12:
                from . import gen12_synth
                return gen12_synth
            if spec.get("generation")==11:
                from . import gen11_synth
                return gen11_synth
            if spec.get("generation")==10:
                from . import gen10_synth
                return gen10_synth
            if spec.get("generation")==9:
                from . import gen9_synth
                return gen9_synth
            if spec.get("generation")==8:
                from . import gen8_synth
                return gen8_synth
            if spec.get("generation")==7:
                from . import gen7_synth
                return gen7_synth
            if spec.get("generation")==6:
                from . import general_synth
                return general_synth
            if spec.get("generation")==5:
                from . import layout_runner
                return layout_runner
            if spec.get("generation")==4:
                from . import synth_v4
                return synth_v4
            if spec.get("generation")==3:
                from . import synth_v3
                return synth_v3
            if spec.get("generation")==2:
                from . import synth_v2
                return synth_v2
            from . import synth_runner
            return synth_runner
        if spec.get("tls_tail"):
            from . import tls_runner
            return tls_runner
        from . import generated_runner
        return generated_runner
    if spec.get("kind")=="routed":
        if spec.get("abi_version"):
            from . import abi_runner
            return abi_runner
        if spec.get("frame_version"):
            from . import frame_runner
            return frame_runner
        from . import routed_fixture
        return routed_fixture
    if spec.get("kind")=="scalar_calls":
        from . import scalar_fixture
        return scalar_fixture
    if spec.get("kind")=="c_donor_diff":
        from . import c_donor_diff
        return c_donor_diff
    if spec.get("kind")=="native_diff_v2":
        from . import native_diff_v2
        return native_diff_v2
    return {"direct_calls":call_fixture, "internal_calls":internal_fixture}.get(spec.get("kind"), authored)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def inspect_large_body(image,function,size):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    address=int(function[5:],16)
    if address+size>0xcc55b8:
        raise ValueError("Outside the pinned ELF text segment")
    code=image[0x4000+address:0x4000+address+size]
    ops=list(Cs(CS_ARCH_X86,CS_MODE_64).disasm(code,address))
    if sum(i.size for i in ops)!=size:
        raise ValueError("Incomplete instruction sequence")
    return code,ops


def initialize(root, image):
    image = image.resolve(strict=True)
    data = image.read_bytes()
    digest = hashlib.sha1(data).hexdigest()
    is_second_son = digest == REFERENCE
    if not is_second_son:
        from . import elf_image
        elf = elf_image.ElfImage(data)
    root.mkdir(parents=True, exist_ok=True)
    cfg = {"image": str(image), "reference_sha1": digest}
    if not is_second_son:
        cfg["profile"] = "generic"
    # Publish a complete config atomically without replacing an existing project.
    with tempfile.NamedTemporaryFile(dir=root, mode="w") as temp:
        json.dump(cfg, temp)
        temp.flush()
        os.link(temp.name, root / "project.json")
    if is_second_son:
        return {"project": str(root), "profile": "Second Son", "registered": len(CASES)}
    return {"project": str(root), "profile": "generic", "functions": len(elf.functions()), "registered": 0}


from .tooler import Tooler, runner as released_runner


class Project:
    def __init__(self, root):
        self.root = root.resolve()
        os.environ.setdefault("DECOMP_PROJECT_ROOT", str(self.root))
        self.tooler = Tooler(self)
        self.leaf_release = None
        cfg = json.loads((root / "project.json").read_text())
        self.image = Path(cfg["image"])
        self.data = self.image.read_bytes()
        self.reference_sha1 = cfg.get("reference_sha1", REFERENCE)
        self.is_second_son = self.reference_sha1 == REFERENCE
        self.cases = CASES if self.is_second_son else {}
        if hashlib.sha1(self.data).hexdigest() != self.reference_sha1:
            raise ValueError("Reference image differs from the registered build")

    def c_donors(self, function: str) -> dict:
        """Read matched C and build evidence for a function and its direct retail callees."""
        from .c_matches import donors
        return donors(self,function)

    def inspect(self, function: str, size: int | None = None) -> dict:
        """Inspect an unregistered retail body. Supply its symbol and optional byte size through ret."""
        if not self.is_second_son or size is None:
            from . import elf_image
            elf = elf_image.ElfImage.cached(self.data)
            _, canonical, body, ins = elf.inspect(function, size, limit=65536)
            return dict(function=canonical, body_sha256=sha(body), assembly=[f"{i.address:08x} {i.mnemonic} {i.op_str}" for i in ins])
        # Inspection alone does not execute code. Keep the native leaf execution
        # limits independent of the read-only disassembly limit.
        if not authored.NAME.fullmatch(function) or type(size)!=int or not 0<size<=65536:
            raise ValueError("Expected a function symbol and 1–65536 code bytes")
        body, ins = authored.decode(self.data,function,size) if size<=512 else inspect_large_body(self.data,function,size)
        return dict(function=function, body_sha256=sha(body), assembly=[f"{i.address:08x} {i.mnemonic} {i.op_str}" for i in ins])

    def create_fixture(self, function: str, size: int, buffer_bytes: int, argument: str,
                       returns: str, inputs: list[int | list[int | None]]) -> dict:
        """Register a fixed-offset leaf or a pinned caller with explicit argument cases."""
        if function in self.cases:
            raise ValueError("Built-in fixture already registered")
        target=self.root/"fixtures"/(function+".json")
        if target.is_file():
            key=self.custom(function).get("leaf_release")
        else:
            key=self.leaf_release or self.tooler.active()
        engine = released_runner(self,key) if key else authored
        spec = engine.validate(self.data,function,size,buffer_bytes,argument,returns,inputs)
        if key: spec["leaf_release"]=key
        return self.register(function,spec,engine)

    def runner(self,spec):
        key=spec.get("profile_release") or spec.get("leaf_release")
        return released_runner(self,key) if key else fixture_runner(spec)

    def create_large_fixture(self,function: str) -> dict:
        """Register the bundled pinned Second Son SIMD profile, including its stack arguments."""
        from . import large_fixture
        from .tooler import release
        key=release(self,Path(large_fixture.__file__).read_text())
        return self.register_profile(function,key)

    def register_profile(self,function,key):
        engine=released_runner(self,key)
        spec=engine.make_spec(self.data,function)
        if not isinstance(spec,dict):
            raise ValueError(f"make_spec(image, function) must return a dict, got {type(spec).__name__}")
        missing={"function","kind","size","abi","expected"}-spec.keys()
        if missing:
            raise ValueError("Native profile missing fields "+", ".join(sorted(missing)))
        if spec["function"]!=function or spec["kind"]!="large_simd":
            raise ValueError(f"Native profile requires function={function!r}, kind='large_simd'. "
                             f"Received function={spec['function']!r}, kind={spec['kind']!r}")
        if not isinstance(spec["expected"],str) or not spec["expected"].strip():
            raise ValueError("Provide a nonempty expected completion prefix for successful replays")
        return self.register(function,dict(spec,profile_release=key),engine)

    def create_call_fixture(self, function: str, size: int, buffer_bytes: int, helpers: dict[str,str]) -> dict:
        """Register a void single-object caller; map direct helper symbols to the fill contract."""
        if function in self.cases:
            raise ValueError("Built-in fixture already registered")
        spec=call_fixture.validate(self.data,function,size,buffer_bytes,helpers)
        return self.register(function,spec,call_fixture)

    def create_internal_fixture(self, function: str, size: int, buffer_bytes: int, helpers: dict[str,int]) -> dict:
        """Register a single-receiver caller. Map every transitive internal helper symbol to its byte size."""
        if function in self.cases:
            raise ValueError("Built-in fixture already registered")
        spec = internal_fixture.validate(self.data,function,size,buffer_bytes,helpers)
        return self.register(function,spec,internal_fixture)

    def create_scalar_fixture(self, function: str, buffer_bytes: int, routines: dict, cases: list[dict]) -> dict:
        """Replay declared internal integer ABIs. Supply size, args and returns per routine, and arena-relative inputs per case."""
        if function in self.cases:
            raise ValueError("Built-in fixture already registered")
        from . import scalar_fixture
        spec = scalar_fixture.validate(self.data,function,buffer_bytes,routines,cases)
        return self.register(function,spec,scalar_fixture)

    def register(self,function,spec,runner):
        directory=self.root/"fixtures"
        directory.mkdir(exist_ok=True)
        target=directory/(function+".json")
        with tempfile.NamedTemporaryFile(dir=directory, mode="w") as temp:
            json.dump({k:v for k,v in spec.items() if k not in ("leaf_release","profile_release")},temp)
            temp.flush()
            if platform.system() != "Linux" or platform.machine() != "x86_64":
                raise ValueError("Fixture registration requires Linux x86-64")
            is_discovery = spec.get("kind")=="generated" and "cases" not in spec and spec.get("generation") in (6,7,8,9,10,11,12,13,14,15,16,17)
            disc_timeout = 45 if spec.get("generation") in (16, 17) else (28 if spec.get("generation") in (14, 15) else (24 if spec.get("generation") == 13 else 12))
            try:
                from . import replay_pool
                trial = replay_pool.run_runner(
                    runner.__file__,
                    temp.name,
                    str(self.image),
                    timeout=disc_timeout if is_discovery else 30,
                )
            except subprocess.TimeoutExpired as exc:
                if is_discovery:
                    raise ValueError("Discovery search budget exceeded") from exc
                raise ValueError("Reference smoke replay timed out") from exc
            if trial.returncode:
                raise ValueError("Reference smoke replay failed: " + trial.stderr[-500:])
            if spec.get("kind")=="generated":
                if "cases" not in spec:
                    built=json.loads(trial.stdout)
                    if {k:v for k,v in built.items() if k not in ("cases","coverage")}!=spec:
                        raise ValueError("Generated plan changed during smoke replay")
                    spec=built
                else:
                    if not trial.stdout.startswith(f"{len(spec['cases'])} generated replays passed,"):
                        raise ValueError("Missing generated coverage")
                self.reject_control(spec,runner,directory)
            if spec.get("kind") == "large_simd" and not trial.stdout.strip().startswith(spec["expected"]):
                raise ValueError("Missing completed SIMD reference replay summary")
            try:
                with tempfile.NamedTemporaryFile(dir=directory,mode="w") as record:
                    json.dump(spec,record)
                    record.flush()
                    os.link(record.name,target)
            except FileExistsError:
                if json.loads(target.read_text())!=spec:
                    raise ValueError("A different fixture is already registered for this symbol")
        brief=self.brief(function)
        if spec.get("kind")=="generated" and (self.root/"project.sqlite").is_file():
            from . import library
            library.store_generated(self.root,function,brief["revision"],spec)
        _patch_status_snap(self.root, function, "open")
        return brief

    def reject_control(self,spec,runner,directory):
        """A compiled wrong Rust implementation must fail on observable behavior."""
        from . import acceleration
        with tempfile.TemporaryDirectory(dir=directory) as tmp:
            work=Path(tmp)
            neg_src = runner.negative(spec)
            (work/"candidate.rs").write_text(neg_src)
            fixture=work/"fixture.json"
            fixture.write_text(json.dumps(spec))
            rustc = os.environ.get("RUSTC","rustc")
            cache_root = getattr(self,"cache_root",self.root)
            try:
                if not acceleration.compile_negative_fast(cache_root, work, rustc, spec.get("function",""), neg_src):
                    acceleration.compile_candidate(cache_root,work,
                        rustc,"candidate.rs","negative-v1-O0",{},opt_flag="-Copt-level=0")
            except subprocess.SubprocessError as exc:
                raise ValueError("Generated Rust negative control failed to build or execute") from exc
            # In-process negative control replay is ONLY enabled inside single-threaded,
            # crash-isolated worker subprocesses (never inside the multi-threaded dashboard).
            if os.environ.get("DECOMP_INPROCESS_REJECT") == "1" and spec.get("generation") in (16, 17) and hasattr(runner, "execute"):
                try:
                    runner.execute(self.data, spec, str(work / "candidate.so"))
                except ValueError as exc:
                    msg = str(exc)
                    if "Generated mismatch in " in msg or "CEGAR mismatch in " in msg:
                        return
                    raise ValueError("Generated replay failed to distinguish wrong Rust") from exc
                raise ValueError("Generated replay failed to distinguish wrong Rust")
            try:
                from . import replay_pool
                proc = replay_pool.run_runner(
                    runner.__file__,
                    str(fixture),
                    str(self.image),
                    lib_path=str(work / "candidate.so"),
                    timeout=30,
                )
            except subprocess.SubprocessError as exc:
                raise ValueError("Generated Rust negative control failed to build or execute") from exc
            if not proc.returncode or (
                "ValueError: Generated mismatch in " not in proc.stderr
                and "ValueError: CEGAR mismatch in " not in proc.stderr
            ):
                raise ValueError("Generated replay failed to distinguish wrong Rust")

    def custom(self,function):
        from . import elf_image
        if not (authored.NAME.fullmatch(function) or (not self.is_second_son and elf_image.SYMBOL_NAME.fullmatch(function))):
            raise ValueError("Invalid function symbol")
        path=self.root/"fixtures"/(function+".json")
        if not path.is_file():
            raise ValueError("Unknown fixture; inspect the function and create a fixture first")
        return json.loads(path.read_text())

    def profile(self,function):
        if function in self.cases:
            return self.cases[function]
        if authored.NAME.fullmatch(function) and not (self.root/"fixtures"/(function+".json")).is_file():
            proof=self.root/"binary"/(function+".json")
            if proof.is_file():
                return json.loads(proof.read_text())
        spec=self.custom(function)
        if spec.get("kind")=="large_simd":
            return dict(address=int(function[5:],16),size=spec["size"],abi=spec["abi"],expected=spec["expected"])
        if spec.get("kind")=="c_donor_diff":
            return dict(
                address=int(spec.get("address", int(function[5:], 16))),
                size=int(spec["size"]),
                abi=str(spec.get("abi", f"extern \"C\" fn {function}()")),
                expected=str(spec.get("expected", "c_donor_diff passed")),
            )
        if spec.get("kind")=="native_diff_v2":
            return dict(
                address=int(spec.get("address", int(function[5:], 16))),
                size=int(spec["size"]),
                abi=str(spec.get("abi", f"extern \"C\" fn {function}()")),
                expected=str(spec.get("expected", "native_diff_v2 passed")),
            )
        if spec.get("kind")=="generated":
            addr=spec["address"] if "address" in spec else int(function[5:],16)
            return dict(address=addr,size=spec["size"],abi=json.dumps(spec["routines"]),
                        expected=f"{len(spec['cases'])} generated replays passed,")
        if spec.get("kind")=="routed":
            return dict(address=int(function[5:],16),size=spec["size"],abi=json.dumps(spec["routines"]),
                        expected=f"{8*len(spec['cases'])} routed replays passed,")
        if spec.get("kind")=="scalar_calls":
            return dict(address=int(function[5:],16),size=spec["size"],abi=json.dumps(spec["routines"]),
                        expected=f"{16*len(spec['cases'])} scalar replays passed,")
        if spec.get("kind")=="internal_calls":
            updates = 2*call_fixture.TRIALS
            abi = "(*mut u8) -> (); internal extern C helpers (*mut u8) -> (): " + ", ".join(spec["helpers"])
            return dict(address=int(function[5:],16),size=spec["size"],abi=abi,
                        expected=f"{updates} updates, {updates*spec['count']} ordered calls and final states equal")
        if spec.get("kind")=="direct_calls":
            abi="(*mut u8) -> (); " + ", ".join(f"{name}(*mut u8,u32,usize)->*mut u8 [fill]" for name in spec["helpers"])
            updates=2*call_fixture.TRIALS
            return dict(address=int(function[5:],16),size=spec["size"],abi=abi,
                        expected=f"{updates} updates, {updates*len(spec['sites'])} ordered calls and final states equal")
        count=258*(4+len(spec["inputs"]) if spec["argument"]=="u32" else 2)
        default_abi = (f"(*mut u8[{spec['buffer_bytes']}]"+(", u32" if spec["argument"]=="u32" else "")+
                       f") -> {spec['returns']}")
        return dict(address=int(function[5:],16),size=spec["size"],abi=spec.get("abi",default_abi),
                    expected=f"{count} return and whole-buffer comparisons passed")

    def revision(self, function):
        fixture_path = self.root / "fixtures" / (function + ".json")
        if function not in self.cases and fixture_path.is_file():
            try:
                fst = fixture_path.stat()
                fkey = (fst.st_mtime_ns, fst.st_size)
                ckey = (str(self.root), function)
                cached = _REVISION_CACHE.get(ckey)
                if cached and cached[0] == self.reference_sha1 and cached[1] == fkey:
                    mod_paths, mod_stats, rev = cached[2], cached[3], cached[4]
                    if all(_mod_stat(mp) == ms for mp, ms in zip(mod_paths, mod_stats)):
                        return rev
            except OSError:
                fkey = None
            custom = self.custom(function)
            if custom.get("kind") == "native_diff_v2":
                # Pure-data schema-versioned revision: NEVER hashes runner code, eliminating drift forever.
                inputs = [self.reference_sha1, int(custom.get("schema", 1)), custom]
                rev = sha(json.dumps(inputs, sort_keys=True).encode())
                if fkey is not None:
                    if len(_REVISION_CACHE) > 65536:
                        _REVISION_CACHE.clear()
                    _REVISION_CACHE[(str(self.root), function)] = (self.reference_sha1, fkey, (), (), rev)
                return rev
            runner = self.runner(custom)
            mod_paths = [Path(runner.__file__)]
            if custom.get("kind") == "generated":
                if custom.get("synthesis"):
                    modules = runner.modules if hasattr(runner, "modules") else (runner.boundaries, runner.rt, runner.abi, runner.desc)
                elif custom.get("tls_tail"):
                    modules = (runner.boundaries, runner.scalar, call_fixture)
                else:
                    modules = (runner.generated, runner.boundaries, runner.routed, runner.scalar, runner.generated.abi, call_fixture)
                mod_paths.extend(Path(m.__file__) for m in modules)
            elif custom.get("kind") == "routed":
                if custom.get("frame_version"):
                    modules = (runner.boundaries, runner.routed_fixture, runner.routed_fixture.scalar, call_fixture)
                else:
                    modules = (runner.scalar, call_fixture)
                if custom.get("abi_version"):
                    modules += (runner.frame_runner, runner.recursive_abi)
                mod_paths.extend(Path(m.__file__) for m in modules)
            inputs = [self.reference_sha1, custom, *(_file_sha(mp) for mp in mod_paths)]
            rev = sha(json.dumps(inputs, sort_keys=True).encode())
            if fkey is not None:
                try:
                    mod_stats = tuple((mp.stat().st_mtime_ns, mp.stat().st_size) for mp in mod_paths)
                    if len(_REVISION_CACHE) > 65536:
                        _REVISION_CACHE.clear()
                    _REVISION_CACHE[(str(self.root), function)] = (self.reference_sha1, fkey, tuple(mod_paths), mod_stats, rev)
                except OSError:
                    pass
            return rev
        spec = self.profile(function)
        if function not in self.cases:
            from .binary import proof_version
            return sha(json.dumps([self.reference_sha1, spec, proof_version()], sort_keys=True).encode())
        folder = FIXTURES / function
        inputs = [self.reference_sha1, spec, {p.name: _file_sha(p) for p in sorted(folder.iterdir()) if p.is_file()}]
        return sha(json.dumps(inputs, sort_keys=True).encode())

    def brief(self, function: str) -> dict:
        """Read target assembly, ABI and replay coverage."""
        from capstone import Cs, CS_ARCH_X86, CS_MODE_64
        spec = self.profile(function)
        address = spec["address"]
        if self.is_second_son:
            start = 0x4000 + address
            raw = self.data[start:start+spec["size"]]
        else:
            from . import elf_image
            raw = elf_image.ElfImage.cached(self.data).read(address, spec["size"])
            if raw is None:
                raise ValueError(f"Unmapped code at {address:#x}")
        asm = [f"{i.address:08x} {i.mnemonic} {i.op_str}" for i in
               Cs(CS_ARCH_X86, CS_MODE_64).disasm(raw, address)]
        return dict(function=function, revision=self.revision(function), abi=spec["abi"],
                    coverage=spec["expected"].rstrip(",;"), assembly=asm)

    def history(self, function: str) -> list[dict]:
        """Read the completed attempts and their replay verdicts."""
        self.profile(function)
        return [json.loads(p.read_text()) for p in sorted((self.root/"runs"/function).glob("run-*/result.json"))]

    def _runner_mods_digest(self) -> str:
        """Digest of reference image + all frozen runner modules to validate persistent revision_cache.json."""
        pkg = Path(__file__).resolve().parent
        mod_files = [
            "replay_runtime.py", "general_synth.py", "gen7_synth.py", "gen8_synth.py",
            "gen9_synth.py", "gen10_synth.py", "gen11_synth.py", "gen12_synth.py",
            "gen13_synth.py", "gen14_synth.py", "gen15_synth.py", "universal_binary.py",
            "universal_vex.py", "ps4_nids.py", "elf_image.py", "vex_emu.py",
            "family_runtime.py", "boundaries.py", "call_fixture.py", "internal_fixture.py",
            "scalar_fixture.py", "routed_fixture.py", "frame_runner.py", "recursive_abi.py",
            "generated.py", "generated_runner.py", "large_fixture.py", "authored.py",
            "gen17_runner.py", "c_donor_diff.py",
        ]
        parts = [self.reference_sha1]
        for mf in mod_files:
            mp = pkg / mf
            if mp.is_file():
                parts.append(mf + ":" + _file_sha(mp))
        return sha("|".join(parts).encode())

    def status(self, *, activity=False) -> dict:
        """List functions and identify verified candidates for the current fixture revision."""
        result = {}
        from .binary import proof_version
        version = proof_version()
        root_s = str(self.root)
        snap_key = (root_s, activity)
        ttl = 15.0 if activity else 10.0
        with _STATUS_SNAP_LOCK:
            snap = _STATUS_SNAP_CACHE.get(snap_key)
            if snap and (time.monotonic() - snap[0]) < ttl:
                return {k: dict(v, verified_runs=list(v["verified_runs"])) for k, v in snap[1].items()}

        runs_root = self.root / "runs"
        integ_root = self.root / "integration"
        ver_root = self.root / "verification"
        rev_cache_path = self.root / "revision_cache.json"
        mods_digest = self._runner_mods_digest()
        rev_cache_entries: dict[str, list] = {}
        rev_cache_valid = False
        if rev_cache_path.is_file():
            try:
                rc_doc = json.loads(rev_cache_path.read_text())
                if rc_doc.get("mods_digest") == mods_digest and isinstance(rc_doc.get("entries"), dict):
                    rev_cache_entries = rc_doc["entries"]
                    rev_cache_valid = True
            except (OSError, ValueError):
                pass

        # Native multi-threaded Rust status scanner fast-path (~250ms across 12 cores vs 76s Python!)
        rs_bin = Path(__file__).with_name("decomp_status_rs")
        todo_functions = None
        if (
            os.environ.get("DECOMP_NO_RUST_STATUS") != "1"
            and rev_cache_valid
            and rev_cache_entries
            and rs_bin.is_file()
            and os.access(rs_bin, os.X_OK)
        ):
            try:
                cmd = [str(rs_bin), "--root", root_s, "--rev-cache", str(rev_cache_path), "--proof-version", version]
                if activity:
                    cmd.append("--activity")
                rproc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
                if rproc.returncode == 0 and rproc.stdout:
                    payload = json.loads(rproc.stdout)
                    items = payload.get("items", {})
                    misses = payload.get("misses", [])
                    result.update(items)
                    todo_functions = list(dict.fromkeys([*self.cases, *misses]))
            except (OSError, ValueError, subprocess.SubprocessError):
                todo_functions = None

        if todo_functions is None:
            todo_functions = list(dict.fromkeys([*self.cases, *(p.stem for d in ("fixtures","binary") for p in sorted((self.root/d).glob("*.json")))]))

        rev_cache_dirty = not rev_cache_valid
        fx_root = self.root / "fixtures"
        for function in todo_functions:
            revision = self.revision(function)
            if function not in self.cases:
                fx_p = fx_root / (function + ".json")
                try:
                    fst = fx_p.stat()
                    entry = [fst.st_mtime_ns, fst.st_size, revision]
                    if rev_cache_entries.get(function) != entry:
                        rev_cache_entries[function] = entry
                        rev_cache_dirty = True
                except OSError:
                    pass
            r_sig = _dir_sig(runs_root / function)
            i_sig = _dir_sig(integ_root / function) if activity else None
            v_path = ver_root / (function + ".json")
            v_sig = _dir_sig(v_path) if activity else None
            skey = (root_s, function, activity, version)
            cached = _STATUS_CACHE.get(skey)
            if cached and cached[0] == revision and cached[1] == r_sig and cached[2] == i_sig and cached[3] == v_sig:
                citem = cached[4]
                result[function] = dict(citem, verified_runs=list(citem["verified_runs"]))
                continue
            history = self.history(function)
            passed = [r["run"] for r in history
                      if r["revision"] == revision and (r["verdict"] == "replay_passed" or
                          (r["verdict"]=="binary_verified" and r.get("binary_version")==version))]
            item = {"status": "verified" if passed else "open", "verified_runs": passed}
            if activity:
                item["level"]="Open"
                if passed:
                    item["level"]="Replayed"
                    for record in history:
                        v=record.get("validation",{})
                        if record["run"] in passed and v and v["mutation_rejected"]:
                            if v["visited"]==v["instructions"] and v.get("branches",0)==v.get("edges",0):
                                item["level"]="Stress tested"
                                break
                            if v.get("partial"):
                                item["level"]="Partial coverage"
                    if v_sig is not None:
                        try:
                            audit_rec = json.loads(v_path.read_text())
                            ls = audit_rec.get("legacy_stress", {})
                            if item["level"] == "Replayed" and ls.get("status") == "passed" and ls.get("mode") == "ephemeral_gen6":
                                item["level"] = "Stress tested"
                            fm = audit_rec.get("formal", {})
                            if str(fm.get("status", "")).startswith("proved"):
                                item["formal"] = fm["status"]
                            if audit_rec.get("unmocked_replay", {}).get("status") == "passed":
                                item["unmocked"] = True
                        except (OSError, ValueError):
                            pass
                if any(r["run"] in passed and r["verdict"]=="binary_verified" for r in history):
                    item["level"]="Binary verified"
                for path in (integ_root / function).glob("*.json"):
                    evidence=json.loads(path.read_text())
                    if evidence["revision"]==revision and any(r["run"] in passed and r.get("source_sha256")==evidence["sources"][function] for r in history):
                        item["level"]="Subsystem replayed"
                        break
                def finished(run):
                    return (runs_root / function / run / "result.json").stat().st_mtime_ns
                latest = max(history, key=lambda r: finished(r["run"]), default=None)
                item.update(attempts=len(history), latest_verdict=latest["verdict"] if latest else None,
                            matched_at=max((finished(run) for run in passed), default=0) // 1_000_000)
            if len(_STATUS_CACHE) > 131072:
                _STATUS_CACHE.clear()
            _STATUS_CACHE[skey] = (revision, r_sig, i_sig, v_sig, dict(item, verified_runs=list(item["verified_runs"])))
            result[function] = item
        if rev_cache_dirty and rev_cache_entries:
            try:
                with tempfile.NamedTemporaryFile(dir=self.root, mode="w", delete=False) as tf:
                    json.dump({"mods_digest": mods_digest, "entries": rev_cache_entries}, tf, separators=(",", ":"))
                    tf_name = tf.name
                os.replace(tf_name, rev_cache_path)
            except OSError:
                pass
        with _STATUS_SNAP_LOCK:
            _STATUS_SNAP_CACHE[snap_key] = (time.monotonic(), {k: dict(v, verified_runs=list(v["verified_runs"])) for k, v in result.items()})
        return result

    def _register_general(self, function: str, size: int | None = None) -> dict:
        from . import general_synth
        spec = general_synth.plan(self.data, function, size)
        try:
            return self.register(function, spec, general_synth)
        except ValueError:
            if len(spec.get("routines", {})) > 1 and not spec.get("contract", {}).get("force_mock"):
                callees = tuple(sorted(k for k in spec["routines"] if k != function))
                spec2 = general_synth.plan(self.data, function, spec.get("size"), force_mock=callees)
                return self.register(function, spec2, general_synth)
            raise

    def verify_fast(self,function: str,source: str,revision: str | None=None) -> dict:
        """Try strict binary identity first, then the ordinary replay judge."""
        if not self.is_second_son:
            if not (self.root/"fixtures"/(function+".json")).exists():
                revision=self._register_general(function)["revision"]
            return self.verify(function,revision or self.revision(function),source)
        from . import binary,dispatch
        match=binary.try_match(self,function,source,revision)
        if match:return match
        if not authored.NAME.fullmatch(function):
            raise ValueError("Invalid function symbol")
        if function not in self.cases and not (self.root/"fixtures"/(function+".json")).exists():
            frame=binary.boundaries.cached_frames(self.data).get(int(function[5:],16))
            if not frame:raise ValueError("Missing confirmed body")
            revision=dispatch.prepare(self,function,frame[0])["revision"]
        return self.verify(function,revision or self.revision(function),source)

    def verify(self, function: str, revision: str, source: str) -> dict:
        """Compile and replay one candidate."""
        return self._verify(function,revision,source)

    def _verify(self,function,revision,source,origin="solver",parent_run=None):
        """Compile trusted local Rust and compare the exported C ABI symbol to the retail routine."""
        spec = self.profile(function)
        if revision != self.revision(function):
            raise ValueError("Fixture revision changed; refresh the brief")
        fixture_spec = self.custom(function) if function not in self.cases else {}
        source_limit = 262144 if fixture_spec.get("kind") == "large_simd" else 65536
        if not source.strip() or len(source.encode()) > source_limit:
            raise ValueError(f"Expected 1–{source_limit} bytes of Rust source")
        if platform.system() != "Linux" or platform.machine() != "x86_64":
            raise ValueError("This profile requires Linux x86-64")
        if function == "func_00433130" and " avx " not in Path("/proc/cpuinfo").read_text():
            raise ValueError("Retail helper requires AVX")
        parent = self.root / "runs" / function
        parent.mkdir(parents=True, exist_ok=True)
        run = "run-" + uuid.uuid4().hex
        with tempfile.TemporaryDirectory(dir=parent) as tmp:
            work = Path(tmp)
            (work/"candidate.rs").write_text(source)
            checked_source = work/"candidate-abi.rs"
            result = dict(function=function, run=run, revision=revision, source_sha256=sha(source.encode()),
                          origin=origin,parent_run=parent_run,instructions=len(self.brief(function)["assembly"]))
            started=time.monotonic()
            rustc = os.environ.get("RUSTC", "rustc")
            stage = "setup"
            try:
                from . import acceleration, accuracy_audit
                stage = "compile"
                asm_ok, asm_err = accuracy_audit.check_no_raw_asm(source)
                if not asm_ok:
                    raise ValueError(asm_err)
                try:
                    from . import precheck
                except ImportError:
                    precheck = None
                pre_err = precheck.gate(self, function, source) if precheck else None
                if pre_err:
                    raise ValueError(pre_err)
                engine = self.runner(fixture_spec) if fixture_spec else None
                abi_check = getattr(engine,"candidate_abi_check",None)
                checks = abi_check(function) if abi_check else ""
                if fixture_spec.get("kind")=="generated":
                    checks=engine.check_type(fixture_spec)
                source_file = "candidate.rs"
                if checks:
                    checked_source.write_text(source+"\n"+checks)
                    source_file = checked_source.name
                acceleration.compile_candidate(getattr(self,"cache_root",self.root),work,rustc,source_file,revision,result)
                result["compile_ms"]=round(1000*(time.monotonic()-started))
                replay_start=time.monotonic()
                stage = "replay"
                if function in self.cases:
                    command=[str(FIXTURES/function/"replay.py"),str(work/"candidate.so"),str(self.image)]
                    proc = subprocess.run([sys.executable,"-E",*command],cwd=work,
                                          capture_output=True,text=True,timeout=60,check=True)
                else:
                    fixture=self.root/"fixtures"/(function+".json")
                    if {"leaf_release","profile_release"} & fixture_spec.keys():
                        fixture=work/"runner-input.json"
                        fixture.write_text(json.dumps({k:v for k,v in fixture_spec.items() if k not in ("leaf_release","profile_release")}))
                    from . import replay_pool
                    proc = replay_pool.run_runner(
                        engine.__file__,
                        str(fixture),
                        str(self.image),
                        lib_path=str(work/"candidate.so"),
                        timeout=60,
                        cwd=work,
                        check=True,
                    )
                if not proc.stdout.strip().startswith(spec["expected"]):
                    raise ValueError(f"Missing completed replay summary. Expected prefix {spec['expected'][:250]!r}, "
                                     f"received {proc.stdout.strip()[:350]!r}. Only emit the summary after all checks pass.")
                evidence=acceleration.challenge(self,fixture_spec,work)
                if fixture_spec.get("kind")=="generated":
                    evidence=dict(fixture_spec["coverage"],mutation_rejected=True)
                    stress_n=int(os.getenv("DECOMP_STRESS_CASES","32"))
                    if fixture_spec.get("generation") in (6,7,8,9,10,11,12,13,14,15,16,17) and stress_n>0:
                        if fixture_spec.get("generation") in (16, 17):
                            eff_stress = max(128, stress_n)
                        elif fixture_spec.get("coverage",{}).get("partial"):
                            eff_stress = max(96, stress_n)
                        else:
                            eff_stress = stress_n
                        from . import replay_pool, rust_accel
                        native_stress = rust_accel.stress_diff(
                            self.data,
                            fixture_spec,
                            work / "candidate.so",
                            count=eff_stress,
                        )
                        if (
                            native_stress is not None
                            and not native_stress.get("fallback")
                            and native_stress.get("passed")
                        ):
                            evidence["stress_cases"] = int(native_stress.get("tested", 0))
                            evidence["stress_engine"] = "rust_native"
                        else:
                            sproc = replay_pool.run_runner(
                                engine.__file__,
                                str(fixture),
                                str(self.image),
                                lib_path=str(work/"candidate.so"),
                                stress=eff_stress,
                                timeout=60,
                                cwd=work,
                                check=True,
                            )
                            evidence["stress_cases"]=json.loads(sproc.stdout)["tested"]
                from . import concurrency_audit, accuracy_audit
                c_ok, c_err = concurrency_audit.verify_so_concurrency(self, function, work / "candidate.so")
                if not c_ok:
                    raise ValueError(c_err or "Concurrency verification failed")
                abi_ok, abi_err = accuracy_audit.verify_caller_abi_consistency(self, function, source)
                if not abi_ok:
                    raise ValueError(abi_err or "Cross-function ABI verification failed")
                if evidence:
                    result["validation"]=evidence
                result.update(verdict="replay_passed", detail=proc.stdout.strip())
                accuracy_audit.mark_audit_item_resolved(self.root, function)
                from . import readability_polish
                cap = readability_polish.capture_symbol_naming(self.root, function, source)
                if cap:
                    readability_polish.propagate_symbol_rename(
                        self.root,
                        function,
                        cap["readable_name"],
                        module=cap.get("module", ""),
                        summary=cap.get("summary", ""),
                        param_names=cap.get("param_names"),
                    )
                for gm in readability_polish.extract_global_namings(source):
                    readability_polish.propagate_symbol_rename(self.root, gm["function"], gm["readable_name"])
            except (OSError, subprocess.SubprocessError, ValueError) as exc:
                result.update(verdict=stage+"_failed", detail=str(getattr(exc,"stderr","") or exc)[-3000:])
            result["elapsed_ms"]=round(1000*(time.monotonic()-started))
            if stage=="replay":
                result["replay_ms"]=round(1000*(time.monotonic()-replay_start))
            checked_source.unlink(missing_ok=True)
            (work/"candidate.so").unlink(missing_ok=True)
            (work/"result.json").write_text(json.dumps(result, indent=2))
            work.rename(parent/run)
        if (self.root/"project.sqlite").exists():
            from . import library
            from contextlib import closing
            with closing(library.connect(self.root)) as db,db:
                library.record(db,parent/run,os.environ.get("DECOMP_SOLVER","local"))
        if fixture_spec.get("kind")=="large_simd" and getattr(self,"record_retry",True):
            self.tooler.record_profile_retry(result)
        if result.get("verdict") == "replay_passed":
            _patch_status_snap(self.root, function, "verified", run)
        else:
            _patch_status_snap(self.root, function, "failed")
        return result

    def mixed_replay(self,function: str,replacements: dict[str,str], extension: dict | None = None) -> dict:
        """Compare a scalar fixture against retail with selected symbols replaced by Rust source."""
        from . import scalar_fixture
        spec=self.custom(function)
        if spec.get("profile_release"):
            runner=self.runner(spec)
            execute=getattr(runner,"mixed_replay",None)
            symbols=spec.get("mixed_symbols",[])
        elif spec.get("kind")=="generated" and spec.get("generation") in (6,7,8,9,10,11,12,13,14,15,16,17):
            if spec.get("generation")==17:
                from . import gen17_runner as _gs
            elif spec.get("generation")==16:
                from . import replay_runtime as _gs
            elif spec.get("generation")==15:
                from . import gen15_synth as _gs
            elif spec.get("generation")==14:
                from . import gen14_synth as _gs
            elif spec.get("generation")==13:
                from . import gen13_synth as _gs
            elif spec.get("generation")==12:
                from . import gen12_synth as _gs
            elif spec.get("generation")==11:
                from . import gen11_synth as _gs
            elif spec.get("generation")==10:
                from . import gen10_synth as _gs
            elif spec.get("generation")==9:
                from . import gen9_synth as _gs
            elif spec.get("generation")==8:
                from . import gen8_synth as _gs
            elif spec.get("generation")==7:
                from . import gen7_synth as _gs
            else:
                from . import general_synth as _gs
            execute=_gs.mixed_replay
            symbols=spec.get("routines",{})
        else:
            execute=scalar_fixture.execute if spec.get("kind")=="scalar_calls" else None
            symbols=spec.get("routines",{})
        if extension is not None:
            if spec.get("kind")!="scalar_calls" or set(extension)!={"routines","cases"}:
                raise ValueError("Expected additional scalar fixture routines and cases")
            if set(extension["routines"]) & set(spec["routines"]):
                raise ValueError("Extension cannot replace existing contracts")
            spec=scalar_fixture.validate(self.data,function,spec["buffer_bytes"],
                                         spec["routines"] | extension["routines"],spec["cases"]+extension["cases"])
            symbols=spec["routines"]
        if execute is None or set(replacements)-set(symbols):
            raise ValueError("Select routines from a registered scalar-call fixture")
        with tempfile.TemporaryDirectory() as tmp:
            libs={}
            for name,source in replacements.items():
                if not source.strip() or len(source.encode())>65536:
                    raise ValueError("Expected 1–65536 bytes of Rust per routine")
                from .acceleration import compile_candidate
                work=Path(tmp)/name
                work.mkdir()
                (work/"candidate.rs").write_text(source)
                try:
                    compile_candidate(self.root,work,os.getenv("RUSTC","rustc"),"candidate.rs",
                                      self.revision(function),{})
                except subprocess.CalledProcessError as exc:
                    raise ValueError((exc.stderr or str(exc))[-3000:]) from exc
                libs[name]=work/"candidate.so"
            run_spec={k:v for k,v in spec.items() if k!="profile_release"}
            if run_spec.get("kind")=="generated" and run_spec.get("generation") in (6,7,8,9,10,11,12,13,14,15,16,17):
                merged_bindings=dict(run_spec.get("bindings",{}))
                merged_gpages=set(run_spec.get("coverage",{}).get("global_pages",[]))
                for rname in replacements:
                    if rname==function:continue
                    cfx=self.root/"fixtures"/(rname+".json")
                    if cfx.is_file():
                        cd=json.loads(cfx.read_text())
                        for bk,bv in cd.get("bindings",{}).items():
                            merged_bindings.setdefault(bk,bv)
                        merged_gpages.update(cd.get("coverage",{}).get("global_pages",[]))
                run_spec=dict(run_spec,bindings=merged_bindings,coverage=dict(run_spec["coverage"],global_pages=sorted(merged_gpages)))
            report=execute(self.data,run_spec,replacements=libs)
            entries=report.get("entries",{})
            if len(entries)>1 and set(entries)==set(symbols)==set(replacements) and all(
                    row["implementation"]=="rust" and row["count"]>0 for row in entries.values()):
                directory=self.root/"integration"/function
                directory.mkdir(parents=True,exist_ok=True)
                evidence=dict(revision=self.revision(function),sources={n:sha(v.encode()) for n,v in replacements.items()},
                              report=report,extension=extension)
                with tempfile.NamedTemporaryFile(dir=directory,mode="w",delete=False) as tmpfile:
                    json.dump(evidence,tmpfile)
                os.replace(tmpfile.name,directory/(sha(json.dumps(evidence,sort_keys=True).encode())+".json"))
            return report

    def stress_replay(self, function: str, source: str, count: int = 64) -> dict:
        """Run deterministic post-pass differential stress fuzzing on a generation-6/7 fixture."""
        spec = self.custom(function)
        if spec.get("kind") != "generated" or spec.get("generation") not in (6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17):
            raise ValueError("Stress replay requires a registered generation-6..17 fixture")
        if not source.strip() or len(source.encode()) > 65536:
            raise ValueError("Expected 1-65536 bytes of Rust")
        from . import acceleration
        runner = self.runner(spec)
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work / "candidate.rs").write_text(source)
            try:
                acceleration.compile_candidate(
                    self.root, work, os.getenv("RUSTC", "rustc"), "candidate.rs",
                    self.revision(function), {},
                )
            except subprocess.CalledProcessError as exc:
                raise ValueError((exc.stderr or str(exc))[-3000:]) from exc
            return runner.stress(self.data, spec, work / "candidate.so", count=count)

    def export(self, function, run, dest):
        """Export a verified Rust module without overwriting existing work."""
        results = self.history(function)
        if not any(r["run"] == run and (r["verdict"] == "replay_passed" or (r["verdict"]=="binary_verified" and run in self.status()[function]["verified_runs"])) and
                   r["revision"] == self.revision(function) for r in results):
            raise ValueError("Select a verified run for this fixture revision")
        src = self.root/"runs"/function/run/"candidate.rs"
        record = next(r for r in results if r["run"] == run)
        data = src.read_bytes()
        if sha(data) != record["source_sha256"]:
            raise ValueError("Stored candidate changed after verification")
        with dest.open("xb") as out:
            out.write(data)
        return {"exported": str(dest)}


def _default_project() -> Path:
    cwd_proj = Path(".decomp-rust")
    if (cwd_proj / "project.json").is_file():
        return cwd_proj
    repo_proj = Path(__file__).resolve().parents[2] / ".decomp-rust"
    if (repo_proj / "project.json").is_file():
        return repo_proj
    return cwd_proj


def main():
    parser = argparse.ArgumentParser(prog="decomp-rust", description=__doc__)
    parser.add_argument("--project", type=Path, default=None)
    subs = parser.add_subparsers(dest="action", required=True)
    synth_cmd=subs.add_parser("synthesize",help="Synthesize deterministic replay fixtures for blocked or ELF functions")
    synth_cmd.add_argument("functions",nargs="*",help="Optional function symbols to synthesize directly from the ELF")
    synth_cmd.add_argument("--limit",type=int,default=None,help="Maximum number of ELF functions to scan on general-purpose titles")
    subs.add_parser("functions",help="List functions discovered in the pinned x86-64 ELF")
    benchmark=subs.add_parser("benchmark-binary")
    benchmark.add_argument("--alternate-rustc")
    fast=subs.add_parser("verify-fast")
    fast.add_argument("function")
    fast.add_argument("source",type=Path)
    subs.add_parser("local-solve",help="Replay eligible open leaves and scalar families locally")
    subs.add_parser("init").add_argument("image", type=Path)
    native=subs.add_parser("desktop",help="Open the native decompdecomp Rust project window")
    native.add_argument("--port",type=int,default=0)
    dashboard=subs.add_parser("ui")
    dashboard.add_argument("--port",type=int,default=6490)
    drop=subs.add_parser("drop-in")
    drop.add_argument("title",type=Path)
    inspect=subs.add_parser("inspect")
    inspect.add_argument("function")
    inspect.add_argument("size",type=int,nargs="?",default=None)
    mixed=subs.add_parser("mixed-replay")
    mixed.add_argument("function")
    mixed.add_argument("--extend",type=Path,help="JSON fixture extension with additional routines and cases")
    mixed.add_argument("manifest",type=Path,help="JSON object mapping symbols to Rust source paths relative to this manifest")
    stress=subs.add_parser("stress-replay",help="Run post-pass differential stress fuzzing on a generation-6 fixture")
    stress.add_argument("function")
    stress.add_argument("source",type=Path)
    stress.add_argument("--count",type=int,default=64)
    audit_cmd=subs.add_parser("audit-verify",help="Run compositional mixed_replay, un-mocking, adversarial, formal, and legacy verification")
    audit_cmd.add_argument("functions",nargs="*")
    audit_cmd.add_argument("--subsystems",action="store_true")
    audit_cmd.add_argument("--unmocked",action="store_true")
    audit_cmd.add_argument("--adversarial",action="store_true")
    audit_cmd.add_argument("--formal",action="store_true")
    audit_cmd.add_argument("--legacy",action="store_true")
    audit_cmd.add_argument("--all",action="store_true")
    audit_cmd.add_argument("--limit",type=int,default=None)
    exp_crate=subs.add_parser("export-crate",help="Assemble all verified Rust functions into a compilable crate with ABI & relocation reports")
    exp_crate.add_argument("dest",type=Path)
    exp_crate.add_argument("--shards",type=int,default=64)
    exp_crate.add_argument("--crate-name",default="infamous_second_son_rebuilt")
    pl_cmd=subs.add_parser("polish-link",help="Run Phase 3 polish, ABI audit/auto-fix, whole-crate compile, and PS4 Orbis hybrid eboot.elf linker")
    pl_cmd.add_argument("--dest",type=Path,default=None,help="Output crate/link directory (default: <project>/linked-crate)")
    pl_cmd.add_argument("--auto-abi-fix",action="store_true",help="Attempt verified auto-repair of caller extern ABI mismatches")
    pl_cmd.add_argument("--skip-build",action="store_true",help="Run export & ABI audit only without rustc/rust-lld compilation")
    pl_cmd.add_argument("--bisect",default=None,help="Optional half-open symbol index range LO:HI for hybrid bisection")
    pr_cmd=subs.add_parser("polish-readability",help="Run post-100%% zero-token code readability pass, subsystem crate export, and optional solver refactor queue")
    pr_cmd.add_argument("--dest",type=Path,default=None,help="Output readable crate directory (default: <project>/readable-crate)")
    pr_cmd.add_argument("--queue-solvers",type=int,default=0,help="Optionally enqueue N lowest-readability verified functions for replay-gated solver refactoring")
    pr_cmd.add_argument("--max-score",type=int,default=55,help="Maximum readability score eligible for solver refactor queueing")
    subs.add_parser("apply-symbol-names",help="Batch-propagate all learned function and global symbol names across readable-crate and windows-vulkan-crate")
    wv_cmd=subs.add_parser("port-windows-vulkan",help="Build separate Windows x86-64 + Vulkan Rust workspace and queue solvers for native Windows subsystems")
    wv_cmd.add_argument("--dest",type=Path,default=None,help="Output Windows/Vulkan crate directory (default: <project>/windows-vulkan-crate)")
    wv_cmd.add_argument("--queue-subsystems",action="store_true",help="Enqueue the 8 call-graph-clustered native Windows subsystems (tiers 1-8) for whole-subsystem ownership")
    wv_cmd.add_argument("--queue-solvers",type=int,default=0,help="Legacy: enqueue up to N per-function rewrites per domain into win_vulkan_queue")
    wv_cmd.add_argument("--domains",default="memory_management,graphics_vulkan,cpu_threading",help="Comma-separated legacy rewrite domains to queue")
    wv_cmd.add_argument("--verify-platform",action="store_true",help="Compile-check the generated Windows/Vulkan platform layer with rustc")
    conv_c=subs.add_parser("convert-c-matches",help="Convert simple byte-matched C donors to replay-verified Rust locally (zero LLM tokens)")
    conv_c.add_argument("functions",nargs="*")
    conv_c.add_argument("--max-c-bytes",type=int,default=450)
    conv_c.add_argument("--limit",type=int,default=200)
    conv_c.add_argument("--workers",type=int,default=6)
    conv_c.add_argument("--dry-run",action="store_true")
    conv_c2=subs.add_parser("convert-c-matches-v2",help="Next-gen C->Rust converter with full C idioms, portable SIMD, and CEGAR gen16 verification (zero LLM tokens)")
    conv_c2.add_argument("functions",nargs="*")
    conv_c2.add_argument("--max-c-bytes",type=int,default=20000)
    conv_c2.add_argument("--limit",type=int,default=None)
    conv_c2.add_argument("--workers",type=int,default=6)
    conv_c2.add_argument("--dry-run",action="store_true")
    conv_c2.add_argument("--skip-open-fixtures",action="store_true")
    conv_c2.add_argument("--ignore-cache",action="store_true")
    blk_cmd=subs.add_parser("analyze-blockers",help="Cluster blocked replay-coverage functions by exact frontier pattern to guide new synthesis generations")
    blk_cmd.add_argument("--limit",type=int,default=240)
    blk_cmd.add_argument("--workers",type=int,default=4)
    blk_cmd.add_argument("--out",type=Path,default=Path("blocker_clusters.json"))
    blk_cmd.add_argument("--all-blockers",action="store_true")
    subs.add_parser("cegar-kb-bootstrap",help="Bootstrap Layer-1 CEGAR callee mock-behavior knowledge base from existing fixtures")
    si_cmd=subs.add_parser("self-improve-harness",help="Run one 4-gate closed-loop Harness Architect self-improvement round (auto-rollback on any gate failure)")
    si_cmd.add_argument("--cluster",type=str,default=None,help="Optional substring filter for target blocker cluster")
    si_cmd.add_argument("--model",type=str,default=None,help="Optional model/preset override for Harness Architect")
    si_cmd.add_argument("--min-unlocks",type=int,default=1,help="Minimum mutation-verified unlocks required in target cluster")
    si_cmd.add_argument("--no-kb-bootstrap",action="store_true")
    subs.add_parser("helper-boundaries",help="Index verified helper ranges and inspect optional symbols").add_argument("symbols",nargs="*")
    subs.add_parser("generate-fixture").add_argument("function")
    subs.add_parser("infer-abi").add_argument("function")
    subs.add_parser("recover-queue").add_argument("--preview",action="store_true")
    subs.add_parser("check-queue")
    catalog = subs.add_parser("import-c-matches")
    catalog.add_argument("database",type=Path)
    catalog.add_argument("slug")
    subs.add_parser("create-large-fixture").add_argument("function")
    subs.add_parser("create-fixture").add_argument("manifest",type=Path)
    subs.add_parser("create-scalar-fixture").add_argument("manifest",type=Path)
    subs.add_parser("create-internal-fixture").add_argument("manifest",type=Path)
    subs.add_parser("create-call-fixture").add_argument("manifest",type=Path)
    for cmd in ["status","brief","history","verify","export","serve"]:
        sub = subs.add_parser(cmd)
        if cmd == "serve":
            sub.add_argument("--role",choices=("solver","tooler","reviewer","orchestrator"),default="solver")
        if cmd in {"brief","history","verify","export"}:
            sub.add_argument("function")
        if cmd == "verify":
            sub.add_argument("source",type=Path)
        if cmd == "export":
            sub.add_argument("run")
            sub.add_argument("dest",type=Path)
    try:
        from . import addr_trace, footprint_diff, hunt_scheduler, local_mcp
        footprint_diff.register_cli(subs)
        hunt_scheduler.register_cli(subs)
        addr_trace.register_cli(subs)
        local_mcp.register_cli(subs)
        from . import c_donor_diff
        c_donor_diff.register_cli(subs)
        from . import native_diff_v2
        native_diff_v2.register_cli(subs)
    except ImportError:
        pass
    a = parser.parse_args()
    if a.project is None:
        a.project = Path(".decomp-rust") if a.action == "init" else _default_project()
    try:
        if a.action == "local-mcp":
            from . import local_mcp
            return local_mcp.run_cli(a)
        if a.action in ("desktop","ui"):
            from .dashboard import serve
            return serve(a.project,a.port,desktop=a.action=="desktop")
        if a.action == "drop-in":
            from .dropin import run
            result=run(a.title,a.project/"drop-in")
        elif a.action == "init":
            result = initialize(a.project,a.image)
        else:
            p = Project(a.project)
            if a.action == "serve":
                from mcp.server.mcpserver import MCPServer
                server = MCPServer(name="decomp-rust", instructions="Use the supplied assignment packet and enabled Rust MCP tools. "
                                   "For registered replay, C-conversion, or readability targets, submit Rust 2021 source via rust_verify(function, revision, source) and inspect helpers with rust_lookup or prior builds with rust_saved_source. "
                                   "For Windows/Vulkan workspace rewrites, use rust_win_vulkan_read and rust_win_vulkan_write_and_check without modifying PS4 verified runs. "
                                   "Passing all targets auto-closes the assignment; call rust_finish_assignment only if a target cannot be completed.")
                from .team import WorkBoard
                board=WorkBoard(p.root)
                solver_tools = (p.verify_fast,p.c_donors,board.take_assignment,board.finish_assignment,p.create_large_fixture,p.mixed_replay,p.status,p.brief,p.verify,p.history,p.inspect,p.create_fixture,p.create_call_fixture,p.create_internal_fixture,p.create_scalar_fixture,p.tooler.report_blocker,p.tooler.tooler_status)
                def pick_open(solvers: list[str]) -> dict:
                    """Select open functions from the title map and atomically assign one per idle configured solver."""
                    settings=json.loads((p.root/"agents.json").read_text())
                    if any(not s.startswith("solver-") or s not in settings["roster"] for s in solvers):
                        raise ValueError("Unknown solver")
                    return board.pick_open(p,list(dict.fromkeys(solvers)))
                role_tools = {"orchestrator":(pick_open,board.assignments,board.assign_solver,p.status,p.brief,p.history,p.tooler.tooler_status),"solver":solver_tools,"tooler":(p.tooler.claim_tooler,p.tooler.test_tooler,p.tooler.test_native_profile,p.tooler.tooler_status),
                              "reviewer":(p.tooler.review_decision,)}
                if a.role=="tooler" and os.getenv("DECOMP_TICKET"):
                    from .tooler_session import tools
                    role_tools["tooler"]=tools(p,os.environ["DECOMP_TICKET"])
                    server=MCPServer(name="decomp-rust",instructions="Work only on the supplied Tooler ticket.")
                if a.role=="solver" and os.getenv("DECOMP_TARGETS"):
                    from .solver import tools
                    role_tools["solver"]=tools(p,board,os.environ["DECOMP_SOLVER"],json.loads(os.environ["DECOMP_TARGETS"]))
                    server=MCPServer(name="decomp-rust",instructions="Use the supplied assignment packet. Submit only its targets.")
                for tool in role_tools[a.role]:
                    server.tool(name="rust_"+tool.__name__)(tool)
                return server.run()
            if a.action=="functions":
                from . import elf_image
                elf=elf_image.ElfImage.cached(p.data)
                reg=set(p.status())
                result=[dict(name=name,address=hex(addr),size=size,registered=name in reg)
                        for addr,(size,name,_) in sorted(elf.functions().items())]
            elif a.action=="synthesize":
                from . import synthesis
                from .team import WorkBoard
                from contextlib import closing
                if a.functions or not p.is_second_son:
                    result=synthesis.sweep_elf(p,names=a.functions or None,limit=a.limit)
                else:
                    with closing(WorkBoard(p.root).connect()) as db:
                        if db.execute("SELECT 1 FROM sqlite_master WHERE name='preflight'").fetchone():
                            result=synthesis.sweep(p,db)
                        else:
                            result=synthesis.sweep_elf(p,limit=a.limit)
            elif a.action=="benchmark-binary":
                from .binary import benchmark
                result=benchmark(p,a.alternate_rustc)
            elif a.action=="verify-fast":
                result=p.verify_fast(a.function,a.source.read_text())
            elif a.action == "local-solve":
                from . import acceleration, library, inventory
                from .team import WorkBoard
                board=WorkBoard(p.root)
                library.sync(p)
                inventory.refresh(board,p)
                result=acceleration.local_pass(p,board)
            elif a.action == "helper-boundaries":
                from . import boundaries, inventory
                from .team import WorkBoard
                from contextlib import closing
                board=WorkBoard(p.root)
                inventory.refresh(board,p)
                with closing(board.connect()) as db:
                    if not boundaries.available(db,"main"):
                        raise ValueError("Import the matching C catalog before indexing helpers")
                    result=dict(counts=boundaries.summary(db),symbols={})
                    for fn in a.symbols:
                        row=db.execute("SELECT * FROM helper_ranges WHERE name=?",(fn,)).fetchone()
                        if row:
                            result["symbols"][fn]=dict(row,targets=json.loads(row["targets"]))
                        else:
                            result["symbols"][fn]={"kind":"unconfirmed"}
            elif a.action == "generate-fixture":
                if (p.root/"fixtures"/(a.function+".json")).exists() or a.function in p.cases:
                    raise ValueError("Fixture already registered for this symbol")
                if not p.is_second_son:
                    result=p._register_general(a.function)
                else:
                    from . import generated, generated_runner, inventory
                    from .team import WorkBoard
                    from contextlib import closing
                    board=WorkBoard(p.root)
                    inventory.refresh(board,p)
                    with closing(board.connect()) as db:
                        row=db.execute("SELECT size FROM inventory_check WHERE name=? AND kind IN ('leaf','body','caller')",(a.function,)).fetchone()
                    if row:
                        try:
                            result=p.register(a.function,generated.plan(p.data,a.function,row[0]),generated_runner)
                        except ValueError:
                            result=p._register_general(a.function,row[0])
                    else:
                        result=p._register_general(a.function)
                result["coverage"]=p.custom(a.function)["coverage"]
            elif a.action == "stress-replay":
                result=p.stress_replay(a.function,a.source.read_text(),count=a.count)
            elif a.action == "audit-verify":
                from . import verifier
                any_flag=a.subsystems or a.unmocked or a.adversarial or a.formal or a.legacy or a.all
                result=verifier.audit(
                    p,
                    a.functions or None,
                    subsystems=a.all or a.subsystems or not any_flag,
                    unmocked=a.all or a.unmocked or not any_flag,
                    adversarial=a.all or a.adversarial,
                    formal=a.all or a.formal,
                    legacy=a.all or a.legacy,
                    limit=a.limit,
                )
            elif a.action == "infer-abi":
                from . import routing
                result=routing.abi_hint(p,a.function)
            elif a.action == "recover-queue":
                from . import recovery, inventory, library
                from .team import WorkBoard
                library.sync(p)
                inventory.refresh(WorkBoard(p.root),p)
                report=recovery.check(p,preview=a.preview)
                result={k:v for k,v in report.items() if k!="results"}
                result["passes"]=[r["function"] for r in report["results"] if r["state"]=="passed"]
            elif a.action == "check-queue":
                from .queue_check import check
                result=check(p)
            elif a.action == "import-c-matches":
                from .c_matches import import_catalog
                result=import_catalog(p,a.database,a.slug)
            elif a.action == "mixed-replay":
                files=json.loads(a.manifest.read_text())
                result=p.mixed_replay(a.function,{n:(a.manifest.parent/path).read_text() for n,path in files.items()},
                                      json.loads(a.extend.read_text()) if a.extend else None)
            elif a.action == "create-large-fixture":
                result=p.create_large_fixture(a.function)
            elif a.action == "create-fixture":
                result=p.create_fixture(**json.loads(a.manifest.read_text()))
            elif a.action == "create-scalar-fixture":
                result=p.create_scalar_fixture(**json.loads(a.manifest.read_text()))
            elif a.action == "create-internal-fixture":
                result=p.create_internal_fixture(**json.loads(a.manifest.read_text()))
            elif a.action == "create-call-fixture":
                result=p.create_call_fixture(**json.loads(a.manifest.read_text()))
            elif a.action == "inspect":
                result=p.inspect(a.function,a.size)
            elif a.action == "verify":
                result = p.verify(a.function,p.revision(a.function),a.source.read_text())
            elif a.action == "export":
                result = p.export(a.function,a.run,a.dest)
            elif a.action == "export-crate":
                from . import crate_export
                result = crate_export.export_crate(p, a.dest, shards=a.shards, crate_name=a.crate_name)
            elif a.action == "polish-link":
                from . import polish_linker
                br = None
                if a.bisect:
                    lo_s, hi_s = a.bisect.split(":", 1)
                    br = (int(lo_s), int(hi_s))
                result = polish_linker.run_pipeline(
                    p,
                    dest_dir=a.dest,
                    auto_abi_fix=a.auto_abi_fix,
                    skip_build=a.skip_build,
                    bisect_range=br,
                    progress=lambda msg: print(msg, file=sys.stderr, flush=True),
                )
            elif a.action == "polish-readability":
                from . import readability_polish, team
                result = readability_polish.run_readability_pass(
                    p,
                    dest_dir=a.dest,
                    progress=lambda msg: print(msg, file=sys.stderr, flush=True),
                )
                if a.queue_solvers > 0:
                    result["queued_for_solvers"] = readability_polish.queue_readability_refactors(
                        p, team.WorkBoard(p.root), limit=a.queue_solvers, max_score=a.max_score
                    )
            elif a.action == "apply-symbol-names":
                from . import readability_polish
                result = readability_polish.propagate_all_symbol_names(p.root)
            elif a.action == "port-windows-vulkan":
                from . import windows_vulkan_port, team
                result = windows_vulkan_port.export_windows_vulkan_crate(
                    p,
                    dest_dir=a.dest,
                    progress=lambda msg: print(msg, file=sys.stderr, flush=True),
                )
                dest_out = Path(result["dest"])
                if a.verify_platform:
                    result["platform_compile"] = windows_vulkan_port.verify_windows_vulkan_platform(dest_out)
                if a.queue_subsystems:
                    result["queued_subsystems"] = windows_vulkan_port.queue_windows_subsystems(
                        p, team.WorkBoard(p.root), dest_dir=dest_out
                    )
                if a.queue_solvers > 0:
                    doms = tuple(d.strip() for d in a.domains.split(",") if d.strip())
                    result["queued_for_solvers"] = windows_vulkan_port.queue_windows_vulkan_rewrites(
                        p, team.WorkBoard(p.root), domains=doms, limit_per_domain=a.queue_solvers, dest_dir=dest_out
                    )
            elif a.action == "convert-c-matches":
                from . import c_convert
                result = c_convert.convert_batch(
                    p,
                    max_c_bytes=a.max_c_bytes,
                    limit=a.limit,
                    workers=a.workers,
                    functions=a.functions or None,
                    commit=not a.dry_run,
                )
            elif a.action == "convert-c-matches-v2":
                from . import c_convert_v2
                result = c_convert_v2.convert_batch_v2(
                    p,
                    max_c_bytes=a.max_c_bytes,
                    limit=a.limit,
                    workers=a.workers,
                    functions=a.functions or None,
                    include_open_fixtures=not a.skip_open_fixtures,
                    commit=not a.dry_run,
                    ignore_cache=a.ignore_cache,
                )
            elif a.action == "analyze-blockers":
                from . import blocker_miner
                result = blocker_miner.analyze_blockers(
                    p,
                    limit=a.limit,
                    workers=a.workers,
                    out_path=a.out,
                    only_coverage=not a.all_blockers,
                )
            elif a.action == "footprint-audit":
                result = footprint_diff.cli_run(p, a)
            elif a.action == "hunt-schedule":
                result = hunt_scheduler.cli_run(p, a)
            elif a.action == "addr-trace":
                from . import addr_trace
                result = addr_trace.cli_run(p, a)
            elif a.action == "c-donor-diff":
                from . import c_donor_diff
                if a.audit:
                    result = c_donor_diff.audit_unverified_c_donors(p)
                elif a.clear_noops:
                    result = c_donor_diff.batch_clear_pure_noops(p)
                elif a.register_leaves:
                    result = c_donor_diff.register_compile_ready_leaves(p)
                elif a.register_mocked:
                    result = c_donor_diff.register_mocked_c_donors(p)
                elif a.function and a.rust:
                    result = c_donor_diff.diff_rust_vs_c_donor(p, a.function, a.rust.read_text(), count=a.cases)
                else:
                    raise ValueError("Specify --audit, --clear-noops, --register-leaves, or --function + --rust")
            elif a.action == "native-diff-v2":
                from . import native_diff_v2
                if a.synthesize:
                    result = native_diff_v2.register_and_promote(p, [a.synthesize], overwrite_existing=a.overwrite)
                elif a.import_trace:
                    payload = json.loads(Path(a.import_trace).read_text())
                    result = native_diff_v2.import_runtime_trace_bundle(
                        p, payload, overwrite_existing=True
                    )
                elif a.import_insitu:
                    result = native_diff_v2.import_insitu_verified(p, Path(a.import_insitu))
                elif a.sweep_blocked:
                    import sqlite3
                    st = p.status()
                    adb = p.root / "assignments.sqlite"
                    deferred = set()
                    preflight_blocked = []
                    if adb.is_file():
                        with sqlite3.connect(str(adb)) as conn:
                            try:
                                deferred = {r[0] for r in conn.execute("SELECT function FROM deferred")}
                            except Exception:
                                pass
                            try:
                                preflight_blocked = [
                                    r[0] for r in conn.execute("SELECT name FROM preflight WHERE error IS NOT NULL AND error != ''")
                                ]
                            except Exception:
                                pass
                    blocked = sorted(
                        fn for fn in set(preflight_blocked)
                        if fn.startswith("func_") and int(fn[5:], 16) < 0x984350
                        and fn not in deferred
                        and (st.get(fn) or {}).get("status") not in ("verified", "open")
                        and not (p.root / "fixtures" / f"{fn}.json").is_file()
                    )
                    if a.limit > 0:
                        blocked = blocked[: a.limit]
                    result = native_diff_v2.register_and_promote(p, blocked, overwrite_existing=a.overwrite)
                else:
                    raise ValueError("Specify --synthesize <fn>, --sweep-blocked, or --import-trace <json>")
            elif a.action == "cegar-kb-bootstrap":
                from . import cegar_kb
                result = cegar_kb.bootstrap_from_fixtures(p.root)
            elif a.action == "self-improve-harness":
                from . import cegar_architect
                from .team import WorkBoard
                result = cegar_architect.run_self_improve_round(
                    p,
                    WorkBoard(p.root),
                    cluster_query=a.cluster,
                    model_override=a.model,
                    min_unlocks=a.min_unlocks,
                    bootstrap_kb=not a.no_kb_bootstrap,
                )
            elif a.action == "status":
                result = p.status()
            else:
                result = getattr(p,a.action)(a.function)
        print(json.dumps(result, indent=2))
        return int(a.action in ("verify","verify-fast") and result["verdict"] not in ("replay_passed","binary_verified"))
    except (OSError, ValueError) as exc:
        parser.exit(2, f"decomp-rust: {exc}\n")


if __name__ == "__main__":
    sys.exit(main())
