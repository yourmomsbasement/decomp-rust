"""Local Rust behavior project, replay judge and agent tools."""
import argparse
import hashlib
import json
import os
import platform
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

from . import authored, call_fixture, internal_fixture

FIXTURES = Path(__file__).with_name("fixtures")
REFERENCE = "614c3949a11a2bb3504207159cabbef492af1b9d"
CASES = json.loads((FIXTURES / "second-son.json").read_text())


def fixture_runner(spec):
    if spec.get("kind")=="scalar_calls":
        from . import scalar_fixture
        return scalar_fixture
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
    if hashlib.sha1(image.read_bytes()).hexdigest() != REFERENCE:
        raise ValueError("Unsupported reference image for the Second Son profile")
    root.mkdir(parents=True, exist_ok=True)
    # Publish a complete config atomically without replacing an existing project.
    with tempfile.NamedTemporaryFile(dir=root, mode="w") as temp:
        json.dump({"image": str(image), "reference_sha1": REFERENCE}, temp)
        temp.flush()
        os.link(temp.name, root / "project.json")
    return {"project": str(root), "profile": "Second Son", "registered": len(CASES)}


from .tooler import Tooler, runner as released_runner


class Project:
    def __init__(self, root):
        self.root = root.resolve()
        self.tooler = Tooler(self)
        self.leaf_release = None
        cfg = json.loads((root / "project.json").read_text())
        self.image = Path(cfg["image"])
        self.data = self.image.read_bytes()
        if hashlib.sha1(self.data).hexdigest() != REFERENCE:
            raise ValueError("Reference image differs from the registered build")

    def c_donors(self, function: str) -> dict:
        """Read matched C and build evidence for a function and its direct retail callees."""
        from .c_matches import donors
        return donors(self,function)

    def inspect(self, function: str, size: int) -> dict:
        """Inspect an unregistered retail body. Supply its image-relative symbol and byte size through ret."""
        # Inspection alone does not execute code. Keep the native leaf execution
        # limits independent of the read-only disassembly limit.
        if not authored.NAME.fullmatch(function) or type(size)!=int or not 0<size<=65536:
            raise ValueError("Expected a function symbol and 1–65536 code bytes")
        body, ins = authored.decode(self.data,function,size) if size<=512 else inspect_large_body(self.data,function,size)
        return dict(function=function, body_sha256=sha(body), assembly=[f"{i.address:08x} {i.mnemonic} {i.op_str}" for i in ins])

    def create_fixture(self, function: str, size: int, buffer_bytes: int, argument: str,
                       returns: str, inputs: list[int]) -> dict:
        """Register a fixed-offset leaf with one writable buffer, optional u32, and void/u8/u32 result."""
        if function in CASES:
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
        if spec["function"]!=function or spec.get("kind")!="large_simd":
            raise ValueError("Invalid native SIMD profile")
        return self.register(function,dict(spec,profile_release=key),engine)

    def create_call_fixture(self, function: str, size: int, buffer_bytes: int, helpers: dict[str,str]) -> dict:
        """Register a void single-object caller; map direct helper symbols to the fill contract."""
        if function in CASES:
            raise ValueError("Built-in fixture already registered")
        spec=call_fixture.validate(self.data,function,size,buffer_bytes,helpers)
        return self.register(function,spec,call_fixture)

    def create_internal_fixture(self, function: str, size: int, buffer_bytes: int, helpers: dict[str,int]) -> dict:
        """Register a single-receiver caller. Map every transitive internal helper symbol to its byte size."""
        if function in CASES:
            raise ValueError("Built-in fixture already registered")
        spec = internal_fixture.validate(self.data,function,size,buffer_bytes,helpers)
        return self.register(function,spec,internal_fixture)

    def create_scalar_fixture(self, function: str, buffer_bytes: int, routines: dict, cases: list[dict]) -> dict:
        """Replay declared internal integer ABIs. Supply size, args and returns per routine, and arena-relative inputs per case."""
        if function in CASES:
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
            try:
                trial = subprocess.run([sys.executable,"-E",runner.__file__,temp.name,str(self.image)],
                                       capture_output=True,text=True,timeout=30)
            except subprocess.TimeoutExpired as exc:
                raise ValueError("Reference smoke replay timed out") from exc
            if trial.returncode:
                raise ValueError("Reference smoke replay failed: " + trial.stderr[-500:])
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
        return self.brief(function)

    def custom(self,function):
        if not authored.NAME.fullmatch(function):
            raise ValueError("Invalid function symbol")
        path=self.root/"fixtures"/(function+".json")
        if not path.is_file():
            raise ValueError("Unknown fixture; inspect the function and create a fixture first")
        return json.loads(path.read_text())

    def profile(self,function):
        if function in CASES:
            return CASES[function]
        spec=self.custom(function)
        if spec.get("kind")=="large_simd":
            return dict(address=int(function[5:],16),size=spec["size"],abi=spec["abi"],expected=spec["expected"])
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
        return dict(address=int(function[5:],16),size=spec["size"],
                    abi=f"(*mut u8[{spec['buffer_bytes']}]"+(", u32" if spec["argument"]=="u32" else "")+
                        f") -> {spec['returns']}",expected=f"{count} return and whole-buffer comparisons passed")

    def revision(self, function):
        spec = self.profile(function)
        if function not in CASES:
            custom=self.custom(function)
            runner=self.runner(custom)
            return sha(json.dumps([REFERENCE,custom,sha(Path(runner.__file__).read_bytes())],sort_keys=True).encode())
        folder = FIXTURES / function
        inputs = [REFERENCE, spec, {p.name: sha(p.read_bytes()) for p in sorted(folder.iterdir()) if p.is_file()}]
        return sha(json.dumps(inputs, sort_keys=True).encode())

    def brief(self, function: str) -> dict:
        """Read target assembly, ABI and replay coverage."""
        from capstone import Cs, CS_ARCH_X86, CS_MODE_64
        spec = self.profile(function)
        address = spec["address"]
        start = 0x4000 + address
        asm = [f"{i.address:08x} {i.mnemonic} {i.op_str}" for i in
               Cs(CS_ARCH_X86, CS_MODE_64).disasm(self.data[start:start+spec["size"]], address)]
        return dict(function=function, revision=self.revision(function), abi=spec["abi"],
                    coverage=spec["expected"].rstrip(",;"), assembly=asm)

    def history(self, function: str) -> list[dict]:
        """Read the completed attempts and their replay verdicts."""
        self.profile(function)
        return [json.loads(p.read_text()) for p in sorted((self.root/"runs"/function).glob("run-*/result.json"))]

    def status(self, *, activity=False) -> dict:
        """List functions and identify verified candidates for the current fixture revision."""
        result = {}
        for function in [*CASES, *(p.stem for p in sorted((self.root/"fixtures").glob("*.json")))]:
            revision = self.revision(function)
            history = self.history(function)
            passed = [r["run"] for r in history
                      if r["revision"] == revision and r["verdict"] == "replay_passed"]
            item = {"status": "verified" if passed else "open", "verified_runs": passed}
            if activity:
                def finished(run):
                    return (self.root/"runs"/function/run/"result.json").stat().st_mtime_ns
                latest = max(history, key=lambda r: finished(r["run"]), default=None)
                item.update(attempts=len(history), latest_verdict=latest["verdict"] if latest else None,
                            matched_at=max((finished(run) for run in passed), default=0) // 1_000_000)
            result[function] = item
        return result

    def verify(self, function: str, revision: str, source: str) -> dict:
        """Compile trusted local Rust and compare the exported C ABI symbol to the retail routine."""
        spec = self.profile(function)
        if revision != self.revision(function):
            raise ValueError("Fixture revision changed; refresh the brief")
        source_limit = 262144 if function not in CASES and self.custom(function).get("kind") == "large_simd" else 65536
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
            result = dict(function=function, run=run, revision=revision, source_sha256=sha(source.encode()))
            rustc = os.environ.get("RUSTC", "rustc")
            stage = "setup"
            try:
                result["compiler"] = subprocess.check_output([rustc,"--version"],text=True,timeout=10).strip()
                stage = "compile"
                subprocess.run([rustc,"--edition=2021","--crate-type=cdylib","-O","candidate.rs","-o","candidate.so"],
                               cwd=work, capture_output=True, text=True, timeout=60, check=True)
                stage = "replay"
                if function in CASES:
                    command=[str(FIXTURES/function/"replay.py"),str(work/"candidate.so"),str(self.image)]
                else:
                    runner=self.runner(self.custom(function))
                    fixture=self.root/"fixtures"/(function+".json")
                    if {"leaf_release","profile_release"} & self.custom(function).keys():
                        fixture=work/"runner-input.json"
                        fixture.write_text(json.dumps({k:v for k,v in self.custom(function).items() if k not in ("leaf_release","profile_release")}))
                    command=[runner.__file__,str(fixture),str(self.image),str(work/"candidate.so")]
                proc = subprocess.run([sys.executable,"-E",*command],cwd=work,
                                      capture_output=True,text=True,timeout=60,check=True)
                if not proc.stdout.strip().startswith(spec["expected"]):
                    raise ValueError("Missing completed replay summary")
                result.update(verdict="replay_passed", detail=proc.stdout.strip())
            except (OSError, subprocess.SubprocessError, ValueError) as exc:
                result.update(verdict=stage+"_failed", detail=str(getattr(exc,"stderr","") or exc)[-3000:])
            (work/"candidate.so").unlink(missing_ok=True)
            (work/"result.json").write_text(json.dumps(result, indent=2))
            work.rename(parent/run)
        if function not in CASES and self.custom(function).get("kind")=="large_simd":
            self.tooler.record_profile_retry(result)
        return result

    def mixed_replay(self,function: str,replacements: dict[str,str], extension: dict | None = None) -> dict:
        """Compare a scalar fixture against retail with selected symbols replaced by Rust source."""
        from . import scalar_fixture
        spec=self.custom(function)
        if spec.get("profile_release"):
            runner=self.runner(spec)
            execute=getattr(runner,"mixed_replay",None)
            symbols=spec.get("mixed_symbols",[])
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
                path=Path(tmp)/(name+".rs")
                path.write_text(source)
                lib=path.with_suffix(".so")
                build=subprocess.run([os.getenv("RUSTC","rustc"),"--edition=2021","--crate-type=cdylib",
                                      "-O",path,"-o",lib],capture_output=True,text=True,timeout=60)
                if build.returncode:
                    raise ValueError(build.stderr[-3000:])
                libs[name]=lib
            return execute(self.data,{k:v for k,v in spec.items() if k!="profile_release"},replacements=libs)

    def export(self, function, run, dest):
        """Export a verified Rust module without overwriting existing work."""
        results = self.history(function)
        if not any(r["run"] == run and r["verdict"] == "replay_passed" and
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


def main():
    parser = argparse.ArgumentParser(prog="decomp-rust", description=__doc__)
    parser.add_argument("--project", type=Path, default=Path(".decomp-rust"))
    subs = parser.add_subparsers(dest="action", required=True)
    subs.add_parser("init").add_argument("image", type=Path)
    native=subs.add_parser("desktop",help="Open the native decompdecomp Rust project window")
    native.add_argument("--port",type=int,default=0)
    dashboard=subs.add_parser("ui")
    dashboard.add_argument("--port",type=int,default=6490)
    drop=subs.add_parser("drop-in")
    drop.add_argument("title",type=Path)
    inspect=subs.add_parser("inspect")
    inspect.add_argument("function")
    inspect.add_argument("size",type=int)
    mixed=subs.add_parser("mixed-replay")
    mixed.add_argument("function")
    mixed.add_argument("--extend",type=Path,help="JSON fixture extension with additional routines and cases")
    mixed.add_argument("manifest",type=Path,help="JSON object mapping symbols to Rust source paths relative to this manifest")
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
    a = parser.parse_args()
    try:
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
                server = MCPServer(name="decomp-rust", instructions="Choose an open function from rust_status. "
                                   "Read rust_brief. Implement its exported Rust function with the specified ABI. "
                                   "For a new fixed-offset leaf, use rust_inspect and rust_create_fixture with its symbol and byte size. For a supported direct caller, use rust_create_call_fixture for fills or rust_create_internal_fixture for internal initializer trees. For integer arguments and results use rust_create_scalar_fixture. Submit source and revision with rust_verify; use diagnostics to revise. Solvers submit reproducible leaf authoring failures with rust_report_blocker. Assign one Tooler to rust_claim_tooler and rust_test_tooler. The reviewer receives the staged diff and records rust_review_decision. The app ships approved revisions locally. Poll rust_tooler_status for the retry verdict.")
                from .team import WorkBoard
                board=WorkBoard(p.root)
                solver_tools = (p.c_donors,board.take_assignment,board.finish_assignment,p.create_large_fixture,p.mixed_replay,p.status,p.brief,p.verify,p.history,p.inspect,p.create_fixture,p.create_call_fixture,p.create_internal_fixture,p.create_scalar_fixture,p.tooler.report_blocker,p.tooler.tooler_status)
                def pick_open(solvers: list[str]) -> dict:
                    """Select open functions from the title map and atomically assign one per idle configured solver."""
                    settings=json.loads((p.root/"agents.json").read_text())
                    if any(not s.startswith("solver-") or s not in settings["roster"] for s in solvers):
                        raise ValueError("Unknown solver")
                    return board.pick_open(p,list(dict.fromkeys(solvers)))
                role_tools = {"orchestrator":(pick_open,board.assignments,board.assign_solver,p.status,p.brief,p.history,p.tooler.tooler_status),"solver":solver_tools,"tooler":(p.tooler.claim_tooler,p.tooler.test_tooler,p.tooler.test_native_profile,p.tooler.tooler_status),
                              "reviewer":(p.tooler.review_decision,)}
                for tool in role_tools[a.role]:
                    server.tool(name="rust_"+tool.__name__)(tool)
                return server.run()
            if a.action == "import-c-matches":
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
            elif a.action == "status":
                result = p.status()
            else:
                result = getattr(p,a.action)(a.function)
        print(json.dumps(result, indent=2))
        return int(a.action == "verify" and result["verdict"] != "replay_passed")
    except (OSError, ValueError) as exc:
        parser.exit(2, f"decomp-rust: {exc}\n")


if __name__ == "__main__":
    sys.exit(main())
