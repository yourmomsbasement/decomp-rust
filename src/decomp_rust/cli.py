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

from . import authored

FIXTURES = Path(__file__).with_name("fixtures")
REFERENCE = "614c3949a11a2bb3504207159cabbef492af1b9d"
CASES = json.loads((FIXTURES / "second-son.json").read_text())


def sha(data):
    return hashlib.sha256(data).hexdigest()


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


class Project:
    def __init__(self, root):
        self.root = root.resolve()
        cfg = json.loads((root / "project.json").read_text())
        self.image = Path(cfg["image"])
        self.data = self.image.read_bytes()
        if hashlib.sha1(self.data).hexdigest() != REFERENCE:
            raise ValueError("Reference image differs from the registered build")

    def inspect(self, function: str, size: int) -> dict:
        """Inspect an unregistered retail body. Supply its image-relative symbol and byte size through ret."""
        body, ins = authored.decode(self.data,function,size)
        return dict(function=function, body_sha256=sha(body), assembly=[f"{i.address:08x} {i.mnemonic} {i.op_str}" for i in ins])

    def create_fixture(self, function: str, size: int, buffer_bytes: int, argument: str,
                       returns: str, inputs: list[int]) -> dict:
        """Register a fixed-offset leaf with one writable buffer, optional u32, and void/u8/u32 result."""
        if function in CASES:
            raise ValueError("Built-in fixture already registered")
        spec = authored.validate(self.data,function,size,buffer_bytes,argument,returns,inputs)
        directory=self.root/"fixtures"
        directory.mkdir(exist_ok=True)
        target=directory/(function+".json")
        with tempfile.NamedTemporaryFile(dir=directory, mode="w") as temp:
            json.dump(spec,temp)
            temp.flush()
            if platform.system() != "Linux" or platform.machine() != "x86_64":
                raise ValueError("Fixture registration requires Linux x86-64")
            try:
                trial = subprocess.run([sys.executable,"-E",authored.__file__,temp.name,str(self.image)],
                                       capture_output=True,text=True,timeout=30)
            except subprocess.TimeoutExpired as exc:
                raise ValueError("Reference smoke replay timed out") from exc
            if trial.returncode:
                raise ValueError("Reference smoke replay failed: " + trial.stderr[-500:])
            try:
                os.link(temp.name,target)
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
        count=258*(4+len(spec["inputs"]) if spec["argument"]=="u32" else 2)
        return dict(address=int(function[5:],16),size=spec["size"],
                    abi=f"(*mut u8[{spec['buffer_bytes']}]"+(", u32" if spec["argument"]=="u32" else "")+
                        f") -> {spec['returns']}",expected=f"{count} return and whole-buffer comparisons passed")

    def revision(self, function):
        spec = self.profile(function)
        if function not in CASES:
            return sha(json.dumps([REFERENCE,self.custom(function),sha(Path(authored.__file__).read_bytes())],sort_keys=True).encode())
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

    def status(self) -> dict:
        """List functions and identify verified candidates for the current fixture revision."""
        result = {}
        for function in [*CASES, *(p.stem for p in sorted((self.root/"fixtures").glob("*.json")))]:
            revision = self.revision(function)
            passed = [r["run"] for r in self.history(function)
                      if r["revision"] == revision and r["verdict"] == "replay_passed"]
            result[function] = {"status": "verified" if passed else "open", "verified_runs": passed}
        return result

    def verify(self, function: str, revision: str, source: str) -> dict:
        """Compile trusted local Rust and compare the exported C ABI symbol to the retail routine."""
        spec = self.profile(function)
        if revision != self.revision(function):
            raise ValueError("Fixture revision changed; refresh the brief")
        if not source.strip() or len(source.encode()) > 65536:
            raise ValueError("Expected 1–65536 bytes of Rust source")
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
                    command=[authored.__file__,str(self.root/"fixtures"/(function+".json")),str(self.image),str(work/"candidate.so")]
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
        return result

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
    inspect=subs.add_parser("inspect")
    inspect.add_argument("function")
    inspect.add_argument("size",type=int)
    subs.add_parser("create-fixture").add_argument("manifest",type=Path)
    for cmd in ["status","brief","history","verify","export","serve"]:
        sub = subs.add_parser(cmd)
        if cmd in {"brief","history","verify","export"}:
            sub.add_argument("function")
        if cmd == "verify":
            sub.add_argument("source",type=Path)
        if cmd == "export":
            sub.add_argument("run")
            sub.add_argument("dest",type=Path)
    a = parser.parse_args()
    try:
        if a.action == "init":
            result = initialize(a.project,a.image)
        else:
            p = Project(a.project)
            if a.action == "serve":
                from mcp.server.mcpserver import MCPServer
                server = MCPServer(name="decomp-rust", instructions="Choose an open function from rust_status. "
                                   "Read rust_brief. Implement its exported Rust function with the specified ABI. "
                                   "For a new fixed-offset leaf, use rust_inspect and rust_create_fixture with its symbol and byte size. Submit source and revision with rust_verify; use diagnostics to revise.")
                for tool in (p.status,p.brief,p.verify,p.history,p.inspect,p.create_fixture):
                    server.tool(name="rust_"+tool.__name__)(tool)
                return server.run()
            if a.action == "create-fixture":
                result=p.create_fixture(**json.loads(a.manifest.read_text()))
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
