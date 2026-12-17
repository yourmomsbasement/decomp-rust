"""Test nested inference, bounded VEX execution and recovery on a project copy."""
from contextlib import closing
import json
from pathlib import Path
import shutil
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, x86_const as X

from decomp_rust import abi_runner, library, recovery, recursive_abi, routing
from decomp_rust.cli import Project
from decomp_rust.team import WorkBoard
from routing_batch import snapshot


def reject(action,message):
    try:
        action()
    except ValueError as exc:
        assert message in str(exc),exc
    else:
        raise AssertionError("Expected rejection for "+message)


def unit():
    decoder = Cs(CS_ARCH_X86,CS_MODE_64)
    decoder.detail = True
    def decode(code):
        return list(decoder.disasm(bytes.fromhex(code),0x4000))
    def analyze(code,children=None):
        return recursive_abi.analyze_ops("wrapper",decode(code),children or {})
    child = {"func_00004005":dict(args=["ptr","u32"],returns="u32")}
    hint,edges = analyze("e900000000",child)
    assert hint["args"]==["ptr","u32"] and hint["returns"]=="u32" and edges[0]["tail"]
    assert analyze("4889fb 8b03 c3")[0]["args"]==["ptr"]
    reject(lambda:analyze("89ff 8b07 c3"),"Truncated pointer")
    assert analyze("31f6 89f0 c3")[0]["args"]==[]
    reject(lambda:analyze("e800000000 8b07 c3",child),"Undefined register rdi")
    reject(lambda:analyze("8b442408 c3"),"Stack ABI")
    reject(lambda:analyze("7501 90 c3"),"Branch-dependent")
    reject(lambda:recursive_abi.resolve(None,"a",{"a":{"helpers":["b"]},"b":{"helpers":["a"]}},{}),"cycle")
    vm = Uc(UC_ARCH_X86,UC_MODE_64)
    vm.mem_map(0x4000,4096)
    vm.mem_map(0x8000,4096)
    vm.reg_write(X.UC_X86_REG_RBX,0x8000)
    values = bytes(range(32))
    vm.mem_write(0x4010,values)
    def step(code):
        op, = decode(code)
        abi_runner.vector_step(vm,op,0x8000,32,{0x4000})
        assert vm.reg_read(X.UC_X86_REG_RIP)==0x4000+op.size
    step("c5fc100508000000")
    step("c5fc1103")
    assert vm.mem_read(0x8000,32)==values
    step("c5f857c0")
    assert vm.reg_read(X.UC_X86_REG_YMM0)==0
    step("c5f8100508000000")
    assert vm.reg_read(X.UC_X86_REG_YMM0)==int.from_bytes(values[:16],"little")
    step("c5fa100508000000")
    assert vm.reg_read(X.UC_X86_REG_YMM0)==int.from_bytes(values[:4],"little")
    reject(lambda:step("c5fc114301"),"outside declared arena")
    reject(lambda:step("c5fc1003"),"Unconfirmed vector constant")


def check(p):
    jobs=WorkBoard(p.root).assignments()
    mutations={
        "func_0085E1C0":("p, a, b);","p, b, a);","Helper order, arguments or returns"),
        "func_000BF2C0":("0xffffc7c0ffffffff","0xffffc7c0fffffffe","Final object state"),
        "func_00544840":("v.add(0x10)","v.add(0x18)","Final object state"),
    }
    with closing(p.tooler.db()) as db,db:
        saved={n:json.loads(v)["source"] for n,v in db.execute(
            "SELECT json_extract(payload,'$.manifest.function'),payload FROM ticket ORDER BY rowid")}
        for n in mutations:
            (p.root/"fixtures"/(n+".json")).unlink(missing_ok=True)
            shutil.rmtree(p.root/"runs"/n,ignore_errors=True)
            db.execute("UPDATE ticket SET stage='queued',result=NULL WHERE json_extract(payload,'$.manifest.function')=?",(n,))
    name="func_0085E1C0"
    hint=routing.abi_hint(p,name)
    assert hint["routines"][name]["args"]==["ptr","u32","u32"]
    assert hint["abi_evidence"]["func_0085AF30"]["calls"][0]["forwarded"]==["rdi","rdx"]
    assert library.packet(p,name)["forwarded_args"]==["ptr","u32","u32"]
    for n in ("func_007DA5E0","func_007E2120"):
        reject(lambda:routing.infer(p,n,saved[n]),"at rsi")
    reject(lambda:routing.abi_hint(p,"func_00084960"),"Unsupported live-in xmm0")
    pending=p.tooler.pending_functions()
    preview=recovery.check(p,preview=True)
    assert pending==p.tooler.pending_functions()
    report=recovery.check(p)
    passed={r["function"]:r for r in report["results"] if r["state"]=="passed"}
    assert set(passed)=={r["function"] for r in preview["results"] if r["state"]=="passed"}
    assert set(mutations)<=passed.keys(),report["totals"]
    assert jobs==WorkBoard(p.root).assignments()
    for n,row in passed.items():
        source=(p.root/"runs"/n/row["run"]/"candidate.rs").read_text()
        assert source==saved[n]
        if n in mutations:
            old,new,reason=mutations[n]
            assert old in source
            result=p.verify(n,p.revision(n),source.replace(old,new))
            assert result["verdict"]=="replay_failed" and reason in result["detail"],result
    spec=p.custom(name)
    spec["abi_evidence"][name]["calls"][0]["forwarded"]=[]
    reject(lambda:p.register(name,spec,p.runner(spec)),"ABI evidence differs")
    assert not recovery.check(p)["totals"].get("passed")
    print("Snapshot verified",report["totals"],"including negative controls and repeat recovery")


if __name__=="__main__":
    unit()
    if len(sys.argv)>1:
        with tempfile.TemporaryDirectory() as tmp:
            check(snapshot(Project(Path(sys.argv[1])),Path(tmp)))
