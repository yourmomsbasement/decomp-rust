"""Isolated replay for recursive contracts and address-only RELRO references."""
import json
from pathlib import Path
import sys

from unicorn import UC_HOOK_MEM_READ, x86_const as X

if __package__:
    from . import boundaries, frame_runner, routed_fixture, recursive_abi
else:
    import boundaries, frame_runner, routed_fixture, recursive_abi

RELRO = (0xcc8000,0xd9d000)


def manifest(image,function,routines,buffer_bytes,cases,bindings,evidence):
    spec = frame_runner.manifest(image,function,routines,buffer_bytes,cases,bindings)
    for name,abi in routines.items():
        _,_,ops = boundaries.inspect(image,name,abi["size"])
        inferred,edges = recursive_abi.analyze_ops(name,ops,routines)
        proof = evidence[name]
        if (proof["inputs"]!=inferred["register_reads"] or proof["calls"]!=edges
                or proof["result"]!=inferred["returns"]):
            raise ValueError("ABI evidence differs from image for "+name)
        for i,t in enumerate(inferred["args"]):
            if (i>=len(abi["args"]) or (t=="ptr" and abi["args"][i]!="ptr")
                    or routed_fixture.WIDTH[abi["args"][i]]<routed_fixture.WIDTH[t]):
                raise ValueError("ABI input conflict for "+name)
        if not proof["declared"] and (inferred["args"]!=abi["args"] or inferred["returns"]!=abi["returns"]):
            raise ValueError("Inferred ABI differs from image for "+name)
        for op in ops:
            for arg in op.operands:
                if arg.type==3 and op.reg_name(arg.mem.base)=="rip":
                    addr = op.address+op.size+arg.mem.disp
                    if RELRO[0]<=addr<RELRO[1] and op.mnemonic!="lea":
                        raise ValueError("Relocated data read needs a contract in "+name)
    return dict(spec,abi_version=1,abi_evidence=evidence)


def vector_step(vm,op,arena,size,pages):
    """Execute only decoded VEX zero idioms, constant loads and arena stores."""
    args = op.operands
    def ymm(arg):
        reg = op.reg_name(arg.reg)
        if not reg.startswith(("xmm","ymm")) or int(reg[3:])>=16:
            raise ValueError("Unsupported vector register")
        return X.UC_X86_REG_YMM0+int(reg[3:])

    if op.bytes[0] not in (0xc4,0xc5):
        raise ValueError("Expected a VEX instruction")
    if op.mnemonic=="vxorps" and args[1].reg==args[2].reg and args[2].type==1:
        vm.reg_write(ymm(args[0]),0)
    elif op.mnemonic in ("vmovups","vmovss") and len(args)==2:
        load = args[1].type==3
        reg,mem = args if load else reversed(args)
        width = mem.size
        if (reg.type!=1 or mem.type!=3 or mem.mem.index or mem.mem.segment
                or width not in ((4,) if op.mnemonic=="vmovss" else (16,32))):
            raise ValueError("Unsupported vector operands")
        base = op.reg_name(mem.mem.base)
        if load:
            addr = op.address+op.size+mem.mem.disp
            if (base!="rip" or not 0x4000<=addr<=0xcc55b8-width
                    or any(page not in pages for page in range(addr&~4095,addr+width,4096))):
                raise ValueError("Unconfirmed vector constant")
            vm.reg_write(ymm(reg),int.from_bytes(vm.mem_read(addr,width),"little"))
        else:
            if base not in ("rbx","rdi","rsi","rdx","r8","r9","rcx","rax","r12","r13","r14","r15"):
                raise ValueError("Unsupported vector store base")
            addr = vm.reg_read(getattr(X,"UC_X86_REG_"+base.upper()))+mem.mem.disp
            if not arena<=addr<=arena+size-width:
                raise ValueError("Vector store outside declared arena")
            vm.mem_write(addr,vm.reg_read(ymm(reg)).to_bytes(32,"little")[:width])
    else:
        raise ValueError("Unsupported vector instruction "+op.mnemonic)
    vm.reg_write(X.UC_X86_REG_RIP,op.address+op.size)


def main():
    spec = json.loads(Path(sys.argv[1]).read_text())
    image = Path(sys.argv[2]).read_bytes()
    args = [spec[k] for k in ("function","routines","buffer_bytes","cases","bindings")]
    if manifest(image,*args,spec["abi_evidence"])!=spec:
        raise ValueError("Recursive fixture differs from unwind evidence")
    routed_fixture.scalar.inspect_body = boundaries.inspect
    # These pointers may be stored or compared. Neither side can read an
    # unrelocated vtable, even indirectly through a copied address.
    routed_fixture.SEGMENTS += ((RELRO[0],RELRO[1],RELRO[1],False),)

    def reject_read(vm,access,address,size,value,data):
        raise ValueError(f"Unresolved RELRO read at {address:#x}")

    vectors = {op.address:op for name,abi in spec["routines"].items()
               for op in boundaries.inspect(image,name,abi["size"])[2]
               if op.mnemonic in ("vxorps","vmovups","vmovss")}

    class Guest(routed_fixture.Guest):
        def __init__(self,*params):
            self.pages = params[-1]
            super().__init__(*params)
            self.vm.hook_add(UC_HOOK_MEM_READ,reject_read,begin=RELRO[0],end=RELRO[1]-1)

        def trace(self,vm,addr,size,data):
            super().trace(vm,addr,size,data)
            if addr in vectors and addr not in self.redirects:
                vector_step(vm,vectors[addr],routed_fixture.scalar.ARENA,self.size,self.pages)

    routed_fixture.Guest = Guest
    checked = routed_fixture.make(image,*args)
    routed_fixture.__name__ = "__main__"
    routed_fixture.execute(image,checked,*sys.argv[3:])


if __name__=="__main__":
    main()
