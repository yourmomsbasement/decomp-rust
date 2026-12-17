"""Independent seeded leaf traces in Unicorn, compared with the compiled Rust ABI."""
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import sys
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE
from unicorn import x86_const as X


def reference(code, address, spec, cache):
    from unicorn import __version__
    key=hashlib.sha256(Path(__file__).read_bytes()+__version__.encode()+code+json.dumps(spec,sort_keys=True).encode()).hexdigest()
    path=cache/key
    try:
        return json.loads(path.read_text())
    except (FileNotFoundError,ValueError):
        pass
    vm=Uc(UC_ARCH_X86,UC_MODE_64)
    base=address & ~4095
    vm.mem_map(base,8192)
    vm.mem_write(address,code)
    arena,stack,end=0x20000000,0x30000000,0x40000000
    vm.mem_map(arena,65536)
    vm.mem_map(stack,4096)
    vm.mem_write(stack,end.to_bytes(8,"little"))
    visited=set()
    edges=set()
    trace=[]
    def visit(uc,pc,size,data):
        if trace:
            edges.add((trace[-1],pc))
        trace.append(pc)
        visited.add(pc)
    vm.hook_add(UC_HOOK_CODE,visit)
    rng=random.Random(0x215D)
    cases=[]
    for index in range(40):
        length=spec["buffer_bytes"]
        data=bytes([index*255])*length if index<2 else rng.randbytes(length)
        value=rng.getrandbits(32)
        vm.mem_write(arena,data)
        for reg,v in ((X.UC_X86_REG_RDI,arena),(X.UC_X86_REG_RSI,value),(X.UC_X86_REG_RSP,stack),(X.UC_X86_REG_RAX,0)):
            vm.reg_write(reg,v)
        trace.clear()
        vm.emu_start(address,end,count=512)
        if vm.reg_read(X.UC_X86_REG_RIP)!=end:
            raise ValueError("Unfinished reference trace")
        result=vm.reg_read(X.UC_X86_REG_EAX)
        cases.append([data.hex(),value,result,vm.mem_read(arena,length).hex()])
    result=dict(cases=cases,visited=sorted(visited),edges=sorted(edges))
    from artifact_cache import publish
    publish(path,json.dumps(result).encode())
    return result


def validate(spec,image,lib,cache):
    from capstone import Cs,CS_ARCH_X86,CS_MODE_64
    address=int(spec["function"][5:],16)
    code=image[0x4000+address:0x4000+address+spec["size"]]
    ops=list(Cs(CS_ARCH_X86,CS_MODE_64).disasm(code,address))
    oracle=reference(code,address,spec,cache)
    test=getattr(C.CDLL(str(lib)),spec["function"])
    test.restype={"u32":C.c_uint32,"u8":C.c_uint8,"void":None}[spec["returns"]]
    test.argtypes=[C.c_void_p]+([C.c_uint32] if spec["argument"]=="u32" else [])
    for raw,value,expected,after in oracle["cases"]:
        buf=C.create_string_buffer(b'Z'*16+bytes.fromhex(raw)+b'Y'*16)
        actual=test(C.byref(buf,16),*([value] if len(test.argtypes)>1 else []))
        if test.restype and actual!=test.restype(expected).value:
            raise ValueError("Held-out return mismatch")
        if buf.raw[:-1]!=b'Z'*16+bytes.fromhex(after)+b'Y'*16:
            raise ValueError("Held-out state mismatch")
    # An unchanged buffer and zero return is the negative control.
    mask={"u32":0xffffffff,"u8":255,"void":0}[spec["returns"]]
    rejected=any(raw!=after or (ret & mask) for raw,_,ret,after in oracle["cases"])
    branches={i.address for i in ops if i.mnemonic in ("je","jne")}
    print(json.dumps(dict(branches=2*len(branches),edges=sum(pc in branches for pc,_ in oracle["edges"]),cases=len(oracle["cases"]),visited=len(oracle["visited"]),
                          instructions=len(ops),mutation_rejected=rejected)))


if __name__=="__main__":
    validate(json.loads(Path(sys.argv[1]).read_text()),Path(sys.argv[2]).read_bytes(),
             Path(sys.argv[3]),Path(sys.argv[4]))
