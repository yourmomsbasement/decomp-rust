"""Differential x86 replay for the pinned nullable TLS virtual tail-call family."""
import json
import random
import struct
import sys
from pathlib import Path
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE, UC_PROT_READ
from unicorn import x86_const as X

if __package__:
    from . import boundaries, scalar_fixture as scalar
else:
    import boundaries, scalar_fixture as scalar

TLS=0x21000000
OFFSET=0xd9e060
STUB=0x22000000
COUNT=24
PREFIX=bytes.fromhex("534889fb4885db742964488b042500000000480305")
LOOKUP=bytes.fromhex("488b00488b7858488b07488b40184889deba")
TAIL=bytes.fromhex("5bffe05bc3")

def plan(image,name,size):
    addr=int(name[5:],16)
    body=image[addr+16384:addr+16384+52]
    if (size!=52 or body[:21]!=PREFIX or body[25:43]!=LOOKUP or body[47:]!=TAIL or
        addr+25+struct.unpack_from("<i",body,21)[0]!=OFFSET or
        boundaries.cached_frames(image).get(addr,(0,))[0]!=size):
        raise ValueError("Not a confirmed TLS tail wrapper")
    return dict(kind="generated",tls_tail=True,function=name,size=size,buffer_bytes=16384,
                routines={name:dict(args=["ptr"],returns="void",size=size)},
                bindings={"DECOMP_THREAD_BASE":TLS,"D_00D9E060":OFFSET},links=[],
                tls_contract="DECOMP_THREAD_BASE is an extern C static u8 symbol whose address is FS base. Read FS:[0] and the signed offset at D_00D9E060 as unaligned 64-bit values. Dispatch through the loaded vtable slot as unsafe extern C fn(*mut u8,*mut u8,u32) returning (). The external service is simulated.")

def negative(spec):
    return '#[no_mangle] pub unsafe extern "C" fn '+spec["function"]+'(_: *mut u8) {}'

def check_type(spec):
    return 'const _: unsafe extern "C" fn(*mut u8) = '+spec["function"]+';'

class Guest:
    def __init__(self,image,spec,lib):
        vm=self.vm=Uc(UC_ARCH_X86,UC_MODE_64)
        name=spec["function"]
        entry=int(name[5:],16)
        self.entry=entry
        if lib:
            self.entry=scalar.load_candidate(vm,lib,name,spec["bindings"])
        else:
            start=entry&~4095
            vm.mem_map(start,((entry+52-start+4095)//4096)*4096,scalar.RX)
            vm.mem_write(entry,image[entry+16384:entry+16384+52])
        for start,size,mode in [(TLS,4096,UC_PROT_READ),(OFFSET&~4095,4096,UC_PROT_READ),
                                (STUB,4096,scalar.RX),(scalar.ARENA,16384,scalar.RW),(scalar.STACK,65536,scalar.RW)]:
            vm.mem_map(start,size,mode)
        vm.reg_write(X.UC_X86_REG_FS_BASE,TLS)
        vm.hook_add(UC_HOOK_CODE,self.trace)
        self.initial=vm.context_save()
        self.visited=set()

    def trace(self,vm,pc,size,data):
        if STUB<=pc<STUB+4096:
            if pc!=self.target:raise ValueError("Unexpected virtual destination")
            self.calls.append((pc,*(vm.reg_read(r) for r in scalar.REGS[:2]),vm.reg_read(X.UC_X86_REG_EDX),
                               bytes(vm.mem_read(scalar.ARENA,16384))))
        else:
            self.visited.add(pc)

    def run(self,i):
        vm=self.vm
        vm.context_restore(self.initial)
        rng=random.Random(48213+i)
        base=scalar.ARENA
        vm.mem_write(base,rng.randbytes(16384))
        vm.mem_write(scalar.STACK,bytes(65536))
        def put(addr,value):vm.mem_write(addr,struct.pack("<Q",value&((1<<64)-1)))
        obj=base+8*rng.randrange(128)
        offset=(-1 if i%2 else 1)*8*rng.randrange(1,64)
        thread=base+4096+8*rng.randrange(128)
        service=base+8192+8*rng.randrange(128)
        table=base+12288+8*rng.randrange(128)
        self.target=STUB+16*rng.randrange(256)
        vm.mem_write(self.target,b"\xc3")
        put(TLS,base+2048)
        put(OFFSET,offset)
        put(base+2048+offset,thread)
        put(thread+88,service)
        put(service,table)
        put(table+24,self.target)
        sp=scalar.STACK+65536-8
        put(sp,scalar.END)
        vm.reg_write(X.UC_X86_REG_RSP,sp)
        vm.reg_write(X.UC_X86_REG_RDI,0 if i%3==0 else obj)
        saved=[X.UC_X86_REG_RBX,X.UC_X86_REG_RBP,X.UC_X86_REG_R12,X.UC_X86_REG_R13,X.UC_X86_REG_R14,X.UC_X86_REG_R15]
        for r in saved:vm.reg_write(r,rng.getrandbits(64))
        before=[vm.reg_read(r) for r in saved]
        self.calls=[]
        vm.emu_start(self.entry,scalar.END,count=2048)
        if (vm.reg_read(X.UC_X86_REG_RIP)!=scalar.END or vm.reg_read(X.UC_X86_REG_RSP)!=sp+8 or
                before!=[vm.reg_read(r) for r in saved]):
            raise ValueError("Invalid ABI exit")
        return self.calls,bytes(vm.mem_read(base,16384))

def execute(image,spec,lib=None):
    name=spec["function"]
    expected=plan(image,name,spec["size"])
    original=Guest(image,expected,None)
    candidate=Guest(image,expected,lib) if lib else None
    for i in range(COUNT):
        reference=original.run(i)
        if len(reference[0])!=int(i%3!=0):raise ValueError("Incomplete reference trace")
        if candidate and reference!=candidate.run(i):
            raise ValueError(f"Generated mismatch in TLS dispatch or object state, case {i}")
    pcs={o.address for o in boundaries.inspect(image,name,52)[2]}
    if original.visited!=pcs:raise ValueError("Incomplete wrapper coverage")
    expected.update(cases=list(range(COUNT)),coverage=dict(cases=COUNT,visited=len(pcs),instructions=len(pcs),
                    branches=2,edges=2,simulated_calls=16,targets=[]))
    if spec!=(expected if "cases" in spec else plan(image,name,52)):raise ValueError("Changed TLS contract")
    return expected

if __name__=="__main__":
    spec=json.loads(Path(sys.argv[1]).read_text())
    result=execute(Path(sys.argv[2]).read_bytes(),spec,*sys.argv[3:])
    print(f"{COUNT} generated replays passed, 16 simulated TLS calls and 8 null paths" if "cases" in spec else json.dumps(result))
