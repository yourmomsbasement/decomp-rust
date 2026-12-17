"""Isolated x86-64 replay of inferred integer contracts and pinned guest data."""
import hashlib
import json
from pathlib import Path
import random
import re
import sys

from unicorn import UC_PROT_READ, UC_PROT_WRITE, UC_HOOK_MEM_WRITE
from unicorn.x86_const import UC_X86_REG_RAX
if __package__:
    from . import scalar_fixture as scalar
else:
    import scalar_fixture as scalar

# Pinned program headers. Do not treat imports, TLS or relocation tables as data.
SEGMENTS=((0x4000,0xcc55b8,0xcc55b8,False),
          (0xda0000,0xe0b558,0x7fa547f,True))
WIDTH={"ptr":64,"u64":64,"u32":32,"u16":16,"u8":8,"void":0}
# Separate process only. Preserve the historical scalar judge's exact revision.
MASK={k:(1<<v)-1 for k,v in WIDTH.items()}


def pages_for(image,routines):
    pages={}
    refs=set()
    for name,contract in routines.items():
        _,_,ops=scalar.inspect_body(image,name,contract["size"],emulated=True)
        for op in ops:
            for arg in op.operands:
                if arg.type!=3 or op.reg_name(arg.mem.base)!="rip":
                    continue
                addr=op.address+op.size+arg.mem.disp
                if addr==0xd9de00:
                    continue
                for start,initialized,end,writable in SEGMENTS:
                    if start<=addr and addr+arg.size<=end:
                        if 0xda4060<=addr<0xda4090:
                            raise ValueError("Global requires TLS")
                        refs.add(addr)
                        for page in range(addr&~4095,addr+arg.size,4096):
                            if page<start or page+4096>end:
                                raise ValueError("Global on partial segment page")
                            data=image[0x4000+page:0x4000+min(page+4096,initialized)]
                            pages[page]=(data.ljust(4096,b"\0"),writable)
                        break
                else:
                    raise ValueError(f"Unresolved global or GOT {addr:#x}")
    if len(pages)>64:
        raise ValueError("Global page budget exceeded")
    return pages,sorted(refs)


def make(image,function,routines,buffer_bytes,cases,bindings):
    if function not in routines or not 1<=len(routines)<=32 or not 1<=len(cases)<=64:
        raise ValueError("Invalid replay graph or case count")
    if not 1<=buffer_bytes<=524288:
        raise ValueError("Arena limit exceeded")
    for contract in routines.values():
        if len(contract["args"])>6 or contract["returns"] not in MASK or any(
                t not in MASK or t=="void" for t in contract["args"]):
            raise ValueError("Unsupported calling convention")
    pages,refs=pages_for(image,routines)
    if any(addr not in refs or not re.fullmatch(r"[A-Za-z_]\w*",key) or key in routines
           for key,addr in bindings.items()):
        raise ValueError("Global must match a retail RIP reference")
    for case in cases:
        args=case["args"]
        types=routines[function]["args"]
        if len(args)!=len(types):
            raise ValueError("Invalid argument count")
        for t,v in zip(types,args):
            if type(v)!=int or not 0<=v<=(buffer_bytes-1 if t=="ptr" else MASK[t]):
                raise ValueError("Invalid argument")
        for addr,t,v in case.get("global_fields",[]):
            if addr not in refs or not pages[addr&~4095][1] or (addr&4095)+WIDTH[t]//8>4096:
                raise ValueError("Invalid writable reference")
            if t=="void" or not 0<=v<=(buffer_bytes-1 if t=="ptr" else MASK[t]):
                raise ValueError("Invalid global value")
        for off,t,v in case["fields"]:
            if t=="void" or not 0<=off<=buffer_bytes-WIDTH[t]//8 or not 0<=v<=(buffer_bytes-1 if t=="ptr" else MASK[t]):
                raise ValueError("Invalid arena field")
    return dict(kind="routed",function=function,size=routines[function]["size"],routines=routines,
                buffer_bytes=buffer_bytes,cases=cases,bindings=bindings,globals=refs,
                pages={hex(p):hashlib.sha256(data).hexdigest() for p,(data,_) in pages.items()})


class Guest(scalar.Replay):
    def __init__(self,image,spec,library,pages):
        super().__init__(image,spec,None)
        self.dirty=set()
        for page,(data,writable) in pages.items():
            self.vm.mem_map(page,4096,UC_PROT_READ|(UC_PROT_WRITE if writable else 0))
            self.vm.mem_write(page,data)
            if writable:
                self.vm.hook_add(UC_HOOK_MEM_WRITE,self.touch,begin=page,end=page+4095)
        if library:
            root=spec["function"]
            imports={n:int(n[5:],16) for n in spec["routines"] if n!=root}
            target=scalar.load_candidate(self.vm,library,root,imports|spec["bindings"])
            self.redirects[self.entry]=target
            self.routes[target]=(root,"rust")
            stop=self.entry+spec["size"]
            self.valid={pc for pc in self.valid if not self.entry<pc<stop}
            self.vm.mem_write(self.entry,b"\x90"*spec["size"])

    def touch(self,vm,access,address,size,value,data):
        self.dirty.update(range(address&~4095,address+size,4096))

    def reset(self,pages,refs,variant):
        for page,(data,writable) in pages.items():
            if writable:
                self.vm.mem_write(page,data)
        self.dirty.clear()
        # Keep the ELF initialization as the first case and perturb writable inputs.
        for addr in refs:
            page=addr&~4095
            if pages[page][1] and variant and addr+16<=page+4096:
                self.vm.mem_write(addr,variant.to_bytes(4,"little")*4)
                if addr==0x1d1db08:
                    self.vm.mem_write(addr+24,variant.to_bytes(4,"little")*4)
                if addr==0xe17170:
                    self.vm.mem_write(addr+0x6c,variant.to_bytes(4,"little"))


def execute(image,spec,library=None):
    if make(image,*(spec[k] for k in ("function","routines","buffer_bytes","cases","bindings")))!=spec:
        raise ValueError("Routed fixture differs from image")
    # This runner is a standalone process. Keep the shared scalar module immutable
    # for applications importing both judges in the same interpreter.
    if __name__!="__main__":
        raise ValueError("Launch routed replay through its isolated runner")
    scalar.MASK.update(MASK)
    pages,refs=pages_for(image,spec["routines"])
    original=Guest(image,spec,None,pages)
    candidate=Guest(image,spec,library,pages)
    seen=set()
    calls=0
    rng=random.Random(0x215D)
    count=0
    outcomes=set()
    changed=False
    dirty=set()
    for i,case in enumerate(spec["cases"]):
        args=[v+scalar.ARENA if t=="ptr" else v for t,v in zip(original.function["args"],case["args"])]
        for trial in range(4):
            size=spec["buffer_bytes"]
            buf=bytearray(bytes([trial*255])*size if trial<2 else rng.randbytes(size))
            for off,t,v in case["fields"]:
                width=WIDTH[t]//8
                buf[off:off+width]=(v+scalar.ARENA if t=="ptr" else v).to_bytes(width,"little")
            for guest in (original,candidate):
                guest.reset(pages,refs,(0,0xffffffff,2,0)[trial])
                for addr,t,v in case.get("global_fields",[]):
                    guest.vm.mem_write(addr,(v+scalar.ARENA if t=="ptr" else v).to_bytes(WIDTH[t]//8,"little"))
                guest.vm.mem_write(scalar.ARENA,bytes(buf))
                guest.vm.reg_write(UC_X86_REG_RAX,0x12345678)
            for repeat in range(2):
                events,ret,state=original.step(args)
                actual,value,end=candidate.step(args)
                if events!=actual:
                    raise ValueError(f"Helper order, arguments or returns differ in case {i}/{trial}")
                if ret!=value:
                    raise ValueError(f"Caller return differs in case {i}/{trial}: {ret} vs {value}")
                if state!=end:
                    raise ValueError(f"Final object state differs in case {i}/{trial}")
                dirty.update(original.dirty)
                for page in original.dirty|candidate.dirty:
                    if original.vm.mem_read(page,4096)!=candidate.vm.mem_read(page,4096):
                        raise ValueError(f"Global state differs at page {page:#x}")
                seen.update(e[1] for e in events if e[0]=="call")
                calls+=sum(e[0]=="call" for e in events)
                outcomes.add(ret)
                changed |= state!=buf or bool(original.dirty)
                count+=1
    if seen!=set(spec["routines"])-{spec["function"]}:
        raise ValueError("Unreached helper in inferred graph")
    if not calls and not changed and outcomes=={0}:
        raise ValueError("No observable effect")
    print(f"{count} routed replays passed, {calls} ordered helper calls and returns, {len(pages)} global pages, {len(dirty)} written, {len(outcomes)} distinct returns")


if __name__=="__main__":
    execute(Path(sys.argv[2]).read_bytes(),json.loads(Path(sys.argv[1]).read_text()),*sys.argv[3:])
