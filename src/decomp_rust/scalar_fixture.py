"""Replay integer ABI callers and their original helpers in bounded x86-64 memory."""
from collections import Counter
import hashlib
import json
import random
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_PROT_READ, UC_PROT_EXEC, UC_PROT_WRITE
from unicorn import x86_const as X

if __package__:
    from .call_fixture import inspect_body
else:
    from call_fixture import inspect_body

ARENA, STACK, END, RUST = 0x30000000, 0x40000000, 0x50000000, 0x60000000
REGS = [X.UC_X86_REG_RDI, X.UC_X86_REG_RSI, X.UC_X86_REG_RDX, X.UC_X86_REG_RCX, X.UC_X86_REG_R8, X.UC_X86_REG_R9]
MASK = {"u8":255,"u32":2**32-1,"u64":2**64-1,"ptr":2**64-1}
RW = UC_PROT_READ | UC_PROT_WRITE
RX = UC_PROT_READ | UC_PROT_EXEC


def validate(image,function,buffer_bytes,routines,cases):
    if type(buffer_bytes)!=int or not 1<=buffer_bytes<=65536 or not 2<=len(routines)<=32 or function not in routines:
        raise ValueError("Expected a bounded arena and caller plus helpers")
    bodies = {}
    for name,contract in routines.items():
        if set(contract)!={"size","args","returns"} or contract["returns"] not in ("u8","u32","u64"):
            raise ValueError("Specify size, args and scalar return width for every routine")
        args = contract["args"]
        if not isinstance(args,list) or len(args)>len(REGS) or any(t not in MASK for t in args):
            raise ValueError("Unsupported integer ABI")
        _,code,_ = inspect_body(image,name,contract["size"],emulated=True)
        bodies[name] = hashlib.sha256(code).hexdigest()
    if not 1<=len(cases)<=64:
        raise ValueError("Expected 1–64 replay cases")
    for case in cases:
        if set(case)!={"args","fields"} or len(case["args"])!=len(routines[function]["args"]):
            raise ValueError("Wrong case arguments")
        def check(t,v):
            if t not in MASK or type(v)!=int or not 0<=v<=(buffer_bytes-1 if t=="ptr" else MASK[t]):
                raise ValueError("Invalid scalar or arena offset")
        for t,v in zip(routines[function]["args"],case["args"]):
            check(t,v)
        for offset,t,v in case["fields"]:
            check(t,v)
            if type(offset)!=int or not 0<=offset<=buffer_bytes-(MASK[t].bit_length()//8):
                raise ValueError("Field outside arena")
    return dict(kind="scalar_calls",function=function,size=routines[function]["size"],buffer_bytes=buffer_bytes,
                routines=routines,cases=cases,bodies=bodies)


def load_candidate(vm,path,name,helpers,base=RUST):
    # Only mapped executable bytes can run. Unresolved runtime imports remain inaccessible.
    with open(path,"rb") as file:
        elf = ELFFile(file)
        if elf["e_machine"]!="EM_X86_64" or elf["e_type"]!="ET_DYN":
            raise ValueError("Expected an x86-64 Rust shared object")
        for segment in elf.iter_segments():
            if segment["p_type"]!="PT_LOAD": continue
            addr = base+segment["p_vaddr"]
            start = addr & ~4095
            size = (addr-start+segment["p_memsz"]+4095)&~4095
            if not size: continue
            flags = segment["p_flags"]
            vm.mem_map(start,size,(UC_PROT_READ if flags&4 else 0)|(UC_PROT_WRITE if flags&2 else 0)|(UC_PROT_EXEC if flags&1 else 0))
            vm.mem_write(addr,segment.data())
        for section in elf.iter_sections():
            if section["sh_type"]!="SHT_RELA": continue
            syms = elf.get_section(section["sh_link"])
            for reloc in section.iter_relocations():
                kind = reloc["r_info_type"]
                symbol = syms.get_symbol(reloc["r_info_sym"])
                if kind==8:
                    value = base+reloc["r_addend"]
                elif kind in (6,7,1):
                    value = helpers.get(symbol.name,0) if symbol["st_shndx"]=="SHN_UNDEF" else base+symbol["st_value"]
                    value += reloc["r_addend"]
                else:
                    continue
                vm.mem_write(base+reloc["r_offset"],struct.pack("<Q",value))
        return base+elf.get_section_by_name(".dynsym").get_symbol_by_name(name)[0]["st_value"]


class Replay:
    def __init__(self,image,spec,library,*,replacements=None):
        self.vm = vm = Uc(UC_ARCH_X86,UC_MODE_64)
        self.size = spec["buffer_bytes"]
        self.function = spec["routines"][spec["function"]]
        starts, pages, self.valid = {}, set(), set()
        if replacements is None:
            replacements = {spec["function"]:library} if library else {}
        self.helpers = {}
        self.routes = {}
        self.counts = Counter()
        redirects = {}
        self.redirects = redirects
        for name,contract in spec["routines"].items():
            addr,code,ops = inspect_body(image,name,contract["size"],emulated=True)

            for page in range(addr&~4095,addr+len(code),4096):
                if page not in pages:
                    vm.mem_map(page,4096,RX)
                    pages.add(page)
            if name not in replacements:
                vm.mem_write(addr,code)
                self.valid.update(i.address for i in ops)
            else:
                # Retail callers and Rust imports both target this entry gate.
                vm.mem_write(addr,b"\x90")
                self.valid.add(addr)
            starts[name]=addr
            if name!=spec["function"]:
                self.helpers[addr]=(name,contract)
        for idx,(name,path) in enumerate(sorted(replacements.items())):
            addr = starts[name]
            target = load_candidate(vm,path,name,starts,RUST+idx*0x1000000)
            redirects[addr] = target
            if addr in self.helpers:
                self.helpers[target] = self.helpers.pop(addr)
        for name,addr in starts.items():
            self.routes[redirects.get(addr,addr)] = (name,"rust" if addr in redirects else "original")
        self.entry = starts[spec["function"]]
        vm.mem_map(ARENA,(self.size+4095)&~4095,RW)
        # The pinned build loads its stack guard through this GOT slot.
        # Provide deterministic read-only guest data for both replay sides.
        guard_slot = 0xd9de00
        guard_page = guard_slot & ~4095
        vm.mem_map(guard_page,4096,UC_PROT_READ)
        vm.mem_write(guard_slot,struct.pack("<Q",guard_slot+8))
        vm.mem_write(guard_slot+8,struct.pack("<Q",0x6bda971c38456000))
        def guard_read(vm,access,addr,size,value,data):
            if addr not in (guard_slot,guard_slot+8) or size!=8:
                raise ValueError("Unsupported retail GOT read")
        vm.hook_add(UC_HOOK_MEM_READ,guard_read,begin=guard_page,end=guard_page+4095)
        vm.mem_map(STACK,65536,RW)
        vm.hook_add(UC_HOOK_CODE,self.trace)
        from unicorn import UC_HOOK_MEM_WRITE
        vm.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,self.check_bounds,begin=ARENA,end=ARENA+((self.size+4095)&~4095)-1)

    def check_bounds(self,vm,access,addr,size,value,data):
        if addr+size>ARENA+self.size:
            raise ValueError("Access outside declared arena")

    def trace(self,vm,addr,size,data):
        if addr<RUST and addr not in self.valid:
            raise ValueError(f"Reached undeclared retail code at {addr:#x}")
        if addr in self.redirects:
            vm.reg_write(X.UC_X86_REG_RIP,self.redirects[addr])
            return
        if addr in self.routes:
            self.counts[self.routes[addr]] += 1
        sp = vm.reg_read(X.UC_X86_REG_RSP)
        while self.pending and (addr,sp)==self.pending[-1][:2]:
            _,_,name,t = self.pending.pop()
            self.events.append(("return",name,vm.reg_read(X.UC_X86_REG_RAX)&MASK[t]))
        if addr in self.helpers:
            name,contract = self.helpers[addr]
            args = tuple(vm.reg_read(r)&MASK[t] for r,t in zip(REGS,contract["args"]))
            self.events.append(("call",name,args))
            self.pending.append((int.from_bytes(vm.mem_read(sp,8),"little"),sp+8,name,contract["returns"]))

    def step(self,args):
        vm = self.vm
        sp = STACK+65536-8
        vm.mem_write(sp,struct.pack("<Q",END))
        vm.reg_write(X.UC_X86_REG_RSP,sp)
        for r,v in zip(REGS,args):
            vm.reg_write(r,v)
        self.events,self.pending = [],[]
        vm.emu_start(self.entry,END,count=10000)
        while self.pending and self.pending[-1][:2]==(END,sp+8) and vm.reg_read(X.UC_X86_REG_RIP)==END:
            _,_,name,t = self.pending.pop()
            self.events.append(("return",name,vm.reg_read(X.UC_X86_REG_RAX)&MASK[t]))
        if vm.reg_read(X.UC_X86_REG_RIP)!=END or self.pending:
            raise ValueError("Replay did not return within instruction budget")
        return self.events,vm.reg_read(X.UC_X86_REG_RAX)&MASK[self.function["returns"]],bytes(vm.mem_read(ARENA,self.size))


def execute(image,spec,library=None,*,replacements=None):
    if validate(image,*(spec[k] for k in ("function","buffer_bytes","routines","cases")))!=spec:
        raise ValueError("Fixture and binary disagree")
    original = Replay(image,spec,None)
    candidate = Replay(image,spec,library,replacements=replacements)
    seen = set()
    updates = calls = 0
    rng = random.Random(713)
    for case in spec["cases"]:
        args = [v+ARENA if t=="ptr" else v for t,v in zip(original.function["args"],case["args"])]
        for _ in range(8):
            buf = bytearray(rng.randbytes(original.size))
            for offset,t,v in case["fields"]:
                width = MASK[t].bit_length()//8
                buf[offset:offset+width] = (v+ARENA if t=="ptr" else v).to_bytes(width,"little")
            for runner in (original,candidate):
                runner.vm.mem_write(ARENA,bytes(buf))
            for _ in range(2):
                trace,result,state = original.step(args)
                actual,value,end = candidate.step(args)
                if [e[:2] for e in actual]!=[e[:2] for e in trace]:
                    raise ValueError("Call or return order differs")
                for a,b in zip(actual,trace):
                    if a!=b:
                        raise ValueError("Helper arguments differ" if a[0]=="call" else "Helper return differs")
                if value!=result: raise ValueError("Caller return differs")
                if end!=state: raise ValueError("Final object state differs")
                seen.update(e[1] for e in trace if e[0]=="call")
                calls += sum(e[0]=="call" for e in trace)
                updates += 1
    if seen!=set(spec["routines"])-{spec["function"]}:
        raise ValueError("A declared helper was never reached")
    summary=f"{updates} scalar replays passed, {calls} ordered helper calls and returns checked"
    if replacements is None:
        print(summary)
    return dict(summary=summary,entries={name:dict(implementation=impl,count=n)
                                       for (name,impl),n in candidate.counts.items()})


if __name__=="__main__":
    execute(Path(sys.argv[2]).read_bytes(),json.loads(Path(sys.argv[1]).read_text()),*sys.argv[3:])
