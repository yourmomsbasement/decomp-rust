"""Isolated coverage-guided differential replay. No guest code runs on the host."""
import json
from pathlib import Path
import random
import struct
import sys

from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_PROT_READ,UC_HOOK_MEM_READ,UcError
from unicorn import x86_const as X

if __package__:
    from . import generated, boundaries, routed_fixture as routed, scalar_fixture as scalar
else:
    import generated, boundaries, routed_fixture as routed, scalar_fixture as scalar

FLOAT={"f32":32,"f64":64,"__m128":128,"__m128d":128}
ARENA=scalar.ARENA


def rust_signature(spec):
    abi=spec["routines"][spec["function"]]
    def ty(t):
        if t.startswith("__"):
            return "core::arch::x86_64::"+t
        return {"ptr":"*mut u8","void":"()"}.get(t,t)
    return [ty(t) for t in abi["args"]],ty(abi["returns"])


def check_type(spec):
    args,ret=rust_signature(spec)
    return f'const _: unsafe extern "C" fn({",".join(args)}) -> {ret} = {spec["function"]};'


def negative(spec):
    args,ret=rust_signature(spec)
    params=",".join("_:"+a for a in args)
    return (f'#[no_mangle] pub unsafe extern "C" fn {spec["function"]}({params})->{ret}'
            '{core::mem::zeroed()}')


class Vector:
    """Use a separate x86 guest for IEEE SSE arithmetic equivalent to VEX.128."""
    def __init__(self):
        self.cpu=Uc(UC_ARCH_X86,UC_MODE_64)
        self.cpu.mem_map(0x1000,4096)
        self.code={}
        self.cpu.reg_write(X.UC_X86_REG_MXCSR,0x1f80)

    def arithmetic(self,m,a,b):
        if m not in self.code:
            suffix=m[-2:]
            opcode={"add":0x58,"mul":0x59,"sub":0x5c,"div":0x5e,"min":0x5d,"max":0x5f}[m[1:-2]]
            code={"ps":b"","ss":b"\xf3","sd":b"\xf2","pd":b"\x66"}[suffix]+bytes([15,opcode,193])
            start=0x1000+8*len(self.code)
            self.cpu.mem_write(start,code)
            self.code[m]=(start,start+len(code))
        self.cpu.reg_write(X.UC_X86_REG_XMM0,a)
        self.cpu.reg_write(X.UC_X86_REG_XMM1,b)
        self.cpu.emu_start(*self.code[m])
        return self.cpu.reg_read(X.UC_X86_REG_XMM0)

    def step(self,vm,op,pages):
        m=op.mnemonic
        dst,*src=op.operands
        def reg(a):
            return X.UC_X86_REG_XMM0+int(op.reg_name(a.reg)[3:])
        def read(a):
            if a.type==1:
                return vm.reg_read(reg(a))
            if a.type==2:
                return a.imm
            if op.reg_name(a.mem.base)=="rip":
                addr=op.address+op.size+a.mem.disp
                if not 0x4000<=addr<=0xcc55b8-a.size or addr&~4095 not in pages:
                    raise ValueError("Unpinned vector constant")
            else:
                addr=vm.reg_read(X.UC_X86_REG_RDI)+a.mem.disp
                if not ARENA<=addr<=ARENA+8192-a.size:
                    raise ValueError("Invalid vector field")
            if m=="vmovaps" and addr%16:
                raise ValueError("Unaligned vector load")
            return int.from_bytes(vm.mem_read(addr,a.size),"little")
        vals=list(map(read,src))
        def lanes(v):
            return [(v>>(32*i))&0xffffffff for i in range(4)]
        def pack(parts):
            return sum(v<<(32*i) for i,v in enumerate(parts))
        if m=="vxorps":
            value=vals[0]^vals[1]
        elif m.startswith("vmov"):
            value=vals[-1]
            if len(vals)>1:
                mask=(1<<(32 if m=="vmovss" else 64))-1
                value=(vals[0]&~mask)|(value&mask)
        elif m=="vpermilps":
            if src[-1].type!=2:
                raise ValueError("Dynamic vector permutation")
            value=pack(lanes(vals[0])[(vals[1]>>(2*i))&3] for i in range(4))
        elif m=="vblendps":
            value=pack(lanes(vals[(vals[2]>>i)&1])[i] for i in range(4))
        elif m=="vhaddps":
            parts=lanes(vals[0])+lanes(vals[1])
            value=self.arithmetic("vaddps",pack(parts[::2]),pack(parts[1::2]))
        else:
            value=self.arithmetic(m,*vals)
        vm.reg_write(reg(dst),value)
        vm.reg_write(X.UC_X86_REG_RIP,op.address+op.size)


def condition(m,flags):
    c,p,z,s,o=[bool(flags&(1<<i)) for i in (0,2,6,7,11)]
    return {"e":z,"ne":not z,"b":c,"ae":not c,"a":not c and not z,"be":c or z,
            "g":not z and s==o,"le":z or s!=o,"l":s!=o,"ge":s==o,"s":s,"ns":not s,
            "o":o,"no":not o,"p":p,"np":not p}[m[4:]]


class Guest(routed.Guest):
    def __init__(self,image,spec,lib,pages,ops):
        self.pages=pages
        self.ops=ops
        self.vector=Vector() if any(op.mnemonic.startswith("v") for op in ops.values()) else None
        super().__init__(image,spec,lib,pages)
        if lib:
            # Enter Rust directly. Decoding an erased retail body as a long
            # NOP block can cross an unmapped guest page before the first hook.
            self.valid.discard(self.entry)
            self.entry=self.redirects.pop(self.entry)
        self.initial=self.vm.context_save()
        self.slots={}
        if spec["virtual"]:
            v=spec["virtual"]
            for choice in v["choices"]:
                slot=choice["table"]+v["slot"]
                page=slot&~4095
                if page not in self.slots:
                    self.vm.mem_map(page,4096,UC_PROT_READ)
                    self.vm.hook_add(UC_HOOK_MEM_READ,self.read_slot,begin=page,end=page+4095)
                    self.slots[page]=set()
                self.slots[page].add(slot)
                self.vm.mem_write(slot,struct.pack("<Q",choice["target"]))

    def read_slot(self,vm,access,addr,size,value,data):
        if size!=8 or addr!=self.allowed_slot:
            raise ValueError("Unexpected virtual table access")

        self.slot_read=True

    def trace(self,vm,addr,size,data):
        super().trace(vm,addr,size,data)
        if addr in self.ops and addr not in self.redirects:
            op=self.ops[addr]
            self.trace_pcs.append(addr)
            if op.mnemonic.startswith("cmov"):
                self.conditions.add((addr,int(condition(op.mnemonic,vm.reg_read(X.UC_X86_REG_EFLAGS)))))
            if op.mnemonic.startswith("v"):
                self.vector.step(vm,op,self.pages)

    def run(self,spec,case,pages,refs,buf):
        vm=self.vm
        vm.context_restore(self.initial)
        self.reset(pages,refs,case["variant"])
        vm.mem_write(ARENA,buf)
        vm.mem_write(scalar.STACK,bytes(65536))
        self.allowed_slot=case.get("slot")
        self.slot_read=False
        self.trace_pcs=[]
        self.conditions=set()
        vm.reg_write(X.UC_X86_REG_MXCSR,0x1f80)
        for i,v in enumerate(case["floats"]):
            vm.reg_write(X.UC_X86_REG_XMM0+i,v)
        args=[v+ARENA if t=="ptr" else v for t,v in zip(self.function["args"],case["args"])]
        events,ret,state=self.step(args)
        if self.allowed_slot is not None and not self.slot_read:
            raise ValueError("Generated mismatch in virtual dispatch")
        t=self.function["returns"]
        if t in FLOAT:
            ret=vm.reg_read(X.UC_X86_REG_XMM0)&((1<<FLOAT[t])-1)
        globals_={a:bytes(vm.mem_read(a,4096)) for a,(_,w) in pages.items() if w}
        return events,ret,state,globals_


def float_bits(t,i,j):
    width=64 if t in ("f64","__m128d") else 32
    count=FLOAT[t]//width
    values=[0.,-0.,1.,-1.,0.5,-2.75,3.125,100.,1e-20,float("inf"),-float("inf"),float("nan")]
    fmt="<"+("f" if width==32 else "d")*count
    return int.from_bytes(struct.pack(fmt,*(values[(i*(j+1)+j+k)%len(values)] for k in range(count))),"little")


def candidates(spec):
    types=spec["routines"][spec["function"]]["args"]
    owners={(i,):j*8192 for j,i in enumerate(i for i,t in enumerate(types) if t=="ptr")}
    links=[tuple(k) for k in spec["links"]]
    for key in links:
        owners[key]=len(owners)*8192
    values=[0,1,2,255,-1,0x80000000,0x7fffffff,7]
    for k in spec["constants"]:
        values.extend([k,k-1,k+1])
    values=list(dict.fromkeys(values))[:32]
    virtual=spec["virtual"]
    # Baseline, randomized data, threshold neighbors and independently
    # varied fields. Additional cases are retained only if they add coverage.
    def make(i,overrides=(),null=None):
        value=values[i%len(values)]
        args=[owners[(j,)] if t=="ptr" else (value+j*(i%3))&routed.MASK[t]
              for j,t in enumerate(types) if t not in FLOAT]
        floats=[float_bits(t,i,j) for j,t in enumerate(t for t in types if t in FLOAT)]
        fields=[[owners[k[:-1]]+k[-1],8,0 if k==null else ARENA+owners[k]] for k in links]
        fields.extend(overrides)
        case=dict(seed=i,args=args,floats=floats,fields=fields,variant=[0,0xffffffff,2,0][i%4])
        if virtual:
            index=i%(len(virtual["choices"])+1)
            fields.append([virtual["receiver"],8,ARENA+8192 if index else 0])
            if index:
                choice=virtual["choices"][index-1]
                fields.append([8192,8,choice["table"]])
                case["slot"]=choice["table"]+virtual["slot"]
        return case
    if spec["chain"]:
        chain=spec["chain"]
        for i in range(20):
            case=make(i)
            case["fields"]=[]
            length=i%chain["depth"]+1
            hit=i//chain["depth"]
            for j in range(length):
                link=ARENA+(j+1)*8192 if j+1<length else 0
                value=(1<<48)+i+1 if hit==j else 0
                case["fields"].extend([[8192*j+chain["next"],8,link],[8192*j+chain["value"],8,value]])
            yield case
        return
    for i in range(max(16,len(values))):
        yield make(i)
    for value in (1,2,255):
        case=make(0)
        for j,t in enumerate(types):
            if t not in FLOAT and t!="ptr":
                case["args"][j]=(value+j)&routed.MASK[t]
        yield case
    for link in links:
        yield make(0,null=link)
        yield make(2,null=link)
    for key,width in spec["fields"]:
        addr=owners[tuple(key[:-1])]+key[-1]
        for v in values:
            yield make(0,[[addr,width,v&((1<<(8*width))-1)]])
            yield make(1,[[addr,width,v&((1<<(8*width))-1)]])
    for idx,t in enumerate(types):
        if t=="ptr" or t in FLOAT:
            continue
        for v in values:
            case=make(0)
            case["args"][idx]=v&routed.MASK[t]
            yield case


def buffer(spec,case):
    seed=case["seed"]
    size=spec["buffer_bytes"]
    buf=bytearray(bytes([seed*255])*size if seed<2 else random.Random(0x215d+seed).randbytes(size))
    for addr,width,value in case["fields"]:
        if not 0<=addr<=size-width:
            raise ValueError("Invalid synthesized field")
        buf[addr:addr+width]=value.to_bytes(width,"little")
    return bytes(buf)


def execute(image,spec,library=None):
    root=spec["function"]
    plan=generated.plan(image,root,spec["size"])
    if plan!={k:v for k,v in spec.items() if k not in ("cases","coverage")}:
        raise ValueError("Fixture differs from control-flow evidence")
    scalar.MASK.update(routed.MASK)
    scalar.MASK.update({t:0 for t in FLOAT})
    pages,refs=routed.pages_for(image,plan["routines"])
    ops={o.address:o for o in boundaries.inspect(image,root,plan["size"])[2]}
    original=Guest(image,plan,None,pages,ops)
    candidate=Guest(image,plan,library,pages,ops) if library else None
    wanted=set(map(tuple,plan["edges"]))
    wanted.update((pc,taken) for pc,op in ops.items() if op.mnemonic.startswith("cmov") for taken in (0,1))
    seen,visited,called=set(),set(),set()
    cases=[]
    observable=False
    for i,case in enumerate(candidates(plan)):
        if i>=256:
            break
        buf=buffer(plan,case)
        try:
            reference=original.run(plan,case,pages,refs,buf)
        except (UcError,ValueError) as exc:
            if case["fields"] and any(v==0 and width==8 for _,width,v in case["fields"]) and "UNMAPPED" in str(exc):
                continue
            raise
        trace=original.trace_pcs
        hits=(set(zip(trace,trace[1:]))&wanted)|original.conditions
        events,ret,state,globals_=reference
        names={event[1] for event in events if event[0]=="call"}
        if i>=max(16,min(32,8+3*len(plan["constants"]))) and observable and not (hits-seen or names-called or set(trace)-visited):
            if seen==wanted and visited==set(ops) and called==set(plan["routines"])-{root}:
                break
            continue
        seen.update(hits)
        visited.update(trace)
        called.update(names)
        observable |= bool(events or ret or state!=buf or original.dirty)
        cases.append(case)
        if candidate:
            actual=candidate.run(plan,case,pages,refs,buf)
            for label,left,right in zip(("call trace","return bits","arena","globals"),reference,actual):
                if left!=right:
                    raise ValueError(f"Generated mismatch in {label}, case {i}")
    if not observable or len(cases)<8 or seen!=wanted or visited!=set(ops) or called!=set(plan["routines"])-{root}:
        raise ValueError(f"Incomplete generated coverage: {len(seen)}/{len(wanted)} outcomes, {len(visited)}/{len(ops)} instructions")
    coverage=dict(visited=len(visited),instructions=len(ops),branches=len(seen),edges=len(wanted),
                  cases=len(cases),targets=sorted(called))
    result=dict(plan,cases=cases,coverage=coverage)
    if "cases" in spec and spec!=result:
        raise ValueError("Generated input or coverage differs")
    return result


if __name__=="__main__":
    config=json.loads(Path(sys.argv[1]).read_text())
    result=execute(Path(sys.argv[2]).read_bytes(),config,*sys.argv[3:])
    if "cases" in config:
        print(f"{len(result['cases'])} generated replays passed, {result['coverage']['edges']} branch outcomes")
    else:
        print(json.dumps(result))
