"""Explore retail memory reads in a bounded guest. Freeze inputs before judging Rust."""
import json,sys,random
from pathlib import Path
from unicorn import x86_const as X
from unicorn import UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UcError,UC_MEM_READ
if __package__:
    from . import synth_v4 as paths
else:
    import synth_v4 as paths
modules=(paths,*paths.modules)
rt,abi,boundaries,desc=paths.rt,paths.abi,paths.boundaries,paths.desc
negative,check_type,require=paths.negative,paths.check_type,paths.require
ARENA=paths.ARENA
SIZE=65536

def plan(image,name,size):
    addr,_,ops=boundaries.inspect(image,name,size)
    require(size<=512 and ops[-1].mnemonic=='ret','Unsupported extent')
    require(all(not any(x in o.op_str for x in ('rip','xmm','ymm','fs:','gs:')) and o.mnemonic!='nopx' for o in ops),'Non-object access')
    if any(o.mnemonic=='call' for o in ops):
        spec=paths.plan(image,name,size)
        require(spec['synthesis']=='branch_graph','Indirect dispatch')
    else:
        try:
            info=paths.base.prior.integer(ops)
            sig=dict(args=info['args'],returns=info['returns'])
        except (ValueError,KeyError):
            sig=paths.infer(name,ops,{})
        require('ptr' in sig['args'],'No object input')
        spec=dict(kind='generated',function=name,size=size,routines={name:dict(size=size,**sig)},bindings={},links=[])
    edges=[]
    hints=[0,1,2,3,4,5,-1,8,16,255,0x80000000,0x100000000,0x200000001]
    for o in ops:
        if o.mnemonic.startswith('j') and o.mnemonic!='jmp':
            edges.extend([[o.address,d] for d in (o.address+o.size,o.operands[0].imm)])
        if o.mnemonic in ('cmp','test','and','sub','add') and o.operands[-1].type==2:
            h=o.operands[-1].imm
            hints.extend([h,h-1,h+1,-h])
        for a in o.operands:
            if o.mnemonic=='lea' and a.type==3:hints.extend([-a.mem.disp,-a.mem.disp+1])
    spec.update(generation=5,synthesis='observed_layout',buffer_bytes=SIZE,contract=dict(edges=edges,hints=list(dict.fromkeys(hints))[:40],pages=[]))
    return spec

class Guest(paths.base.Guest):
    def __init__(self,image,spec,lib=None):
        super().__init__(image,spec,lib)
        self.map(ARENA+32768,SIZE-32768,rt.RW)
        self.vm.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,self.access,begin=ARENA,end=ARENA+SIZE-1)

    def access(self,vm,access,address,width,value,data):
        off=address-ARENA
        if len(self.fields)<128:self.fields.add((off,width,'r' if access==UC_MEM_READ else 'w'))
        if access==UC_MEM_READ and width==8 and len(self.loads)<32:
            self.loads.append((off,int.from_bytes(vm.mem_read(address,8),'little')))

    def snapshot(self):return self.read(ARENA,SIZE)

    def play(self,case,poison):
        self.trace_log=[]
        self.pending=[]
        self.fields=set()
        self.loads=[]
        self.vm.context_restore(self.initial)
        data=bytearray(random.Random(case['seed']).randbytes(SIZE))
        for off,w,v in case['writes']:
            require(0<=off<=SIZE-w,'Out of arena')
            data[off:off+w]=(v%(1<<(w*8))).to_bytes(w,'little')
        self.vm.mem_write(ARENA,bytes(data))
        val=self.run(self.entry,case['args'],limit=1024,seed=poison)
        require(not self.pending,'Missing helper return')
        t=self.signature['returns']
        val=0 if t=='void' else val%(1<<int(t[1:]))
        after=self.snapshot()
        return (val,tuple(self.events),after),bool(val or self.events or after!=data)

def discover(ref,spec,required,edges):
    hints=spec['contract']['hints']
    args=ref.signature['args']
    seen=set()
    taken=set()
    fields=set()
    links={}
    selected=[]
    effect=False
    for i in range(112):
        h=hints[i%len(hints)]
        values=[ARENA+4096*j if t=='ptr' else (h if i<2*len(hints) else i%6)%(1<<int(t[1:])) for j,t in enumerate(args)]
        case=dict(seed=1000+i,args=values,writes=[])
        for j,(off,w,k) in enumerate(sorted(fields)):
            if k!='r' or off in links or i%7==6:continue
            case['writes'].append([off,w,h if i<2*len(hints) else (i+j)%6])
        for j,(off,dst) in enumerate(links.items()):
            case['writes'].append([off,8,0 if i%9==j%9 and i>8 else dst])
        for retry in range(6):
            try:
                out,observable=ref.play(case,31)
                break
            except (UcError,ValueError):
                if len(links)>=9:break
                # Repair only an observed pointer load whose value matches the faulting base.
                pc=ref.vm.reg_read(X.UC_X86_REG_RIP)
                op=ref.decode.get(pc)
                if not op:break
                regs=[op.reg_name(a.mem.base) for a in op.operands if a.type==3 and a.mem.base]
                bases={ref.vm.reg_read(getattr(X,'UC_X86_REG_'+b.upper())) for b in regs}
                off=next((k for k,v in reversed(ref.loads) if v in bases and k not in links),None)
                if off is None:break
                links[off]=ARENA+24576+4096*(len(links))
                case['writes'].append([off,8,links[off]])
                continue
        fields.update(ref.fields)
        if not ref.trace_log or ref.vm.reg_read(X.UC_X86_REG_RIP)!=rt.END_PC:continue
        try:out,observable=ref.play(case,31)
        except (UcError,ValueError):continue
        hits=set(zip(ref.trace_log,ref.trace_log[1:]))&edges
        if len(selected)>=20 and not (hits-taken or (required-seen)&set(ref.trace_log) or observable and not effect):continue
        seen.update(ref.trace_log)
        taken.update(hits)
        effect|=observable
        selected.append(case)
        if len(selected)>=20 and effect and required<=seen and taken==edges:break
    return selected

def execute(image,spec,lib=None):
    name=spec['function']
    built=plan(image,name,spec['size'])
    require(built=={k:v for k,v in spec.items() if k not in ('cases','coverage','layout')},'Changed plan')
    ref=Guest(image,spec)
    rust=Guest(image,spec,lib) if lib else None
    ref.decode={o.address:o for n,r in spec['routines'].items() for o in boundaries.inspect(image,n,r['size'])[2]}
    required={o.address for o in boundaries.inspect(image,name,spec['size'])[2] if o.mnemonic!='nop'}
    edges=set(map(tuple,spec['contract']['edges']))
    cases=spec.get('cases') or discover(ref,spec,required,edges)
    seen=set()
    taken=set()
    fields=set()
    targets=set()
    calls=0
    effect=False
    for i,case in enumerate(cases):
        out,observable=ref.play(case,31)
        trace=ref.trace_log
        fields.update(ref.fields)
        require(ref.play(case,799)[0]==out and trace==ref.trace_log,'Unmodeled entry state')
        seen.update(trace)
        taken.update(set(zip(trace,trace[1:]))&edges)
        effect|=observable
        targets.update(e[0] for e in out[1])
        calls+=sum(e[1]!='return' for e in out[1])
        if rust:
            for a,b,label in zip(out,rust.play(case,987)[0],['return','calls','memory']):
                require(a==b,f'Generated mismatch in {label}, case {i}')
    require(len(cases)>=8 and required<=seen and edges==taken and effect and fields,'Insufficient replay coverage')
    built.update(cases=cases,layout=sorted(map(list,fields)),coverage=dict(cases=len(cases),instructions=len(required),visited=len(required),branches=len(taken),edges=len(edges),calls=calls,targets=sorted(targets)))
    if 'cases' in spec:require(built==spec,'Changed evidence')
    return built

if __name__=='__main__':
    spec=json.loads(Path(sys.argv[1]).read_text())
    result=execute(Path(sys.argv[2]).read_bytes(),spec,*sys.argv[3:])
    print(f"{len(result['cases'])} generated replays passed, {result['coverage']['calls']} traced calls" if 'cases' in spec else json.dumps(result))
