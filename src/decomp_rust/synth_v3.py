"""Bounded replay of globals, VEX.128 stores, virtual calls and internal call graphs."""
import json,random,sys,re
from pathlib import Path
from unicorn import UcError
from unicorn import x86_const as X
if __package__:
    from . import synth_v2 as prior, generated_runner as gen, generated
else:
    import synth_v2 as prior, generated_runner as gen, generated
rt,abi,boundaries,desc=prior.rt,prior.abi,prior.boundaries,prior.desc
require=prior.require
check_type,negative=gen.check_type,gen.negative
ARENA=prior.ARENA
modules=(prior,gen,generated,rt,abi,boundaries,desc,gen.scalar,gen.routed)

def graph(image,name,size):
    routines={}
    active=set()
    def walk(n,z):
        require(n not in active and len(active)<5 and len(routines)<12 and z<=512,'Dependency graph bound')
        if n in routines:return
        active.add(n)
        ops=boundaries.inspect(image,n,z)[2]
        require(ops[-1].mnemonic=='ret','Dependency exit')
        for o in ops:
            if o.mnemonic=='call':
                a=o.operands[0]
                require(a.type==2,'Indirect dependency')
                extent=boundaries.decode(rt.Cs(rt.CS_ARCH_X86,rt.CS_MODE_64),image,a.imm,boundaries.cached_frames(image)[a.imm][0])[0]
                walk(f'func_{a.imm:08X}',extent)
            require('xmm' not in o.op_str and 'ymm' not in o.op_str,'Dependency layout')
        info,_=abi.analyze_ops(n,ops,routines)
        require(info['returns']!='unknown','Dependency result')
        routines[n]=dict(size=z,args=info['args'],returns=info['returns'])
        active.remove(n)
    walk(name,size)
    return routines

def plan(image,name,size):
    addr,body,ops=boundaries.inspect(image,name,size)
    require(ops[-1].mnemonic=='ret' and size==boundaries.cached_frames(image)[addr][0],'Extent')
    calls=[o for o in ops if o.mnemonic=='call']
    c=dict(pages=[],fields=[],edges=[],links=[],hints=[])
    bindings={}
    routines={}
    if calls and all(o.operands[0].type==2 for o in calls):
        routines=graph(image,name,size)
        strategy='internal_graph'
        pages,refs=set(),set()
        for fn,r in routines.items():
            for op in boundaries.inspect(image,fn,r['size'])[2]:
                for x in op.operands:
                    if x.type==3 and op.reg_name(x.mem.base)=='rip':
                        loc=op.address+op.size+x.mem.disp
                        require(any(start<=loc and loc+x.size<=end for start,_,end,_ in gen.routed.SEGMENTS),'Dependency global')
                        refs.add(loc)
                        pages.add(loc&~4095)
        c['pages']=sorted(pages)
        bindings={n:int(n[5:],16) for n in routines if n!=name}
        bindings.update({f'D_{loc:08X}':loc for loc in refs})
    elif calls:
        text=';'.join((o.mnemonic+' '+o.op_str).strip() for o in ops)
        guard=re.fullmatch(r'push rbp;mov rbp, rsp;cmp (byte|qword) ptr \[rsi \+ (\w+)\], 0;j(ne|e) \w+;mov rax, qword ptr \[rdi\];cmp dword ptr \[rsi\], 1;sete cl;movzx esi, cl;call qword ptr \[rax \+ (\w+)\];mov eax, 1;pop rbp;ret',text)
        delta=re.fullmatch(r'push rbp;mov rbp, rsp;push rbx;push rax;mov rax, rdi;mov rdi, qword ptr \[rax \+ (\w+)\];test rdi, rdi;je \w+;mov rbx, qword ptr \[rax \+ (\w+)\];mov rax, qword ptr \[rdi\];call qword ptr \[rax \+ (\w+)\];sub rax, rbx;jmp \w+;xor eax, eax;add rsp, 8;pop rbx;pop rbp;ret',text)
        require(guard or delta,'Unknown indirect contract')
        strategy='virtual_dispatch'
        c.update(slot=calls[0].operands[0].mem.disp,receiver=None if guard else int(delta[1],0),
                 guard=int(guard[2],0) if guard else None)
        routines[name]=dict(args=['ptr','ptr'] if guard else ['ptr'],returns='u32' if guard else 'u64',size=size)
    else:
        pages=set()
        bases={}
        ptr=set()
        defined=set()
        vectors={}
        result=None
        stores=False
        for o in ops:
            m=o.mnemonic
            if m in ('ret','nop'):continue
            a=o.operands
            if m.startswith('j'):
                require(a[0].type==2 and addr<=a[0].imm<addr+size,'External exit')
                continue
            require(m in generated.VEX or m in ('lea','mov','movzx','movsx','movsxd','test','cmp','xor','and','or','add','sub','inc','dec','shl','shr','sar') or m.startswith('set'),'Unsupported scalar operation')
            require('ymm' not in o.op_str,'Wide vector')
            if m=='cmp' and a[-1].type==2:c['hints'].append(a[-1].imm)
            for x in a:
                if x.type!=3:continue
                b=o.reg_name(x.mem.base)
                require(not x.mem.index and not x.mem.segment,'Indexed addressing')
                if b=='rip' or b in bases:
                    base=o.address+o.size if b=='rip' else bases[b]
                    loc=base+x.mem.disp
                    require(0x4000<=loc<0x10000000,'Global range')
                    if b=='rip':bindings[f'D_{loc:08X}']=loc
                    if m!='lea':
                        require(any(start<=loc and loc+x.size<=end for start,_,end,_ in gen.routed.SEGMENTS) and not 0xda4060<=loc<0xda4090,'Unresolved global')
                        pages.update([loc&~4095,(loc+x.size-1)&~4095])
                        c['fields'].append([loc,x.size])
                else:
                    require(b in abi.ARGS and b not in defined and 0<=x.mem.disp<=4096-x.size,'Object layout')
                    ptr.add(b)
                    c['fields'].append([ARENA+abi.ARGS.index(b)*4096+x.mem.disp,x.size])
                stores|=bool(x.access&2)
            if m.startswith('v'):
                require(o.bytes[0] in (196,197),'VEX encoding')
                zero=m=='vxorps' and a[1].type==a[2].type==1 and a[1].reg==a[2].reg
                for x in a[1:]:
                    if x.type==1 and not zero:
                        r=o.reg_name(x.reg)
                        require(r.startswith('xmm'),'Vector register')
                        if r not in defined:vectors[int(r[3:])]=gen_kind(m)
                if a[0].type==3:
                    require(m.startswith('vmov'),'Vector store')
                else:
                    r=o.reg_name(a[0].reg)
                    defined.add(r)
                    if r=='xmm0':result=gen_kind(m)
                continue
            for r in o.regs_access()[0]:
                b=o.reg_name(r)
                if b in ('rip','rflags','eflags'):continue
                require(abi.REGS[b][0] in defined|ptr or (m=='xor' and a[0].reg==a[1].reg),'Scalar live-in')
            if a[0].type==1 and m not in ('test','cmp'):
                b,w=abi.REGS[o.reg_name(a[0].reg)]
                defined.add(b)
                bases.pop(b,None)
                if m=='lea':
                    require(o.reg_name(a[1].mem.base)=='rip','Address expression')
                    bases[b]=loc
                if b=='rax':result='u'+str(w)
        require(len(pages)<=12 and ptr==set(abi.ARGS[:len(ptr)]) and sorted(vectors)==list(range(len(vectors))),'Sparse layout')
        require(result or stores,'No output')
        c['pages']=sorted(pages)
        strategy='simd' if any(o.mnemonic.startswith('v') for o in ops) else 'globals'
        require(pages or strategy=='simd','Scalar fallback')
        routines[name]=dict(args=['ptr']*len(ptr)+[vectors[i] for i in sorted(vectors)],returns=result or 'void',size=size)
    for o in ops:
        if o.mnemonic.startswith('j') and o.mnemonic!='jmp':
            c['edges']+=[[o.address,d] for d in (o.address+o.size,o.operands[0].imm)]
    return dict(kind='generated',generation=3,synthesis=strategy,function=name,size=size,contract=c,
                routines=routines,bindings=bindings,links=[],buffer_bytes=32768)

def gen_kind(m):
    return {'ss':'f32','sd':'f64','ps':'__m128','pd':'__m128d'}[m[-2:]]

class Guest(rt.ReplayVM):
    def __init__(self,image,spec,lib):
        super().__init__()
        self.c=spec['contract']
        self.root=spec['function']
        self.signature=spec['routines'][self.root]
        self.widths={int(n[5:],16):int(r["returns"][1:]) for n,r in spec["routines"].items() if n!=self.root}
        self.ops={}
        self.image=image
        self.vector=gen.Vector()
        self.map(ARENA,32768,rt.RW)
        for page in self.c['pages']:
            self.map(page,4096,1 if page<0xcc5000 else rt.RW)
        for n,r in spec['routines'].items():
            if lib and n==self.root:continue
            addr,body,ops=boundaries.inspect(image,n,r['size'])
            self.map(addr,len(body),rt.RX)
            self.vm.mem_write(addr,body)
            self.ops.update({o.address:o for o in ops if o.mnemonic.startswith('v')})
            if n!=self.root:
                widths=[64 if a=='ptr' else int(a[1:]) for a in r['args']]
                self.watch[addr]=lambda g,a,w=widths:self.record(a,w)
        if 'slot' in self.c:
            for t in prior.TARGETS:
                self.map(t,1,rt.RX)
                self.vm.mem_write(t,b'\xc3')
                self.watch[t]=self.callback
        self.entry=self.load(lib,self.root,spec['bindings']) if lib else int(self.root[5:],16)
        self.initial=self.vm.context_save()

    def snapshot(self):
        return (self.read(ARENA,32768),*(self.read(p,4096) for p in self.c['pages']))

    def record(self,addr,widths):
        require(self.vm.reg_read(X.UC_X86_REG_RSP)%16==8,'Call alignment')
        self.events.append((addr,self.arguments(widths),self.snapshot()))
        if addr not in prior.TARGETS:
            sp=self.vm.reg_read(X.UC_X86_REG_RSP)
            self.pending.append((int.from_bytes(self.read(sp,8),"little"),addr))

    def callback(self,g,addr):
        self.record(addr,[64,32] if self.c['guard'] is not None else [64])
        self.vm.reg_write(X.UC_X86_REG_RAX,self.value)

    def trace(self,vm,addr,size,data):
        self.trace_log.append(addr)
        if self.pending and self.pending[-1][0]==addr:
            _,callee=self.pending.pop()
            self.events.append((callee,"return",vm.reg_read(X.UC_X86_REG_RAX)%(1<<self.widths[callee]),self.snapshot()))
        super().trace(vm,addr,size,data)
        o=self.ops.get(addr)
        if not o:return
        a=o.operands
        if a[0].type==3:
            loc=self.location(o,a[0])
            require(o.mnemonic!='vmovaps' or loc%16==0,'Alignment')
            vm.mem_write(loc,vm.reg_read(X.UC_X86_REG_XMM0+int(o.reg_name(a[1].reg)[3:])).to_bytes(16,'little')[:a[0].size])
            vm.reg_write(X.UC_X86_REG_RIP,addr+o.size)
        else:
            # Preserve the original integer argument registers for non-RDI vector loads.
            save=vm.reg_read(rt.GP[0])
            try:
                for x in a[1:]:
                    if x.type==3 and o.reg_name(x.mem.base)!='rip':
                        vm.reg_write(rt.GP[0],self.location(o,x)-x.mem.disp)
                self.vector.step(vm,o,self.pages)
            finally:vm.reg_write(rt.GP[0],save)

    def location(self,o,x):
        b=o.reg_name(x.mem.base)
        addr=(o.address+o.size if b=='rip' else self.vm.reg_read(getattr(X,'UC_X86_REG_'+b.upper())))+x.mem.disp
        require(ARENA<=addr<=ARENA+32768-x.size or (addr&~4095 in self.c['pages'] and addr>=0xcc5000),'Invalid vector access')
        return addr

    def trial(self,i,poison):
        vm=self.vm
        vm.context_restore(self.initial)
        self.trace_log=[]
        self.pending=[]
        rng=random.Random(352+i)
        seed=[0,1,-1,2,0x80000000,0x7f800000,0x7fc00001,0x3f800000]+[h+d for h in self.c['hints'] for d in (-1,0,1)]
        self.value=(seed[i%len(seed)]+(i//len(seed)))&((1<<64)-1)
        vm.mem_write(ARENA,rng.randbytes(32768))
        for p in self.c['pages']:
            vm.mem_write(p,self.image[16384+p:16384+p+4096] if p<0xcc5000 else (self.image[16384+p:16384+min(p+4096,0xe0b558)].ljust(4096,b'\0') if i==15 else rng.randbytes(4096)))
        for j,(loc,w) in enumerate(self.c['fields']):
            if loc>=0xcc5000 and (i<8 or i%2==0):
                v=self.value if i<8 else seed[(i+j)%len(seed)]
                vm.mem_write(loc,(v%(1<<(8*w))).to_bytes(w,'little'))
        if 'slot' in self.c:
            def put(off,v):vm.mem_write(ARENA+off,v.to_bytes(8,'little'))
            receiver=self.c['receiver']
            obj=0
            if receiver is not None:
                obj=4096
                put(receiver,ARENA+obj if i%3 else 0)
            else:
                put(4096+self.c['guard'],i%3)
                put(4096,(i//3)%2)
            table=8192+(i%2)*4096
            put(obj,ARENA+table)
            put(table+self.c['slot'],prior.TARGETS[i%2])
        args=[]
        for j in range(16):vm.reg_write(X.UC_X86_REG_XMM0+j,random.Random(poison+j).getrandbits(128))
        k=0
        for t in self.signature['args']:
            if t in gen.FLOAT:
                vm.reg_write(X.UC_X86_REG_XMM0+k,(self.value if i<8 else rng.getrandbits(128))%(1<<gen.FLOAT[t]))
                k+=1
            else:args.append(ARENA+4096*len(args) if t=='ptr' else self.value%(1<<int(t[1:])))
        before=self.snapshot()
        val=self.run(self.entry,args,limit=4096,seed=i+poison)
        require(not self.pending,"Missing dependency return")
        t=self.signature['returns']
        if t in gen.FLOAT:val=vm.reg_read(X.UC_X86_REG_XMM0)%(1<<gen.FLOAT[t])
        elif t=='void':val=0
        else:val%=1<<int(t[1:])
        state=self.snapshot()
        return (val,tuple(self.events),state),bool(val or self.events or state!=before)

def execute(image,spec,lib=None):
    n=spec['function']
    built=plan(image,n,spec['size'])
    require(built=={k:v for k,v in spec.items() if k not in ('cases','coverage')},'Plan changed')
    ref=Guest(image,spec,None)
    rust=Guest(image,spec,lib) if lib else None
    required={o.address for o in boundaries.inspect(image,n,spec['size'])[2] if o.mnemonic!='nop'}
    edges=set(map(tuple,spec['contract']['edges']))
    seen=set()
    taken=set()
    targets=set()
    cases=[]
    count=0
    effect=False
    for i in range(64):
        if i>=16 and required<=seen and taken==edges and effect:break
        try:out,observable=ref.trial(i,5)
        except (ValueError,UcError):continue
        trace=ref.trace_log
        hits=set(zip(trace,trace[1:]))&edges
        if i>=16 and not (hits-taken or set(trace)&(required-seen) or observable and not effect):continue
        require(ref.trial(i,777)[0]==out and trace==ref.trace_log,'Unmodeled input')
        seen.update(trace)
        taken.update(hits)
        cases.append(i)
        effect|=observable
        count+=sum(e[1]!="return" for e in out[1])
        targets.update(e[0] for e in out[1])
        if rust:
            actual=rust.trial(i,913)[0]
            for a,b,label in zip(out,actual,['return','calls','state']):
                require(a==b,f'Generated mismatch in {label}, case {i}')
    require(len(cases)>=8 and required<=seen and taken==edges and effect,'Insufficient replay coverage')
    if 'slot' in spec['contract']:require(targets==set(prior.TARGETS),'Target coverage')
    built.update(cases=cases,coverage=dict(cases=len(cases),instructions=len(required),visited=len(required),edges=len(edges),branches=len(taken),calls=count,targets=sorted(targets)))
    if 'cases' in spec:require(spec==built,'Coverage changed')
    return built

if __name__=='__main__':
    spec=json.loads(Path(sys.argv[1]).read_text())
    result=execute(Path(sys.argv[2]).read_bytes(),spec,*sys.argv[3:])
    print(f"{len(result['cases'])} generated replays passed, {result['coverage']['calls']} traced calls" if 'cases' in spec else json.dumps(result))
