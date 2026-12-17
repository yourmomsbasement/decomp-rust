"""Path-sensitive integer calls and multi-slot dispatch for bounded replay."""
import sys,json,re
from pathlib import Path
from unicorn import UcError
from unicorn import x86_const as X
if __package__:
    from . import synth_v3 as base
else:
    import synth_v3 as base
modules=(base,*base.modules)
desc=base.desc
abi,boundaries,rt=base.abi,base.boundaries,base.rt
require,negative,check_type=base.require,base.negative,base.check_type
ARENA=base.ARENA
TARGETS=(*base.prior.TARGETS,0x38002000,0x38003000)

def infer(name,ops,children):
    paths,_=base.generated.paths(ops)
    contracts=[abi.analyze_ops(name,path,children)[0] for path in paths]
    args=[]
    for j in range(max(len(r['args']) for r in contracts)):
        kinds={r['args'][j] for r in contracts if len(r['args'])>j}
        if 'ptr' in kinds:
            require(kinds<={'ptr','u64'},'Mixed pointer and scalar')
            args.append('ptr')
        else:args.append('u'+str(max(int(t[1:]) for t in kinds)))
    returns={r['returns'] for r in contracts}
    require('unknown' not in returns and (len(returns)==1 or returns=={'u32','u64'}),'Inconsistent path returns')
    return dict(args=args,returns='u64' if 'u64' in returns else returns.pop())

def plan(image,name,size):
    _,_,ops=boundaries.inspect(image,name,size)
    calls=[o for o in ops if o.mnemonic=='call']
    require(calls and size<=512 and ops[-1].mnemonic=='ret','Unsupported caller')
    c=dict(fields=[],pages=[],edges=[],hints=[],links=[])
    routines={}
    bindings={}
    if all(o.operands[0].type==2 for o in calls):
        active=set()
        def walk(fn,z):
            if fn in routines:return
            require(fn not in active and len(active)<5 and len(routines)<10 and z<=512,'Graph limit')
            active.add(fn)
            body=boundaries.inspect(image,fn,z)[2]
            for op in body:
                require(not any(t in op.op_str for t in ('rip','xmm','ymm','fs:','gs:')),'Dependency layout')
                if op.mnemonic=='call':
                    a=op.operands[0]
                    require(a.type==2,'Mixed dispatch')
                    extent=boundaries.decode(rt.Cs(rt.CS_ARCH_X86,rt.CS_MODE_64),image,a.imm,boundaries.cached_frames(image)[a.imm][0])[0]
                    child=f'func_{a.imm:08X}'
                    bindings[child]=a.imm
                    walk(child,extent)
            routines[fn]=dict(size=z,**infer(fn,body,routines))
            active.remove(fn)
        walk(name,size)
        strategy='branch_graph'
        # Optional owner -> catalog -> indexed table. Vary missing and present entries.
        if len(bindings)==1 and len(calls)==3:
            child=next(iter(bindings))
            sub=boundaries.inspect(image,child,routines[child]['size'])[2]
            if (';'.join(o.mnemonic for o in sub)=='mov;movzx;xor;cmp;je;mov;mov;ret'
                    and sub[1].op_str.startswith('ecx, byte ptr [rdi + rax')
                    and sub[6].op_str=='rax, qword ptr [rax + rcx*8]'):
                loads=[o.operands[1].mem.disp for o in ops if o.mnemonic=='mov' and o.op_str.startswith('rax, qword ptr [rbx +')]
                links=[o.operands[1].mem.disp for o in ops if o.mnemonic=='mov' and o.op_str.startswith('rdi, qword ptr [rax +')]
                if loads and links:
                    c['catalog']=[loads[0],links[0],sub[1].operands[1].mem.disp,sub[5].operands[1].mem.disp]
                    require(all(0<=x<3900 for x in c['catalog']),'Table bounds')
        for o in ops:
            if o.mnemonic=='cmp' and o.operands[-1].type==2:c['hints'].append(o.operands[-1].imm)
            for a in o.operands:
                if a.type==3 and o.reg_name(a.mem.base)=='rdi' and not a.mem.index and 0<=a.mem.disp<4000:
                    c['fields'].append([ARENA+a.mem.disp,a.size])
    else:
        require(len(calls)<=2 and all(o.operands[0].type==3 and not o.operands[0].mem.index and not o.operands[0].mem.segment for o in calls),'Indirect form')
        slots=[o.operands[0].mem.disp for o in calls]
        require(all(0<=s<=2040 and s%8==0 for s in slots) and len(set(slots))==len(slots),'Slot aliases')
        text=';'.join((o.mnemonic+' '+o.op_str).strip() for o in ops)
        args=['ptr']
        widths=[[64]]*len(slots)
        ret='u32'
        if len(slots)==2 and 'mov rsi, rax;mov edx, r14d;call' in text and ';mov al, 1;jmp ' in text and 'xor al, al;pop rbx;pop r14;pop rbp;ret' in text:
            kind='forward'
            c['adjust']=8 if 'add rbx, -8;' in text else 0
            args.append('u32')
            widths[1]=[64,64,32]
            ret='u8'
        elif len(slots)==2 and 'mov rcx, qword ptr [rax];mov rdi, rax;call' in text and 'cmp eax, ' in text and ';sete al;' in text:
            kind='chain'
            ret='u8'
            c['compare']=next(o.operands[1].imm for o in ops if o.mnemonic=='cmp' and o.operands[1].type==2)
        elif len(slots)==1 and 'mov cl, al;xor eax, eax;test cl, cl;jne ' in text and ';mov eax, dword ptr [rax +' in text:
            kind='guarded_read'
        elif len(slots)==1 and 'mov ecx, 0xffffffff;test eax, eax;js ' in text and ';mov eax, ecx;' in text:
            kind='signed'
        elif len(slots)==1 and 'mov ebx, ecx;mov rax, qword ptr [rsi];mov rdi, rsi;mov rsi, rdx;mov edx, ebx;call' in text and ';cmp eax, ebx;setne al;movzx eax, al;' in text:
            kind='compare'
            args=['u64','ptr','u64','u32']
            widths=[[64,64,32]]
        elif len(slots)==1 and 'mov r14d, edx;mov rbx, rdi;mov rdi, qword ptr [rbx +' in text and ';mov edx, r14d;call' in text and ';cmp eax, 1;' in text:
            kind='update'
            args=['ptr','u64','u32']
            widths=[[64,64,32]]
        else:raise ValueError('Unknown indirect contract')
        if kind in ('chain','guarded_read','signed','update'):
            c['offset']=next(a.mem.disp for o in ops for a in o.operands if o.mnemonic=='mov' and a.type==3 and a.size==8 and o.reg_name(a.mem.base) in ('rdi','rbx') and a.mem.disp)
            require(0<c['offset']<4000,'Object offset')
        c.update(mode=kind,slots=slots,widths=widths)
        routines[name]=dict(size=size,args=args,returns=ret)
        strategy='multi_dispatch' if len(slots)>1 else 'conditional_dispatch'
    for o in ops:
        if o.mnemonic.startswith('j') and o.mnemonic!='jmp':
            c['edges']+=[[o.address,d] for d in (o.address+o.size,o.operands[0].imm)]
    return dict(kind='generated',generation=4,synthesis=strategy,function=name,size=size,contract=c,routines=routines,bindings=bindings,links=[],buffer_bytes=32768)

class Guest(base.Guest):
    def __init__(self,image,spec,lib):
        super().__init__(image,spec,lib)
        for t in TARGETS[:2*len(self.c.get('slots',[]))]:
            self.map(t,1,rt.RX)
            self.vm.mem_write(t,b'\xc3')
            self.watch[t]=self.dispatch

    def dispatch(self,g,addr):
        j=TARGETS.index(addr)//2
        require(self.vm.reg_read(X.UC_X86_REG_RSP)%16==8,'Stack alignment')
        value=self.results[j]
        self.events.append((addr,self.arguments(self.c['widths'][j]),value,self.snapshot()))
        self.vm.reg_write(X.UC_X86_REG_RAX,value)

    def trial(self,i,poison):
        self.index=i
        return super().trial(i,poison)

    def run(self,entry,args,**kwargs):
        if 'catalog' in self.c:
            root,link,index,table=self.c['catalog']
            i=self.index
            def store(off,v):self.vm.mem_write(ARENA+off,v.to_bytes(8,'little'))
            store(root,ARENA+4096 if i%5 else 0)
            store(4096+link,ARENA+8192)
            store(8192+table,ARENA+12288)
            for j in range(3):
                self.vm.mem_write(ARENA+8192+index+j*8,bytes([255 if (i>>j)&1 else j]))
                store(12288+j*8,ARENA+16384+256*j)
        if 'mode' in self.c:
            i=self.index
            def put(off,value):self.vm.mem_write(ARENA+off,value.to_bytes(8,'little'))
            kind=self.c['mode']
            if self.c.get('adjust'):args[0]+=self.c['adjust']
            obj=4096 if kind in ('compare','chain','signed','update') else 0
            if 'offset' in self.c:put(self.c['offset'],ARENA+4096 if i%5 or kind=='guarded_read' else 0)
            for j,slot in enumerate(self.c['slots']):
                table=8192+(i%2)*4096
                put(16384 if j and kind=='chain' else obj,ARENA+table)
                put(table+slot,TARGETS[2*j+i%2])
            self.results=[(0,1,0xffffffff,77)[(i//2)%4],0]
            if len(self.c['slots'])==2:
                self.results=[ARENA+16384 if i%3 else 0,self.c.get('compare',1) if (i//2)%2 else 0]
            if kind=='compare':self.results[0]=args[3] if i%3 else args[3]^1
            if kind=='update':args[1]=i*31+5
        return super().run(entry,args,**kwargs)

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
    if 'slots' in spec['contract']:require(targets==set(TARGETS[:2*len(spec['contract']['slots'])]),'Target coverage')
    built.update(cases=cases,coverage=dict(cases=len(cases),instructions=len(required),visited=len(required),edges=len(edges),branches=len(taken),calls=count,targets=sorted(targets)))
    if 'cases' in spec:require(spec==built,'Coverage changed')
    return built

if __name__=='__main__':
    spec=json.loads(Path(sys.argv[1]).read_text())
    result=execute(Path(sys.argv[2]).read_bytes(),spec,*sys.argv[3:])
    print(f"{len(result['cases'])} generated replays passed, {result['coverage']['calls']} traced calls" if 'cases' in spec else json.dumps(result))
