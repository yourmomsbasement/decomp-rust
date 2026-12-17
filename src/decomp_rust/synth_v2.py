"""Reconstruct bounded contracts from retail instructions and replay in an isolated guest."""
import json
import random
import sys
from pathlib import Path
from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UcError
from unicorn import x86_const as X
if __package__:
    from . import family_runtime as rt, descriptor_profile as desc, boundaries, recursive_abi as abi
else:
    import family_runtime as rt, descriptor_profile as desc, boundaries, recursive_abi as abi

ARENA=0x30000000
BYTES=32768
HELPER='func_00640FD0'

def require(condition,reason):
    if not condition:raise ValueError(reason)

def reg(op,a):
    return abi.REGS[op.reg_name(a.reg)][0]

def descriptor(ops,image):
    """Symbolic propagation of immediate, address and memory expressions across calls."""
    require(image[desc.HELPER+16384:desc.HELPER+16384+83]==desc.HELPER_BYTES,"Helper changed")
    registers={}
    slots={}
    actions=[]
    regions=[]
    bindings={}
    def symbol(addr):
        require(0x4000<=addr<0x10000000,"Unconfirmed static address")
        name=f'D_{addr:08X}'
        bindings[name]=addr
        return name
    def address(o,a):
        require(not a.mem.index and not a.mem.segment,"Unconfirmed indexed access")
        base=o.reg_name(a.mem.base)
        if base=='rip':return o.address+o.size+a.mem.disp
        return bindings[registers[base]]+a.mem.disp
    for o in ops:
        m=o.mnemonic
        if m in ('push','pop','ret','nop') or o.op_str=='rbp, rsp':continue
        if m=='call':
            require(o.op_str=='0x640fd0',"Unknown dependency")
            require({i:w for i,(w,v) in slots.items()}=={i*8:w for i,w in enumerate(desc.WIDTHS[6:])},"Incomplete stack arguments")
            args=[registers[r] for r in abi.ARGS]+[slots[i][1] for i in range(0,64,8)]
            dest=bindings[args[0]]
            require(0x1000000<=dest<0x10000000,"Unknown output")
            regions.append([dest,80])
            actions.append(['call',args])
            slots.clear()
            for r in abi.VOLATILE:registers.pop(r,None)
            continue
        require(m in ('mov','lea','xor','sub','add'),"Unsupported initializer")
        dst,src=o.operands
        if m=='lea':v=symbol(address(o,src))
        elif m=='xor' and dst.reg==src.reg:v=0
        elif m in ('add','sub'):
            if reg(o,dst)=='rsp':continue
            require(src.type==2,"Unknown arithmetic")
            v=symbol(bindings[registers[reg(o,dst)]]+src.imm*(1 if m=='add' else -1))
        elif m=='mov':
            if src.type==2:v=src.imm&((1<<(8*dst.size))-1)
            elif src.type==1:v=registers[reg(o,src)]
            else:
                addr=address(o,src)
                require(0xd9de00<=addr<0x10000000,"Unconfirmed input global")
                regions.append([addr,src.size])
                v='read'+str(len(actions))
                actions.append(['read',symbol(addr),src.size,v])
        else:raise ValueError("Unsupported expression")
        if dst.type==1:
            require(dst.size>=4,"Partial register")
            registers[reg(o,dst)]=v
        elif o.reg_name(dst.mem.base)=='rsp':
            require(not dst.mem.index and not dst.mem.segment,"Indexed stack")
            slots[dst.mem.disp]=(dst.size*8,v)
        else:
            addr=address(o,dst)
            require(0x1000000<=addr<0x10000000,"Unconfirmed static write")
            regions.append([addr,dst.size])
            actions.append(['write',symbol(addr),dst.size,v])
    require(any(a[0]=='call' for a in actions) and not slots,"Missing call")
    return dict(strategy='static_calls',actions=actions,regions=regions,bindings=bindings,args=[],returns='void')

def integer(ops):
    """Find live-in registers and definite return widths over the control-flow graph."""
    pcs={o.address:o for o in ops}
    incoming={ops[0].address:{}}
    todo=list(incoming)
    widths={}
    pointers=set()
    fields=set()
    links=set()
    returns=set()
    def merge_width(a,b):
        # A 32-bit write zero-extends RAX. Preserve the full width on a pointer return path.
        return max(a,b) if min(a,b)>=32 else min(a,b)
    edges=set()
    writes=False
    while todo:
        pc=todo.pop()
        o=pcs[pc]
        m=o.mnemonic
        args=o.operands
        state=incoming[pc].copy()
        if m=='ret':
            require(not args,"Stack cleanup")
            continue
        allowed=('mov','movzx','movsx','movsxd','lea','movabs','cmp','test','inc','dec','add','sub','xor','and','or','not','neg','shl','shr','sar','imul','nop','bt')
        require(m in allowed or m.startswith(('j','set')),"Unsupported scalar operation")
        if m!='nop':
            zero=m in ('sub','xor') and args[0].type==args[1].type==1 and args[0].reg==args[1].reg
            reads,changed=o.regs_access()
            for r in reads:
                rn=o.reg_name(r)
                if rn in ('rflags','eflags') or zero:continue
                base,w=abi.REGS[rn]
                if base not in state:
                    require(base in abi.ARGS,"Unconfirmed live register")
                    widths[base]=max(w,widths.get(base,0))
            source=None
            for a in args:
                if a.type!=3:continue
                require(not a.mem.segment and a.mem.base,"Unsupported memory")
                b=abi.REGS[o.reg_name(a.mem.base)][0]
                if m=='lea':continue
                writes|=bool(a.access&2)
                if b not in state and b in abi.ARGS:pointers.add(b)
                origin=state.get(b,(0,None))[1]
                if origin is not None:links.add(origin)
                if b=='rdi' and b not in state and not a.mem.index:
                    require(0<=a.mem.disp<=4096-a.size,"Large object")
                    fields.add((a.mem.disp,a.size))
                    if m=='mov' and a.size==8 and args[1].type==3:source=a.mem.disp
            for r in changed:
                rn=o.reg_name(r)
                if rn in ('rflags','eflags'):continue
                b,w=abi.REGS[rn]
                state[b]=(w,source)
        dest=[pc+o.size]
        if m.startswith('j'):
            require(args[0].type==2 and args[0].imm in pcs,"External jump")
            if m=='jmp':dest=[]
            dest.append(args[0].imm)
            if m!='jmp':edges.update((pc,d) for d in dest)
        for d in dest:
            require(d in pcs,"Unconfirmed exit")
            prior=incoming.get(d)
            merged=state.copy() if prior is None else {r:(merge_width(state[r][0],prior[r][0]),state[r][1] if state[r][1]==prior[r][1] else None) for r in state.keys()&prior.keys()}
            if prior!=merged:
                incoming[d]=merged
                todo.append(d)
    for pc,state in incoming.items():
        if pcs[pc].mnemonic=='ret':returns.add(state.get('rax',(0,None))[0])
    if returns=={32,64}:returns={64}
    require(len(returns)==1 and len(incoming)==len(ops),"Ambiguous return or unreachable code")
    w=returns.pop()
    require(w or writes,"No observable effect")
    require('rdi' in pointers and len(widths)<=3 and set(widths)==set(abi.ARGS[:len(widths)]),"Sparse or unknown ABI")
    require(len(links)<=2 and len(fields)<=12,"Complex layout")
    return dict(strategy='integer_cfg',args=['ptr' if r in pointers else 'u'+str(widths[r]) for r in abi.ARGS[:len(widths)]],
                returns='u'+str(w) if w else 'void',bindings={},fields=sorted(map(list,fields)),
                links=sorted(links),edges=sorted(map(list,edges)))


def indirect(ops):
    # Receiver-only virtual getter, nullable result and one nested field.
    import re
    text=';'.join((o.mnemonic+' '+o.op_str).strip() for o in ops)
    match=re.fullmatch(r'push rbp;mov rbp, rsp;(?:mov rdi, qword ptr \[rdi \+ (\w+)\];)?mov rax, qword ptr \[rdi\];call qword ptr \[rax(?: \+ (\w+))?\];mov rcx, rax;(?:xor eax, eax|mov eax, 0xffffffff);test rcx, rcx;je \w+;mov rax, qword ptr \[rcx \+ (\w+)\];(mov rax, qword ptr|movsx eax, byte ptr) \[rax(?: \+ \w+)?\];pop rbp;ret',text)
    require(match,'Unknown indirect contract')
    receiver,slot,link,load=match.groups()
    branch=ops[-5]
    require(branch.operands[0].imm==ops[-2].address,'Unexpected null path')
    return dict(strategy='virtual_getter',args=['ptr'],returns='u64' if load.startswith('mov ') else 'u32',
        receiver=int(receiver,0) if receiver else None,slot=int(slot or '0',0),link=int(link,0),
        fields=[],links=[],bindings={},edges=[[branch.address,o.address] for o in (ops[-4],ops[-2])])

def plan(image,name,size):
    addr,body,ops=boundaries.inspect(image,name,size)
    require(len(body)==boundaries.cached_frames(image)[addr][0] and ops[-1].mnemonic=='ret',"Unconfirmed extent")
    if any(o.mnemonic=='call' and o.operands[0].type==3 for o in ops):info=indirect(ops)
    elif any(o.mnemonic=='call' for o in ops):
        require(all(o.op_str=='0x640fd0' for o in ops if o.mnemonic=='call'),'Unknown dependency')
        info=descriptor(ops,image)
    else:
        info=integer(ops)
        for o in ops:
            if o.mnemonic!='mov' or o.operands[1].type!=3:continue
            a=o.operands[1]
            if a.size==8 and o.reg_name(a.mem.base)=='rdi' and a.mem.index and a.mem.scale==8 and 0<=a.mem.disp<4000:
                info['array']=a.mem.disp
                info['strategy']='pointer_array'
                item=o.reg_name(o.operands[0].reg)
                info['deep']=any(t.op_str==f'{item}, qword ptr [{item}]' for t in ops)
                info['key_offset']=next((a.mem.disp for t in ops if t.mnemonic=='cmp' for a in t.operands if a.type==3 and t.reg_name(a.mem.base)==item and a.size==8),None)
                break
    return dict(kind='generated',generation=2,synthesis=info['strategy'],function=name,size=size,links=[[0,k] for k in info.get('links',[])],buffer_bytes=BYTES,
                routines={name:dict(size=size,args=info.pop('args'),returns=info.pop('returns'))},
                bindings=info.pop('bindings'),contract=info)

def signature(spec):
    f=spec['routines'][spec['function']]
    return ['*mut u8' if t=='ptr' else t for t in f['args']], '()' if f['returns']=='void' else f['returns']

def check_type(spec):
    args,ret=signature(spec)
    return f'const _:unsafe extern "C" fn({",".join(args)})->{ret}={spec["function"]};'

def negative(spec):
    args,ret=signature(spec)
    return f'#[no_mangle] pub unsafe extern "C" fn {spec["function"]}({",".join("_:"+a for a in args)})->{ret} {{core::mem::zeroed()}}'

def translate(spec):
    """Emit source from the proven expression log, independent of runtime outputs."""
    c=spec['contract']
    require(c['strategy']=='static_calls','No static translation')
    def expr(v):
        if isinstance(v,int):return str(v)+'u64'
        if v.startswith('D_'):return 'core::ptr::addr_of_mut!('+v+') as u64'
        return v
    params=', '.join(f'a{i}: u{w}' for i,w in enumerate(desc.WIDTHS))
    lines=['extern "C" {',*(f'    static mut {k}: u8;' for k in sorted(spec['bindings'])),f'    fn {HELPER}({params});','}','',
           '#[no_mangle]',f'pub unsafe extern "C" fn {spec["function"]}() {{']
    for a in c['actions']:
        if a[0]=='call':
            args=[expr(v)+(' as u32' if w==32 else '') for v,w in zip(a[1],desc.WIDTHS)]
            lines.append('    '+HELPER+'(\n        '+',\n        '.join(args)+',\n    );')
        else:
            kind,s,width,v=a
            ptr=f'core::ptr::addr_of_mut!({s}).cast::<u{width*8}>()'
            if kind=='read':lines.append(f'    let {v} = {ptr}.read_unaligned() as u64;')
            else:lines.append(f'    {ptr}.write_unaligned({expr(v)} as u{width*8});')
    return '\n'.join(lines+['}'])

def cases(spec):
    contract=spec['contract']
    if spec['synthesis']=='static_calls':
        yield from range(8)
        return
    # Vary small counts, extremes, match position, pointer identity and backing bytes.
    for i in range(80):yield i

def inputs(spec,i):
    c=spec['contract']
    if spec['synthesis']=='static_calls':return [],None
    types=spec['routines'][spec['function']]['args']
    key=[0,1,0x80000001,0x100000001,0xff,7,0xffffffffffffffff,2][(i//4)%8]
    count=[0,1,2,5][i%4]
    if i>=64:key=[0,1,2,3][i%4];count=[1,2,3,5][(i-64)//4]
    args=[ARENA+j*4096 if t=='ptr' else key&((1<<int(t[1:]))-1) for j,t in enumerate(types)]
    data=bytearray(random.Random(197+i).randbytes(BYTES))
    for index,(off,width) in enumerate(c['fields']):
        if off not in c['links']:
            value=count if i<64 or index%2 else key
            data[off:off+width]=value.to_bytes(width,'little')
    for j,off in enumerate(c['links']):
        start=12288+j*8192
        data[off:off+8]=(ARENA+start).to_bytes(8,'little')
        if i<32 and i%3!=2:
            data[start:start+8192]=bytes(8192)
            for stride in (8,16,24,32,48,72):
                pos=start+(0 if i<16 else max(0,count-1))*stride
                data[pos:pos+8]=key.to_bytes(8,'little')
    if i>=48:
        for j in range(32):
            data[8192+8*j:8200+8*j]=(key if j==i%5 else i).to_bytes(8,'little')
    def put(off,v):
        require(0<=off<=BYTES-8,'Outside object')
        data[off:off+8]=v.to_bytes(8,'little')
    if c['strategy']=='virtual_getter':
        obj=4096 if c['receiver'] is not None else 0
        if obj:put(c['receiver'],ARENA+obj)
        table=8192+4096*(i%2)
        put(obj,ARENA+table)
        put(table+c['slot'],TARGETS[i%2])
        put(16384+c['link'],ARENA+24576)
    elif 'array' in c:
        base=12288 if c['links'] else c['array']
        for j in range(6):
            obj=20480+j*1024
            put(base+j*8,0 if i%3==0 and j%2==0 else ARENA+obj)
            if c['deep']:
                put(obj,ARENA+obj+512)
                if c['key_offset'] is not None and j==count-1 and i%2:put(obj+512+c['key_offset'],key)
    elif i>=32 and i<48:
        for off in c['links']:put(off,0)
    return args,bytes(data)

TARGETS=(0x38000000,0x38001000)

class Guest(rt.ReplayVM):
    def __init__(self,image,spec,lib):
        super().__init__()
        self.spec=spec
        self.pcs=[]
        self.static=spec['synthesis']=='static_calls'
        self.regions=spec['contract'].get('regions',[[ARENA,BYTES]])
        self.buffers=sorted({p for addr,size in self.regions for p in range(addr&~4095,addr+size,4096)})
        for page in self.buffers:
            self.map(page,4096,rt.RW)
            if self.static:self.vm.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,self.bounds,begin=page,end=page+4095)
        bindings=dict(spec['bindings'])
        if self.static:
            self.map(desc.HELPER,83,rt.RX)
            self.vm.mem_write(desc.HELPER,desc.HELPER_BYTES)
            self.watch[desc.HELPER]=self.observe
            bindings[HELPER]=desc.HELPER
        n=spec['function']
        self.entry=int(n[5:],16)
        if lib:self.entry=self.load(lib,n,bindings)
        else:
            self.map(self.entry,spec['size'],rt.RX)
            self.vm.mem_write(self.entry,image[16384+self.entry:16384+self.entry+spec['size']])
        if spec['synthesis']=='virtual_getter':
            for target in TARGETS:
                self.map(target,1,rt.RX)
                self.vm.mem_write(target,b'\xc3')
                self.watch[target]=self.callback
        self.initial=self.vm.context_save()

    def callback(self,guest,addr):
        require(self.vm.reg_read(X.UC_X86_REG_RSP)%16==8,'Callback alignment')
        self.events.append((addr,self.arguments([64]),self.result,self.snapshot()))
        self.vm.reg_write(X.UC_X86_REG_RAX,self.result)

    def bounds(self,vm,access,addr,size,value,data):
        require(all(any(a<=b<a+w for a,w in self.regions) for b in range(addr,addr+size)),"Access outside inferred globals")

    def trace(self,vm,addr,size,data):
        self.pcs.append(addr)
        super().trace(vm,addr,size,data)

    def snapshot(self):
        return tuple(self.read(p,4096) for p in self.buffers)

    def observe(self,guest,addr):
        require(self.vm.reg_read(X.UC_X86_REG_RSP)%16==8,"Unaligned helper")
        self.events.append((self.arguments(desc.WIDTHS),self.snapshot()))

    def trial(self,i,poison=0):
        self.vm.context_restore(self.initial)
        self.result=ARENA+16384 if i%3 else 0
        self.pcs.clear()
        args,data=inputs(self.spec,i)
        rng=random.Random(839+i)
        if data is not None:self.vm.mem_write(ARENA,data)
        else:
            for p in self.buffers:self.vm.mem_write(p,rng.randbytes(4096))
        before=self.snapshot()
        for reg in (X.UC_X86_REG_R10,X.UC_X86_REG_R11):
            self.vm.reg_write(reg,random.Random(i+reg+poison).getrandbits(64))
        ret=self.run(self.entry,args,limit=2048,seed=poison+7*i)
        t=self.spec['routines'][self.spec['function']]['returns']
        ret=0 if t=='void' else ret&((1<<int(t[1:]))-1)
        state=self.snapshot()
        return (tuple(self.events),ret,state),state!=before or bool(ret or self.events)

def execute(image,spec,lib=None):
    n=spec['function']
    original=plan(image,n,spec['size'])
    require(original=={k:v for k,v in spec.items() if k not in ('cases','coverage')},"Changed synthesis plan")
    ops=boundaries.inspect(image,n,spec['size'])[2]
    required={o.address for o in ops if o.mnemonic!='nop'}
    edges=set(map(tuple,spec['contract'].get('edges',[])))
    reference=Guest(image,spec,None)
    rust=Guest(image,spec,lib) if lib else None
    seen=set()
    taken=set()
    selected=[]
    observable=False
    count=0
    calls=sum(a[0]=='call' for a in spec['contract'].get('actions',[]))
    virtual=spec['synthesis']=='virtual_getter'
    if virtual:calls=1
    for i in cases(spec):
        try:
            expected,effect=reference.trial(i)
        except (UcError,ValueError):
            if reference.static:raise
            continue
        trace=reference.pcs.copy()
        found=set(zip(trace,trace[1:]))&edges
        if len(selected)>=32 and 48<=i<64 and not (found-taken or (set(trace)&required)-seen or (effect and not observable)):
            continue
        require(len(expected[0])==calls,"Missing helper call")
        again,_=reference.trial(i,317)
        require(again==expected and trace==reference.pcs,"Unmodeled entry state")
        seen.update(trace)
        taken.update(found)
        observable|=effect
        selected.append(i)
        count+=calls
        if rust:
            actual,_=rust.trial(i,713)
            for label,x,y in zip(('call order, arguments or intermediate state','return','memory'),expected,actual):
                if x!=y:raise ValueError(f"Generated mismatch in {label}, case {i}")
    require(observable and len(selected)>=8 and required<=seen and taken==edges,"Insufficient replay coverage")
    original.update(cases=selected,coverage=dict(cases=len(selected),instructions=len(required),visited=len(required&seen),
        edges=len(edges),branches=len(taken),calls=count,targets=list(TARGETS) if virtual else [HELPER] if calls else []))
    if 'cases' in spec:require(spec==original,"Changed coverage")
    return original

if __name__=='__main__':
    spec=json.loads(Path(sys.argv[1]).read_text())
    result=execute(Path(sys.argv[2]).read_bytes(),spec,*sys.argv[3:])
    print(f"{len(result['cases'])} generated replays passed, {result['coverage']['calls']} traced calls" if 'cases' in spec else json.dumps(result))
