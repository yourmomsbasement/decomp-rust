"""Group only confirmed bodies. Similarity selects tests, never grants a pass."""
from collections import defaultdict
from functools import lru_cache
import hashlib
import re
from capstone import Cs,CS_ARCH_X86,CS_MODE_64

@lru_cache(maxsize=16384)
def shape(addr,body):
    ops=list(Cs(CS_ARCH_X86,CS_MODE_64).disasm_lite(body,addr))
    if not ops or sum(o[1] for o in ops)!=len(body) or ops[-1][2]!='ret':return None
    calls=[a for _,_,m,a in ops if m=='call']
    if calls==['0x640fd0'] and all(m in ('mov','lea','xor','push','pop','sub','add','call','ret') for _,_,m,_ in ops):
        if 33<=len(ops)<=37 and ops[3][3]=='rsp, 0x48' and sum(1 for _,_,m,a in ops if m=='mov' and 'ptr [rax' in a)==6:
            return 'descriptor-init'
    positions={pc:i for i,(pc,_,_,_) in enumerate(ops)}
    signature=[]
    for pc,_,m,arg in ops:
        if m.startswith('j') and arg.startswith('0x'):
            arg=str(positions.get(int(arg,16),arg))
        elif m!='call':
            arg=re.sub(r'(?<![a-z0-9])(?:0x[0-9a-f]+|[0-9]+)\b','?',arg)
        signature.append((m,arg))
    return hashlib.sha256(repr(signature).encode()).hexdigest()[:20]

def partition(project,rows,category):
    from .boundaries import cached_frames
    frames=cached_frames(project.data)
    buckets=defaultdict(list)
    out=defaultdict(list)
    for n,size,error in rows:
        family=None
        if re.fullmatch('func_[0-9A-F]{8}',n) and size:
            start=int(n[5:],16)
            if frames.get(start,(0,))[0]==size:
                family=shape(start,project.data[start+16384:start+16384+size])
        buckets[family].append((n,size,error))
    for family,group in buckets.items():
        if family and len(group)>=2:
            out['family:'+family].extend(group)
        else:
            for row in group:out[category(row[2])].append(row)
    return out

def select(items,min_affected=None):
    import os
    threshold=int(os.environ.get('DECOMP_TOOLER_MIN_CLUSTER','3')) if min_affected is None else min_affected
    available=[]
    for t in items:
        if t['stage']=='claimed':
            available.append(t)
        elif t['stage']=='queued':
            # Gate automatic preflight Tooler escalation on multi-function clusters
            # so 1-off declines do not consume Tooler sessions.
            if t.get('method')=='preflight' and max(t.get('affected',1),t.get('family_size',1))<threshold:
                continue
            available.append(t)
    return max(available,key=lambda t:(t.get('family_size',0)>1,t.get('family_size',0),
               t['stage']=='claimed',t.get('affected',1)),default=None)

def source(sizes,extension=None):
    from pathlib import Path
    folder=Path(__file__).parent
    return ((folder/'family_runtime.py').read_text()+'\nFAMILY_SIZES = '+repr(dict(sorted(sizes.items())))+
            '\n'+((folder/'descriptor_profile.py').read_text() if extension is None else extension))

def infer_layout(image,name,size):
    """Operand evidence for a solver or Tooler. No inferred bound grants coverage."""
    from . import boundaries,recursive_abi
    _,_,ops=boundaries.inspect(image,name,size)
    paths={r:[i] for i,r in enumerate(recursive_abi.ARGS)}
    edges=[]
    indexed=[]
    fields=[]
    virtual=[]
    stack={}
    def base(reg):return recursive_abi.REGS.get(reg,(reg,))[0]
    for op in ops:
        m=op.mnemonic
        args=op.operands
        if m=='nop':continue
        if m.startswith('j') and args[0].type==2 and args[0].imm<op.address:
            edges.append([hex(op.address),hex(args[0].imm)])
        incoming=None
        for a in args:
            if a.type!=3 or a.mem.segment:continue
            r=op.reg_name(a.mem.base)
            if r=='rsp' and a.access&2 and a.mem.disp>=0 and not a.mem.index:
                stack[a.mem.disp]=[hex(op.address),op.op_str.split(', ',1)[-1],a.size]
            if a.mem.index and r not in paths:
                indexed.append(dict(base=r,index=op.reg_name(a.mem.index),stride=a.mem.scale,width=a.size,offset=a.mem.disp))
            if r not in paths:continue
            path=paths[r]+[a.mem.disp]
            if a.mem.index:
                indexed.append(dict(path=path,index=op.reg_name(a.mem.index),stride=a.mem.scale,width=a.size))
            elif m in ('call','jmp'):
                virtual.append(path)
            elif m!='lea':
                fields.append([path,a.size,'write' if a.access&2 else 'read'])
                if m=='mov' and args[1].type==3 and a.size==8:incoming=path
        if m in ('call','jmp') and args[0].type==1:
            reg=op.reg_name(args[0].reg)
            if reg in paths:virtual.append(paths[reg])
        if m=='mov' and args[1].type==1 and args[1].size==8:
            incoming=paths.get(op.reg_name(args[1].reg))
        for reg in op.regs_access()[1]:
            paths.pop(base(op.reg_name(reg)),None)
        if incoming and args[0].type==1 and len(incoming)<=6:
            paths[op.reg_name(args[0].reg)]=incoming
        if m=='call':
            for r in recursive_abi.VOLATILE:paths.pop(r,None)
            if op.op_str=='0x640fd0' and sorted(stack)==list(range(0,64,8)):
                return dict(stack_args_7_to_14=[stack[i] for i in range(0,64,8)],
                            format='[store PC, source operand, width in bytes] in ABI order, before call')
        if m in ('jmp','ret'):paths.clear()
    return dict(paths='[SysV argument index starting at 0, byte offsets through pointer loads]. Linear evidence only. Validate before replay.',
                fields=fields[:16],indexed=indexed[:8],indirect_slots=virtual[:8],back_edges=edges[:8])

def descriptor_operands(image,name,spec):
    """Resolve RIP address expressions and stores in straight-line constructors."""
    from . import boundaries,recursive_abi
    regs={}
    slots={}
    fields={}
    widths=[64,64,64,32,32,32,64,32,64,32,64,64,32,32]
    args=None
    def reg(o,a):
        r=o.reg_name(a.reg)
        return recursive_abi.REGS.get(r,(r,))[0]
    for o in boundaries.inspect(image,name,spec['size'])[2]:
        m=o.mnemonic
        if m in ('push','pop','ret','sub') or o.op_str=='rbp, rsp':continue
        if m=='call':
            if o.op_str!='0x640fd0' or args is not None:raise ValueError("Different helper")
            args=[regs[r] for r in recursive_abi.ARGS]+[slots[i] for i in range(0,64,8)]
            for r in recursive_abi.VOLATILE:regs.pop(r,None)
            continue
        dst,src=o.operands
        if m=='lea':value=spec['lea'][hex(o.address)]
        elif m=='mov':value=src.imm if src.type==2 else regs[reg(o,src)]
        elif m=='xor' and src.reg==dst.reg:value=0
        elif m=='add' and reg(o,dst)=='rsp':continue
        elif m=='add' and src.type==2:value=f"{regs[reg(o,dst)]}+{src.imm}"
        else:raise ValueError("Unrecognized expression")
        if dst.type==1:regs[reg(o,dst)]=value
        elif o.reg_name(dst.mem.base)=='rsp':slots[dst.mem.disp]=value
        elif o.reg_name(dst.mem.base)=='rax' and args:
            fields[dst.mem.disp]=value
        else:raise ValueError("Unexpected field")
    if not args or sorted(fields)!=list(range(0,48,8)):raise ValueError("Incomplete descriptor")
    return dict(helper="func_00640FD0",arguments=list(zip(widths,args)),destination=f"D_{spec['output']+80:08X}",
                consecutive_u64=[fields[i] for i in sorted(fields)],
                instruction="Arguments are [bit width, expression] in call order. D_ means symbol address. After the call write the six u64 expressions in order at destination offsets 0,8,16,24,32,40.")

def descriptor_source(project,name,spec):
    """Translate only proven straight-line descriptor stores. Replay is mandatory."""
    if spec.get("expected")!="8 descriptor replays passed" or not spec.get("profile_release"):return None
    data=descriptor_operands(project.data,name,spec)
    def expr(value):
        if isinstance(value,int):return str(value)
        symbol,_,offset=value.partition('+')
        if symbol not in spec['bindings']:raise ValueError("Unbound address")
        return f'(core::ptr::addr_of_mut!({symbol}) as u64)'+(' + '+offset if offset else '')
    declarations='\n'.join('    static mut '+s+': u8;' for s in sorted(spec['bindings']))
    params=', '.join(f'a{i}: u{w}' for i,(w,_) in enumerate(data['arguments']))
    args=',\n        '.join(expr(v) for _,v in data['arguments'])
    values=',\n        '.join(expr(v) for v in data['consecutive_u64'])
    return f'''extern "C" {{
{declarations}
    fn func_00640FD0({params});
}}

#[no_mangle]
pub unsafe extern "C" fn {name}() {{
    func_00640FD0(
        {args},
    );
    let fields: [u64; 6] = [
        {values},
    ];
    core::ptr::write_unaligned(core::ptr::addr_of_mut!({data['destination']}).cast::<[u64; 6]>(), fields);
}}
'''
