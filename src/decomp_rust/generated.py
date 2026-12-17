"""Bounded control-flow and object-layout inference for the pinned image."""
from functools import lru_cache
import re
import struct

if __package__:
    from . import boundaries, recursive_abi as abi, routed_fixture as routed
else:
    import boundaries, recursive_abi as abi, routed_fixture as routed


def paths(ops):
    """Enumerate acyclic paths. Conditional moves have a keep and a write outcome."""
    by_pc={op.address:op for op in ops}
    todo=[(ops[0].address,[])]
    result=[]
    edges=set()
    while todo:
        pc,path=todo.pop()
        if pc not in by_pc or len(path)>128 or len(result)+len(todo)>64:
            raise ValueError("Unbounded control flow")
        op=by_pc[pc]
        m=op.mnemonic
        if m=="ret":
            result.append(path+[op])
            continue
        if m.startswith("loop"):
            raise ValueError("Loop requires bounded input evidence")
        nxt=pc+op.size
        if m.startswith("j"):
            if op.operands[0].type!=2 or op.operands[0].imm<=pc:
                raise ValueError("Unsupported loop or indirect jump")
            dest=op.operands[0].imm
            todo.append((dest,path))
            if m!="jmp":
                edges.update(((pc,dest),(pc,nxt)))
                todo.append((nxt,path))
        elif m.startswith("cmov"):
            todo.append((nxt,path))
            todo.append((nxt,path+[Move(op)]))
        else:
            todo.append((nxt,path+[op]))
    return result,sorted(edges)


class Move:
    mnemonic="mov"

    def __init__(self,op):
        self.op=op

    def __getattr__(self,key):
        return getattr(self.op,key)


@lru_cache(maxsize=1)
def tables(image):
    # sce dynamic RELA offset and length from this image's dynamic header.
    start=0xe0f560+0x7828
    rel={addr:value for addr,kind,value in struct.iter_unpack("<QQq",image[start:start+0x2309e8])
         if kind==8 and 0xcc8000<=addr<0xd9de00 and not addr%8}
    frames=boundaries.cached_frames(image)
    found=[]
    for a in sorted(rel):
        if a-8 in rel or a-16 in rel or image[a+0x4000-16:a+0x4000]!=bytes(16):
            continue
        entries=[]
        for slot in range(0,1024,8):
            dest=rel.get(a+slot)
            if dest not in frames:
                break
            entries.append(dest)
        if len(entries)>=2:
            found.append((a,entries))
    return found


@lru_cache(maxsize=64)
def targets(image,slot,width):
    if slot%8 or not 0<=slot<1024:
        raise ValueError("Invalid virtual slot")
    frames=boundaries.cached_frames(image)
    choices={}
    for table,entries in tables(image):
        if slot//8>=len(entries):
            continue
        dest=entries[slot//8]
        size=frames[dest][0]
        if size>6:
            continue
        body=image[dest+0x4000:dest+0x4000+size]
        # Only self-contained, receiver-compatible integer methods. Use
        # multiple different actual implementations, never a stubbed result.
        if body==b"\x31\xc0\xc3":
            value=0
        elif len(body)==6 and body[0]==0xb8 and body[-1]==0xc3:
            value=int.from_bytes(body[1:5],"little")
        elif width==8 and len(body)==3 and body[0]==0xb0 and body[-1]==0xc3:
            value=body[1]
        else:
            continue
        choices.setdefault(value&((1<<width)-1),dict(table=table,target=dest,size=size))
        if len(choices)==3:
            break
    if len(choices)<2:
        raise ValueError("Insufficient compatible virtual targets")
    return list(choices.values())


def virtual(image,ops):
    code=";".join((o.mnemonic+" "+o.op_str).strip() for o in ops
                  if (o.mnemonic,o.op_str) not in (("push","rbp"),("pop","rbp"),("mov","rbp, rsp"),("nop","")))
    code=re.sub(r"jmp (qword ptr \[rax[^\]]*\]);xor al, al;ret$",r"call \1;ret;xor al, al;ret",code)
    # A nullable receiver, loaded through a single field, followed by its
    # vptr load and one fixed slot. Require proof of return width on null.
    m=re.fullmatch(r"mov rdi, qword ptr \[rdi(?: \+ (0x[0-9a-f]+|\d+))?\];"
                   r"(?:(mov al, 1|xor al, al);)?test rdi, rdi;je (0x[0-9a-f]+);"
                   r"mov rax, qword ptr \[rdi\];call qword ptr \[rax(?: \+ (0x[0-9a-f]+|\d+))?\];"
                   r"(?:(?:test al, al;setne al;)|(?:jmp 0x[0-9a-f]+;xor eax, eax;)|(?:ret;xor al, al;))?ret",code)
    if not m:
        raise ValueError("Unproven virtual receiver or slot")
    offset=int(m[1] or "0",0)
    slot=int(m[4] or "0",0)
    if offset>0x1ff8 or not (m[2] or "xor eax, eax" in code or "ret;xor al, al" in code):
        raise ValueError("Unconfirmed virtual return")
    width=32 if "xor eax, eax" in code else 8
    return dict(receiver=offset,slot=slot,choices=targets(image,slot,width),width=width)


VEX={"v"+op+suffix for op in ("add","sub","mul","div","min","max") for suffix in ("ps","ss","pd","sd")}
VEX.update(("vpermilps","vblendps","vxorps","vhaddps","vmovss","vmovsd","vmovups","vmovaps"))


def vector(ops):
    defined=set()
    inputs={}
    kinds=set()
    ptr=False
    result=None
    for op in ops:
        m=op.mnemonic
        if m in ("ret","nop"):
            continue
        if m not in VEX or op.bytes[0] not in (0xc4,0xc5) or "ymm" in op.op_str:
            raise ValueError("Unsupported vector operation "+m)
        args=op.operands
        if args[0].type!=1 or not op.reg_name(args[0].reg).startswith("xmm"):
            raise ValueError("Vector store needs a layout")
        kind={"ss":"f32","sd":"f64","ps":"__m128","pd":"__m128d"}.get(m[-2:])
        zero=m=="vxorps" and args[2].type==1 and args[1].reg==args[2].reg
        if not zero:
            kinds.add(kind)
        for arg in args[1:]:
            if arg.type==3:
                base=op.reg_name(arg.mem.base)
                if arg.mem.index or arg.mem.segment or base not in ("rip","rdi"):
                    raise ValueError("Unsupported vector address")
                if base=="rdi":
                    if not 0<=arg.mem.disp<=8176:
                        raise ValueError("Vector field out of bounds")
                    ptr=True
            if arg.type==1 and not zero:
                reg=op.reg_name(arg.reg)
                if not reg.startswith("xmm"):
                    raise ValueError("Unsupported vector source")
                if reg not in defined:
                    inputs[int(reg[3:])]=kind
        dst=op.reg_name(args[0].reg)
        defined.add(dst)
        if dst=="xmm0":
            result=kind
    if not result or len(kinds)!=1 or len(inputs)>8 or sorted(inputs)!=list(range(len(inputs))):
        raise ValueError("Ambiguous vector ABI")
    if result not in kinds or any(t not in kinds for t in inputs.values()):
        raise ValueError("Mixed vector representation")
    return (["ptr"] if ptr else [])+[inputs[i] for i in range(len(inputs))],result


def layout(path):
    # Track nested loads as paths of byte offsets. Only materialize a field
    # as a pointer if it is itself dereferenced on this path.
    origins={r:(i,) for i,r in enumerate(abi.ARGS)}
    fields=set()
    links=set()
    for op in path:
        args=op.operands
        incoming=None
        for arg in args:
            if arg.type!=3:
                continue
            base=op.reg_name(arg.mem.base)
            if arg.mem.segment or arg.mem.index:
                raise ValueError("Indexed or TLS field needs a contract")
            if base not in origins:
                if base=="rip" or op.mnemonic=="lea":
                    continue
                raise ValueError("Unconfirmed memory base "+str(base))
            owner=origins[base]
            if not 0<=arg.mem.disp<=8192-arg.size or len(owner)>3:
                raise ValueError("Object layout exceeds bounds")
            if len(owner)>1:
                links.add(owner)
            field=owner+(arg.mem.disp,)
            if op.mnemonic in ("cmp","test","bt") or arg.access&1:
                fields.add((field,arg.size))
            if op.mnemonic=="mov" and arg.size==8 and args[1].type==3:
                incoming=field
        if op.mnemonic=="mov" and args[1].type==1 and args[1].size==8:
            incoming=origins.get(op.reg_name(args[1].reg))
        for reg in op.regs_access()[1]:
            key=abi.REGS.get(op.reg_name(reg),(None,))[0]
            origins.pop(key,None)
            if key and incoming:
                origins[key]=incoming
    return fields,links


def chain_layout(ops):
    """Recognize a first-nonzero search through a nullable next link."""
    if [op.mnemonic for op in ops]!=["mov","test","jne","mov","xor","test","jne","ret"]:
        return None
    if (ops[1].op_str,ops[4].op_str,ops[5].op_str)!=("rax, rax","eax, eax","rdi, rdi"):
        return None
    if ops[2].operands[0].imm!=ops[-1].address or ops[6].operands[0].imm!=ops[0].address:
        return None
    offsets=[]
    for dst,op in (("rax",ops[0]),("rdi",ops[3])):
        if not re.fullmatch(dst+r", qword ptr \[rdi(?: \+ (?:0x[0-9a-f]+|[0-9]+))?\]",op.op_str):
            return None
        offsets.append(op.operands[1].mem.disp)
    if max(offsets)>8184 or abs(offsets[0]-offsets[1])<8:
        return None
    return dict(value=offsets[0],next=offsets[1],depth=4)


def plan(image,name,size):
    _,_,ops=boundaries.inspect(image,name,size)
    chain=chain_layout(ops)
    indirect=any(op.mnemonic=="jmp" and op.operands[0].type!=2 for op in ops)
    if chain or indirect:
        edges=sorted((op.address,dest) for op in ops if op.mnemonic.startswith("j") and op.mnemonic!="jmp"
                     for dest in (op.address+op.size,op.operands[0].imm))
    else:
        paths_,edges=paths(ops)
    virtual_call=None
    fields,links=set(),set()
    helpers={}
    if chain:
        args,ret=["ptr"],"u64"
        links={(0,)+(chain["next"],)*i for i in range(1,chain["depth"])}
    elif indirect or any(op.mnemonic=="call" for op in ops):
        virtual_call=virtual(image,ops)
        args,ret=["ptr"],"u"+str(virtual_call["width"])
        for entry in virtual_call["choices"]:
            helpers[f"func_{entry['target']:08X}"]=dict(size=entry["size"],args=["ptr"],returns=ret)
    elif any(op.mnemonic.startswith("v") for op in ops):
        args,ret=vector(ops)
    else:
        widths={}
        ptrs=set()
        returns=set()
        for path in paths_:
            data,_=abi.analyze_ops(name,path,{})
            returns.add(data["returns"])
            for r,w in data["register_reads"].items():
                widths[r]=max(w,widths.get(r,0))
            ptrs.update(i for i,t in enumerate(data["args"]) if t=="ptr")
            f,l=layout(path)
            fields.update(f)
            links.update(l)
        if len(returns)!=1:
            raise ValueError("Conflicting return widths across branches")
        ret=returns.pop()
        if ret=="unknown":
            if not any(a.type==3 and a.access&2 for o in ops for a in o.operands):
                raise ValueError("Missing return evidence")
            ret="void"
        args=["ptr" if i in ptrs else "u"+str(widths[r]) for i,r in enumerate(abi.ARGS[:len(widths)])]
    if len(links)>5 or len(fields)>24:
        raise ValueError("Too many object fields")
    routines={name:dict(size=size,args=args,returns=ret),**helpers}
    pages,refs=routed.pages_for(image,routines)
    constants=sorted({a.imm for o in ops if o.mnemonic in ("cmp","test","bt","sub","add")
                      for a in o.operands if a.type==2})
    return dict(kind="generated",function=name,size=size,routines=routines,
                bindings={f"D_{addr:08X}":addr for addr in refs},virtual=virtual_call,chain=chain,
                edges=[list(e) for e in edges],links=[list(k) for k in sorted(links)],
                fields=[[list(k),w] for k,w in sorted(fields) if k not in links],
                constants=constants,buffer_bytes=8192*(max(1,args.count("ptr"))+len(links)+int(bool(virtual_call))),
                instructions=[o.address for o in ops])
