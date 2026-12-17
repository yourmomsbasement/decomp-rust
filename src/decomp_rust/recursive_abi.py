"""Infer integer register contracts bottom up on bounded, linear SysV call graphs."""
if __package__:
    from . import boundaries, routed_fixture
else:
    import boundaries, routed_fixture

ALIASES = [("rdi","edi","di","dil"),("rsi","esi","si","sil"),("rdx","edx","dx","dl"),
           ("rcx","ecx","cx","cl"),("r8","r8d","r8w","r8b"),("r9","r9d","r9w","r9b")]

ARGS = [names[0] for names in ALIASES]
GROUPS = ALIASES + [
    ("rax","eax","ax","al"), ("rbx","ebx","bx","bl"),
    ("rbp","ebp","bp","bpl"), ("rsp","esp","sp","spl"),
    *((f"r{i}", f"r{i}d", f"r{i}w", f"r{i}b") for i in range(10,16)),
]
REGS = {r:(names[0],w) for names in GROUPS for r,w in zip(names,(64,32,16,8))}
VOLATILE = ARGS + ["rax","r10","r11"]


def resolve(image, root, infos, declarations):
    from .routing import contract
    routines, evidence, active = {}, {}, set()

    def visit(name):
        if name in active:
            raise ValueError("Recursive ABI cycle at "+name)
        if name in routines:
            return
        active.add(name)
        info = infos[name]
        for child in info["helpers"]:
            visit(child)
        _,_,ops = boundaries.inspect(image,name,info["size"])
        inferred, edges = analyze_ops(name,ops,routines)
        declared = declarations.get(name,"")
        abi = contract({**info,**inferred},declared,name)
        if abi["returns"] != "void" and routed_fixture.WIDTH[abi["returns"]] > routed_fixture.WIDTH.get(inferred["returns"],0):
            raise ValueError("Unconfirmed return width in "+name)
        routines[name] = abi
        evidence[name] = dict(declared=bool(declared), inputs=inferred["register_reads"],
                              result=inferred["returns"], calls=edges)
        active.remove(name)

    visit(root)
    return routines,evidence


def analyze_ops(name, ops, children):
    # A register value is either a copy of a live-in, a local value (None),
    # or undefined. Saved registers retain origins across a call.
    origins = {r:r for r in ARGS}
    widths, pointers, edges, vectors = {}, set(), [], set()
    defined = {r:64 for r in ARGS}
    copied = defined.copy()
    result = 0

    def require(reg,width,pointer=False):
        if reg not in origins:
            raise ValueError(f"Undefined register {reg} in {name}")
        if width>defined[reg]:
            raise ValueError(f"Partial register {reg} in {name}")
        origin = origins[reg]
        if origin:
            if pointer and copied[reg]<64:
                raise ValueError("Truncated pointer in "+name)
            widths[origin] = max(widths.get(origin,0),min(width,copied[reg]))
            if pointer:
                pointers.add(origin)
        return origin

    for op in ops:
        m, operands = op.mnemonic,op.operands
        if m in ("nop","ret","push","leave","vzeroupper"):
            if m=="ret" and op is not ops[-1]:
                raise ValueError("Multiple return paths in "+name)
            continue
        if m in ("jmp","call"):
            if operands[0].type != 2 or (m=="jmp" and op is not ops[-1]):
                raise ValueError("Unresolved branch in "+name)
            child = f"func_{operands[0].imm:08X}"
            if child not in children:
                raise ValueError("Unresolved call to "+child)
            abi = children[child]
            forwarded = [require(reg,routed_fixture.WIDTH[t],t=="ptr")
                         for reg,t in zip(ARGS,abi["args"])]
            edges.append(dict(at=op.address,target=child,forwarded=forwarded,tail=m=="jmp"))
            for reg in VOLATILE:
                origins.pop(reg,None)
            vectors.clear()
            result = routed_fixture.WIDTH[abi["returns"]]
            if result:
                origins["rax"] = None
                defined["rax"] = result
            continue
        if m.startswith(("j","loop","cmov")):
            raise ValueError("Branch-dependent ABI in "+name)
        reads,writes = op.regs_access()
        zero = (m in ("xor","sub","vxorps","vpxor","pxor","xorps") and len(operands)>=2
                and operands[-1].type==operands[-2].type==1 and operands[-1].reg==operands[-2].reg)
        for arg in operands:
            if arg.type!=3:
                continue
            base = op.reg_name(arg.mem.base)
            if base in ("rbp","rsp") and m!="lea":
                raise ValueError("Stack ABI needs confirmation in "+name)
            if base in REGS and base not in ("rbp","rsp") and m!="lea":
                require(REGS[base][0],64,True)
        for r in reads:
            reg = op.reg_name(r)
            if zero or reg in ("rsp","rbp","rip","rflags","eflags"):
                continue
            if reg in REGS:
                require(*REGS[reg])
            elif reg not in vectors:
                raise ValueError(f"Unsupported live-in {reg} in {name}")
        origin = None
        copied_width = 64
        if m=="mov" and operands[1].type==1:
            src = REGS.get(op.reg_name(operands[1].reg),(None,))[0]
            origin = origins.get(src)
            copied_width = min(copied.get(src,64),operands[1].size*8)
        if m=="lea" and operands[0].size==8 and not operands[1].mem.index:
            src = op.reg_name(operands[1].mem.base)
            origin = origins.get(src)
            copied_width = copied.get(src,64)
        for r in writes:
            reg = op.reg_name(r)
            if reg in REGS:
                key,width = REGS[reg]
                if key=="rax":
                    result = width
                defined[key] = 64 if width>=32 else width
                if m=="pop":
                    if key=="rax":
                        result = 0
                    origins.pop(key,None)
                else:
                    origins[key] = origin
                    copied[key] = copied_width
            elif reg.startswith(("xmm","ymm")):
                vectors.add(reg)
    count = max((ARGS.index(r)+1 for r in widths),default=0)
    if count!=len(widths):
        raise ValueError("Sparse register ABI in "+name)
    args = ["ptr" if r in pointers else f"u{widths[r]}" for r in ARGS[:count]]
    return dict(args=args, register_reads=widths, returns=f"u{result}" if result else "unknown"),edges
