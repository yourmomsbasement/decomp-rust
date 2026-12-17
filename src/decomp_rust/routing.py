"""Select a replay engine using retail instruction evidence before agent dispatch."""
from contextlib import closing
import re
from . import library, patterns, routed_fixture, call_fixture, internal_fixture, boundaries
from .call_fixture import inspect_body

from .recursive_abi import ALIASES
REG={r:(i,w) for i,names in enumerate(ALIASES) for r,w in zip(names,(64,32,16,8))}
RET={"rax":64,"eax":32,"ax":16,"al":8}


def rust_type(text):
    text=text.strip()
    if text.startswith("*"):
        return "ptr"
    if text in ("usize","isize"):
        return "u64"
    if re.fullmatch("[iu](8|16|32|64)",text):
        return "u"+text[1:]
    if text=="bool":
        return "u8"
    if text in ("","()"):
        return "void"
    raise ValueError("Unsupported Rust ABI type "+text[:50])


def signature(source,name):
    m=re.search(r'\bfn\s+'+name+r'\s*\(([^()]*)\)\s*(?:->\s*([^;{]+))?\s*[;{]',source)
    if not m:
        raise ValueError("Missing Rust declaration for "+name)
    args=[rust_type(v.partition(":")[2]) for v in m[1].split(",") if v.strip()]
    return args,rust_type(m[2] or "")


def analyze(image,name,size,*,discovered=False):
    decoder=boundaries.inspect if discovered else inspect_body
    start,_,ops=decoder(image,name,size,emulated=True)
    inputs={}
    written=set()
    pointers=set()
    targets=[]
    globals_=set()
    ret=0
    extent=0
    for op in ops:
        if op.mnemonic=="nop" or (discovered and op is ops[-1] and op.mnemonic=="call"
                                   and op.op_str==hex(boundaries.GUARD)):
            continue
        reads,writes=op.regs_access()
        zero=op.mnemonic in ("xor","sub") and len(op.operands)==2 and op.operands[0].type==1 and op.operands[1].type==1 and op.operands[0].reg==op.operands[1].reg
        for arg in op.operands:
            if arg.type!=3:
                continue
            base=op.reg_name(arg.mem.base)
            if arg.mem.segment:
                raise ValueError("Segment or TLS access")
            if base=="rip":
                globals_.add(op.address+op.size+arg.mem.disp)
            if base in REG and REG[base][0] not in written:
                pointers.add(REG[base][0])
                extent=max(extent,arg.mem.disp+arg.size)
        for r in reads:
            reg=op.reg_name(r)
            if reg in REG and not zero:
                i,width=REG[reg]
                if i not in written:
                    inputs[i]=max(width,inputs.get(i,0))
        for r in writes:
            reg=op.reg_name(r)
            if reg in REG:
                written.add(REG[reg][0])
            if reg in RET:
                ret=RET[reg]
        if op.mnemonic in ("call","jmp"):
            if op.operands[0].type!=2:
                if op.mnemonic=="call":
                    raise ValueError("Indirect helper call")
                continue
            address=op.operands[0].imm
            if not start<=address<start+size:
                targets.append(f"func_{address:08X}")
            if op.mnemonic=="call":
                written.update(range(6))
                ret=0
    args=["ptr" if i in pointers else "u"+str(inputs.get(i,64)) for i in range(max(inputs,default=-1)+1)]
    return dict(size=size,args=args,returns="u"+str(ret) if ret else "unknown",
                register_reads={ALIASES[i][0]:v for i,v in inputs.items()},
                helpers=list(dict.fromkeys(targets)),globals=sorted(globals_),extent=extent)


def contract(info,source,name):
    args,returns=signature(source,name) if source else (info["args"],info["returns"])
    if returns=="unknown":
        raise ValueError("Return convention needs confirmation for "+name)
    for i,t in enumerate(info["args"]):
        width=info["register_reads"].get(ALIASES[i][0])
        if width and (i>=len(args) or routed_fixture.WIDTH[args[i]]<width):
            raise ValueError(f"Register width conflict in {name} at {ALIASES[i][0]}")
        if t=="ptr" and args[i]!="ptr":
            raise ValueError("Pointer contract needs confirmation for "+name)
    if returns=="void" and info["returns"]!="unknown" and not info["helpers"] and not info["extent"]:
        raise ValueError("Rust declaration discards a possible scalar return in "+name)
    if info["returns"]=="u64" and returns in ("u8","u16","u32"):
        raise ValueError("Narrow Rust return conflicts with RAX in "+name)
    return dict(size=info["size"],args=args,returns=returns)


def route(project,name,size):
    if (project.root/"fixtures"/(name+".json")).exists():
        return dict(engine=project.custom(name).get("kind","leaf"),registered=True)
    if name=="func_0088FD70":
        return dict(engine="large_simd")
    try:
        info=analyze(project.data,name,size)
        engine="routed"
        if not info["helpers"] and not info["globals"]:
            try:
                if patterns.infer(project.data,name,size):
                    engine="leaf"
            except ValueError:
                pass
        if info["helpers"] and not info["globals"]:
            try:
                call_fixture.validate(project.data,name,size,65536,{n:"fill" for n in info["helpers"]})
                engine="direct_calls"
            except ValueError:
                try:
                    with closing(library.connect(project.root)) as db:
                        db.execute("ATTACH DATABASE ? AS board",(str(project.root/"assignments.sqlite"),))
                        if db.execute("SELECT 1 FROM board.sqlite_master WHERE name='inventory_check'").fetchone():
                            helpers={}
                            for fn in library.helper_scope(project.root,name):
                                row=db.execute("SELECT size FROM board.inventory_check WHERE name=? AND kind IN ('body','leaf','caller')",(fn,)).fetchone()
                                if row:
                                    helpers[fn]=row[0]
                            internal_fixture.validate(project.data,name,size,65536,helpers)
                            info["internal_sizes"]=helpers
                            engine="internal_calls"
                except ValueError:
                    pass
        return dict(engine=engine,**info)
    except ValueError as exc:
        return dict(engine="manual",reason=str(exc))


def graph(project,name,source,manifest,*,hint=False):
    infos={}
    declarations={}
    refs=set()
    extent=0
    with closing(library.connect(project.root)) as db:
        db.execute("ATTACH DATABASE ? AS board",(str(project.root/"assignments.sqlite"),))
        indexed=boundaries.available(db)
        expanded=False
        pending=[name]
        while pending:
            fn=pending.pop(0)
            if fn in infos:
                continue
            if len(infos)>=32:
                raise ValueError("Helper tree exceeds replay limit")
            row=db.execute("SELECT size,kind FROM board.inventory_check WHERE name=?",(fn,)).fetchone()
            discovered=fn!=name and indexed
            if discovered:
                frame=boundaries.lookup(db,fn)
                if not row or row["kind"] not in ("body","leaf","caller") or row["size"]!=frame["size"]:
                    expanded=True
                row=frame
            elif not row or row["kind"] not in ("body","leaf","caller"):
                raise ValueError("Unconfirmed helper boundary "+fn)
            if fn==name and manifest.get("size",row["size"])!=row["size"]:
                raise ValueError("Saved size differs from inventory")
            info=analyze(project.data,fn,row["size"],discovered=discovered)
            if not hint and not source and (info["returns"]=="unknown" or info["helpers"]):
                raise ValueError("Need explicit Rust signature for "+fn)
            declared=source if fn==name or re.search(r"\bfn\s+"+fn+r"\s*\(",source) else ""
            infos[fn]=info
            declarations[fn]=declared
            refs.update(info["globals"])
            extent=max(extent,info["extent"])
            pending.extend(info["helpers"])
    return infos,declarations,refs,extent,expanded


def abi_hint(project,name):
    from . import recursive_abi
    infos,_,_,_,_=graph(project,name,"",{},hint=True)
    routines,evidence=recursive_abi.resolve(project.data,name,infos,{})
    return dict(routines=routines,abi_evidence=evidence)


def integer_cases(args,stride,inputs):
    values=[0,1,2,7,255,0x80000000,0xffffffffffffffff]
    values.extend(v for v in inputs if type(v)==int)
    cases=[]
    for v in dict.fromkeys(values):
        ptr=0
        actual=[]
        for i,t in enumerate(args):
            if t=="ptr":
                actual.append(ptr)
                ptr+=stride
            else:
                actual.append((v+i if i and v not in (0,1) else v)&routed_fixture.MASK[t])
        if not any(c["args"]==actual for c in cases):
            cases.append(dict(args=actual,fields=[]))
    return cases


def infer(project,name,source="",manifest=None):
    manifest=manifest or {}
    infos,declarations,refs,extent,expanded=graph(project,name,source,manifest)
    nested=any(info["helpers"] and not declarations[fn] for fn,info in infos.items())
    if nested:
        from . import recursive_abi
        routines,evidence=recursive_abi.resolve(project.data,name,infos,declarations)
    else:
        routines={fn:contract(info,declarations[fn],fn) for fn,info in infos.items()}
    bindings={}
    for key in re.findall(r"\bstatic\s+(?:mut\s+)?(\w+)\s*:",source):
        m=re.search(r"_([0-9a-fA-F]{8})$",key)
        if not m or int(m[1],16) not in refs:
            raise ValueError("Unresolved global binding "+key)
        bindings[key]=int(m[1],16)
    args=routines[name]["args"]
    stride=max(8192,extent,manifest.get("buffer_bytes",0))
    stride=(stride+4095)&~4095
    span=max(1,args.count("ptr"))*stride
    cases=integer_cases(args,stride,manifest.get("inputs",[]))
    # Two known, reproducible object layouts from this image. All addresses below
    # are relative to the guest arena, never host pointers.
    if name=="func_00477DD0" and args==["ptr","ptr"]:
        cases=[dict(args=[0,stride],fields=[[stride+56,"u32",0]])]
        for key,tag in ((0,660),(0,1),(32,660)):
            cases.append(dict(args=[0,stride],fields=[[stride+56,"u32",1],[stride+48,"ptr",128],
                [128,"ptr",key],[136,"ptr",256],[256,"ptr",384],[400,"u32",tag]]))
    if name=="func_002F0EA0" and args==["ptr"] and 0x1d0cfe0 in refs:
        span=max(span,32768)
        cases=[dict(args=[0],fields=[],global_fields=[[0x1d0cfe0,"u64",0]])]
        for state in (0,5,6,10,17):
            cases.append(dict(args=[0],fields=[[8192+0x18e8,"u64",0],[8192+0x18f0,"u64",0],
                [8192+0x17b8,"u32",state]],global_fields=[[0x1d0cfe0,"ptr",8192]]))
    if nested:
        from . import abi_runner
        return abi_runner.manifest(project.data,name,routines,span,cases[:64],bindings,evidence)
    if expanded:
        # The predicate jumps into an interior block of a split catalog entry.
        # Include null, disabled and enabled links, both flag values, and NaN.
        if name=="func_001A8690" and args==["ptr"]:
            cases=[]
            for value in (0,0xbf800000,0x3f800000,0x7fc00000):
                for link in (0,1,2):
                    for bits in (0,0xffffffff):
                        fields=[[0x324,"u32",value],[0x328,"u32",bits],
                                [0x38,"ptr" if link else "u64",1024 if link else 0],
                                [1024+0xe4,"u8",int(link==2)]]
                        cases.append(dict(args=[0],fields=fields))
        # Reader and lookup table for the decoder whose final block branches
        # back to the common return. Include the caller's early rejection.
        if name=="func_008864D0" and args==["ptr","ptr"]:
            cases=[dict(args=[0,stride],fields=[[32,"u32",1]])]
            for width in (1,2):
                for bit in (0,3,7):
                    for byte in (0,255):
                        fields=[[12,"u32",3],[16,"ptr",256],[24,"u32",width],[28,"u32",1],
                                [32,"u32",0],[stride,"u32",bit],[stride+8,"ptr",512],
                                [stride+16,"u32",8],[512,"u16",byte*257]]
                        fields.extend([256+i*width,"u8" if width==1 else "u16",
                                       (1<<(8*width-1))+i+5] for i in range(2))
                        cases.append(dict(args=[0,stride],fields=fields))
        if name=="func_0001ADF0" and args==["ptr","ptr","u32"]:
            # Context -> single-entry container -> record -> owner chain. The
            # mask at +0x88 selects whether the nested predicate is evaluated.
            cases=[]
            for index in (0,1,0xffffffff):
                for flags,enabled in ((0,0),(2,0),(2,1)):
                    for active in (0,1):
                        fields=[[0x3f8,"ptr",128],[128+32,"u32",1],[128+24,"ptr",256],
                                [256+0x44,"u8",0],[256+0x38,"u32",1],[256+0x28,"ptr",512],
                                [512+0x50,"u32",0],[512+0x28,"u32",0],[256+0x30,"ptr",640],
                                [640,"ptr",1536],[1536+0x408,"ptr",3072],[3072+0x40,"u8",active],
                                [256+0x40,"u32",0x3f800000],[stride+4,"u32",index],[stride+8,"u8",enabled]]
                        for mask in (0,1):
                            cases.append(dict(args=[0,stride,flags],fields=fields,
                                              global_fields=[[0x7d3bd08,"u32",mask]]))
        from . import frame_runner
        return frame_runner.manifest(project.data,name,routines,span,cases[:64],bindings)
    return routed_fixture.make(project.data,name,routines,span,cases[:64],bindings)


def prepare(project,name):
    from .cli import CASES
    if name in CASES or (project.root/"fixtures"/(name+".json")).exists():
        return
    from . import team
    with closing(team.WorkBoard(project.root).connect()) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE name='inventory_check'").fetchone():
            return
        row=db.execute("SELECT size,kind FROM inventory_check WHERE name=?",(name,)).fetchone()
    if not row or row["kind"] not in ("body","leaf","caller"):
        return
    from . import dispatch
    try:
        dispatch.prepare(project,name,row["size"])
    except ValueError:
        return


def register_inferred(project,trial,name,source,manifest=None):
    """Preserve the submitted ABI path and try a pinned generated contract on decline."""
    try:
        spec=infer(project,name,source,manifest)
        return trial.register(name,spec,trial.runner(spec))
    except ValueError as error:
        from . import generated,generated_runner,team
        with closing(team.WorkBoard(project.root).connect()) as db:
            row=db.execute("SELECT size FROM inventory_check WHERE name=? AND kind IN ('body','leaf','caller')",(name,)).fetchone()
        if not row or (manifest or {}).get("size",row[0])!=row[0]:
            raise
        try:
            spec=generated.plan(project.data,name,row[0])
        except (ValueError,KeyError):
            raise error
        return trial.register(name,spec,generated_runner)


def donor_fixture(project,name,size,donors):
    from . import acceleration
    for donor,source in donors:
        pair=acceleration.transplant(project,donor,name,size,source)
        if pair:
            return pair[0]


def candidates(project,status):
    import hashlib
    import json
    with closing(library.connect(project.root)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE name='shapes'").fetchone():
            return {},{}
        shapes=dict(db.execute("SELECT name,signature FROM shapes"))
    donors={}
    for name,record in status.items():
        if not record["verified_runs"] or name not in shapes or not (project.root/"fixtures"/(name+".json")).exists():
            continue
        if project.custom(name).get("kind")!="scalar_calls":
            continue
        run=project.root/"runs"/name/record["verified_runs"][-1]
        source=(run/"candidate.rs").read_text()
        result=json.loads((run/"result.json").read_text())
        if hashlib.sha256(source.encode()).hexdigest()==result.get("source_sha256"):
            donors.setdefault(shapes[name],[]).append((name,source))
    return shapes,donors


def dependency_scores(root,available,blocked,solved,*,roots=None):
    """Count distinct unresolved callers for each eligible helper, including transitive callers."""
    from collections import Counter
    import json
    with closing(library.connect(root)) as db:
        index={address:(name,json.loads(calls)) for address,name,calls in db.execute(
            "SELECT address,name,calls FROM symbols")}
        db.execute("ATTACH DATABASE ? AS board",(str(root/"assignments.sqlite"),))
        if boundaries.available(db):
            for address,name,targets in db.execute("""SELECT address,name,targets FROM board.helper_ranges
                    WHERE kind IN ('return','guard','jump')"""):
                index[address]=(name,json.loads(targets))
    graph={name:{index[a][0] for a in calls if a in index} for name,calls in index.values()}
    scores=Counter()
    for caller in sorted(roots if roots is not None else available|blocked):
        if caller in solved:
            continue
        seen={caller}
        pending=list(graph.get(caller,()))
        while pending and len(seen)<=32:
            fn=pending.pop()
            if fn in seen or fn in solved:
                continue
            seen.add(fn)
            if fn in available:
                scores[fn]+=1
            pending.extend(graph.get(fn,()))
    return scores
