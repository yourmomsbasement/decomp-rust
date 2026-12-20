"""Durable per-build assembly, Rust attempts, and shared solver notes."""
import hashlib
import json
import re
import sqlite3
import time
from contextlib import closing
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64


def connect(root):
    db = sqlite3.connect(root/"project.sqlite", timeout=30)
    db.row_factory = sqlite3.Row
    db.executescript("""
        CREATE TABLE IF NOT EXISTS symbols(
            name TEXT PRIMARY KEY, address INTEGER UNIQUE, size INTEGER, body BLOB,
            assembly TEXT, family TEXT, calls TEXT);
        CREATE TABLE IF NOT EXISTS builds(
            run TEXT PRIMARY KEY, name TEXT, agent TEXT, finished REAL,
            revision TEXT, verdict TEXT, source TEXT, result TEXT);
        CREATE INDEX IF NOT EXISTS build_name ON builds(name,finished);
        CREATE TABLE IF NOT EXISTS notes(
            id INTEGER PRIMARY KEY, name TEXT, agent TEXT, created REAL, note TEXT);
        CREATE INDEX IF NOT EXISTS note_name ON notes(name,created);
        CREATE TABLE IF NOT EXISTS generated_fixtures(
            name TEXT,revision TEXT,manifest TEXT,checked REAL,PRIMARY KEY(name,revision));
        CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY,value TEXT);
        CREATE TABLE IF NOT EXISTS holds(name TEXT PRIMARY KEY,reason TEXT,release TEXT);
    """)
    return db


def store_generated(root,name,revision,spec):
    with closing(connect(root)) as db,db:
        db.execute("INSERT OR REPLACE INTO generated_fixtures VALUES(?,?,?,?)",
                   (name,revision,json.dumps(spec),time.time()))


def record(db,path,agent):
    result=json.loads((path/"result.json").read_text())
    db.execute("INSERT OR IGNORE INTO builds VALUES(?,?,?,?,?,?,?,?)",
               (result["run"],result["function"],agent,(path/"result.json").stat().st_mtime,
                result["revision"],result["verdict"],(path/"candidate.rs").read_text(),json.dumps(result)))


def sync(project):
    root=project.root
    catalog=root/"c-matches.sqlite"
    with closing(connect(root)) as db,db:
        db.execute("PRAGMA journal_mode=WAL")
        stamp=str(catalog.stat().st_mtime_ns) if catalog.exists() else "map"
        current=db.execute("SELECT value FROM metadata WHERE key='inventory'").fetchone()
        if not current or current[0]!=stamp:
            if catalog.exists():
                with closing(sqlite3.connect(catalog.as_uri()+"?mode=ro",uri=True)) as source:
                    symbols=source.execute("SELECT name,address,size FROM symbols").fetchall()
            else:
                data=json.loads((Path(__file__).parent/"web/functions.json").read_text())
                symbols=[(data["names"].get(str(a),f"func_{a:08X}"),a,b-a)
                         for a,b in zip(data["addresses"],data["addresses"][1:]+[0xcc55b8])]
            decoder=Cs(CS_ARCH_X86,CS_MODE_64)
            decoder.skipdata=True
            def rows():
                for name,address,size in symbols:
                    body=project.data[0x4000+address:0x4000+address+size]
                    ops=list(decoder.disasm_lite(body,address))
                    calls=[int(arg,16) for _,_,op,arg in ops if op=="call" and arg.startswith("0x")]
                    shape=" ".join(op for _,_,op,_ in ops)
                    family=str(calls[0]) if calls else hashlib.sha256(shape.encode()).hexdigest()[:16]
                    asm="\n".join(f"{pc:08x} {op} {arg}".rstrip() for pc,_,op,arg in ops)
                    yield name,address,size,body,asm,family,json.dumps(calls)
            db.execute("DELETE FROM symbols")
            db.executemany("INSERT INTO symbols VALUES(?,?,?,?,?,?,?)",rows())
            db.execute("INSERT OR REPLACE INTO metadata VALUES('inventory',?)",(stamp,))
        from . import patterns
        patterns.mine(db)
        present={r[0] for r in db.execute("SELECT run FROM builds")}
        for path in (root/"runs").glob("*/run-*/result.json"):
            if path.parent.name not in present and (path.parent/"candidate.rs").is_file():
                record(db,path.parent,"historical")
        queue=root/"tooler/queue.sqlite"
        if queue.exists():
            db.execute("CREATE TABLE IF NOT EXISTS reports(ticket TEXT PRIMARY KEY,name TEXT,source TEXT,error TEXT)")
            with closing(sqlite3.connect(queue.as_uri()+"?mode=ro",uri=True)) as tickets:
                for ticket,payload,error in tickets.execute("SELECT id,payload,error FROM ticket"):
                    case=json.loads(payload)
                    fn=case["manifest"]["function"]
                    if db.execute("INSERT OR IGNORE INTO reports VALUES(?,?,?,?)",
                                  (ticket,fn,case["source"],error)).rowcount:
                        db.execute("INSERT INTO notes(name,agent,created,note) VALUES(?,?,?,?)",
                                   (fn,"Tooler queue",time.time(),error or "Fixture request failed"))
        return dict(db.execute("SELECT 'symbols',count(*) FROM symbols UNION ALL SELECT 'builds',count(*) FROM builds"))


def add_note(root,name,agent,text):
    if not text.strip():
        raise ValueError("Supply a note")
    with closing(connect(root)) as db,db:
        db.execute("INSERT INTO notes(name,agent,created,note) VALUES(?,?,?,?)",
                   (name,agent,time.time(),text))
    return {"saved":name}


def entry(root,name,run=None):
    with closing(connect(root)) as db:
        symbol=db.execute("SELECT name,address,size,assembly FROM symbols WHERE name=?",(name,)).fetchone()
        if not symbol:
            raise ValueError("Unknown function")
        notes=[dict(r) for r in db.execute("SELECT agent,created,note FROM notes WHERE name=? ORDER BY created DESC",(name,))]
        builds=[dict(r) for r in db.execute("SELECT run,agent,finished,verdict,revision FROM builds WHERE name=? ORDER BY finished DESC",(name,))]
        selected=run or (builds[0]["run"] if builds else None)
        attempt=db.execute("SELECT source,result FROM builds WHERE name=? AND run=?",(name,selected)).fetchone()
        return dict(symbol,notes=notes,builds=builds,source=attempt["source"] if attempt else "",
                    result=json.loads(attempt["result"]) if attempt else None)


def eligible(root):
    """Find closed direct-call trees with boundaries the scalar emulator can load."""
    with closing(connect(root)) as db:
        db.execute("ATTACH DATABASE ? AS board",(str(root/"assignments.sqlite"),))
        rows = db.execute("""SELECT s.name,s.family,i.kind,i.size,s.calls,s.address
            FROM symbols s JOIN board.inventory_check i USING(name)
            WHERE i.kind IN ('leaf','body','caller')""").fetchall()
        shapes=dict(db.execute("SELECT name,signature FROM shapes")) if db.execute("SELECT 1 FROM sqlite_master WHERE name='shapes'").fetchone() else {}
        from . import boundaries
        graph={}
        if boundaries.available(db):
            graph={addr:json.loads(targets) for addr,targets in db.execute(
                "SELECT address,targets FROM board.helper_ranges WHERE kind IN ('return','guard','jump')")}
        by_addr={r["address"]:r for r in rows}
        paths={}
        for row in rows:
            if row["kind"]=="leaf":
                paths[row["name"]]=shapes.get(row["name"],row["family"])
            if row["kind"]!="caller":
                continue
            pending=[row["address"]]
            seen=set()
            while pending and len(seen)<=32:
                address=pending.pop()
                if (graph and address not in graph) or (not graph and address not in by_addr):
                    break
                if address not in seen:
                    seen.add(address)
                    if address in graph:
                        pending.extend(graph[address])
                    else:
                        pending.extend(json.loads(by_addr[address]["calls"]))
            else:
                if 2<=len(seen)<=32:
                    paths[row["name"]]=row["family"]
        return paths


def helper_scope(root,name):
    """Follow confirmed direct calls and tail edges without promoting interior labels."""
    from . import boundaries
    with closing(connect(root)) as db:
        db.execute("ATTACH DATABASE ? AS board",(str(root/"assignments.sqlite"),))
        indexed=boundaries.available(db)
        pending=[name]
        seen={name}
        helpers=[]
        while pending:
            fn=pending.pop(0)
            addrs=[]
            if indexed:
                hrow=db.execute("SELECT targets FROM board.helper_ranges WHERE name=?",(fn,)).fetchone()
                if hrow and hrow[0]:
                    addrs.extend(json.loads(hrow[0]))
            srow=db.execute("SELECT calls FROM symbols WHERE name=?",(fn,)).fetchone()
            if srow and srow[0]:
                addrs.extend(json.loads(srow[0]))
            if not addrs:
                continue
            for address in dict.fromkeys(addrs):
                child=db.execute("SELECT name FROM symbols WHERE address=?",(address,)).fetchone()
                if not child and indexed:
                    child=db.execute("SELECT name FROM board.helper_ranges WHERE address=?",(address,)).fetchone()
                if child and child[0] not in seen:
                    seen.add(child[0])
                    pending.append(child[0])
                    helpers.append(child[0])
                    if len(helpers)>=64:
                        return helpers
        return helpers


def helper_info(project,name):
    """Return the actual discovered range even when the map splits a routine."""
    from . import boundaries
    with closing(connect(project.root)) as db:
        db.execute("ATTACH DATABASE ? AS board",(str(project.root/"assignments.sqlite"),))
        frame=db.execute("SELECT * FROM board.helper_ranges WHERE name=?",(name,)).fetchone() if boundaries.available(db) else None
        if frame:
            size=frame["size"]
            addr=frame["address"]
            if frame["kind"]=="import":
                evidence=dict(kind="import",relocation_slot=hex(frame["evidence"]))
            else:
                evidence=dict(kind=frame["kind"],fde_file_offset=hex(frame["evidence"]),frame_bytes=frame["frame_size"])
            code=project.data[0x4000+addr:0x4000+addr+min(size,boundaries.LIMIT)]
            asm="\n".join(f"{pc:08x} {op} {arg}".rstrip() for pc,_,op,arg in
                          Cs(CS_ARCH_X86,CS_MODE_64).disasm_lite(code,addr))
            return dict(name=name,size=size,boundary=evidence,assembly=asm)
    data=entry(project.root,name)
    return {k:data[k] for k in ("name","size","assembly")}


def _rust_type(t):
    if t.startswith("__"):
        return "core::arch::x86_64::"+t
    return {"ptr":"*mut u8","void":"()"}.get(t,t)


def rust_skeleton(name,args,ret,extern_decls=()):
    lines=[]
    if extern_decls:
        lines.append('extern "C" {')
        for decl in extern_decls:
            lines.append("    "+decl)
        lines.append("}")
    params=", ".join(f"a{idx}: {ty}" for idx,ty in enumerate(args))
    ret_part="" if ret=="()" else f" -> {ret}"
    lines.append("#[no_mangle]")
    lines.append(f'pub unsafe extern "C" fn {name}({params}){ret_part} {{')
    lines.append("    todo!()")
    lines.append("}")
    return "\n".join(lines)


def _known_callee_sig(root, cname):
    """Look up the real Rust FFI signature of a callee if its fixture is registered."""
    if root is None:
        return None
    fx = Path(root) / "fixtures" / f"{cname}.json"
    if not fx.is_file():
        return None
    try:
        sp = json.loads(fx.read_text())
    except (OSError, ValueError):
        return None
    if sp.get("kind") == "generated":
        try:
            from .generated_runner import rust_signature
            return rust_signature(sp)
        except Exception:
            return None
    rinfo = sp.get("routines", {}).get(cname) if isinstance(sp.get("routines"), dict) else None
    if isinstance(rinfo, dict) and "args" in rinfo and "returns" in rinfo:
        return [_rust_type(t) for t in rinfo["args"]], _rust_type(rinfo["returns"])
    return None


def _spec_extern_decls(name,spec,root=None):
    """Build exact extern "C" declarations for callees, mocks, intrinsics and globals."""
    extern_decls=[]
    cov=spec.get("coverage",{}) if isinstance(spec.get("coverage"),dict) else {}
    c=spec.get("contract",{}) if isinstance(spec.get("contract"),dict) else {}
    got_addrs={int(k) for k in c.get("got_slots",{})}
    visible_bindings={k:v for k,v in spec.get("bindings",{}).items() if v not in got_addrs}
    mock_names=set()
    for mk in cov.get("mock_slots",[]):
        mname=mk["name"]
        mock_names.add(mname)
        known=_known_callee_sig(root, mname)
        if known is not None:
            kargs,kret=known
            has_simd=any("__m128" in t or "__m256" in t for t in (*kargs, kret))
            sig_args=", ".join(f"a{idx}: {ty}" for idx,ty in enumerate(kargs))
            ret_s="" if kret=="()" else f" -> {kret}"
            if has_simd:
                extern_decls.append(f'fn {mname}(); // mocked; real ABI: ({sig_args}){ret_s} (use transmute or asm!)')
            else:
                extern_decls.append(f'fn {mname}({sig_args}){ret_s}; // mocked (real ABI)')
        else:
            margs=", ".join(f"a{idx}: u{w}" for idx,w in enumerate(mk.get("widths",[])))
            extern_decls.append(f'fn {mname}({margs}) -> u64; // mocked')
    for rname,rinfo in sorted(spec.get("routines",{}).items()):
        if rname==name or rname in mock_names or not isinstance(rinfo,dict) or "args" not in rinfo:
            continue
        rargs=", ".join(f"a{idx}: {_rust_type(t)}" for idx,t in enumerate(rinfo["args"]))
        rret=_rust_type(rinfo["returns"])
        extern_decls.append(f'fn {rname}({rargs})'+(f' -> {rret};' if rret!='()' else ';'))
    for iname,iinfo in sorted(c.get("intrinsics",{}).items()):
        kind=iinfo.get("kind","")
        sig={"memset":"(dst: *mut u8, val: i32, n: usize) -> *mut u8",
             "memcpy":"(dst: *mut u8, src: *const u8, n: usize) -> *mut u8",
             "memmove":"(dst: *mut u8, src: *const u8, n: usize) -> *mut u8",
             "memcmp":"(a: *const u8, b: *const u8, n: usize) -> i32",
             "bcmp":"(a: *const u8, b: *const u8, n: usize) -> i32",
             "memchr":"(s: *const u8, c: i32, n: usize) -> *const u8",
             "strlen":"(s: *const u8) -> usize",
             "strnlen":"(s: *const u8, maxlen: usize) -> usize",
             "strcmp":"(a: *const u8, b: *const u8) -> i32",
             "strncmp":"(a: *const u8, b: *const u8, n: usize) -> i32",
             "strcasecmp":"(a: *const u8, b: *const u8) -> i32",
             "strncasecmp":"(a: *const u8, b: *const u8, n: usize) -> i32",
             "strcpy":"(dst: *mut u8, src: *const u8) -> *mut u8",
             "strncpy":"(dst: *mut u8, src: *const u8, n: usize) -> *mut u8",
             "strchr":"(s: *const u8, c: i32) -> *const u8",
             "strrchr":"(s: *const u8, c: i32) -> *const u8",
             "expf":"(x: f32) -> f32","sinf":"(x: f32) -> f32","cosf":"(x: f32) -> f32","tanf":"(x: f32) -> f32",
             "sqrtf":"(x: f32) -> f32","logf":"(x: f32) -> f32","floorf":"(x: f32) -> f32","ceilf":"(x: f32) -> f32",
             "roundf":"(x: f32) -> f32","fabsf":"(x: f32) -> f32","acosf":"(x: f32) -> f32","asinf":"(x: f32) -> f32",
             "atanf":"(x: f32) -> f32","powf":"(x: f32, y: f32) -> f32","atan2f":"(y: f32, x: f32) -> f32","fmodf":"(x: f32, y: f32) -> f32",
             "exp":"(x: f64) -> f64","sin":"(x: f64) -> f64","cos":"(x: f64) -> f64","tan":"(x: f64) -> f64",
             "sqrt":"(x: f64) -> f64","log":"(x: f64) -> f64","floor":"(x: f64) -> f64","ceil":"(x: f64) -> f64",
             "round":"(x: f64) -> f64","fabs":"(x: f64) -> f64","pow":"(x: f64, y: f64) -> f64","atan2":"(y: f64, x: f64) -> f64","fmod":"(x: f64, y: f64) -> f64"}.get(kind,"(a0: u64) -> u64")
        extern_decls.append(f'fn {iname}{sig};')
    for bname,baddr in sorted(visible_bindings.items()):
        if bname.startswith("D_") or bname=="DECOMP_THREAD_BASE":
            if bname=="DECOMP_THREAD_BASE":
                extern_decls.append("static DECOMP_THREAD_BASE: u8;")
            else:
                extern_decls.append(f"static mut {bname}: u8; // @ {hex(baddr)}")
    return extern_decls,visible_bindings,got_addrs


def packet(project,name,*,compact=False):
    from .cli import CASES
    try:
        data=entry(project.root,name)
    except ValueError:
        brief=project.brief(name)
        prof=project.profile(name)
        asm_str="\n".join(brief.get("assembly") or [])
        data=dict(
            name=name,
            address=int(prof["address"]),
            size=int(prof["size"]),
            assembly=asm_str,
            notes=[],
            builds=[],
            source="",
            result=None,
        )
    registered=name in CASES or (project.root/"fixtures"/(name+".json")).is_file()
    spec={}
    with closing(connect(project.root)) as db:
        db.execute("ATTACH DATABASE ? AS board",(str(project.root/"assignments.sqlite"),))
        exists=db.execute("SELECT 1 FROM board.sqlite_master WHERE name='inventory_check'").fetchone()
        row=db.execute("SELECT size,kind FROM board.inventory_check WHERE name=?",(name,)).fetchone() if exists else None
        size=row["size"] if row else data["size"]
        info=dict(function=name,size=size,abi="infer from assembly and donors",
                  fixture=row["kind"] if row else "inspect",notes=[n["note"][:400] for n in data["notes"][:3]])
        if registered:
            profile=project.profile(name)
            size=profile["size"]
            info.update(size=size,abi=profile["abi"],revision=project.revision(name),coverage=profile["expected"])
            if name not in CASES:
                spec=project.custom(name)
                if spec.get("lea"):
                    info["lea_symbols"]=spec["lea"]
                    if 'func_00640FD0' in spec.get('abi',''):
                        from .family_selection import descriptor_operands
                        try:info['layout_evidence']=descriptor_operands(project.data,name,spec)
                        except (ValueError,KeyError):pass
                info["fixture"]=spec.get("kind","leaf")
                extern_decls,visible_bindings,got_addrs=_spec_extern_decls(name,spec,project.root)
                if spec.get("kind")=="generated":
                    from .generated_runner import rust_signature
                    args,ret=rust_signature(spec)
                    info["required_signature"]=dict(args=args,returns=ret)
                    info["skeleton"]=rust_skeleton(name,args,ret,extern_decls)
                    if spec.get("generation") in (6,7,8,9,10,11,12,13,14,15,16):
                        cov=spec.get("coverage",{})
                        c=spec.get("contract",{})
                        if compact:
                            obs=[[f[0],hex(f[1]),f[2]] for f in cov.get("discovered_fields",[])]
                            if obs:
                                info["observed_fields"]=obs
                            if cov.get("indirect_slots"):
                                info["indirect_slots"]=cov["indirect_slots"]
                            if got_addrs:
                                info["stack_guard_note"]="Retail stack canary / GOT guard checks are transparent in replay; do not read stack_chk_guard in Rust."
                            if c.get("tls"):
                                info["tls_contract"]="DECOMP_THREAD_BASE is an extern C static u8 symbol bound to FS base. Read/write thread-local storage via FS:[0] or DECOMP_THREAD_BASE."
                        else:
                            if spec.get("synthesis"):
                                info["synthesized_layout"]=spec["contract"]
                            discovered=dict(
                                observed_fields=[dict(arg_index=f[0],offset=hex(f[1]),bytes=f[2]) for f in cov.get("discovered_fields",[])],
                                indirect_slots=cov.get("indirect_slots",[]),
                                mocked_callees=cov.get("mock_slots",[]),
                                intrinsics=c.get("intrinsics",{}),
                                global_bindings=visible_bindings,
                                extern_decls=extern_decls,
                            )
                            if got_addrs:
                                discovered["stack_guard_note"]="Retail stack canary / GOT guard checks are transparent in replay; do not read stack_chk_guard in Rust."
                            if c.get("tls"):
                                discovered["tls_contract"]="DECOMP_THREAD_BASE is an extern C static u8 symbol bound to FS base. Read/write thread-local storage via FS:[0] or DECOMP_THREAD_BASE."
                            info["discovered_contract"]=discovered
                    elif not compact and spec.get("synthesis"):
                        info["synthesized_layout"]=spec["contract"]
                    if spec.get("tls_tail"):
                        info["tls_contract"]=spec["tls_contract"]
                    if spec.get("virtual"):
                        info["virtual_dispatch"]=dict(receiver_offset=spec["virtual"]["receiver"],
                             slot_bytes=spec["virtual"]["slot"],instruction="Call through the receiver vptr slot. Synthetic targets vary by case.")
                    if not compact or spec.get("links"):
                        info["object_links"]=spec["links"]
                    if not compact:
                        info["replay_evidence"]=spec["coverage"]
                    if spec.get("chain"):
                        info["linked_search"]=spec["chain"]
                elif spec.get("routines") and isinstance(spec["routines"].get(name),dict) and "args" in spec["routines"][name]:
                    rinfo=spec["routines"][name]
                    args=[_rust_type(t) for t in rinfo["args"]]
                    ret=_rust_type(rinfo["returns"])
                    info["skeleton"]=rust_skeleton(name,args,ret,extern_decls)
                if not (compact and spec.get("kind")=="generated" and spec.get("generation") in (6,7,8,9,10,11,12,13,14,15,16)):
                    contract={k:v for k,v in spec.items() if k in ("helpers","routines","argument","returns","buffer_bytes","bindings")}
                    if contract or not compact:
                        info["contract"]=contract
        info["assembly"]=[line for line in data["assembly"].splitlines() if int(line[:8],16)<data["address"]+size]
        if registered and size!=data["size"]:
            info["assembly"]=project.brief(name)["assembly"]
        from . import concurrency_audit, accuracy_audit
        cc = concurrency_audit.concurrency_contract(info["assembly"])
        if cc:
            info["concurrency_contract"] = cc
        fic = accuracy_audit.float_int_contract(info["assembly"])
        if fic:
            info["float_int_contract"] = fic
        from . import patterns
        hints=patterns.evidence(db,project,name)
        if hints:
            info["field_evidence"]=hints
        info["helper_symbols"]=helper_scope(project.root,name)
        v_sigs = accuracy_audit.verified_callee_signatures(project, info["helper_symbols"])
        if v_sigs:
            info["verified_callee_sigs"] = v_sigs
        from . import readability_polish, elf_image
        sym_names = readability_polish.load_symbol_names(project.root)
        if sym_names:
            c_names = {
                h: {
                    "name": sym_names[h]["readable_name"],
                    "summary": sym_names[h]["summary"],
                    "link_attr": f'#[link_name = "{h}"]',
                }
                for h in info["helper_symbols"]
                if h in sym_names
            }
            if c_names:
                info["callee_names"] = c_names
            if data.get("source"):
                g_names = {}
                for gm in re.finditer(r"\b(D_[0-9A-Fa-f]{6,16})\b", data["source"]):
                    gsym = gm.group(1)
                    if gsym in sym_names and gsym not in g_names:
                        g_names[gsym] = {
                            "name": sym_names[gsym]["readable_name"],
                            "summary": sym_names[gsym]["summary"],
                            "link_attr": f'#[link_name = "{gsym}"]',
                        }
                if g_names:
                    info["global_names"] = g_names
        # Surface up to 8 referenced .rodata ASCII string literals as semantic naming clues
        try:
            elf = elf_image.ElfImage.cached(project.data)
            ro_strs = []
            seen_addrs = set()
            for ln in info["assembly"]:
                m_rip = re.search(r"rip\s*\+\s*0x([0-9a-fA-F]+)", ln)
                if m_rip and len(ln) >= 8:
                    # Approximate RIP-relative target (pc + ~7 + disp) or scan D_XXXXXXXX in previous source
                    continue
            if data.get("source"):
                for gm in re.finditer(r"\bD_([0-9A-Fa-f]{6,16})\b", data["source"]):
                    ga = int(gm.group(1), 16)
                    if ga in seen_addrs:
                        continue
                    seen_addrs.add(ga)
                    prev = readability_polish._preview_rodata_global(elf, ga)
                    if prev:
                        ro_strs.append(f"D_{ga:08X}={prev}")
                        if len(ro_strs) >= 8:
                            break
            if ro_strs:
                info["rodata_strings"] = ro_strs
        except Exception:
            pass
        # Compact registered packets omit eager callee disassembly when callees are
        # declared/mocked as extern "C" symbols (solvers can still call rust_lookup on demand).
        omit_helpers=compact and registered and spec.get("kind")!="internal_calls"
        info["helpers"]=[]
        if not omit_helpers:
            for helper_name in info["helper_symbols"][:6] if exists else []:
                helper=helper_info(project,helper_name)
                helper["assembly"]=helper["assembly"][:1200]
                info["helpers"].append(helper)
    if not registered:
        from . import routing
        info["route"]=routing.route(project,name,size)
        hints={}
        if info["route"].get("helpers"):
            try:
                hints=routing.abi_hint(project,name)["routines"]
                info["forwarded_args"]=hints[name]["args"]
            except ValueError as exc:
                info["abi_limit"]=str(exc)
        for helper in info["helpers"]:
            if helper["name"] in hints:
                helper["abi_hint"]=hints[helper["name"]]
                continue
            try:
                abi=routing.analyze(project.data,helper["name"],helper["size"],discovered="boundary" in helper)
                helper["abi_hint"]={k:abi[k] for k in ("args","returns","register_reads")}
            except ValueError:
                pass
        info["fixture_guidance"]=("Single buffer with optional u32. Infer accessed extent and return width."
            if info["fixture"]=="leaf" else "Direct helper tree. Declare every reachable helper, ABI and bounded case. Check coverage with retail smoke replay.")
        if info["route"]["engine"]=="routed":
            info["fixture_guidance"]="Use rust_verify_inferred with the Rust source and explicit extern C declarations first. Register a custom fixture only if inference declines."
    donors={k:v["source"][:1400] for k,v in list(project.c_donors(name).items())[:5]}
    if donors or not compact:
        info["donors"]=donors
    if data["result"]:
        passing=next((r for r in data["builds"] if r["verdict"] in ("replay_passed","binary_verified")),None)
        if passing and passing["run"]!=data["result"]["run"]:
            prior=entry(project.root,name,passing["run"])
            info["prior_pass"]=dict(run=passing["run"],source=prior["source"][:8000])
        same_rev=(not compact) or (data["result"].get("revision")==info.get("revision"))
        if same_rev:
            src_cap = 8000 if data["result"].get("verdict") in ("replay_passed", "binary_verified") else (2500 if compact else 4000)
            info["previous"]=dict(run=data["result"]["run"],revision=data["result"].get("revision"),
                                  verdict=data["result"]["verdict"],
                                  detail=data["result"]["detail"][-(400 if compact else 500):],
                                  source=data["source"][:src_cap])
    if compact:
        info.pop("coverage",None)
        if "skeleton" in info:
            info.pop("abi",None)
            info.pop("required_signature",None)
        elif info.get("contract",{}).get("routines"):
            info.pop("abi",None)
        if not info.get("helpers"):
            info.pop("helpers",None)
        if not info.get("helper_symbols"):
            info.pop("helper_symbols",None)
        if "previous" in info:
            prev_detail=info["previous"].get("detail","")
            info["notes"]=[n for n in info.get("notes",[]) if n not in prev_detail][:2]
        elif data["result"] and data["result"].get("revision")!=info.get("revision"):
            # Drop stale auto-logged failure notes from obsolete fixture revisions.
            info["notes"]=[n for n in info.get("notes",[]) if not n.startswith(("verify:","verify_inferred:","create_"))][:2]
        if not info.get("notes"):
            info.pop("notes",None)
    return info
