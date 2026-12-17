"""Infer bounded integer leaf contracts. Decline ambiguous ABIs and memory."""
import re
from . import authored

FIELD = r"(byte|word|dword) ptr \[rdi(?: \+ (0x[0-9a-f]+|[0-9]+))?\]"
VALUE = r"(0x[0-9a-f]+|[0-9]+)"
WIDTH = {"byte":1,"word":2,"dword":4}


def shape(assembly):
    lines = [line.partition(" ")[2] for line in assembly.splitlines()]
    return re.sub(r"\b(?:0x[0-9a-f]+|[0-9]+)\b", "#", "\n".join(lines))


def infer(image, name, size):
    _, ops = authored.decode(image,name,size)
    lines = [(i.mnemonic+" "+i.op_str).strip() for i in ops]
    if lines[-1]!="ret" or len(lines)<2:
        return None
    code = "\n".join(lines[:-1])
    fields = list(re.finditer(FIELD,code))
    extent = max((int(m[2] or "0",0)+WIDTH[m[1]] for m in fields),default=1)
    if extent>65536:
        return None
    def pointer(m):
        return f"(object.add({int(m[2] or '0',0)}) as *mut u{8*WIDTH[m[1]]})"
    argument="none"
    returns="void"
    body=[]
    getter=re.fullmatch(r"mov(?:zx)? (?:eax|al), "+FIELD,code)
    constant=re.fullmatch(r"mov (eax|al), "+VALUE,code)
    compare=re.fullmatch("cmp "+FIELD+", "+VALUE+r"\n(sete|setne|setb) al",code)
    counter=re.fullmatch(r"mov eax, "+FIELD+r"\ntest eax, eax\nje (0x[0-9a-f]+)\ndec eax\nmov "+FIELD+", eax",code)
    if getter:
        returns="u8" if code.startswith("mov al,") else "u32"
        body.append(f"{pointer(getter)}.read_unaligned() as {returns}")
    elif constant:
        returns="u8" if constant[1]=="al" else "u32"
        body.append(str(int(constant[2],0)))
    elif compare:
        returns="u8"
        op={"sete":"==","setne":"!=","setb":"<"}[compare[4]]
        body.append(f"({pointer(compare)}.read_unaligned() {op} {int(compare[3],0)}) as u8")
    elif counter and counter[1]=="dword" and counter.groups()[:2] == counter.groups()[3:5] and int(counter[3],0)==ops[-1].address:
        returns="u32"
        body.extend([f"let field = {pointer(counter)};","let value = field.read_unaligned();",
                     "if value != 0 { field.write_unaligned(value - 1); }","value.saturating_sub(1)"])
    else:
        for line in lines[:-1]:
            store=re.fullmatch("mov "+FIELD+r", (esi|si|sil|0x[0-9a-f]+|[0-9]+)",line)
            if not store:
                return None
            width=WIDTH[store[1]]*8
            value=store[3]
            if value in ("esi","si","sil"):
                argument="u32"
                value=f"value as u{width}"
            body.append(f"{pointer(store)}.write_unaligned({value});")
    manifest=dict(function=name,size=size,buffer_bytes=extent,argument=argument,
                  returns=returns,inputs=[1,127,128,255,256,65535,2147483648] if argument=="u32" else [])
    authored.validate(image,**manifest)
    args="object: *mut u8"+(", value: u32" if argument=="u32" else "")
    suffix="" if returns=="void" else " -> "+returns
    source=f'#[no_mangle]\npub unsafe extern "C" fn {name}({args}){suffix} {{\n    '
    return manifest,source+"\n    ".join(body)+"\n}\n"


def mine(db):
    """Index normalized instruction families and observed accesses, never inferred class names."""
    import hashlib
    stamp=db.execute("SELECT value FROM metadata WHERE key='inventory'").fetchone()
    if not stamp:
        return
    version="3:"+stamp[0]
    if db.execute("SELECT 1 FROM metadata WHERE key='patterns' AND value=?",(version,)).fetchone():
        return
    db.executescript("""
        CREATE TABLE IF NOT EXISTS shapes(name TEXT PRIMARY KEY,signature TEXT);
        CREATE INDEX IF NOT EXISTS family_members ON shapes(signature);
        CREATE TABLE IF NOT EXISTS fields(name TEXT,offset INTEGER,width INTEGER,access TEXT,PRIMARY KEY(name,offset,width,access));
        CREATE INDEX IF NOT EXISTS field_access ON fields(offset,width);
    """)
    db.execute("DELETE FROM shapes")
    db.execute("DELETE FROM fields")
    field=re.compile(r"^\w+ (mov\w*|cmp|test|add|sub|inc|dec) (.*?)"+FIELD,re.M)
    for name,asm in db.execute("SELECT name,assembly FROM symbols"):
        signature=hashlib.sha256(shape(asm).encode()).hexdigest()[:24]
        db.execute("INSERT INTO shapes VALUES(?,?)",(name,signature))
        observations=set()
        for op,prefix,width,offset in field.findall(asm):
            access="read" if prefix or op in ("cmp","test") else "write" if op=="mov" else "read/write"
            observations.add((name,int(offset or "0",0),8*WIDTH[width],access))
        db.executemany("INSERT OR IGNORE INTO fields VALUES(?,?,?,?)",observations)
    db.execute("INSERT OR REPLACE INTO metadata VALUES('patterns',?)",(version,))


def evidence(db,project,name):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE name='shapes'").fetchone():
        return {}
    row=db.execute("SELECT signature FROM shapes WHERE name=?",(name,)).fetchone()
    if not row:
        return {}
    fields=[dict(r) for r in db.execute("""SELECT f.offset,f.width,f.access,
        (SELECT count(*) FROM fields g JOIN shapes s USING(name)
         WHERE s.signature=? AND g.offset=f.offset AND g.width=f.width AND g.name!=f.name) AS peers
        FROM fields f WHERE f.name=? ORDER BY f.offset LIMIT 10""",(row[0],name))]
    donors=[]
    for other,source,revision in db.execute("""SELECT b.name,b.source,b.revision FROM shapes s JOIN builds b USING(name)
            WHERE signature=? AND s.name!=? AND b.verdict='replay_passed' ORDER BY b.finished DESC LIMIT 6""",(row[0],name)):
        try:
            if project.revision(other)==revision:
                donors.append(dict(name=other,language="Rust",source=source[:900]))
                break
        except (ValueError,OSError):
            continue
    if (project.root/"c-matches.sqlite").exists():
        db.execute("ATTACH DATABASE ? AS donors",(str(project.root/"c-matches.sqlite"),))
        for other,source in db.execute("""SELECT m.name,m.source FROM shapes s JOIN donors.matches m USING(name)
            WHERE signature=? AND s.name!=? ORDER BY s.name LIMIT 1""",(row[0],name)):
            donors.append(dict(name=other,language="C",source=source[:900]))
    if not fields and not donors:
        return {}
    return dict(rdi_accesses=fields,similar_bodies=donors,
                warning="RDI-relative observations only. Peers share instruction shape. Check field offsets, types, constants and call targets independently.")
