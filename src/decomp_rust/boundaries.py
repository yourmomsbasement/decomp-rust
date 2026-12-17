"""Read exact frame ranges and validated import stubs from the pinned Second Son ELF."""
from functools import lru_cache
import json
import re
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

HEADER=0xc6fb2c
BIAS=0x4000
TEXT_END=0x984350
GUARD=0x984360
LIMIT=4096
VERSION="fde-1"


def frames(image):
    if image[HEADER:HEADER+4]!=bytes.fromhex("011b033b"):
        raise ValueError("Unsupported unwind encoding")
    count,=struct.unpack_from("<I",image,HEADER+8)
    if not 0<count<=100000 or HEADER+12+8*count>len(image):
        raise ValueError("Invalid unwind count")
    result={}
    previous=0
    for relative,offset in struct.iter_unpack("<ii",image[HEADER+12:HEADER+12+8*count]):
        start=HEADER-BIAS+relative
        pos=HEADER+offset
        if not BIAS<=pos<=HEADER-16:
            raise ValueError("Invalid frame offset")
        length,back,pc,size=struct.unpack_from("<IIiI",image,pos)
        cie=pos+4-back
        # All CIEs in this image use zR, DW_EH_PE_pcrel|sdata4.
        if (not BIAS<=cie<=pos-24 or image[cie:cie+17]!=bytes.fromhex("1400000000000000017a5200017810011b")
                or length<12 or pos+4+length>HEADER or pos+8+pc-BIAS!=start
                or start<previous or not size or start+size>TEXT_END):
            raise ValueError(f"Invalid or overlapping frame at {start:#x}")
        result[start]=(size,pos)
        previous=start+size
    return result


def imports(image):
    base=0xe0f560
    slots={dest:info>>32 for dest,info,_ in struct.iter_unpack("<QQq",image[base+0x4d08:base+0x4d08+0x2b20])
           if info&0xffffffff==7}
    for addr in range(TEXT_END,0x990000,16):
        pos=addr+BIAS
        if image[pos:pos+2]!=b"\xff\x25":
            continue
        slot=addr+6+struct.unpack_from("<i",image,pos+2)[0]
        if slot in slots:
            yield addr,slot,slots[slot]


def decode(decoder,image,start,size):
    """Validate contiguous decode and all immediate intra-frame branch landings."""
    if size>LIMIT:
        return size,"oversize",[]
    ops=list(decoder.disasm_lite(image[BIAS+start:BIAS+start+size],start))
    if not ops or ops[-1][0]+ops[-1][1]!=start+size:
        return size,"incomplete",[]
    while ops and ops[-1][2] in ("nop","int3"):
        ops.pop()
    if not ops or ops[0][2] in ("nop","int3"):
        return size,"padding",[]
    pc,length,op,arg=ops[-1]
    extent=pc+length-start
    if op=="ret" and not arg:
        kind="return"
    elif op=="call" and arg==hex(GUARD) and any(m=="ret" for _,_,m,_ in ops):
        kind="guard"
    elif op=="jmp":
        kind="jump" if arg.startswith("0x") else "indirect"
    else:
        kind="unsupported"
    positions={p for p,_,_,_ in ops}
    targets=[]
    for pc,_,mnemonic,operand in ops:
        if not (mnemonic.startswith("j") or mnemonic=="call") or not operand.startswith("0x"):
            continue
        dest=int(operand,16)
        if start<=dest<start+size:
            if dest not in positions:
                return extent,"invalid_branch",[]
        elif mnemonic in ("jmp","call"):
            if not (dest==GUARD and kind=="guard" and pc==ops[-1][0]):
                targets.append(dest)
        else:
            return extent,"external_branch",[]
    return extent,kind,list(dict.fromkeys(targets))


def index(db,image):
    decoder=Cs(CS_ARCH_X86,CS_MODE_64)
    db.execute("""CREATE TABLE IF NOT EXISTS helper_ranges(
        name TEXT PRIMARY KEY,address INTEGER UNIQUE,size INTEGER,frame_size INTEGER,
        kind TEXT,evidence INTEGER,targets TEXT)""")
    db.execute("DELETE FROM helper_ranges")
    def rows():
        for addr,(size,pos) in frames(image).items():
            extent,kind,targets=decode(decoder,image,addr,size)
            yield f"func_{addr:08X}",addr,extent,size,kind,pos,json.dumps(targets)
        for addr,slot,_ in imports(image):
            yield f"func_{addr:08X}",addr,6,6,"import",slot,"[]"
    db.executemany("INSERT INTO helper_ranges VALUES(?,?,?,?,?,?,?)",rows())


def available(db,prefix="board"):
    return bool(db.execute(f"SELECT 1 FROM {prefix}.sqlite_master WHERE name='helper_ranges'").fetchone())


def lookup(db,name):
    row=db.execute("SELECT * FROM board.helper_ranges WHERE name=?",(name,)).fetchone()
    if not row:
        raise ValueError("Unconfirmed helper boundary "+name)
    if row["kind"]=="import":
        raise ValueError("External import requires a replay contract "+name)
    if row["kind"] not in ("return","guard","jump"):
        raise ValueError(f"Helper frame {row['kind']} {name}")
    return row


def summary(db):
    return dict(db.execute("SELECT kind,count(*) FROM helper_ranges GROUP BY kind"))


@lru_cache(maxsize=1)
def cached_frames(image):
    return frames(image)


def inspect(image,name,size,*,emulated=True):
    if not emulated or not re.fullmatch(r"func_[0-9A-F]{8}",name):
        raise ValueError("Expected a bounded emulated symbol")
    addr=int(name[5:],16)
    frame=cached_frames(image).get(addr)
    if not frame:
        raise ValueError("Missing unwind record "+name)
    decoder=Cs(CS_ARCH_X86,CS_MODE_64)
    extent,kind,_=decode(decoder,image,addr,frame[0])
    if extent!=size or kind not in ("return","guard","jump"):
        raise ValueError("Helper range disagrees with unwind evidence "+name)
    decoder.detail=True
    code=image[BIAS+addr:BIAS+addr+size]
    return addr,code,list(decoder.disasm(code,addr))
