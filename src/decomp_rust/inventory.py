"""Classify pinned catalog ranges before spending solver or Tooler time on them."""
from contextlib import closing
import sqlite3
import struct
from bisect import bisect_right
from capstone import Cs, CS_ARCH_X86, CS_MODE_64


def classify(decoder, data, address, size):
    ops = list(decoder.disasm_lite(data[0x4000+address:0x4000+address+size],address))
    if not ops or sum(op[1] for op in ops)!=size:
        return "audit", "incomplete decode", size
    while ops and ops[-1][2] in ("nop","int3"):
        ops.pop()
    if not ops:
        return "audit", "padding only", size
    if ops[0][2] in ("nop","int3") or ops[-1][2] not in ("ret","jmp","ud2","call"):
        return "audit", "unconfirmed entry or return boundary", size
    if not any(op[2] in ("ret","jmp") for op in ops):
        return "audit", "unconfirmed entry or return boundary", size
    extent=ops[-1][0]+ops[-1][1]-address
    if len(ops)==1 and ops[0][2]=="ret":
        return "skip","empty return",extent
    if any(op[2]=="call" for op in ops):
        calls=[op[3] for op in ops if op[2]=="call"]
        if all(target.startswith("0x") for target in calls):
            return "caller","direct-call replay",extent
    if ops[-1][2]=="jmp":
        return "caller","tail-jump replay",extent
    return "body","complete body",extent


def unwind_entries(image):
    # GNU_EH_FRAME in the pinned ELF uses data-relative signed 32-bit table entries.
    offset, base = 0xc6fb2c, 0xc6bb2c
    if image[offset:offset+4] != bytes.fromhex("011b033b"):
        raise ValueError("Unexpected retail unwind header")
    count, = struct.unpack_from("<I",image,offset+8)
    return sorted(base+entry for entry,_ in struct.iter_unpack("<ii",image[offset+12:offset+12+8*count]))


def refresh(board, project):
    from . import boundaries
    catalog=project.root/"c-matches.sqlite"
    if not catalog.exists():
        return
    with closing(board.connect()) as db,db:
        db.execute("CREATE TABLE IF NOT EXISTS inventory_check(name TEXT PRIMARY KEY,kind TEXT,reason TEXT,size INTEGER)")
        db.execute("CREATE TABLE IF NOT EXISTS inventory_version(stamp TEXT PRIMARY KEY)")
        stamp=str(catalog.stat().st_mtime_ns)+":5:"+boundaries.VERSION
        if boundaries.available(db,"main") and db.execute("SELECT 1 FROM inventory_version WHERE stamp=?",(stamp,)).fetchone():
            return
        entries=unwind_entries(project.data)
        decoder=Cs(CS_ARCH_X86,CS_MODE_64)
        with closing(sqlite3.connect(catalog.as_uri()+"?mode=ro",uri=True)) as symbols:
            from . import authored
            rows=[]
            for n,a,s in symbols.execute("SELECT name,address,size FROM symbols WHERE size BETWEEN 1 AND 16384"):
                kind,reason,extent=classify(decoder,project.data,a,s)
                if kind in ("caller","body"):
                    idx=bisect_right(entries,a)
                    if not idx or entries[idx-1]!=a or (idx<len(entries) and a+extent>entries[idx]):
                        kind,reason="audit","catalog range lacks a corroborating unwind entry"
                if kind=="body" and extent<=512 and n.startswith("func_"):
                    try:
                        authored.validate(project.data,n,extent,65536,"u32","u32",[])
                    except ValueError:
                        pass
                    else:
                        kind,reason="leaf","leaf validator accepted"
                rows.append((n,kind,reason,extent))
        boundaries.index(db,project.data)
        db.execute("DELETE FROM inventory_check")
        db.executemany("INSERT INTO inventory_check VALUES(?,?,?,?)",rows)
        db.execute("DELETE FROM inventory_version")
        db.execute("INSERT INTO inventory_version VALUES(?)",(stamp,))
