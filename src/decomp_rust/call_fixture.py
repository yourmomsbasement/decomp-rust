"""Validate straight-line retail callers and replay them through declared, bounded fill helpers."""
import ctypes as C
import hashlib
import json
import mmap
import os
import random
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

SYMBOL = re.compile(r"func_([0-9A-F]{8})\Z")
ABI = C.CFUNCTYPE(None, C.c_void_p)
HOOK = C.CFUNCTYPE(C.c_void_p, C.c_void_p, C.c_uint32, C.c_size_t)
TRIALS = 32


def inspect_body(image, function, size, *, emulated=False):
    match = SYMBOL.fullmatch(function)
    if not match or type(size) is not int or not 1 <= size <= (4096 if emulated else 512):
        raise ValueError("Expected func_XXXXXXXX and a supported body size")
    addr = int(match[1], 16)
    if addr+size > 0xcc55b8:
        raise ValueError("Outside retail text")
    code = image[0x4000+addr:0x4000+addr+size]
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    ops = list(decoder.disasm(code,addr))
    # Stack-protected retail routines can end in a call to the failure thunk.
    guard_tail = (emulated and len(ops)>=2 and ops[-2].mnemonic=="ret"
                  and ops[-1].mnemonic=="call" and ops[-1].op_str=="0x984360")
    if sum(i.size for i in ops)!=size or not ops or (ops[-1].mnemonic!="ret" and not guard_tail):
        raise ValueError("Expected a complete body ending in ret")
    return addr,code,ops


def confirm_fill_import(image, symbol):
    """Resolve this pinned ELF's PLT entry through its jump relocation, dynsym, and string table."""
    addr = int(symbol[5:], 16)
    offset = 0x4000 + addr
    if addr >= 0xcc55b8 or image[offset:offset+2] != b"\xff\x25":
        raise ValueError(f"{symbol} is not a supported import thunk")
    slot = addr + 6 + struct.unpack_from("<i", image, offset+2)[0]
    dynlib = 0xe0f560
    reloc = image[dynlib+0x4d08:dynlib+0x4d08+0x2b20]
    for destination, info, _ in struct.iter_unpack("<QQq", reloc):
        if destination == slot and info & 0xffffffff == 7:
            index = info >> 32
            string = struct.unpack_from("<I", image, dynlib + 0x2128 + index*24)[0]
            # Second Son's imported memset NID, preceding library and module IDs.
            if image.startswith(b"8zTFvBIAIN8#", dynlib + 0x18 + string):
                return
    raise ValueError(f"{symbol} does not resolve to the retail memset import")


def validate(image, function, size, buffer_bytes, helpers):
    """Prove buffer bounds, defined call arguments, and a balanced frame before native replay."""
    if type(buffer_bytes) is not int or not 1<=buffer_bytes<=65536:
        raise ValueError("Invalid object size")
    if not isinstance(helpers,dict) or not helpers or any(not SYMBOL.fullmatch(k) or v!="fill" for k,v in helpers.items()):
        raise ValueError("Declare direct helper symbols with the fill ABI")
    for symbol in helpers:
        confirm_fill_import(image, symbol)
    addr,code,ops = inspect_body(image,function,size)
    # Only execute the recognized frame; all body instructions are separately validated.
    frame=[i.mnemonic+" "+i.op_str for i in ops]
    if any(any(i.prefix) for i in ops):
        raise ValueError("Unsupported instruction prefix")
    if frame[:4]!=["push rbp","mov rbp, rsp","push rbx","push rax"] or frame[-4:]!=["add rsp, 8","pop rbx","pop rbp","ret "]:
        raise ValueError("Unsupported stack frame")
    regs={"rdi":("ptr",0)}
    aliases={"esi":"rsi","edx":"rdx"}
    sites=[]
    def mem(i,op,width):
        m=op.mem
        ref=regs.get(i.reg_name(m.base))
        if not ref or ref[0]!="ptr" or m.index or m.segment or i.addr_size!=8:
            raise ValueError("Expected fixed object-relative memory")
        off=ref[1]+m.disp
        if not 0<=off<=buffer_bytes-width:
            raise ValueError("Object bounds exceeded")
        return off
    for i in ops[4:-4]:
        args=i.operands
        if i.mnemonic=="call" and i.bytes[0]==0xe8 and i.size==5:
            name=f"func_{args[0].imm:08X}"
            dst,val,n=(regs.get(k) for k in ("rdi","rsi","rdx"))
            if (name not in helpers or not dst or dst[0]!="ptr" or not val or val[0]!="int"
                    or not n or n[0]!="int" or not 0<=dst[1]<=buffer_bytes-n[1]):
                raise ValueError("Undeclared call or invalid fill arguments")
            sites.append((i.address-addr,name))
            regs={k:v for k,v in regs.items() if k=="rbx"}
            regs["rax"]=dst
            continue
        if i.mnemonic not in ("mov","lea","add","xor") or len(args)!=2 or any(i.prefix):
            raise ValueError(f"Unsupported instruction at {i.address:#x}")
        a,b=args
        if a.type==X86_OP_MEM and i.mnemonic=="mov":
            mem(i,a,a.size)
            if b.type==X86_OP_IMM or (b.type==X86_OP_REG and i.reg_name(b.reg) in regs):
                continue
            raise ValueError("Store source undefined")
        if a.type!=X86_OP_REG:
            raise ValueError("Unsupported destination")
        dest=i.reg_name(a.reg)
        key=aliases.get(dest,dest)
        if dest not in ("rax","rcx","rbx","rdi","esi","edx"):
            raise ValueError("Unsupported register")
        if i.mnemonic=="lea" and b.type==X86_OP_MEM and a.size==8:
            regs[key]=("ptr",mem(i,b,0))
        elif i.mnemonic=="mov" and b.type==X86_OP_REG and i.reg_name(b.reg) in regs and a.size==8:
            regs[key]=regs[i.reg_name(b.reg)]
        elif i.mnemonic=="mov" and b.type==X86_OP_IMM and a.size==4:
            regs[key]=("int",b.imm & 0xffffffff)
        elif i.mnemonic=="xor" and b.type==X86_OP_REG and a.reg==b.reg:
            regs[key]=("int",0)
        elif i.mnemonic=="add" and b.type==X86_OP_IMM and regs.get(key,("",))[0]=="ptr" and a.size==8:
            regs[key]=("ptr",regs[key][1]+b.imm)
        else:
            raise ValueError(f"Unsupported data flow at {i.address:#x}")
    if {name for _,name in sites}!=set(helpers):
        raise ValueError("Declared helper set differs from observed call targets")
    return dict(kind="direct_calls",function=function,size=size,buffer_bytes=buffer_bytes,helpers=helpers,
                sites=sites,body_sha256=hashlib.sha256(code).hexdigest())


def execute(image,spec,library=None):
    verified=validate(image,*(spec[k] for k in ("function","size","buffer_bytes","helpers")))
    if json.dumps(verified,sort_keys=True)!=json.dumps(spec,sort_keys=True):
        raise ValueError("Fixture and binary disagree")
    name=spec["function"]
    length=spec["buffer_bytes"]
    addr,code,_=inspect_body(image,name,spec["size"])
    symbols=sorted(spec["helpers"])
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        # Export each declared symbol for the Rust candidate and retain its identity in the trace.
        src=['#include <stdint.h>','#include <stddef.h>',
             'typedef void *(*hook)(void *, uint32_t, size_t);',
             f'static hook hooks[{len(symbols)}];',
             'void install(unsigned i, hook h){hooks[i]=h;}']
        for idx,s in enumerate(symbols):
            src.append(f'void *{s}(void *p,uint32_t v,size_t n){{return hooks[{idx}](p,v,n);}}')
        cfile=root/"hooks.c"
        cfile.write_text("\n".join(src))
        so=root/"hooks.so"
        subprocess.run(["cc","-shared","-fPIC",cfile,"-o",so],check=True)
        bridge=C.CDLL(str(so),mode=C.RTLD_GLOBAL)
        bridge.install.argtypes=[C.c_uint,HOOK]
        page=mmap.mmap(-1,mmap.PAGESIZE,prot=mmap.PROT_READ|mmap.PROT_WRITE)
        base=C.addressof(C.c_char.from_buffer(page))
        page[:len(code)]=code
        for off,s in spec["sites"]:
            stub=512+16*symbols.index(s)
            page[off+1:off+5]=struct.pack("<i",stub-off-5)
            page[stub:stub+14]=bytes.fromhex("ff2500000000")+struct.pack("<Q",C.cast(getattr(bridge,s),C.c_void_p).value)
        if C.CDLL(None).mprotect(C.c_void_p(base),C.c_size_t(mmap.PAGESIZE),mmap.PROT_READ|mmap.PROT_EXEC):
            raise OSError("mprotect")
        original=ABI(base)
        candidate=ABI((name,C.CDLL(os.path.abspath(library)))) if library else original
        callbacks=[]
        def observer(symbol):
            @HOOK
            def fill(p,v,n):
                offset=(p or 0)-origin
                if len(events)>=len(spec["sites"]) or offset<0 or offset+n>length:
                    faults.append("extra or out-of-bounds helper call")
                    return p
                events.append((symbol,offset,v,n,bytes(buf)))
                C.memset(p,v,n)
                return p
            return fill
        for idx,s in enumerate(symbols):
            callbacks.append(observer(s))
            bridge.install(idx,callbacks[-1])
        rng=random.Random(713)
        buf=(C.c_ubyte*(length+64))()
        origin=C.addressof(buf)+32
        for trial in range(TRIALS):
            initial=b'Z'*32+(rng.randbytes(length) if trial else bytes([255])*length)+b'Y'*32
            runs=[]
            for entry in (original,candidate):
                # Reuse the same address so embedded self-pointers compare exactly.
                C.memmove(buf,initial,len(buf))
                steps=[]
                for _ in range(2):
                    events,faults=[],[]
                    entry(origin)
                    if faults: raise ValueError(faults[0])
                    steps.append((events,bytes(buf)))
                runs.append(steps)
            for (expected,end),(actual,got) in zip(*runs):
                if [e[:4] for e in actual]!=[e[:4] for e in expected]:
                    raise ValueError(f"Call order or arguments differ in trial {trial}")
                if actual!=expected:
                    raise ValueError(f"Object state at helper entry differs in trial {trial}")
                if got!=end:
                    raise ValueError(f"Final object state differs in trial {trial}")
        print(f"{TRIALS*2} updates, {TRIALS*2*len(spec['sites'])} ordered calls and final states equal")


if __name__=="__main__":
    execute(Path(sys.argv[2]).read_bytes(),json.loads(Path(sys.argv[1]).read_text()),*sys.argv[3:])
