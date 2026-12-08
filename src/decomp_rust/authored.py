"""Declarative, single-buffer fixtures for bounded integer leaf functions."""
import ctypes as C
import hashlib
import json
import mmap
import random
import re
import sys
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

NAME = re.compile(r"func_([0-9A-F]{8})\Z")
OPS = set("mov movzx and or xor add sub inc dec cmp test sete setne setb cmovne je jne ret".split())


def decode(image, function, size):
    match = NAME.fullmatch(function)
    if not match or type(size) is not int or not 1 <= size <= 512:
        raise ValueError("Expected func_XXXXXXXX and a body size of 1–512 bytes")
    addr = int(match[1], 16)
    if addr + size > 0xcc55b8:
        raise ValueError("Outside the pinned ELF text segment")
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    cs.detail = True
    body = image[0x4000 + addr:0x4000 + addr + size]
    ins = list(cs.disasm(body, addr))
    if sum(i.size for i in ins) != size or not ins or ins[-1].mnemonic != "ret":
        raise ValueError("Provide the complete body through its final ret, excluding padding")
    return body, ins


def validate(image, function, size, buffer_bytes, argument, returns, inputs):
    body, ins = decode(image, function, size)
    if (type(buffer_bytes) is not int or not 1 <= buffer_bytes <= 65536 or
            argument not in ("none","u32") or returns not in ("void","u32","u8")):
        raise ValueError("Expected buffer_bytes 1–65536, argument none/u32, returns void/u8/u32")
    if not isinstance(inputs,list) or len(inputs)>32 or any(type(x) is not int or not 0<=x<2**32 for x in inputs):
        raise ValueError("Supply at most 32 unsigned 32-bit examples")
    boundaries = {i.address for i in ins}
    for i in ins:
        if i.mnemonic not in OPS or (i.mnemonic=="ret" and i.op_str):
            raise ValueError(f"Unsupported instruction: {i.mnemonic} {i.op_str}")
        if i.mnemonic in ("je","jne"):
            op=i.operands[0]
            if op.type!=X86_OP_IMM or op.imm not in boundaries or op.imm<=i.address:
                raise ValueError("Only forward branches within the body are supported")
        for op in i.operands:
            if op.type==X86_OP_MEM:
                m=op.mem
                if (i.reg_name(m.base)!="rdi" or m.index or m.segment or m.disp<0 or
                        m.disp+op.size>buffer_bytes or i.addr_size!=8):
                    raise ValueError("Memory access falls outside the declared fixed-offset buffer")
            elif op.type==X86_OP_REG and i.reg_name(op.reg) not in (
                    "eax","ax","al","ecx","cx","cl",*(("esi","si","sil") if argument=="u32" else ())):
                raise ValueError(f"Unsupported register {i.reg_name(op.reg)}")
    return dict(function=function,size=size,buffer_bytes=buffer_bytes,argument=argument,returns=returns,
                inputs=inputs,body_sha256=hashlib.sha256(body).hexdigest())


def execute(image, spec, library=None):
    fields=("function","size","buffer_bytes","argument","returns","inputs")
    if validate(image,*(spec[k] for k in fields))!=spec:
        raise ValueError("Fixture and binary disagree")
    body,_=decode(image,spec["function"],spec["size"])
    page=mmap.mmap(-1,mmap.PAGESIZE,prot=mmap.PROT_READ|mmap.PROT_WRITE)
    page.write(body)
    addr=C.addressof(C.c_char.from_buffer(page))
    if C.CDLL(None).mprotect(C.c_void_p(addr),C.c_size_t(mmap.PAGESIZE),mmap.PROT_READ|mmap.PROT_EXEC):
        raise OSError("Cannot enable original code page")
    args=[C.c_void_p]+([C.c_uint32] if spec["argument"]=="u32" else [])
    result_type={"void":None,"u8":C.c_uint8,"u32":C.c_uint32}[spec["returns"]]
    abi=C.CFUNCTYPE(result_type,*args)
    ref=abi(addr)
    test=abi((spec["function"],C.CDLL(library))) if library else ref
    rng=random.Random(0x433130)
    length=spec["buffer_bytes"]
    array=C.c_ubyte*(length+32)
    calls=0
    observable=False
    for value in [*range(256),None,None]:
        initial=(bytes([value])*length if value is not None else rng.randbytes(length))
        raw=b'Z'*16+initial+b'\xa5'*16
        a,b=array.from_buffer_copy(raw),array.from_buffer_copy(raw)
        values=([0,1,0xffffffff,*spec["inputs"],rng.getrandbits(32)] if len(args)==2 else [None,None])
        for v in values:
            tail=[] if v is None else [v]
            ra=ref(C.byref(a,16),*tail)
            rb=test(C.byref(b,16),*tail)
            calls+=1
            if ra!=rb or bytes(a)!=bytes(b):
                raise ValueError(f"Mismatch at call {calls}, fill={value}, scalar={v}, return {ra}/{rb}")
            observable |= bool(ra) or bytes(a)!=raw
    if not observable:
        raise ValueError("Zero-return/no-op control indistinguishable; choose a different fixture")
    return f"{calls} return and whole-buffer comparisons passed"


if __name__=="__main__":
    spec=json.loads(Path(sys.argv[1]).read_text())
    print(execute(Path(sys.argv[2]).read_bytes(),spec,*sys.argv[3:]))
