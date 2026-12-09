"""Native replay of closed trees of single-receiver retail initializers."""
import ctypes as C
import hashlib
import json
import mmap
import os
from pathlib import Path
import random
import struct
import subprocess
import sys
import tempfile

from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

if __package__:
    from .call_fixture import ABI, SYMBOL, TRIALS, inspect_body
else:
    from call_fixture import ABI, SYMBOL, TRIALS, inspect_body


def inspect_node(image, name, size):
    addr, code, ops = inspect_body(image, name, size)
    lines = [i.mnemonic + " " + i.op_str for i in ops]
    framed = lines[:4] == ["push rbp", "mov rbp, rsp", "push rbx", "push rax"]
    if framed and lines[-4:] != ["add rsp, 8", "pop rbx", "pop rbp", "ret "]:
        raise ValueError("Unbalanced internal frame")
    if lines[-1] != "ret " or any(any(p and p != 0x66 for p in i.prefix) for i in ops):
        raise ValueError("Unsupported return or instruction prefix")
    pointers = {"rdi": 0}
    defined = set()
    extent = 0
    calls = []
    for i in (ops[4:-4] if framed else ops[:-1]):
        args = i.operands
        if framed and i.mnemonic == "call" and i.bytes[0] == 0xe8 and "rdi" in pointers:
            calls.append([i.address-addr, f"func_{args[0].imm:08X}", pointers.pop("rdi")])
            defined.clear()
        elif framed and i.mnemonic == "mov" and i.op_str == "rbx, rdi" and "rdi" in pointers:
            pointers["rbx"] = pointers["rdi"]
        elif i.mnemonic == "vxorps" and i.op_str in ("xmm0, xmm0, xmm0", "ymm0, ymm0, ymm0"):
            defined.add(i.reg_name(args[0].reg))
        elif i.mnemonic == "mov" and i.op_str.startswith("eax, ") and args[1].type == X86_OP_IMM:
            defined.add("rax")
        elif len(args) == 2 and (i.mnemonic in ("mov", "vmovups") and args[0].type == X86_OP_MEM
                                or i.mnemonic == "lea" and i.reg_name(args[0].reg) == "rdi"):
            mem = args[1] if i.mnemonic == "lea" else args[0]
            base = i.reg_name(mem.mem.base)
            if base not in pointers or mem.mem.index or mem.mem.segment or i.addr_size != 8:
                raise ValueError("Expected a fixed receiver offset")
            offset = pointers[base] + mem.mem.disp
            if offset < 0:
                raise ValueError("Negative receiver offset")
            if i.mnemonic == "lea":
                pointers["rdi"] = offset
            else:
                src = args[1]
                if src.type != X86_OP_IMM and not (src.type == X86_OP_REG and i.reg_name(src.reg) in defined):
                    raise ValueError("Undefined store source")
                extent = max(extent, offset + mem.size)
        else:
            raise ValueError(f"Unsupported internal instruction at {i.address:#x}")
    return dict(size=size, digest=hashlib.sha256(code).hexdigest(), calls=calls, extent=extent)


def validate(image, function, size, buffer_bytes, helpers):
    if type(buffer_bytes) != int or not 1 <= buffer_bytes <= 65536 or not helpers or function in helpers:
        raise ValueError("Expected a bounded receiver and distinct internal helpers")
    if len(helpers) > 32 or any(not SYMBOL.fullmatch(n) for n in helpers):
        raise ValueError("Invalid internal helper set")
    nodes = {n: inspect_node(image,n,s) for n,s in {function:size, **helpers}.items()}
    visited = set()
    def visit(name, path):
        if name in path or name not in nodes:
            raise ValueError("Recursive or undeclared internal target")
        visited.add(name)
        node = nodes[name]
        count = 0
        for _, child, offset in node["calls"]:
            count += 1 + visit(child, path | {name})
            node["extent"] = max(node["extent"], offset + nodes[child]["extent"])
            if count > 64:
                raise ValueError("Call tree exceeds the replay limit")
        return count
    count = visit(function, set())
    if visited != set(nodes) or nodes[function]["extent"] > buffer_bytes:
        raise ValueError("Unused target or object bounds exceeded")
    return dict(kind="internal_calls", function=function, size=size, buffer_bytes=buffer_bytes,
                helpers=helpers, nodes=nodes, count=count)


def execute(image, spec, library=None):
    if validate(image, *(spec[k] for k in ("function","size","buffer_bytes","helpers"))) != spec:
        raise ValueError("Fixture and retail image disagree")
    name = spec["function"]
    helpers = sorted(spec["helpers"])
    nodes = spec["nodes"]
    length = spec["buffer_bytes"]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        source = ["typedef void (*hook)(void *);", f"static hook table[{len(helpers)}];",
                  "void install(unsigned i,hook h){table[i]=h;}"]
        for idx, symbol in enumerate(helpers):
            source.append(f"void {symbol}(void *p){{table[{idx}](p);}}")
        (root/"bridge.c").write_text("\n".join(source))
        subprocess.run(["cc","-shared","-fPIC",root/"bridge.c","-o",root/"bridge.so"],check=True)
        bridge = C.CDLL(str(root/"bridge.so"), mode=C.RTLD_GLOBAL)
        bridge.install.argtypes = [C.c_uint, ABI]
        pages, entries, callbacks = [], {}, []
        for symbol,node in nodes.items():
            _, code, _ = inspect_body(image,symbol,node["size"])
            page = mmap.mmap(-1,mmap.PAGESIZE,prot=mmap.PROT_READ|mmap.PROT_WRITE)
            pages.append(page)
            page[:len(code)] = code
            base = C.addressof(C.c_char.from_buffer(page))
            for off,child,_ in node["calls"]:
                stub = 512 + helpers.index(child)*16
                page[off+1:off+5] = struct.pack("<i",stub-off-5)
                target = C.cast(getattr(bridge,child),C.c_void_p).value
                page[stub:stub+14] = bytes.fromhex("ff2500000000")+struct.pack("<Q",target)
            if C.CDLL(None).mprotect(C.c_void_p(base),C.c_size_t(len(page)),mmap.PROT_READ|mmap.PROT_EXEC):
                raise OSError("mprotect")
            entries[symbol] = ABI(base)
        buf = (C.c_ubyte*(length+64))()
        origin = C.addressof(buf)+32
        def observer(symbol):
            @ABI
            def invoke(p):
                offset = (p or 0)-origin
                if not 0 <= offset <= length-nodes[symbol]["extent"] or len(events)>=spec["count"]:
                    faults.append("Unexpected or out-of-bounds call")
                    return
                events.append((symbol,offset,bytes(buf)))
                entries[symbol](p)
            return invoke
        for idx,symbol in enumerate(helpers):
            callbacks.append(observer(symbol))
            bridge.install(idx,callbacks[-1])
        original = entries[name]
        candidate = ABI((name,C.CDLL(os.path.abspath(library)))) if library else original
        rng = random.Random(713)
        for trial in range(TRIALS):
            initial = b'Z'*32 + (rng.randbytes(length) if trial else b'\xff'*length) + b'Y'*32
            runs = []
            for entry in (original,candidate):
                C.memmove(buf,initial,len(buf))
                steps = []
                for _ in range(2):
                    events,faults = [],[]
                    entry(origin)
                    if faults:
                        raise ValueError(faults[0])
                    steps.append((events,bytes(buf)))
                runs.append(steps)
            for (expected,end),(actual,got) in zip(*runs):
                if len(expected)!=spec["count"] or [e[:2] for e in expected]!=[e[:2] for e in actual]:
                    raise ValueError("Call order or arguments differ")
                if expected!=actual:
                    raise ValueError("Object state at helper entry differs")
                if end!=got:
                    raise ValueError("Final object state differs")
        print(f"{TRIALS*2} updates, {TRIALS*2*spec['count']} ordered calls and final states equal")


if __name__ == "__main__":
    execute(Path(sys.argv[2]).read_bytes(),json.loads(Path(sys.argv[1]).read_text()),*sys.argv[3:])
