"""Strict Second Son x86-64 leaf identity. Fail closed on unresolved dependencies."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from . import boundaries, routing, recursive_abi


def extract(path,name,relocatable):
    with path.open("rb") as stream:
        elf=ELFFile(stream)
        if elf["e_machine"]!="EM_X86_64" or elf["e_type"]!=("ET_REL" if relocatable else "ET_DYN"):
            raise ValueError("wrong ELF")
        table=elf.get_section_by_name(".symtab" if relocatable else ".dynsym")
        matches=table.get_symbol_by_name(name) if table else None
        if not matches or len(matches)!=1:
            raise ValueError("missing export")
        sym=matches[0]
        idx=sym["st_shndx"]
        if (not isinstance(idx,int) or sym["st_info"]["type"]!="STT_FUNC" or
            sym["st_info"]["bind"]!="STB_GLOBAL" or sym["st_other"]["visibility"]!="STV_DEFAULT"):
            raise ValueError("invalid export")
        section=elf.get_section(idx)
        start=sym["st_value"]
        size=sym["st_size"]
        offset=start-section["sh_addr"]
        if section["sh_flags"]&7!=6 or not size or offset<0 or offset+size>section["sh_size"]:
            raise ValueError("invalid symbol range")
        for sec in elf.iter_sections():
            if not isinstance(sec,RelocationSection):continue
            if relocatable and sec["sh_info"]!=idx:continue
            if any(start-8<r["r_offset"]<start+size for r in sec.iter_relocations()):
                raise ValueError("relocation")
        stream.seek(section["sh_offset"]+offset)
        return stream.read(size)


def leaf(image,name,size):
    addr=int(name[5:],16)
    if boundaries.cached_frames(image).get(addr,(0,))[0]!=size:
        raise ValueError("unconfirmed frame")
    _,body,ops=boundaries.inspect(image,name,size)
    pcs={op.address for op in ops}
    if ops[-1].mnemonic!="ret":raise ValueError("external exit")
    for op in ops:
        m=op.mnemonic
        if m.startswith(("call","loop","sys","int","xbegin","ljmp","lcall","iret")):
            raise ValueError("call or special control flow")
        if m.startswith("j") and (op.operands[0].type!=2 or op.operands[0].imm not in pcs):
            raise ValueError("external or indirect jump")
        for a in op.operands:
            if a.type==3 and (a.mem.segment or not a.mem.base or op.reg_name(a.mem.base) in ("rip","eip")):
                raise ValueError("address dependency")
    return body,ops


def contract(image,name,size,source):
    body,ops=leaf(image,name,size)
    if re.search(r'\b(?:asm|global_asm|naked_asm|include|export_name|link_section|link_name)\b',source):
        raise ValueError("nonstandard source")
    if any(op.mnemonic.startswith(("j","cmov")) for op in ops):
        from .generated import plan
        abi=plan(image,name,size)["routines"][name]
    else:
        abi,_=recursive_abi.analyze_ops(name,ops,{})
        if abi["returns"]=="unknown" and any(a.type==3 and a.access&2 for op in ops for a in op.operands):
            abi["returns"]="void"
    inputs,ret=routing.signature(source,name)
    if inputs!=abi["args"] or ret!=abi["returns"] or any(t not in ("ptr","u8","u16","u32","u64","void") for t in [*inputs,ret]):
        raise ValueError("ABI not proven")
    match=re.search(r'\bfn\s+'+name+r'\s*\(([^()]*)\)\s*(?:->\s*([^;{]+))?\s*\{',source)
    if not match:raise ValueError("ABI not proven")
    types=[v.partition(":")[2].strip() for v in match[1].split(",") if v.strip()]
    if any(not re.fullmatch(r'(?:\*(?:mut|const)\s+)*(?:[iu](?:8|16|32|64|size)|\(\))',t) for t in types+[match[2].strip() if match[2] else "()"]):
        raise ValueError("nonstandard ABI")
    assertion='\nconst _: unsafe extern "C" fn('+','.join(types)+')->'+(match[2] or '()')+' = '+name+';'
    return body,ops,inputs,ret,assertion


def check(image,name,size,source,work,rustc,linked=None):
    """Compare all bytes and require a compiler-checked scalar C ABI."""
    evidence=dict(exact=False,eligible=False)
    try:
        addr=int(name[5:],16)
        retail=image[addr+boundaries.BIAS:addr+boundaries.BIAS+size]
        if linked and extract(linked,name,False)!=retail:
            raise ValueError("different bytes")
        obj=work/"check.o"
        args=[rustc,"--edition=2021","--crate-name","candidate","--crate-type=cdylib","-O","--emit=obj"]
        (work/"binary.rs").write_text(source)
        subprocess.run([*args,"binary.rs","-o",str(obj)],cwd=work,check=True,capture_output=True,timeout=60)
        code=extract(obj,name,True)
        if code!=retail:raise ValueError("different bytes")
        evidence["exact"]=True
        body,ops,inputs,ret,assertion=contract(image,name,size,source)
        if body!=code:raise ValueError("different frame")
        (work/"binary.rs").write_text(source+assertion)
        subprocess.run([*args,"binary.rs","-o",str(obj)],cwd=work,check=True,capture_output=True,timeout=60)
        if extract(obj,name,True)!=code:raise ValueError("ABI build changed")
        evidence.update(eligible=True,reason="binary verified",bytes=size,sha256=hashlib.sha256(code).hexdigest(),
                        args=inputs,returns=ret,instructions=len(ops))
    except subprocess.CalledProcessError as exc:
        evidence.update(reason="ABI compile failed" if evidence["exact"] else "compile failed",error=exc.stderr.decode(errors="replace")[:240])
    except (ValueError,KeyError,TypeError,OSError,subprocess.TimeoutExpired) as exc:
        evidence["reason"]=str(exc)[:180]
    return evidence


def benchmark(project,alternate=None):
    started=time.time()
    rustc=os.getenv("RUSTC","rustc")
    compiler=subprocess.check_output([rustc,"-vV"],text=True)
    compilers={compiler.splitlines()[0]:rustc}
    if alternate:
        compilers[subprocess.check_output([alternate,"-vV"],text=True).splitlines()[0]]=alternate
    status=project.status()
    names=sorted(n for n,v in status.items() if v["verified_runs"])
    def latest_replay(n):
        runs=set(status[n]["verified_runs"])
        return [r["run"] for r in project.history(n) if r["run"] in runs and r["verdict"]=="replay_passed"]
    selected={n:latest_replay(n) for n in names}
    names=[n for n in names if selected[n]]
    boundaries.cached_frames(project.data)
    def test(n):
        folder=project.root/"runs"/n
        run=max(selected[n],key=lambda r:(folder/r/"result.json").stat().st_mtime_ns)
        record=json.loads((folder/run/"result.json").read_text())
        source=(folder/run/"candidate.rs").read_bytes()
        if hashlib.sha256(source).hexdigest()!=record["source_sha256"]:raise ValueError("Changed source "+n)
        size=project.profile(n)["size"]
        with tempfile.TemporaryDirectory() as tmp:
            tool=compilers.get(record.get("compiler"),rustc)
            result=check(project.data,n,size,source.decode(),Path(tmp),tool)
            if result["eligible"]:
                linked=Path(tmp)/"candidate.so"
                subprocess.run([tool,"--edition=2021","--crate-name","candidate","--crate-type=cdylib","-O","binary.rs","-o",str(linked)],cwd=tmp,check=True,capture_output=True,timeout=60)
                if extract(linked,n,False)!=project.data[0x4000+int(n[5:],16):0x4000+int(n[5:],16)+size]:
                    result.update(eligible=False,reason="linked bytes differ")
            result["compiler"]=next(k for k,v in compilers.items() if v==tool)
        return dict(function=n,run=run,size=size,source_sha256=record["source_sha256"],
                    historical_replay_ms=record.get("replay_ms"),**result)
    with ThreadPoolExecutor(max_workers=4) as pool:
        rows=list(pool.map(test,names))
    return dict(compilers=dict(Counter(r["compiler"] for r in rows)),start=started,seconds=round(time.time()-started,2),compiler=compiler,functions=len(rows),
                exact=sum(r["exact"] for r in rows),eligible=sum(r["eligible"] for r in rows),
                reasons=dict(Counter(r["reason"] for r in rows)),results=rows)


def proof_version():
    from . import generated
    return hashlib.sha256(b"".join(Path(m.__file__).read_bytes() for m in
        (boundaries,recursive_abi,routing,generated))+Path(__file__).read_bytes()).hexdigest()


def try_match(project,name,source,revision=None,*,origin="solver"):
    """Publish only an exact match. A miss leaves no fixture, run or verdict."""
    from .cli import CASES,sha
    if not re.fullmatch(r"func_[0-9A-F]{8}",name) or not 0<len(source.encode())<=65536:
        return None
    frame=boundaries.cached_frames(project.data).get(int(name[5:],16))
    if not frame or frame[0]>512:return None
    registered=name in CASES or (project.root/"fixtures"/(name+".json")).is_file()
    if registered and project.profile(name)["size"]!=frame[0]:return None
    if revision is not None and project.revision(name)!=revision:
        raise ValueError("Fixture revision changed")
    try:
        body,ops,inputs,ret,assertion=contract(project.data,name,frame[0],source)
    except (ValueError,TypeError,KeyError,IndexError):
        return None
    import uuid
    from . import library
    from contextlib import closing
    start=time.monotonic()
    rustc=os.getenv("RUSTC","rustc")
    with tempfile.TemporaryDirectory() as tmp:
        work=Path(tmp)
        try:
            (work/"binary.rs").write_text(source+assertion)
            subprocess.run([rustc,"--edition=2021","--crate-name","candidate","--crate-type=cdylib",
                "-O","--emit=obj=check.o,link=candidate.so","binary.rs"],cwd=tmp,check=True,capture_output=True,timeout=60)
            if extract(work/"check.o",name,True)!=body or extract(work/"candidate.so",name,False)!=body:
                return None
            evidence=dict(exact=True,eligible=True,reason="binary verified",bytes=len(body),sha256=sha(body),
                          args=inputs,returns=ret,instructions=len(ops))
            compiler=subprocess.check_output([rustc,"-vV"],text=True,timeout=10).splitlines()[0]
        except (OSError,ValueError,subprocess.SubprocessError):
            return None
    version=proof_version()
    if not registered:
        directory=project.root/"binary"
        directory.mkdir(exist_ok=True)
        meta=dict(size=frame[0],address=int(name[5:],16),abi=json.dumps(dict(args=evidence["args"],returns=evidence["returns"])),
                  expected="Binary identity")
        with tempfile.NamedTemporaryFile(dir=directory,mode="w") as tmp:
            json.dump(meta,tmp)
            tmp.flush()
            try:os.link(tmp.name,directory/(name+".json"))
            except FileExistsError:pass
    record=dict(function=name,run="run-"+uuid.uuid4().hex,revision=project.revision(name),
                compiler=compiler,source_sha256=sha(source.encode()),binary=evidence,binary_version=version,
                origin=origin,instructions=evidence["instructions"],verdict="binary_verified",
                detail=f"Binary verified, {frame[0]} identical bytes, no external references",
                elapsed_ms=round((time.monotonic()-start)*1000),replay_ms=0)
    parent=project.root/"runs"/name
    parent.mkdir(parents=True,exist_ok=True)
    path=parent/record["run"]
    with tempfile.TemporaryDirectory(dir=parent) as tmp:
        work=Path(tmp)
        (work/"candidate.rs").write_text(source)
        (work/"result.json").write_text(json.dumps(record,indent=2))
        work.rename(path)
    if (project.root/"project.sqlite").exists():
        with closing(library.connect(project.root)) as db,db:
            library.record(db,path,os.getenv("DECOMP_SOLVER","local"))
    return record
