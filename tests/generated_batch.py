"""Compare real Second Son paths, virtual targets and XMM values on a disposable project."""
from pathlib import Path
import json
import sys
import tempfile
from contextlib import closing
from decomp_rust import dispatch, generated, generated_runner, library
from decomp_rust.cli import Project
from decomp_rust.team import WorkBoard
from routing_batch import snapshot

CASES={
    "000276F0":("x:u32","u32","if x>13 {0} else {(0x21c1>>x)&1}","x>13","x>12"),
    "00035E00":("x:u32","u32","if x==u32::MAX {0} else {1u32.wrapping_shl(x)}","u32::MAX","0"),
    "001AADD0":("p:*mut u8,x:u32,y:u32","()",
        "if p.add(48).cast::<u64>().read_unaligned()==0 && p.add(56).cast::<u64>().read_unaligned()==0 {p.add(16).cast::<u32>().write_unaligned(x);p.add(20).cast::<u32>().write_unaligned(y);}","add(20)","add(24)"),
    "0084DE00":("p:*mut u8","u8","let q=p.add(0x520).cast::<*mut u8>().read_unaligned(); if q.is_null(){0}else{(*q.add(0x53)>>2)&1}","0x53","0x54"),
    "00826850":("mut p:*mut u8","u64","loop{let x=p.add(64).cast::<u64>().read_unaligned();if x!=0{return x} p=p.add(56).cast::<*mut u8>().read_unaligned();if p.is_null(){return 0}}","return x","return x as u32 as u64"),
    "00982B40":("p:*mut u8","u8","let q=p.add(16).cast::<*mut u8>().read_unaligned(); if q.is_null(){return 0} let table=q.cast::<*const u8>().read_unaligned(); let f=table.add(32).cast::<unsafe extern \"C\" fn(*mut u8)->u8>().read_unaligned();f(q)","f(q)","f(p)"),
    "00794F10":("p:*mut u8","u8","let q=p.add(32).cast::<*mut u8>().read_unaligned(); if q.is_null(){return 1} let table=q.cast::<*const u8>().read_unaligned(); let f=table.add(56).cast::<unsafe extern \"C\" fn(*mut u8)->u8>().read_unaligned();f(q)","return 1","return 0"),
    "0046B730":("p:*mut u8","u8","let q=p.add(72).cast::<*mut u8>().read_unaligned(); if q.is_null(){return 1} let table=q.cast::<*const u8>().read_unaligned(); let f=table.add(64).cast::<unsafe extern \"C\" fn(*mut u8)->u8>().read_unaligned();f(q)","f(q)","f(p)"),
    "00656350":("p:*mut u8","u32","let q=p.add(32).cast::<*mut u8>().read_unaligned(); if q.is_null(){return 0} let table=q.cast::<*const u8>().read_unaligned(); let f=table.add(40).cast::<unsafe extern \"C\" fn(*mut u8)->u32>().read_unaligned();f(q)","f(q)","f(q)^1"),
    "00583E60":("x:f32,y:f32,z:f32","f32","(z*y)/((z-y)*x+y)","z-y","z+y"),
    "000E2210":("x:__m128,y:__m128","__m128","_mm_mul_ps(_mm_add_ps(y,x),_mm_set1_ps(0.5))","0.5","0.25"),
    "000E21A0":("x:__m128,y:__m128,z:__m128","__m128","_mm_add_ps(_mm_mul_ps(_mm_shuffle_ps::<0>(z,z),_mm_sub_ps(y,x)),x)","::<0>","::<85>"),
}


def check(p):
    with closing(WorkBoard(p.root).connect()) as db:
        sizes=dict(db.execute("SELECT name,size FROM inventory_check"))
    for suffix,(args,ret,body,before,after) in CASES.items():
        fn="func_"+suffix
        (p.root/"fixtures"/(fn+".json")).unlink(missing_ok=True)
        brief=dispatch.prepare(p,fn,sizes[fn])
        spec=p.custom(fn)
        assert spec["kind"]=="generated",spec["kind"]
        with closing(library.connect(p.root)) as db:
            row=db.execute("SELECT manifest FROM generated_fixtures WHERE name=? AND revision=?",(fn,brief["revision"])).fetchone()
            assert json.loads(row[0])==spec
        source=f'use core::arch::x86_64::*; #[no_mangle] pub unsafe extern "C" fn {fn}({args})->{ret} {{ {body} }}'
        good=p.verify(fn,brief["revision"],source)
        assert good["verdict"]=="replay_passed",good
        c=good["validation"]
        assert c["mutation_rejected"] and c["visited"]==c["instructions"] and c["edges"]==c["branches"]
        assert before in body
        bad=p.verify(fn,brief["revision"],source.replace(before,after))
        assert bad["verdict"]=="replay_failed" and "Generated mismatch" in bad["detail"],bad
        if spec["virtual"]:
            assert len(c["targets"])>=2
            assert "virtual_dispatch" in library.packet(p,fn)
            spec["virtual"]["choices"][0]["target"]+=1
            try:
                generated_runner.execute(p.data,spec)
            except ValueError as exc:
                assert "differs" in str(exc)
            else:
                raise AssertionError("Tampered vtable accepted")
        print(fn,c,flush=True)


if __name__=="__main__":
    with tempfile.TemporaryDirectory() as tmp:
        check(snapshot(Project(Path(sys.argv[1])),Path(tmp)))
