"""Check real indirect, nested and counted-loop cases without modifying the live queue."""
from pathlib import Path
from tempfile import TemporaryDirectory
import sys
from routing_batch import snapshot
from decomp_rust.cli import Project
from decomp_rust import synth_v2 as engine

with TemporaryDirectory() as tmp:
    p=snapshot(Project(Path(sys.argv[1])),Path(tmp))
    for name,size in [('func_003E5CF0',32),('func_002794D0',36),('func_0043A720',52),('func_00061F40',58),('func_004F5870',22),('func_00080B90',54)]:
        (p.root/'fixtures'/(name+'.json')).unlink(missing_ok=True)
        spec=engine.plan(p.data,name,size)
        p.register(name,spec,engine)
        print(name,spec['synthesis'],flush=True)
    name='func_003E5CF0'
    source='''#[no_mangle] pub unsafe extern "C" fn func_003E5CF0(p:*mut u8)->u64 {
        let table=p.cast::<*mut u8>().read_unaligned();
        let f=table.add(344).cast::<unsafe extern "C" fn(*mut u8)->*mut u8>().read_unaligned();
        let r=f(p);
        if r.is_null(){return 0}
        r.add(80).cast::<*mut u64>().read_unaligned().read_unaligned()
    }'''
    for src,verdict in [(source,'replay_passed'),(source.replace('f(p)','f(table)'),'replay_failed'),(source.replace('add(80)','add(72)'),'replay_failed')]:
        result=p.verify(name,p.revision(name),src)
        assert result['verdict']==verdict,result['detail']
