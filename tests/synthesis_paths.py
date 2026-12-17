"""Smoke and mutation tests on disposable retail fixtures."""
from tempfile import TemporaryDirectory
from pathlib import Path
import sys
from routing_batch import snapshot
from decomp_rust import synth_v4 as v
from decomp_rust.cli import Project

with TemporaryDirectory() as tmp:
    p=snapshot(Project(Path(sys.argv[1])),Path(tmp))
    for n,z in [('func_0001F360',45),('func_003F2690',107),('func_00662DE0',50)]:
        (p.root/'fixtures'/(n+'.json')).unlink(missing_ok=True)
        p.register(n,v.plan(p.data,n,z),v)
        print(n,p.custom(n)['coverage'],flush=True)
    src='''#[no_mangle] pub unsafe extern "C" fn func_00662DE0(p:*mut u8,x:u32)->u8 {
        let t=p.cast::<*mut u8>().read_unaligned();
        let f=t.add(16).cast::<unsafe extern "C" fn(*mut u8)->u64>().read_unaligned();
        let r=f(p);
        if r==0 {return 0}
        let g=t.add(24).cast::<unsafe extern "C" fn(*mut u8,u64,u32)>().read_unaligned();
        g(p,r,x);1
    }'''
    for code in [src,src.replace('g(p,r,x)','g(p,r,x^1)'),src.replace('g(p,r,x);','')]:
        result=p.verify(n,p.revision(n),code)
        assert result['verdict']==('replay_passed' if code==src else 'replay_failed'),result['detail']
