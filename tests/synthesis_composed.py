"""Smoke and mutation tests on disposable retail fixtures."""
from tempfile import TemporaryDirectory
from pathlib import Path
import sys
from routing_batch import snapshot
from decomp_rust import synth_v3 as v
from decomp_rust.cli import Project

with TemporaryDirectory() as tmp:
    p=snapshot(Project(Path(sys.argv[1])),Path(tmp))
    for n,z in [('func_0009FFE0',17),('func_005E6750',27),('func_00657B90',42),('func_000E9A50',14)]:
        (p.root/'fixtures'/(n+'.json')).unlink(missing_ok=True)
        a=v.plan(p.data,n,z)
        p.register(n,a,v)
        print(n,a['synthesis'],p.custom(n)['coverage'],flush=True)
    symbol=next(iter(a['bindings']))
    src='extern "C" {static '+symbol+':u8;} #[no_mangle] pub unsafe extern "C" fn '+n+'()->u8 {core::ptr::addr_of!('+symbol+').add(140).read()}'
    for code,expected in [(src,'replay_passed'),(src.replace('140','141'),'replay_failed')]:
        r=p.verify(n,p.revision(n),code)
        assert r['verdict']==expected,r['detail']
