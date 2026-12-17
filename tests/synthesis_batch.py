"""Exercise cold synthesis, cache, controls and isolation against a disposable project."""
from contextlib import closing
from pathlib import Path
import tempfile,sys,json,sqlite3
from decomp_rust.cli import Project
from decomp_rust.team import WorkBoard
from decomp_rust import synthesis,acceleration,dispatch,synth_runner
from routing_batch import snapshot

with tempfile.TemporaryDirectory() as tmp:
    project=snapshot(Project(Path(sys.argv[1])),Path(tmp))
    board=WorkBoard(project.root)
    selected=['func_00645A60','func_0002B080','func_00080B90']
    for n in selected:
        (project.root/'fixtures'/(n+'.json')).unlink(missing_ok=True)
    with closing(board.connect()) as db,db:
        stamp=dispatch.version(project,db)
        db.execute('DROP TABLE IF EXISTS synthesis')
        db.execute("DELETE FROM jobs")
        for n in selected:
            db.execute('INSERT OR REPLACE INTO preflight VALUES(?,?,0,NULL,?)',(n,stamp,'Regression case'))
        db.execute("INSERT OR IGNORE INTO deferred VALUES('func_00773D90')")
        with closing(project.tooler.db()) as q,q:
            q.execute("DELETE FROM ticket")
        report=synthesis.sweep(project,db)
        print('Cold',report['scanned'],len(report['registered']),report['declined'],flush=True)
        assert set(selected)<=set(report['registered']) and 'func_00773D90' not in report['registered']
        again=synthesis.sweep(project,db)
        print('Warm',again,flush=True)
        assert not again['registered'] and again['cached']
    n=selected[0]
    src=synth_runner.translate(project.custom(n))
    assert project.verify(n,project.revision(n),src)['verdict']=='replay_passed'
    for bad in [src.replace('    func_00640FD0(', '    if false {func_00640FD0(',1).replace('    );','    );}',1),
                src.replace('write_unaligned(', 'write_unaligned(5 + ',1)]:
        assert project.verify(n,project.revision(n),bad)['verdict']=='replay_failed'
    n=selected[1]
    src='''#[no_mangle] pub unsafe extern "C" fn func_0002B080(p:*mut u8)->u32 {
    let count=p.add(24).cast::<u32>().read_unaligned();
    if count==0 { return u32::MAX }
    let items=p.add(16).cast::<*const u32>().read_unaligned();
    items.add((count-1) as usize).read_unaligned() }'''
    for text,ok in [(src,True),(src.replace('(count-1)','(count)'),False)]:
        result=project.verify(n,project.revision(n),text)
        assert result['verdict']==('replay_passed' if ok else 'replay_failed'),result['detail']
    n=selected[2]
    src='''#[no_mangle] pub unsafe extern "C" fn func_00080B90(p:*mut u8,key:u32)->u64 {
    let count=p.add(224).cast::<i32>().read_unaligned();
    let a=p.add(216).cast::<*mut u8>().read_unaligned();
    for i in 0..count {let r=a.add(i as usize*72);if r.cast::<u32>().read_unaligned()==key {return r as u64}}
    0 }'''
    for text,ok in [(src,True),(src.replace('*72','*64'),False)]:
        result=project.verify(n,project.revision(n),text)
        assert result['verdict']==('replay_passed' if ok else 'replay_failed'),result['detail']
    print("Multiple calls, state, indexed memory and loop stride controls passed")
