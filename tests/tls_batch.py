"""Run the real fixture queue and reject wrong call arguments on an isolated snapshot."""
import sys,tempfile,threading,shutil
from pathlib import Path
from contextlib import closing
from routing_batch import snapshot
from decomp_rust.cli import Project
from decomp_rust.team import WorkBoard
from decomp_rust.fixture_queue import FixtureQueue
from decomp_rust import library
with tempfile.TemporaryDirectory() as tmp:
    p=snapshot(Project(Path(sys.argv[1])),Path(tmp))
    b=WorkBoard(p.root)
    with closing(b.connect()) as db,db:
        db.execute("DELETE FROM jobs")
        db.execute("DELETE FROM deferred")
        db.execute("INSERT INTO deferred SELECT name FROM inventory_check WHERE size!=52")
    with closing(library.connect(p.root)) as store,store:
        store.execute("DELETE FROM holds")
    for file in (p.root/"fixtures").glob("*.json"):
        if p.custom(file.stem).get("tls_tail"):
            file.unlink()
            shutil.rmtree(p.root/"runs"/file.stem,ignore_errors=True)
    with closing(b.connect()) as db:
        q=FixtureQueue(p,b,threading.Event(),4)
        q.tick(db)
        print(len(q.tls),q.stats,flush=True)
        assert q.stats["registered"]==4
        fn=next(iter(q.tls))
        assert library.packet(p,fn)["tls_contract"]
        src='''extern "C" {static DECOMP_THREAD_BASE:u8;static D_00D9E060:u8;}
#[no_mangle] pub unsafe extern "C" fn NAME(p:*mut u8){
 if p.is_null(){return}
 let read=|a:*const u8| a.cast::<*mut u8>().read_unaligned();
 let base=read(&DECOMP_THREAD_BASE);
 let offset=(&D_00D9E060 as *const u8).cast::<isize>().read_unaligned();
 let s=read(read(base.offset(offset)).add(88));
 let call:unsafe extern "C" fn(*mut u8,*mut u8,u32)=core::mem::transmute(read(read(s).add(24)));
 call(s,p,AMOUNT)
}'''.replace('NAME',fn).replace('AMOUNT',str(int.from_bytes(p.data[int(fn[5:],16)+16427:int(fn[5:],16)+16431],'little')))
        for text,valid in [(src,True),(src.replace('call(s,p,','call(p,s,'),False),(src.replace('call(s,p,','call(s,p,1+'),False)]:
            r=p.verify(fn,p.revision(fn),text)
            print(fn,r['verdict'],r['detail'][-130:],flush=True)
            assert r['verdict']==('replay_passed' if valid else 'replay_failed')
