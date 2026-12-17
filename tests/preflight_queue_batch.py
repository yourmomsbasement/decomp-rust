"""Exercise grouped preflight, independent review and release rechecks on a copy."""
from contextlib import closing
from pathlib import Path
import shutil
import sys
import tempfile
import time
from decomp_rust import bulk, dispatch, preflight_queue, tooler_session
from decomp_rust.cli import Project
from decomp_rust.team import WorkBoard
from routing_batch import snapshot


def check(p):
    names=["func_0041C3B0","func_000276F0","func_00612750"]
    held="func_005CF760"
    key=p.custom(names[0])["profile_release"]
    source=tooler_session.base_source(p.tooler,key)
    for n in names+[held]:
        (p.root/"fixtures"/(n+".json")).unlink(missing_ok=True)
        shutil.rmtree(p.root/"runs"/n,ignore_errors=True)
    with closing(p.tooler.db()) as db,db:
        db.execute("DELETE FROM ticket")
        db.execute("DELETE FROM reviews")
        db.execute("DROP TABLE IF EXISTS preflight_members")
    board=WorkBoard(p.root)
    with closing(board.connect()) as db,db:
        db.execute("DELETE FROM jobs")
        db.execute("DELETE FROM preflight")
        db.execute("INSERT OR IGNORE INTO deferred VALUES(?)",(held,))
        stamp=dispatch.version(p,db)
        for n in names+[held]:
            db.execute("INSERT INTO preflight VALUES(?,?,?,?,?)",(n,stamp,time.time(),None,"Example failure in "+n))
            if n==names[0]:
                preflight_queue.sync(p,db,stamp)
        for _ in range(2):
            preflight_queue.sync(p,db,stamp)
    with closing(p.tooler.db()) as db:
        tickets=bulk.grouped(db)
        assert len(tickets)==1 and tickets[0]["affected"]==3,tickets
        ticket=tickets[0]["id"]
        assert held not in dict(preflight_queue.members(db,ticket))
    case=p.tooler.dispatch_claim(ticket)
    assert tooler_session.assignment(p,case)["target"]["related_blockers"]["count"]==2
    negative='#[no_mangle] pub unsafe extern "C" fn func_0041C3B0(_:u32)->*mut u8 { core::ptr::null_mut() }'
    staged=p.tooler.test_native_profile(ticket,case["agent"],source,negative)
    assert set(staged["bulk"])==set(names[1:])
    review=p.tooler.review_action(ticket)
    try:
        p.tooler.ship_tooler(ticket,"reviewer",staged["digest"])
    except ValueError as exc:
        assert "approval" in str(exc)
    else:
        raise AssertionError("Shipped without review")
    p.tooler.review_decision(ticket,review["revision"],"approve","Pinned fixture and negative control checked")
    result=p.tooler.ship_tooler(ticket,"reviewer",staged["digest"])
    assert p.tooler.ship_tooler(ticket,"reviewer",staged["digest"])==result
    assert result["bulk_resolved"]==[names[1]],result
    assert set(result["preflight_retest"])==set(names)
    assert p.status()[names[1]]["status"]=="open" and names[2] in p.tooler.pending_functions()
    assert not (p.root/"fixtures"/(held+".json")).exists()
    print("One group, separate review, successful peer reopened, unsupported peer requeued, deferred peer protected")


if __name__=="__main__":
    with tempfile.TemporaryDirectory() as tmp:
        check(snapshot(Project(Path(sys.argv[1])),Path(tmp)))
