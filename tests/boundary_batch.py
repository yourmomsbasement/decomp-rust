"""Run automatic helper discovery and replay on a private project snapshot."""
from contextlib import closing
import json
from pathlib import Path
import shutil
import struct
import sys
import tempfile

from decomp_rust import boundaries, inventory, library, recovery, routing
from decomp_rust.cli import Project
from decomp_rust.team import WorkBoard
from routing_batch import snapshot

CASES={
    "func_001A8690":("bits) ^ 1","bits) ^ 0","Caller return differs"),
    "func_008864D0":("u64::MAX","0","Caller return differs"),
    "func_0001ADF0":("value, enabled);","value, enabled ^ 1);","Helper order, arguments or returns differ"),
}


def check(p):
    board=WorkBoard(p.root)
    jobs=board.assignments()
    inventory.refresh(board,p)
    with closing(board.connect()) as db:
        counts=boundaries.summary(db)
        assert sum(counts.values())-counts["import"]==42483
        assert counts["import"]==460
        assert not db.execute("SELECT 1 FROM helper_ranges WHERE name='func_002776D4'").fetchone()
        assert db.execute("SELECT size FROM helper_ranges WHERE name='func_002776C0'").fetchone()[0]==37
        assert db.execute("SELECT size FROM helper_ranges WHERE name='func_00012640'").fetchone()[0]==2541
        assert db.execute("SELECT kind FROM helper_ranges WHERE name='func_009843A0'").fetchone()[0]=="import"
        before=db.total_changes
        inventory.refresh(board,p)
        assert db.total_changes==before
    bad=bytearray(p.data)
    pos=boundaries.frames(p.data)[0x2776c0][1]
    struct.pack_into("<I",bad,pos+12,100000)
    try:
        boundaries.frames(bad)
    except ValueError:
        pass
    else:
        raise AssertionError("Overlapping ranges accepted")
    for size in (4,36,38):
        try:
            boundaries.inspect(p.data,"func_002776C0",size)
        except ValueError:
            pass
        else:
            raise AssertionError("Truncated or extended helper accepted")
    helper=library.helper_info(p,"func_002776C0")
    assert helper["size"]==37 and helper["assembly"].endswith("ret")
    assert "func_00984450" in library.helper_scope(p.root,"func_00666B00")
    assert "func_00984360" not in library.helper_scope(p.root,"func_005FC740")
    assert routing.analyze(p.data,"func_005FC740",177,discovered=True)["helpers"]
    with closing(p.tooler.db()) as db,db:
        for name in CASES:
            (p.root/"fixtures"/(name+".json")).unlink(missing_ok=True)
            shutil.rmtree(p.root/"runs"/name,ignore_errors=True)
            db.execute("UPDATE ticket SET stage='queued' WHERE json_extract(payload,'$.manifest.function')=?",(name,))
            db.execute("DELETE FROM recovery WHERE name=?",(name,))
    pending=p.tooler.pending_functions()
    predicted=recovery.check(p,preview=True)
    assert p.tooler.pending_functions()==pending
    report=recovery.check(p)
    passed={row["function"]:row for row in report["results"] if row["state"]=="passed"}
    assert set(passed)=={r["function"] for r in predicted["results"] if r["state"]=="passed"}
    assert set(CASES)<=passed.keys(),report["totals"]
    assert board.assignments()==jobs
    for name,(old,new,error) in CASES.items():
        run=passed[name]["run"]
        source=(p.root/"runs"/name/run/"candidate.rs").read_text()
        assert old in source
        result=p.verify(name,p.revision(name),source.replace(old,new))
        assert result["verdict"]=="replay_failed" and error in result["detail"],result
        print(name,passed[name]["detail"],flush=True)
    assert not recovery.check(p)["totals"].get("passed")
    print("Frame, import, split-range, negative control and repeat-recovery checks passed")


if __name__=="__main__":
    with tempfile.TemporaryDirectory() as tmp:
        check(snapshot(Project(Path(sys.argv[1])),Path(tmp)))
