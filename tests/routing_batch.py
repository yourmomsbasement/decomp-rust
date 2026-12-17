"""Exercise archived Rust on a disposable copy of the Second Son project."""
from contextlib import closing
import json
from pathlib import Path
import shutil
import sqlite3
import sys
import tempfile

from decomp_rust import recovery, routing, library, solver
from decomp_rust.cli import Project, initialize
from decomp_rust.team import WorkBoard


def snapshot(src,root):
    initialize(root,src.image)
    for path in ("project.sqlite","assignments.sqlite","c-matches.sqlite","tooler/queue.sqlite"):
        (root/path).parent.mkdir(parents=True,exist_ok=True)
        with closing(sqlite3.connect((src.root/path).as_uri()+"?mode=ro",uri=True)) as orig,closing(sqlite3.connect(root/path)) as dest:
            orig.backup(dest)
    for path in ("fixtures","runs","tooler/releases"):
        shutil.copytree(src.root/path,root/path)
    return Project(root)


def check(p):
    board=WorkBoard(p.root)
    jobs=board.assignments()
    with closing(p.tooler.db()) as db,db:
        saved={name:json.loads(payload)["source"] for name,payload in db.execute(
            "SELECT json_extract(payload,'$.manifest.function'),payload FROM ticket ORDER BY rowid")}
        # Make this test repeatable after the live recovery has run.
        for name in ("func_005721F0","func_005B9020","func_000EB480","func_00477DD0","func_004AD600"):
            (p.root/"fixtures"/(name+".json")).unlink(missing_ok=True)
            shutil.rmtree(p.root/"runs"/name,ignore_errors=True)
            db.execute("UPDATE ticket SET stage='queued',result=NULL WHERE json_extract(payload,'$.manifest.function')=?",(name,))
    before=p.tooler.pending_functions()
    result=recovery.check(p,preview=True)
    assert p.tooler.pending_functions()==before
    predicted={r["function"] for r in result["results"] if r["state"]=="passed"}
    result=recovery.check(p)
    actual={r["function"] for r in result["results"] if r["state"]=="passed"}
    assert predicted==actual and actual.isdisjoint(p.tooler.pending_functions()),(predicted,actual)
    assert {"func_005721F0","func_005B9020","func_000EB480","func_00477DD0","func_004AD600"}<=actual
    assert jobs==board.assignments()
    for row in result["results"]:
        if row["state"]!="passed":
            continue
        fn=row["function"]
        run=p.root/"runs"/fn/row["run"]
        assert json.loads((run/"result.json").read_text())["verdict"]=="replay_passed"
        with closing(p.tooler.db()) as db:
            payload=db.execute("SELECT payload FROM ticket WHERE id=?",(row["ticket"],)).fetchone()[0]
        assert (run/"candidate.rs").read_text()==json.loads(payload)["source"]
    print("Replayed",len(actual),"saved functions",result["totals"],flush=True)
    assert not recovery.check(p)["totals"].get("passed")
    for fn,old,new,expected in [
        ("func_005721F0","(*list).head = node;","", "Global state differs"),
        ("func_005B9020","0x2000,", "0x2001,", "Caller return differs"),
        ("func_000EB480","0x1d1db20usize","0x1d1db24usize","Helper order, arguments or returns differ"),
        ("func_00477DD0","== 0x294","== 0x295","Caller return differs")]:
        src=saved[fn]
        assert old in src
        result=p.verify(fn,p.revision(fn),src.replace(old,new))
        assert result["verdict"]=="replay_failed" and expected in result["detail"],result
    fn="func_000EB480"
    (p.root/"fixtures"/(fn+".json")).unlink()
    methods={m.__name__:m for m in solver.tools(p,board,"solver-1",[fn])}
    assert methods["verify_inferred"](fn,saved[fn])["verdict"]=="replay_passed"
    assert "error" in methods["verify_inferred"]("func_005721F0",saved["func_005721F0"])
    assert routing.route(p,"func_00029B20",4)["engine"]=="leaf"
    assert routing.route(p,"func_005B9020",92)["engine"]=="routed"
    assert routing.analyze(p.data,"func_0015DA30",4)["args"]==["ptr"]
    with closing(board.connect()) as db,db:
        db.execute("DELETE FROM jobs")
        db.execute("DELETE FROM dispatch_order")
    slots=board.pick_open(p,["solver-1"])
    print("First dependency",slots,board.assignments()[0]["task"],flush=True)
    # Feasibility and family history can now outweigh raw dependency count.
    assert slots and all(p.revision(name) for name in slots.values())
    with closing(board.connect()) as db:
        assert db.execute("SELECT revision FROM preflight WHERE name=?",(slots["solver-1"],)).fetchone()[0]==p.revision(slots["solver-1"])
    print("Mutation rejection, scoped solver, routing, scheduling and idempotence passed")


if __name__=="__main__":
    with tempfile.TemporaryDirectory() as tmp:
        check(snapshot(Project(Path(sys.argv[1])),Path(tmp)))
