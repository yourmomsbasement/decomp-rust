"""Live-image admission, budget and multi-ticket promotion tests on private projects."""
from contextlib import closing
import json
import os
from pathlib import Path
import sys
import tempfile
import shutil
import time
from unittest.mock import patch, Mock
from threading import RLock

from decomp_rust import authored, budget, dispatch, library, solver
from decomp_rust.cli import Project, initialize
from decomp_rust.team import WorkBoard
from routing_batch import snapshot


def check_bulk(p):
    case=json.loads(Path(__file__).with_name("tooler_shift.json").read_text())
    service=p.tooler
    def submit(name,source):
        return service.report_blocker(dict(case["manifest"],function=name),
                                      source.replace("func_00635510",name))["ticket"]
    ticket=submit("func_00635510",case["source"])
    good=submit("func_00635520",case["source"].replace("0x40","0x20").replace("<< 6","<< 5"))
    bad=submit("func_00635CF0",case["source"])
    service.dispatch_claim(ticket)
    runner=Path(authored.__file__).read_text().replace("xor add sub","xor shl add sub")
    result=service.test_tooler(ticket,"Tooler",runner,case["negative"])
    assert result["bulk"]=={"func_00635520":"replay_passed","func_00635CF0":"replay_failed"},result
    assert not (p.root/"fixtures/func_00635520.json").exists()
    assert len(service.pending_functions())==3
    review=service.review_action(ticket)
    service.review_decision(ticket,review["revision"],"approve","Checked both outcomes")
    shipped=service.ship_tooler(ticket,"orchestrator",result["digest"])
    assert shipped["bulk_resolved"]==["func_00635520"],shipped
    assert service.pending_functions()=={"func_00635CF0"}
    assert service.tooler_status(good)["stage"]=="resolved" and service.tooler_status(bad)["stage"]=="queued"
    assert p.status()["func_00635520"]["verified_runs"]
    print("Approved batch replay isolated good and bad peers",flush=True)


def check_meter(root):
    slot="solver-1"
    log=root/(slot+"-session.log")
    log.write_text("session id: "+"b"*36+"\n")
    offset=log.stat().st_size
    meter=budget.Meter(root,slot,[dict(function="fn",budget=budget.limits(10))],offset)
    folder=root/"sessions"/time.strftime("%Y/%m/%d",time.gmtime())
    folder.mkdir(parents=True)
    path=folder/("rollout-test-"+"a"*36+".jsonl")
    with patch.dict(os.environ,CODEX_HOME=str(root)):
        assert meter.usage() is None
        with log.open("a") as out:
            out.write("session id: "+"a"*36+"\n")
        for tokens in (2199,2200):
            data=dict(input_tokens=50000,cached_input_tokens=48000,output_tokens=tokens)
            with path.open("a") as out:
                print(json.dumps(dict(payload=dict(type="token_count",info=dict(total_token_usage=data)))),file=out)
            assert budget.exceeded(meter.usage(),meter.cap)==(tokens==2200)
            assert meter.usage() is None
    assert budget.limits(10)["attempts"]<budget.limits(100)["attempts"]
    assert budget.exceeded(dict(input_tokens=14000,output_tokens=1),meter.cap)
    app=Mock(root=root,lock=RLock())
    proc=Mock(pid=123)
    proc.poll.return_value=None
    app.workers={slot:(proc,"test")}
    app.team_stop.wait.return_value=False
    app.team_stop.is_set.return_value=False
    app.project.status.return_value={}
    app.project.tooler.pending_functions.return_value=set()
    with patch.object(meter,"usage",return_value=data),patch.object(budget,"hold") as hold:
        meter.watch(app,slot,proc)
        app._signal_group.assert_called_once()
        app.board.finish_slice.assert_called_once()
        hold.assert_called_once_with(app.project,"fn")
        app.workers[slot]=(Mock(),"other")
        meter.watch(app,slot,proc)
        app._signal_group.assert_called_once()
    print("Token monitor stopped only the over-budget launch",flush=True)


def check_dispatch(p):
    b=WorkBoard(p.root)
    with closing(b.connect()) as db,db:
        db.execute("DELETE FROM jobs")
        if db.execute("SELECT 1 FROM sqlite_master WHERE name='preflight'").fetchone():
            db.execute("DELETE FROM preflight WHERE name='func_00612750'")
    name="func_00612750"
    with closing(b.connect()) as db,db:
        size=db.execute("SELECT size FROM inventory_check WHERE name=?",(name,)).fetchone()[0]
        assert not dispatch.screen(p,db,[(name,size)],{},{},{},1)
        assert "Unsupported vector operation lea" in db.execute("SELECT error FROM preflight WHERE name=?",(name,)).fetchone()[0]
        with patch.object(dispatch,"probe",side_effect=AssertionError("negative cache missed")):
            assert not dispatch.screen(p,db,[(name,size)],{},{},{},1)
    # With equal sizes and dependency counts, learning from a successful
    # family must change the selection. Never modify the source project.
    names=["func_000E9900","func_002AA4C0"]
    with closing(library.connect(p.root)) as store,store:
        store.executemany("UPDATE shapes SET signature=? WHERE name=?",[(n,n) for n in names])
        store.execute("DELETE FROM builds WHERE name IN (?,?)",names)
        store.execute("INSERT INTO builds(run,name,verdict) VALUES('negative',?,'replay_failed')",(names[0],))
        store.execute("INSERT INTO builds(run,name,verdict) VALUES('positive',?,'replay_passed')",(names[1],))
    with closing(b.connect()) as db,db:
        _,order=dispatch.rank(p,db,[(n,12) for n in names],{},{},{})
        assert order[0][0]==names[1]
    # Reset two known-good candidates on the copy so later live progress
    # cannot exhaust the supported fixtures in this regression test.
    for fn in names:
        (p.root/"fixtures"/(fn+".json")).unlink(missing_ok=True)
        shutil.rmtree(p.root/"runs"/fn,ignore_errors=True)
    with closing(b.connect()) as db,db:
        db.executemany("DELETE FROM dispatch_order WHERE function=?",[(n,) for n in names])
        db.executemany("DELETE FROM preflight WHERE name=?",[(n,) for n in names])
        db.execute("CREATE TABLE IF NOT EXISTS deferred(function TEXT PRIMARY KEY)")
        db.execute("INSERT OR IGNORE INTO deferred SELECT name FROM inventory_check WHERE name NOT IN (?,?)",names)
    picked=b.pick_open(p,["solver-1","solver-2"])
    assert set(picked.values())==set(names),picked
    for fn in picked.values():
        assert p.revision(fn) and not p.status()[fn]["verified_runs"]
    fn=picked["solver-1"]
    methods={m.__name__:m for m in solver.tools(p,b,"solver-1",[fn])}
    attempts=budget.limits(len(p.brief(fn)["assembly"]))["attempts"]
    for i in range(attempts):
        result=methods["verify"](fn,"stale","")
        assert ("stop" in result)==(i==attempts-1)
    assert "closed" in methods["verify"](fn,"stale","")["error"]
    print("Preflight cached declines and registered only smoke passes",picked,flush=True)


if __name__=="__main__":
    live=Project(Path(sys.argv[1]))
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        initialize(root,live.image)
        check_meter(root)
        check_bulk(Project(root))
    with tempfile.TemporaryDirectory() as tmp:
        check_dispatch(snapshot(live,Path(tmp)))
