"""Run against a local Second Son project. Writes only to a temporary project."""
from contextlib import closing
from pathlib import Path
import json
import shutil
import sqlite3
import sys
import tempfile
import time

from decomp_rust import acceleration, efficiency, library, patterns, solver
from decomp_rust.cli import Project, initialize
from decomp_rust.dashboard import Dashboard
from decomp_rust.team import WorkBoard

LEAVES={"func_00029B20":4,"func_00029B70":4,"func_00067380":7,"func_000313A0":11,"func_001000E0":13}
DONORS=("func_004AD5A0","func_0069A950")
CALLERS={"func_00242600":75,"func_003DE8E0":75,"func_004AD600":81,"func_006981C0":89}


def check_routing():
    roster={"solver-1":"a","solver-2":"b","tooler":"c","orchestrator":"c"}
    summary=dict(rates={},totals=[dict(agent=k,model=m,input=i,cached=0,output=1,
        functions=4,sessions=3,effort="low") for k,m,i in (("solver-1","a",100),("solver-2","b",200))])
    assert efficiency.route(summary,roster,"b","low",{})=="a"
    summary["rates"]={"a":[4,1,1],"b":[1,1,1]}
    assert efficiency.route(summary,roster,"a","low",{})=="b"
    assert efficiency.route(summary,roster,"a","high",{})=="a"
    group=efficiency.cluster([(1,"queued",None,"error 0x12","fn1","a"),
                              (2,"queued",None,"error 0x33","fn2","a"),
                              (3,"queued",None,"different","fn3","a")])
    assert [r["affected"] for r in group]==[2,2,1]


def check(root,live):
    initialize(root,live.image)
    p=Project(root)
    board=WorkBoard(root)
    with closing(library.connect(root)) as db,db:
        db.execute("ATTACH DATABASE ? AS src",(str(live.root/"project.sqlite"),))
        db.executemany("INSERT INTO symbols SELECT * FROM src.symbols WHERE name=?",
                       [(n,) for n in [*LEAVES,*CALLERS,*DONORS]])
        db.execute("INSERT INTO metadata VALUES('inventory','test')")
        patterns.mine(db)
    for i in range(2):
        start=time.monotonic()
        results=acceleration.solve(p,LEAVES.items())
        print("Leaf batch",round(time.monotonic()-start,3),flush=True)
        assert all(r["verdict"]=="replay_passed" and r["validation"]["cases"]==40 for r in results),results
        if i and shutil.disk_usage(root).free>200*1024*1024:
            assert all(r["cache_hit"] for r in results)
        assert results[-1]["validation"]["edges"]==2
    assert p.status(activity=True)["func_001000E0"]["level"]=="Stress tested"
    fn="func_00029B20"
    verify=next(f for f in solver.tools(p,board,"solver-1",[fn]) if f.__name__=="verify")
    repair=verify(fn,p.revision(fn),f'#[no_mangle] pub extern "C" fn {fn}(_: *mut u8,_:u32) {{}}')
    assert repair["origin"]=="repair" and repair["parent_run"] and repair["verdict"]=="replay_passed",repair
    assert any(r["run"]==repair["parent_run"] and r["verdict"]=="replay_failed" for r in p.history(fn))
    assert verify(fn,p.revision(fn),"")["error"]
    for donor in DONORS:
        shutil.copy(live.root/"fixtures"/(donor+".json"),root/"fixtures")
        shutil.copytree(live.root/"runs"/donor,root/"runs"/donor)
    with closing(sqlite3.connect(root/"c-matches.sqlite")) as db,db:
        db.execute("CREATE TABLE matches(name TEXT PRIMARY KEY,source TEXT)")
    with closing(board.connect()) as db,db:
        db.execute("CREATE TABLE inventory_check(name TEXT PRIMARY KEY,kind TEXT,size INTEGER)")
        db.executemany("INSERT INTO inventory_check VALUES(?,'caller',?)",CALLERS.items())
        db.execute("CREATE TABLE deferred(function TEXT PRIMARY KEY)")
        db.execute("INSERT INTO deferred VALUES('func_003DE8E0')")
    with closing(p.tooler.db()) as db,db:
        payload=json.dumps(dict(manifest=dict(function="func_004AD600"),source=""))
        db.execute("INSERT INTO ticket(id,stage,payload,error) VALUES('case','queued',?,'test')",(payload,))
    queued=acceleration.local_pass(p,board,queued=True)
    assert [r["function"] for r in queued]==["func_004AD600"] and not p.tooler.pending_functions()
    results=acceleration.local_pass(p,board)
    assert {r["function"] for r in results}=={"func_00242600","func_006981C0"},results
    assert "func_003DE8E0" not in p.status()
    with closing(board.connect()) as db,db:
        db.execute("DELETE FROM deferred")
    results+=acceleration.local_pass(p,board)+queued
    assert len(results)==4 and all(r["verdict"]=="replay_passed" for r in results)
    assert not acceleration.local_pass(p,board)
    print("Family passes",[(r["function"],r["detail"]) for r in results],flush=True)
    app=Dashboard(root)
    app.save_roster(app.roster(),auto_route=True)
    app.save_roster(app.roster())
    assert app.status()["auto_route"]
    metrics=app.work_summary()["metrics"]
    assert metrics["hour"]==9 and metrics["local"]==100 and metrics["cache"] is not None,metrics
    print("Repair, queue, exclusions, routing, dashboard and repeat dispatch passed")


if __name__=="__main__":
    check_routing()
    with tempfile.TemporaryDirectory() as tmp:
        check(Path(tmp),Project(Path(sys.argv[1])))
