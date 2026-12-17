"""Exercise supply, reservations, protected symbols and cancellation on a copy."""
from contextlib import closing
import sys
import tempfile
import threading
import time
from pathlib import Path
from unittest.mock import patch

from decomp_rust import dispatch
from decomp_rust.fixture_queue import FixtureQueue
from decomp_rust.team import WorkBoard
from decomp_rust.cli import Project
from routing_batch import snapshot
import shutil


def check(p):
    board=WorkBoard(p.root)
    names=["func_00826850","func_000276F0","func_000E2210","func_0084DE00","func_00612750"]
    for n in names:
        (p.root/"fixtures"/(n+".json")).unlink(missing_ok=True)
        shutil.rmtree(p.root/"runs"/n,ignore_errors=True)
    with closing(p.tooler.db()) as db,db:
        db.execute("DELETE FROM ticket")
    with closing(board.connect()) as db,db:
        db.execute("DELETE FROM preflight")
        db.execute("DELETE FROM jobs")
        db.execute("DELETE FROM deferred")
        db.execute("DELETE FROM polish")
        db.execute("INSERT INTO deferred SELECT name FROM inventory_check WHERE name NOT IN (?,?,?,?,?)",names)
        db.execute("INSERT INTO deferred VALUES(?)",(names[3],))
        db.execute("INSERT INTO jobs VALUES('solver-1',?,'working','')",("Verify "+names[2],))
    stop=threading.Event()
    supply=FixtureQueue(p,board,stop,2)
    started=threading.Event()
    release=threading.Event()
    original=dispatch.probe
    def probe(project,pair):
        started.set()
        assert release.wait(10)
        return original(project,pair)
    with patch.object(dispatch,"probe",side_effect=probe):
        supply.start()
        try:
            assert started.wait(15),supply.stats
            with closing(board.connect()) as db,db:
                db.execute("PRAGMA busy_timeout=200")
                db.execute("BEGIN IMMEDIATE")
                db.execute("INSERT INTO deferred VALUES('func_00000000')")
            release.set()
            for _ in range(150):
                if supply.stats["checked"]>=3:break
                time.sleep(.1)
            assert supply.stats["registered"]==2 and supply.stats["declined"]==1,supply.stats
            assert all(not (p.root/"fixtures"/(n+".json")).exists() for n in names[2:])
            with patch.object(dispatch,"screen",side_effect=AssertionError("synchronous probe")):
                picks=board.pick_open(p,["solver-1","solver-2","solver-3"],supply=supply)
                assert set(picks.values())==set(names[:2]),picks
                assert not board.pick_open(p,["solver-4"],supply=supply)
            print("Registration and nonblocking reservations passed",picks,supply.stats,flush=True)
        finally:
            release.set()
            stop.set()
            supply.join(10)
            assert not supply.is_alive()
    with closing(board.connect()) as db,db:
        db.execute("DELETE FROM jobs")
        db.execute("DELETE FROM deferred WHERE function=?",(names[2],))
        db.execute("INSERT OR IGNORE INTO deferred VALUES(?)",(names[2],))
    resumed=FixtureQueue(p,board,threading.Event(),2)
    with closing(board.connect()) as db,patch.object(dispatch,"probe",side_effect=AssertionError("unexpected retry")):
        resumed.tick(db)
        assert resumed.stats["checked"]==0 and resumed.stats["ready"]==2,resumed.stats
    print("Stop, resume, durable ready work and negative cache passed")


if __name__=="__main__":
    with tempfile.TemporaryDirectory() as tmp:
        check(snapshot(Project(Path(sys.argv[1])),Path(tmp)))
