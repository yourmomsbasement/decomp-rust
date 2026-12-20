"""Keep a bounded supply of verified fixture registrations ahead of team demand."""
from contextlib import closing
import json
import logging
import sqlite3
import threading
import time

from . import acceleration, dispatch, library, preflight_queue, routing, tls_supply

LOG=logging.getLogger(__name__)


class FixtureQueue(threading.Thread):
    def __init__(self,project,board,stop,slots,*,standalone_limit=None):
        super().__init__(name="fixture-preflight",daemon=True)
        self.project,self.board,self.stop=project,board,stop
        self.standalone_limit=standalone_limit
        self.target=999_999 if standalone_limit is not None else max(24,min(64,slots*8))
        self.stats=dict(ready=0,target=self.target,limit=standalone_limit,checked=0,registered=0,declined=0,
                        transient=0,in_flight=0,state="starting",error="")
        self.retry={}
        self.families={}
        self.impact={}
        self.plan=[]
        self.tls={}
        self.failed_tls=set()
        self.stamp=None
        self.sweep_version=None
        self.sweep_done=False
        self.sweep_turn=False
        self.next_sync=0
        self.next_plan=0
        self.ready=set()
        self.c_ready=set()
        self.c_corpus_globals=None
        self.c_catalog_rows=None
        self.c_donor_pool=None
        self.c_declined=None
        self.c_done=False

    def excluded(self,db):
        return preflight_queue.protected_names(self.project,db)|self.project.tooler.pending_functions()

    def refresh(self,db,stamp):
        status=self.project.status()
        protected=self.excluded(db)
        self.ready={n for n,r in status.items() if r["status"]=="open" and n not in protected}
        self.stats["ready"]=len(self.ready)
        self.families=library.eligible(self.project.root)
        is_ss = getattr(self.project, "is_second_son", False)
        candidates=[(n,size) for n,size,kind in db.execute(
            "SELECT name,size,kind FROM inventory_check WHERE kind IN ('body','caller','leaf')")
            if n.startswith("func_") and n not in protected and n not in status
            and not (is_ss and len(n) == 13 and int(n[5:], 16) >= 0x984350)]
        prior=dict(db.execute("SELECT function,sequence FROM dispatch_order"))
        active={n for n,_ in candidates}
        blocked=self.project.tooler.pending_functions()
        solved={n for n,r in status.items() if r["status"]=="verified"}
        from .c_matches import names
        self.impact=routing.dependency_scores(self.project.root,active,blocked,solved|names(self.project.root))
        self.stamp,ordered=dispatch.rank(self.project,db,candidates,self.impact,prior,self.families)
        # Prioritize <=512B functions first and never-screened functions ahead of old declines.
        old={n for n, in db.execute("SELECT name FROM preflight WHERE error IS NOT NULL AND version!=?",(stamp,))}
        self.plan=sorted(ordered,key=lambda pair:((pair[1] or 0)>512,pair[0] in old))
        self.tls=dict(tls_supply.candidates(self.project,db,protected|set(status)|self.failed_tls))
        self.plan=[(n,52) for n in self.tls]+[pair for pair in self.plan if pair[0] not in self.tls]
        self.plan.reverse()
        self.next_plan=time.monotonic()+30

    def tick(self,db):
        stamp=dispatch.version(self.project,db)
        if stamp!=self.stamp or time.monotonic()>=self.next_plan:
            self.refresh(db,stamp)
        blocked=self.excluded(db)
        self.ready.difference_update(blocked)
        self.stats["ready"]=len(self.ready)
        capacity=self.target-self.stats["ready"]
        if self.standalone_limit is not None and self.standalone_limit > 0:
            rem_goal = self.standalone_limit - self.stats["registered"]
            if rem_goal <= 0:
                self.stats.update(state="done", in_flight=0)
                return 0
            capacity = min(capacity, rem_goal)
        if capacity > 0 and not self.stop.is_set():
            from . import synthesis
            sv = synthesis.version()
            if sv != self.sweep_version:
                self.sweep_version = sv
                self.sweep_done = False
                self.c_done = False
                self.c_declined = None
            elif self.c_done and not (self.project.root / "c_queue_declined.json").is_file():
                self.c_done = False
                self.c_declined = None
            starved = self.stats["ready"] < max(4, self.target // 2)
            next_is_large = (not self.plan) or ((self.plan[-1][1] or 0) > 512)
            run_sweep = (not self.sweep_done) and (next_is_large or (starved and self.sweep_turn))
            self.sweep_turn = not self.sweep_turn
            if run_sweep:
                self.stats.update(state="synthesizing", in_flight=min(10, capacity))
                try:
                    rep = synthesis.sweep(self.project, db, self.stop, max_register=max(12, min(24, capacity)))
                finally:
                    self.stats["in_flight"] = 0
                if rep["registered"]:
                    self.ready.update(rep["registered"])
                    self.stats["ready"] = len(self.ready)
                    self.stats["registered"] += len(rep["registered"])
                self.stats["checked"] += rep["scanned"]
                self.stats["declined"] += rep["declined"]
                if rep["scanned"] == 0:
                    self.sweep_done = True
                else:
                    return 0.05
        batch=[]
        # Keep preflight concurrency bounded (<=3 large functions, <=4 small) so live solvers
        # always have free replay_pool workers and CPU headroom during rust_verify!
        max_batch = min(3 if (self.plan and (self.plan[-1][1] or 0) > 512) else 4, capacity)
        while self.plan and len(batch) < max_batch:
            n,size=self.plan.pop()
            if n in blocked or (self.project.root/"fixtures"/(n+".json")).exists():
                continue
            if self.retry.get(n,0)>time.monotonic():
                continue
            if n not in self.tls and db.execute("SELECT 1 FROM preflight WHERE name=? AND version=? AND error IS NOT NULL",
                          (n,self.stamp)).fetchone():
                continue
            batch.append((n,size))
        if not batch or self.stop.is_set():
            # Once non-C fixtures & non-C synthesis are exhausted, automatically switch to converting
            # remaining C-matched functions (zero-token c_convert_v2 first, then open fixtures for solvers!).
            if (
                not self.stop.is_set()
                and capacity > 0
                and self.sweep_done
                and not self.plan
                and (self.project.root / "c-matches.sqlite").exists()
                and not self.c_done
            ):
                return self._tick_c_conversion(db)
            self.stats.update(state="full" if capacity<=0 else "waiting",in_flight=0)
            return 2
        self.stats.update(state="screening",in_flight=len(batch))
        # Never hold a board transaction across a build or replay. The existing
        # pool caps concurrency across local repair, recovery and generation.
        def probe(pair):
            if self.stop.is_set():
                return None
            try:
                if pair[0] in self.tls:
                    return tls_supply.probe(self.project,(pair[0],self.tls[pair[0]]))
                from . import cegar_harness, native_diff_v2, synthesis
                fast_err = cegar_harness.static_fast_check(self.project.data, pair[0], pair[1])
                res = (None, fast_err) if fast_err else synthesis.fallback(self.project, pair, dispatch.probe(self.project, pair))
                if res and res[1] and not (self.project.root / "fixtures" / (pair[0] + ".json")).is_file():
                    # Automatic drop-in fallback to native_diff_v2 x86-64 hardware verifier when CEGAR declines
                    try:
                        rep_v2 = native_diff_v2.register_and_promote(self.project, [pair[0]])
                        if rep_v2.get("promoted"):
                            return self.project.revision(pair[0]), None
                    except Exception:
                        pass
                return res
            except Exception as exc:
                LOG.exception("Fixture worker failed on %s",pair[0])
                self.stats["error"]=str(exc)[-240:]
                return None
        results=list(acceleration.POOL.map(probe,batch))
        self.stats["in_flight"]=0
        if dispatch.version(self.project,db)!=self.stamp:
            return 0
        with db:
            for (name,_),result in zip(batch,results):
                self.stats["checked"]+=1
                if result is None or (result[1] and any(w in result[1].lower() for w in
                      ("timeout","timed out","space left","temporarily","database is locked","table is locked","permission denied"))):
                    self.retry[name]=time.monotonic()+30
                    self.stats["transient"]+=1
                    continue
                revision,error=result
                if error and name in self.tls:self.failed_tls.add(name)
                if error and (self.project.root/"fixtures"/(name+".json")).is_file():
                    continue
                db.execute("INSERT OR REPLACE INTO preflight VALUES(?,?,?,?,?)",
                           (name,self.stamp,time.time(),revision,error))
                self.stats["declined" if error else "registered"]+=1
                if not error:
                    self.ready.add(name)
                    self.stats["ready"]=len(self.ready)
                    self.stats["error"]=""
        if time.monotonic()>=self.next_sync or not self.plan or self.stats["ready"]>=self.target:
            preflight_queue.sync(self.project,db,self.stamp)
            self.next_sync=time.monotonic()+3
        return 0.35

    def _tick_c_conversion(self, db):
        """Automatic fallback once non-C fixtures are exhausted: convert remaining C matches locally
        at $0 tokens via c_convert_v2, and register replay fixtures for LLM solvers on the rest."""
        from . import c_convert_v2, c_matches
        catalog = self.project.root / "c-matches.sqlite"
        if not catalog.is_file():
            self.c_done = True
            return 2
        if self.c_corpus_globals is None:
            self.c_corpus_globals = c_convert_v2.load_corpus_global_types(self.project.root)
            try:
                (self.project.root / "c_corpus_globals_cache.json").write_text(json.dumps(self.c_corpus_globals))
            except OSError:
                pass
        globals_cache = self.project.root / "c_corpus_globals_cache.json"
        if not globals_cache.is_file():
            globals_cache = None
        cache_path = self.project.root / "c_queue_declined.json"
        if self.c_declined is None:
            try:
                self.c_declined = set(json.loads(cache_path.read_text())) if cache_path.is_file() else set()
            except Exception:
                self.c_declined = set()

        status = self.project.status()
        c_all = c_matches.names(self.project.root)
        # Non-C blockers (deferred, busy, holds, pending tooler) — do NOT exclude c_all!
        non_c_blocked = self.project.tooler.pending_functions()
        for row in db.execute("SELECT task FROM jobs WHERE state!='done'"):
            from .team import assigned_targets
            non_c_blocked.update(assigned_targets(row[0]))
        for table, col in (("deferred", "function"), ("polish", "root")):
            if db.execute("SELECT 1 FROM sqlite_master WHERE name=?", (table,)).fetchone():
                non_c_blocked.update(n for n, in db.execute(f"SELECT {col} FROM {table}"))
        if (self.project.root / "project.sqlite").exists():
            with closing(library.connect(self.project.root)) as store:
                non_c_blocked.update(
                    n for n, in store.execute(
                        "SELECT name FROM holds WHERE reason='pause' AND release IS ?",
                        (self.project.tooler.active(),),
                    )
                )

        self.c_ready = {
            n for n, r in status.items()
            if r["status"] == "open" and n in c_all and n not in non_c_blocked
        }
        self.stats["ready"] = len(self.ready) + len(self.c_ready)
        self.stats["c_ready"] = len(self.c_ready)
        c_cap = self.target - len(self.c_ready)
        if c_cap <= 0:
            self.stats.update(state="c-ready", in_flight=0)
            return 2

        if self.c_catalog_rows is None:
            with closing(sqlite3.connect(f"file:{catalog.resolve()}?mode=ro", uri=True)) as cdb:
                self.c_catalog_rows = cdb.execute(
                    "SELECT m.name, s.size FROM matches m JOIN symbols s ON s.name=m.name "
                    "WHERE s.size > 4 ORDER BY s.size, m.name"
                ).fetchall()

        todo = []
        batch_cap = min(6, max(4, c_cap))
        for name, sz in self.c_catalog_rows:
            if name in status or name in non_c_blocked or name in self.c_declined:
                continue
            if (self.project.root / "fixtures" / f"{name}.json").is_file():
                continue
            todo.append((name, sz))
            if len(todo) >= batch_cap:
                break

        if not todo:
            self.c_done = True
            if self.c_donor_pool is not None:
                self.c_donor_pool.close()
                self.c_donor_pool = None
            self.stats.update(state="c-ready" if self.c_ready else "waiting", in_flight=0)
            return 2

        if self.c_donor_pool is None:
            self.c_donor_pool = c_convert_v2.PersistentDonorPool(
                self.project.root, globals_cache_path=globals_cache, size=6
            )

        self.stats.update(state="c-converting", in_flight=len(todo))

        def _work(item):
            fn, sz = item
            if self.stop.is_set():
                return fn, "stopped", None
            try:
                outcome, err = self.c_donor_pool.run_one(fn, sz, timeout=45.0)
                return fn, outcome, err
            except Exception as exc:
                LOG.exception("C-conversion worker failed on %s", fn)
                return fn, "declined", str(exc)[-200:]

        results = list(acceleration.POOL.map(_work, todo))
        self.stats["in_flight"] = 0
        declined_dirty = False
        from . import cli as _cli
        for fn, outcome, _err in results:
            if outcome == "stopped":
                continue
            self.stats["checked"] += 1
            if outcome == "verified":
                _cli._patch_status_snap(self.project.root, fn, "verified")
                self.stats["registered"] += 1
                self.stats["c_auto_verified"] = self.stats.get("c_auto_verified", 0) + 1
            elif outcome == "fixture_registered":
                _cli._patch_status_snap(self.project.root, fn, "open")
                self.c_ready.add(fn)
                self.stats["registered"] += 1
                self.stats["ready"] = len(self.ready) + len(self.c_ready)
                self.stats["c_ready"] = len(self.c_ready)
            elif outcome == "declined":
                self.stats["declined"] += 1
                self.c_declined.add(fn)
                declined_dirty = True
        if declined_dirty:
            try:
                cache_path.write_text(json.dumps(sorted(self.c_declined)))
            except OSError:
                pass
        return 0.05

    def run(self):
        try:
            with closing(self.board.connect()) as db:
                with db:
                    db.execute("CREATE TABLE IF NOT EXISTS dispatch_order(function TEXT PRIMARY KEY,sequence INTEGER)")
                while not self.stop.is_set():
                    try:
                        delay=self.tick(db)
                    except Exception as exc:
                        db.rollback()
                        LOG.exception("Background preflight")
                        self.stats.update(state="retrying",error=str(exc)[-240:],in_flight=0)
                        self.next_plan=0
                        delay=5
                    if self.standalone_limit is not None:
                        if self.standalone_limit > 0 and self.stats["registered"] >= self.standalone_limit:
                            self.stats.update(state="done", in_flight=0)
                            break
                        if self.stats.get("state") in ("done", "waiting"):
                            self.stats.update(state="done", in_flight=0)
                            break
                    self.stop.wait(delay)
                if self.stats.get("state") != "done":
                    self.stats.update(state="stopped",in_flight=0)
        finally:
            if self.c_donor_pool is not None:
                self.c_donor_pool.close()
                self.c_donor_pool = None
