"""Re-route legacy leaf tickets using the exact archived Rust and pinned retail image."""
from collections import defaultdict,Counter
from contextlib import closing
from copy import copy
import fcntl
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from . import generated, generated_runner, general_synth, acceleration, c_matches, library, routing, routed_fixture, boundaries, frame_runner, recursive_abi, abi_runner
from .team import WorkBoard, assigned_targets


def check(project,*,preview=False,stop=None):
    service=project.tooler
    with closing(service.db()) as db,(service.directory/"sweep.lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        return sweep(project,db,preview,stop)


def sweep(project,db,preview,stop):
    root=project.root
    board=WorkBoard(root)
    status=project.status()
    shapes,donors=routing.candidates(project,status)
    matches=c_matches.names(root)
    excluded=set()
    with closing(board.connect()) as work:
        for task, in work.execute("SELECT task FROM jobs WHERE state!='done'"):
            excluded.update(assigned_targets(task))
        for table,col in (("deferred","function"),("polish","root")):
            if work.execute("SELECT 1 FROM sqlite_master WHERE name=?",(table,)).fetchone():
                excluded.update(r[0] for r in work.execute(f"SELECT {col} FROM {table}"))
    with closing(library.connect(root)) as store:
        excluded.update(r[0] for r in store.execute("SELECT name FROM holds WHERE reason='pause' AND release IS ?",(project.tooler.active(),)))
    groups=defaultdict(list)
    for ticket,payload,stage in db.execute("SELECT id,payload,stage FROM ticket WHERE stage IN ('queued','claimed','tested') ORDER BY rowid DESC"):
        case=json.loads(payload)
        fn=case["manifest"]["function"]
        if stage!="queued" or case.get("method","create_fixture") not in ("create_fixture","verify_inferred","create_scalar_fixture","create_internal_fixture"):
            excluded.add(fn)
        else:
            groups[fn].append((ticket,payload,case))
    with db:
        db.execute("""CREATE TABLE IF NOT EXISTS recovery(
            name TEXT PRIMARY KEY, fingerprint TEXT, checked REAL, outcome TEXT)""")
    previous={name:(fingerprint,json.loads(result)) for name,fingerprint,result in db.execute(
        "SELECT name,fingerprint,outcome FROM recovery")}
    with closing(board.connect()) as work:
        inventory=work.execute("SELECT stamp FROM inventory_version").fetchone() if work.execute(
            "SELECT 1 FROM sqlite_master WHERE name='inventory_version'").fetchone() else None
    version=hashlib.sha256(str(tuple(inventory or ())).encode()+b"".join(Path(m.__file__).read_bytes() for m in
        (routing,generated,generated_runner,general_synth,*general_synth.modules,routed_fixture,routed_fixture.scalar,acceleration,boundaries,frame_runner,recursive_abi,abi_runner)) + Path(__file__).read_bytes()).hexdigest()
    def run(name):
        rows=groups[name]
        if name in excluded or (stop and stop.is_set()):
            return dict(function=name,state="protected")
        if name in matches:
            return dict(function=name,state="c_matched")
        if name in status and status[name]["verified_runs"]:
            return dict(function=name,state="already_verified")
        peers=donors.get(shapes.get(name),[])
        key=hashlib.sha256((version+str([(n,hashlib.sha256(s.encode()).hexdigest()) for n,s in peers])
            +str(project.revision(name) if name in status else None)+str(project.tooler.active())
            +"".join(row[1] for row in rows)).encode()).hexdigest()
        if (not preview and name in previous and previous[name][0]==key and previous[name][1]["state"]=="blocked"
                and not any("compile_failed" in e or "timed out" in e for e in previous[name][1].get("errors",[]))):
            return dict(previous[name][1],cached=True)
        errors=[]
        seen=set()
        synth_cache=None  # lazy built spec from at most one in-process general_synth attempt
        def get_general_synth():
            nonlocal synth_cache
            if synth_cache is False:
                raise ValueError("General synthesis declined")
            if synth_cache is None:
                def _run_spec(gspec):
                    with tempfile.NamedTemporaryFile(dir=root,mode="w",suffix=".json") as tf:
                        json.dump(gspec,tf)
                        tf.flush()
                        proc=subprocess.run([sys.executable,"-E",general_synth.__file__,tf.name,str(project.image)],
                                            capture_output=True,text=True,timeout=15)
                    if proc.returncode:
                        raise ValueError((proc.stderr.strip().splitlines() or ["General synthesis declined"])[-1])
                    return json.loads(proc.stdout)
                try:
                    gspec=general_synth.plan(project.data,name)
                    try:
                        synth_cache=_run_spec(gspec)
                    except ValueError:
                        if len(gspec.get("routines",{}))>1:
                            callees=tuple(sorted(k for k in gspec["routines"] if k!=name))
                            synth_cache=_run_spec(general_synth.plan(project.data,name,gspec.get("size"),force_mock=callees))
                        else:
                            raise
                except (KeyError,ValueError,OSError,TypeError,IndexError,OverflowError,StopIteration,subprocess.SubprocessError):
                    synth_cache=False
                    raise
            return synth_cache
        for ticket,payload,case in rows:
            source=case.get("source","")
            if not source.strip() or source in seen:
                continue
            seen.add(source)
            try:
                with tempfile.TemporaryDirectory(dir=root) as tmp:
                    trial=copy(project)
                    trial.root=Path(tmp)
                    trial.cache_root=root
                    trial.tooler=type(project.tooler)(trial)
                    used_general=False
                    if name in status:
                        if project.custom(name).get("kind") not in ("scalar_calls","routed","generated"):
                            raise ValueError("Existing fixture needs its original runner")
                        spec=project.custom(name)
                        brief=trial.register(name,spec,trial.runner(spec))
                    else:
                        donor=routing.donor_fixture(project,name,case["manifest"].get("size") or library.entry(root,name)["size"],peers)
                        if donor:
                            brief=trial.create_scalar_fixture(**donor)
                        else:
                            try:
                                brief=routing.register_inferred(project,trial,name,source,case["manifest"])
                            except (KeyError,ValueError,OSError,TypeError):
                                built=get_general_synth()
                                # Stage built fixture in trial to test archived Rust before running negative control
                                (trial.root/"fixtures").mkdir(exist_ok=True)
                                (trial.root/"fixtures"/(name+".json")).write_text(json.dumps(built))
                                brief=trial.brief(name)
                                used_general=True
                    spec=trial.custom(name)
                    result=trial._verify(name,brief["revision"],source,origin="recovery")
                    if result["verdict"]!="replay_passed":
                        raise ValueError(result["verdict"]+" "+result["detail"].strip().splitlines()[-1][:180])
                    if used_general:
                        # Now run full isolated registration + negative control before approving
                        (trial.root/"fixtures"/(name+".json")).unlink(missing_ok=True)
                        brief=trial.register(name,spec,general_synth)
                        spec=trial.custom(name)
                    return dict(function=name,state="passed",ticket=ticket,engine=spec["kind"],
                        detail=result["detail"],spec=spec,source=source,revision=brief["revision"],fingerprint=key)
            except (KeyError,ValueError,OSError,TypeError) as exc:
                errors.append(str(exc).strip().splitlines()[-1][:240])
        # Even if archived Rust failed or was missing, retire the fixture blocker ticket
        # whenever general_synth can synthesize and negative-control a verified fixture.
        if name not in status and synth_cache is not False:
            try:
                built=get_general_synth()
                return dict(function=name,state="fixture_synthesized",engine="general_synth",
                            spec=built,fingerprint=key)
            except (KeyError,ValueError,OSError,TypeError,IndexError,OverflowError,StopIteration):
                pass
        return dict(function=name,state="blocked",fingerprint=key,errors=errors or ["Missing saved Rust"])
    results=[]
    raw_items=list(acceleration.POOL.map(run,groups))
    # Register newly synthesized fixtures in parallel outside the SQLite write lock
    synth_items=[(idx,it) for idx,it in enumerate(raw_items) if it["state"]=="fixture_synthesized"]
    synth_revs={}
    if not preview and synth_items and not (stop and stop.is_set()):
        def commit_synth(pair):
            idx,it=pair
            fn=it["function"]
            try:
                if (project.root/"fixtures"/(fn+".json")).exists():
                    return idx,project.revision(fn),None
                return idx,project.register(fn,it["spec"],general_synth)["revision"],None
            except (OSError,ValueError) as exc:
                return idx,None,str(exc)[-240:]
        for idx,rev,err in acceleration.POOL.map(commit_synth,synth_items):
            synth_revs[idx]=(rev,err)
    for idx,item in enumerate(raw_items):
        fn=item["function"]
        key=item.pop("fingerprint",None)
        if item["state"]=="passed":
            spec=item.pop("spec")
            source=item.pop("source")
            if not preview:
                with db:
                    db.execute("BEGIN IMMEDIATE")
                    current=set(db.execute("""SELECT id,payload FROM ticket WHERE stage='queued'
                        AND json_extract(payload,'$.manifest.function')=?""",(fn,)).fetchall())
                    if {tuple(r) for r in current}!={(t,p) for t,p,_ in groups[fn]} or (stop and stop.is_set()):
                        item["state"]="protected"
                    else:
                        try:
                            brief=project.register(fn,spec,project.runner(spec))
                            if brief["revision"]!=item["revision"]:
                                raise ValueError("Revision changed during recovery")
                            result=project._verify(fn,brief["revision"],source,origin="recovery")
                            if result["verdict"]!="replay_passed":
                                raise ValueError(result["detail"][-220:])
                            item["run"]=result["run"]
                            db.execute("UPDATE ticket SET stage='resolved',result=? WHERE id=? AND stage='queued'",
                                       (json.dumps(result),item["ticket"]))
                            project.tooler.resolve_reports(db,item["ticket"],groups[fn][0][2])
                        except (OSError,ValueError) as exc:
                            item.update(state="blocked",errors=[str(exc)[-240:]])
        if item["state"]=="fixture_synthesized":
            item.pop("spec",None)
            if not preview:
                rev,err=synth_revs.get(idx,(None,"Skipped"))
                if err:
                    item.update(state="blocked",errors=[err])
                else:
                    with db:
                        db.execute("BEGIN IMMEDIATE")
                        current=set(db.execute("""SELECT id,payload FROM ticket WHERE stage='queued'
                            AND json_extract(payload,'$.manifest.function')=?""",(fn,)).fetchall())
                        if {tuple(r) for r in current}!={(t,p) for t,p,_ in groups[fn]} or (stop and stop.is_set()):
                            item["state"]="protected"
                        else:
                            item["revision"]=rev
                            for ticket,payload,_ in groups[fn]:
                                db.execute("UPDATE ticket SET stage='superseded',result=? WHERE id=? AND payload=? AND stage='queued'",
                                           (json.dumps({"reason":"synthesized_fixture","function":fn,"revision":rev}),ticket,payload))
        if not preview and item["state"] in ("c_matched","already_verified") and not (stop and stop.is_set()):
            # Archive redundant queued reports without awarding a Rust pass.
            with db:
                for ticket,payload,_ in groups[fn]:
                    db.execute("UPDATE ticket SET stage='superseded',result=? WHERE id=? AND payload=? AND stage='queued'",
                               (json.dumps({"reason":item["state"],"function":fn}),ticket,payload))
        if not preview and key and item["state"] in ("blocked","passed","fixture_synthesized"):
            with db:
                db.execute("INSERT OR REPLACE INTO recovery VALUES(?,?,?,?)",(fn,key,time.time(),json.dumps(item)))
        results.append(item)
    report=dict(preview=preview,functions=len(groups),tickets=sum(map(len,groups.values())),
                totals=dict(Counter(r["state"] for r in results)),results=results)
    path=project.tooler.directory/("recovery-preview.json" if preview else "last-recovery.json")
    with tempfile.NamedTemporaryFile(mode="w",dir=path.parent,delete=False) as f:
        json.dump(report,f,indent=2)
    os.replace(f.name,path)
    if not preview and report["totals"].get("passed"):
        archive=path.parent/"recoveries"
        archive.mkdir(exist_ok=True)
        os.link(path,archive/f"{time.time_ns()}.json")
    return report
