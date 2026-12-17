"""Replay saved blockers locally using only bundled or shipped runners."""
import fcntl
import json
import os
import tempfile
from contextlib import closing
from pathlib import Path
from .cli import CASES
from . import authored
from .tooler import runner


def check(project):
    service=project.tooler
    recovered=[]
    protected=set()
    routed_errors={}
    if (project.root/"c-matches.sqlite").exists() and (project.root/"project.sqlite").exists():
        from . import recovery,inventory
        from .team import WorkBoard
        inventory.refresh(WorkBoard(project.root),project)
        summary=recovery.check(project)
        protected={r["function"] for r in summary["results"] if r["state"]=="protected"}
        with closing(WorkBoard(project.root).connect()) as board:
            callers={n for n, in board.execute("SELECT name FROM inventory_check WHERE kind='caller'")}
        routed_errors={r["function"]:r["errors"] for r in summary["results"]
                       if r["state"]=="blocked" and r["function"] in callers}
        recovered=[r for r in summary["results"] if r["state"]=="passed"]
    with closing(service.db()) as db, (service.directory/"sweep.lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        tickets=db.execute("SELECT id,payload FROM ticket WHERE stage='queued' ORDER BY rowid").fetchall()
        releases=[json.loads(r[0]).get("release") for r in db.execute(
            "SELECT result FROM ticket WHERE stage='shipped' ORDER BY rowid DESC")]
        keys=list(dict.fromkeys([service.active(),*releases,None]))
        approved={}
        for evidence,release in db.execute("SELECT evidence,tested FROM ticket WHERE stage='shipped' AND evidence IS NOT NULL ORDER BY rowid"):
            for name,verdict in json.loads(evidence).get("bulk",{}).items():
                if verdict in ("fixture_registered","replay_passed"):
                    approved[name]=release
        engines={}
        report=dict(checked=len(tickets)+len(recovered),unblocked=recovered,remaining=[])
        for ticket,payload in tickets:
            case=json.loads(payload)
            if case.get("method")=="preflight":
                report["remaining"].append(dict(ticket=ticket,function=case["manifest"]["function"],errors=[case["category"]]))
                continue
            manifest=case["manifest"]
            fn=manifest["function"]
            errors=[]
            if fn in routed_errors and fn not in approved:
                report["remaining"].append(dict(ticket=ticket,function=fn,errors=routed_errors[fn]))
                continue
            if fn in protected or (case.get("method")=="verify_inferred" and fn not in approved):
                report["remaining"].append(dict(ticket=ticket,function=fn,errors=["Requires inferred replay"]))
                continue
            registered=fn in CASES or (project.root/"fixtures"/(fn+".json")).is_file()
            method=case.get("method","create_fixture")
            candidates=[None] if registered or method!="create_fixture" else keys
            if fn in approved and not registered:
                candidates=list(dict.fromkeys([approved[fn],*candidates]))
            for key in candidates:
                try:
                    if not registered and (method=="create_fixture" or key):
                        if key not in engines:
                            engines[key]=runner(project,key) if key else authored
                        engine=engines[key]
                        if hasattr(engine,"make_spec"):
                            engine.make_spec(project.data,fn)
                        else:
                            engine.validate(project.data,**manifest)
                    if key and hasattr(engines[key],"make_spec"):
                        size=manifest.get("size") or manifest.get("routines",{}).get(fn,{}).get("size")
                        result=try_case(project,dict(function=fn,size=size),case["source"],key)
                    else:
                        result=try_case(project,manifest,case["source"],key,method)
                except (ValueError,TypeError,KeyError,OSError) as exc:
                    errors.append(str(exc)[-300:])
                    continue
                if result.get("verdict") not in ("replay_passed","fixture_registered"):
                    errors.append(result.get("detail","Replay failed")[-300:])
                    continue
                with db:
                    updated=db.execute("""UPDATE ticket SET stage='resolved',result=?
                        WHERE id=? AND stage='queued'""",(json.dumps(result),ticket)).rowcount
                if updated:
                    report["unblocked"].append(dict(ticket=ticket,function=fn,**{k:result[k] for k in ("verdict","run") if k in result}))
                break
            else:
                report["remaining"].append(dict(ticket=ticket,function=fn,errors=errors))
        import time
        with db:
            db.execute("""CREATE TABLE IF NOT EXISTS sweeps(
                checked_at REAL,release TEXT,checked INTEGER,unblocked INTEGER,remaining INTEGER)""")
            db.execute("INSERT INTO sweeps VALUES(?,?,?,?,?)",
                       (time.time(),service.active(),report["checked"],len(report["unblocked"]),len(report["remaining"])))
        with tempfile.NamedTemporaryFile(dir=service.directory,mode="w",delete=False) as out:
            json.dump(report,out,indent=2)
        os.replace(out.name,service.directory/"last-queue-check.json")
        return report


def try_case(project,manifest,source,key,method="create_fixture"):
    if method not in ("create_fixture","create_call_fixture","create_internal_fixture","create_large_fixture","create_scalar_fixture"):
        raise ValueError("Unsupported saved operation")
    fn=manifest["function"]
    existing=fn in CASES or (project.root/"fixtures"/(fn+".json")).exists()
    if existing:
        if "size" in manifest and project.profile(fn)["size"]!=manifest["size"]:
            raise ValueError("Registered body size differs from saved case")
        leaf = fn not in CASES and not project.custom(fn).get("kind")
        if leaf or not source:
            brief=getattr(project,method)(**manifest)
        else:
            brief=project.brief(fn)
    else:
        engine=runner(project,key) if key else None

        with tempfile.TemporaryDirectory(dir=project.tooler.directory) as tmp:
            root=Path(tmp)
            (root/"project.json").write_bytes((project.root/"project.json").read_bytes())
            from copy import copy
            staged=copy(project)
            staged.cache_root=project.root
            staged.root=root
            staged.tooler=type(project.tooler)(staged)
            if key:
                (root/"tooler").mkdir()
                (root/"tooler/releases").symlink_to(project.tooler.directory/"releases")
            staged.leaf_release=key
            if engine and hasattr(engine,"make_spec"):
                spec=engine.make_spec(project.data,fn)
                if spec["size"]!=manifest["size"]:
                    raise ValueError("Profile size differs from saved case")
                staged_brief=staged.register_profile(fn,key)
            else:
                staged_brief=getattr(staged,method)(**manifest)
            if source:
                trial=staged.verify(fn,staged_brief["revision"],source)
                if trial["verdict"]!="replay_passed":
                    return trial
            # Publish the exact fixture only after its saved case passed in isolation.
            spec=staged.custom(fn)
            brief=project.register(fn,spec,staged.runner(spec))
    if source:
        return project.verify(fn,brief["revision"],source)
    return dict(function=fn,revision=brief["revision"],verdict="fixture_registered")
