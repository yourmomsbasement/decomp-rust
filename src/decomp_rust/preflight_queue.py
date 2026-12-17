"""Bridge reproducible preflight declines to one Tooler claim per failure class."""
from collections import defaultdict
from contextlib import closing
import hashlib
import json
import re
import time


def category(error):
    text=error.strip().splitlines()[-1]
    if "External import" not in text:
        text=re.sub(r"func_[0-9A-Fa-f]{8}|0x[0-9a-fA-F]+|\b\d+\b","#",text)
    return re.sub(r"\s+"," ",text)[:160]


def protected_names(project,board):
    from . import c_matches,library
    from .team import assigned_targets
    protected=c_matches.names(project.root)
    for row in board.execute("SELECT task FROM jobs WHERE state!='done'"):
        protected.update(assigned_targets(row[0]))
    for table,col in (("deferred","function"),("polish","root")):
        if board.execute("SELECT 1 FROM sqlite_master WHERE name=?",(table,)).fetchone():
            protected.update(n for n, in board.execute(f"SELECT {col} FROM {table}"))
    if (project.root/"project.sqlite").exists():
        with closing(library.connect(project.root)) as store:
            protected.update(n for n, in store.execute("SELECT name FROM holds WHERE reason='pause' AND release IS ?",
                                                        (project.tooler.active(),)))
    return protected


def sync(project,board,stamp):
    """Reconcile current evidence. Claimed and tested tickets stay immutable."""
    if not board.execute("SELECT 1 FROM sqlite_master WHERE name='preflight'").fetchone():
        return
    excluded=protected_names(project,board)|{p.stem for p in (project.root/"fixtures").glob("*.json")}
    service=project.tooler
    base=service.active()
    with closing(service.db()) as db,db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("""CREATE TABLE IF NOT EXISTS preflight_members(
                    name TEXT,ticket TEXT,size INTEGER,error TEXT,version TEXT,PRIMARY KEY(ticket,name))""")
        db.execute("CREATE INDEX IF NOT EXISTS preflight_ticket ON preflight_members(ticket)")
        active={}
        for ticket,payload,stage in db.execute("SELECT id,payload,stage FROM ticket WHERE stage IN ('queued','claimed','tested')"):
            case=json.loads(payload)
            if case.get("method")=="preflight":
                active[case["category"]]=(ticket,case,stage)
                if stage!="queued":
                    excluded.update(name for name,_ in members(db,ticket))
            else:
                excluded.add(case["manifest"]["function"])
        candidates=[]
        for name,size,error in board.execute("""SELECT name,size,error FROM preflight JOIN inventory_check USING(name)
                WHERE kind IN ('body','leaf','caller') AND error IS NOT NULL AND version=? ORDER BY size,name""",(stamp,)):
            if name not in excluded:
                candidates.append((name,size,error))
        from .family_selection import partition
        groups=partition(project,candidates,category)
        for key,rows in groups.items():
            if key=='family:descriptor-init':
                rows.sort(key=lambda item:(item[1]!=192,item[0]))
        for key,(ticket,case,stage) in active.items():
            if stage!="queued":
                continue
            if key not in groups or case["version"]!=stamp or case["manifest"]["function"] not in {r[0] for r in groups[key]}:
                db.execute("UPDATE ticket SET stage='superseded',result=? WHERE id=? AND stage='queued'",
                           (json.dumps({"reason":"Preflight evidence changed"}),ticket))
                db.execute("DELETE FROM preflight_members WHERE ticket=?",(ticket,))
                active[key]=None
        for key,rows in groups.items():
            current=active.get(key)
            if current:
                ticket,case,stage=current
                if stage!="queued":
                    continue
            else:
                name,size,error=rows[0]
                case=dict(method="preflight",manifest=dict(function=name,size=size),source="",
                          base=base,category=key,version=stamp)
                payload=json.dumps(case,sort_keys=True)
                ticket=hashlib.sha256((payload+str(time.time_ns())).encode()).hexdigest()
                db.execute("INSERT INTO ticket(id,payload,error,stage) VALUES(?,?,?,'queued')",(ticket,payload,error))
            old={r[0] for r in db.execute("SELECT name FROM preflight_members WHERE ticket=?",(ticket,))}
            if old!={r[0] for r in rows}:
                db.execute("DELETE FROM preflight_members WHERE ticket=?",(ticket,))
                db.executemany("INSERT OR REPLACE INTO preflight_members VALUES(?,?,?,?,?)",
                               ((name,ticket,size,error,stamp) for name,size,error in rows))


def members(db,ticket):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE name='preflight_members'").fetchone():
        return []
    return list(db.execute("SELECT name,size FROM preflight_members WHERE ticket=? ORDER BY size,name",(ticket,)))


def retry(project,ticket,key):
    """Check each member against the approved profile, then all automatic engines."""
    from . import dispatch
    from .team import WorkBoard
    from .tooler import runner
    board=WorkBoard(project.root)
    with closing(project.tooler.db()) as db:
        rows=members(db,ticket)
    if not rows:
        return {}
    engine=runner(project,key)
    result={}
    with closing(board.connect()) as db,db:
        stamp=dispatch.version(project,db)
        protected=protected_names(project,db)|project.tooler.pending_functions()
        for name,size in rows:
            if name in protected:
                result[name]="protected"
                continue
            try:
                if (project.root/"fixtures"/(name+".json")).is_file():
                    revision=project.revision(name)
                else:
                    spec=engine.make_spec(project.data,name)
                    if spec["size"]!=size:
                        raise ValueError("Profile size mismatch")
                    revision=project.register_profile(name,key)["revision"]
                error=None
            except (ValueError,KeyError,TypeError,OSError):
                revision,error=dispatch.probe(project,(name,size))
            result[name]=error or "fixture_registered"
            with db:
                db.execute("INSERT OR REPLACE INTO preflight VALUES(?,?,?,?,?)",(name,stamp,time.time(),revision,error))
        sync(project,db,stamp)
    return result
