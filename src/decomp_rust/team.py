"""Persistent handoff between an orchestrator and named solver slots."""
import sqlite3
import json
import re
from pathlib import Path
from contextlib import closing


class WorkBoard:
    def __init__(self,root):
        self.path=root/"assignments.sqlite"

    def connect(self):
        db=sqlite3.connect(self.path,timeout=15)
        db.row_factory=sqlite3.Row
        db.execute("CREATE TABLE IF NOT EXISTS jobs(solver TEXT PRIMARY KEY, task TEXT, state TEXT, result TEXT)")
        return db

    def assignments(self):
        """Read solver assignments and their reported replay results."""
        with closing(self.connect()) as db:
            return [dict(r) for r in db.execute("SELECT * FROM jobs ORDER BY solver")]

    def assign_solver(self,solver: str,task: str):
        """Queue one concrete task for a configured solver."""
        import json
        settings=self.path.parent/"agents.json"
        saved=json.loads(settings.read_text()) if settings.exists() else {}
        roster=saved.get("roster",{"solver-1":""})
        if not solver.startswith("solver-") or solver not in roster or not task.strip() or len(task)>4096:
            raise ValueError("Choose a saved solver slot and supply a task")
        with closing(self.connect()) as db,db:
            cursor=db.execute("""INSERT INTO jobs VALUES(?,?,'queued','') ON CONFLICT(solver)
                DO UPDATE SET task=excluded.task,state='queued',result='' WHERE jobs.state='done'""",(solver,task))
            if not cursor.rowcount:
                raise ValueError("Solver already has an unfinished assignment")
        return {"solver":solver,"task":task}

    def pick_open(self,project,solvers):
        """Reserve one distinct open map function for each idle solver in one transaction."""
        from .c_matches import names as matched_names
        c_matched = matched_names(project.root)
        blocked = project.tooler.pending_functions()
        status=project.status()
        inventory=json.loads((Path(__file__).parent/"web"/"functions.json").read_text())
        addresses=inventory["addresses"]
        names=[inventory["names"].get(str(a),f"func_{a:08X}") for a in addresses]
        # Prioritize open replay fixtures, then short bodies with a known return boundary.
        candidates=[(n,None) for n in names if n in status and status[n]["status"]=="open"]
        from .inventory import refresh
        refresh(self,project)
        with closing(self.connect()) as db,db:
            if (project.root/"c-matches.sqlite").exists():
                candidates.extend((n,size) for n,size in db.execute(
                    """SELECT name,size FROM inventory_check WHERE kind IN ('leaf','caller')
                       ORDER BY CASE kind WHEN 'leaf' THEN 0 WHEN 'caller' THEN 1 ELSE 2 END,size,name""")
                    if n.startswith("func_") and n not in status and n not in c_matched)
            else:
                from .inventory import classify
                from capstone import Cs,CS_ARCH_X86,CS_MODE_64
                decoder=Cs(CS_ARCH_X86,CS_MODE_64)
                for i,addr in enumerate(addresses[:-1]):
                    size=addresses[i+1]-addr
                    if size<=64 and names[i].startswith("func_") and names[i] not in status:
                        kind,_,extent=classify(decoder,project.data,addr,size)
                        if kind in ("body","caller"):
                            candidates.append((names[i],extent))
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS deferred(function TEXT PRIMARY KEY)")
            excluded={r[0] for r in db.execute("SELECT function FROM deferred")}
            excluded.update(c_matched | blocked)
            busy=set()
            for row in db.execute("SELECT * FROM jobs WHERE state!='done'"):
                busy.add(row["solver"])
                excluded.update(re.findall(r"\b\w+\b",row["task"]))
            db.execute("CREATE TABLE IF NOT EXISTS dispatch_order(function TEXT PRIMARY KEY, sequence INTEGER)")
            prior = dict(db.execute("SELECT function,sequence FROM dispatch_order"))
            sequence = max(prior.values(), default=0)
            db.execute("CREATE TABLE IF NOT EXISTS polish(root TEXT PRIMARY KEY)")
            excluded.update(r[0] for r in db.execute("SELECT root FROM polish"))
            available = iter(sorted(((n,size) for n,size in candidates if n not in excluded),
                                    key=lambda item: prior.get(item[0], 0)))
            polish = iter([r[0] for r in db.execute("SELECT root FROM polish ORDER BY rowid")
                           if r[0] not in blocked and r[0] not in {word for j in db.execute("SELECT task FROM jobs WHERE state!='done'")
                                           for word in j[0].split()}])
            result={}
            for solver in solvers:
                if solver in busy: continue
                root = next(polish,None)
                if root:
                    task = (f"Polish subsystem {root} using rust_c_donors for the root and its callees. "
                            "Translate the related matched C routines into Rust. Verify each replacement and "
                            "replay the tree, checking observable call order, returns and final state. "
                            "Report verification evidence and remaining original calls.")
                    db.execute("INSERT OR REPLACE INTO jobs VALUES(?,?,'queued','')",(solver,task))
                    db.execute("DELETE FROM polish WHERE root=?",(root,))
                    result[solver]=root
                    continue
                item=next(available,None)
                if not item: break
                name,size=item
                task=f"Rebuild and verify {name} against its retail replay."
                if size: task+=f" Inspect its {size}-byte body and author a fixture."
                db.execute("INSERT OR REPLACE INTO jobs VALUES(?,?,'queued','')",(solver,task))
                sequence += 1
                db.execute("INSERT OR REPLACE INTO dispatch_order VALUES(?,?)", (name, sequence))
                result[solver]=name
        return result

    def take_assignment(self,solver: str):
        """Claim or resume your slot's assignment."""
        with closing(self.connect()) as db,db:
            db.execute("UPDATE jobs SET state='working' WHERE solver=? AND state='queued'",(solver,))
            row=db.execute("SELECT * FROM jobs WHERE solver=? AND state='working'",(solver,)).fetchone()
            return dict(row) if row else {}

    def finish_assignment(self,solver: str,result: str):
        """Send the orchestrator the replay verdict or concrete blocker."""
        if not result.strip(): raise ValueError("Supply the result")
        with closing(self.connect()) as db,db:
            if not db.execute("UPDATE jobs SET state='done',result=? WHERE solver=? AND state='working'",(result,solver)).rowcount:
                raise ValueError("No working assignment")
        return {"solver":solver,"state":"done"}
