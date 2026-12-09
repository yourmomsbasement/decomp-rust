"""Project-local Tooler queue and content-addressed leaf runner releases."""
import difflib
import time
import hashlib
import json
import os
import sqlite3
import tempfile
import types
from contextlib import closing
from pathlib import Path

from . import authored


def digest(data):
    return hashlib.sha256(data).hexdigest()


def release(project, source):
    data = source.encode()
    key = digest(data)
    path = project.root/"tooler"/"releases"/key/"authored.py"
    path.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent) as temp:
        temp.write(data)
        temp.flush()
        try:
            os.link(temp.name,path)
        except FileExistsError:
            pass
    return key


def runner(project,key):
    if len(key)!=64 or any(c not in "0123456789abcdef" for c in key):
        raise ValueError("Invalid runner digest")
    path = project.root/"tooler"/"releases"/key/"authored.py"
    data = path.read_bytes()
    if digest(data)!=key:
        raise ValueError("Runner content changed")
    module = types.ModuleType("local_authored")
    module.__file__ = str(path)
    exec(compile(data,str(path),"exec"),module.__dict__)
    return module


class Tooler:
    def __init__(self,project):
        self.project = project
        self.directory = project.root/"tooler"

    def db(self):
        self.directory.mkdir(exist_ok=True)
        db = sqlite3.connect(self.directory/"queue.sqlite",timeout=30)
        db.row_factory = sqlite3.Row
        db.execute("""CREATE TABLE IF NOT EXISTS ticket
            (id TEXT PRIMARY KEY, payload TEXT, error TEXT, owner TEXT, stage TEXT,
             tested TEXT, evidence TEXT, result TEXT)""")
        db.execute("CREATE TABLE IF NOT EXISTS active (slot INTEGER PRIMARY KEY, digest TEXT)")
        db.execute("""CREATE TABLE IF NOT EXISTS reviews(
            revision TEXT PRIMARY KEY, decision TEXT, reason TEXT, attempts INTEGER, retry_at REAL)""")
        return db

    def pending_functions(self):
        if not (self.directory/"queue.sqlite").exists():
            return set()
        with closing(self.db()) as db:
            return {r[0] for r in db.execute("""SELECT DISTINCT json_extract(payload,'$.manifest.function')
                FROM ticket WHERE stage IN ('queued','claimed','tested')""")}

    def resolve_reports(self,db,ticket,case):
        # Competing reports for the same blocked leaf are obsolete once its fixture is installed.
        db.execute("""UPDATE ticket SET stage='superseded',result=? WHERE id!=? AND stage='queued'
                     AND json_extract(payload,'$.manifest.function')=?""",
                   (json.dumps({"resolved_by":ticket}),ticket,case["manifest"]["function"]))

    def active(self):
        if not (self.directory/"queue.sqlite").exists():
            return None
        with closing(self.db()) as db:
            row=db.execute("SELECT digest FROM active WHERE slot=1").fetchone()
            return row[0] if row else None

    def report_blocker(self, manifest: dict, source: str) -> dict:
        """Solver: submit the exact failing leaf fixture request and its original Rust candidate."""
        payload=json.dumps(dict(manifest=manifest,source=source,base=self.active()),sort_keys=True)
        key=digest(payload.encode())
        with closing(self.db()) as db, db:
            existing=db.execute("SELECT stage FROM ticket WHERE id=?",(key,)).fetchone()
            if existing:
                return dict(ticket=key,stage=existing[0])
            try:
                self.project.create_fixture(**manifest)
            except ValueError as exc:
                error=str(exc)
            else:
                raise ValueError("Fixture creation succeeded; no reproduced authoring blocker")
            db.execute("INSERT INTO ticket(id,payload,error,stage) VALUES(?,?,?,'queued')",(key,payload,error))
        return dict(ticket=key,stage="queued",error=error)

    def claim_tooler(self, agent: str) -> dict:
        """Tooler: claim the oldest queued blocker or resume your existing claim."""
        if not agent.strip(): raise ValueError("Supply the assigned Tooler name")
        with closing(self.db()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row=db.execute("SELECT * FROM ticket WHERE owner=? AND stage IN ('claimed','tested') ORDER BY rowid LIMIT 1",(agent,)).fetchone()
            if not row:
                row=db.execute("SELECT * FROM ticket WHERE stage='queued' ORDER BY (length(json_extract(payload,'$.source'))>0) DESC,rowid DESC LIMIT 1").fetchone()
                if not row: return {}
                db.execute("UPDATE ticket SET owner=?,stage='claimed' WHERE id=?",(agent,row["id"]))
            case=json.loads(row["payload"])
            base=runner(self.project,case["base"]) if case["base"] else authored
            return dict(ticket=row["id"],error=row["error"],runner_source=Path(base.__file__).read_text(),**case)

    def dispatch_claim(self, ticket):
        """Claim the selected ticket and return the exact case, without another model turn."""
        with closing(self.db()) as db,db:
            db.execute("BEGIN IMMEDIATE")
            row=db.execute("SELECT * FROM ticket WHERE id=? AND stage IN ('queued','claimed')",(ticket,)).fetchone()
            if not row:
                return None
            owner=row["owner"] or "Tooler"
            db.execute("UPDATE ticket SET owner=?,stage='claimed' WHERE id=?",(owner,ticket))
            case=json.loads(row["payload"])
            path=self.directory/"releases"/str(case["base"])/"authored.py" if case["base"] else Path(authored.__file__)
            return dict(ticket=ticket,agent=owner,runner_path=str(path),error=row["error"],feedback=row["result"],**case)

    @staticmethod
    def review_key(row):
        case=json.loads(row["payload"])
        return digest(json.dumps([row["id"],row["tested"],case["base"]]).encode())

    def review_action(self,ticket):
        with closing(self.db()) as db,db:
            db.execute("BEGIN IMMEDIATE")
            row=db.execute("SELECT * FROM ticket WHERE id=? AND stage='tested'",(ticket,)).fetchone()
            if not row:
                return None
            case=json.loads(row["payload"])
            evidence=json.loads(row["evidence"])
            active=db.execute("SELECT digest FROM active WHERE slot=1").fetchone()
            base=active[0] if active else None
            if evidence.get("gate")!="native_profile" and base!=case["base"]:
                case["base"]=base
                payload=json.dumps(case,sort_keys=True)
                key=digest(payload.encode())
                db.execute("INSERT OR IGNORE INTO ticket(id,payload,error,stage) VALUES(?,?,?,'queued')",
                           (key,payload,row["error"]))
                db.execute("UPDATE ticket SET stage='superseded',result=? WHERE id=?",
                           (json.dumps({"retest":key}),ticket))
                return None
            key=self.review_key(row)
            review=db.execute("SELECT * FROM reviews WHERE revision=?",(key,)).fetchone()
            if review and review["decision"]=="changes":
                db.execute("UPDATE ticket SET stage='claimed',result=? WHERE id=?",(review["reason"],ticket))
                return None
            if review and review["retry_at"]>time.time():
                return None
            attempts=review["attempts"]+1 if review else 1
            db.execute("""INSERT INTO reviews VALUES(?,NULL,NULL,?,?)
                       ON CONFLICT(revision) DO UPDATE SET attempts=excluded.attempts,retry_at=excluded.retry_at""",
                       (key,attempts,time.time()+min(3600,60*2**min(attempts-1,6))))
            if review and review["decision"]=="approve":
                return dict(ship=row["tested"],ticket=ticket)
            native=evidence.get("gate")=="native_profile"
            path=self.directory/"releases"/row["tested"]/"authored.py"
            staged=path.read_bytes()
            if digest(staged)!=row["tested"]:
                raise ValueError("Tested runner digest changed")
            before="" if native else (self.directory/"releases"/base/"authored.py" if base else Path(authored.__file__)).read_text()
            diff="".join(difflib.unified_diff(before.splitlines(True),staged.decode().splitlines(True),
                                               fromfile="base",tofile="tested"))
            return dict(ticket=ticket,revision=key,tested=row["tested"],case=case,error=row["error"],
                        evidence=evidence,diff=diff,runner_path=str(path))

    def review_decision(self,ticket: str,revision: str,decision: str,reason: str) -> dict:
        """Record an independent approve or changes decision for the exact supplied revision."""
        if decision not in ("approve","changes") or not reason.strip():
            raise ValueError("Supply approve or changes and a reason")
        with closing(self.db()) as db,db:
            db.execute("BEGIN IMMEDIATE")
            row=db.execute("SELECT * FROM ticket WHERE id=?",(ticket,)).fetchone()
            if not row or row["stage"]!="tested" or self.review_key(row)!=revision:
                raise ValueError("Review revision changed")
            if not db.execute("UPDATE reviews SET decision=?,reason=?,retry_at=0 WHERE revision=? AND decision IS NULL",
                              (decision,reason,revision)).rowcount:
                prior=db.execute("SELECT decision FROM reviews WHERE revision=?",(revision,)).fetchone()
                if not prior or prior[0]!=decision:
                    raise ValueError("Revision unavailable or already decided")
        return dict(ticket=ticket,decision=decision)

    def tooler_status(self,ticket: str) -> dict:
        """Read a ticket, its tested digest, and the solver retry result."""
        with closing(self.db()) as db:
            row=db.execute("SELECT id,stage,owner,error,tested,evidence,result FROM ticket WHERE id=?",(ticket,)).fetchone()
            if not row: raise ValueError("Unknown ticket")
            return dict(row)

    def record_profile_retry(self, result):
        """Attach an actual verification run to its shipped profile ticket."""
        if not (self.directory/"queue.sqlite").is_file():
            return
        with closing(self.db()) as db,db:
            for row in db.execute("SELECT id,result FROM ticket WHERE stage='shipped'"):
                shipped=json.loads(row["result"])
                if (shipped.get("verdict")=="profile_registered" and
                    shipped.get("function")==result["function"] and shipped.get("revision")==result["revision"]):
                    shipped["solver_retry"]={k:result[k] for k in ("run","verdict","detail","source_sha256")}
                    db.execute("UPDATE ticket SET result=? WHERE id=?",(json.dumps(shipped),row["id"]))

    def test_tooler(self,ticket: str,agent: str,runner_source: str,negative: str) -> dict:
        """Test a trusted staged leaf runner, the unchanged solver case and a behavioral mutation."""
        from .cli import Project, initialize
        with closing(self.db()) as db, db:
            row=db.execute("SELECT * FROM ticket WHERE id=? AND owner=? AND stage IN ('claimed','tested')",(ticket,agent)).fetchone()
            if not row: raise ValueError("No active claim for this Tooler")
            case=json.loads(row["payload"])
            with tempfile.TemporaryDirectory(dir=self.directory) as tmp:
                root=Path(tmp)
                initialize(root,self.project.image)
                staged=Project(root)
                key=release(staged,runner_source)
                staged.leaf_release=key
                manifest=case["manifest"]
                fn=manifest["function"]
                brief=staged.create_fixture(**manifest)
                def check(fn,revision,src,expected):
                    result=staged.verify(fn,revision,src)
                    if result["verdict"]!=expected or (expected=="replay_failed" and "Mismatch at call" not in result["detail"]):
                        raise ValueError(f"Tooler gate failed: {result}")
                check(fn,brief["revision"],case["source"],"replay_passed")
                check(fn,brief["revision"],negative,"replay_failed")
                regressions=0
                for file in sorted((self.project.root/"fixtures").glob("*.json")):
                    spec=json.loads(file.read_text())
                    if spec.get("kind") or file.stem==fn: continue
                    args={k:spec[k] for k in manifest}
                    prior=staged.create_fixture(**args)
                    samples={}
                    for run in self.project.history(file.stem):
                        verdict=run["verdict"]
                        if verdict=="replay_passed" or (verdict=="replay_failed" and "Mismatch at call" in run["detail"]):
                            samples[verdict]=run
                    for verdict,run in samples.items():
                        path=self.project.root/"runs"/file.stem/run["run"]/"candidate.rs"
                        check(file.stem,prior["revision"],path.read_text(),verdict)
                        regressions+=1
            release(self.project,runner_source)
            evidence=dict(regression_cases=regressions,solver="passed",mutation="rejected")
            db.execute("UPDATE ticket SET stage='tested',tested=?,evidence=? WHERE id=? AND stage IN ('claimed','tested')",
                       (key,json.dumps(evidence),ticket))
        return dict(ticket=ticket,digest=key,**evidence)

    def test_native_profile(self,ticket: str,agent: str,runner_source: str,negative: str) -> dict:
        """Gate a pinned profile for a blocker reported before a candidate existed."""
        from .cli import Project, initialize
        with closing(self.db()) as db,db:
            row=db.execute("SELECT * FROM ticket WHERE id=? AND owner=? AND stage IN ('claimed','tested')",
                           (ticket,agent)).fetchone()
            if not row:
                raise ValueError("No active claim for this Tooler")
            case=json.loads(row["payload"])
            if case["source"]:
                raise ValueError("Use the solver candidate regression gate for a ticket with source")
            fn=case["manifest"]["function"]
            with tempfile.TemporaryDirectory(dir=self.directory) as tmp:
                root=Path(tmp)
                initialize(root,self.project.image)
                staged=Project(root)
                key=release(staged,runner_source)
                brief=staged.register_profile(fn,key)
                spec=staged.custom(fn)
                if spec["size"]!=case["manifest"]["size"]:
                    raise ValueError("The staged profile must exercise the full reported body")
                rejected=staged.verify(fn,brief["revision"],negative)
                if rejected["verdict"]!="replay_failed" or "mismatch" not in rejected["detail"].lower():
                    raise ValueError(f"Behavioral negative control failed: {rejected}")
            release(self.project,runner_source)
            evidence=dict(gate="native_profile",function=fn,body_bytes=spec["size"],
                          smoke="passed",negative_verdict=rejected["verdict"],negative_detail=rejected["detail"])
            db.execute("UPDATE ticket SET tested=?,stage='tested',evidence=? WHERE id=?",(key,json.dumps(evidence),ticket))
        return dict(digest=key,**evidence)

    def ship_tooler(self,ticket: str,reviewer: str,approved_digest: str) -> dict:
        """Reviewer: promote the reviewed digest and retry the saved solver operation locally."""
        with closing(self.db()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row=db.execute("SELECT * FROM ticket WHERE id=?",(ticket,)).fetchone()
            if not row or row["tested"]!=approved_digest or not reviewer.strip() or reviewer==row["owner"]:
                raise ValueError("A distinct reviewer must approve the tested digest")
            decision=db.execute("SELECT decision FROM reviews WHERE revision=?",(self.review_key(row),)).fetchone()
            if not decision or decision[0]!="approve":
                raise ValueError("Local shipment requires approval for this tested revision")
            if row["stage"]=="shipped": return json.loads(row["result"])
            if row["stage"]!="tested": raise ValueError("Runner has not passed staging")
            case=json.loads(row["payload"])
            evidence=json.loads(row["evidence"])
            if evidence.get("gate")=="native_profile":
                fn=case["manifest"]["function"]
                brief=self.project.register_profile(fn,approved_digest)
                result=dict(function=fn,revision=brief["revision"],reviewer=reviewer,release=approved_digest,
                            verdict="profile_registered",solver_retry="pending")
                db.execute("UPDATE ticket SET stage='shipped',result=? WHERE id=?",(json.dumps(result),ticket))
                self.resolve_reports(db,ticket,case)
                return result
            if self.active()!=case["base"]:
                raise ValueError("Active runner changed; refile against the new release")
            from .cli import Project
            retry=Project(self.project.root)
            retry.leaf_release=approved_digest
            brief=retry.create_fixture(**case["manifest"])
            result=retry.verify(brief["function"],brief["revision"],case["source"])
            if result["verdict"]!="replay_passed": raise ValueError(f"Solver retry failed: {result}")
            result.update(reviewer=reviewer,release=approved_digest)
            db.execute("INSERT OR REPLACE INTO active VALUES(1,?)",(approved_digest,))
            db.execute("UPDATE ticket SET stage='shipped',result=? WHERE id=?",(json.dumps(result),ticket))
            self.resolve_reports(db,ticket,case)
            return result
