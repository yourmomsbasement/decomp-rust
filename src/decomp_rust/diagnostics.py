"""Small ticket-local failure reports that survive MCP exception masking."""
from contextlib import closing
from functools import wraps
import json
import re
import sqlite3
import subprocess
import time
import traceback


def latest(db,ticket):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE name='tool_diagnostics'").fetchone():
        return None
    row=db.execute("SELECT report FROM tool_diagnostics WHERE ticket=?",(ticket,)).fetchone()
    return json.loads(row[0]) if row else None


def describe(exc,method,root):
    frames=traceback.extract_tb(exc.__traceback__)
    location=next((f for f in reversed(frames) if f.filename.endswith("authored.py")),frames[-1])
    detail=str(exc).strip() or type(exc).__name__
    stage="runner"
    if isinstance(exc,SyntaxError):
        detail=f"Line {exc.lineno}, column {exc.offset}: {exc.msg} {(exc.text or '').strip()}"
        stage="syntax"
    elif isinstance(exc,FileNotFoundError) and exc.filename=="rustc":
        stage="Rust compilation"
        detail+=". Use os.environ.get('RUSTC','rustc') for the configured compiler. The app builds the supplied candidates."
    elif "ABI correction" in detail:
        stage="ABI correction"
    elif isinstance(exc,subprocess.CalledProcessError):
        detail=str(exc.stderr or exc.stdout or detail)
        stage="subprocess"
    elif method in ("runner_lines","lookup") or detail.startswith(("Edit ","Supply a runner")):
        stage="request"
    elif "Reference smoke" in detail:
        stage="reference replay"
    elif "negative control" in detail.lower() or "mutation" in detail.lower() or "expected replay_failed" in detail:
        stage="negative control"
    elif "compile_failed" in detail:
        stage="Rust compilation"
    elif "replay_failed" in detail or "gate failed" in detail or "Saved caller failed" in detail:
        stage="candidate replay"
    elif "claim" in detail.lower() or "profile with" in detail or "ticket with source" in detail:
        stage="ticket"
    elif location.name in ("validate","make_spec","create_fixture","register_profile"):
        stage="fixture validation"
    detail=detail.replace(str(root),"<project>").replace("\\n","\n")
    detail=re.sub(r"\x1b\[[0-9;]*m","",detail)
    if len(detail)>1250:
        detail=detail[:380]+" … "+detail[-850:]
    return dict(ok=False,tool=method,stage=stage,error=detail,exception=type(exc).__name__,
                where=f"{location.filename.rsplit('/',1)[-1]}:{location.lineno} ({location.name})")


def guarded(service,ticket,method):
    @wraps(method)
    def call(*args,**kwargs):
        try:
            result=method(*args,**kwargs)
        except Exception as exc:
            report=describe(exc,method.__name__,service.project.root)
            if method.__name__.startswith("test_"):
                try:
                    with closing(service.db()) as db,db:
                        db.execute("""CREATE TABLE IF NOT EXISTS tool_diagnostics(
                            ticket TEXT PRIMARY KEY, checked REAL, report TEXT)""")
                        old=latest(db,ticket)
                        report["consecutive"]=1+(old.get("consecutive",1) if old and old["error"]==report["error"] else 0)
                        db.execute("INSERT OR REPLACE INTO tool_diagnostics VALUES(?,?,?)",
                                   (ticket,time.time(),json.dumps(report)))
                except sqlite3.Error:
                    report["saved"]=False
            return report
        if method.__name__.startswith("test_"):
            return dict(result,ok=True)
        return result
    return call
