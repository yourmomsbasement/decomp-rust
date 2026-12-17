"""Bound automatic solver work using provider usage events for this launch only."""
from contextlib import closing
from pathlib import Path
import json
import os
import re
import signal
import time

from . import library


def limits(instructions):
    if instructions<=16:
        return dict(attempts=2,uncached=14000,output=2200)
    if instructions<=64:
        return dict(attempts=3,uncached=26000,output=4500)
    if instructions<=200:
        return dict(attempts=4,uncached=48000,output=9000)
    return dict(attempts=6,uncached=96000,output=18000)


def exceeded(usage,cap):
    return (usage["input_tokens"]-usage.get("cached_input_tokens",0)>=cap["uncached"]
            or usage["output_tokens"]>=cap["output"])


def hold(project,fn):
    with closing(library.connect(project.root)) as db,db:
        previous=db.execute("SELECT reason FROM holds WHERE name=? AND release IS ?",(fn,project.tooler.active())).fetchone()
        stage="pause" if previous else "retry"
        db.execute("INSERT OR REPLACE INTO holds VALUES(?,?,?)",(fn,stage,project.tooler.active()))
    return stage


class Meter:
    def __init__(self,root,slot,packets,offset):
        self.log=root/(slot+"-session.log")
        self.offset=offset
        self.targets=[p["function"] for p in packets]
        self.cap={k:sum(p["budget"][k] for p in packets) for k in ("uncached","output")}
        self.path=None
        self.cursor=0

    def usage(self):
        if not self.path:
            with self.log.open("rb") as stream:
                stream.seek(self.offset)
                match=re.search(rb"^session id: ([0-9a-f-]{36})$",stream.read(65536),re.M)
            if not match:
                return
            home=Path(os.environ.get("CODEX_HOME",Path.home()/".codex"))
            for day in (time.time(),time.time()-86400):
                folder=home/"sessions"/time.strftime("%Y/%m/%d",time.gmtime(day))
                self.path=next(folder.glob("rollout-*-"+match[1].decode()+".jsonl"),None)
                if self.path:
                    break
            if not self.path:
                return
        usage=None
        with self.path.open("rb") as stream:
            stream.seek(self.cursor)
            for line in stream:
                if not line.endswith(b"\n"):
                    break
                self.cursor+=len(line)
                if b'"token_count"' in line:
                    event=json.loads(line)["payload"]
                    if event.get("type")=="token_count" and event.get("info"):
                        usage=event["info"]["total_token_usage"]
        return usage

    def watch(self,app,slot,proc):
        while proc.poll() is None and not app.team_stop.wait(0.5):
            try:
                usage=self.usage()
            except (OSError,ValueError,KeyError):
                continue
            if not usage or not exceeded(usage,self.cap):
                continue
            with app.lock:
                if app.team_stop.is_set() or proc.poll() is not None or app.workers[slot][0] is not proc:
                    return
                app._signal_group(proc.pid,signal.SIGTERM)
                app._finish_stop([proc.pid])
                note=f"Session budget reached ({usage['input_tokens']-usage.get('cached_input_tokens',0)} uncached input, {usage['output_tokens']} output)."
                try:
                    app.board.finish_slice(slot,note,self.targets)
                except ValueError:
                    return  # The worker has already released this slice.
                status=app.project.status()
                for fn in self.targets:
                    if not status.get(fn,{}).get("verified_runs") and fn not in app.project.tooler.pending_functions():
                        hold(app.project,fn)
                        library.add_note(app.root,fn,slot,note)
                return
