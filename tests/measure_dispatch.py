"""Compare equal UTC windows using only this project's worker IDs and first passes."""
import argparse
from collections import Counter
from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sqlite3
import statistics

from decomp_rust.work import WorkLog


def sessions(root,start,end):
    ids=dict(WorkLog(root).sessions())
    home=Path(os.environ.get("CODEX_HOME",Path.home()/".codex"))
    day=datetime.fromtimestamp(start,timezone.utc)
    while day.date()<=datetime.fromtimestamp(end,timezone.utc).date():
        for path in (home/"sessions"/day.strftime("%Y/%m/%d")).glob("rollout-*.jsonl"):
            agent=ids.get(path.stem[-36:])
            if not agent or path.stat().st_mtime<start:
                continue
            usage=None
            launched=False
            with path.open("rb") as stream:
                for line in stream:
                    if not any(key in line for key in (b'"session_meta"',b'"token_count"')):
                        continue
                    try:
                        event=json.loads(line)
                    except ValueError:
                        continue
                    stamp=datetime.fromisoformat(event["timestamp"].replace("Z","+00:00")).timestamp()
                    if stamp>=end:
                        break
                    if event["type"]=="session_meta":
                        if stamp<start:
                            break
                        launched=True
                    item=event["payload"]
                    if item.get("type")=="token_count" and item.get("info"):
                        usage=item["info"]["total_token_usage"]
            if launched:
                yield agent,usage
        day+=timedelta(days=1)


def measure(root,start,seconds=300):
    end=start+seconds
    workers={}
    for slot,usage in sessions(root,start,end):
        totals=workers.setdefault(slot,Counter())
        totals["sessions"]+=1
        if not usage:
            totals["unreported"]+=1
            continue
        totals["input"]+=usage["input_tokens"]
        totals["cached"]+=usage.get("cached_input_tokens",0)
        totals["uncached"]+=usage["input_tokens"]-usage.get("cached_input_tokens",0)
        totals["output"]+=usage["output_tokens"]
    passes={}
    with closing(sqlite3.connect((root/"project.sqlite").as_uri()+"?mode=ro",uri=True)) as db:
        for fn,agent,record in db.execute("""SELECT name,agent,result FROM builds b
             WHERE finished>=? AND finished<? AND verdict='replay_passed'
             AND NOT EXISTS (SELECT 1 FROM builds older WHERE older.name=b.name
                 AND older.verdict='replay_passed' AND older.finished<?)
             ORDER BY finished,run""",(start,end,start)):
            result=json.loads(record)
            passes.setdefault(fn,dict(agent=agent,origin=result.get("origin"),
                instructions=result.get("instructions"),run=result["run"]))
    sizes=[r["instructions"] for r in passes.values() if r["instructions"] is not None]
    solved=sum(r["agent"].startswith("solver-") and r["origin"]=="solver" for r in passes.values())
    totals=sum(workers.values(),Counter())
    return dict(start=datetime.fromtimestamp(start,timezone.utc).isoformat(),seconds=seconds,
        matches=len(passes),solver_matches=solved,instructions=sum(sizes),
        median_instructions=statistics.median(sizes) if sizes else None,
        range=[min(sizes),max(sizes)] if sizes else [],tokens=totals,
        per_match={k:round(totals[k]/len(passes),1) for k in ("uncached","output")} if passes else {},
        workers=workers,passes=passes)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root",type=Path)
    parser.add_argument("starts",type=float,nargs="+",help="UTC Unix start timestamps")
    parser.add_argument("--seconds",type=int,default=300)
    args=parser.parse_args()
    print(json.dumps([measure(args.root.resolve(),start,args.seconds) for start in args.starts],indent=2))
