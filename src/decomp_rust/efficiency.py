"""Project-local scheduling and measurements, independent of model providers."""
from collections import defaultdict
from contextlib import closing
import json
import re
import time

from . import library


def cluster(rows):
    groups=defaultdict(set)
    items=[]
    for ticket,stage,owner,error,fn,method in rows:
        reason=(error or "unknown").strip().splitlines()[-1] if (error or "").strip() else "unknown"
        # Keep distinct import targets separate. A contract for one import
        # cannot establish the behavior of another import.
        symbol=re.search(r"func_[0-9A-Fa-f]{8}",reason) if "External import" in reason else None
        reason=re.sub(r"func_[0-9a-fA-F]+|0x[0-9a-fA-F]+|\b\d+\b","#",reason)
        reason=re.sub(r"\s+"," ",reason)[:120]
        key=(method or "create_fixture")+" · "+reason+(" "+symbol[0] if symbol else "")
        if stage in ("claimed","queued","tested"):
            groups[key].add(fn)
        items.append(dict(id=ticket,stage=stage,owner=owner,category=key,function=fn))
    for item in items:
        item["affected"]=len(groups[item["category"]])
    return sorted(items,key=lambda item:-item["affected"])


def cost(row,rates):
    a,b,c=rates[row["model"]]
    return (max(0,row["input"]-row["cached"])*a+row["cached"]*b+row["output"]*c)/1e6


def route(summary,roster,default,effort,supported):
    """Require evidence for at least two roster choices. Include failed sessions in cost."""
    models={m for k,m in roster.items() if k.startswith("solver-") and m}
    stats=defaultdict(lambda:[0,0,0])
    priced=models<=summary["rates"].keys()
    for r in summary["totals"]:
        if r["agent"].startswith("solver-") and r["model"] in models and r["effort"]==effort:
            row=stats[r["model"]]
            row[0]+=r["functions"]
            row[1]+=r["sessions"]
            row[2]+=cost(r,summary["rates"]) if priced else r["input"]+r["output"]
    choices={m:c/n for m,(n,s,c) in stats.items() if n>=3 and s>=2 and effort in supported.get(m,[effort])}
    return min(choices,key=choices.get) if len(choices)>1 else default


def metrics(root,summary,now=None):
    if not (root/"project.sqlite").exists():
        return {}
    cutoff=(now or time.time())-3600
    with closing(library.connect(root)) as db:
        rows=db.execute("""SELECT name,finished,verdict,json_extract(result,'$.origin'),
            json_extract(result,'$.instructions'),json_extract(result,'$.compile_ms'),
            json_extract(result,'$.replay_ms'),json_extract(result,'$.cache_hit')
            FROM builds ORDER BY finished,run""").fetchall()
        counts=dict(db.execute("""SELECT name,length(assembly)-length(replace(assembly,char(10),''))+1
            FROM symbols WHERE name IN (SELECT DISTINCT name FROM builds)"""))
    seen=set()
    passed=set()
    recent=ins=first=local=repairs=0
    for name,when,verdict,origin,size,*_ in rows:
        if verdict in ("replay_passed","binary_verified") and name not in passed:
            first+=int(name not in seen)
            passed.add(name)
            if when>=cutoff:
                recent+=1
                ins+=size or counts.get(name,0)
            local+=int(origin in ("family","pattern","repair","recovery"))
            repairs+=int(origin=="repair")
        seen.add(name)
    def mean(i):
        values=[r[i] for r in rows if r[i] is not None]
        return round(sum(values)/len(values),1) if values else None
    def pct(n,d):
        return round(100*n/d,1) if d else None
    totals=summary["totals"]
    billed={r["function"] for r in summary["completed"]}
    tokens=sum(r["input"]+r["output"] for r in totals)
    priced=all(r["model"] in summary["rates"] for r in totals)
    spend=sum(cost(r,summary["rates"]) for r in totals) if priced else None
    path=root/"tooler/last-queue-check.json"
    sweep=json.loads(path.read_text()) if path.exists() else {}
    return dict(hour=recent,instructions=ins,first=pct(first,len(seen)),local=pct(local,len(passed)),
                repairs=repairs,compile=mean(5),replay=mean(6),cache=pct(sum(bool(r[7]) for r in rows),
                sum(r[7] is not None for r in rows)),tokens=round(tokens/len(billed)) if billed else None,
                cost=round(spend/len(billed),4) if billed and priced else None,
                checked=sweep.get("checked",0),unblocked=len(sweep.get("unblocked",[])))
