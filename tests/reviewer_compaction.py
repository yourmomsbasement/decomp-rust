"""Measure actual saved review cases without requesting new model decisions."""
from pathlib import Path
import difflib,json,sys,sqlite3
from decomp_rust.review_prompt import peer_summary,prompt
from decomp_rust.tooler import Tooler
root=Path(sys.argv[1]).resolve()/"tooler"
db=sqlite3.connect((root/"queue.sqlite").as_uri()+"?mode=ro",uri=True)
db.row_factory=sqlite3.Row
peers={f"func_{i:08X}":f"Unrelated shape func_{i:08X}" for i in range(1300)}
extra=dict(func_0000ABCD="fixture_registered",func_0000AAAB="replay_passed",
           func_0000AABC="replay_failed",func_0000ABAC="candidate size mismatch")
summary=peer_summary({**peers,**extra})
assert summary["individual"]==extra and summary["declined"][0]["count"]==1300
before=after=count=0
for row in db.execute("SELECT * FROM ticket WHERE tested IS NOT NULL AND json_extract(evidence,'$.gate')='native_profile'"):
    path=root/"releases"/row["tested"]/"authored.py"
    if not path.exists():continue
    diff="".join(difflib.unified_diff([],path.read_text().splitlines(True),fromfile="base",tofile="tested"))
    packet=dict(ticket=row["id"],revision=Tooler.review_key(row),tested=row["tested"],
                case=json.loads(row["payload"]),error=row["error"],evidence=json.loads(row["evidence"]),
                diff=diff,runner_path=str(path))
    old=json.dumps(packet,indent=2)
    compact=prompt(packet)
    assert compact.endswith(diff) and packet["revision"] in compact
    assert json.dumps(packet,indent=2)==old
    header=json.loads(compact.split("\nTested diff\n")[0].split("\n",1)[1])
    assert header["case"]==packet["case"]
    for k,v in packet["evidence"].items():
        if k!="bulk":assert header["evidence"][k]==v
    if len(packet["evidence"].get("bulk",{}))>=500:
        count+=1
        before+=len(old.encode())
        after+=len(compact.encode())
print(count,before,after,round(100*(1-after/before),1) if before else None)
