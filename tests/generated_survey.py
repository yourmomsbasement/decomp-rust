"""Measure automatic fixture admission using archived declines on a temporary copy."""
from collections import Counter
from contextlib import closing
from pathlib import Path
import sys
import tempfile

from unicorn import UcError
from decomp_rust import acceleration, dispatch, generated, generated_runner
from decomp_rust.cli import Project
from decomp_rust.team import WorkBoard
from routing_batch import snapshot

PREFIXES=("Branch-dependent","Indirect helper","Unsupported live-in xmm",
          "unicorn.unicorn_py3.unicorn.UcError: Invalid memory read")


def survey(p):
    counts=Counter()
    candidates=[]
    with closing(WorkBoard(p.root).connect()) as db:
        for name,size,error in db.execute("""SELECT name,size,error FROM preflight JOIN inventory_check USING(name)
                                       WHERE error IS NOT NULL ORDER BY name"""):
            category=next((s for s in PREFIXES if error.startswith(s)),None)
            if not category or (p.root/"fixtures"/(name+".json")).exists():
                continue
            counts[category]+=1
            try:
                generated_runner.execute(p.data,generated.plan(p.data,name,size))
            except (ValueError,UcError):
                continue
            candidates.append((name,size,category))
    def probe(row):
        name,size,category=row
        revision,error=dispatch.probe(p,(name,size))
        if not revision:
            print(name,error,flush=True)
        elif p.custom(name)["kind"]=="generated":
            return category
    admitted=Counter(acceleration.POOL.map(probe,candidates))
    for key in counts:
        print(key,admitted[key],"/",counts[key])
    print("Reference coverage",len(candidates),"Generated registrations",sum(admitted[k] for k in counts),
          "Screened",sum(counts.values()))


if __name__=="__main__":
    with tempfile.TemporaryDirectory() as tmp:
        survey(snapshot(Project(Path(sys.argv[1])),Path(tmp)))
