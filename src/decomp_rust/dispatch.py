"""Local admission control for automatic assignments. Never award credit for a smoke test."""
from collections import Counter
from contextlib import closing
from pathlib import Path
import hashlib
import json
import time

from . import generated, generated_runner, acceleration, library, routing, recursive_abi, routed_fixture, boundaries, abi_runner


def version(project, db):
    digest=hashlib.sha256(str((project.tooler.active(),tuple(db.execute(
        "SELECT stamp FROM inventory_version").fetchone()))).encode())
    for file in (__file__,generated.__file__,generated_runner.__file__,routing.__file__,boundaries.__file__,recursive_abi.__file__,
                 abi_runner.__file__,routed_fixture.__file__,routed_fixture.scalar.__file__,
                 routing.call_fixture.__file__,routing.internal_fixture.__file__,routing.patterns.__file__):
        digest.update(Path(file).read_bytes())
    return digest.hexdigest()


def prepare(project,name,size):
    try:
        return standard(project,name,size)
    except ValueError as exc:
        if not size or (project.root/"fixtures"/(name+".json")).exists():
            raise
        if not any(reason in str(exc) for reason in ("Branch-dependent","Indirect helper",
                "Unsupported live-in xmm","Multiple return","Unresolved branch","Return convention",
                "Unconfirmed memory","UC_ERR_READ_UNMAPPED","UC_ERR_INSN_INVALID")):
            raise
        plan=generated.plan(project.data,name,size)
        return project.register(name,plan,generated_runner)


def standard(project,name,size):
    """Use the real isolated reference judge. Project.register publishes only on success."""
    from .cli import CASES
    if name in CASES or (project.root/"fixtures"/(name+".json")).is_file():
        return project.brief(name)
    if size is None:
        raise ValueError("No confirmed body size")
    hint=routing.route(project,name,size)
    engine=hint["engine"]
    if engine=="manual":
        raise ValueError(hint["reason"])
    if engine=="large_simd":
        return project.create_large_fixture(name)
    if engine=="leaf":
        return project.create_fixture(**routing.patterns.infer(project.data,name,size)[0])
    if engine=="direct_calls":
        return project.create_call_fixture(name,size,65536,{n:"fill" for n in hint["helpers"]})
    if engine=="internal_calls":
        return project.create_internal_fixture(name,size,65536,hint["internal_sizes"])
    # Do not invent an extern declaration or silently ignore an unknown return.
    # Use the same bottom-up register proof as the recursive replay engine.
    infos,_,refs,extent,_=routing.graph(project,name,"",{},hint=True)
    routines,proof=recursive_abi.resolve(project.data,name,infos,{})
    args=routines[name]["args"]
    stride=(max(8192,extent)+4095)&~4095
    cases=routing.integer_cases(args,stride,[])
    bindings={f"D_{addr:08X}":addr for addr in refs if addr!=0xd9de00}
    span=max(1,args.count("ptr"))*stride
    if len(routines)>1 or any(abi_runner.RELRO[0]<=addr<abi_runner.RELRO[1] for addr in refs) or any(
            op.mnemonic.startswith("v") for op in boundaries.inspect(project.data,name,size)[2]):
        spec=abi_runner.manifest(project.data,name,routines,span,cases,bindings,proof)
    else:
        spec=routed_fixture.make(project.data,name,routines,span,cases,bindings)
    return project.register(name,spec,project.runner(spec))


def probe(project,item):
    name,size=item
    try:
        brief=prepare(project,name,size)
        return brief["revision"],None
    except (ValueError,KeyError,TypeError,OSError) as exc:
        return None,(str(exc).strip().splitlines() or ["Preflight declined"])[-1][:240]


def rank(project,db,available,impact,prior,families):
    """Smooth family pass rates toward a small prior, and retain a dependency bonus."""
    db.execute("""CREATE TABLE IF NOT EXISTS preflight(
        name TEXT PRIMARY KEY, version TEXT, checked REAL, revision TEXT, error TEXT)""")
    stamp=version(project,db)
    declined={n for n, in db.execute("SELECT name FROM preflight WHERE version=? AND error IS NOT NULL",(stamp,))}
    with closing(library.connect(project.root)) as store:
        shapes=dict(store.execute("SELECT name,signature FROM shapes"))
        history=list(store.execute("""SELECT name,max(verdict='replay_passed'),count(*)
            FROM builds GROUP BY name"""))
        blocked=project.tooler.pending_functions()
        family=dict(store.execute("SELECT name,family FROM symbols"))
    families.update(shapes)
    wins,seen,tries=Counter(),Counter(),{}
    for n,passed,count in history:
        key=shapes.get(n,family.get(n,n))
        wins[key]+=passed
        seen[key]+=1
        tries[n]=count
    for n in (blocked|declined)-tries.keys():
        seen[shapes.get(n,family.get(n,n))]+=1

    def score(item):
        n,size=item
        key=shapes.get(n,family.get(n,n))
        rate=(wins[key]+2)/(seen[key]+4)
        return (n in prior, -(rate + (0.6 if size is None else 0)
                + min(impact.get(n,0),8)*0.025 - min(size or 0,512)/1024
                - min(tries.get(n,0),4)*0.08), prior.get(n,0),n)
    return stamp,sorted((item for item in available if item[1] is None or item[0] not in declined),key=score)


def screen(project,db,available,impact,prior,families,slots):
    if not slots:
        return []
    stamp,ordered=rank(project,db,available,impact,prior,families)
    ready=[]
    # Limit work per scheduling tick. Permanent declines are reconsidered on
    # inventory, runner or release changes. Transient failures are never cached.
    for i in range(0,min(len(ordered),32),4):
        batch=ordered[i:i+4]
        for item,(revision,error) in zip(batch,acceleration.POOL.map(lambda pair:probe(project,pair),batch)):
            if not error:
                ready.append(item)
            elif any(word in error.lower() for word in ("timeout","timed out","space left","temporarily","locked","permission denied")):
                continue
            db.execute("INSERT OR REPLACE INTO preflight VALUES(?,?,?,?,?)",
                       (item[0],stamp,time.time(),revision,error))
        if len(ready)>=slots:
            break
    from . import preflight_queue
    preflight_queue.sync(project,db,stamp)
    return ready
