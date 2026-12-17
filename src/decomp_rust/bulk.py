"""Stage a Tooler revision against independent tickets without changing the live queue."""
import json

from . import efficiency, preflight_queue


def grouped(db):
    errors={}
    if db.execute("SELECT 1 FROM sqlite_master WHERE name='recovery'").fetchone():
        errors=dict(db.execute("SELECT name,json_extract(outcome,'$.errors[0]') FROM recovery"))
    items=efficiency.cluster((ticket,stage,owner,error if method=="preflight" else errors.get(fn) or error,fn,method)
        for ticket,stage,owner,error,fn,method in db.execute("""SELECT id,stage,owner,error,
        json_extract(payload,'$.manifest.function'),json_extract(payload,'$.method')
        FROM ticket ORDER BY rowid DESC"""))


    if db.execute("SELECT 1 FROM sqlite_master WHERE name='preflight_members'").fetchone():
        counts=dict(db.execute("SELECT ticket,count(*) FROM preflight_members GROUP BY ticket"))
        families=dict(db.execute("SELECT id,json_extract(payload,'$.category') FROM ticket WHERE stage IN ('claimed','queued','tested') AND json_extract(payload,'$.category') LIKE 'family:%'"))
        for item in items:
            if item["id"] in families:
                item["family_size"]=counts.get(item["id"],0)
                item["family"]=families[item["id"]]
            if item["id"] in counts:
                item["affected"]=counts[item["id"]]
    if db.execute("SELECT 1 FROM sqlite_master WHERE name='tool_diagnostics'").fetchone():
        failures=dict(db.execute("SELECT ticket,report FROM tool_diagnostics"))
        for item in items:
            if item["stage"]=="claimed" and item["id"] in failures:
                item["diagnostic"]=json.loads(failures[item["id"]])
    return sorted(items,key=lambda item:-item["affected"])


def peers(db,ticket):
    members=preflight_queue.members(db,ticket)
    if members:
        root=db.execute("SELECT json_extract(payload,'$.manifest.function') FROM ticket WHERE id=?",(ticket,)).fetchone()[0]
        return [dict(function=name,size=size,preflight=True) for name,size in members if name!=root]
    items=grouped(db)
    target=next((item for item in items if item["id"]==ticket),None)
    if not target:
        return []
    protected={item["function"] for item in items if item["stage"] in ("claimed","tested")}
    return [item for item in items if item["category"]==target["category"]
            and item["stage"]=="queued" and item["function"] not in protected]


def stage(db,ticket,staged,*,native=False):
    """No peer can grant a pass for another symbol, even for identical assembly."""
    results={}
    for item in peers(db,ticket):
        name=item["function"]
        if results.get(name)=="replay_passed":
            continue
        if item.get("preflight"):
            case=dict(method="preflight",manifest=dict(function=name,size=item["size"]),source="")
        else:
            case=json.loads(db.execute("SELECT payload FROM ticket WHERE id=?",(item["id"],)).fetchone()[0])
        manifest=case["manifest"]
        try:
            if native:
                brief=staged.register_profile(name,staged.leaf_release)
                expected=manifest.get("size") or manifest.get("routines",{}).get(name,{}).get("size")
                if staged.profile(name)["size"]!=expected:
                    raise ValueError("Profile body size mismatch")
            elif case.get("method","create_fixture")=="create_fixture":
                brief=staged.create_fixture(**manifest)
            else:
                results[name]="needs another engine"
                continue
            if case["source"]:
                results[name]=staged._verify(name,brief["revision"],case["source"],origin="bulk")["verdict"]
            else:
                results[name]="fixture_registered"
        except (ValueError,TypeError,KeyError,OSError) as exc:
            results[name]=str(exc).strip().splitlines()[-1][:140] if str(exc).strip() else "declined"
    return results
