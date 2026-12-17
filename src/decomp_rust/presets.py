"""Project-specific provider credentials kept outside the project and its logs."""
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
import uuid
from . import providers

DEFAULTS={"claude":"","agy":"","openrouter":"https://openrouter.ai/api/v1","ollama":"http://127.0.0.1:11434/v1","api":""}

def path(root):
    directory=Path(os.getenv("XDG_CONFIG_HOME") or Path.home()/".config")/"decomp-rust"
    return directory/(hashlib.sha256(str(root.resolve()).encode()).hexdigest()+".json")

def read(root):
    file=path(root)
    return json.loads(file.read_text()) if file.exists() else {}

def public(root):
    return {i:dict(name=p["name"],kind=p["kind"],model=p["model"],base=p["base"],has_key=bool(p["key"]))
            for i,p in read(root).items()}

def resolve(root,value):
    if not value.startswith("preset:"):return value,None
    item=read(root).get(value[7:])
    if not item:raise ValueError("Select an existing model preset")
    return item["kind"]+":"+item["model"],item

def update(root,data,assigned):
    if not isinstance(data,dict) or not all(isinstance(v,str) for v in data.values()):
        raise ValueError("Invalid preset")
    items=read(root)
    uid=data.get("id","")
    if uid and uid not in items:raise ValueError("Preset no longer exists")
    old=items.get(uid,{})
    if data.get("action")=="delete":
        if "preset:"+uid in assigned:raise ValueError("Reassign this preset and save the team before deleting it")
        if not old:raise ValueError("Select a preset")
        del items[uid]
    else:
        name,kind,model,base=(data.get(k,"").strip() for k in ("name","kind","model","base"))
        if not name or len(name)>60 or kind not in DEFAULTS:raise ValueError("Enter a preset name and provider")
        if any(i!=uid and p["name"].casefold()==name.casefold() for i,p in items.items()):
            raise ValueError("Choose a unique preset name")
        if kind!="api" and kind!="ollama":base=DEFAULTS[kind]
        base=base.rstrip("/")
        key=data.get("key","").strip()
        if key and not re.fullmatch(r"[!-~]{1,4096}",key):raise ValueError("Invalid API key")
        if not key and old.get("key") and data.get("clear")!="yes":
            if (kind,base)!=(old["kind"],old["base"]):
                raise ValueError("Enter a new key or clear the stored key when changing endpoints")
            key=old["key"]
        item=dict(name=name,kind=kind,model=model,base=base,key=key)
        providers.validate(kind+":"+model,item)
        items[uid or uuid.uuid4().hex]=item
    file=path(root)
    file.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=file.parent,mode="w",delete=False) as tmp:
        json.dump(items,tmp)
    os.replace(tmp.name,file)
