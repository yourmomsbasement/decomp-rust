"""Project-local snapshot of the C judge's accepted sources and build evidence."""
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import tempfile
from contextlib import closing

FILE = "c-matches.sqlite"


def import_catalog(project, database, slug):
    with closing(sqlite3.connect(database.resolve().as_uri()+"?mode=ro", uri=True)) as source:
        source.row_factory = sqlite3.Row
        source.execute("BEGIN")
        record = source.execute("SELECT * FROM projects WHERE slug=?", (slug,)).fetchone()
        if record is None:
            raise ValueError("Unknown C project")
        root = Path(record["root"])
        config = json.loads(record["config"])
        image_hash = hashlib.sha1(project.data).hexdigest()
        manifest = json.loads((root/"config/eboot/functions.json").read_text())
        if manifest["sha1"] != image_hash or config["program_sha1"] != image_hash:
            raise ValueError("C and Rust projects must use the same retail build")
        with tempfile.TemporaryDirectory(dir=project.root) as tmp:
            dest = Path(tmp)/FILE
            with closing(sqlite3.connect(dest)) as out, out:
                out.executescript("""
                    CREATE TABLE symbols(address INTEGER PRIMARY KEY, name TEXT UNIQUE, size INTEGER);
                    CREATE TABLE matches(name TEXT PRIMARY KEY, unit TEXT, source TEXT, evidence TEXT);
                    CREATE TABLE build(file TEXT PRIMARY KEY, content TEXT);
                """)
                out.executemany("INSERT INTO symbols VALUES(?,?,?)",
                                ((f["addr"],f["name"],f["size"]) for fs in manifest["units"].values() for f in fs))
                for file in ("build.ninja","tools/compiler_units.json","tools/compilers.json","tools/compile.py"):
                    path = root/file
                    if path.exists():
                        out.execute("INSERT INTO build VALUES(?,?)",(file,path.read_text()))
                for row in source.execute("""SELECT id,name,unit,vram,size,matched_source,matched_at,best_score
                         FROM functions WHERE project_id=? AND status='matched' AND best_score=0
                         AND length(trim(matched_source))>0""",(record["id"],)):
                    symbol = out.execute("SELECT name,size FROM symbols WHERE address=?", (row["vram"],)).fetchone()
                    if symbol != (row["name"],row["size"]):
                        raise ValueError(f"C manifest disagrees with judge for {row['name']}")
                    evidence = dict(project=slug, function_id=row["id"], judge_status="matched",
                                    score=row["best_score"], matched_at=row["matched_at"], image_sha1=image_hash,
                                    compiler=config["compiler"], source_sha256=hashlib.sha256(row["matched_source"].encode()).hexdigest())
                    out.execute("INSERT INTO matches VALUES(?,?,?,?)",
                                (row["name"],row["unit"],row["matched_source"],json.dumps(evidence)))
                count = out.execute("SELECT count(*) FROM matches").fetchone()[0]
            os.replace(dest,project.root/FILE)
    return {"c_matched":count,"image_sha1":image_hash}


def names(root):
    path = root/FILE
    if not path.exists():
        return set()
    with closing(sqlite3.connect(path.as_uri()+"?mode=ro",uri=True)) as db:
        return {row[0] for row in db.execute("SELECT name FROM matches")}


def donors(project, function):
    """Return accepted C for the selected symbol and its direct retail callees."""
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    path = project.root/FILE
    if not path.exists():
        return {}
    with closing(sqlite3.connect(path.as_uri()+"?mode=ro",uri=True)) as db:
        symbol = db.execute("SELECT address,size FROM symbols WHERE name=?",(function,)).fetchone()
        if not symbol:
            return {}
        addr,size = symbol
        targets = {addr}
        for i in Cs(CS_ARCH_X86,CS_MODE_64).disasm(project.data[0x4000+addr:0x4000+addr+size],addr):
            if i.mnemonic in ("call","jmp") and re.fullmatch(r"0x[0-9a-f]+",i.op_str):
                targets.add(int(i.op_str,16))
        rows = {}
        for target in sorted(targets):
            row = db.execute("SELECT m.* FROM matches m JOIN symbols s USING(name) WHERE s.address=?",(target,)).fetchone()
            if row:
                name,unit,source,evidence = row
                rows[name] = dict(unit=unit, source=source, evidence=json.loads(evidence), build_archive=str(path))
        return rows
