"""Retry only verified TLS shapes without invalidating unrelated preflight results."""
from . import tls_runner

def candidates(project,db,excluded):
    for name, in db.execute("SELECT name FROM inventory_check WHERE kind='body' AND size=52 ORDER BY name"):
        if name in excluded or not name.startswith("func_"):continue
        try:
            spec=tls_runner.plan(project.data,name,52)
        except ValueError:
            continue
        yield name,spec

def probe(project,item):
    name,spec=item
    return project.register(name,spec,tls_runner)["revision"],None
