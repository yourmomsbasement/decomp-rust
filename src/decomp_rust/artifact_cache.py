"""Best-effort, atomic project cache. Never evict user sources or replay evidence."""
import fcntl
import os
import re
import shutil
import tempfile

LIMIT=64*1024*1024
RESERVE=160*1024*1024


def publish(path,data):
    directory=path.parent
    try:
        directory.mkdir(parents=True,exist_ok=True)
        with (directory/".publish.lock").open("a") as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            if len(data)>LIMIT or shutil.disk_usage(directory).free<RESERVE+len(data):
                return
            files=[(p.stat().st_mtime_ns,p.stat().st_size,p) for p in directory.iterdir()
                   if re.fullmatch("[0-9a-f]{64}",p.name)]
            total=sum(size for _,size,_ in files)
            for _,size,p in sorted(files):
                if total+len(data)<=LIMIT:
                    break
                p.unlink(missing_ok=True)
                total-=size
            with tempfile.NamedTemporaryFile(dir=directory) as tmp:
                tmp.write(data)
                tmp.flush()
                os.link(tmp.name,path)
    except OSError:
        # An optional cache miss must not fail a valid build or replay.
        return
