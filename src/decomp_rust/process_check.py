"""Offer to stop processes belonging to older instances of this local checkout."""
import os
from pathlib import Path
import signal
import subprocess


def candidates(project):
    checkout=Path(__file__).resolve().parents[2]
    family={}
    for entry in Path("/proc").iterdir():
        if not entry.name.isdecimal():
            continue
        try:
            if entry.stat().st_uid!=os.getuid():
                continue
            tail=(entry/"stat").read_text().rsplit(")",1)[1].split()
            args=(entry/"cmdline").read_bytes().decode(errors="replace").rstrip("\0").split("\0")
            cwd=(entry/"cwd").resolve(strict=True)
            pid=int(entry.name)
            label=None
            if len(args)>=4 and args[1:3]==["-m","decomp_rust.cli"]:
                rest=args[3:]
                target=cwd/".decomp-rust"
                if rest[:1]==["--project"] and len(rest)>=3:
                    target=cwd/rest[1]
                    rest=rest[2:]
                if target.resolve()==project and rest and rest[0] in ("ui","desktop","serve"):
                    label="decomp-rust "+rest[0]
            if cwd==checkout and len(args)>1 and args[1]=="tests/tooler_workflow.py":
                label="Tooler workflow test"
            if cwd==checkout.parent and args[1:3]==["rust-rebuild/addon.py","serve"]:
                label="Rust replay addon server"
            if os.getpid()!=pid and cwd==checkout and not label:
                try:
                    marker=b"DECOMP_RUST_WORKER_PROJECT="+os.fsencode(project)
                    if marker in (entry/"environ").read_bytes().split(b"\0"):
                        label=Path(args[0]).name+" project worker"
                except PermissionError:
                    pass
            family[pid]=(int(tail[1]),tail[19],label)
        except (OSError,ValueError,IndexError):
            continue
    selected={}
    for pid,(parent,start,label) in family.items():
        node=pid
        while node in family and node!=os.getpid():
            ancestor=family[node]
            if ancestor[2]:
                selected[pid]=(start,label or ancestor[2]+" child")
                break
            node=ancestor[0]
    return selected


def prompt(project):
    found=candidates(project)
    if not found:
        return
    summary="\n".join(f"{pid}   {label}" for pid,(_,label) in sorted(found.items()))
    answer=subprocess.run(["zenity","--question","--no-markup","--default-cancel",
        "--title=Other decomp-rust processes","--ok-label=Stop listed processes",
        "--cancel-label=Keep running","--text=Earlier project processes are running. Stop these processes?\n\n"+summary])
    if answer.returncode==0:
        for pid,(started,_) in sorted(found.items(),reverse=True):
            try:
                fd=os.pidfd_open(pid)
                try:
                    current=Path(f"/proc/{pid}/stat").read_text().rsplit(")",1)[1].split()[19]
                    if current==started:
                        signal.pidfd_send_signal(fd,signal.SIGTERM)
                finally:
                    os.close(fd)
            except ProcessLookupError:
                pass
            except FileNotFoundError:
                pass
