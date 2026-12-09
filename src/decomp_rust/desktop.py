"""Host the adapted project shell in the upstream Linux GTK/WebKit window."""
import os
from pathlib import Path
import subprocess
import threading


def open_window(server):
    files=Path(__file__).parent
    env=os.environ.copy()
    if Path("/sys/module/nvidia").exists():
        env.setdefault("WEBKIT_DISABLE_DMABUF_RENDERER","1")
    thread=threading.Thread(target=server.serve_forever,daemon=True)
    thread.start()
    try:
        address=f"http://127.0.0.1:{server.server_port}/#overview"
        with subprocess.Popen(["/usr/bin/python3","-I",str(files/"gtkwindow.py"),
                               "--url",address,"--title","decompdecomp Rust — inFAMOUS Second Son",
                               "--window-class","decompdecomp-rust","--icon",str(files/"web"/"icon.svg")],
                              stdin=subprocess.PIPE,env=env) as window:
            if window.wait():
                raise ValueError("The GTK project window exited with an error")
    finally:
        server.shutdown()
        thread.join()
