"""Local replay and Tooler dashboard."""
import json
import os
import re
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .cli import Project, initialize
from .dropin import run
from .team import WorkBoard

WEB = Path(__file__).with_name("web")
MODEL = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,127}")


def model_options():
    home = Path(os.environ.get("CODEX_HOME", Path.home()/".codex"))
    try:
        rows = json.loads((home/"models_cache.json").read_text())["models"]
        return [row["slug"] for row in rows if row.get("visibility") == "list" and MODEL.fullmatch(row["slug"])]
    except (OSError, ValueError, KeyError):
        return []


class Dashboard:
    def __init__(self, root):
        self.root = root.resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.settings = self.root/"agents.json"
        self.lock = threading.RLock()
        self.workers = {}
        self.instruction_counts = {}
        self.team_stop = threading.Event()
        self.team_active=False
        self.team_message=""
        self.board = WorkBoard(self.root)
        inventory=json.loads((WEB/"functions.json").read_text())
        self.function_names={inventory["names"].get(str(a),f"func_{a:08X}") for a in inventory["addresses"]}

    def roster(self):
        saved=json.loads(self.settings.read_text()) if self.settings.exists() else {}
        return saved.get("roster",{"orchestrator":"","solver-1":"","tooler":saved.get("tooler_model","")})

    def save_roster(self,roster):
        if not isinstance(roster,dict) or not {"orchestrator","tooler"}<=roster.keys() or len(roster)<3:
            raise ValueError("Assign an orchestrator, a Tooler and at least one solver")
        for name,model in roster.items():
            if name not in ("orchestrator","tooler") and not re.fullmatch(r"solver-(?:[1-9]|1[0-9]|2[0-4])",name):
                raise ValueError("Invalid solver slot")
            if not isinstance(model,str) or model and not MODEL.fullmatch(model):
                raise ValueError("Invalid model ID")
        with self.lock:
            busy={name for name,(proc,_) in self.workers.items() if proc.poll() is None}
            busy.update(j["solver"] for j in self.board.assignments() if j["state"]!="done")
            if busy-roster.keys()-{"reviewer"}: raise ValueError("A removed solver still has work")
            with tempfile.NamedTemporaryFile(dir=self.root,mode="w",delete=False) as f:
                json.dump({"tooler_model":roster["tooler"],"roster":roster},f)
            os.replace(f.name,self.settings)

    def tickets(self):
        path = self.root/"tooler"/"queue.sqlite"
        if not path.exists():
            return []
        with closing(sqlite3.connect(path.as_uri()+"?mode=ro",uri=True)) as db:
            return [dict(id=row[0],stage=row[1],owner=row[2]) for row in db.execute(
                "SELECT id,stage,owner FROM ticket ORDER BY rowid DESC")]

    def status(self):
        with self.lock:
            reports = sorted((self.root/"drop-in").glob("run-*/report.json"), key=lambda p:p.stat().st_mtime_ns)
            workers={}
            for name,(proc,model) in self.workers.items():
                code=proc.poll()
                workers[name]=dict(status="Running" if code is None else f"Exited ({code})",model=model)
            ready=(self.root/"project.json").is_file()
            if ready and not hasattr(self,"project"):
                self.project=Project(self.root)
            fixtures=self.project.status(activity=True) if ready else {}
            for name, fixture in fixtures.items():
                key = (name, self.project.profile(name)["size"])
                if key not in self.instruction_counts:
                    self.instruction_counts[key] = len(self.project.brief(name)["assembly"])
                fixture["instructions"] = self.instruction_counts[key]
            jobs=self.board.assignments()
            for job in jobs:
                job["functions"] = list(dict.fromkeys(symbol for symbol in re.findall(r"\b\w+\b",job["task"])
                                                       if symbol in self.function_names or symbol in fixtures))
            from .c_matches import names as matched_names
            c_names = matched_names(self.root) & self.function_names
            rust_names = {n for n,f in fixtures.items() if f["status"]=="verified"} & self.function_names
            states = {name:"c_matched" for name in c_names}
            states.update({k:v for k,v in self.map_states(fixtures,jobs).items() if k not in c_names or v!="aside"})
            return dict(coverage=dict(c=len(c_names),rust=len(rust_names),either=len(c_names|rust_names)),team_active=self.team_active,team_stopping=self.team_active and self.team_stop.is_set(),team_message=self.team_message,map_states=states,fixtures=fixtures,roster=self.roster(),options=model_options(),workers=workers,
                        assignments=jobs,ready=(self.root/"project.json").exists(),
                        tickets=self.tickets(),report=json.loads(reports[-1].read_text()) if reports else None)

    def queue_polish(self,function):
        from .c_matches import donors
        if function not in self.function_names or not donors(self.project,function):
            raise ValueError("Select a subsystem root with a C match or matched direct callees")
        with closing(self.board.connect()) as db,db:
            db.execute("CREATE TABLE IF NOT EXISTS polish(root TEXT PRIMARY KEY)")
            db.execute("INSERT OR IGNORE INTO polish VALUES(?)",(function,))

    def set_aside(self,function,aside):
        if function not in self.function_names or type(aside) is not bool:
            raise ValueError("Select an indexed function")
        with closing(self.board.connect()) as db,db:
            db.execute("CREATE TABLE IF NOT EXISTS deferred(function TEXT PRIMARY KEY)")
            if aside:
                db.execute("INSERT OR IGNORE INTO deferred VALUES(?)",(function,))
            else:
                db.execute("DELETE FROM deferred WHERE function=?",(function,))

    def map_states(self,fixtures,jobs):
        with closing(self.board.connect()) as db:
            db.execute("CREATE TABLE IF NOT EXISTS deferred(function TEXT PRIMARY KEY)")
            states={r[0]:"aside" for r in db.execute("SELECT function FROM deferred")}
        for job in jobs:
            if job["state"] in ("queued","working"):
                for symbol in re.findall(r"\b[A-Za-z_]\w*\b",job["task"]):
                    if symbol in self.function_names:
                        states[symbol]="working"
        if hasattr(self,"project"):
            states.update({n:"blocked" for n in self.project.tooler.pending_functions()})
        for name,fixture in fixtures.items():
            if fixture["status"]=="verified":
                states[name]="complete"
        return states

    def start_team(self,limit=None):
        """Keep dispatching work with the saved roster until stopped."""
        with self.lock:
            if self.team_active or any(proc.poll() is None for proc,_ in self.workers.values()):
                raise ValueError("A team or worker is already running")
            if not (self.root/"project.json").is_file(): raise ValueError("Load the title first")
            roster=self.roster()
            self.save_roster(roster)
            slots=[n for n in roster if n.startswith("solver-")]
            if limit is not None:
                if type(limit)!=int or not 1<=limit<=len(slots): raise ValueError("Invalid batch size")
                slots=slots[:limit]
            self.team_stop.clear()
            self.team_active=True
            self.team_message="Selecting open functions…"
            threading.Thread(target=self._run_team,args=(slots,),daemon=True).start()

    def stop_team(self):
        with self.lock:
            if not self.team_active or self.team_stop.is_set():
                return
            self.team_stop.set()
            self.team_message = "Stopping team…"
            groups = [proc.pid for proc, _ in self.workers.values() if proc.poll() is None]
            for pid in groups:
                self._signal_group(pid, signal.SIGTERM)
            self.stop_cleanup = threading.Thread(target=self._finish_stop, args=(groups,), daemon=True)
            self.stop_cleanup.start()

    @staticmethod
    def _signal_group(pid, sig):
        try:
            os.killpg(pid, sig)
        except ProcessLookupError:
            pass

    def _finish_stop(self, groups):
        import time
        for _ in range(30):
            groups = [pid for pid in groups if self._group_exists(pid)]
            if not groups:
                return
            time.sleep(0.1)
        for pid in groups:
            self._signal_group(pid, signal.SIGKILL)

    @staticmethod
    def _group_exists(pid):
        try:
            os.killpg(pid, 0)
            return True
        except ProcessLookupError:
            return False

    def _service_tickets(self):
        last = None
        while not self.team_stop.is_set():
            try:
                with self.lock:
                    if self.team_stop.is_set():
                        return
                    tickets = self.tickets()
                    busy=any(self.workers.get(n) and self.workers[n][0].poll() is None
                             for n in ("tooler","reviewer"))
                if not busy:
                    work=None
                    for item in tickets:
                        if item["stage"]=="tested":
                            work=self.project.tooler.review_action(item["id"])
                            if work:
                                break
                    if work and "ship" in work:
                        self.project.tooler.ship_tooler(work["ticket"],"orchestrator",work["ship"])
                    else:
                        with self.lock:
                            if self.team_stop.is_set():
                                return
                            if work:
                                self.launch("reviewer",review=work)
                            else:
                                item=next((t for t in tickets if t["stage"]=="claimed"),None)
                                item=item or next((t for t in tickets if t["stage"]=="queued"),None)
                                if item and (not last or item["id"]!=last[0] or time.monotonic()-last[1]>=60):
                                    self.launch("tooler",claim=item["id"])
                                    last=(item["id"],time.monotonic())
            except (OSError,ValueError,sqlite3.Error) as exc:
                self.team_message = f"Tooler dispatch failed: {exc}"
            self.team_stop.wait(2)

    def _run_team(self, slots):
        self.project = Project(self.root)
        self._audit_inventory()
        service = threading.Thread(target=self._service_tickets,daemon=True)
        service.start()
        running = {}
        retry_at = {}
        try:
            while not self.team_stop.is_set():
                try:
                    now = time.monotonic()
                    with self.lock:
                        if self.team_stop.is_set():
                            break
                        for slot,proc in list(running.items()):
                            if proc.poll() is not None:
                                del running[slot]
                                if proc.returncode:
                                    retry_at[slot] = now+30
                        self._release_blocked_assignments(skip=running)
                        pending = {j["solver"] for j in self.board.assignments() if j["state"]!="done"}
                        ready = [slot for slot in slots if slot not in running and retry_at.get(slot,0)<=now]
                        free = [slot for slot in ready if slot not in pending]
                        if free:
                            allocated = self.board.pick_open(self.project, free)
                            pending.update(allocated)
                            for slot in free:
                                if slot not in allocated:
                                    retry_at[slot] = now+30
                        for slot in ready:
                            if slot in pending:
                                self.launch(slot)
                                running[slot] = self.workers[slot][0]
                        self.team_message = f"Running {len(running)} solver assignments"
                except (ValueError,OSError,sqlite3.Error) as exc:
                    self.team_message = str(exc)
                    self.team_stop.wait(5)
                self.team_stop.wait(1)
        finally:
            self.team_stop.set()
            service.join()
            with self.lock:
                cleanup = getattr(self, "stop_cleanup", None)
                if cleanup:
                    cleanup.join()
                self.team_active = False
                self.team_message = "Team stopped"

    def _audit_inventory(self):
        from .inventory import refresh
        refresh(self.board,self.project)
        if not (self.root/"c-matches.sqlite").exists():
            return
        with closing(self.board.connect()) as db,db:
            rejected = dict(db.execute("SELECT name,reason FROM inventory_check WHERE kind IN ('audit','skip')"))
            for solver,task in db.execute("SELECT solver,task FROM jobs WHERE state!='done'"):
                job=re.match(r"Rebuild and verify (\w+)",task)
                if job and job[1] in rejected:
                    db.execute("UPDATE jobs SET state='done',result=? WHERE solver=? AND task=?",
                               ("Inventory audit: "+rejected[job[1]],solver,task))
        with closing(self.project.tooler.db()) as db,db:
            for row in db.execute("SELECT id,json_extract(payload,'$.manifest.function') FROM ticket WHERE stage IN ('queued','claimed','tested')"):
                if row[1] in rejected:
                    db.execute("UPDATE ticket SET stage='inventory_audit',result=? WHERE id=?",
                               (json.dumps({"function":row[1],"reason":rejected[row[1]]}),row[0]))

    def _release_blocked_assignments(self,skip=()):
        project = getattr(self,"project",None)
        if project is None:
            self.project = project = Project(self.root)
        blocked = project.tooler.pending_functions()
        with closing(self.board.connect()) as db,db:
            for solver,task in db.execute("SELECT solver,task FROM jobs WHERE state!='done'"):
                job = re.match(r"(?:Rebuild and verify|Polish subsystem) (\w+)",task)
                if solver not in skip and job and job[1] in blocked:
                    db.execute("UPDATE jobs SET state='done',result=? WHERE solver=? AND task=?",
                               ("Waiting for Tooler: "+job[1],solver,task))

    def launch(self,name,batch=None,review=None,claim=None):
        with self.lock:
            roster=self.roster()
            if name not in roster and name!="reviewer": raise ValueError("Save the roster before starting")
            if not (self.root/"project.json").is_file(): raise ValueError("Load the title first")
            if name in self.workers and self.workers[name][0].poll() is None:
                raise ValueError("Agent is already running")
            role="solver" if name.startswith("solver-") else name
            if role=="reviewer":
                if not review:
                    raise ValueError("Select a tested ticket")
                prompt=("Review the tested runner diff, saved case and evidence below. "
                        "Call rust_review_decision exactly once with ticket, revision, decision (approve or changes), "
                        "and reason. The app handles promotion and replay.\n"+json.dumps(review,indent=2))
            elif role=="tooler":
                if claim is None:
                    tickets=self.tickets()
                    item=next((t for t in tickets if t["stage"]=="claimed"),None)
                    item=item or next((t for t in tickets if t["stage"]=="queued"),None)
                    claim=item["id"] if item else None
                case=Project(self.root).tooler.dispatch_claim(claim)
                if not case:
                    raise ValueError("No waiting Tooler blocker")
                prompt=("This ticket is already claimed. Use the supplied ticket and agent for rust_test_tooler "
                        "or rust_test_native_profile. Implement the fix against the supplied runner and test it.\n"
                        +json.dumps(case,indent=2))
            elif role=="solver":
                self.save_roster(roster)
                jobs=self.board.assignments()
                if not any(j["solver"]==name and j["state"]!="done" for j in jobs):
                    raise ValueError("Queue an assignment for this solver first")
                prompt=f"Use rust_take_assignment as {name}. Read rust_c_donors for the assigned caller. Use accepted C sources for related helpers during subsystem polish. Verify replacements against retail with rust_verify and, for scalar trees, rust_mixed_replay to compare ordered calls, returns and state. For a stale revision first check project run history and replay the saved candidate.rs of a prior passed run on the current revision. On a tooling failure call rust_report_blocker with the exact failing request and candidate before finishing the assignment. Report verdict and evidence using rust_finish_assignment as {name}."
            else:
                self.save_roster(roster)
                slots=", ".join(n for n in roster if n.startswith("solver-"))
                prompt=f"Coordinate Second Son Rust replay work. Read rust_assignments and rust_status. Allocate distinct concrete tasks to idle configured slots ({slots}) using rust_assign_solver. Preserve existing assignments. Summarize assignments and any completed results."
            if batch:
                prompt=f"Start team batch. Call rust_pick_open once with solvers={json.dumps(batch)} to select distinct open map functions and assign them. Report the returned allocations. Do not use rust_assign_solver or start processes."
            model=roster["orchestrator" if name=="reviewer" else name]
            prefix="mcp_servers.decomp_rust_"+role+"."
            args=["codex","exec","--sandbox","workspace-write","--skip-git-repo-check"]
            if batch or (role=="solver" and self.team_active):
                tools=["rust_pick_open"] if batch else ["rust_c_donors","rust_mixed_replay","rust_create_scalar_fixture","rust_create_internal_fixture","rust_create_call_fixture","rust_take_assignment","rust_finish_assignment","rust_status","rust_brief","rust_inspect","rust_history","rust_verify","rust_create_fixture","rust_create_large_fixture","rust_report_blocker"]
                args.extend(["-c",prefix+"enabled_tools="+json.dumps(tools),
                             "-c",prefix+'default_tools_approval_mode="approve"'])
            if role in ("tooler","reviewer"):
                tools = (["rust_test_tooler","rust_test_native_profile"]
                         if role=="tooler" else ["rust_review_decision"])
                args.extend(["-c",prefix+"enabled_tools="+json.dumps(tools),
                             "-c",prefix+'default_tools_approval_mode="approve"'])
            if model: args.extend(["--model",model])
            args.extend(["-c",prefix+"command="+json.dumps(sys.executable),
                         "-c",prefix+"args="+json.dumps(["-m","decomp_rust.cli","--project",str(self.root),"serve","--role",role]),
                         "-c",prefix+"env_vars="+json.dumps(["PYTHONPATH","RUSTC","LD_LIBRARY_PATH"]),prompt])
            with tempfile.TemporaryFile() as input_file, (self.root/(name+"-session.log")).open("ab") as log:
                if role in ("tooler","reviewer"):
                    input_file.write(prompt.encode())
                    input_file.seek(0)
                    args[-1]="-"
                self.workers[name]=(subprocess.Popen(args,start_new_session=True,stdin=input_file if role in ("tooler","reviewer") else subprocess.DEVNULL,stdout=log,stderr=log),model)

    def replay(self, data):
        from .cli import REFERENCE
        import hashlib
        if hashlib.sha1(data).hexdigest()!=REFERENCE:
            raise ValueError("Choose the supported Second Son eboot.elf")
        with self.lock:
            image=self.root/"images"/(REFERENCE+".elf")
            image.parent.mkdir(exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=image.parent) as f:
                f.write(data)
                f.flush()
                try:
                    os.link(f.name,image)
                except FileExistsError:
                    pass
            if not (self.root/"project.json").exists():
                initialize(self.root,image)
        return run(image,self.root/"drop-in")


def serve(root,port,desktop=False):
    app=Dashboard(root)
    class Handler(BaseHTTPRequestHandler):
        def send(self,code,data,mime):
            self.send_response(code)
            self.send_header("Content-Type",mime)
            self.send_header("Content-Length",str(len(data)))
            self.send_header("Cache-Control","no-store")
            self.end_headers()
            self.wfile.write(data)

        def json(self,data,code=200):
            self.send(code,json.dumps(data).encode(),"application/json")

        def do_GET(self):
            assets={"/":("index.html","text/html; charset=utf-8"),"/style.css":("style.css","text/css"),
                    "/tokens.css":("tokens.css","text/css"),"/archivo.woff2":("archivo.woff2","font/woff2"),"/app.js":("app.js","text/javascript")}
            assets.update({"/functions.json":("functions.json","application/json"),"/assets/app.css":("upstream.css","text/css"),"/assets/tokens.css":("tokens.css","text/css"),
                           "/assets/icon.svg":("icon.svg","image/svg+xml"),"/assets/fonts/Archivo-400_800.woff2":("archivo.woff2","font/woff2")})
            for weight in ("400","600"):
                filename=f"IBMPlexMono-{weight}.woff2"
                assets["/assets/fonts/"+filename]=(filename,"font/woff2")
            if self.path in assets:
                name,mime=assets[self.path]
                self.send(200,(WEB/name).read_bytes(),mime)
            elif self.path=="/state":
                self.json(app.status())
            else:
                self.send_error(404)

        def do_POST(self):
            host=f"127.0.0.1:{self.server.server_port}"
            if self.headers.get("Host")!=host or self.headers.get("Origin")!="http://"+host:
                self.send_error(403)
                return
            try:
                size=int(self.headers.get("Content-Length","-1"))
                if not 0<=size<=(64<<20 if self.path=="/replay" else 16384):
                    raise ValueError("Invalid request size")
                data=self.rfile.read(size)
                if self.path=="/team/start":
                    app.start_team(**json.loads(data))
                elif self.path=="/team/stop":
                    app.stop_team()
                elif self.path=="/polish":
                    app.queue_polish(**json.loads(data))
                elif self.path=="/set-aside":
                    app.set_aside(**json.loads(data))
                elif self.path=="/roster":
                    app.save_roster(json.loads(data))
                elif self.path=="/assign":
                    app.board.assign_solver(**json.loads(data))
                elif self.path=="/launch":
                    with app.lock:
                        if app.team_active:
                            raise ValueError("Team is managing workers")
                        app.launch(json.loads(data)["name"])
                elif self.path=="/replay":
                    app.replay(data)
                else:
                    self.send_error(404)
                    return
                self.json(app.status())
            except (ValueError,OSError,KeyError,subprocess.SubprocessError) as exc:
                self.json({"error":str(exc)},400)
    with ThreadingHTTPServer(("127.0.0.1",port),Handler) as server:
        print(f"http://127.0.0.1:{server.server_port}",flush=True)
        if desktop:
            from .desktop import open_window
            open_window(server)
        else:
            server.serve_forever()
