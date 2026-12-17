"""Offline provider round trips through dashboard launch and the real Rust judge."""
import json,os,sys,tempfile,threading
from pathlib import Path
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from decomp_rust.cli import Project
from decomp_rust.dashboard import Dashboard
from routing_batch import snapshot


def check(project):
    os.environ["XDG_CONFIG_HOME"]=str(project.root/"test-config")
    app=Dashboard(project.root)
    app.project=project
    fn="func_000276F0"
    source='#[no_mangle] pub unsafe extern "C" fn func_000276F0(x:u32)->u32 {if x>13 {0} else {(0x21c1>>x)&1}}'
    reply=json.dumps(dict(tool="rust_verify",arguments=dict(function=fn,revision=project.revision(fn),source=source)))
    class Mock(BaseHTTPRequestHandler):
        def do_POST(self):
            data=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            assert self.path=="/v1/chat/completions" and fn in str(data["messages"])
            if kind=="preset":assert self.headers["Authorization"]=="Bearer preset-test"
            assert data["model"]=="test/model:1"
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps(dict(choices=[dict(message=dict(content=reply))],
                usage=dict(prompt_tokens=100,completion_tokens=30,prompt_tokens_details=dict(cached_tokens=50)))).encode())
    server=ThreadingHTTPServer(("127.0.0.1",0),Mock)
    threading.Thread(target=server.serve_forever,daemon=True).start()
    for key in ("API","OLLAMA","OPENROUTER"):
        os.environ["DECOMP_"+key+"_BASE_URL"]=f"http://127.0.0.1:{server.server_port}/v1"
    os.environ["OPENROUTER_API_KEY"]="test"
    os.environ["DECOMP_API_KEY"]="demo-secret"
    folder=project.root/"bin"
    folder.mkdir()
    os.environ["PATH"]=str(folder)+os.pathsep+os.environ["PATH"]
    for kind in ("claude","opencode"):
        script=folder/kind
        script.write_text("#!"+sys.executable+"\nimport sys,os,json\nassert 'rust_verify' in sys.stdin.read()\n"+
             ("assert '--tools' in sys.argv and '--strict-mcp-config' in sys.argv\nprint("+repr(json.dumps(dict(result=reply,usage=dict(input_tokens=50,output_tokens=30,cache_read_input_tokens=50))))+")" if kind=="claude" else
              "assert '--pure' in sys.argv and 'deny' in os.environ['OPENCODE_CONFIG_CONTENT']\nprint("+repr(json.dumps(dict(type="text",part=dict(text=reply))))+")\nprint("+repr(json.dumps(dict(type="step_finish",part=dict(tokens=dict(input=50,output=30,cache=dict(read=50))))))+")"))
        script.chmod(0o700)
    with app.board.connect() as db:db.execute("DELETE FROM jobs")
    from decomp_rust import presets
    spec=dict(name="Test",kind="api",model="test/model:1",base=os.environ["DECOMP_API_BASE_URL"],key="preset-test")
    app.save_preset(spec)
    uid,=presets.public(project.root)
    assert presets.path(project.root).stat().st_mode & 0o777==0o600
    assert "preset-test" not in str(presets.public(project.root))
    app.save_preset(dict(spec,id=uid,key=""))
    for base in ("https://example.org/v1","http://example.org/v1"):
        try:app.save_preset(dict(spec,id=uid,key="",base=base))
        except ValueError:pass
        else:raise AssertionError("credential reused")
    for kind in ("claude","opencode","api","ollama","openrouter","preset"):
        model="preset:"+uid if kind=="preset" else kind+":test/model:1"
        app.save_roster({"orchestrator":"","solver-1":model,"tooler":""},efforts={})
        assert "demo-secret" not in app.settings.read_text()
        app.board.assign_solver("solver-1","Rebuild and verify "+fn+" against its retail replay.")
        app.launch("solver-1")
        proc,_=app.workers["solver-1"]
        assert proc.wait(40)==0,(project.root/"solver-1-session.log").read_text()[-500:]
        assert app.board.assignments()[0]["state"]=="done"
        item=list(app.work.provider_sessions())[-1][1]
        assert item["model"]==("api:test/model:1" if kind=="preset" else model) and item["runs"] and item["input"]==100 and item["output"]==30 and item["cached"]==50,item
        with app.board.connect() as db:
            db.execute("ATTACH DATABASE ? AS store",(str(project.root/"project.sqlite"),))
            assert db.execute("SELECT agent FROM store.builds WHERE run=?",(item["runs"][0],)).fetchone()[0]=="solver-1"
        print(kind,"passed",flush=True)
    rows=[r for r in app.work.summary()["completed"] if r["function"]==fn]
    assert len(rows)==5 and sum(r["input"] for r in rows)==600,rows
    assert "preset-test" not in app.settings.read_text()
    try:app.save_preset(dict(id=uid,action="delete"))
    except ValueError:pass
    else:raise AssertionError("deleted assigned preset")
    app.save_roster({"orchestrator":"","solver-1":"","tooler":""})
    app.save_preset(dict(id=uid,action="delete"))
    assert not presets.public(project.root)
    server.shutdown()


if __name__=="__main__":
    with tempfile.TemporaryDirectory() as tmp:
        check(snapshot(Project(Path(sys.argv[1])),Path(tmp)))
