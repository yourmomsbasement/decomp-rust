"""Tests for token-efficiency optimizations (#1 compact packets + skeletons, #2 effort/batching, #3 caching/turns/parallel)."""
from contextlib import closing
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

from decomp_rust import library, providers, solver
from decomp_rust.cli import Project
from decomp_rust.dashboard import Dashboard
from decomp_rust.team import WorkBoard, assigned_targets


def test_parallel_and_history():
    # 1) OpenAI Responses API parallel tool calls for multi-target automatic solver batch
    seen_payloads = []
    verified = []

    def fake_verify(function: str, revision: str, source: str):
        verified.append(function)
        return dict(function=function, verdict="replay_passed", run=f"run-{function}", detail="ok")

    def fake_finish(solver: str, result: str):
        return dict(solver=solver, state="done")

    class Resp:
        def __init__(self, data):
            self.data = json.dumps(data).encode()
        def __enter__(self):
            return self
        def __exit__(self, *args):
            pass
        def read(self, n):
            return self.data

    def open_native(req, timeout):
        payload = json.loads(req.data)
        seen_payloads.append(payload)
        assert payload["parallel_tool_calls"] is True
        return Resp(dict(
            output=[
                dict(type="function_call", call_id="c1", name="rust_verify",
                     arguments=json.dumps(dict(function="fn_a", revision="r1", source="src_a"))),
                dict(type="function_call", call_id="c2", name="rust_verify",
                     arguments=json.dumps(dict(function="fn_b", revision="r2", source="src_b"))),
            ],
            usage=dict(input_tokens=200, input_tokens_details=dict(cached_tokens=150), output_tokens=80),
        ))

    with tempfile.TemporaryDirectory() as tmp, \
         patch.dict(os.environ, DECOMP_API_KEY="dummy", DECOMP_API_BASE_URL="https://api.openai.com/v1"), \
         patch.object(providers, "methods", return_value={"rust_verify": fake_verify, "rust_finish_assignment": fake_finish}), \
         patch.object(providers, "build_opener", return_value=SimpleNamespace(open=open_native)):
        providers.run(
            SimpleNamespace(root=Path(tmp)),
            dict(model="api:mock", role="solver", name="solver-1", effort="low",
                 targets=["fn_a", "fn_b"], automatic=True, prompt="mock", budget={}),
        )
    assert len(seen_payloads) == 1, f"Expected 1 parallel turn, got {len(seen_payloads)}"
    assert verified == ["fn_a", "fn_b"], verified

    # 2) Non-native JSON array parallel calls (e.g. openrouter/claude/api compatible)
    verified.clear()
    seen_non_native = []

    def open_compat(req, timeout):
        payload = json.loads(req.data)
        seen_non_native.append(payload)
        assert '"title"' not in payload["messages"][0]["content"], "Schema still contains Pydantic title bloat"
        reply = json.dumps([
            dict(tool="rust_verify", arguments=dict(function="fn_a", revision="r1", source="src_a")),
            dict(tool="rust_verify", arguments=dict(function="fn_b", revision="r2", source="src_b")),
        ])
        return Resp(dict(
            choices=[dict(message=dict(content=reply))],
            usage=dict(prompt_tokens=180, completion_tokens=60, prompt_tokens_details=dict(cached_tokens=120)),
        ))

    with tempfile.TemporaryDirectory() as tmp, \
         patch.dict(os.environ, DECOMP_API_KEY="dummy", DECOMP_API_BASE_URL="http://127.0.0.1:9999/v1"), \
         patch.object(providers, "methods", return_value={"rust_verify": fake_verify, "rust_finish_assignment": fake_finish}), \
         patch.object(providers, "build_opener", return_value=SimpleNamespace(open=open_compat)):
        providers.run(
            SimpleNamespace(root=Path(tmp)),
            dict(model="api:mock", role="solver", name="solver-1", effort="low",
                 targets=["fn_a", "fn_b"], automatic=True, prompt="mock", budget={}),
        )
    assert len(seen_non_native) == 1
    assert verified == ["fn_a", "fn_b"], verified

    # 3) History compaction preserves prompt prefix [0:2] and recent [-4:] while shrinking middle attempts
    msgs = [
        dict(role="system", content="STATIC_SYS"),
        dict(role="user", content="INITIAL_PROMPT"),
    ]
    for i in range(6):
        msgs.append(dict(role="assistant", content="A" * 8000))
        msgs.append(dict(role="user", content=f"err {i}"))
    providers._compact_history(msgs)
    assert msgs[0]["content"] == "STATIC_SYS" and msgs[1]["content"] == "INITIAL_PROMPT"
    assert "[earlier attempt compacted]" in msgs[2]["content"]
    assert len(msgs[-2]["content"]) == 8000  # recent turn preserved
    print("Parallel tool calls, compact schemas, and history compaction passed", flush=True)


def test_live_packets_and_batching(live_root):
    p = Project(live_root)
    st = p.status()
    open_gen6 = []
    for fn, row in st.items():
        if row["status"] != "open":
            continue
        fp = live_root / "fixtures" / (fn + ".json")
        if fp.is_file():
            sp = p.custom(fn)
            if sp.get("kind") == "generated" and sp.get("generation") == 6:
                open_gen6.append(fn)
                if len(open_gen6) >= 40:
                    break
    assert len(open_gen6) >= 10, f"Need open gen6 fixtures, found {len(open_gen6)}"

    full_chars = 0
    compact_chars = 0
    for fn in open_gen6:
        full_pkt = library.packet(p, fn, compact=False)
        comp_pkt = library.packet(p, fn, compact=True)
        full_chars += len(json.dumps(full_pkt, separators=(",", ":")))
        compact_chars += len(json.dumps(comp_pkt, separators=(",", ":")))
        assert "skeleton" in comp_pkt and "#[no_mangle]" in comp_pkt["skeleton"]
        assert "helpers" not in comp_pkt
        assert "synthesized_layout" not in comp_pkt
        assert "replay_evidence" not in comp_pkt
        assert "discovered_contract" not in comp_pkt
        assert "contract" not in comp_pkt
    reduction = 100.0 * (1.0 - compact_chars / full_chars)
    print(f"Packet compaction on {len(open_gen6)} live open gen-6 fixtures: "
          f"{full_chars/len(open_gen6):.0f} -> {compact_chars/len(open_gen6):.0f} chars/fn "
          f"(-{reduction:.1f}%)", flush=True)
    assert reduction >= 50.0, f"Expected >=50% reduction, got {reduction:.1f}%"

    # Check static cross-worker prompt prefix, effort rules, auto-close, and batching on an isolated temp project
    import shutil
    from decomp_rust.cli import initialize
    small_open = [f for f in open_gen6 if (live_root / "fixtures" / (f + ".json")).is_file()
                  and p.profile(f)["size"] <= 300][:4]
    assert len(small_open) >= 3, f"Need >=3 small open gen6 fixtures, got {small_open}"
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        initialize(root, p.image)
        snap = Project(root)
        app = Dashboard(snap.root)
        app.project = snap
        fn = "func_000276F0"
        all_fns = [fn] + small_open
        (snap.root / "fixtures").mkdir(exist_ok=True)
        for f in all_fns:
            if (live_root / "fixtures" / (f + ".json")).is_file():
                shutil.copy(live_root / "fixtures" / (f + ".json"), snap.root / "fixtures" / (f + ".json"))
        with closing(library.connect(snap.root)) as db, db:
            db.execute("ATTACH DATABASE ? AS src", (str(live_root / "project.sqlite"),))
            db.executemany("INSERT OR IGNORE INTO symbols SELECT * FROM src.symbols WHERE name=?", [(f,) for f in all_fns])
            db.execute("INSERT OR REPLACE INTO metadata VALUES('inventory','test')")
        with closing(app.board.connect()) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS inventory_check(name TEXT PRIMARY KEY, kind TEXT, size INTEGER, reason TEXT)")
            for f in all_fns:
                db.execute("INSERT OR REPLACE INTO inventory_check VALUES(?,'body',?,'')", (f, p.profile(f)["size"]))
            db.execute("CREATE TABLE IF NOT EXISTS inventory_version(stamp TEXT)")
            db.execute("INSERT INTO inventory_version VALUES('test')")
        # Add a stray informational note; short function should STAY effort="low", not jump to "high"
        library.add_note(snap.root, fn, "solver-1", "informational note only")
        captured = {}

        def fake_popen(args, **kwargs):
            captured["args"] = args
            stdin = kwargs.get("stdin")
            if stdin is not None and hasattr(stdin, "read"):
                captured["prompt"] = stdin.read().decode()
            class DummyProc:
                pid = 99999
                def poll(self):
                    return 0
            return DummyProc()

        with patch.dict(os.environ, DECOMP_API_BASE_URL="http://127.0.0.1:9999/v1"), \
             patch("decomp_rust.dashboard.subprocess.Popen", side_effect=fake_popen):
            app.save_roster({"orchestrator": "", "solver-1": "api:test/m", "solver-2": "api:test/m", "tooler": ""}, efforts={})
            prompts = {}
            efforts_seen = {}
            for slot in ("solver-1", "solver-2"):
                app.board.assign_solver(slot, f"Rebuild and verify {fn} against its retail replay.")
                app.launch(slot)
                job = json.loads(captured["prompt"])
                prompts[slot] = job["prompt"]
                efforts_seen[slot] = job["effort"]
                with closing(app.board.connect()) as db, db:
                    db.execute("UPDATE jobs SET state='done' WHERE solver=?", (slot,))
        assert efforts_seen["solver-1"] == "low", f"Stray note escalated effort: {efforts_seen}"
        # Both solvers must share an identical static prompt prefix before the JSON payload
        p1, p2 = prompts["solver-1"].split("\n", 1)[0], prompts["solver-2"].split("\n", 1)[0]
        assert p1 == p2 and "solver-1" not in p1 and "solver-2" not in p2, (p1, p2)

        # Verify solver auto-closes assignment on last target pass and slims verify result
        app.board.assign_solver("solver-1", f"Rebuild and verify {fn} against its retail replay.")
        app.board.take_assignment("solver-1")
        tools = {f.__name__: f for f in solver.tools(snap, app.board, "solver-1", [fn])}
        src = '#[no_mangle] pub unsafe extern "C" fn func_000276F0(x:u32)->u32 {if x>13 {0} else {(0x21c1>>x)&1}}'
        res = tools["verify"](fn, snap.revision(fn), src)
        assert res["verdict"] == "replay_passed" and res.get("assignment_closed") is True, res
        assert "validation" not in res and "compiler" not in res, res
        assert app.board.assignments()[0]["state"] == "done"
        # Calling finish_assignment after auto-close must remain idempotent
        assert tools["finish_assignment"]("solver-1", "done")["already_closed"] is True
        print("Cross-worker prefix sharing, effort control, and auto-close verified", flush=True)

        # Verify multi-function batching picks 3 registered fixtures when limit=3 and leaves 1 for a 2nd idle solver
        import sqlite3
        from decomp_rust.cli import CASES
        with closing(sqlite3.connect(snap.root / "c-matches.sqlite")) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS matches(name TEXT PRIMARY KEY, source TEXT)")
            db.execute("CREATE TABLE IF NOT EXISTS symbols(name TEXT PRIMARY KEY, address INTEGER, size INTEGER)")
            db.execute("ATTACH DATABASE ? AS src", (str(live_root / "project.sqlite"),))
            db.executemany("INSERT OR IGNORE INTO symbols SELECT name, address, size FROM src.symbols WHERE name=?", [(f,) for f in all_fns])
        with closing(app.board.connect()) as db, db:
            db.execute("DELETE FROM jobs")
            db.execute("CREATE TABLE IF NOT EXISTS deferred(function TEXT PRIMARY KEY)")
            db.executemany("INSERT OR IGNORE INTO deferred VALUES(?)", [(c,) for c in CASES])
        class FakeSupply:
            families = {}
            impact = {}
        picked = app.board.pick_open(snap, ["solver-1", "solver-2"], supply=FakeSupply())
        assert set(picked) == {"solver-1", "solver-2"}, picked
        jobs = {j["solver"]: assigned_targets(j["task"]) for j in app.board.assignments()}
        print("Batched targets across 2 solvers (4 open gen-6 fns, limit=3):", jobs, flush=True)
        assert len(jobs["solver-1"]) == 3 and len(jobs["solver-2"]) == 1, jobs

        # Verify early finish_assignment advances hold state (retry -> pause) for failed targets,
        # and >=8 failed builds on current revision auto-pause in pick_open.
        stuck = small_open[0]
        with closing(app.board.connect()) as db, db:
            db.execute("DELETE FROM jobs")
        for expected_stage in ("retry", "pause"):
            app.board.assign_solver("solver-1", f"Rebuild and verify {stuck} against its retail replay.")
            app.board.take_assignment("solver-1")
            t2 = {f.__name__: f for f in solver.tools(snap, app.board, "solver-1", [stuck])}
            t2["verify"](stuck, "wrong-rev", "")
            t2["finish_assignment"]("solver-1", "gave up early")
            with closing(library.connect(snap.root)) as db:
                row = db.execute("SELECT reason FROM holds WHERE name=?", (stuck,)).fetchone()
            assert row and row[0] == expected_stage, (expected_stage, row)
        # Clear hold and insert 8 failed builds on current revision -> pick_open must auto-pause it
        rev = snap.revision(stuck)
        with closing(library.connect(snap.root)) as db, db:
            db.execute("DELETE FROM holds WHERE name=?", (stuck,))
            for idx in range(8):
                db.execute("INSERT INTO builds VALUES(?,?,?,?,?,?,?,?)",
                           (f"fail-{idx}", stuck, "solver-1", 100.0 + idx, rev, "replay_failed", "", "{}"))
        picked2 = app.board.pick_open(snap, ["solver-1"], supply=FakeSupply())
        assert stuck not in assigned_targets(app.board.assignments()[0]["task"]), f"Stuck fn {stuck} was re-dispatched!"
        with closing(library.connect(snap.root)) as db:
            row = db.execute("SELECT reason FROM holds WHERE name=?", (stuck,)).fetchone()
        assert row and row[0] == "pause", row
        print("Early finish_assignment holds and >=8-failure auto-pause verified", flush=True)


if __name__ == "__main__":
    test_parallel_and_history()
    if len(sys.argv) > 1:
        test_live_packets_and_batching(Path(sys.argv[1]))
    print("ALL TOKEN EFFICIENCY TESTS PASSED!", flush=True)
