"""Verify real MCP tool responses, including masked-exception cases, on a copy."""
import asyncio
from contextlib import closing
import json
import os
from pathlib import Path
import sys
import tempfile
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters,stdio_client
from decomp_rust import bulk,tooler_session
from decomp_rust.cli import Project, initialize
from routing_batch import snapshot


async def check(p):
    # Pin an archived source-free case so live queue progress cannot change this test.
    with closing(p.tooler.db()) as db,db:
        db.execute("DELETE FROM ticket")
        db.execute("DELETE FROM active")
        db.execute("DROP TABLE IF EXISTS tool_diagnostics")
    fixture=json.loads(Path(__file__).with_name("tooler_shift.json").read_text())
    ticket=p.tooler.enqueue_failure(dict(method="verify_inferred",params=fixture["manifest"],
                                         error=fixture["reason"]),"")["ticket"]
    case=p.tooler.dispatch_claim(ticket)
    env=dict(os.environ,DECOMP_TICKET=ticket)
    args=["-m","decomp_rust.cli","--project",str(p.root),"serve","--role","tooler"]
    async with stdio_client(StdioServerParameters(command=sys.executable,args=args,env=env)) as streams:
        async with ClientSession(*streams) as client:
            await client.initialize()
            for i in (1,2):
                response=await client.call_tool("rust_test_patch",dict(edits=[dict(old="nonexistent statement",new="")],negative=""))
                assert not response.is_error,response.content
                failure=json.loads(response.content[0].text)
                assert not failure["ok"] and failure["stage"]=="request" and failure["consecutive"]==i and "matched 0" in failure["error"],failure
            response=await client.call_tool("rust_test_native_profile",dict(runner_source="def bad(",negative=""))
            assert not response.is_error,response.content
            failure=json.loads(response.content[0].text)
            assert not failure["ok"] and failure["stage"]=="syntax" and "Line 1" in failure["error"] and failure["where"],failure
            print(failure,flush=True)
    with closing(p.tooler.db()) as db:
        item=next(i for i in bulk.grouped(db) if i["id"]==ticket)
        assert item["stage"]=="claimed" and item["diagnostic"]==failure
    assert tooler_session.assignment(p,case)["target"]["last_test_failure"]==failure
    print("MCP diagnostic, repeat count, dashboard and claim resume passed",flush=True)


def summary_check(p):
    fixture=json.loads(Path(__file__).with_name("tooler_shift.json").read_text())
    ticket=p.tooler.report_blocker(fixture["manifest"],fixture["source"])["ticket"]
    p.tooler.dispatch_claim(ticket)
    test_patch=tooler_session.tools(p,ticket)[2]
    edits=[dict(old="xor add sub",new="xor shl add sub")]
    result=test_patch(edits+[dict(old="return and whole-buffer comparisons passed",new="other summary")],fixture["negative"])
    assert not result["ok"] and "2064 return and whole-buffer" in result["error"] and "2064 other summary" in result["error"],result
    assert p.tooler.tooler_status(ticket)["stage"]=="claimed"
    result=test_patch(edits,fixture["negative"])
    assert result["ok"] and result["digest"] and p.tooler.tooler_status(ticket)["stage"]=="tested"
    print("Incorrect completion summary diagnosed, corrected patch staged")


if __name__=="__main__":
    with tempfile.TemporaryDirectory() as tmp:
        initialize(Path(tmp),Project(Path(sys.argv[1])).image)
        summary_check(Project(Path(tmp)))
    with tempfile.TemporaryDirectory() as tmp:
        asyncio.run(check(snapshot(Project(Path(sys.argv[1])),Path(tmp))))
