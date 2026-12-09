"""Exercise separate solver, Tooler and reviewer MCP sessions on the retail shift blocker."""
import asyncio
import json
import os
import sys
import tempfile
from contextlib import AsyncExitStack
from pathlib import Path
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from decomp_rust import authored
from decomp_rust.cli import initialize, Project


async def exercise(root,case,patch):
    async with AsyncExitStack() as stack:
        async def connect(role):
            params=StdioServerParameters(command=sys.executable,args=["-m","decomp_rust.cli","--project",str(root),
                                       "serve","--role",role],env=os.environ.copy())
            streams=await stack.enter_async_context(stdio_client(params))
            session=await stack.enter_async_context(ClientSession(*streams))
            await session.initialize()
            async def call(name,**args):
                r=await session.call_tool("rust_"+name,args)
                assert not r.is_error,r.content
                return json.loads(r.content[0].text)
            return call
        solver=await connect("solver")
        worker=await connect("tooler")
        reviewer=await connect("reviewer")
        payload={k:case[k] for k in ("manifest","source")}
        first=await solver("report_blocker",**payload)
        assert first["error"]==case["reason"]
        ticket=first["ticket"]
        assert (await solver("report_blocker",**payload))["ticket"]==ticket
        fn=case["manifest"]["function"]
        assert fn in Project(root).tooler.pending_functions()
        service=Project(root).tooler
        job=service.dispatch_claim(ticket)
        assert job["ticket"]==ticket and job["source"]==case["source"]
        tested=await worker("test_tooler",ticket=ticket,agent="Tooler",runner_source=patch,negative=case["negative"])
        assert fn in Project(root).tooler.pending_functions()
        packet=service.review_action(ticket)
        assert packet["tested"]==tested["digest"] and "shl" in packet["diff"]
        assert packet["evidence"]["mutation"]=="rejected" and not service.review_action(ticket)
        await reviewer("review_decision",ticket=ticket,revision=packet["revision"],decision="changes",reason="Clarify the added opcode")
        assert not service.review_action(ticket)
        tested=await worker("test_tooler",ticket=ticket,agent="Tooler",runner_source=patch+"\n# Support scalar shifts.\n",negative=case["negative"])
        revised=service.review_action(ticket)
        assert revised["revision"]!=packet["revision"]
        await reviewer("review_decision",ticket=ticket,revision=revised["revision"],decision="approve",reason="Reviewed runner diff and mutation")
        action=Project(root).tooler.review_action(ticket)
        result=service.ship_tooler(ticket,"orchestrator",action["ship"])
        assert not service.review_action(ticket)
        assert fn not in service.pending_functions()
        assert (await solver("tooler_status",ticket=ticket))["stage"]=="shipped"
        assert (await solver("status"))[case["manifest"]["function"]]["status"]=="verified"
        print(json.dumps(dict(ticket=ticket,test=tested,retry=result),indent=2))


if __name__=="__main__":
    case=json.loads(Path(__file__).with_name("tooler_shift.json").read_text())
    patch=Path(authored.__file__).read_text().replace("xor add sub","xor shl add sub")
    if len(sys.argv)==3:
        asyncio.run(exercise(Path(sys.argv[2]).resolve(),case,patch))
    else:
        with tempfile.TemporaryDirectory() as tmp:
            initialize(Path(tmp),Path(sys.argv[1]))
            asyncio.run(exercise(Path(tmp),case,patch))
