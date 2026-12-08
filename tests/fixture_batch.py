"""Run with the installed package and a local Second Son ELF argument. Uses a new temporary project."""
import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path

from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from decomp_rust.cli import Project, initialize

BATCH = [
    ("func_00029B20", 4, 48, "u32", "void", ", v:u32", "", "p.add(44).cast::<u32>().write_unaligned(v);"),
    ("func_001000E0", 13, 40, "none", "void", "", "",
     "let n=p.add(36).cast::<u32>(); n.write_unaligned(n.read_unaligned().saturating_sub(1));"),
    ("func_0061F8E0", 24, 1, "none", "u32", "", "->u32", "match *p {2=>1,4=>3,_=>0}"),
]


async def run(root):
    env=os.environ.copy()
    async with stdio_client(StdioServerParameters(command=sys.executable,
            args=["-m","decomp_rust.cli","--project",str(root),"serve"],env=env)) as streams:
        async with ClientSession(*streams) as s:
            await s.initialize()

            async def tool(name, **kwargs):
                result=await s.call_tool("rust_"+name,kwargs)
                assert not result.is_error, result.content
                return json.loads(result.content[0].text)

            for name,size,buf,arg,ret,params,out,body in BATCH:
                asm=await tool("inspect",function=name,size=size)
                assert asm["assembly"]
                brief=await tool("create_fixture",function=name,size=size,buffer_bytes=buf,
                                 argument=arg,returns=ret,inputs=[7] if params else [])
                prefix=f'#[no_mangle] pub unsafe extern "C" fn {name}(p:*mut u8{params}){out}'
                for code,expected in [(("0" if out else ""), "replay_failed"),(body,"replay_passed")]:
                    result=await tool("verify",function=name,revision=brief["revision"],source=prefix+"{"+code+"}")
                    assert result["verdict"]==expected,result
                print(name,result["detail"],"and incorrect candidate rejected",flush=True)
            invalid=await s.call_tool("rust_create_fixture",dict(function=BATCH[0][0],size=4,buffer_bytes=4,
                                      argument="u32",returns="void",inputs=[]))
            assert invalid.is_error
            assert (await tool("status"))[BATCH[0][0]]["verified_runs"]


if __name__=="__main__":
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        initialize(root,Path(sys.argv[1]))
        asyncio.run(run(root))
        assert sum(v["status"]=="verified" for v in Project(root).status().values())==3
