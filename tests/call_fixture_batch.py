"""Exercise direct-call fixture authoring through MCP. Pass the supported retail ELF."""
import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path

from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from decomp_rust.cli import initialize

HELPER = "func_009843B0"
DECL = 'extern "C" {fn func_009843B0(p:*mut u8,v:u32,n:usize)->*mut u8;}'
LOOP = "for i in 0..11 {func_009843B0(p.add(8+0x618*i),0,0x60c);}"
FIELDS = """
    p.add(0x18).cast::<u32>().write_unaligned(0);
    p.add(0x20).cast::<u64>().write_unaligned(0);
    func_009843B0(p.add(0x38),0,0x100);
    for offset in [0x1a8,0x1a0,0x168,0x30] {p.add(offset).cast::<u64>().write_unaligned(0);}
    p.add(0x170).cast::<u64>().write_unaligned(3);
    for (at,to) in [(0x28,0x168),(0x180,0x178),(0x178,0x178)] {
        p.add(at).cast::<*mut u8>().write_unaligned(p.add(to));
    }
"""
BATCH = [
    ("func_00802770",225,0x4304,LOOP,[
        (LOOP.replace("0..11","(0..11).rev()"),"Call order or arguments"),
        (LOOP.replace("),0,", "),256,"),"Call order or arguments"),
        (LOOP+"*p=91;","Final object state")]),
    ("func_00661C80",131,0x1b0,FIELDS,[
        (FIELDS.replace("0,0x100","256,0x100"),"Call order or arguments"),
        (FIELDS.replace("    p.add(0x18).cast::<u32>().write_unaligned(0);","")+
         "p.add(0x18).cast::<u32>().write_unaligned(0);","Object state at helper entry"),
        (FIELDS.replace("write_unaligned(3)","write_unaligned(4)"),"Final object state")])
]


async def batch(root):
    params=StdioServerParameters(command=sys.executable,args=["-m","decomp_rust.cli","--project",str(root),"serve"],
                                 env=os.environ.copy())
    async with stdio_client(params) as streams:
        async with ClientSession(*streams) as client:
            await client.initialize()
            async def tool(name,**args):
                result=await client.call_tool("rust_"+name,args)
                assert not result.is_error,result.content
                return json.loads(result.content[0].text)
            for name,size,length,body,errors in BATCH:
                await tool("inspect",function=name,size=size)
                brief=await tool("create_call_fixture",function=name,size=size,buffer_bytes=length,helpers={HELPER:"fill"})
                for code,why in [*errors,(body,None)]:
                    source=DECL+f'\n#[no_mangle] pub unsafe extern "C" fn {name}(p:*mut u8){{{code}}}'
                    r=await tool("verify",function=name,revision=brief["revision"],source=source)
                    if why:
                        assert r["verdict"]=="replay_failed" and why in r["detail"],r
                    else:
                        assert r["verdict"]=="replay_passed",r
                        print(name,r["detail"],flush=True)
                print("Rejected all three behavioral mutations",flush=True)


if __name__=="__main__":
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        initialize(root,Path(sys.argv[1]))
        asyncio.run(batch(root))
