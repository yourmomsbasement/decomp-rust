"""Replay three open retail initializers and behavioral mutations through the project API."""
import sys
from pathlib import Path

from decomp_rust.cli import Project

CASES = [
    ("func_0008AA70",42,0x34,{"func_00278DB0":18},
     "*p.add(0x1d)=255; p.add(0x1e).write_bytes(0,22);"),
    ("func_00083A40",64,0xf0,{"func_00061A90":160,"func_00276120":76,"func_00278DB0":18},
     "p.add(0xd4).write_bytes(255,28);"),
    ("func_0011F050",356,0xde64,{"func_00013D20":122},
     "p.add(0xd070).write_bytes(0,4); p.add(0xde38).write_bytes(0,16);"),
]

LARGE_SETUP = """
    p.add(0xde60).write_bytes(0,4);
    for at in [0xd180,0xd2e8,0xd388,0xd458,0xd7a8,0xd838,0xd880,0xd938,0xd988,0xda10] {
        p.add(at).write_bytes(1,2);
        p.add(at-24).write_bytes(0,8);
    }
    p.add(0xc308).write_bytes(0,4);
    p.add(8).write_bytes(0,24);
    p.add(0x148).write_bytes(0,24);
"""


def run(project):
    for name,size,length,helpers,stores in CASES:
        brief = project.create_internal_fixture(name,size,length,helpers)
        first = next(iter(helpers))
        decl = 'extern "C" {' + ''.join(f'fn {s}(p:*mut u8);' for s in helpers) + '}'
        receiver = 'p.add(0x128)' if name=='func_0011F050' else 'p'
        setup = LARGE_SETUP if receiver!='p' else ''
        call = f'{first}({receiver});'
        mutations = [(stores,"Call order"),(stores+call,"Object state at helper entry"),
                     (call+stores+"*p=91;","Final object state")]
        if len(helpers)>1:
            mutations.append((call.replace(first,"func_00276120")+stores,"Call order"))
        else:
            mutations.append((f"{first}({receiver}.add(1));"+stores,"Call order or arguments"))
        for body,error in [*mutations,(call+stores,None)]:
            source = decl + f'\n#[no_mangle] pub unsafe extern "C" fn {name}(p:*mut u8){{{setup}{body}}}'
            result = project.verify(name,brief["revision"],source)
            if error:
                assert result["verdict"]=="replay_failed" and error in result["detail"],result
            else:
                assert result["verdict"]=="replay_passed",result
                print(name,result["detail"],flush=True)


if __name__=="__main__":
    run(Project(Path(sys.argv[1]).resolve()))
