"""Native Rust candidates versus emulated retail callers on bounded object graphs."""
import sys
from pathlib import Path
from decomp_rust.cli import Project


def signature(size,args):
    return dict(size=size,args=args,returns="u8")


def run(project):
    for conditional in (False,True):
        name = "func_00020A60" if conditional else "func_00020A40"
        helper = "func_00522AE0" if conditional else "func_00522770"
        caller_args = ["ptr","ptr"] + (["u32"] if conditional else [])
        abi = ["ptr","u32","u32"]
        routines = {name:signature(49 if conditional else 28,caller_args),
                    helper:signature(60 if conditional else 89,abi)}
        if not conditional:
            routines["func_005227D0"] = signature(229,abi)
        cases = []
        for idx in (0,1):
            for flag in (1,3,0x23,0x81):
                for toggle in (0,2):
                    fields = [[0x1d0,"ptr",512],[0x1d8,"u32",2],
                              [512+192*idx+0x90,"u32",flag],[1028,"u32",idx],[1032,"u8",1]]
                    cases.append(dict(args=[0,1024]+([toggle] if conditional else []),fields=fields))
        brief = project.create_scalar_fixture(name,1040,routines,cases)
        decl = f'extern "C" {{fn {helper}(p:*mut u8,i:u32,b:u32)->u8;}}'
        third = ",flags:u32" if conditional else ""
        setup = "if flags&2==0 {*q.add(8)=0;} let b=(*q.add(8)!=0) as u32;" if conditional else "let b=0;"
        body = setup+f'let i=q.add(4).cast::<u32>().read_unaligned();let v={helper}(p,i,b);*q=v;v'
        trials = [(body.replace("*q=v;v","*q=v;v^1"),"Caller return"),
                  (body.replace("*q=v;v","*q=v^1;v"),"Final object state"),
                  (body.replace("(p,i,b)","(p,i,b^1)"),"Helper arguments"),
                  (body.replace(f"{helper}(p,i,b)","0"),"Call or return order")]
        if conditional:
            trials.append((body.replace("let v=", "let field=p.add(512+192*i as usize+0x90); let v=")
                          .replace("let field=p.add(512+192*i as usize+0x90);", "let table=p.add(0x1d0).cast::<*mut u8>().read_unaligned(); *table.add(192*i as usize+0x90)^=128;"),"Helper return"))
        for code,error in [*trials,(body,None)]:
            source = decl+f'\n#[no_mangle] pub unsafe extern "C" fn {name}(p:*mut u8,q:*mut u8{third})->u8{{{code}}}'
            r=project.verify(name,brief["revision"],source)
            if error:
                assert r["verdict"]=="replay_failed" and error in r["detail"],r
            else:
                assert r["verdict"]=="replay_passed",r
                print(name,r["detail"],flush=True)


if __name__=="__main__":
    run(Project(Path(sys.argv[1]).resolve()))
