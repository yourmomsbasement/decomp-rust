"""Exercise strict identity and fallback on a disposable Second Son project."""
from pathlib import Path
import sys,tempfile
from unittest.mock import patch
from decomp_rust import binary
from decomp_rust.cli import Project,initialize

fn="func_00029B20"
good='#[no_mangle] pub unsafe extern "C" fn func_00029B20(p:*mut u8,v:u32){p.add(44).cast::<u32>().write_unaligned(v);}'
with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp)
    initialize(root,Project(Path(sys.argv[1])).image)
    p=Project(root)
    with patch.object(p,"register",side_effect=AssertionError("fixture created")),patch.object(p,"verify",side_effect=AssertionError("replay executed")):
        result=p.verify_fast(fn,good)
    assert result["verdict"]=="binary_verified" and not (root/"fixtures").exists(),result
    assert Project(root).status(activity=True)[fn]["level"]=="Binary verified"
    p.export(fn,result["run"],root/"export.rs")
    assert (root/"export.rs").read_text()==good
    assert not binary.try_match(p,fn,good.replace('extern "C"',''))
    assert not binary.try_match(p,fn,good.replace('v:u32','v:u32,_extra:u64'))
    assert not binary.try_match(p,fn,good.replace('44','40'))
    with patch.object(binary,"proof_version",return_value="changed"):
        assert not p.status()[fn]["verified_runs"]
    p.create_fixture(fn,4,48,"u32","void",[7])
    result=p.verify_fast(fn,good.replace('44','40'))
    assert result["verdict"]=="replay_failed",result
    result=p.verify_fast(fn,good)
    assert result["verdict"]=="binary_verified",result
    assert p.verify(fn,p.revision(fn),good)["verdict"]=="replay_passed"
    print("Fixture-free identity, export, ABI rejection, revision invalidation and fallback passed")
