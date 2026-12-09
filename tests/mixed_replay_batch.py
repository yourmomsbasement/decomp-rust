"""Check dispatch, returns and object bytes against the registered retail fixture."""
from pathlib import Path
import sys
from decomp_rust.cli import Project

root = Path(__file__).with_name("mixed_replay")
project = Project(Path(sys.argv[1]))
caller, middle, nested = "func_00020A40","func_00522770","func_005227D0"
helper = (root/"nested.rs").read_text()
entry = (root/"caller.rs").read_text()
for replacements in ({},{nested:helper},{nested:helper,caller:entry}):
    report = project.mixed_replay(caller,replacements)
    expected = {name:dict(implementation="rust" if name in replacements else "original",count=256)
                for name in (caller,middle,nested)}
    assert report["entries"]==expected,report
for sources,expected in [
    ({nested:helper.replace("return 1;", "return 0;")},"Helper return differs"),
    ({nested:helper,caller:entry.replace("    result\n","    result ^ 1\n")},"Caller return differs"),
    ({nested:helper,caller:entry.replace("*request = result;", "*request = result ^ 1;")},"Final object state differs"),
]:
    try:
        project.mixed_replay(caller,sources)
    except ValueError as exc:
        assert str(exc)==expected,exc
    else:
        raise AssertionError(expected)
print("All three dispatch configurations and three behavioral mutations checked")

import json
middle_source = (root/"middle.rs").read_text()
chain = {caller:entry,middle:middle_source,nested:helper}
extension = json.loads((root/"slow.json").read_text())
fast = project.mixed_replay(caller,chain)["entries"]
assert fast == {name:dict(implementation="rust",count=256) for name in chain}
combined = project.mixed_replay(caller,chain,extension)["entries"]
expected = {name:dict(implementation="rust",count=336) for name in chain}
for name,count in zip(("func_00523C70","func_005240A0","func_00524340","func_00522EC0"),(48,32,32,32)):
    expected[name] = dict(implementation="original",count=count)
assert combined==expected,combined
for name,source,error in [
    (middle,middle_source.replace("return (bits >> 5) & 1;", "return 1;"),"Helper return differs"),
    (nested,helper.replace("count, updated, flags","count, updated, flags ^ 1"),"Helper arguments differ"),
    (nested,helper.replace("*row.add(0x90) |= 1;", ""), "Final object state differs"),
]:
    try:
        project.mixed_replay(caller,chain | {name:source},extension)
    except ValueError as exc:
        assert str(exc)==error,exc
    else:
        raise AssertionError(error)
print("Fast and slow dispatch, fifth argument, return and state checks passed")

first = "func_00523C70"
first_source = (root/"first_slow.rs").read_text()
first_chain = chain | {first:first_source}
expected[first] = dict(implementation="rust",count=48)
assert project.mixed_replay(caller,first_chain,extension)["entries"] == expected
# A different return changes downstream call order; a stray write preserves the
# helper result but must still be observed in the final arena comparison.
for original,changed,error in [
    ("if !read::<Ptr>(row, 0x50).is_null() { return 1; }",
     "if !read::<Ptr>(row, 0x50).is_null() { return 0; }","Call or return order differs"),
    ("if !read::<Ptr>(slot, 0).is_null() { return 0; }",
     "if !read::<Ptr>(slot, 0).is_null() { return 1; }","Call or return order differs"),
    ("let slot = row.add(0x60);","*row ^= 1; let slot = row.add(0x60);","Final object state differs"),
]:
    assert first_source.count(original)==1
    # Keep downstream pointers valid even if the mutant incorrectly accepts.
    from copy import deepcopy
    mutation_fixture = deepcopy(extension)
    mutation_fixture["cases"][-1]["fields"].extend([
        [512+0x78,"ptr",64], [512+0x80,"u64",0], [512+0x48,"u8",1],
    ])
    try:
        project.mixed_replay(caller,first_chain | {first:first_source.replace(original,changed)},mutation_fixture)
    except ValueError as exc:
        assert str(exc)==error,exc
    else:
        raise AssertionError(error)
print("First slow-path replacement, early exits and state checks passed")
