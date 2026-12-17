"""Unit tests for opt-in claim_work payload trimming (no project data needed)."""
import copy
import json

from decomp_rust.duet_mcp import TRIM_PRESETS, resolve_trim, trim_packet

VERIFIED = {
    "function": "func_00ABCDEF",
    "revision": "r1",
    "assembly": ["00abcdef: 55                   push   rbp", "00abcdf0: 48 89 e5             mov    rbp,rsp"],
    "previous": {"run": "run-2", "verdict": "replay_passed", "source": "fn a() {}"},
    "prior_pass": {"run": "run-1", "source": "fn a() {}"},
    "rodata_strings": [f"D_{i:08X}=" + "x" * 100 for i in range(8)],
    "donors": {"func_00ABCDEF": "int a(){}"},
}
OPEN = {
    "function": "func_00000010",
    "assembly": ["00000010: c3                   ret"],
    "donors": {"func_00000010": "void f(){}"},
}


def test_default_is_identity():
    for pkt in (VERIFIED, OPEN):
        p = copy.deepcopy(pkt)
        trim_packet(p, resolve_trim())
        assert p == pkt
    assert resolve_trim("none") == TRIM_PRESETS["none"]


def test_lean_on_verified_polish_packet():
    p = trim_packet(copy.deepcopy(VERIFIED), resolve_trim("lean"))
    assert "assembly" not in p and "rust_duet_lookup" in p["assembly_omitted"]
    assert "source" not in p["prior_pass"] and p["prior_pass"]["run"] == "run-1"
    assert len(p["rodata_strings"]) == 4 and all(len(s) <= 72 for s in p["rodata_strings"])
    assert "donors" not in p and "donors_omitted" in p
    assert p["previous"] == VERIFIED["previous"]  # verified source always kept
    assert len(json.dumps(p)) < len(json.dumps(VERIFIED))


def test_lean_on_open_convert_packet_keeps_evidence():
    p = trim_packet(copy.deepcopy(OPEN), resolve_trim("lean"))
    assert p["assembly"] == ["00000010 ret"]
    assert p["donors"] == OPEN["donors"]


def test_override_beats_preset():
    p = trim_packet(copy.deepcopy(VERIFIED), resolve_trim("lean", asm="full", include_rules=True))
    assert p["assembly"] == VERIFIED["assembly"]
    assert resolve_trim("lean", include_rules="true")["include_rules"] is True


def test_bad_values_rejected():
    for kw in ({"asm": "diff"}, {"rodata": "all"}):
        try:
            resolve_trim(**kw)
        except ValueError:
            continue
        raise AssertionError(kw)


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
    print("ok")
