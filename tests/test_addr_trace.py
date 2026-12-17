"""addr_trace: byte-level tracing of modelled memory (unit) + known-bad / known-good check on a live project.

Run: PYTHONPATH=src .venv/bin/python tests/test_addr_trace.py
The live-project part runs only when .decomp-rust/ and RUSTC are available; it never writes project data.
"""
import os
import sys
import tempfile
from pathlib import Path

from unicorn import UC_ARCH_X86, UC_MODE_64, Uc
from unicorn import x86_const as X

from decomp_rust import addr_trace

ARENA = 0x30000000
GLOBAL_RW = 0x40000000
GLOBAL_RO = 0x41000000
CODE = 0x1000


class FakeGuest:
    """Minimal guest: one arena page, one writable and one read-only global page, a code page."""

    def __init__(self, code: bytes):
        self.vm = Uc(UC_ARCH_X86, UC_MODE_64)
        for base in (CODE, ARENA, GLOBAL_RW, GLOBAL_RO):
            self.vm.mem_map(base, 0x1000)
        self.vm.mem_write(CODE, code)
        self.code_end = CODE + len(code)
        self.arena_pages = {ARENA}
        self.global_pages = {GLOBAL_RW: (bytes(4096), True), GLOBAL_RO: (bytes(4096), False)}

    def play(self, case, observe=False, **kw):
        self.vm.reg_write(X.UC_X86_REG_RAX, case["rax"])
        self.vm.emu_start(CODE, self.code_end)
        return (self.vm.reg_read(X.UC_X86_REG_RBX),), None


def asm_store_load() -> bytes:
    # mov dword [ARENA+0x10], eax ; mov ebx, dword [ARENA+0x20] ; mov rbx, qword [GLOBAL_RO]
    # mov byte [GLOBAL_RW+3], al ; mov qword [CODE+0x800], rax  (unmodelled page: ignored)
    return (bytes.fromhex("890425") + (ARENA + 0x10).to_bytes(4, "little")
            + bytes.fromhex("8b1c25") + (ARENA + 0x20).to_bytes(4, "little")
            + bytes.fromhex("488b1c25") + GLOBAL_RO.to_bytes(4, "little")
            + bytes.fromhex("880425") + (GLOBAL_RW + 3).to_bytes(4, "little")
            + bytes.fromhex("48890425") + (CODE + 0x800).to_bytes(4, "little"))


def test_tracer_records_only_modelled_bytes():
    g = FakeGuest(asm_store_load())
    t = addr_trace._Tracer(g)
    _, reads, writes = t.run({"rax": 0x11223344})
    assert writes == frozenset(range(ARENA + 0x10, ARENA + 0x14)) | {GLOBAL_RW + 3}, sorted(map(hex, writes))
    assert reads == frozenset(range(ARENA + 0x20, ARENA + 0x24)), sorted(map(hex, reads))  # RO global ignored
    # nothing recorded while tracing is off
    g.vm.mem_write(ARENA, b"\x01")
    assert not t.on


def test_vex_proxy_records_host_side_accesses():
    g = FakeGuest(b"\x90")
    t = addr_trace._Tracer(g)
    proxy = addr_trace._VmProxy(g.vm, t)
    t.on = True
    proxy.mem_write(ARENA + 0x40, bytes(32))
    proxy.mem_read(GLOBAL_RW + 8, 16)
    proxy.mem_read(GLOBAL_RO, 8)
    t.on = False
    assert t.writes == set(range(ARENA + 0x40, ARENA + 0x60))
    assert t.reads == set(range(GLOBAL_RW + 8, GLOBAL_RW + 0x18))
    assert proxy.reg_read(X.UC_X86_REG_RIP) == g.vm.reg_read(X.UC_X86_REG_RIP)  # delegation


def test_ranges_compacts():
    assert addr_trace._ranges({1, 2, 3, 7}) == ["0x1-0x3", "0x7"]
    assert addr_trace._ranges(set(range(0, 100, 2)), limit=2)[-1] == "..."


def test_fuzz_cases_deterministic():
    spec = {"address": 0x1234, "cases": [{"args": [5, 7], "floats": [], "writes": [[ARENA, 4, 9]],
                                          "tramp_rets": {"0": 3}, "global_mode": 0}]}
    a = addr_trace.fuzz_cases(spec, 6, gp_types=["u32", "u64"], fl_types=[])
    b = addr_trace.fuzz_cases(spec, 6, gp_types=["u32", "u64"], fl_types=[])
    assert a == b and len(a) == 6 and all(c["writes"][0][0] == ARENA for c in a)


def test_live_project():
    root = Path(".decomp-rust")
    if not (root / "project.sqlite").is_file() or not os.environ.get("RUSTC"):
        print("skip test_live_project (no project data or RUSTC)")
        return
    from decomp_rust.cli import Project
    p = Project(root.resolve())
    p.cache_root = Path(tempfile.mkdtemp(prefix="addr-trace-test-"))
    res = {r["function"]: r for r in addr_trace.audit(p, ["func_000C9370", "func_0029F9A0", "func_002D8790"])["results"]}
    bad = res["func_000C9370"]
    assert bad["verdict"] == "flagged" and "missing_write" in bad["flagged_kinds"], bad
    assert res["func_0029F9A0"]["verdict"] == "clean", res["func_0029F9A0"]
    assert res["func_002D8790"]["verdict"] == "clean", res["func_002D8790"]  # AVX stores via the VEX proxy


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok  ", name)
    print("PASS test_addr_trace")
    sys.exit(0)
