"""Regression test: rust_duet_audit_context must tolerate list-shaped report fields.

global_map.json stores ``atomic_functions`` as a sorted list, which made every call
fail with ``'list' object has no attribute 'get'``.
"""
from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from decomp_rust.duet_mcp import DuetMcpService

FN = "func_0033DCB0"


def _svc(root: Path):
    db = root / "board.sqlite"
    sqlite3.connect(db).close()
    svc = SimpleNamespace(root=root, board=SimpleNamespace(connect=lambda: sqlite3.connect(db)))
    svc._norm_func = lambda fn: DuetMcpService._norm_func(svc, fn)
    return svc


def _write(root: Path, name: str, data) -> None:
    (root / name).write_text(json.dumps(data), encoding="utf-8")


class AuditContextTest(unittest.TestCase):
    def test_list_and_dict_shapes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write(root, "abi_oracle.json", {"functions": {FN: {"ret": "void"}}})
            _write(root, "global_map.json", {"atomic_functions": ["func_00000010", FN]})
            _write(root, "addr_trace_report.json", {"results": [{"function": FN, "verdict": "fault"}]})
            _write(root, "hunt_schedule.json", {"counterexamples": [{"function": FN, "case": 1}, "junk"],
                                                "unmocked_failures": []})
            _write(root, "vtable_oracle.json", {"methods": {FN: {"slot": 5}}})
            out = DuetMcpService._duet_audit_context(_svc(root), function=FN.lower())
        self.assertTrue(out["ok"])
        self.assertNotIn("section_errors", out)
        self.assertEqual(out["abi_oracle"], {"ret": "void"})
        self.assertIs(out["atomic_function"], True)
        self.assertEqual(out["addr_trace"]["verdict"], "fault")
        self.assertEqual(out["hunt"]["counterexamples"], [{"function": FN, "case": 1}])
        self.assertEqual(out["virtual_method"], {"slot": 5})

    def test_bad_report_does_not_sink_call(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write(root, "abi_oracle.json", {"functions": {FN: {"ret": "i32"}}})
            _write(root, "global_map.json", [1, 2, 3])
            _write(root, "addr_trace_report.json", [{"function": FN, "verdict": "ok"}])
            (root / "hunt_schedule.json").write_text("{not json", encoding="utf-8")
            out = DuetMcpService._duet_audit_context(_svc(root), function=FN)
        self.assertTrue(out["ok"])
        self.assertEqual(out["abi_oracle"], {"ret": "i32"})
        self.assertEqual(out["addr_trace"]["verdict"], "ok")
        self.assertIn("hunt", out.get("section_errors", {}))


if __name__ == "__main__":
    unittest.main()
