"""Tests for the /mcp/CEGARArchitect/<token> sole-architect endpoint in duet_mcp.py."""
from __future__ import annotations

import json
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from decomp_rust import duet_mcp, team

PROJECT_ROOT = Path(__file__).resolve().parent.parent / ".decomp-rust"


class TestCegarArchitectMcp(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        from decomp_rust.cli import Project

        cls._flag = PROJECT_ROOT / "duet_enabled.flag"
        cls._prev_flag = cls._flag.read_text() if cls._flag.is_file() else None
        cls.board = team.WorkBoard(PROJECT_ROOT)
        cls.svc = duet_mcp.DuetMcpService(
            PROJECT_ROOT,
            lambda: Project(PROJECT_ROOT),
            cls.board,
        )
        cls.info = cls.svc.start(port=0)
        cls.base = f"http://127.0.0.1:{cls.info['port']}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.svc.stop()
        if cls._prev_flag is not None:
            cls._flag.write_text(cls._prev_flag)

    def _post(self, path: str, payload: dict, headers: dict | None = None) -> tuple[int, dict]:
        hdrs = {"Content-Type": "application/json", **(headers or {})}
        req = urllib.request.Request(
            f"{self.base}{path}",
            data=json.dumps(payload).encode(),
            headers=hdrs,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, json.loads(r.read().decode())

    def test_token_isolation(self) -> None:
        # Duet token must NOT work on CEGARArchitect endpoint
        with self.assertRaises(urllib.error.HTTPError) as ctx1:
            self._post(
                f"/mcp/CEGARArchitect/{self.svc.token}",
                {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            )
        self.assertEqual(ctx1.exception.code, 401)

        # Architect token must NOT work on Duet endpoint
        with self.assertRaises(urllib.error.HTTPError) as ctx2:
            self._post(
                f"/mcp/{self.svc.architect_token}",
                {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            )
        self.assertEqual(ctx2.exception.code, 401)

    def test_architect_initialize_and_tools_list(self) -> None:
        arch_path = f"/mcp/CEGARArchitect/{self.svc.architect_token}"
        st, init_rep = self._post(arch_path, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(st, 200)
        self.assertEqual(init_rep["result"]["serverInfo"]["name"], "decomp-rust-cegar-architect")

        st, list_rep = self._post(arch_path, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        self.assertEqual(st, 200)
        for t in list_rep["result"]["tools"]:
            ann = t.get("annotations") or {}
            self.assertIs(ann.get("destructiveHint"), False, t["name"])
            self.assertIs(ann.get("openWorldHint"), False, t["name"])
        names = {t["name"] for t in list_rep["result"]["tools"]}
        self.assertEqual(
            names,
            {
                "cegar_arch_clusters",
                "cegar_arch_trace_samples",
                "cegar_arch_read_rules",
                "cegar_arch_read_harness",
                "cegar_arch_reprobe_blocked",
                "cegar_arch_inspect_function",
                "cegar_arch_test_rules",
                "cegar_arch_submit_rules",
                "cegar_arch_history",
            },
        )

        # Standard Duet endpoint still lists only Duet tools (including audit_context & queue_stats)
        st, duet_rep = self._post(
            f"/mcp/{self.svc.token}",
            {"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}},
        )
        self.assertEqual(st, 200)
        duet_names = {t["name"] for t in duet_rep["result"]["tools"]}
        self.assertIn("rust_duet_claim_work", duet_names)
        self.assertIn("rust_duet_audit_context", duet_names)
        self.assertIn("rust_duet_queue_stats", duet_names)
        self.assertNotIn("cegar_arch_submit_rules", duet_names)

        _, r_qs = self._post(
            f"/mcp/{self.svc.token}",
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "rust_duet_queue_stats", "arguments": {}}},
        )
        self.assertTrue(json.loads(r_qs["result"]["content"][0]["text"])["ok"])

        _, r_rh = self._post(
            arch_path,
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "cegar_arch_read_harness", "arguments": {"file": "cegar_harness.py", "limit": 1000}}},
        )
        d_rh = json.loads(r_rh["result"]["content"][0]["text"])
        self.assertTrue(d_rh["ok"])
        self.assertGreater(len(d_rh["content"]), 100)

    def test_read_rules_history_and_ast_rejection(self) -> None:
        arch_path = f"/mcp/CEGARArchitect/{self.svc.architect_token}"
        _, r1 = self._post(
            arch_path,
            {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "cegar_arch_read_rules", "arguments": {}}},
        )
        data1 = json.loads(r1["result"]["content"][0]["text"])
        self.assertTrue(data1["ok"])
        self.assertIn("def pre_seed_case", data1["source"])

        _, r2 = self._post(
            arch_path,
            {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "cegar_arch_history", "arguments": {"limit": 5}}},
        )
        data2 = json.loads(r2["result"]["content"][0]["text"])
        self.assertTrue(data2["ok"])

        # AST safety filter must reject forbidden imports without touching cegar_rules.py
        bad_src = "import os\ndef pre_seed_case(*a, **k): pass\ndef on_fault(*a, **k): pass\ndef extra_effect_values(*a, **k): return []\n"
        _, r3 = self._post(
            arch_path,
            {
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {
                    "name": "cegar_arch_test_rules",
                    "arguments": {"source": bad_src, "sample_functions": ["func_00001380"]},
                },
            },
        )
        data3 = json.loads(r3["result"]["content"][0]["text"])
        self.assertFalse(data3["ok"])
        self.assertIn("Forbidden import: os", data3["error"])

    def test_win_vulkan_endpoint_and_isolation(self) -> None:
        wv_path = f"/mcp/WinVulkan/{self.svc.win_vulkan_token}"
        # Duet and Architect tokens must NOT work on WinVulkan endpoint
        for bad_tok in (self.svc.token, self.svc.architect_token):
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                self._post(
                    f"/mcp/WinVulkan/{bad_tok}",
                    {"jsonrpc": "2.0", "id": 20, "method": "tools/list", "params": {}},
                )
            self.assertEqual(ctx.exception.code, 401)

        # WinVulkan token must NOT work on Duet or CEGARArchitect endpoints
        for bad_path in (f"/mcp/{self.svc.win_vulkan_token}", f"/mcp/CEGARArchitect/{self.svc.win_vulkan_token}"):
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                self._post(bad_path, {"jsonrpc": "2.0", "id": 21, "method": "tools/list", "params": {}})
            self.assertEqual(ctx.exception.code, 401)

        st, init_rep = self._post(wv_path, {"jsonrpc": "2.0", "id": 22, "method": "initialize", "params": {}})
        self.assertEqual(st, 200)
        self.assertEqual(init_rep["result"]["serverInfo"]["name"], "decomp-rust-win-vulkan")

        st, list_rep = self._post(wv_path, {"jsonrpc": "2.0", "id": 23, "method": "tools/list", "params": {}})
        self.assertEqual(st, 200)
        names = {t["name"] for t in list_rep["result"]["tools"]}
        self.assertEqual(
            names,
            {
                "win_vulkan_status",
                "win_vulkan_overview",
                "win_vulkan_read",
                "win_vulkan_read_platform",
                "win_vulkan_write_and_test",
                "win_vulkan_patch_file",
                "win_vulkan_list_boundary_exports",
                "win_vulkan_crate_check",
                "win_vulkan_lookup",
            },
        )

        _, r_be = self._post(
            wv_path,
            {
                "jsonrpc": "2.0",
                "id": 235,
                "method": "tools/call",
                "params": {"name": "win_vulkan_list_boundary_exports", "arguments": {"subsystem": "threading_jobs", "limit": 10}},
            },
        )
        d_be = json.loads(r_be["result"]["content"][0]["text"])
        self.assertTrue(d_be["ok"])
        self.assertGreater(d_be["total_boundary_exports"], 50)

        _, r_st = self._post(
            wv_path,
            {"jsonrpc": "2.0", "id": 24, "method": "tools/call", "params": {"name": "win_vulkan_status", "arguments": {}}},
        )
        d_st = json.loads(r_st["result"]["content"][0]["text"])
        self.assertTrue(d_st["ok"])
        self.assertGreaterEqual(len(d_st["subsystems"]), 1)

        _, r_ov = self._post(
            wv_path,
            {"jsonrpc": "2.0", "id": 25, "method": "tools/call", "params": {"name": "win_vulkan_overview", "arguments": {"subsystem": "threading_jobs"}}},
        )
        d_ov = json.loads(r_ov["result"]["content"][0]["text"])
        self.assertTrue(d_ov["ok"])
        self.assertEqual(d_ov["subsystem"], "threading_jobs")

        _, r_pl = self._post(
            wv_path,
            {"jsonrpc": "2.0", "id": 26, "method": "tools/call", "params": {"name": "win_vulkan_read_platform", "arguments": {}}},
        )
        d_pl = json.loads(r_pl["result"]["content"][0]["text"])
        self.assertTrue(d_pl["ok"])
        self.assertIn("mod.rs", d_pl["files"])


if __name__ == "__main__":
    unittest.main()
