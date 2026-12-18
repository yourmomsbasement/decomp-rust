"""Tests for the local-only Operations & Diagnostics MCP server (`local_mcp.py`)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from decomp_rust import local_mcp

PROJECT_ROOT = Path(__file__).resolve().parent.parent / ".decomp-rust"


class TestLocalOpsMcp(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.svc = local_mcp.LocalOpsMcpService(PROJECT_ROOT)

    def test_tool_schemas(self) -> None:
        schemas = self.svc.tool_schemas()
        names = {s["name"] for s in schemas}
        expected = {
            "local_dashboard_status",
            "local_queue_summary",
            "local_db_schema",
            "local_db_query",
            "local_function_inspect",
            "local_search_functions",
            "local_audit_summary",
            "local_oracle_query",
            "local_list_reports",
            "local_queue_manage",
            "local_app_control",
            "local_update_tools",
            "local_team_control",
            "local_git_status",
            "local_processes",
            "local_read_logs",
            "local_run_golden_test",
        }
        self.assertEqual(names, expected)

    def test_read_only_sql_guards(self) -> None:
        for bad in (
            "DELETE FROM jobs",
            "UPDATE readability_queue SET status='done'",
            "DROP TABLE jobs",
            "SELECT 1; DELETE FROM jobs",
        ):
            with self.assertRaises(ValueError):
                self.svc.call_tool("local_db_query", {"db": "assignments", "sql": bad})

    def test_live_queries(self) -> None:
        if not (PROJECT_ROOT / "assignments.sqlite").is_file():
            self.skipTest(".decomp-rust/assignments.sqlite not present")
        schema = self.svc.call_tool("local_db_schema", {"db": "assignments", "table": "jobs"})
        self.assertTrue(schema["ok"])
        self.assertIn("jobs", schema["tables"])

        q = self.svc.call_tool(
            "local_db_query",
            {"db": "assignments", "sql": "SELECT status, COUNT(*) AS n FROM readability_queue GROUP BY status"},
        )
        self.assertTrue(q["ok"])
        self.assertGreaterEqual(q["row_count"], 1)

        qs = self.svc.call_tool("local_queue_summary", {"top_n": 5})
        self.assertTrue(qs["ok"])
        self.assertIn("readability_queue", qs)

        aud = self.svc.call_tool("local_audit_summary", {"report": "all"})
        self.assertTrue(aud["ok"])
        self.assertIn("reports", aud)

        insp = self.svc.call_tool("local_function_inspect", {"function": "func_000C9370"})
        self.assertTrue(insp["ok"])
        self.assertEqual(insp["function"], "func_000C9370")

        gs = self.svc.call_tool("local_git_status", {"log_count": 3})
        self.assertTrue(gs["ok"])
        self.assertGreaterEqual(len(gs["recent_commits"]), 1)

        app_st = self.svc.call_tool("local_app_control", {"action": "status"})
        self.assertTrue(app_st["ok"])
        self.assertIn("running", app_st)

        ut_st = self.svc.call_tool("local_update_tools", {"action": "status"})
        self.assertTrue(ut_st["ok"])

        logs = self.svc.call_tool("local_read_logs", {"source": "desktop", "lines": 5})
        self.assertTrue(logs["ok"])

    def test_http_loopback_and_proxy_rejection(self) -> None:
        info = self.svc.start_http(port=0, background=True)
        try:
            url = info["url"]
            # Normal local JSON-RPC initialize + tools/list
            req = urllib.request.Request(
                url,
                data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).encode(),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as r:
                self.assertEqual(r.status, 200)
                body = json.loads(r.read().decode())
                self.assertEqual(len(body["result"]["tools"]), 17)
                for t in body["result"]["tools"]:
                    ann = t.get("annotations") or {}
                    self.assertIs(ann.get("destructiveHint"), False, t["name"])
                    self.assertIs(ann.get("openWorldHint"), False, t["name"])

            # Proxy header must be rejected with 403
            for bad_headers in (
                {"Content-Type": "application/json", "CF-Connecting-IP": "1.2.3.4"},
                {"Content-Type": "application/json", "X-Forwarded-For": "10.0.0.1"},
                {"Content-Type": "application/json", "Host": "evil.trycloudflare.com"},
            ):
                bad_req = urllib.request.Request(
                    url,
                    data=b'{"jsonrpc":"2.0","id":2,"method":"ping"}',
                    headers=bad_headers,
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(bad_req, timeout=5)
                self.assertEqual(ctx.exception.code, 403)
        finally:
            self.svc.stop_http()

    def test_stdio_roundtrip(self) -> None:
        payload = (
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            + "\n"
            + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "local_list_reports", "arguments": {}}})
            + "\n"
        )
        proc = subprocess.run(
            [sys.executable, "-m", "decomp_rust.local_mcp", "--project", str(PROJECT_ROOT)],
            input=payload,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        lines = [json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip()]
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[0]["result"]["serverInfo"]["name"], "decomp-rust-local-ops")
        tool_out = json.loads(lines[1]["result"]["content"][0]["text"])
        self.assertTrue(tool_out["ok"])


if __name__ == "__main__":
    unittest.main()
