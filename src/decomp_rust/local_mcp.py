"""Local-Only Operations & Diagnostics MCP Server for `decomp-rust`.

Exposes fast, structured, read-mostly inspection tools for local coding agents
(Antigravity, Claude Code, Codex, Gemini CLI) so agents never need to write
one-off Python scripts to check dashboard status, SQLite schemas/queries,
queues, audit reports, oracles, git state, or running processes.

Security model (strictly local-only):
  - Stdio transport (default): zero listening sockets; communicates over stdin/stdout.
  - Optional Streamable HTTP transport (`--http`, default `127.0.0.1:43721`):
    * Binds strictly to `127.0.0.1` (never `0.0.0.0`).
    * Rejects any non-loopback `Host` header (`127.0.0.1`, `localhost`, `[::1]` only).
    * Rejects any proxy/tunnel forwarding headers (`CF-Connecting-IP`, `X-Forwarded-For`,
      `X-Forwarded-Host`, `Forwarded`) with HTTP 403 so it can never be exposed via
      Cloudflare Tunnel or any reverse proxy.
  - Database safety:
    * `c-matches.sqlite` and `project.sqlite` are ALWAYS opened read-only (`?mode=ro`).
    * `local_db_query` enforces single-statement `SELECT`/`WITH`/`PRAGMA`/`EXPLAIN`
      on a read-only (`?mode=ro` + `PRAGMA query_only=ON`) connection.
    * Only `local_queue_manage` writes to `assignments.sqlite` for bounded queue ops.

Usage:
  # Stdio MCP (recommended for local MCP client configs):
  PYTHONPATH=src .venv/bin/python -m decomp_rust.local_mcp --project .decomp-rust

  # Local-only Streamable HTTP MCP (http://127.0.0.1:43721/mcp):
  PYTHONPATH=src .venv/bin/python -m decomp_rust.local_mcp --project .decomp-rust --http --port 43721

  # Direct CLI one-shot call:
  PYTHONPATH=src .venv/bin/python -m decomp_rust.local_mcp --project .decomp-rust --cli local_queue_summary '{}'
"""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import Counter
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

DEFAULT_PORT = 43721
DEFAULT_DASHBOARD_PORT = 43719
_FUNC_RE = re.compile(r"^func_[0-9A-Fa-f]{8}$")
_SYM_RE = re.compile(r"^(?:func_[0-9A-Fa-f]{8}|D_[0-9A-Fa-f]{6,16}|0x[0-9A-Fa-f]+)$")
_READONLY_SQL_RE = re.compile(r"^\s*(?:SELECT|WITH|PRAGMA|EXPLAIN)\b", re.IGNORECASE)
_FORBIDDEN_SQL_RE = re.compile(
    r"\b(?:INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|ATTACH|DETACH|VACUUM|REINDEX|BEGIN|COMMIT|ROLLBACK)\b",
    re.IGNORECASE,
)
_PROXY_HEADERS = (
    "cf-connecting-ip",
    "cf-ray",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-real-ip",
    "forwarded",
)
_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1", "[::1]"}

_RO_ANNOTATIONS = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}
_SAFE_WRITE_ANNOTATIONS = {
    "readOnlyHint": False,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}
_LOCAL_WRITE_TOOLS = frozenset({
    "local_queue_manage",
    "local_app_control",
    "local_update_tools",
    "local_team_control",
})

_AUDIT_FILES = {
    "addr_trace": "addr_trace_report.json",
    "hunt_schedule": "hunt_schedule.json",
    "polish_abi": "linked-crate/polish_abi_report.json",
    "sentinel_5a": "sentinel_5a_audit.json",
    "calltree_fuzz": "calltree_fuzz_report.json",
    "accuracy_audit": "accuracy_audit.json",
    "global_write_triage": "global_write_triage.json",
    "footprint_audit": "footprint_audit.json",
    "readability_report": "readable-crate/readability_report.json",
    "polish_link_state": "polish_link_state.json",
}


class _JsonFileCache:
    """Stat-keyed cache for large JSON artifacts (oracles, addr_trace, hunt_schedule)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: dict[Path, tuple[int, int, Any]] = {}

    def load(self, path: Path) -> Any | None:
        if not path.is_file():
            return None
        try:
            st = path.stat()
        except OSError:
            return None
        key = (st.st_mtime_ns, st.st_size)
        with self._lock:
            cached = self._entries.get(path)
            if cached and cached[0] == key[0] and cached[1] == key[1]:
                return cached[2]
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        with self._lock:
            self._entries[path] = (key[0], key[1], data)
        return data


class LocalOpsMcpService:
    """Local-only diagnostics, DB query, oracle lookup, and queue-management MCP service."""

    def __init__(
        self,
        root: Path,
        *,
        dashboard_url: str | None = None,
        repo_root: Path | None = None,
    ) -> None:
        self.root = Path(root).resolve()
        self.repo_root = Path(repo_root).resolve() if repo_root else self.root.parent
        port = int(os.environ.get("DECOMP_DASHBOARD_PORT", str(DEFAULT_DASHBOARD_PORT)))
        self.dashboard_url = (dashboard_url or f"http://127.0.0.1:{port}").rstrip("/")
        self.cache = _JsonFileCache()
        self.lock = threading.Lock()
        self.sessions: dict[str, float] = {}
        self.server: ThreadingHTTPServer | None = None
        self.thread: threading.Thread | None = None
        self.port: int | None = None

    # ---- Database Helpers --------------------------------------------------

    def _db_path(self, name: str) -> Path:
        mapping = {
            "assignments": self.root / "assignments.sqlite",
            "project": self.root / "project.sqlite",
            "c_matches": self.root / "c-matches.sqlite",
            "c-matches": self.root / "c-matches.sqlite",
        }
        p = mapping.get(name.strip().lower())
        if p is None:
            raise ValueError(f"Unknown db {name!r}; expected one of: assignments, project, c_matches")
        if not p.is_file():
            raise FileNotFoundError(f"Database not found: {p}")
        return p

    def _connect_ro(self, name: str) -> sqlite3.Connection:
        p = self._db_path(name)
        conn = sqlite3.connect(f"file:{p.resolve()}?mode=ro", uri=True, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only = ON")
        return conn

    def _connect_assignments_rw(self) -> sqlite3.Connection:
        p = self._db_path("assignments")
        conn = sqlite3.connect(p, timeout=30)
        conn.row_factory = sqlite3.Row
        return conn

    def _fetch_dashboard_state(self, timeout: float = 2.0) -> dict | None:
        try:
            with urllib.request.urlopen(f"{self.dashboard_url}/state", timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except (OSError, urllib.error.URLError, ValueError):
            return None

    def _post_dashboard(self, path: str, body: dict | None = None, *, timeout: float = 30.0) -> dict:
        data = json.dumps(body or {}).encode("utf-8")
        req = urllib.request.Request(
            f"{self.dashboard_url}{path}",
            data=data,
            headers={"Content-Type": "application/json", "Origin": self.dashboard_url},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                return json.loads(raw) if raw.strip() else {"ok": True, "status": resp.status}
            except ValueError:
                return {"ok": True, "status": resp.status, "body": raw[:500]}

    def _get_dashboard(self, path: str, *, timeout: float = 5.0) -> dict:
        with urllib.request.urlopen(f"{self.dashboard_url}{path}", timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def _load_project_status_fast(self) -> dict[str, dict]:
        """Read project status quickly via revision_cache.json / Project.status()."""
        try:
            from .cli import Project

            return Project(self.root).status()
        except Exception:
            return {}

    # ---- Tool Schemas ------------------------------------------------------

    def tool_schemas(self) -> list[dict]:
        return [
            {
                "name": "local_dashboard_status",
                "description": (
                    "Fetch live dashboard status from http://127.0.0.1:43719/state (team_active, "
                    "workers, assignments, roster, solver_modes, pipeline, architect, coverage). "
                    "Falls back cleanly to on-disk state if the dashboard is offline."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "include_pipeline": {
                            "type": "boolean",
                            "description": "Include full pipeline stage details (default: false).",
                        },
                    },
                },
            },
            {
                "name": "local_queue_summary",
                "description": (
                    "Instant summary of all decomp-rust work queues: readability_queue (pending critical vs polish vs done), "
                    "win_subsystem_queue (tiers 1-8), jobs, holds, polish, duet_claims, symbol_names, deferred, hard_attempts, "
                    "plus top pending items."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "top_n": {
                            "type": "integer",
                            "description": "Number of top pending readability_queue items to preview (default: 15, max: 50).",
                        },
                    },
                },
            },
            {
                "name": "local_db_schema",
                "description": (
                    "List all tables and their exact column names/types for assignments.sqlite, "
                    "project.sqlite, or c-matches.sqlite (read-only)."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "db": {
                            "type": "string",
                            "enum": ["assignments", "project", "c_matches"],
                            "description": "Target SQLite database (default: assignments).",
                        },
                        "table": {
                            "type": "string",
                            "description": "Optional single table name to inspect.",
                        },
                    },
                },
            },
            {
                "name": "local_db_query",
                "description": (
                    "Run a safe read-only SQL query (SELECT/WITH/PRAGMA/EXPLAIN only) against "
                    "assignments.sqlite, project.sqlite, or c-matches.sqlite."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "db": {
                            "type": "string",
                            "enum": ["assignments", "project", "c_matches"],
                            "description": "Target SQLite database.",
                        },
                        "sql": {
                            "type": "string",
                            "description": "Single read-only SQL statement (SELECT / WITH / PRAGMA / EXPLAIN).",
                        },
                        "params": {
                            "type": "array",
                            "items": {},
                            "description": "Optional positional query parameters.",
                        },
                        "limit": {
                            "type": "integer",
                            "description": "Maximum rows to return (default: 50, max: 200).",
                        },
                    },
                    "required": ["db", "sql"],
                },
            },
            {
                "name": "local_function_inspect",
                "description": (
                    "One-shot deep profile of a function (func_XXXXXXXX): status, readable name, "
                    "ABI oracle signature/callers/callees, readability_queue row, holds, duet_claims, "
                    "addr_trace verdict, hunt_schedule counterexamples/unmocked failures, fixture path, "
                    "and optional verified Rust source snippet."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "function": {
                            "type": "string",
                            "description": "Canonical function symbol, e.g. func_003F09A0.",
                        },
                        "include_source": {
                            "type": "boolean",
                            "description": "Include verified Rust source from the latest passing run (default: false).",
                        },
                        "source_offset": {
                            "type": "integer",
                            "description": "Character offset into verified Rust source (default: 0).",
                        },
                        "source_limit": {
                            "type": "integer",
                            "description": "Max characters of verified Rust source to return (default: 4000, max: 16000).",
                        },
                    },
                    "required": ["function"],
                },
            },
            {
                "name": "local_search_functions",
                "description": (
                    "Search functions by symbol prefix, readable name, queue reason substring, "
                    "status filter (verified/open/held/queued_critical/queued_polish/unnamed), or size bounds."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": {
                            "type": "string",
                            "description": "Case-insensitive substring matching function name, readable_name, or queue reason.",
                        },
                        "filter": {
                            "type": "string",
                            "enum": ["all", "verified", "open", "held", "queued_critical", "queued_polish", "unnamed"],
                            "description": "Filter bucket (default: all).",
                        },
                        "min_size": {"type": "integer", "description": "Minimum retail byte size."},
                        "max_size": {"type": "integer", "description": "Maximum retail byte size."},
                        "limit": {"type": "integer", "description": "Max results (default: 30, max: 200)."},
                    },
                },
            },
            {
                "name": "local_audit_summary",
                "description": (
                    "Summarize or paginate items from any on-disk audit report: addr_trace, hunt_schedule, "
                    "polish_abi, sentinel_5a, calltree_fuzz, accuracy_audit, global_write_triage, "
                    "footprint_audit, readability_report, polish_link_state."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "report": {
                            "type": "string",
                            "enum": list(_AUDIT_FILES.keys()) + ["all"],
                            "description": "Report name or 'all' for a summary of every report (default: all).",
                        },
                        "category": {
                            "type": "string",
                            "description": "Optional filter (e.g. 'flagged', 'missing_write', 'behaviour_mismatch', 'unmocked_real').",
                        },
                        "limit": {"type": "integer", "description": "Max detail items to return (default: 25, max: 100)."},
                        "offset": {"type": "integer", "description": "Pagination offset (default: 0)."},
                    },
                },
            },
            {
                "name": "local_oracle_query",
                "description": (
                    "Query abi_oracle.json, vtable_oracle.json, and global_map.json for any "
                    "function (func_XXXXXXXX), global (D_XXXXXXXX), or hex address."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "symbol": {
                            "type": "string",
                            "description": "Symbol or hex address (func_XXXXXXXX, D_XXXXXXXX, or 0x...).",
                        },
                    },
                    "required": ["symbol"],
                },
            },
            {
                "name": "local_list_reports",
                "description": "List all .json and .md report/state files in .decomp-rust/ and .decomp-rust/linked-crate/ with sizes and timestamps.",
                "inputSchema": {"type": "object", "properties": {}},
            },
            {
                "name": "local_queue_manage",
                "description": (
                    "Perform bounded, safe queue maintenance on assignments.sqlite: "
                    "enqueue_audit (add critical audit functions), enqueue_polish (top up readability_queue "
                    "with N unnamed verified functions), requeue_function (set back to pending), "
                    "mark_done (mark function done), reset_stuck_jobs (clear working rows only when team is stopped), "
                    "reset_subsystem (reset an in_progress win_subsystem_queue tier back to pending)."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": [
                                "enqueue_audit",
                                "enqueue_polish",
                                "requeue_function",
                                "mark_done",
                                "reset_stuck_jobs",
                                "reset_subsystem",
                            ],
                        },
                        "items": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "function": {"type": "string"},
                                    "priority": {"type": "number"},
                                    "score": {"type": "integer"},
                                    "reason": {"type": "string"},
                                },
                                "required": ["function"],
                            },
                            "description": "Items for enqueue_audit.",
                        },
                        "limit": {
                            "type": "integer",
                            "description": "Number of unnamed verified functions for enqueue_polish (default: 500, max: 2000).",
                        },
                        "function": {"type": "string", "description": "Target function for requeue_function or mark_done."},
                        "subsystem": {"type": "string", "description": "Target subsystem name for reset_subsystem."},
                    },
                    "required": ["action"],
                },
            },
            {
                "name": "local_app_control",
                "description": (
                    "Control the local decomp-rust desktop app lifecycle: status, start, stop, or restart. "
                    "Preserves GUI DISPLAY/XAUTHORITY/RUSTC environment and verifies ports 43719/43720/43721."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": ["status", "start", "stop", "restart"],
                            "description": "Lifecycle action (default: status).",
                        },
                        "port": {
                            "type": "integer",
                            "description": "Dashboard port when starting/restarting (default: 43719).",
                        },
                    },
                },
            },
            {
                "name": "local_update_tools",
                "description": (
                    "Hot-swap Python tool modules and rebuild changed native accelerators without restarting the app "
                    "(POST /tools/update), or inspect tool_reloader status / drain-restart."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": ["update", "status", "drain_restart", "cancel_drain"],
                            "description": "Tool-reloader action (default: update).",
                        },
                    },
                },
            },
            {
                "name": "local_team_control",
                "description": "Start or stop the solver team or Duet MCP server on the live dashboard.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": ["start", "stop", "duet_start", "duet_stop"],
                        },
                    },
                    "required": ["action"],
                },
            },
            {
                "name": "local_git_status",
                "description": "Show git branch, remotes, short working-tree status, and recent commits for this repository.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "log_count": {"type": "integer", "description": "Number of recent commits to show (default: 10, max: 50)."},
                    },
                },
            },
            {
                "name": "local_processes",
                "description": "List running decomp_rust, replay_pool, decomp_cegar_rs, gtkwindow, and cloudflared processes plus loopback ports 43719-43725.",
                "inputSchema": {"type": "object", "properties": {}},
            },
            {
                "name": "local_read_logs",
                "description": "Tail recent log lines from the local desktop app (/tmp/decomp_desktop.log), detached control log (/tmp/decomp_desktop_ctl.log), or cloudflared Docker container (jolly_jepsen).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "source": {
                            "type": "string",
                            "enum": ["desktop", "desktop_ctl", "cloudflared"],
                            "description": "Log source (default: desktop).",
                        },
                        "lines": {"type": "integer", "description": "Number of tail lines (default: 60, max: 300)."},
                    },
                },
            },
            {
                "name": "local_run_golden_test",
                "description": "Run tests/test_synth_golden.py to verify zero revision drift and CEGAR soundness, returning structured pass/fail, verified counts, elapsed seconds, and output tail.",
                "inputSchema": {"type": "object", "properties": {}},
            },
        ]

    # ---- Tool Implementations ----------------------------------------------

    def _dashboard_status(self, *, include_pipeline: bool = False) -> dict:
        st = self._fetch_dashboard_state()
        if st is None:
            agents = {}
            ap = self.root / "agents.json"
            if ap.is_file():
                try:
                    agents = json.loads(ap.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    pass
            return {
                "ok": True,
                "dashboard_online": False,
                "dashboard_url": self.dashboard_url,
                "agents_json": agents,
                "polish_link_state": self.cache.load(self.root / "polish_link_state.json") if include_pipeline else None,
            }
        out = {
            "ok": True,
            "dashboard_online": True,
            "dashboard_url": self.dashboard_url,
            "team_active": st.get("team_active"),
            "team_stopping": st.get("team_stopping"),
            "team_message": st.get("team_message"),
            "ready": st.get("ready"),
            "draining": st.get("draining"),
            "workers": st.get("workers"),
            "roster": st.get("roster"),
            "solver_modes": st.get("solver_modes"),
            "session_limit": st.get("session_limit"),
            "auto_route": st.get("auto_route"),
            "assignments_count": len(st.get("assignments") or []),
            "assignments": [
                {
                    "solver": a.get("solver"),
                    "task_preview": str(a.get("task") or "")[:160],
                }
                for a in (st.get("assignments") or [])[:16]
            ],
            "coverage": st.get("coverage"),
            "fixtures": st.get("fixtures"),
            "fixtures_total": st.get("fixtures_total"),
            "architect": st.get("architect"),
            "polish_link_summary": {
                k: (st.get("polish_link") or {}).get(k)
                for k in ("status", "stage", "message", "elapsed_s")
            }
            if isinstance(st.get("polish_link"), dict)
            else st.get("polish_link"),
        }
        if include_pipeline:
            out["pipeline"] = st.get("pipeline")
        return out

    def _queue_summary(self, *, top_n: int = 15) -> dict:
        top_n = max(1, min(int(top_n or 15), 50))
        out: dict[str, Any] = {"ok": True}
        with closing(self._connect_ro("assignments")) as db:
            tables = {
                r[0]
                for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            if "readability_queue" in tables:
                by_status = dict(
                    db.execute("SELECT status, COUNT(*) FROM readability_queue GROUP BY status").fetchall()
                )
                crit_pending = db.execute(
                    "SELECT COUNT(*) FROM readability_queue WHERE status='pending' AND priority >= 190"
                ).fetchone()[0]
                polish_pending = db.execute(
                    "SELECT COUNT(*) FROM readability_queue WHERE status='pending' AND priority < 190"
                ).fetchone()[0]
                top_rows = [
                    dict(r)
                    for r in db.execute(
                        "SELECT function, score, priority, substr(reason, 1, 140) AS reason "
                        "FROM readability_queue WHERE status='pending' "
                        "ORDER BY priority DESC, score ASC, function ASC LIMIT ?",
                        (top_n,),
                    ).fetchall()
                ]
                out["readability_queue"] = {
                    "by_status": by_status,
                    "pending_critical": crit_pending,
                    "pending_polish": polish_pending,
                    "top_pending": top_rows,
                }
            if "win_subsystem_queue" in tables:
                out["win_subsystem_queue"] = [
                    dict(r)
                    for r in db.execute(
                        "SELECT subsystem, tier, boundary_count, internal_count, status "
                        "FROM win_subsystem_queue ORDER BY tier ASC, subsystem ASC"
                    ).fetchall()
                ]
            if "jobs" in tables:
                out["jobs"] = [
                    {
                        "solver": r["solver"],
                        "state": r["state"],
                        "task": str(r["task"] or "")[:140],
                    }
                    for r in db.execute("SELECT solver, state, task FROM jobs").fetchall()
                ]
            if "duet_claims" in tables:
                out["duet_claims"] = {
                    "by_status": dict(
                        db.execute("SELECT status, COUNT(*) FROM duet_claims GROUP BY status").fetchall()
                    ),
                    "recent": [
                        {
                            "function": r["function"],
                            "mode": r["mode"],
                            "worker": r["worker"],
                            "status": r["status"],
                            "age_s": round(time.time() - float(r["claimed_at"] or 0), 1),
                            "result": str(r["result"] or "")[:100],
                        }
                        for r in db.execute(
                            "SELECT function, mode, worker, status, claimed_at, result "
                            "FROM duet_claims ORDER BY claimed_at DESC LIMIT 8"
                        ).fetchall()
                    ],
                }
            for tbl in ("polish", "deferred", "symbol_names", "hard_attempts"):
                if tbl in tables:
                    out[f"{tbl}_count"] = db.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0]

        if (self.root / "project.sqlite").is_file():
            with closing(self._connect_ro("project")) as pdb:
                ptables = {
                    r[0]
                    for r in pdb.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
                }
                if "holds" in ptables:
                    out["holds_by_reason"] = dict(
                        pdb.execute("SELECT reason, COUNT(*) FROM holds GROUP BY reason").fetchall()
                    )
        return out

    def _db_schema(self, *, db: str = "assignments", table: str = "") -> dict:
        with closing(self._connect_ro(db)) as conn:
            tables = [
                r[0]
                for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
                ).fetchall()
            ]
            if table:
                if table not in tables:
                    raise ValueError(f"Table {table!r} not found in {db}; available: {tables}")
                tables = [table]
            schema = {}
            for t in tables:
                cols = [
                    {"name": r[1], "type": r[2], "notnull": bool(r[3]), "pk": bool(r[5])}
                    for r in conn.execute(f'PRAGMA table_info("{t}")').fetchall()
                ]
                cnt = conn.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0]
                schema[t] = {"rows": cnt, "columns": cols}
        return {"ok": True, "db": db, "tables": schema}

    def _db_query(
        self,
        *,
        db: str,
        sql: str,
        params: list[Any] | None = None,
        limit: int = 50,
    ) -> dict:
        q = (sql or "").strip()
        if not q:
            raise ValueError("sql must be non-empty")
        # Disallow multi-statement queries
        stripped_end = q.rstrip().rstrip(";")
        if ";" in stripped_end:
            raise ValueError("Only a single read-only SQL statement is allowed")
        if not _READONLY_SQL_RE.match(stripped_end):
            raise ValueError("Only SELECT, WITH, PRAGMA, or EXPLAIN queries are permitted")
        if _FORBIDDEN_SQL_RE.search(stripped_end):
            raise ValueError("Write or transaction SQL keywords are not permitted in local_db_query")
        cap = max(1, min(int(limit or 50), 200))
        with closing(self._connect_ro(db)) as conn:
            cur = conn.execute(stripped_end, tuple(params or ()))
            rows = cur.fetchmany(cap + 1)
            truncated = len(rows) > cap
            rows = rows[:cap]
            cols = [d[0] for d in (cur.description or [])]
            data = [{cols[i]: row[i] for i in range(len(cols))} for row in rows]
        return {
            "ok": True,
            "db": db,
            "columns": cols,
            "row_count": len(data),
            "truncated": truncated,
            "rows": data,
        }

    def _function_inspect(
        self,
        *,
        function: str,
        include_source: bool = False,
        source_offset: int = 0,
        source_limit: int = 4000,
    ) -> dict:
        fn = (function or "").strip()
        if not _FUNC_RE.fullmatch(fn):
            raise ValueError(f"Expected canonical function name func_XXXXXXXX, got {fn!r}")
        out: dict[str, Any] = {
            "ok": True,
            "function": fn,
            "has_fixture": (self.root / "fixtures" / f"{fn}.json").is_file(),
        }
        # Project status
        st = self._load_project_status_fast()
        if fn in st:
            out["project_status"] = st[fn]

        # Assignments DB details
        with closing(self._connect_ro("assignments")) as db:
            tables = {
                r[0]
                for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            if "symbol_names" in tables:
                r = db.execute(
                    "SELECT readable_name, module, summary, param_names FROM symbol_names WHERE function=?",
                    (fn,),
                ).fetchone()
                out["symbol_name"] = dict(r) if r else None
            if "readability_queue" in tables:
                r = db.execute(
                    "SELECT score, priority, reason, status FROM readability_queue WHERE function=?",
                    (fn,),
                ).fetchone()
                out["readability_queue"] = dict(r) if r else None
            if "duet_claims" in tables:
                r = db.execute(
                    "SELECT mode, worker, status, claimed_at, result FROM duet_claims WHERE function=?",
                    (fn,),
                ).fetchone()
                out["duet_claim"] = dict(r) if r else None
            if "inventory_check" in tables:
                r = db.execute("SELECT * FROM inventory_check WHERE name=?", (fn,)).fetchone()
                if r:
                    out["inventory"] = dict(r)

        # Holds
        if (self.root / "project.sqlite").is_file():
            with closing(self._connect_ro("project")) as pdb:
                if pdb.execute("SELECT 1 FROM sqlite_master WHERE name='holds'").fetchone():
                    out["holds"] = [
                        dict(r)
                        for r in pdb.execute("SELECT * FROM holds WHERE name=?", (fn,)).fetchall()
                    ]

        # ABI oracle
        abi = self.cache.load(self.root / "abi_oracle.json")
        if isinstance(abi, dict):
            finfo = (abi.get("functions") or {}).get(fn)
            if finfo:
                out["abi_oracle"] = finfo

        # addr_trace_report
        at = self.cache.load(self.root / "addr_trace_report.json")
        if isinstance(at, dict) and isinstance(at.get("results"), list):
            for rec in at["results"]:
                if rec.get("function") == fn:
                    out["addr_trace"] = rec
                    break

        # hunt_schedule
        hs = self.cache.load(self.root / "hunt_schedule.json")
        if isinstance(hs, dict):
            ce_hits = [x for x in (hs.get("counterexamples") or []) if x.get("function") == fn]
            uf_hits = [x for x in (hs.get("unmocked_failures") or []) if x.get("function") == fn]
            if ce_hits or uf_hits:
                out["hunt"] = {"counterexamples": ce_hits, "unmocked_failures": uf_hits}

        # Verified Rust source (optional)
        if include_source:
            run_id = (st.get(fn) or {}).get("run")
            if run_id:
                src_path = self.root / "runs" / run_id / "candidate.rs"
                if src_path.is_file():
                    text = src_path.read_text(encoding="utf-8", errors="replace")
                    off = max(0, int(source_offset or 0))
                    lim = max(256, min(int(source_limit or 4000), 16000))
                    out["source"] = {
                        "run": run_id,
                        "total_chars": len(text),
                        "offset": off,
                        "returned_chars": len(text[off : off + lim]),
                        "text": text[off : off + lim],
                    }
        return out

    def _search_functions(
        self,
        *,
        query: str = "",
        filter_mode: str = "all",
        min_size: int | None = None,
        max_size: int | None = None,
        limit: int = 30,
    ) -> dict:
        q = (query or "").strip().lower()
        cap = max(1, min(int(limit or 30), 200))
        st = self._load_project_status_fast()

        with closing(self._connect_ro("assignments")) as db:
            tables = {
                r[0]
                for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            sn_map = (
                {
                    r[0]: (r[1], r[2])
                    for r in db.execute("SELECT function, readable_name, module FROM symbol_names").fetchall()
                }
                if "symbol_names" in tables
                else {}
            )
            rq_map = (
                {
                    r[0]: (r[1], r[2], r[3])
                    for r in db.execute(
                        "SELECT function, status, priority, reason FROM readability_queue"
                    ).fetchall()
                }
                if "readability_queue" in tables
                else {}
            )
            sz_map = (
                dict(db.execute("SELECT name, size FROM inventory_check").fetchall())
                if "inventory_check" in tables
                else {}
            )

        holds = set()
        if (self.root / "project.sqlite").is_file():
            with closing(self._connect_ro("project")) as pdb:
                if pdb.execute("SELECT 1 FROM sqlite_master WHERE name='holds'").fetchone():
                    holds = {r[0] for r in pdb.execute("SELECT name FROM holds").fetchall()}

        matches = []
        for fn, info in st.items():
            status = info.get("status", "unknown")
            rq = rq_map.get(fn)
            sn = sn_map.get(fn)
            sz = int(sz_map.get(fn) or 0)

            if filter_mode == "verified" and status != "verified":
                continue
            if filter_mode == "open" and status != "open":
                continue
            if filter_mode == "held" and fn not in holds:
                continue
            if filter_mode == "queued_critical" and not (rq and rq[0] == "pending" and float(rq[1] or 0) >= 190):
                continue
            if filter_mode == "queued_polish" and not (rq and rq[0] == "pending" and float(rq[1] or 0) < 190):
                continue
            if filter_mode == "unnamed" and (status != "verified" or fn in sn_map):
                continue

            if min_size is not None and sz < int(min_size):
                continue
            if max_size is not None and sz > int(max_size):
                continue

            if q:
                hay = " ".join(
                    [
                        fn,
                        str(sn[0]) if sn else "",
                        str(sn[1]) if sn else "",
                        str(rq[2]) if rq else "",
                    ]
                ).lower()
                if q not in hay:
                    continue

            matches.append(
                {
                    "function": fn,
                    "status": status,
                    "size": sz,
                    "readable_name": sn[0] if sn else None,
                    "held": fn in holds,
                    "queue_status": rq[0] if rq else None,
                    "queue_priority": rq[1] if rq else None,
                    "queue_reason": str(rq[2])[:100] if rq else None,
                }
            )
            if len(matches) >= cap:
                break

        return {"ok": True, "count": len(matches), "filter": filter_mode, "query": query, "results": matches}

    def _audit_summary(
        self,
        *,
        report: str = "all",
        category: str = "",
        limit: int = 25,
        offset: int = 0,
    ) -> dict:
        cap = max(1, min(int(limit or 25), 100))
        off = max(0, int(offset or 0))
        cat = (category or "").strip().lower()

        if report == "all":
            summary = {}
            for name, rel in _AUDIT_FILES.items():
                p = self.root / rel
                if not p.is_file():
                    summary[name] = {"present": False}
                    continue
                data = self.cache.load(p)
                if not isinstance(data, dict):
                    summary[name] = {"present": True, "type": type(data).__name__}
                    continue
                entry: dict[str, Any] = {"present": True, "size_bytes": p.stat().st_size}
                if name == "addr_trace":
                    entry["counts"] = data.get("counts")
                    entry["done"] = data.get("done")
                elif name == "hunt_schedule":
                    entry["totals"] = data.get("totals")
                elif name == "polish_abi":
                    entry.update(
                        {
                            k: data.get(k)
                            for k in ("verified_functions", "abi_mismatches_before", "auto_fixed", "failed_fixes")
                        }
                    )
                elif name == "sentinel_5a":
                    entry.update(
                        {
                            k: data.get(k)
                            for k in ("total_sentinel_5a", "critical_caller_reads_rax", "benign_void")
                        }
                    )
                elif name == "calltree_fuzz":
                    entry.update(
                        {
                            k: data.get(k)
                            for k in ("roots_attempted", "roots_with_valid_inputs", "failing_roots_count")
                        }
                    )
                elif name == "polish_link_state":
                    entry.update({k: data.get(k) for k in ("status", "stage", "message", "elapsed_s")})
                else:
                    entry["keys"] = {
                        k: (len(v) if isinstance(v, (list, dict)) else v)
                        for k, v in list(data.items())[:10]
                    }
                summary[name] = entry
            return {"ok": True, "reports": summary}

        rel = _AUDIT_FILES.get(report)
        if not rel:
            raise ValueError(f"Unknown report {report!r}")
        data = self.cache.load(self.root / rel)
        if data is None:
            return {"ok": False, "error": f"Report not found: {self.root / rel}"}

        if report == "addr_trace":
            rows = [r for r in (data.get("results") or []) if r.get("verdict") == "flagged"]
            if cat and cat != "flagged":
                rows = [r for r in rows if cat in (r.get("flagged_kinds") or [])]
            return {
                "ok": True,
                "report": report,
                "counts": data.get("counts"),
                "matched": len(rows),
                "items": rows[off : off + cap],
            }

        if report == "hunt_schedule":
            if cat == "unmocked_real" or cat == "unmocked":
                rows = data.get("unmocked_failures") or []
                if cat == "unmocked_real":
                    rows = [
                        x
                        for x in rows
                        if "Un-mocked mismatch" in str(x.get("detail") or "")
                        and "5a5a5a5a" not in str(x.get("detail") or "").lower()
                    ]
            else:
                rows = data.get("counterexamples") or []
                if cat:
                    rows = [x for x in rows if cat in str(x.get("kind") or "").lower()]
            return {
                "ok": True,
                "report": report,
                "totals": data.get("totals"),
                "matched": len(rows),
                "items": rows[off : off + cap],
            }

        if report == "polish_abi":
            rows = data.get("failed_items") or []
            return {
                "ok": True,
                "report": report,
                "summary": {k: v for k, v in data.items() if not isinstance(v, list)},
                "matched": len(rows),
                "items": rows[off : off + cap],
            }

        if report == "sentinel_5a":
            rows = data.get("critical") or []
            return {
                "ok": True,
                "report": report,
                "summary": {k: v for k, v in data.items() if not isinstance(v, list)},
                "matched": len(rows),
                "items": rows[off : off + cap],
            }

        return {"ok": True, "report": report, "data": data}

    def _oracle_query(self, *, symbol: str) -> dict:
        sym = (symbol or "").strip()
        if not _SYM_RE.fullmatch(sym):
            raise ValueError(f"Expected func_XXXXXXXX, D_XXXXXXXX, or 0x... address, got {sym!r}")
        out: dict[str, Any] = {"ok": True, "symbol": sym}

        abi = self.cache.load(self.root / "abi_oracle.json")
        if isinstance(abi, dict):
            if sym in (abi.get("functions") or {}):
                out["abi_function"] = abi["functions"][sym]
            if sym in (abi.get("globals") or {}):
                out["abi_global"] = abi["globals"][sym]

        gmap = self.cache.load(self.root / "global_map.json")
        if isinstance(gmap, dict):
            if sym in (gmap.get("globals") or {}):
                out["global_map"] = gmap["globals"][sym]
            atomic = gmap.get("atomic_functions") or {}
            if sym in atomic:
                # global_map.json stores atomic_functions as a sorted list of names.
                out["atomic_function"] = atomic[sym] if isinstance(atomic, dict) else True

        vt = self.cache.load(self.root / "vtable_oracle.json")
        if isinstance(vt, dict):
            methods = vt.get("methods") or {}
            if isinstance(methods, dict) and sym in methods:
                out["virtual_method"] = methods[sym]
            vtables = vt.get("vtables") or {}
            if not isinstance(vtables, dict):
                vtables = {}
            if sym in vtables:
                out["vtable"] = vtables[sym]
            elif sym.startswith("func_"):
                hits = []
                for vaddr, vinfo in vtables.items():
                    slots = vinfo.get("slots") or vinfo.get("methods") or []
                    if any(sym in str(s) for s in slots):
                        hits.append({"vtable": vaddr, "slot_count": len(slots)})
                        if len(hits) >= 10:
                            break
                if hits:
                    out["vtable_memberships"] = hits
        return out

    def _list_reports(self) -> dict:
        entries = []
        for base in (self.root, self.root / "linked-crate", self.root / "readable-crate"):
            if not base.is_dir():
                continue
            for p in sorted(base.iterdir()):
                if p.is_file() and p.suffix in (".json", ".md", ".sqlite"):
                    st = p.stat()
                    entries.append(
                        {
                            "path": str(p.relative_to(self.root)),
                            "size_bytes": st.st_size,
                            "mtime": round(st.st_mtime, 1),
                        }
                    )
        entries.sort(key=lambda x: -x["mtime"])
        return {"ok": True, "root": str(self.root), "files": entries}

    def _queue_manage(
        self,
        *,
        action: str,
        items: list[dict] | None = None,
        limit: int = 500,
        function: str = "",
        subsystem: str = "",
    ) -> dict:
        if action == "enqueue_audit":
            if not items:
                raise ValueError("items list is required for enqueue_audit")
            if len(items) > 200:
                raise ValueError("At most 200 items per enqueue_audit call")
            added = 0
            with closing(self._connect_assignments_rw()) as conn, conn:
                for it in items:
                    fn = str(it.get("function") or "").strip()
                    if not _FUNC_RE.fullmatch(fn):
                        raise ValueError(f"Invalid function name: {fn!r}")
                    prio = float(it.get("priority", 215.0))
                    score = int(it.get("score", 15))
                    reason = str(it.get("reason") or "audit finding")[:240]
                    conn.execute(
                        "INSERT OR REPLACE INTO readability_queue(function, score, priority, reason, status) "
                        "VALUES(?,?,?,?, 'pending')",
                        (fn, score, prio, reason),
                    )
                    added += 1
            return {"ok": True, "action": action, "enqueued": added}

        if action == "enqueue_polish":
            cap = max(1, min(int(limit or 500), 2000))
            st = self._load_project_status_fast()
            verified = {fn for fn, info in st.items() if info.get("status") == "verified"}
            with closing(self._connect_assignments_rw()) as conn, conn:
                in_rq = {r[0] for r in conn.execute("SELECT function FROM readability_queue").fetchall()}
                in_sn = {r[0] for r in conn.execute("SELECT function FROM symbol_names").fetchall()}
                sz_map = dict(conn.execute("SELECT name, size FROM inventory_check").fetchall())
                cands = list(verified - in_rq - in_sn)
                cands.sort(
                    key=lambda fn: (
                        0 if 128 <= int(sz_map.get(fn) or 0) <= 2048 else 1,
                        -min(int(sz_map.get(fn) or 0), 2048),
                        fn,
                    )
                )
                added = 0
                for fn in cands[:cap]:
                    sz = int(sz_map.get(fn) or 0)
                    prio = 100.0 if 128 <= sz <= 2048 else 60.0
                    cur = conn.execute(
                        "INSERT OR IGNORE INTO readability_queue(function, score, priority, reason, status) "
                        "VALUES(?,?,?,?, 'pending')",
                        (fn, 65, prio, f"unnamed_function, readability_refactor ({sz} bytes)"),
                    )
                    if cur.rowcount:
                        added += 1
                pending_total = conn.execute(
                    "SELECT COUNT(*) FROM readability_queue WHERE status='pending'"
                ).fetchone()[0]
            return {
                "ok": True,
                "action": action,
                "enqueued": added,
                "pending_total": pending_total,
                "remaining_unnamed": max(0, len(cands) - added),
            }

        if action == "requeue_function":
            fn = (function or "").strip()
            if not _FUNC_RE.fullmatch(fn):
                raise ValueError(f"Invalid function name: {fn!r}")
            with closing(self._connect_assignments_rw()) as conn, conn:
                rc = conn.execute(
                    "UPDATE readability_queue SET status='pending' WHERE function=?",
                    (fn,),
                ).rowcount
            return {"ok": True, "action": action, "function": fn, "updated": rc}

        if action == "mark_done":
            fn = (function or "").strip()
            if not _FUNC_RE.fullmatch(fn):
                raise ValueError(f"Invalid function name: {fn!r}")
            with closing(self._connect_assignments_rw()) as conn, conn:
                rc = conn.execute(
                    "UPDATE readability_queue SET status='done' WHERE function=?",
                    (fn,),
                ).rowcount
            return {"ok": True, "action": action, "function": fn, "updated": rc}

        if action == "reset_stuck_jobs":
            st = self._fetch_dashboard_state()
            if st and st.get("team_active"):
                raise ValueError("Refusing reset_stuck_jobs while dashboard team_active is True")
            with closing(self._connect_assignments_rw()) as conn, conn:
                rc = conn.execute("DELETE FROM jobs WHERE state='working'").rowcount
            return {"ok": True, "action": action, "cleared": rc}

        if action == "reset_subsystem":
            sub = (subsystem or "").strip()
            if not sub:
                raise ValueError("subsystem is required for reset_subsystem")
            with closing(self._connect_assignments_rw()) as conn, conn:
                rc = conn.execute(
                    "UPDATE win_subsystem_queue SET status='pending' WHERE subsystem=? AND status='in_progress'",
                    (sub,),
                ).rowcount
            return {"ok": True, "action": action, "subsystem": sub, "updated": rc}

        raise ValueError(f"Unknown action: {action!r}")

    def _find_desktop_pids(self) -> list[int]:
        ps = subprocess.run(["ps", "-eo", "pid,args"], capture_output=True, text=True, timeout=5)
        pids: list[int] = []
        for ln in ps.stdout.splitlines()[1:]:
            parts = ln.strip().split(None, 1)
            if len(parts) != 2 or not parts[0].isdigit():
                continue
            pid = int(parts[0])
            cmd = parts[1]
            if ("decomp_rust.cli" in cmd and " desktop" in cmd) or "decomp_rust/gtkwindow.py" in cmd:
                pids.append(pid)
        return pids

    def _desktop_launch_env(self) -> dict[str, str]:
        env = dict(os.environ)
        env.setdefault("DISPLAY", ":0")
        env.setdefault("XAUTHORITY", str(Path.home() / ".Xauthority"))
        uid = os.getuid()
        env.setdefault("XDG_RUNTIME_DIR", f"/run/user/{uid}")
        env.setdefault("DBUS_SESSION_BUS_ADDRESS", f"unix:path=/run/user/{uid}/bus")
        env["PYTHONPATH"] = str(self.repo_root / "src")
        default_rustc = "/home/Trist/Documents/Codex/2026-12-07/https-github-com-larpcity-larp-https/work/rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin/rustc"
        if not env.get("RUSTC") and Path(default_rustc).is_file():
            env["RUSTC"] = default_rustc
        return env

    def _app_control(self, *, action: str = "status", port: int = DEFAULT_DASHBOARD_PORT) -> dict:
        import signal

        act = (action or "status").strip().lower()
        bind_port = int(port or DEFAULT_DASHBOARD_PORT)
        pids = self._find_desktop_pids()

        if act == "status":
            st = self._fetch_dashboard_state(timeout=1.5)
            return {
                "ok": True,
                "action": "status",
                "running": bool(pids),
                "pids": pids,
                "dashboard_online": st is not None,
                "team_active": st.get("team_active") if st else None,
            }

        venv_py = self.repo_root / ".venv" / "bin" / "python"
        py_exe = str(venv_py if venv_py.is_file() else Path(sys.executable))
        self_pid = os.getpid()

        # If invoked over the in-process HTTP server (43721) inside the desktop app itself,
        # hand stop/restart to a tiny detached helper so we return a clean JSON-RPC response first.
        if act in ("stop", "restart") and self_pid in pids:
            helper_cmd = [
                py_exe,
                "-m",
                "decomp_rust.local_mcp",
                "--project",
                str(self.root),
                "--cli",
                "local_app_control",
                json.dumps({"action": act, "port": bind_port}),
            ]
            shell_cmd = (
                f"sleep 0.35 && PYTHONPATH={str(self.repo_root / 'src')!r} "
                + " ".join(subprocess.list2cmdline([c]) for c in helper_cmd)
                + " >/tmp/decomp_desktop_ctl.log 2>&1"
            )
            subprocess.Popen(
                ["bash", "-c", shell_cmd],
                cwd=self.repo_root,
                env=self._desktop_launch_env(),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            return {
                "ok": True,
                "action": act,
                "scheduled": True,
                "note": f"Detached {act} scheduled in 0.35s so this HTTP response completes cleanly.",
            }

        stopped_pids: list[int] = []
        if act in ("stop", "restart"):
            for pid in pids:
                try:
                    os.kill(pid, signal.SIGTERM)
                    stopped_pids.append(pid)
                except OSError:
                    pass
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline and self._find_desktop_pids():
                time.sleep(0.25)
            if act == "stop":
                rem = self._find_desktop_pids()
                return {"ok": not rem, "action": "stop", "stopped_pids": stopped_pids, "remaining_pids": rem}

        if act in ("start", "restart"):
            existing = self._find_desktop_pids()
            if existing and act == "start":
                return {"ok": True, "action": "start", "already_running": True, "pids": existing}
            log_fp = open("/tmp/decomp_desktop.log", "wb")
            try:
                proc = subprocess.Popen(
                    [
                        py_exe,
                        "-m",
                        "decomp_rust.cli",
                        "--project",
                        str(self.root),
                        "desktop",
                        "--port",
                        str(bind_port),
                    ],
                    cwd=self.repo_root,
                    env=self._desktop_launch_env(),
                    stdin=subprocess.DEVNULL,
                    stdout=log_fp,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                )
            finally:
                log_fp.close()
            deadline = time.monotonic() + 10.0
            online = False
            while time.monotonic() < deadline:
                if self._fetch_dashboard_state(timeout=1.0) is not None:
                    online = True
                    break
                time.sleep(0.35)
            return {
                "ok": online,
                "action": act,
                "stopped_pids": stopped_pids,
                "new_pid": proc.pid,
                "dashboard_online": online,
                "port": bind_port,
            }

        raise ValueError(f"Unknown app control action: {action!r}")

    def _update_tools(self, *, action: str = "update") -> dict:
        act = (action or "update").strip().lower()
        if act == "status":
            try:
                return {"ok": True, "source": "dashboard", **self._get_dashboard("/tools/status")}
            except Exception:
                from . import tool_reloader

                return {"ok": True, "source": "direct", **tool_reloader.status()}
        if act == "update":
            try:
                return {"ok": True, "source": "dashboard", **self._post_dashboard("/tools/update", timeout=120.0)}
            except Exception:
                from . import tool_reloader

                return {"source": "direct", **tool_reloader.update_tools()}
        if act == "drain_restart":
            return {"ok": True, "source": "dashboard", **self._post_dashboard("/tools/drain-restart")}
        if act == "cancel_drain":
            return {"ok": True, "source": "dashboard", **self._post_dashboard("/tools/cancel-drain")}
        raise ValueError(f"Unknown update_tools action: {action!r}")

    def _team_control(self, *, action: str) -> dict:
        act = (action or "").strip().lower()
        routes = {
            "start": "/team/start",
            "stop": "/team/stop",
            "duet_start": "/duet/start",
            "duet_stop": "/duet/stop",
        }
        route = routes.get(act)
        if not route:
            raise ValueError(f"Unknown team control action: {action!r}")
        res = self._post_dashboard(route, timeout=15.0)
        return {"ok": True, "action": act, "response": res}

    def _git_status(self, *, log_count: int = 10) -> dict:
        n = max(1, min(int(log_count or 10), 50))
        def _run(args: list[str]) -> str:
            r = subprocess.run(
                ["git", *args],
                cwd=self.repo_root,
                capture_output=True,
                text=True,
                timeout=10,
            )
            return r.stdout.strip()
        return {
            "ok": True,
            "repo_root": str(self.repo_root),
            "branch": _run(["status", "-sb"]).splitlines()[:1],
            "status_short": _run(["status", "--short"]).splitlines()[:100],
            "remotes": _run(["remote", "-v"]).splitlines(),
            "recent_commits": _run(["log", f"-n{n}", "--oneline", "--decorate"]).splitlines(),
        }

    def _processes(self) -> dict:
        ps = subprocess.run(
            ["ps", "-eo", "pid,pcpu,pmem,etime,args"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        procs = []
        for ln in ps.stdout.splitlines()[1:]:
            if any(
                k in ln
                for k in ("decomp_rust", "decomp_cegar_rs", "replay_pool", "gtkwindow.py", "cloudflared")
            ):
                if "local_mcp" in ln and "ps -eo" in ln:
                    continue
                procs.append(ln.strip()[:220])
        ports = []
        try:
            ss = subprocess.run(["ss", "-tlnp"], capture_output=True, text=True, timeout=5)
            for ln in ss.stdout.splitlines():
                if any(f":{p}" in ln for p in range(43719, 43726)):
                    ports.append(ln.strip())
        except OSError:
            pass
        return {"ok": True, "processes": procs, "loopback_ports": ports}

    def _read_logs(self, *, source: str = "desktop", lines: int = 60) -> dict:
        src = (source or "desktop").strip().lower()
        n = max(1, min(int(lines or 60), 300))
        if src == "cloudflared":
            r = subprocess.run(
                ["docker", "logs", "--tail", str(n), "jolly_jepsen"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            txt = (r.stdout or "") + (r.stderr or "")
            return {"ok": r.returncode == 0, "source": src, "lines": txt.splitlines()[-n:]}
        path_map = {
            "desktop": Path("/tmp/decomp_desktop.log"),
            "desktop_ctl": Path("/tmp/decomp_desktop_ctl.log"),
        }
        p = path_map.get(src)
        if p is None:
            raise ValueError(f"Unknown log source: {source!r}")
        if not p.is_file():
            return {"ok": True, "source": src, "present": False, "lines": []}
        txt = p.read_text(encoding="utf-8", errors="replace")
        return {"ok": True, "source": src, "present": True, "lines": txt.splitlines()[-n:]}

    def _run_golden_test(self) -> dict:
        venv_py = self.repo_root / ".venv" / "bin" / "python"
        py_exe = str(venv_py if venv_py.is_file() else Path(sys.executable))
        test_path = self.repo_root / "tests" / "test_synth_golden.py"
        t0 = time.monotonic()
        r = subprocess.run(
            [py_exe, str(test_path)],
            cwd=self.repo_root,
            env=self._desktop_launch_env(),
            capture_output=True,
            text=True,
            timeout=180,
        )
        out_txt = (r.stdout or "") + ("\n" + r.stderr if r.stderr else "")
        m = re.search(r"test_zero_revision_drift\s*\(total=(\d+),\s*verified=(\d+)\)", out_txt)
        return {
            "ok": r.returncode == 0,
            "returncode": r.returncode,
            "elapsed_s": round(time.monotonic() - t0, 2),
            "total_functions": int(m.group(1)) if m else None,
            "verified_functions": int(m.group(2)) if m else None,
            "output_tail": out_txt.splitlines()[-25:],
        }

    # ---- Tool Dispatch -----------------------------------------------------

    def call_tool(self, name: str, args: dict | None = None) -> dict:
        a = args or {}
        if name == "local_dashboard_status":
            return self._dashboard_status(include_pipeline=bool(a.get("include_pipeline", False)))
        if name == "local_queue_summary":
            return self._queue_summary(top_n=int(a.get("top_n", 15)))
        if name == "local_db_schema":
            return self._db_schema(db=str(a.get("db", "assignments")), table=str(a.get("table", "")))
        if name == "local_db_query":
            return self._db_query(
                db=str(a.get("db", "")),
                sql=str(a.get("sql", "")),
                params=a.get("params"),
                limit=int(a.get("limit", 50)),
            )
        if name == "local_function_inspect":
            return self._function_inspect(
                function=str(a.get("function", "")),
                include_source=bool(a.get("include_source", False)),
                source_offset=int(a.get("source_offset", 0)),
                source_limit=int(a.get("source_limit", 4000)),
            )
        if name == "local_search_functions":
            return self._search_functions(
                query=str(a.get("query", "")),
                filter_mode=str(a.get("filter", "all")),
                min_size=a.get("min_size"),
                max_size=a.get("max_size"),
                limit=int(a.get("limit", 30)),
            )
        if name == "local_audit_summary":
            return self._audit_summary(
                report=str(a.get("report", "all")),
                category=str(a.get("category", "")),
                limit=int(a.get("limit", 25)),
                offset=int(a.get("offset", 0)),
            )
        if name == "local_oracle_query":
            return self._oracle_query(symbol=str(a.get("symbol", "")))
        if name == "local_list_reports":
            return self._list_reports()
        if name == "local_queue_manage":
            return self._queue_manage(
                action=str(a.get("action", "")),
                items=a.get("items"),
                limit=int(a.get("limit", 500)),
                function=str(a.get("function", "")),
                subsystem=str(a.get("subsystem", "")),
            )
        if name == "local_app_control":
            return self._app_control(
                action=str(a.get("action", "status")),
                port=int(a.get("port", DEFAULT_DASHBOARD_PORT)),
            )
        if name == "local_update_tools":
            return self._update_tools(action=str(a.get("action", "update")))
        if name == "local_team_control":
            return self._team_control(action=str(a.get("action", "")))
        if name == "local_git_status":
            return self._git_status(log_count=int(a.get("log_count", 10)))
        if name == "local_processes":
            return self._processes()
        if name == "local_read_logs":
            return self._read_logs(
                source=str(a.get("source", "desktop")),
                lines=int(a.get("lines", 60)),
            )
        if name == "local_run_golden_test":
            return self._run_golden_test()
        raise ValueError(f"Unknown tool: {name}")

    # ---- JSON-RPC 2.0 Handler ----------------------------------------------

    def handle_jsonrpc(self, req: dict, session_id: str | None = None) -> tuple[dict | None, str | None]:
        if not isinstance(req, dict):
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}, session_id
        rid = req.get("id")
        method = str(req.get("method") or "")
        params = req.get("params") if isinstance(req.get("params"), dict) else {}

        if method.startswith("notifications/"):
            return None, session_id
        if method == "initialize":
            proto = str(params.get("protocolVersion") or "2025-03-26")
            if proto not in ("2025-03-26", "2025-06-18", "2024-11-05"):
                proto = "2025-03-26"
            sid = session_id or secrets.token_hex(16)
            with self.lock:
                self.sessions[sid] = time.time()
            res = {
                "protocolVersion": proto,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "decomp-rust-local-ops", "version": "1.0.0"},
                "instructions": (
                    "Local-only operations & diagnostics MCP for decomp-rust. "
                    "Use local_dashboard_status, local_queue_summary, local_db_schema/local_db_query, "
                    "local_function_inspect, local_audit_summary, and local_oracle_query instead of ad-hoc scripts."
                ),
            }
            return {"jsonrpc": "2.0", "id": rid, "result": res}, sid
        if method == "ping":
            return {"jsonrpc": "2.0", "id": rid, "result": {}}, session_id
        if method == "tools/list":
            tools = []
            for s in self.tool_schemas():
                item = dict(s)
                if "annotations" not in item:
                    item["annotations"] = dict(
                        _SAFE_WRITE_ANNOTATIONS if item.get("name") in _LOCAL_WRITE_TOOLS else _RO_ANNOTATIONS
                    )
                tools.append(item)
            return {"jsonrpc": "2.0", "id": rid, "result": {"tools": tools}}, session_id
        if method == "tools/call":
            tname = str(params.get("name") or "")
            targs = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
            try:
                data = self.call_tool(tname, targs)
                res = {
                    "content": [{"type": "text", "text": json.dumps(data, separators=(",", ":"))}],
                    "isError": False,
                }
            except Exception as exc:
                res = {
                    "content": [{"type": "text", "text": json.dumps({"ok": False, "error": str(exc)[:1000]})}],
                    "isError": True,
                }
            return {"jsonrpc": "2.0", "id": rid, "result": res}, session_id
        if rid is None:
            return None, session_id
        return {
            "jsonrpc": "2.0",
            "id": rid,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }, session_id

    # ---- Transport 1: Stdio MCP --------------------------------------------

    def serve_stdio(self) -> None:
        sid = secrets.token_hex(16)
        for line in sys.stdin:
            raw = line.strip()
            if not raw:
                continue
            try:
                req = json.loads(raw)
            except ValueError:
                err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
                sys.stdout.write(json.dumps(err, separators=(",", ":")) + "\n")
                sys.stdout.flush()
                continue
            rep, sid = self.handle_jsonrpc(req, sid)
            if rep is not None:
                sys.stdout.write(json.dumps(rep, separators=(",", ":")) + "\n")
                sys.stdout.flush()

    # ---- Transport 2: Strictly Loopback-Only Streamable HTTP ---------------

    @staticmethod
    def _is_strictly_local_request(client_ip: str, headers: Any) -> tuple[bool, str]:
        if client_ip not in ("127.0.0.1", "::1"):
            return False, f"Non-loopback peer {client_ip}"
        for hdr in _PROXY_HEADERS:
            if headers.get(hdr):
                return False, f"Proxy/tunnel header {hdr} rejected on local-only MCP"
        host = (headers.get("Host") or "").strip().lower()
        if host:
            # Strip optional :port
            if host.startswith("["):
                host_only = host.split("]", 1)[0] + "]"
            else:
                host_only = host.split(":", 1)[0]
            if host_only not in _LOOPBACK_HOSTS:
                return False, f"Non-loopback Host header {host!r} rejected"
        return True, ""

    def start_http(self, port: int | None = None, *, background: bool = False) -> dict:
        bind_port = int(port if port is not None else os.environ.get("DECOMP_LOCAL_MCP_PORT", str(DEFAULT_PORT)))
        svc = self

        class LocalOnlyHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                pass

            def _send_json(self, code: int, payload: object, session_id: str | None = None):
                body = json.dumps(payload, separators=(",", ":")).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                if session_id:
                    self.send_header("Mcp-Session-Id", session_id)
                self.end_headers()
                self.wfile.write(body)

            def _send_empty(self, code: int, session_id: str | None = None):
                self.send_response(code)
                self.send_header("Content-Length", "0")
                if session_id:
                    self.send_header("Mcp-Session-Id", session_id)
                self.end_headers()

            def _guard_local(self) -> bool:
                ok, reason = svc._is_strictly_local_request(self.client_address[0], self.headers)
                if not ok:
                    self._send_json(403, {"error": "Forbidden (local-only MCP)", "reason": reason})
                    return False
                return True

            def do_GET(self):
                if not self._guard_local():
                    return
                accept = (self.headers.get("Accept") or "").lower()
                if "text/event-stream" in accept:
                    self._send_empty(405)
                    return
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "service": "decomp-rust-local-ops-mcp",
                        "local_only": True,
                        "protocol": "2025-03-26",
                        "tools": len(svc.tool_schemas()),
                    },
                )

            def do_DELETE(self):
                if not self._guard_local():
                    return
                sid = self.headers.get("Mcp-Session-Id")
                if sid:
                    with svc.lock:
                        svc.sessions.pop(sid, None)
                self._send_empty(200)

            def do_POST(self):
                if not self._guard_local():
                    return
                if self.path.split("?", 1)[0].rstrip("/") not in ("", "/mcp"):
                    self._send_json(404, {"error": "Not found; POST /mcp"})
                    return
                try:
                    clen = int(self.headers.get("Content-Length", "0"))
                    if not 0 <= clen <= (2 << 20):
                        self._send_json(413, {"error": "Payload too large"})
                        return
                    raw = self.rfile.read(clen) if clen else b"{}"
                    payload = json.loads(raw)
                except ValueError:
                    self._send_json(
                        400,
                        {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
                    )
                    return

                sid = self.headers.get("Mcp-Session-Id")
                if isinstance(payload, list):
                    replies = []
                    for item in payload:
                        rep, sid = svc.handle_jsonrpc(item, sid)
                        if rep is not None:
                            replies.append(rep)
                    if not replies:
                        self._send_empty(202, sid)
                    else:
                        self._send_json(200, replies, sid)
                else:
                    rep, sid = svc.handle_jsonrpc(payload, sid)
                    if rep is None:
                        self._send_empty(202, sid)
                    else:
                        self._send_json(200, rep, sid)

        srv = ThreadingHTTPServer(("127.0.0.1", bind_port), LocalOnlyHandler)
        srv.daemon_threads = True
        self.server = srv
        self.port = srv.server_address[1]
        if background:
            self.thread = threading.Thread(target=srv.serve_forever, name="local-ops-mcp", daemon=True)
            self.thread.start()
            return {"ok": True, "url": f"http://127.0.0.1:{self.port}/mcp", "port": self.port}
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            srv.server_close()
        return {"ok": True, "port": self.port}

    def stop_http(self) -> None:
        srv = self.server
        self.server = None
        if srv is not None:
            try:
                srv.shutdown()
                srv.server_close()
            except OSError:
                pass


def register_cli(subs) -> None:
    sub = subs.add_parser(
        "local-mcp",
        help="Run the local-only operations & diagnostics MCP server (stdio, loopback HTTP, or --cli)",
    )
    sub.add_argument("--dashboard-url", default=None, help="Dashboard URL (default: http://127.0.0.1:43719)")
    sub.add_argument("--http", action="store_true", help="Serve strictly loopback Streamable HTTP on 127.0.0.1")
    sub.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"HTTP port (default: {DEFAULT_PORT})")
    sub.add_argument("--cli", nargs="+", metavar=("TOOL", "JSON_ARGS"), help="Invoke one tool directly and print JSON")


def run_cli(args) -> int:
    svc = LocalOpsMcpService(args.project, dashboard_url=args.dashboard_url)
    if args.cli:
        tname = args.cli[0]
        targs = json.loads(args.cli[1]) if len(args.cli) > 1 else {}
        print(json.dumps(svc.call_tool(tname, targs), indent=2))
        return 0
    if args.http:
        svc.start_http(args.port, background=False)
        return 0
    svc.serve_stdio()
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Local-only Operations & Diagnostics MCP server for decomp-rust")
    ap.add_argument("--project", type=Path, default=Path(".decomp-rust"), help="Path to .decomp-rust project dir")
    ap.add_argument("--dashboard-url", default=None, help="Dashboard URL (default: http://127.0.0.1:43719)")
    ap.add_argument("--http", action="store_true", help="Serve local-only Streamable HTTP on 127.0.0.1")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"HTTP port (default: {DEFAULT_PORT})")
    ap.add_argument("--cli", nargs="+", metavar=("TOOL", "JSON_ARGS"), help="Invoke one tool directly and print JSON")
    return run_cli(ap.parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
