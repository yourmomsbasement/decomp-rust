"""Isolated Streamable HTTP MCP connector for Claude Duet (Custom Connector).

Runs on its own loopback port (default 127.0.0.1:43720) — strictly isolated from
the main dashboard UI and secrets — and exposes a sandboxed solver-only MCP
toolset authenticated by a 256-bit bearer/path token:
  - rust_duet_claim_work: atomically lease 1..3 polish/rename or conversion packets
  - rust_duet_verify: submit Rust 2021 through the official replay + gate judge
  - rust_duet_precheck: lint a candidate against all pure-source gates (no compile, not an attempt)
  - rust_duet_saved_source: paginate prior verified source
  - rust_duet_lookup: inspect callee disassembly/donor/verified source
  - rust_duet_rename_symbol: rename functions or D_XXXXXXXX globals workspace-wide
  - rust_duet_release: release a claimed target back to the queue if blocked

Pair with any local HTTPS tunnel (e.g. `cloudflared tunnel --url http://127.0.0.1:43720`)
and add `https://<tunnel-host>/mcp/<token>` as a Custom Connector in Claude Duet.
"""
from __future__ import annotations

import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable

from . import library, readability_polish, team

DEFAULT_PORT = 43720
LEASE_TTL_SECONDS = 1200  # 20-minute lease before auto-requeue
RELEASE_COOLDOWN_SECONDS = 14400  # 4-hour cooldown before re-serving a released function to Duet
_FUNC_RE = re.compile(r"^func_[0-9A-Fa-f]{8}$")
_SYM_RE = re.compile(r"^(?:func_[0-9A-Fa-f]{8}|D_[0-9A-Fa-f]{6,16})$")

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
_READONLY_TOOL_NAMES = frozenset({
    "rust_duet_precheck",
    "rust_duet_saved_source",
    "rust_duet_lookup",
    "rust_duet_audit_context",
    "rust_duet_queue_stats",
    "cegar_arch_clusters",
    "cegar_arch_trace_samples",
    "cegar_arch_read_rules",
    "cegar_arch_read_harness",
    "cegar_arch_inspect_function",
    "cegar_arch_test_rules",
    "cegar_arch_history",
    "win_vulkan_status",
    "win_vulkan_overview",
    "win_vulkan_read",
    "win_vulkan_read_platform",
    "win_vulkan_list_boundary_exports",
    "win_vulkan_crate_check",
    "win_vulkan_lookup",
})


def _attach_annotations(schemas: list[dict]) -> list[dict]:
    out = []
    for s in schemas:
        item = dict(s)
        if "annotations" not in item:
            ann = _RO_ANNOTATIONS if item.get("name") in _READONLY_TOOL_NAMES else _SAFE_WRITE_ANNOTATIONS
            item["annotations"] = dict(ann)
        out.append(item)
    return out


def _token_path(root: Path) -> Path:
    return Path(root) / "duet_mcp_token.txt"


def _architect_token_path(root: Path) -> Path:
    return Path(root) / "cegar_architect_mcp_token.txt"


def _win_vulkan_token_path(root: Path) -> Path:
    return Path(root) / "win_vulkan_mcp_token.txt"


def load_or_create_token(root: Path, *, rotate: bool = False) -> str:
    p = _token_path(root)
    if not rotate and p.is_file():
        tok = p.read_text().strip()
        if len(tok) >= 32:
            return tok
    tok = secrets.token_urlsafe(32)
    p.write_text(tok + "\n")
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass
    return tok


def load_or_create_architect_token(root: Path, *, rotate: bool = False) -> str:
    p = _architect_token_path(root)
    if not rotate and p.is_file():
        tok = p.read_text().strip()
        if len(tok) >= 32:
            return tok
    tok = secrets.token_urlsafe(32)
    p.write_text(tok + "\n")
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass
    return tok


def load_or_create_win_vulkan_token(root: Path, *, rotate: bool = False) -> str:
    p = _win_vulkan_token_path(root)
    if not rotate and p.is_file():
        tok = p.read_text().strip()
        if len(tok) >= 32:
            return tok
    tok = secrets.token_urlsafe(32)
    p.write_text(tok + "\n")
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass
    return tok


def _ensure_duet_tables(db: sqlite3.Connection) -> None:
    db.execute(
        """CREATE TABLE IF NOT EXISTS duet_claims(
            function TEXT PRIMARY KEY,
            mode TEXT NOT NULL,
            worker TEXT NOT NULL,
            claimed_at REAL NOT NULL,
            status TEXT NOT NULL DEFAULT 'claimed',
            result TEXT DEFAULT ''
        )"""
    )


def _expire_stale_claims(db: sqlite3.Connection, now: float) -> int:
    cutoff = now - LEASE_TTL_SECONDS
    stale = db.execute(
        "SELECT function, mode FROM duet_claims WHERE status='claimed' AND claimed_at < ?",
        (cutoff,),
    ).fetchall()
    if not stale:
        return 0
    has_rq = bool(db.execute("SELECT 1 FROM sqlite_master WHERE name='readability_queue'").fetchone())
    has_sn = bool(db.execute("SELECT 1 FROM sqlite_master WHERE name='symbol_names'").fetchone())
    named = {r[0] for r in db.execute("SELECT function FROM symbol_names").fetchall()} if has_sn else set()
    for fn, mode in stale:
        db.execute("UPDATE duet_claims SET status='expired', result='lease expired' WHERE function=?", (fn,))
        if mode == "polish" and has_rq and fn not in named:
            db.execute(
                "UPDATE readability_queue SET status='pending' WHERE function=? AND status='done' AND priority < 190",
                (fn,),
            )
    return len(stale)


class DuetMcpService:
    """Sandboxed MCP JSON-RPC 2.0 handler + isolated ThreadingHTTPServer for Claude Duet."""

    def __init__(
        self,
        root: Path,
        project_getter: Callable[[], object],
        board: team.WorkBoard,
        *,
        on_verified: Callable[[], None] | None = None,
    ):
        self.root = Path(root).resolve()
        self._get_project = project_getter
        self.board = board
        self._on_verified = on_verified
        self.lock = threading.RLock()
        self._architect_lock = threading.Lock()
        self._win_vulkan_lock = threading.Lock()
        self.token = load_or_create_token(self.root)
        self.architect_token = load_or_create_architect_token(self.root)
        self.win_vulkan_token = load_or_create_win_vulkan_token(self.root)
        self.server: ThreadingHTTPServer | None = None
        self.extra_servers: list[ThreadingHTTPServer] = []
        self.bound_hosts: list[str] = []
        self.thread: threading.Thread | None = None
        self.port: int = 0
        self.sessions: dict[str, float] = {}
        self.last_call_at: float = 0.0
        self.last_call_tool: str = ""
        self.total_calls: int = 0

    @property
    def running(self) -> bool:
        return self.server is not None and self.thread is not None and self.thread.is_alive()

    def rotate_token(self) -> str:
        with self.lock:
            self.token = load_or_create_token(self.root, rotate=True)
            self.sessions.clear()
            return self.token

    def stats(self) -> dict:
        claimed = 0
        verified = 0
        recent: list[dict] = []
        db_p = self.root / "assignments.sqlite"
        if db_p.is_file():
            try:
                with closing(self.board.connect()) as db, db:
                    _ensure_duet_tables(db)
                    _expire_stale_claims(db, time.time())
                    claimed = int(
                        db.execute("SELECT COUNT(*) FROM duet_claims WHERE status='claimed'").fetchone()[0]
                    )
                    verified = int(
                        db.execute("SELECT COUNT(*) FROM duet_claims WHERE status='verified'").fetchone()[0]
                    )
                    for fn, mode, worker, ts, st, res in db.execute(
                        "SELECT function, mode, worker, claimed_at, status, result "
                        "FROM duet_claims ORDER BY claimed_at DESC LIMIT 12"
                    ).fetchall():
                        recent.append(
                            {
                                "function": fn,
                                "mode": mode,
                                "worker": worker,
                                "at": ts,
                                "status": st,
                                "result": res,
                            }
                        )
            except sqlite3.Error:
                pass
        port = self.port if self.running else int(os.environ.get("DECOMP_DUET_PORT", str(DEFAULT_PORT)))
        return {
            "running": self.running,
            "host": "127.0.0.1",
            "bound_hosts": list(self.bound_hosts) if self.bound_hosts else ["127.0.0.1"],
            "port": port,
            "token": self.token,
            "local_url": f"http://127.0.0.1:{port}/mcp/{self.token}",
            "path_suffix": f"/mcp/{self.token}",
            "architect_token": self.architect_token,
            "architect_local_url": f"http://127.0.0.1:{port}/mcp/CEGARArchitect/{self.architect_token}",
            "architect_path_suffix": f"/mcp/CEGARArchitect/{self.architect_token}",
            "win_vulkan_token": self.win_vulkan_token,
            "win_vulkan_local_url": f"http://127.0.0.1:{port}/mcp/WinVulkan/{self.win_vulkan_token}",
            "win_vulkan_path_suffix": f"/mcp/WinVulkan/{self.win_vulkan_token}",
            "win_vulkan_prompt": (
                "You are the Phase 4A Native Windows x86-64 + Vulkan Subsystem Architect for inFAMOUS Second Son, connected via /mcp/WinVulkan/<token>. "
                "Follow the 3-stage Native PC Architecture (returned by win_vulkan_status().native_pc_roadmap) to eliminate PS4 unified-memory constraints: "
                "Stage A: implement Tiers 3-8 using crate::platform::memory::{GpuResourceRegistry, GpuBufferHandle, GpuImageHandle, DynamicUploadRing, MemoryBudget} and crate::platform::vulkan_gfx::{StagingUploader, NativeRenderTarget} (use legacy_addr_map ONLY at extern \"sysv64\" boundaries); "
                "Stage B: build file_io asset loaders, vulkan_renderer render targets, and per-frame dynamic rings directly on native GpuBufferHandle/GpuImageHandle instead of raw PS4 Garlic/Onion pointers; "
                "Stage C: retire PS4 shims cleanly. "
                "Loop: (1) call win_vulkan_status() to pick a ready_to_work tier; "
                "(2) inspect with win_vulkan_overview, win_vulkan_list_boundary_exports, win_vulkan_read_platform, and win_vulkan_read; "
                "(3) iterate with win_vulkan_patch_file or win_vulkan_write_and_test(mark_complete=false) and win_vulkan_crate_check until rustc + rustc --test pass, then finalize with mark_complete=true."
            ),
            "docker_bridge_origin": f"http://172.17.0.1:{port}" if "172.17.0.1" in self.bound_hosts else "",
            "architect_prompt": (
                "You are connected as the sole CEGAR Harness Architect via /mcp/CEGARArchitect/<token> (no separate researcher needed). "
                "Loop: (1) call cegar_arch_clusters to pick the highest-yield cegar_harness blocker cluster; "
                "(2) call cegar_arch_trace_samples and cegar_arch_inspect_function to diagnose the exact fault/disassembly; "
                "(3) call cegar_arch_read_rules to inspect src/decomp_rust/cegar_rules.py; "
                "(4) iterate on candidate cegar_rules.py with cegar_arch_test_rules (sandboxed dry-run, auto-rolled back); "
                "(5) once unlocks >= 1 and mutation checks pass, deploy through all 4 gates with cegar_arch_submit_rules."
            ),
            "tunnel_cmd": f"cloudflared tunnel --url http://127.0.0.1:{port}",
            "claimed_active": claimed,
            "verified_total": verified,
            "total_calls": self.total_calls,
            "last_call_at": self.last_call_at,
            "last_call_tool": self.last_call_tool,
            "recent": recent,
            "duet_prompt": (
                "You are connected to my local inFAMOUS Second Son Rust decompilation verifier via the decomp-rust MCP connector. "
                "Work in a continuous loop using only these MCP tools:\n"
                "1. Call rust_duet_claim_work(mode='auto', count=2) to claim functions with their full assembly, skeleton, prior_pass, rodata_strings, callee_names, and revision.\n"
                "2. For polish/rename tasks: rewrite into clean, idiomatic Rust 2021 (NO naked_asm!, global_asm!, @GOTPCREL, or multi-line asm!), "
                "give a descriptive snake_case function name via `/// doc comment\\n#[export_name = \"func_XXXXXXXX\"]\\npub unsafe extern \"C\" fn <descriptive_name>(...)` "
                "(plus `#[allow(unused_imports)] use <descriptive_name> as func_XXXXXXXX;` and `// @module: <subsystem>`), rename all parameters/locals/fields meaningfully, "
                "and call rust_duet_rename_symbol for any clear D_XXXXXXXX globals.\n"
                "3. For conversion tasks: translate the retail assembly + donors into genuine Rust 2021 preserving exact ABI and behavior.\n"
                "4. Submit each function via rust_duet_verify(function, revision, source). If a test fails, read the mismatch/compiler error, fix it, and re-submit (up to 3 retries). "
                "If unresolvable after 3 attempts, call rust_duet_release(function, reason) and move on.\n"
                "5. Keep claiming and verifying batches until I ask you to stop or the queue is empty, posting brief milestone summaries every 5–10 verified functions."
            ),
        }

    # ---- Sandboxed Tool Implementations ------------------------------------

    def tool_schemas(self) -> list[dict]:
        return [
            {
                "name": "rust_duet_claim_work",
                "description": (
                    "Atomically claim 1..3 ready functions from the local decomp-rust queue and return full "
                    "solver packets (assembly, skeleton, revision, prior_pass, rodata_strings, callee_names, "
                    "field_evidence, donors). Modes: 'auto' (prefers polish/rename, falls back to conversion), "
                    "'polish' (refactor & semantically name verified Rust functions), or 'convert' (translate open/C-matched functions)."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "mode": {"type": "string", "enum": ["auto", "polish", "convert"], "default": "auto"},
                        "count": {"type": "integer", "minimum": 1, "maximum": 3, "default": 2},
                        "worker": {"type": "string", "default": "claude-duet"},
                    },
                },
            },
            {
                "name": "rust_duet_verify",
                "description": (
                    "Compile and replay-verify a Rust 2021 candidate against the retail PS4 binary (including "
                    "stress=128 differential replay and concurrency/ABI/raw-asm gates). Passing automatically "
                    "records and propagates any descriptive #[export_name] function name."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "function": {"type": "string", "description": "Target symbol, e.g. func_00132460"},
                        "revision": {"type": "string", "description": "Exact revision hash from the claimed packet"},
                        "source": {"type": "string", "description": "Complete Rust 2021 source code"},
                        "worker": {"type": "string", "default": "claude-duet"},
                    },
                    "required": ["function", "revision", "source"],
                },
            },
            {
                "name": "rust_duet_precheck",
                "description": (
                    "Lint a Rust 2021 candidate WITHOUT compiling or replaying it (milliseconds; does not count as a "
                    "verify attempt). Runs every pure-source gate rust_duet_verify enforces (raw asm, PIE-unsafe RVA "
                    "literals / function-anchor arithmetic, tail-call passthrough args, D_ symbol offsets, ABI oracle "
                    "guards, extern decls vs verified callee ABIs) and returns ALL violations at once."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "function": {"type": "string", "description": "Target symbol, e.g. func_00132460"},
                        "source": {"type": "string", "description": "Complete Rust 2021 source code"},
                    },
                    "required": ["function", "source"],
                },
            },
            {
                "name": "rust_duet_saved_source",
                "description": "Read a paginated 8,000-char chunk of a function's saved Rust source (pass next_offset if truncated=true).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "function": {"type": "string"},
                        "run": {"type": "string", "default": ""},
                        "offset": {"type": "integer", "default": 0},
                    },
                    "required": ["function"],
                },
            },
            {
                "name": "rust_duet_lookup",
                "description": "Inspect disassembly, C donor, or verified Rust source of a callee/helper symbol (func_XXXXXXXX).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "symbol": {"type": "string"},
                        "offset": {"type": "integer", "default": 0},
                    },
                    "required": ["symbol"],
                },
            },
            {
                "name": "rust_duet_rename_symbol",
                "description": "Record a descriptive name for a function (func_XXXXXXXX) or global (D_XXXXXXXX) and propagate it across all workspace callers.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "symbol": {"type": "string"},
                        "readable_name": {"type": "string"},
                        "summary": {"type": "string", "default": ""},
                        "module": {"type": "string", "default": ""},
                    },
                    "required": ["symbol", "readable_name"],
                },
            },
            {
                "name": "rust_duet_release",
                "description": "Release a claimed function back to the queue if it cannot be completed, recording a concise reason.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "function": {"type": "string"},
                        "reason": {"type": "string", "default": ""},
                        "worker": {"type": "string", "default": "claude-duet"},
                    },
                    "required": ["function"],
                },
            },
            {
                "name": "rust_duet_audit_context",
                "description": (
                    "Fetch full diagnostic context for a claimed function (func_XXXXXXXX): addr_trace memory "
                    "divergence ranges, hunt_schedule counterexamples/unmocked failures, abi_oracle caller/callee "
                    "signatures, global_map atomic info, and vtable memberships."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "function": {"type": "string", "description": "Canonical symbol func_XXXXXXXX."},
                    },
                    "required": ["function"],
                },
            },
            {
                "name": "rust_duet_queue_stats",
                "description": "Check remaining pending critical audit, readability polish, and active claim counts without claiming a target.",
                "inputSchema": {"type": "object", "properties": {}},
            },
        ]

    def _norm_func(self, fn: str) -> str:
        s = (fn or "").strip()
        if not _FUNC_RE.fullmatch(s):
            raise ValueError(f"Invalid function symbol: {fn!r}")
        return f"func_{s[5:].upper()}"

    def _claim_work(self, mode: str = "auto", count: int = 2, worker: str = "claude-duet") -> dict:
        mode = (mode or "auto").strip().lower()
        if mode not in ("auto", "polish", "convert"):
            raise ValueError("mode must be 'auto', 'polish', or 'convert'")
        count = max(1, min(int(count or 2), 3))
        worker = (worker or "claude-duet").strip()[:64]
        project = self._get_project()
        now = time.time()

        chosen: list[tuple[str, str, str]] = []  # (fn, resolved_mode, info)
        with closing(self.board.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            _ensure_duet_tables(db)
            _expire_stale_claims(db, now)
            active_jobs = db.execute("SELECT task FROM jobs WHERE state!='done'").fetchall()
            in_flight = {w for (t,) in active_jobs for w in re.findall(r"\bfunc_[0-9A-Fa-f]{8}\b", t or "")}
            in_flight.update(
                r[0]
                for r in db.execute(
                    "SELECT function FROM duet_claims "
                    "WHERE status='claimed' OR (status='released' AND claimed_at > ?)",
                    (now - RELEASE_COOLDOWN_SECONDS,),
                ).fetchall()
            )
            has_rq = bool(db.execute("SELECT 1 FROM sqlite_master WHERE name='readability_queue'").fetchone())

            def _take_rq(where_extra: str) -> None:
                rows = db.execute(
                    "SELECT function, score, priority, reason FROM readability_queue "
                    f"WHERE status='pending' AND {where_extra} "
                    "ORDER BY priority DESC, score ASC, function ASC LIMIT 120"
                ).fetchall()
                for fn, score, prio, reason in rows:
                    if len(chosen) >= count:
                        break
                    if fn in in_flight:
                        continue
                    in_flight.add(fn)
                    rmode = "audit" if float(prio or 0) >= 190 else "polish"
                    chosen.append((fn, rmode, f"score={score}; {reason}"))
                    db.execute("UPDATE readability_queue SET status='done' WHERE function=?", (fn,))
                    db.execute(
                        "INSERT OR REPLACE INTO duet_claims(function, mode, worker, claimed_at, status, result) "
                        "VALUES(?,?,?,?, 'claimed', '')",
                        (fn, rmode, worker, now),
                    )

            # 1. Critical audit findings (>= 190) always come first
            if mode in ("auto", "polish") and has_rq:
                _take_rq("COALESCE(priority, 0) >= 190")

            # 2. Open unverified fixtures (convert) come BEFORE regular readability polish in `auto` mode
            if len(chosen) < count and mode in ("auto", "convert"):
                st = project.status()
                blocked = project.tooler.pending_functions()
                holds = set()
                if (self.root / "project.sqlite").is_file():
                    try:
                        with closing(library.connect(self.root)) as store:
                            active_rel = project.tooler.active()
                            holds = {
                                r[0]
                                for r in store.execute(
                                    "SELECT name FROM holds WHERE reason='pause' AND release IS ?",
                                    (active_rel,),
                                ).fetchall()
                            }
                    except sqlite3.Error:
                        holds = set()
                deferred = (
                    {r[0] for r in db.execute("SELECT function FROM deferred").fetchall()}
                    if db.execute("SELECT 1 FROM sqlite_master WHERE name='deferred'").fetchone()
                    else set()
                )
                open_fns = [
                    fn for fn, info in st.items()
                    if info.get("status") == "open"
                    and fn not in in_flight
                    and fn not in blocked
                    and fn not in holds
                    and fn not in deferred
                    and (self.root / "fixtures" / f"{fn}.json").is_file()
                ]
                # Prefer smaller/faster open functions first
                sized = []
                for fn in open_fns[:400]:
                    try:
                        sz = project.profile(fn)["size"]
                    except (OSError, ValueError):
                        sz = 99999
                    sized.append((sz, fn))
                sized.sort()
                for sz, fn in sized:
                    if len(chosen) >= count:
                        break
                    in_flight.add(fn)
                    chosen.append((fn, "convert", f"open fixture ({sz} bytes)"))
                    db.execute(
                        "INSERT OR REPLACE INTO duet_claims(function, mode, worker, claimed_at, status, result) "
                        "VALUES(?,?,?,?, 'claimed', '')",
                        (fn, "convert", worker, now),
                    )

            # 3. Regular readability / semantic naming polish (< 190) once open fixtures are drained (or mode=='polish')
            if len(chosen) < count and mode in ("auto", "polish") and has_rq:
                _take_rq("COALESCE(priority, 0) < 190")

        if not chosen:
            return {
                "ok": True,
                "targets": [],
                "message": "No claimable functions right now. Wait briefly or try mode='convert'/'polish'.",
            }

        packets = []
        synced_once = False
        for fn, rmode, info in chosen:
            try:
                pkt = library.packet(project, fn, compact=True)
            except ValueError as exc:
                if "Unknown function" in str(exc) and not synced_once:
                    library.sync(project)
                    synced_once = True
                    pkt = library.packet(project, fn, compact=True)
                else:
                    raise
            pkt["duet_mode"] = rmode
            pkt["duet_note"] = info
            packets.append(pkt)

        return {
            "ok": True,
            "worker": worker,
            "lease_seconds": LEASE_TTL_SECONDS,
            "rules": (
                "Write genuine Rust 2021 (NEVER use naked_asm!, global_asm!, @GOTPCREL, or multi-line asm!). "
                "For extern callees taking/returning __m128/__m128i/__m128d, declare `extern \"C\" { fn foo(); }` and call via `core::mem::transmute`. "
                "For duet_mode=='polish': give a descriptive snake_case name via `/// doc\\n#[export_name = \"func_XXXXXXXX\"]\\npub unsafe extern \"C\" fn <name>(...)` "
                "(plus `#[allow(unused_imports)] use <name> as func_XXXXXXXX;` and `// @module: <subsystem>`), rename all parameters/locals/fields, and call rust_duet_rename_symbol for globals. "
                "Submit each via rust_duet_verify(function, revision, source)."
            ),
            "targets": packets,
        }

    def _verify(self, function: str, revision: str, source: str, worker: str = "claude-duet") -> dict:
        fn = self._norm_func(function)
        project = self._get_project()
        res = project.verify(fn, str(revision or "").strip(), str(source or ""))
        verdict = res.get("verdict", "")
        passed = verdict in ("replay_passed", "binary_verified")
        with closing(self.board.connect()) as db, db:
            _ensure_duet_tables(db)
            if passed:
                db.execute(
                    "INSERT OR REPLACE INTO duet_claims(function, mode, worker, claimed_at, status, result) "
                    "VALUES(?, COALESCE((SELECT mode FROM duet_claims WHERE function=?), 'direct'), ?, ?, 'verified', ?)",
                    (fn, fn, (worker or "claude-duet")[:64], time.time(), res.get("detail", verdict)[:200]),
                )
        if passed and self._on_verified:
            try:
                self._on_verified()
            except Exception:
                pass
        # Keep response compact & clean
        out = {
            "ok": passed,
            "function": fn,
            "verdict": verdict,
            "run": res.get("run"),
            "detail": res.get("detail", ""),
        }
        if not passed:
            for k in ("error", "stderr", "mismatch", "compiler", "diagnostics"):
                if res.get(k):
                    out[k] = str(res[k])[:4000]
        else:
            sym = readability_polish.load_symbol_names(self.root).get(fn)
            if sym:
                out["recorded_name"] = sym.get("readable_name", "")
                out["recorded_module"] = sym.get("module", "")
        return out

    def _precheck(self, function: str, source: str) -> dict:
        from . import precheck
        fn = self._norm_func(function)
        if not source.strip() or len(source.encode()) > 262144:
            raise ValueError("Expected 1-262144 bytes of Rust source")
        return precheck.run_precheck(self._get_project(), fn, source)

    def _saved_source(self, function: str, run: str = "", offset: int = 0) -> dict:
        fn = self._norm_func(function)
        project = self._get_project()
        rdir = self.root / "runs" / fn
        run_id = (run or "").strip()
        if not run_id:
            passing = readability_polish._sorted_passing_runs(self.root, fn)
            if passing:
                run_id = passing[-1]["run"]
            else:
                all_runs = sorted(rdir.glob("run-*/candidate.rs"), key=lambda p: p.stat().st_mtime_ns) if rdir.is_dir() else []
                if all_runs:
                    run_id = all_runs[-1].parent.name
        if not run_id or not re.fullmatch(r"run-[0-9A-Za-z_-]{1,64}", run_id):
            raise ValueError(f"No saved source run found for {fn}")
        cand = rdir / run_id / "candidate.rs"
        if not cand.is_file():
            raise ValueError(f"Missing candidate.rs for {fn}/{run_id}")
        text = cand.read_text(errors="ignore")
        off = max(0, int(offset or 0))
        chunk = text[off : off + 8000]
        return {
            "function": fn,
            "run": run_id,
            "offset": off,
            "next_offset": off + len(chunk),
            "truncated": off + len(chunk) < len(text),
            "total_chars": len(text),
            "source": chunk,
        }

    def _lookup(self, symbol: str, offset: int = 0) -> dict:
        fn = self._norm_func(symbol)
        project = self._get_project()
        out = {"symbol": fn}
        try:
            brief = project.brief(fn)
            asm = brief.get("assembly") or []
            off = max(0, int(offset or 0))
            out["assembly"] = asm[off : off + 200]
            out["assembly_total"] = len(asm)
            out["next_offset"] = off + len(out["assembly"])
            out["truncated"] = out["next_offset"] < len(asm)
        except Exception as exc:
            out["assembly_error"] = str(exc)[:200]
        try:
            donors = project.c_donors(fn)
            if donors:
                out["donors"] = donors
        except Exception:
            pass
        try:
            fspec = project.custom(fn)
            if fspec.get("kind") == "c_donor_diff":
                out["verification_engine"] = "c_donor_diff_native_hw"
                out["c_donor_diff_mode"] = fspec.get("mode", "leaf_diff")
            elif fspec.get("kind") == "native_diff_v2":
                out["verification_engine"] = "native_diff_v2_hw"
                out["native_diff_v2_cases"] = len(fspec.get("cases") or [])
                out["native_diff_v2_schema"] = int(fspec.get("schema", 1))
        except Exception:
            pass
        sym_meta = readability_polish.load_symbol_names(self.root).get(fn)
        if sym_meta:
            out["symbol_name"] = sym_meta
        return out

    def _rename_symbol(self, symbol: str, readable_name: str, summary: str = "", module: str = "") -> dict:
        sym = (symbol or "").strip()
        if not _SYM_RE.fullmatch(sym):
            raise ValueError(f"Invalid symbol: {symbol!r}")
        if sym.lower().startswith("func_"):
            sym = "func_" + sym[5:].upper()
        elif sym.lower().startswith("d_"):
            sym = "D_" + sym[2:].upper()
        return readability_polish.propagate_symbol_rename(
            self.root, sym, str(readable_name or "").strip(), summary=str(summary or ""), module=str(module or "")
        )

    def _release(self, function: str, reason: str = "", worker: str = "claude-duet") -> dict:
        fn = self._norm_func(function)
        with closing(self.board.connect()) as db, db:
            _ensure_duet_tables(db)
            row = db.execute("SELECT mode FROM duet_claims WHERE function=?", (fn,)).fetchone()
            mode = row[0] if row else "polish"
            db.execute(
                "INSERT OR REPLACE INTO duet_claims(function, mode, worker, claimed_at, status, result) "
                "VALUES(?,?,?,?, 'released', ?)",
                (fn, mode, (worker or "claude-duet")[:64], time.time(), str(reason or "released")[:200]),
            )
            if mode == "polish" and db.execute("SELECT 1 FROM sqlite_master WHERE name='readability_queue'").fetchone():
                db.execute(
                    "UPDATE readability_queue SET status='pending', priority=MAX(1.0, COALESCE(priority, 50.0) - 40.0) "
                    "WHERE function=? AND status='done' AND priority < 190",
                    (fn,),
                )
        return {"ok": True, "function": fn, "released": True, "cooldown_seconds": RELEASE_COOLDOWN_SECONDS}

    def call_tool(self, name: str, arguments: dict) -> dict:
        self.last_call_at = time.time()
        self.last_call_tool = name
        self.total_calls += 1
        args = arguments if isinstance(arguments, dict) else {}
        if name == "rust_duet_claim_work":
            return self._claim_work(
                mode=str(args.get("mode", "auto")),
                count=int(args.get("count", 2)),
                worker=str(args.get("worker", "claude-duet")),
            )
        if name == "rust_duet_verify":
            return self._verify(
                function=str(args.get("function", "")),
                revision=str(args.get("revision", "")),
                source=str(args.get("source", "")),
                worker=str(args.get("worker", "claude-duet")),
            )
        if name == "rust_duet_precheck":
            return self._precheck(
                function=str(args.get("function", "")),
                source=str(args.get("source", "")),
            )
        if name == "rust_duet_saved_source":
            return self._saved_source(
                function=str(args.get("function", "")),
                run=str(args.get("run", "")),
                offset=int(args.get("offset", 0)),
            )
        if name == "rust_duet_lookup":
            return self._lookup(
                symbol=str(args.get("symbol", "")),
                offset=int(args.get("offset", 0)),
            )
        if name == "rust_duet_rename_symbol":
            return self._rename_symbol(
                symbol=str(args.get("symbol", "")),
                readable_name=str(args.get("readable_name", "")),
                summary=str(args.get("summary", "")),
                module=str(args.get("module", "")),
            )
        if name == "rust_duet_release":
            return self._release(
                function=str(args.get("function", "")),
                reason=str(args.get("reason", "")),
                worker=str(args.get("worker", "claude-duet")),
            )
        if name == "rust_duet_audit_context":
            return self._duet_audit_context(function=str(args.get("function", "")))
        if name == "rust_duet_queue_stats":
            return self._duet_queue_stats()
        raise ValueError(f"Unknown tool: {name}")

    def _duet_audit_context(self, *, function: str) -> dict:
        """Collect oracle/audit records for one function.

        Each report is read independently and tolerates both dict and list shapes
        (e.g. ``global_map.json`` stores ``atomic_functions`` as a sorted list), so a
        format change in one file can never fail the whole call.
        """
        fn = self._norm_func(function)
        out: dict = {"ok": True, "function": fn}
        errors: dict[str, str] = {}

        def load(rel: str):
            p = self.root / rel
            if not p.is_file():
                return None
            return json.loads(p.read_text(encoding="utf-8"))

        def section(key: str, rel: str, extract) -> None:
            try:
                data = load(rel)
                if data is None:
                    return
                val = extract(data)
                if val:
                    out[key] = val
            except Exception as exc:  # noqa: BLE001 - one bad report must not sink the rest
                errors[key] = f"{type(exc).__name__}: {exc}"

        section("abi_oracle", "abi_oracle.json", lambda d: _audit_lookup(_audit_get(d, "functions"), fn))
        section("atomic_function", "global_map.json", lambda d: _audit_lookup(_audit_get(d, "atomic_functions"), fn))
        section("addr_trace", "addr_trace_report.json",
                lambda d: next(iter(_audit_records(_audit_get(d, "results") if isinstance(d, dict) else d, fn)), None))

        def hunt(d):
            ce = _audit_records(_audit_get(d, "counterexamples"), fn)
            uf = _audit_records(_audit_get(d, "unmocked_failures"), fn)
            return {"counterexamples": ce, "unmocked_failures": uf} if (ce or uf) else None

        section("hunt", "hunt_schedule.json", hunt)

        def vtables(d):
            res: dict = {}
            method = _audit_lookup(_audit_get(d, "methods"), fn)
            if method:
                res["virtual_method"] = method
            hits = []
            vt = _audit_get(d, "vtables")
            items = vt.items() if isinstance(vt, dict) else (
                ((v.get("sym") or v.get("va"), v) for v in vt if isinstance(v, dict)) if isinstance(vt, list) else ())
            for vaddr, vinfo in items:
                slots = (vinfo.get("slots") or vinfo.get("methods") or []) if isinstance(vinfo, dict) else []
                if any(fn in str(s) for s in slots):
                    hits.append({"vtable": vaddr, "slot_count": len(slots)})
                    if len(hits) >= 8:
                        break
            if hits:
                res["vtable_memberships"] = hits
            return res

        try:
            vres = None
            data = load("vtable_oracle.json")
            if data is not None:
                vres = vtables(data)
            for k, v in (vres or {}).items():
                out[k] = v
        except Exception as exc:  # noqa: BLE001
            errors["vtable_oracle"] = f"{type(exc).__name__}: {exc}"
        if errors:
            out["section_errors"] = errors
        with closing(self.board.connect()) as db:
            if db.execute("SELECT 1 FROM sqlite_master WHERE name='readability_queue'").fetchone():
                row = db.execute(
                    "SELECT score, priority, reason, status FROM readability_queue WHERE function=?",
                    (fn,),
                ).fetchone()
                if row:
                    out["queue_entry"] = {
                        "score": row[0],
                        "priority": row[1],
                        "reason": row[2],
                        "status": row[3],
                    }
        return out

    def _duet_queue_stats(self) -> dict:
        out: dict = {"ok": True}
        with closing(self.board.connect()) as db:
            if db.execute("SELECT 1 FROM sqlite_master WHERE name='readability_queue'").fetchone():
                out["pending_critical_audit"] = db.execute(
                    "SELECT COUNT(*) FROM readability_queue WHERE status='pending' AND priority >= 190"
                ).fetchone()[0]
                out["pending_readability_polish"] = db.execute(
                    "SELECT COUNT(*) FROM readability_queue WHERE status='pending' AND priority < 190"
                ).fetchone()[0]
                out["done_total"] = db.execute(
                    "SELECT COUNT(*) FROM readability_queue WHERE status='done'"
                ).fetchone()[0]
            if db.execute("SELECT 1 FROM sqlite_master WHERE name='duet_claims'").fetchone():
                out["duet_claims"] = dict(
                    db.execute("SELECT status, COUNT(*) FROM duet_claims GROUP BY status").fetchall()
                )
        return out

    # ---- Sole CEGAR Architect MCP Toolset (/mcp/CEGARArchitect/<token>) ----

    def architect_tool_schemas(self) -> list[dict]:
        return [
            {
                "name": "cegar_arch_clusters",
                "description": (
                    "Triage blocked functions and holds into root-cause clusters ranked by count, "
                    "plus recent cegar_architect_history.json entries so you can pick the highest-yield "
                    "cegar_harness cluster without repeating rejected hypotheses."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "fixability": {
                            "type": "string",
                            "enum": ["cegar_harness", "all"],
                            "description": "Filter by fixability (default: cegar_harness).",
                        },
                        "refresh_kb": {
                            "type": "boolean",
                            "description": "Re-bootstrap Layer-1 Callee KB from fixtures first (default: false).",
                        },
                        "limit": {
                            "type": "integer",
                            "description": "Max clusters to return (default: 20, max: 50).",
                        },
                    },
                },
            },
            {
                "name": "cegar_arch_trace_samples",
                "description": (
                    "Trace up to 6 representative blocked functions with Unicorn/CEGAR to inspect exact "
                    "fault addresses, registers, memory layout, and retail disassembly around the fault. "
                    "Provide either a cluster category substring OR explicit function names."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "cluster": {
                            "type": "string",
                            "description": "Cluster category substring from cegar_arch_clusters.",
                        },
                        "functions": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "Optional explicit list of 1..6 func_XXXXXXXX names to trace.",
                        },
                        "max_samples": {
                            "type": "integer",
                            "description": "Number of samples to trace (1..6, default: 5).",
                        },
                    },
                },
            },
            {
                "name": "cegar_arch_read_rules",
                "description": (
                    "Read the current src/decomp_rust/cegar_rules.py source code, Layer-1 Callee KB summary, "
                    "and AST safety contract (required hooks, forbidden imports/calls, 28 KB limit)."
                ),
                "inputSchema": {"type": "object", "properties": {}},
            },
            {
                "name": "cegar_arch_inspect_function",
                "description": (
                    "Inspect retail disassembly, ABI oracle signature/callers/callees, and Layer-1 Callee KB "
                    "entries for any func_XXXXXXXX so you can research root causes directly as sole architect."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "function": {"type": "string", "description": "Canonical symbol func_XXXXXXXX."},
                        "max_insns": {"type": "integer", "description": "Max disassembly instructions (default: 120, max: 300)."},
                    },
                    "required": ["function"],
                },
            },
            {
                "name": "cegar_arch_test_rules",
                "description": (
                    "Dry-run benchmark a candidate src/decomp_rust/cegar_rules.py through AST safety, "
                    "py_compile, Gate 1 (frozen-runner SHA guard), and Gate 2 (cluster unlock benchmark + "
                    "reject_control mutation check). ALWAYS rolls back cegar_rules.py afterward."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "source": {"type": "string", "description": "Full candidate cegar_rules.py source."},
                        "sample_functions": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "1..6 blocked func_XXXXXXXX names to benchmark.",
                        },
                        "min_unlocks": {"type": "integer", "description": "Minimum unlocks target (default: 1)."},
                    },
                    "required": ["source", "sample_functions"],
                },
            },
            {
                "name": "cegar_arch_submit_rules",
                "description": (
                    "Run full 4-gate closed-loop verification on a candidate src/decomp_rust/cegar_rules.py "
                    "(AST safety + Gate 1 frozen-runner SHA + Gate 2 cluster unlocks & mutation soundness + "
                    "Gate 3 & 4 full golden regression suite & speed guard). Auto-deploys and hot-swaps live "
                    "workers on pass, or automatically rolls back on any gate failure."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "source": {"type": "string", "description": "Full candidate cegar_rules.py source."},
                        "hypothesis": {"type": "string", "description": "Concise 1-2 sentence root-cause & fix summary."},
                        "cluster": {"type": "string", "description": "Target blocker cluster category name."},
                        "sample_functions": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "1..6 blocked func_XXXXXXXX names from the target cluster.",
                        },
                        "min_unlocks": {"type": "integer", "description": "Minimum unlocks required in Gate 2 (default: 1)."},
                    },
                    "required": ["source", "hypothesis", "sample_functions"],
                },
            },
            {
                "name": "cegar_arch_history",
                "description": "Return recent cegar_architect_history.json entries (accepted/rejected/skipped) and Callee KB stats.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "limit": {"type": "integer", "description": "Max history entries (default: 20, max: 50)."},
                    },
                },
            },
            {
                "name": "cegar_arch_read_harness",
                "description": (
                    "Read-only paginated inspection of cegar_harness.py or cegar_kb.py so you can see exact "
                    "hook call sites (pre_seed_case, on_fault, extra_effect_values), ctx dict keys, and memory layouts."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "file": {
                            "type": "string",
                            "enum": ["cegar_harness.py", "cegar_kb.py"],
                            "description": "Harness source file to inspect (default: cegar_harness.py).",
                        },
                        "offset": {"type": "integer", "description": "Character offset (default: 0)."},
                        "limit": {"type": "integer", "description": "Max characters (default: 6000, max: 12000)."},
                    },
                },
            },
            {
                "name": "cegar_arch_reprobe_blocked",
                "description": (
                    "Re-probe up to N blocked functions matching a cluster using the currently deployed "
                    "cegar_rules.py, clearing preflight errors for any functions that now pass."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "cluster": {"type": "string", "description": "Cluster category substring to re-probe."},
                        "limit": {"type": "integer", "description": "Max blocked functions to probe (1..25, default: 10)."},
                    },
                    "required": ["cluster"],
                },
            },
        ]

    def _arch_clusters(self, *, fixability: str = "cegar_harness", refresh_kb: bool = False, limit: int = 20) -> dict:
        from . import blocker_triage, cegar_architect, cegar_kb

        project = self._get_project()
        kb_stats = (
            cegar_kb.bootstrap_from_fixtures(self.root)
            if (refresh_kb or not cegar_kb.kb_path(self.root).is_file())
            else cegar_kb.summary(self.root)
        )
        triage = blocker_triage.run_blocker_triage(project, self.board)
        clusters = list(triage.get("clusters") or [])
        if fixability == "cegar_harness":
            clusters = [c for c in clusters if c.get("fixability") == "cegar_harness"]
        cap = max(1, min(int(limit or 20), 50))
        hist = cegar_architect.load_history(self.root)[-15:]
        return {
            "ok": True,
            "kb_stats": kb_stats,
            "total_clusters": len(clusters),
            "clusters": clusters[:cap],
            "recent_history": [
                {
                    "timestamp": h.get("timestamp"),
                    "cluster": h.get("cluster"),
                    "status": h.get("status"),
                    "hypothesis": str(h.get("hypothesis") or "")[:180],
                    "unlocked": h.get("unlocked_samples") or [],
                    "error": str(h.get("error") or "")[:180],
                }
                for h in hist
            ],
        }

    def _arch_trace_samples(
        self,
        *,
        cluster: str = "",
        functions: list[str] | None = None,
        max_samples: int = 5,
    ) -> dict:
        from . import blocker_triage, cegar_architect

        project = self._get_project()
        cap = max(1, min(int(max_samples or 5), 6))
        sample_fns: list[str] = []
        matched_cat = cluster

        if functions:
            for fn in functions[:cap]:
                s = str(fn).strip()
                if not _FUNC_RE.fullmatch(s):
                    raise ValueError(f"Invalid function name: {s!r}")
                if s not in sample_fns:
                    sample_fns.append(s)
        elif cluster:
            triage = blocker_triage.run_blocker_triage(project, self.board)
            q = cluster.strip().lower()
            matched = [c for c in (triage.get("clusters") or []) if q in str(c.get("category") or "").lower()]
            if not matched:
                raise ValueError(f"No blocker cluster matched {cluster!r}")
            target = matched[0]
            matched_cat = target.get("category") or cluster
            sample_fns = [
                e["function"]
                for e in (target.get("examples") or [])
                if isinstance(e, dict) and e.get("function")
            ][:cap]
            if len(sample_fns) < cap:
                try:
                    with closing(self.board.connect()) as db:
                        for fn, err in db.execute(
                            "SELECT p.name, p.error FROM preflight p JOIN inventory_check i USING(name) "
                            "WHERE p.error IS NOT NULL AND i.size <= 2500 ORDER BY i.size LIMIT 400"
                        ).fetchall():
                            if fn in sample_fns:
                                continue
                            norm_cat, _ = blocker_triage._normalize_cluster(err)
                            if norm_cat == matched_cat:
                                sample_fns.append(fn)
                                if len(sample_fns) >= cap:
                                    break
                except sqlite3.Error:
                    pass
        else:
            raise ValueError("Provide either cluster or functions")

        traces = cegar_architect._trace_cluster_samples(project, sample_fns, max_samples=cap)
        return {
            "ok": True,
            "cluster": matched_cat,
            "sampled_functions": sample_fns,
            "traces": traces,
        }

    def _arch_read_rules(self) -> dict:
        from . import cegar_architect, cegar_kb

        src = cegar_architect._RULES_PATH.read_text(encoding="utf-8")
        return {
            "ok": True,
            "path": "src/decomp_rust/cegar_rules.py",
            "bytes": len(src),
            "max_bytes": 64_000,
            "required_hooks": list(cegar_architect._REQUIRED_HOOKS),
            "forbidden_imports": sorted(cegar_architect._FORBIDDEN_IMPORTS),
            "forbidden_calls": sorted(cegar_architect._FORBIDDEN_CALLS),
            "kb_stats": cegar_kb.summary(self.root),
            "source": src,
        }

    def _arch_inspect_function(self, *, function: str, max_insns: int = 120) -> dict:
        from . import cegar_kb, elf_image

        fn = (function or "").strip()
        if not _FUNC_RE.fullmatch(fn):
            raise ValueError(f"Expected func_XXXXXXXX, got {fn!r}")
        cap = max(16, min(int(max_insns or 120), 300))
        project = self._get_project()
        out: dict = {"ok": True, "function": fn}

        try:
            img = elf_image.ElfImage.cached(project.data)
            info = img.inspect(fn)
            if isinstance(info, dict):
                insns = info.get("instructions") or info.get("disasm") or []
                out["size"] = info.get("size")
                out["vaddr"] = info.get("vaddr") or info.get("address")
                out["disasm_count"] = len(insns)
                out["disasm"] = insns[:cap]
        except Exception as exc:
            out["disasm_error"] = str(exc)[:200]

        oracle_p = self.root / "abi_oracle.json"
        if oracle_p.is_file():
            try:
                oracle = json.loads(oracle_p.read_text(encoding="utf-8"))
                finfo = (oracle.get("functions") or {}).get(fn)
                if finfo:
                    out["abi_oracle"] = finfo
            except (OSError, ValueError):
                pass

        try:
            kb_p = cegar_kb.kb_path(self.root)
            if kb_p.is_file():
                kb_data = json.loads(kb_p.read_text(encoding="utf-8"))
                entry = (kb_data.get("callees") or kb_data.get("functions") or {}).get(fn)
                if entry:
                    out["callee_kb"] = entry
        except (OSError, ValueError):
            pass

        return out

    def _arch_eval_rules(
        self,
        *,
        source: str,
        sample_functions: list[str],
        min_unlocks: int = 1,
        deploy: bool = False,
        hypothesis: str = "",
        cluster: str = "",
    ) -> dict:
        import py_compile
        from . import cegar_architect, tool_reloader

        fns = [str(f).strip() for f in (sample_functions or []) if str(f).strip()][:6]
        if not fns or any(not _FUNC_RE.fullmatch(f) for f in fns):
            raise ValueError("sample_functions must contain 1..6 valid func_XXXXXXXX names")
        min_u = max(1, min(int(min_unlocks or 1), len(fns)))

        t0 = time.monotonic()
        result: dict = {
            "ok": False,
            "mode": "submit" if deploy else "dry_run",
            "status": "rejected",
            "timestamp": round(time.time(), 1),
            "cluster": cluster or "cloud_architect",
            "model": "cloud-cegar-architect-mcp",
            "hypothesis": (hypothesis or "")[:300],
            "sample_functions": fns,
            "gates": {},
            "unlocked_samples": [],
            "deployed": False,
            "error": "",
        }

        ast_err = cegar_architect.validate_rules_source(source)
        if ast_err:
            result["gates"]["ast_safety"] = {"passed": False, "error": ast_err}
            result["error"] = f"AST safety gate failed: {ast_err}"
            result["elapsed_s"] = round(time.monotonic() - t0, 2)
            return result
        result["gates"]["ast_safety"] = {"passed": True}

        with self._architect_lock:
            rules_path = cegar_architect._RULES_PATH
            backup_src = rules_path.read_text(encoding="utf-8")
            accepted = False
            try:
                drifted_pre = tool_reloader.check_frozen_drift()
                if drifted_pre:
                    raise ValueError(f"Aborted: frozen runner files drifted before test ({', '.join(drifted_pre)})")

                rules_path.write_text(source, encoding="utf-8")
                py_compile.compile(str(rules_path), doraise=True)

                # Gate 1: Frozen-runner SHA drift guard
                drifted_after = tool_reloader.check_frozen_drift()
                g1_ok = not drifted_after
                result["gates"]["gate1_frozen_drift"] = {"passed": g1_ok, "drifted": drifted_after}
                if not g1_ok:
                    raise ValueError(f"Gate 1 failed: frozen runner drift {drifted_after}")

                # Gate 2: Cluster unlock benchmark + reject_control mutation check
                g2_ok, g2_info = cegar_architect._run_gate2_cluster_benchmark(
                    self.root, fns, min_unlocks=min_u
                )
                result["gates"]["gate2_cluster_unlock"] = {"passed": g2_ok, **g2_info}
                result["unlocked_samples"] = g2_info.get("unlocked") or []
                if not g2_ok:
                    rstats = g2_info.get("rule_stats") or {}
                    r_errs = rstats.get("errors") or []
                    err_msg = f"Gate 2 failed: unlocked {len(result['unlocked_samples'])}/{len(fns)} (need >= {min_u})"
                    if r_errs:
                        err_msg += f" · rule error: {r_errs[0][:120]}"
                    result["error"] = err_msg
                elif not deploy:
                    result["ok"] = True
                    result["status"] = "dry_run_passed"
                else:
                    # Gate 3 & 4: Full golden regression + soundness + speed guard
                    g3_ok, g3_info = cegar_architect._run_gate3_golden_suite(self.root)
                    result["gates"]["gate3_golden_and_speed"] = g3_info
                    if not g3_ok:
                        raise ValueError(
                            f"Gate 3/4 failed: golden={g3_info.get('passed')} "
                            f"speed_ok={g3_info.get('speed_ok')} ({g3_info.get('elapsed_s')}s)"
                        )
                    accepted = True
                    result["ok"] = True
                    result["status"] = "accepted"
            except Exception as exc:
                result["status"] = "rejected"
                result["error"] = str(exc)[:300]
            finally:
                if not accepted:
                    rules_path.write_text(backup_src, encoding="utf-8")
                    try:
                        py_compile.compile(str(rules_path), doraise=True)
                    except Exception:
                        pass

            if accepted:
                try:
                    upd = tool_reloader.update_tools()
                    result["hot_swap"] = {
                        "ok": upd.get("ok"),
                        "epoch": upd.get("epoch"),
                        "message": upd.get("message"),
                    }
                    result["deployed"] = bool(upd.get("ok"))
                except Exception as exc:
                    result["hot_swap"] = {"ok": False, "error": str(exc)[:160]}
                if result.get("unlocked_samples"):
                    try:
                        result["promoted"] = cegar_architect.promote_unlocked_functions(
                            self._get_project(), self.board, result["unlocked_samples"]
                        )
                    except Exception as exc:
                        result["promoted"] = {"ok": False, "error": str(exc)[:160]}
                if self._on_verified is not None:
                    try:
                        self._on_verified()
                    except Exception:
                        pass

        result["elapsed_s"] = round(time.monotonic() - t0, 2)
        if deploy:
            try:
                cegar_architect._append_history(self.root, result)
            except Exception:
                pass
        return result

    def _arch_history(self, *, limit: int = 20) -> dict:
        from . import cegar_architect, cegar_kb

        cap = max(1, min(int(limit or 20), 50))
        hist = cegar_architect.load_history(self.root)
        return {
            "ok": True,
            "total": len(hist),
            "kb_stats": cegar_kb.summary(self.root),
            "history": hist[-cap:],
        }

    def call_architect_tool(self, name: str, args: dict | None = None) -> dict:
        args = args or {}
        with self.lock:
            self.total_calls += 1
            self.last_call_at = time.time()
            self.last_call_tool = name
        if name == "cegar_arch_clusters":
            return self._arch_clusters(
                fixability=str(args.get("fixability", "cegar_harness")),
                refresh_kb=bool(args.get("refresh_kb", False)),
                limit=int(args.get("limit", 20)),
            )
        if name == "cegar_arch_trace_samples":
            return self._arch_trace_samples(
                cluster=str(args.get("cluster", "")),
                functions=args.get("functions"),
                max_samples=int(args.get("max_samples", 5)),
            )
        if name == "cegar_arch_read_rules":
            return self._arch_read_rules()
        if name == "cegar_arch_inspect_function":
            return self._arch_inspect_function(
                function=str(args.get("function", "")),
                max_insns=int(args.get("max_insns", 120)),
            )
        if name == "cegar_arch_test_rules":
            return self._arch_eval_rules(
                source=str(args.get("source", "")),
                sample_functions=list(args.get("sample_functions") or []),
                min_unlocks=int(args.get("min_unlocks", 1)),
                deploy=False,
            )
        if name == "cegar_arch_submit_rules":
            return self._arch_eval_rules(
                source=str(args.get("source", "")),
                sample_functions=list(args.get("sample_functions") or []),
                min_unlocks=int(args.get("min_unlocks", 1)),
                deploy=True,
                hypothesis=str(args.get("hypothesis", "")),
                cluster=str(args.get("cluster", "")),
            )
        if name == "cegar_arch_history":
            return self._arch_history(limit=int(args.get("limit", 20)))
        if name == "cegar_arch_read_harness":
            return self._arch_read_harness(
                file=str(args.get("file", "cegar_harness.py")),
                offset=int(args.get("offset", 0)),
                limit=int(args.get("limit", 6000)),
            )
        if name == "cegar_arch_reprobe_blocked":
            return self._arch_reprobe_blocked(
                cluster=str(args.get("cluster", "")),
                limit=int(args.get("limit", 10)),
            )
        raise ValueError(f"Unknown CEGAR Architect tool: {name}")

    def _arch_read_harness(self, *, file: str = "cegar_harness.py", offset: int = 0, limit: int = 6000) -> dict:
        allowed = {"cegar_harness.py", "cegar_kb.py"}
        fname = (file or "cegar_harness.py").strip()
        if fname not in allowed:
            raise ValueError(f"file must be one of {sorted(allowed)}")
        p = Path(__file__).resolve().parent / fname
        src = p.read_text(encoding="utf-8")
        off = max(0, int(offset or 0))
        cap = max(500, min(int(limit or 6000), 12000))
        chunk = src[off : off + cap]
        return {
            "ok": True,
            "file": fname,
            "total_chars": len(src),
            "offset": off,
            "next_offset": off + len(chunk),
            "truncated": (off + len(chunk)) < len(src),
            "content": chunk,
        }

    def _arch_reprobe_blocked(self, *, cluster: str, limit: int = 10) -> dict:
        from . import blocker_triage, cegar_architect

        q = (cluster or "").strip().lower()
        if not q:
            raise ValueError("cluster substring is required")
        cap = max(1, min(int(limit or 10), 25))
        cands: list[str] = []
        with closing(self.board.connect()) as db:
            for fn, err in db.execute(
                "SELECT p.name, p.error FROM preflight p JOIN inventory_check i USING(name) "
                "WHERE p.error IS NOT NULL AND i.size <= 3500 ORDER BY i.size ASC LIMIT 600"
            ).fetchall():
                norm_cat, _ = blocker_triage._normalize_cluster(err)
                if q in norm_cat.lower():
                    cands.append(fn)
                    if len(cands) >= cap:
                        break
        if not cands:
            return {"ok": True, "cluster": cluster, "probed": 0, "unlocked": [], "failed": []}

        with self._architect_lock:
            _g2_ok, g2_info = cegar_architect._run_gate2_cluster_benchmark(self.root, cands, min_unlocks=1)
        unlocked = list(g2_info.get("unlocked") or [])
        promoted = {"ok": True, "promoted": [], "already_verified": [], "failed": []}
        if unlocked:
            promoted = cegar_architect.promote_unlocked_functions(self._get_project(), self.board, unlocked)
            if self._on_verified is not None:
                try:
                    self._on_verified()
                except Exception:
                    pass
        return {
            "ok": True,
            "cluster": cluster,
            "probed": len(cands),
            "unlocked_count": len(unlocked),
            "unlocked": unlocked,
            "promoted": promoted.get("promoted") or [],
            "failed": (g2_info.get("failed") or [])[:10],
        }

    # ---- Phase 4A Windows x86-64 + Vulkan Subsystem MCP (/mcp/WinVulkan/<token>) ----

    def win_vulkan_tool_schemas(self) -> list[dict]:
        return [
            {
                "name": "win_vulkan_status",
                "description": (
                    "Show all 8 bottom-up Phase 4A native Windows x86-64 + Vulkan subsystems "
                    "(tiers 1-8, deps, boundary/internal counts, completion status, ready_to_work flag) "
                    "and windows_vulkan_manifest.json summary (PRX libraries + shader catalog)."
                ),
                "inputSchema": {"type": "object", "properties": {}},
            },
            {
                "name": "win_vulkan_overview",
                "description": (
                    "Inspect a specific Windows/Vulkan subsystem's architecture, goal, test guidance, "
                    "files, PS4 PRX imports, boundary exports (extern \"sysv64\" ABI contracts), "
                    "internal functions, and shader catalog (for vulkan_renderer)."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "subsystem": {
                            "type": "string",
                            "description": "Subsystem name (e.g. threading_jobs, input_pad, save_and_os, file_io, audio_video, vulkan_renderer).",
                        },
                    },
                    "required": ["subsystem"],
                },
            },
            {
                "name": "win_vulkan_read",
                "description": (
                    "Read a `.rs` or `.json` file inside `.decomp-rust/windows-vulkan-crate/src/subsystems/<subsystem>/` "
                    "OR inspect a specific PS4 reference function body (`func_XXXXXXXX`) belonging to that subsystem."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "subsystem": {"type": "string", "description": "Subsystem name."},
                        "target": {
                            "type": "string",
                            "description": "Plain filename (e.g. mod.rs, boundary.rs, impl_win.rs) or func_XXXXXXXX.",
                        },
                        "offset": {"type": "integer", "description": "Character pagination offset (default: 0)."},
                    },
                    "required": ["subsystem", "target"],
                },
            },
            {
                "name": "win_vulkan_read_platform",
                "description": (
                    "List or read shared Windows/Vulkan platform files in `.decomp-rust/windows-vulkan-crate/src/platform/` "
                    "(leave file empty to list available `.rs` files)."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "file": {"type": "string", "description": "Optional `.rs` filename inside src/platform/."},
                        "offset": {"type": "integer", "description": "Character pagination offset (default: 0)."},
                    },
                },
            },
            {
                "name": "win_vulkan_write_and_test",
                "description": (
                    "Write one or more `.rs` files inside `src/subsystems/<subsystem>/`, enforce all required "
                    "extern \"sysv64\" boundary ABI exports, compile with `rustc --edition=2021`, and run live "
                    "`rustc --test` behavioral tests. Commits atomically ONLY when all checks pass (never modifies PS4 verified runs). "
                    "Set mark_complete=true only when all boundary exports and tests are complete and passing."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "subsystem": {"type": "string", "description": "Target subsystem name."},
                        "files": {
                            "type": "object",
                            "additionalProperties": {"type": "string"},
                            "description": "Map of plain `.rs` filename -> full Rust source text.",
                        },
                        "mark_complete": {
                            "type": "boolean",
                            "description": "Mark this subsystem complete in win_subsystem_queue if all checks pass (default: false).",
                        },
                    },
                    "required": ["subsystem", "files"],
                },
            },
            {
                "name": "win_vulkan_lookup",
                "description": "Read-only lookup of any PS4 function (func_XXXXXXXX) disassembly, donor C, or verified Rust source.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "symbol": {"type": "string", "description": "Canonical symbol func_XXXXXXXX."},
                    },
                    "required": ["symbol"],
                },
            },
            {
                "name": "win_vulkan_list_boundary_exports",
                "description": (
                    "Paginated & searchable listing of ALL boundary_exports for a subsystem (since win_vulkan_overview "
                    "truncates at 50, while threading_jobs has 528), including whether each symbol is already exported in `.rs` files."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "subsystem": {"type": "string", "description": "Subsystem name."},
                        "query": {"type": "string", "description": "Optional substring filter on symbol or signature."},
                        "missing_only": {"type": "boolean", "description": "Return only boundary exports not yet declared in subsystem `.rs` files."},
                        "offset": {"type": "integer", "description": "Pagination offset (default: 0)."},
                        "limit": {"type": "integer", "description": "Page size (default: 80, max: 200)."},
                    },
                    "required": ["subsystem"],
                },
            },
            {
                "name": "win_vulkan_patch_file",
                "description": (
                    "Apply targeted search-and-replace edits to a `.rs` file inside `src/subsystems/<subsystem>/`, "
                    "then run the exact same boundary ABI check + rustc compile + rustc --test gate as win_vulkan_write_and_test "
                    "(avoids resending full 600-line files)."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "subsystem": {"type": "string", "description": "Target subsystem name."},
                        "file": {"type": "string", "description": "Plain `.rs` filename inside the subsystem dir."},
                        "edits": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "old_text": {"type": "string"},
                                    "new_text": {"type": "string"},
                                },
                                "required": ["old_text", "new_text"],
                            },
                            "description": "Ordered exact-match replacements to apply.",
                        },
                        "mark_complete": {"type": "boolean", "description": "Mark subsystem complete if all checks pass (default: false)."},
                    },
                    "required": ["subsystem", "file", "edits"],
                },
            },
            {
                "name": "win_vulkan_crate_check",
                "description": (
                    "Run a combined rustc compile check across src/platform and ALL 8 src/subsystems/* modules together "
                    "to catch duplicate symbol exports or cross-tier ABI/type conflicts."
                ),
                "inputSchema": {"type": "object", "properties": {}},
            },
        ]

    def _wv_status(self) -> dict:
        from . import windows_vulkan_port as wvp

        rows: list[dict] = []
        status_by_sub: dict[str, str] = {}
        with closing(self.board.connect()) as db:
            if db.execute("SELECT 1 FROM sqlite_master WHERE name='win_subsystem_queue'").fetchone():
                for sname, tier, bcnt, icnt, prx_s, goal, st in db.execute(
                    "SELECT subsystem, tier, boundary_count, internal_count, prx_summary, goal, status "
                    "FROM win_subsystem_queue ORDER BY tier ASC, subsystem ASC"
                ).fetchall():
                    status_by_sub[sname] = st
                    rows.append(
                        {
                            "subsystem": sname,
                            "tier": tier,
                            "boundary_count": bcnt,
                            "internal_count": icnt,
                            "prx_summary": prx_s,
                            "goal": goal,
                            "status": st,
                        }
                    )
        for r in rows:
            deps = list((wvp.SUBSYSTEM_BY_NAME.get(r["subsystem"]) or {}).get("deps", []))
            r["deps"] = deps
            r["ready_to_work"] = (
                r["status"] in ("pending", "in_progress")
                and all(status_by_sub.get(d, "complete") == "complete" for d in deps)
            )
            sdir = self.root / "windows-vulkan-crate" / "src" / "subsystems" / r["subsystem"]
            r["files"] = sorted(p.name for p in sdir.glob("*.rs")) if sdir.is_dir() else []
        manifest_summary = {}
        mp = self.root / "windows-vulkan-crate" / "windows_vulkan_manifest.json"
        if mp.is_file():
            try:
                m = json.loads(mp.read_text(encoding="utf-8"))
                manifest_summary = {
                    k: m.get(k)
                    for k in ("verified_functions", "ps4_plt_stubs_decoded", "ps4_prx_libraries", "ps4_prx_resolved_names")
                }
                if isinstance(m.get("shader_catalog"), dict):
                    sc = m["shader_catalog"]
                    manifest_summary["shader_catalog"] = {
                        k: sc.get(k)
                        for k in ("total_base_hashes", "total_verified_variants", "spv_compiled_files", "stages")
                    }
            except (OSError, ValueError):
                pass
        # Live milestone telemetry for Stage A -> B -> C Native PC Architecture
        plat_dir = self.root / "windows-vulkan-crate" / "src" / "platform"
        sub_root = self.root / "windows-vulkan-crate" / "src" / "subsystems"
        mem_rs = (plat_dir / "memory.rs").read_text(encoding="utf-8", errors="replace") if (plat_dir / "memory.rs").is_file() else ""
        vgfx_rs = (plat_dir / "vulkan_gfx.rs").read_text(encoding="utf-8", errors="replace") if (plat_dir / "vulkan_gfx.rs").is_file() else ""
        platform_ready = ("GpuResourceRegistry" in mem_rs and "DynamicUploadRing" in mem_rs and "StagingUploader" in vgfx_rs and "NativeRenderTarget" in vgfx_rs)

        def _sub_text(sname: str) -> str:
            d = sub_root / sname
            if not d.is_dir():
                return ""
            return "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in d.glob("*.rs"))

        fio_txt = _sub_text("file_io")
        vr_txt = _sub_text("vulkan_renderer")
        ma_txt = _sub_text("memory_alloc")
        all_sub_txt = "\n".join(_sub_text(r["subsystem"]) for r in rows)

        b_file_io = any(tok in fio_txt for tok in ("StagingUploader", "GpuBufferHandle", "GpuImageHandle"))
        b_render_targets = any(tok in vr_txt for tok in ("NativeRenderTarget", "GpuImageHandle", "GpuResourceRegistry"))
        b_dynamic_rings = any(tok in (vr_txt + "\n" + ma_txt) for tok in ("DynamicUploadRing", "GpuMemoryHeap"))
        b_done = int(b_file_io) + int(b_render_targets) + int(b_dynamic_rings)

        done_tiers = sum(1 for r in rows if r.get("status") == "complete")
        total_tiers = len(rows) or 8
        stage_a_status = "complete" if done_tiers >= total_tiers else ("in_progress" if (platform_ready or done_tiers > 0) else "pending")
        stage_b_status = "complete" if b_done == 3 else ("in_progress" if b_done > 0 else "pending")

        legacy_bridge_refs = len(re.findall(r"\b(?:register_legacy_mapping|resolve_legacy_addr)\b", all_sub_txt))
        sce_gnm_refs = len(re.findall(r"\bsceGnm[A-Za-z0-9_]+\b", all_sub_txt))
        stage_c_status = (
            "complete"
            if (stage_a_status == "complete" and stage_b_status == "complete" and legacy_bridge_refs == 0 and sce_gnm_refs == 0)
            else ("in_progress" if stage_b_status == "complete" else "pending")
        )

        return {
            "ok": True,
            "subsystems": rows,
            "manifest": manifest_summary,
            "native_pc_roadmap": {
                "goal": "Eliminate PS4 unified-memory constraints completely so the game runs like a native Windows x86-64 + Vulkan 1.3 PC game.",
                "platform_apis": {
                    "platform/memory.rs": [
                        "MemoryBudget (dynamic PC RAM + VRAM + ReBAR)",
                        "GpuBufferHandle / GpuImageHandle (opaque native handles)",
                        "GpuMemoryHeap (DeviceLocal / HostVisibleCoherent / DeviceLocalHostVisibleReBar / ReadbackCached)",
                        "GpuResourceRegistry::global() (create_buffer/create_image/destroy_*_on_fence/retire_completed_fence + Stage-A legacy_addr_map)",
                        "DynamicUploadRing (per-frame uniforms/skinning/particles/indirect)",
                    ],
                    "platform/vulkan_gfx.rs": [
                        "StagingUploader::global() (enqueue_buffer_upload/enqueue_image_upload/enqueue_readback/flush_pending)",
                        "NativeRenderTarget (color_attachments + depth_attachment using GpuImageHandle, zero PS4 tile modes)",
                    ],
                },
                "stages": [
                    {
                        "stage": "A",
                        "name": "Native Handle Layer + 8-Tier Baseline",
                        "status": stage_a_status,
                        "progress": f"{done_tiers}/{total_tiers} tiers · platform APIs {'ready' if platform_ready else 'missing'}",
                        "guidance": "Implement Tiers 3-8 natively using platform::memory::GpuResourceRegistry, DynamicUploadRing, and platform::vulkan_gfx::StagingUploader. Use register_legacy_mapping/resolve_legacy_addr ONLY at legacy extern \"sysv64\" boundaries.",
                    },
                    {
                        "stage": "B",
                        "name": "Replace Raw GPU Pointers in 3 Engine Layers",
                        "status": stage_b_status,
                        "progress": f"{b_done}/3 layers migrated (file_io={'yes' if b_file_io else 'no'}, render_targets={'yes' if b_render_targets else 'no'}, dynamic_rings={'yes' if b_dynamic_rings else 'no'})",
                        "layers": {"file_io": b_file_io, "render_targets": b_render_targets, "dynamic_rings": b_dynamic_rings},
                        "guidance": "Refactor (1) file_io asset loaders to upload via StagingUploader and store GpuBufferHandle/GpuImageHandle, (2) vulkan_renderer render targets to NativeRenderTarget + VkFormat (zero PS4 tile modes), and (3) per-frame dynamic buffers to DynamicUploadRing.",
                    },
                    {
                        "stage": "C",
                        "name": "Delete PS4 Shims & Unified-Memory Bridge",
                        "status": stage_c_status,
                        "progress": f"{legacy_bridge_refs} legacy bridge refs · {sce_gnm_refs} sceGnm* refs remaining",
                        "guidance": "Remove sceGnm*, PM4 packet builders, Onion/Garlic pools, legacy_addr_map, and extern \"sysv64\" wrappers once Stage B is complete.",
                    },
                ],
            },
        }

    def _wv_read_platform(self, *, file: str = "", offset: int = 0) -> dict:
        pdir = (self.root / "windows-vulkan-crate" / "src" / "platform").resolve()
        if not pdir.is_dir():
            raise ValueError(f"Platform directory missing: {pdir}")
        fname = (file or "").strip()
        if not fname:
            return {
                "ok": True,
                "files": sorted(p.name for p in pdir.glob("*.rs")),
            }
        if "/" in fname or "\\" in fname or ".." in fname or not fname.endswith(".rs"):
            raise ValueError("Read only plain `.rs` filenames inside src/platform/")
        fpath = (pdir / fname).resolve()
        if fpath.parent != pdir or not fpath.is_file():
            raise ValueError(f"Platform file not found: {fname}")
        off = max(0, int(offset or 0))
        txt = fpath.read_text(encoding="utf-8")
        return {
            "ok": True,
            "file": fname,
            "length": len(txt),
            "offset": off,
            "content": txt[off : off + 8000],
        }

    def call_win_vulkan_tool(self, name: str, args: dict | None = None) -> dict:
        from . import windows_vulkan_port as wvp

        args = args or {}
        with self.lock:
            self.total_calls += 1
            self.last_call_at = time.time()
            self.last_call_tool = name
        if name == "win_vulkan_status":
            return self._wv_status()
        if name == "win_vulkan_overview":
            return {"ok": True, **wvp.subsys_overview(self.root, str(args.get("subsystem", "")).strip())}
        if name == "win_vulkan_read":
            return {
                "ok": True,
                **wvp.subsys_read(
                    self.root,
                    str(args.get("subsystem", "")).strip(),
                    str(args.get("target", "mod.rs")).strip(),
                    int(args.get("offset", 0)),
                ),
            }
        if name == "win_vulkan_read_platform":
            return self._wv_read_platform(
                file=str(args.get("file", "")),
                offset=int(args.get("offset", 0)),
            )
        if name == "win_vulkan_write_and_test":
            sub = str(args.get("subsystem", "")).strip()
            files = args.get("files")
            mark_complete = bool(args.get("mark_complete", False))
            with self._win_vulkan_lock:
                res = wvp.subsys_write_and_test(self.root, sub, files, mark_complete=mark_complete)
                if res.get("ok") and mark_complete:
                    try:
                        with closing(self.board.connect()) as db, db:
                            db.execute(
                                "UPDATE win_subsystem_queue SET status='complete' WHERE subsystem=?",
                                (sub,),
                            )
                    except sqlite3.Error:
                        pass
            return res
        if name == "win_vulkan_lookup":
            sym = str(args.get("symbol", "")).strip()
            if not _FUNC_RE.fullmatch(sym):
                raise ValueError(f"Expected func_XXXXXXXX, got {sym!r}")
            return library.lookup(self._get_project(), sym)
        if name == "win_vulkan_list_boundary_exports":
            return self._wv_list_boundary_exports(
                subsystem=str(args.get("subsystem", "")).strip(),
                query=str(args.get("query", "")),
                missing_only=bool(args.get("missing_only", False)),
                offset=int(args.get("offset", 0)),
                limit=int(args.get("limit", 80)),
            )
        if name == "win_vulkan_patch_file":
            return self._wv_patch_file(
                subsystem=str(args.get("subsystem", "")).strip(),
                file=str(args.get("file", "")).strip(),
                edits=list(args.get("edits") or []),
                mark_complete=bool(args.get("mark_complete", False)),
            )
        if name == "win_vulkan_crate_check":
            return self._wv_crate_check()
        raise ValueError(f"Unknown WinVulkan tool: {name}")

    def _wv_list_boundary_exports(
        self,
        *,
        subsystem: str,
        query: str = "",
        missing_only: bool = False,
        offset: int = 0,
        limit: int = 80,
    ) -> dict:
        from . import windows_vulkan_port as wvp

        if subsystem not in wvp.SUBSYSTEM_BY_NAME:
            raise ValueError(f"Unknown subsystem {subsystem!r}")
        sdir = (self.root / "windows-vulkan-crate" / "src" / "subsystems" / subsystem).resolve()
        mp = sdir / "manifest.json"
        if not mp.is_file():
            raise ValueError(f"Subsystem manifest not found: {mp}")
        manifest = json.loads(mp.read_text(encoding="utf-8"))
        all_rs = "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in sdir.glob("*.rs"))
        q = (query or "").strip().lower()
        exports = manifest.get("boundary_exports") or []
        enriched = []
        missing_count = 0
        for item in exports:
            sym = str(item.get("function") or "")
            declared = bool(
                re.search(r'\bpub\s+(?:unsafe\s+)?extern\s+"(?:sysv64|C)"\s+fn\s+' + re.escape(sym) + r"\b", all_rs)
                or re.search(r'#\[\s*export_name\s*=\s*"' + re.escape(sym) + r'"\s*\]', all_rs)
            )
            if not declared:
                missing_count += 1
            if missing_only and declared:
                continue
            if q and q not in json.dumps(item).lower():
                continue
            enriched.append({**item, "declared_in_rs": declared})
        off = max(0, int(offset or 0))
        cap = max(1, min(int(limit or 80), 200))
        return {
            "ok": True,
            "subsystem": subsystem,
            "total_boundary_exports": len(exports),
            "missing_count": missing_count,
            "matched": len(enriched),
            "offset": off,
            "items": enriched[off : off + cap],
        }

    def _wv_patch_file(
        self,
        *,
        subsystem: str,
        file: str,
        edits: list[dict],
        mark_complete: bool = False,
    ) -> dict:
        from . import windows_vulkan_port as wvp

        if subsystem not in wvp.SUBSYSTEM_BY_NAME:
            raise ValueError(f"Unknown subsystem {subsystem!r}")
        if "/" in file or "\\" in file or ".." in file or not file.endswith(".rs"):
            raise ValueError("file must be a plain `.rs` filename inside the subsystem directory")
        if not edits:
            raise ValueError("edits must be a non-empty list of {old_text, new_text}")
        sdir = (self.root / "windows-vulkan-crate" / "src" / "subsystems" / subsystem).resolve()
        fpath = (sdir / file).resolve()
        if fpath.parent != sdir or not fpath.is_file():
            raise ValueError(f"File not found: {file}")

        with self._win_vulkan_lock:
            text = fpath.read_text(encoding="utf-8")
            for idx, ed in enumerate(edits):
                old_t = str(ed.get("old_text") or "")
                new_t = str(ed.get("new_text") or "")
                if not old_t:
                    raise ValueError(f"Edit #{idx}: old_text must be non-empty")
                if old_t not in text:
                    raise ValueError(f"Edit #{idx}: old_text not found in {file}")
                text = text.replace(old_t, new_t, 1)
            res = wvp.subsys_write_and_test(self.root, subsystem, {file: text}, mark_complete=mark_complete)
            if res.get("ok") and mark_complete:
                try:
                    with closing(self.board.connect()) as db, db:
                        db.execute("UPDATE win_subsystem_queue SET status='complete' WHERE subsystem=?", (subsystem,))
                except sqlite3.Error:
                    pass
            return res

    def _wv_crate_check(self) -> dict:
        import subprocess
        import tempfile
        from . import polish_linker

        dest = (self.root / "windows-vulkan-crate").resolve()
        src_dir = dest / "src"
        if not (src_dir / "platform").is_dir() or not (src_dir / "subsystems").is_dir():
            return {"ok": False, "error": "windows-vulkan-crate/src not exported yet"}
        tc = polish_linker.find_toolchain()
        rustc = tc.get("rustc")
        if not rustc:
            return {"ok": False, "error": "rustc not found"}
        t0 = time.monotonic()
        with tempfile.TemporaryDirectory(dir=dest) as tmp:
            tdir = Path(tmp)
            tsrc = tdir / "src"
            tsrc.mkdir()
            os.symlink(src_dir / "platform", tsrc / "platform")
            os.symlink(src_dir / "subsystems", tsrc / "subsystems")
            lib_rs = tsrc / "lib.rs"
            lib_rs.write_text("#![allow(warnings)]\npub mod platform;\npub mod subsystems;\n", encoding="utf-8")
            out_rlib = tdir / "win_vulkan_all.rlib"
            proc = subprocess.run(
                [rustc, "--edition=2021", "--crate-name=win_vulkan_all", "--crate-type=rlib", str(lib_rs), "-o", str(out_rlib)],
                capture_output=True,
                text=True,
                timeout=120,
            )
            return {
                "ok": proc.returncode == 0,
                "returncode": proc.returncode,
                "elapsed_s": round(time.monotonic() - t0, 2),
                "stderr": (proc.stderr or "")[-4000:],
            }

    # ---- Streamable HTTP JSON-RPC 2.0 Dispatch -----------------------------

    def handle_jsonrpc(
        self,
        req: dict,
        session_id: str | None,
        *,
        role: str = "duet",
    ) -> tuple[dict | None, str | None]:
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
            if role == "cegar_architect":
                res = {
                    "protocolVersion": proto,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "decomp-rust-cegar-architect", "version": "1.0.0"},
                    "instructions": (
                        "Sole CEGAR Harness Architect MCP for inFAMOUS Second Son (no separate researcher). "
                        "Use cegar_arch_clusters, cegar_arch_trace_samples, cegar_arch_inspect_function, and "
                        "cegar_arch_read_rules to diagnose blocker clusters, iterate with cegar_arch_test_rules "
                        "(dry-run), and deploy safely through all 4 gates via cegar_arch_submit_rules."
                    ),
                }
            elif role == "win_vulkan":
                res = {
                    "protocolVersion": proto,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "decomp-rust-win-vulkan", "version": "1.0.0"},
                    "instructions": (
                        "Phase 4A Native Windows x86-64 + Vulkan Subsystem Architect MCP for inFAMOUS Second Son. "
                        "Call win_vulkan_status to see ready tiers, win_vulkan_overview/win_vulkan_read/win_vulkan_read_platform "
                        "to inspect contracts & platform shims, and win_vulkan_write_and_test to compile and test clean native Rust modules."
                    ),
                }
            else:
                res = {
                    "protocolVersion": proto,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "decomp-rust-duet", "version": "1.0.0"},
                    "instructions": (
                        "Sandboxed inFAMOUS Second Son Rust decompilation verifier. "
                        "Call rust_duet_claim_work to lease targets, then submit verified Rust 2021 via rust_duet_verify."
                    ),
                }
            return {"jsonrpc": "2.0", "id": rid, "result": res}, sid
        if method == "ping":
            return {"jsonrpc": "2.0", "id": rid, "result": {}}, session_id
        if method == "tools/list":
            if role == "cegar_architect":
                tools = _attach_annotations(self.architect_tool_schemas())
            elif role == "win_vulkan":
                tools = _attach_annotations(self.win_vulkan_tool_schemas())
            else:
                tools = _attach_annotations(self.tool_schemas())
            return {"jsonrpc": "2.0", "id": rid, "result": {"tools": tools}}, session_id
        if method == "tools/call":
            tname = str(params.get("name") or "")
            targs = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
            try:
                if role == "cegar_architect":
                    data = self.call_architect_tool(tname, targs)
                elif role == "win_vulkan":
                    data = self.call_win_vulkan_tool(tname, targs)
                else:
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

    # ---- Isolated HTTP Server Lifecycle ------------------------------------

    def _check_auth_role(self, path: str, auth_header: str) -> str | None:
        clean = path.split("?", 1)[0].rstrip("/")
        lower = clean.lower()
        # 1. Dedicated CEGAR Architect endpoint: /mcp/CEGARArchitect/<token> or Bearer on /mcp/CEGARArchitect
        arch_prefix = "/mcp/cegararchitect/"
        if lower.startswith(arch_prefix):
            path_tok = clean[len(arch_prefix):]
            if path_tok and "/" not in path_tok and hmac.compare_digest(path_tok, self.architect_token):
                return "cegar_architect"
            return None
        if lower == "/mcp/cegararchitect" and auth_header.startswith("Bearer "):
            hdr_tok = auth_header[7:].strip()
            if hdr_tok and hmac.compare_digest(hdr_tok, self.architect_token):
                return "cegar_architect"
            return None
        # 2. Dedicated Windows/Vulkan Port endpoint: /mcp/WinVulkan/<token> or Bearer on /mcp/WinVulkan
        wv_prefix = "/mcp/winvulkan/"
        if lower.startswith(wv_prefix):
            path_tok = clean[len(wv_prefix):]
            if path_tok and "/" not in path_tok and hmac.compare_digest(path_tok, self.win_vulkan_token):
                return "win_vulkan"
            return None
        if lower == "/mcp/winvulkan" and auth_header.startswith("Bearer "):
            hdr_tok = auth_header[7:].strip()
            if hdr_tok and hmac.compare_digest(hdr_tok, self.win_vulkan_token):
                return "win_vulkan"
            return None
        # 3. Standard Duet solver endpoint: /mcp/<token> or Bearer on /mcp
        if clean.startswith("/mcp/"):
            path_tok = clean[len("/mcp/"):]
            if path_tok and "/" not in path_tok and hmac.compare_digest(path_tok, self.token):
                return "duet"
        if clean == "/mcp" and auth_header.startswith("Bearer "):
            hdr_tok = auth_header[7:].strip()
            if hdr_tok and hmac.compare_digest(hdr_tok, self.token):
                return "duet"
        return None

    def _check_auth(self, path: str, auth_header: str) -> bool:
        return self._check_auth_role(path, auth_header) is not None

    def start(self, port: int | None = None) -> dict:
        with self.lock:
            if self.running:
                return self.stats()
            bind_port = int(port if port is not None else os.environ.get("DECOMP_DUET_PORT", str(DEFAULT_PORT)))
            svc = self

            class DuetHandler(BaseHTTPRequestHandler):
                protocol_version = "HTTP/1.1"

                def log_message(self, fmt, *args):
                    pass

                def _cors(self):
                    self.send_header("Access-Control-Allow-Origin", "*")
                    self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
                    self.send_header(
                        "Access-Control-Allow-Headers",
                        "Content-Type, Accept, Authorization, Mcp-Session-Id, MCP-Protocol-Version",
                    )
                    self.send_header("Access-Control-Expose-Headers", "Mcp-Session-Id")

                def _send_json(self, code: int, payload: object, session_id: str | None = None):
                    body = json.dumps(payload, separators=(",", ":")).encode()
                    self.send_response(code)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Cache-Control", "no-store")
                    if session_id:
                        self.send_header("Mcp-Session-Id", session_id)
                    self._cors()
                    self.end_headers()
                    self.wfile.write(body)

                def _send_empty(self, code: int, session_id: str | None = None):
                    self.send_response(code)
                    self.send_header("Content-Length", "0")
                    if session_id:
                        self.send_header("Mcp-Session-Id", session_id)
                    self._cors()
                    self.end_headers()

                def do_OPTIONS(self):
                    self._send_empty(204)

                def do_GET(self):
                    role = svc._check_auth_role(self.path, self.headers.get("Authorization") or "")
                    if not role:
                        self._send_json(401, {"error": "Unauthorized"})
                        return
                    accept = (self.headers.get("Accept") or "").lower()
                    if "text/event-stream" in accept:
                        # Per MCP Streamable HTTP spec, return 405 when server has no unsolicited SSE stream
                        self._send_empty(405)
                        return
                    svc_name = {
                        "cegar_architect": "decomp-rust-cegar-architect-mcp",
                        "win_vulkan": "decomp-rust-win-vulkan-mcp",
                    }.get(role, "decomp-rust-duet-mcp")
                    self._send_json(200, {"ok": True, "service": svc_name, "role": role, "protocol": "2025-03-26"})

                def do_DELETE(self):
                    role = svc._check_auth_role(self.path, self.headers.get("Authorization") or "")
                    if not role:
                        self._send_json(401, {"error": "Unauthorized"})
                        return
                    sid = self.headers.get("Mcp-Session-Id")
                    if sid:
                        with svc.lock:
                            svc.sessions.pop(sid, None)
                    self._send_empty(200)

                def do_POST(self):
                    role = svc._check_auth_role(self.path, self.headers.get("Authorization") or "")
                    if not role:
                        self._send_json(401, {"error": "Unauthorized"})
                        return
                    try:
                        clen = int(self.headers.get("Content-Length", "0"))
                        if not 0 <= clen <= (4 << 20):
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
                            rep, sid = svc.handle_jsonrpc(item, sid, role=role)
                            if rep is not None:
                                replies.append(rep)
                        if not replies:
                            self._send_empty(202, sid)
                        else:
                            self._send_json(200, replies, sid)
                    else:
                        rep, sid = svc.handle_jsonrpc(payload, sid, role=role)
                        if rep is None:
                            self._send_empty(202, sid)
                        else:
                            self._send_json(200, rep, sid)

            primary_host = (os.environ.get("DECOMP_DUET_HOST") or "127.0.0.1").strip() or "127.0.0.1"
            srv = ThreadingHTTPServer((primary_host, bind_port), DuetHandler)
            srv.daemon_threads = True
            self.server = srv
            self.port = srv.server_address[1]
            self.bound_hosts = [primary_host]
            self.extra_servers = []
            self.thread = threading.Thread(target=srv.serve_forever, name="duet-mcp", daemon=True)
            self.thread.start()

            # Also bind local Docker bridge gateway (172.17.0.1) so a local cloudflared
            # Docker container on bridge networking can reach port 43720 without exposing
            # the port on LAN eth0. Disable with DECOMP_DUET_NO_DOCKER=1 or override via
            # DECOMP_DUET_EXTRA_HOSTS="ip1,ip2".
            if primary_host == "127.0.0.1" and os.environ.get("DECOMP_DUET_NO_DOCKER") != "1":
                extra_raw = os.environ.get("DECOMP_DUET_EXTRA_HOSTS", "172.17.0.1")
                for ehost in (h.strip() for h in extra_raw.split(",") if h.strip()):
                    if ehost in self.bound_hosts:
                        continue
                    try:
                        esrv = ThreadingHTTPServer((ehost, self.port), DuetHandler)
                        esrv.daemon_threads = True
                        self.extra_servers.append(esrv)
                        self.bound_hosts.append(ehost)
                        threading.Thread(
                            target=esrv.serve_forever,
                            name=f"duet-mcp-{ehost}",
                            daemon=True,
                        ).start()
                    except OSError:
                        pass
            try:
                (self.root / "duet_enabled.flag").write_text(f"{self.port}\n")
            except OSError:
                pass
            return self.stats()

    def stop(self) -> dict:
        with self.lock:
            srv = self.server
            extras = list(self.extra_servers)
            self.server = None
            self.extra_servers = []
            self.bound_hosts = []
            for s in ([srv] if srv is not None else []) + extras:
                try:
                    s.shutdown()
                    s.server_close()
                except OSError:
                    pass
            self.thread = None
            try:
                (self.root / "duet_enabled.flag").unlink(missing_ok=True)
            except OSError:
                pass
            return self.stats()


def _audit_get(d, key: str):
    """``d.get(key)`` that returns None instead of raising on non-dict reports."""
    return d.get(key) if isinstance(d, dict) else None


def _audit_lookup(container, fn: str):
    """Look ``fn`` up in a dict (value) or a list (membership flag / matching record)."""
    if isinstance(container, dict):
        return container.get(fn)
    if isinstance(container, (list, tuple, set)):
        for item in container:
            if item == fn:
                return True
            if isinstance(item, dict) and item.get("function") == fn:
                return item
    return None


def _audit_records(seq, fn: str) -> list:
    """Records in ``seq`` whose ``function`` field is ``fn`` (tolerates non-list / non-dict items)."""
    if isinstance(seq, dict):
        val = seq.get(fn)
        if val is None:
            return []
        return val if isinstance(val, list) else [val]
    if not isinstance(seq, list):
        return []
    return [x for x in seq if isinstance(x, dict) and x.get("function") == fn]
