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

# ---- Optional packet trimming (opt-in; defaults reproduce the original payload) ----
_PASSING = ("replay_passed", "binary_verified")
_ASM_BYTES_RE = re.compile(r"^([0-9A-Fa-f]{8,16}):?\s+(?:[0-9A-Fa-f]{2} )+\s*(?=\S)")
TRIM_PRESETS = {
    "none": {"asm": "full", "prior_pass": "full", "rodata": "full", "donors": "full", "include_rules": True},
    "lean": {"asm": "auto", "prior_pass": "auto", "rodata": "short", "donors": "auto", "include_rules": False},
}
_TRIM_CHOICES = {
    "asm": ("full", "compact", "auto", "none"),
    "prior_pass": ("full", "auto", "none"),
    "rodata": ("full", "short", "none"),
    "donors": ("full", "auto", "none"),
}


def resolve_trim(trim: str = "none", **overrides) -> dict:
    """Merge a trim preset with per-field overrides (None/'' = keep preset value)."""
    preset = (trim or "none").strip().lower()
    if preset not in TRIM_PRESETS:
        raise ValueError(f"trim must be one of {sorted(TRIM_PRESETS)}")
    opts = dict(TRIM_PRESETS[preset])
    for key, val in overrides.items():
        if val is None or val == "":
            continue
        if key == "include_rules":
            opts[key] = val if isinstance(val, bool) else str(val).strip().lower() not in ("0", "false", "no")
            continue
        v = str(val).strip().lower()
        if v not in _TRIM_CHOICES[key]:
            raise ValueError(f"{key} must be one of {list(_TRIM_CHOICES[key])}")
        opts[key] = v
    return opts


def _compact_asm_line(line: str) -> str:
    """Drop the raw opcode-byte column (if present) and collapse whitespace runs."""
    m = _ASM_BYTES_RE.match(line)
    if m:
        line = m.group(1) + " " + line[m.end():]
    return " ".join(line.split())


def _has_verified_previous(pkt: dict) -> bool:
    prev = pkt.get("previous") or {}
    return prev.get("verdict") in _PASSING and bool(prev.get("source"))


def trim_packet(pkt: dict, opts: dict) -> dict:
    """Apply opt-in trimming to a library.packet() result in place.

    Everything omitted stays reachable: assembly via rust_duet_lookup(function),
    prior_pass/previous source via rust_duet_saved_source(function, run).
    """
    if opts == TRIM_PRESETS["none"]:
        return pkt
    fn = pkt.get("function", "func_XXXXXXXX")
    verified_prev = _has_verified_previous(pkt)

    asm_mode = opts["asm"]
    if asm_mode == "auto":
        asm_mode = "none" if verified_prev else "compact"
    asm = pkt.get("assembly")
    if isinstance(asm, list) and asm_mode != "full":
        if asm_mode == "none":
            pkt.pop("assembly", None)
            pkt["assembly_omitted"] = (
                f"{len(asm)} lines omitted (previous source already verified); "
                f"fetch with rust_duet_lookup(symbol='{fn}') if needed"
            )
        else:
            pkt["assembly"] = [_compact_asm_line(ln) for ln in asm]

    pp = pkt.get("prior_pass")
    if isinstance(pp, dict) and opts["prior_pass"] != "full":
        prev_src = (pkt.get("previous") or {}).get("source", "")
        why = ""
        if opts["prior_pass"] == "none":
            why = "omitted on request"
        elif pp.get("source", "") == prev_src:
            why = "identical to previous.source"
        elif verified_prev:
            why = "superseded by verified previous.source"
        if why:
            pkt["prior_pass"] = {
                "run": pp.get("run"),
                "omitted": f"{why}; fetch with rust_duet_saved_source(function='{fn}', run='{pp.get('run')}')",
            }

    ro = pkt.get("rodata_strings")
    if isinstance(ro, list) and opts["rodata"] != "full":
        if opts["rodata"] == "none":
            pkt.pop("rodata_strings", None)
        else:
            short = []
            for s in ro[:4]:
                s = str(s)
                short.append(s if len(s) <= 72 else s[:69] + "...")
            pkt["rodata_strings"] = short

    if "donors" in pkt and opts["donors"] != "full":
        if opts["donors"] == "none" or (opts["donors"] == "auto" and verified_prev):
            names = sorted(pkt.get("donors") or {})
            pkt.pop("donors", None)
            if names:
                pkt["donors_omitted"] = f"{len(names)} C donor(s); fetch with rust_duet_lookup(symbol='{fn}')"
    return pkt



def _token_path(root: Path) -> Path:
    return Path(root) / "duet_mcp_token.txt"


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
        self.token = load_or_create_token(self.root)
        self.server: ThreadingHTTPServer | None = None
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
            "port": port,
            "token": self.token,
            "local_url": f"http://127.0.0.1:{port}/mcp/{self.token}",
            "path_suffix": f"/mcp/{self.token}",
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
                "1. Call rust_duet_claim_work(mode='auto', count=2) to claim functions with their full assembly, skeleton, prior_pass, rodata_strings, callee_names, and revision "
                "(pass trim='lean' to skip re-sending verified assembly, duplicate prior_pass source and donors; fetch them on demand with rust_duet_lookup / rust_duet_saved_source).\n"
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
                        "trim": {
                            "type": "string",
                            "enum": sorted(TRIM_PRESETS),
                            "default": "none",
                            "description": (
                                "Payload trimming preset. 'none' = full packets (default). 'lean' = asm:auto, "
                                "prior_pass:auto, rodata:short, donors:auto, include_rules:false. Per-field options below override the preset."
                            ),
                        },
                        "asm": {
                            "type": "string",
                            "enum": list(_TRIM_CHOICES["asm"]),
                            "description": "full | compact (drop opcode bytes, collapse spaces) | auto (none when previous source is verified, else compact) | none",
                        },
                        "prior_pass": {
                            "type": "string",
                            "enum": list(_TRIM_CHOICES["prior_pass"]),
                            "description": "full | auto (omit when identical to or superseded by verified previous.source) | none. Omitted source stays readable via rust_duet_saved_source.",
                        },
                        "rodata": {
                            "type": "string",
                            "enum": list(_TRIM_CHOICES["rodata"]),
                            "description": "full | short (first 4 strings, 72 chars each) | none",
                        },
                        "donors": {
                            "type": "string",
                            "enum": list(_TRIM_CHOICES["donors"]),
                            "description": "full | auto (omit when previous source is verified) | none. Omitted donors stay readable via rust_duet_lookup.",
                        },
                        "include_rules": {
                            "type": "boolean",
                            "description": "Include the per-call rules text (default true; the same rules are in the Duet prompt).",
                        },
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
        ]

    def _norm_func(self, fn: str) -> str:
        s = (fn or "").strip()
        if not _FUNC_RE.fullmatch(s):
            raise ValueError(f"Invalid function symbol: {fn!r}")
        return f"func_{s[5:].upper()}"

    def _claim_work(
        self,
        mode: str = "auto",
        count: int = 2,
        worker: str = "claude-duet",
        trim: str = "none",
        asm: str | None = None,
        prior_pass: str | None = None,
        rodata: str | None = None,
        donors: str | None = None,
        include_rules: bool | None = None,
    ) -> dict:
        trim_opts = resolve_trim(
            trim, asm=asm, prior_pass=prior_pass, rodata=rodata, donors=donors, include_rules=include_rules
        )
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

            if mode in ("auto", "polish") and has_rq:
                # Prefer critical audit findings (>=190) first, then regular readability/naming refactors
                rows = db.execute(
                    "SELECT function, score, priority, reason FROM readability_queue "
                    "WHERE status='pending' ORDER BY priority DESC, score ASC, function ASC LIMIT 120"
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

        if not chosen:
            return {
                "ok": True,
                "targets": [],
                "message": "No claimable functions right now. Wait briefly or try mode='convert'/'polish'.",
            }

        packets = []
        for fn, rmode, info in chosen:
            pkt = library.packet(project, fn, compact=True)
            pkt["duet_mode"] = rmode
            pkt["duet_note"] = info
            trim_packet(pkt, trim_opts)
            packets.append(pkt)

        out = {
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
        if not trim_opts["include_rules"]:
            out.pop("rules")
        return out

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
                trim=str(args.get("trim") or "none"),
                asm=args.get("asm"),
                prior_pass=args.get("prior_pass"),
                rodata=args.get("rodata"),
                donors=args.get("donors"),
                include_rules=args.get("include_rules"),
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
        raise ValueError(f"Unknown tool: {name}")

    # ---- Streamable HTTP JSON-RPC 2.0 Dispatch -----------------------------

    def handle_jsonrpc(self, req: dict, session_id: str | None) -> tuple[dict | None, str | None]:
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
            return {"jsonrpc": "2.0", "id": rid, "result": {"tools": self.tool_schemas()}}, session_id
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

    # ---- Isolated HTTP Server Lifecycle ------------------------------------

    def _check_auth(self, path: str, auth_header: str) -> bool:
        clean = path.split("?", 1)[0].rstrip("/")
        # 1. Secret URL path: /mcp/<token>
        if clean.startswith("/mcp/"):
            path_tok = clean[len("/mcp/"):]
            if path_tok and hmac.compare_digest(path_tok, self.token):
                return True
        # 2. Static Bearer header on /mcp
        if clean == "/mcp" and auth_header.startswith("Bearer "):
            hdr_tok = auth_header[7:].strip()
            if hdr_tok and hmac.compare_digest(hdr_tok, self.token):
                return True
        return False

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
                    if not svc._check_auth(self.path, self.headers.get("Authorization") or ""):
                        self._send_json(401, {"error": "Unauthorized"})
                        return
                    accept = (self.headers.get("Accept") or "").lower()
                    if "text/event-stream" in accept:
                        # Per MCP Streamable HTTP spec, return 405 when server has no unsolicited SSE stream
                        self._send_empty(405)
                        return
                    self._send_json(200, {"ok": True, "service": "decomp-rust-duet-mcp", "protocol": "2025-03-26"})

                def do_DELETE(self):
                    if not svc._check_auth(self.path, self.headers.get("Authorization") or ""):
                        self._send_json(401, {"error": "Unauthorized"})
                        return
                    sid = self.headers.get("Mcp-Session-Id")
                    if sid:
                        with svc.lock:
                            svc.sessions.pop(sid, None)
                    self._send_empty(200)

                def do_POST(self):
                    if not svc._check_auth(self.path, self.headers.get("Authorization") or ""):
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

            srv = ThreadingHTTPServer(("127.0.0.1", bind_port), DuetHandler)
            srv.daemon_threads = True
            self.server = srv
            self.port = srv.server_address[1]
            self.thread = threading.Thread(target=srv.serve_forever, name="duet-mcp", daemon=True)
            self.thread.start()
            try:
                (self.root / "duet_enabled.flag").write_text(f"{self.port}\n")
            except OSError:
                pass
            return self.stats()

    def stop(self) -> dict:
        with self.lock:
            srv = self.server
            self.server = None
            if srv is not None:
                try:
                    srv.shutdown()
                    srv.server_close()
                except OSError:
                    pass
            self.thread = None
            try:
                (self.root / "duet_enabled.flag").unlink(missing_ok=True)
            except OSError:
                pass
            return self.stats()
