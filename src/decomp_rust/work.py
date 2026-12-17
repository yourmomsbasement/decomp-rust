"""Summarize project worker sessions without exposing conversation contents."""
from collections import defaultdict
import datetime
import json
import math
import sqlite3
import tempfile
import time
import os
from contextlib import closing
from pathlib import Path
import re
import threading


_SESSION_ID_RE = re.compile(rb"^session id: ([0-9a-f-]{36})\r?$", re.M)

PRICING_UPDATED = "2026-12-16"

# Official API pricing (USD per 1M tokens): [uncached_input, cached_input, output]
# Sources verified 2026-12-16:
#   - OpenAI GPT-6 Standard tier (<=272K context): openai.com
#   - Anthropic Claude 5.5 Standard tier (cache read = 0.05x input): claude.com
#   - DeepSeek V4.1-Flash / V4-Pro API (Off-Peak: 17h/day + all weekends; Peak 2x): deepseek.com
DEFAULT_API_RATES: dict[str, dict[str, object]] = {
    # OpenAI GPT-6 family (Standard tier)
    "gpt-6.3-astra": {
        "rates": [8.0, 0.40, 40.0],
        "vendor": "OpenAI",
        "note": "OpenAI Standard API ($8.00 / $0.40 / $40.00)",
    },
    "gpt-6.2-astra": {
        "rates": [8.0, 0.40, 40.0],
        "vendor": "OpenAI",
        "note": "OpenAI Standard API ($8.00 / $0.40 / $40.00)",
    },
    "gpt-6-astra": {
        "rates": [8.0, 0.40, 40.0],
        "vendor": "OpenAI",
        "note": "OpenAI Standard API ($8.00 / $0.40 / $40.00)",
    },
    "gpt-6.2-sol": {
        "rates": [2.0, 0.10, 10.0],
        "vendor": "OpenAI",
        "note": "OpenAI Standard API ($2.00 / $0.10 / $10.00)",
    },
    "gpt-6.1-sol": {
        "rates": [2.0, 0.10, 10.0],
        "vendor": "OpenAI",
        "note": "OpenAI Standard API ($2.00 / $0.10 / $10.00)",
    },
    "gpt-6.1-terra": {
        "rates": [1.0, 0.05, 5.0],
        "vendor": "OpenAI",
        "note": "OpenAI Standard API ($1.00 / $0.05 / $5.00)",
    },
    "gpt-6-luna": {
        "rates": [0.10, 0.01, 0.50],
        "vendor": "OpenAI",
        "note": "OpenAI Standard API ($0.10 / $0.01 / $0.50)",
    },
    # Anthropic Claude 5.5 family (Standard tier; cached = cache read 0.05x input)
    "claude-opus-5-5": {
        "rates": [4.0, 0.20, 20.0],
        "vendor": "Anthropic",
        "note": "Anthropic API ($4.00 / $0.20 / $20.00)",
    },
    "claude-sonnet-5-5": {
        "rates": [2.0, 0.10, 10.0],
        "vendor": "Anthropic",
        "note": "Anthropic API ($2.00 / $0.10 / $10.00)",
    },
    # DeepSeek V4 family (Off-Peak: 17h/day Mon-Fri + all weekends; Peak 2x)
    "deepseek-flash": {
        "rates": [0.15, 0.003, 0.60],
        "vendor": "DeepSeek",
        "note": "DeepSeek Off-Peak API ($0.15 / $0.003 / $0.60; peak 2x)",
    },
    "deepseek-v4-pro": {
        "rates": [0.66, 0.022, 1.98],
        "vendor": "DeepSeek",
        "note": "DeepSeek Off-Peak API ($0.66 / $0.022 / $1.98; peak 2x)",
    },
    # Google Gemini / Antigravity CLI models (Standard API reference rates <=200K context)
    "gemini-3.8-flash": {
        "rates": [0.75, 0.075, 3.75],
        "vendor": "Google",
        "note": "Google Gemini Flash API ($0.75 / $0.075 / $3.75 intro Dec 2026)",
    },
    "gemini-3.7-flash": {
        "rates": [0.75, 0.075, 3.75],
        "vendor": "Google",
        "note": "Google Gemini Flash API ($0.75 / $0.075 / $3.75 intro Dec 2026)",
    },
    "gemini-3.6-flash": {
        "rates": [0.75, 0.075, 3.75],
        "vendor": "Google",
        "note": "Google Gemini Flash API ($0.75 / $0.075 / $3.75 intro Dec 2026)",
    },
    "gemini-3.5-flash": {
        "rates": [1.50, 0.15, 9.00],
        "vendor": "Google",
        "note": "Google Gemini 3.5 Flash API ($1.50 / $0.15 / $9.00)",
    },
    "gemini-3.1-pro": {
        "rates": [2.00, 0.20, 12.00],
        "vendor": "Google",
        "note": "Google Gemini 3.1 Pro API ($2.00 / $0.20 / $12.00)",
    },
    "gemini-4-argon": {
        "rates": [0.75, 0.075, 3.75],
        "vendor": "Google",
        "note": "Google Antigravity / Gemini Flash tier ($0.75 / $0.075 / $3.75)",
    },
    "gemini-4-hydrogen": {
        "rates": [2.00, 0.20, 12.00],
        "vendor": "Google",
        "note": "Google Antigravity / Gemini Pro tier ($2.00 / $0.20 / $12.00)",
    },
    "gemini-4-carbon": {
        "rates": [2.00, 0.20, 12.00],
        "vendor": "Google",
        "note": "Google Antigravity / Gemini Pro tier ($2.00 / $0.20 / $12.00)",
    },
    "gemini-4-neon": {
        "rates": [2.00, 0.20, 12.00],
        "vendor": "Google",
        "note": "Google Antigravity / Gemini Pro tier ($2.00 / $0.20 / $12.00)",
    },
}

_PROVIDER_PREFIXES = {
    "api": "API",
    "claude": "Claude CLI",
    "agy": "Antigravity CLI",
    "codex": "Codex CLI",
    "openrouter": "OpenRouter",
    "opencode": "OpenCode",
    "ollama": "Ollama",
}

_EFFORT_ORDER = {
    "low": 0,
    "medium": 1,
    "high": 2,
    "xhigh": 3,
    "max": 4,
    "default": 5,
}


def canonical_model(raw_model: str) -> tuple[str, str]:
    """Split transport prefix (api:/claude:/codex:/...) -> (provider_label, canonical_model_id)."""
    text = str(raw_model or "").strip()
    prefix, sep, rest = text.partition(":")
    if sep and prefix in _PROVIDER_PREFIXES and rest:
        return _PROVIDER_PREFIXES[prefix], rest
    return "Codex CLI", text


def _normalize_rate_key(model: str) -> str:
    _, base = canonical_model(model)
    key = base.lower().strip()
    if "/" in key:
        key = key.rsplit("/", 1)[-1]
    key = re.sub(r"-\d{8}$", "", key)
    key = re.sub(r"-(?:xhigh|high|medium|low|max)$", "", key)
    return key


def resolve_rate(model: str, custom_rates: dict | None = None) -> tuple[list[float] | None, str, str]:
    """Resolve [uncached_in, cached_in, output] USD/1M rate for a raw or canonical model name."""
    custom = custom_rates or {}
    _, canon = canonical_model(model)
    for key in (model, canon):
        if key in custom and isinstance(custom[key], list) and len(custom[key]) == 3:
            vals = [float(v) for v in custom[key]]
            return vals, "custom", "Custom rate override"
    norm = _normalize_rate_key(model)
    if norm in DEFAULT_API_RATES:
        entry = DEFAULT_API_RATES[norm]
        return list(entry["rates"]), "api_default", str(entry["note"])
    # Fuzzy prefix match (e.g. claude-sonnet-5-5-latest or gpt-6.2-sol-preview)
    for known, entry in sorted(DEFAULT_API_RATES.items(), key=lambda kv: -len(kv[0])):
        if norm.startswith(known):
            return list(entry["rates"]), "api_default", str(entry["note"])
    return None, "unset", "No default API pricing"


def token_cost_usd(input_tokens: int, cached_tokens: int, output_tokens: int, rate: list[float] | None) -> float | None:
    if not rate or len(rate) != 3:
        return None
    uncached = max(0, int(input_tokens) - int(cached_tokens))
    return (uncached * float(rate[0]) + int(cached_tokens) * float(rate[1]) + int(output_tokens) * float(rate[2])) / 1e6


def _agent_role(agent: str) -> str:
    if agent.startswith("solver-"):
        return "solver"
    return agent


def rotate_session_log(path: Path, max_bytes: int = 8 * 1024 * 1024) -> None:
    """Keep active solver session logs bounded (~8 MB) while keeping one rotated archive."""
    try:
        if path.is_file() and path.stat().st_size >= max_bytes:
            backup = path.with_name(path.name + ".1")
            os.replace(path, backup)
    except OSError:
        pass


def _parse_iso_ts(val) -> float | None:
    if isinstance(val, (int, float)) and math.isfinite(val):
        return float(val)
    if isinstance(val, str) and val:
        try:
            return datetime.datetime.fromisoformat(val.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None
    return None


class WorkLog:
    def __init__(self, root):
        self.root = root
        self.lock = threading.Lock()
        self.cache = {}
        self._cache_path = self.root / "rollout_cache.json"
        self._cache_dirty = False
        self._load_rollout_cache()
        self._agents_path = self.root / "session_agents.json"
        self._session_agents = {}
        self._agents_dirty = False
        self._load_session_agents()
        self.logs = {}
        self._rollout_cache = (0.0, {})
        self._summary_cache = (0.0, None)

    def _load_session_agents(self):
        if not self._agents_path.is_file():
            return
        try:
            raw = json.loads(self._agents_path.read_text())
            if isinstance(raw, dict):
                self._session_agents = {str(k): str(v) for k, v in raw.items() if k and v}
        except (OSError, ValueError):
            pass

    def _save_session_agents(self):
        if not self._agents_dirty:
            return
        try:
            with tempfile.NamedTemporaryFile(mode="w", dir=self.root, delete=False) as tf:
                json.dump(self._session_agents, tf)
                tmp_name = tf.name
            os.replace(tmp_name, self._agents_path)
            self._agents_dirty = False
        except OSError:
            pass

    def _load_rollout_cache(self):
        if not self._cache_path.is_file():
            return
        try:
            raw = json.loads(self._cache_path.read_text())
            if isinstance(raw, dict):
                for p_str, entry in raw.items():
                    if isinstance(entry, list) and len(entry) == 2:
                        stamp, res = entry
                        if isinstance(res, dict) and isinstance(res.get("runs"), list):
                            res = dict(res, runs=set(res["runs"]))
                        self.cache[Path(p_str)] = (stamp, res)
        except (OSError, ValueError):
            pass

    def _save_rollout_cache(self):
        if not self._cache_dirty:
            return
        try:
            out = {}
            for p, (stamp, res) in self.cache.items():
                if isinstance(res, dict):
                    res = dict(res, runs=sorted(res["runs"]))
                out[str(p)] = [stamp, res]
            with tempfile.NamedTemporaryFile(mode="w", dir=self.root, delete=False) as tf:
                json.dump(out, tf)
                tmp_name = tf.name
            os.replace(tmp_name, self._cache_path)
            self._cache_dirty = False
        except OSError:
            pass

    def rates(self):
        path = self.root/"work-rates.json"
        return json.loads(path.read_text()) if path.exists() else {}

    def save_rates(self, rates):
        if not isinstance(rates,dict) or any(not isinstance(values,list) or len(values)!=3 or
                any(type(v) not in (int,float) or not 0<=v<=1e9 or not math.isfinite(v) for v in values)
                for values in rates.values()):
            raise ValueError("Supply three nonnegative rates for each priced model")
        # Keep only actual custom overrides (values matching verified API defaults fall back automatically).
        cleaned = {}
        for model, values in rates.items():
            default_rate, src, _ = resolve_rate(model, {})
            floats = [float(v) for v in values]
            if src == "api_default" and default_rate is not None:
                if all(abs(a - b) <= 1e-9 for a, b in zip(floats, default_rate)):
                    continue
            cleaned[model] = floats
        with tempfile.NamedTemporaryFile(mode="w",dir=self.root,delete=False) as temp:
            json.dump(cleaned,temp,indent=2,sort_keys=True)
        os.replace(temp.name,self.root/"work-rates.json")
        self._summary_cache = (0.0, None)

    def _scan_log_ids(self, log: Path):
        try:
            st = log.stat()
        except OSError:
            return []
        prev = self.logs.get(log)
        if prev is not None and prev[0] == st.st_ino and prev[1] == st.st_size:
            return prev[2]
        if prev is not None and prev[0] == st.st_ino and st.st_size > prev[1]:
            # Incremental tail read (avoids re-reading 50+ MB logs from byte 0)
            offset = max(0, prev[1] - 64)
            ids = list(prev[2])
            seen = set(ids)
            try:
                with log.open("rb") as f:
                    f.seek(offset)
                    chunk = f.read()
                for m in _SESSION_ID_RE.findall(chunk):
                    sid = m.decode("ascii")
                    if sid not in seen:
                        seen.add(sid)
                        ids.append(sid)
            except OSError:
                pass
            self.logs[log] = (st.st_ino, st.st_size, ids)
            return ids
        ids = []
        seen = set()
        try:
            with log.open("rb") as f:
                buf = b""
                while True:
                    part = f.read(1 << 20)
                    if not part:
                        break
                    data = buf + part
                    for m in _SESSION_ID_RE.findall(data):
                        sid = m.decode("ascii")
                        if sid not in seen:
                            seen.add(sid)
                            ids.append(sid)
                    buf = data[-64:]
        except OSError:
            pass
        self.logs[log] = (st.st_ino, st.st_size, ids)
        return ids

    def sessions(self):
        # Merge persisted sid->agent history with live rotated session logs so
        # log rotation at 8 MB never drops older Codex sessions.
        merged = dict(self._session_agents)
        for pat in ("*-session.log.1", "*-session.log"):
            for log in self.root.glob(pat):
                base = log.name[:-2] if log.name.endswith(".1") else log.name
                agent = base.removesuffix("-session.log")
                if not re.fullmatch(r"solver-\d+|tooler|reviewer|orchestrator", agent):
                    continue
                for sid in self._scan_log_ids(log):
                    if merged.get(sid) != agent:
                        merged[sid] = agent
                        self._session_agents[sid] = agent
                        self._agents_dirty = True
        for sid, agent in merged.items():
            yield sid, agent

    def read(self, path):
        stamp = path.stat().st_mtime_ns
        if path in self.cache and self.cache[path][0] == stamp:
            return self.cache[path][1]
        context = usage = complete = None
        first_ts = last_ts = None
        run_ids = set()
        with path.open("rb") as stream:
            for line in stream:
                if b"run-" in line:
                    run_ids.update(re.findall(rb"run-[0-9a-f]{32}", line))
                if first_ts is None or b'"turn_context"' in line or b'"token_count"' in line or b'"task_complete"' in line:
                    try:
                        event = json.loads(line)
                    except ValueError:
                        continue
                    ts = _parse_iso_ts(event.get("timestamp"))
                    if ts is not None:
                        if first_ts is None:
                            first_ts = ts
                        last_ts = ts
                    item = event.get("payload")
                    if not isinstance(item, dict):
                        continue
                    if event.get("type") == "turn_context":
                        context = item
                    elif item.get("type") == "token_count" and item.get("info"):
                        usage = item["info"].get("total_token_usage") or usage
                    elif item.get("type") == "task_complete":
                        complete = item
        result = None
        if context and usage and (complete or usage.get("input_tokens", 0) > 0 or usage.get("output_tokens", 0) > 0):
            start_ts = (complete.get("started_at") if complete else None) or first_ts
            end_ts = (complete.get("completed_at") if complete else None) or last_ts or start_ts
            if start_ts is not None and end_ts is not None:
                result = dict(
                    model=context["model"],
                    effort=context.get("effort") or "default",
                    input=usage.get("input_tokens", 0),
                    cached=usage.get("cached_input_tokens", 0),
                    output=usage.get("output_tokens", 0),
                    start=start_ts,
                    end=end_ts,
                    runs={v.decode() for v in run_ids},
                )
        self.cache[path] = stamp, result
        self._cache_dirty = True
        return result

    def provider_sessions(self):
        import sqlite3
        from contextlib import closing
        path=self.root/"project.sqlite"
        if path.exists():
            with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True)) as db:
                if db.execute("SELECT 1 FROM sqlite_master WHERE name='provider_usage'").fetchone():
                    for record, in db.execute("SELECT record FROM provider_usage"):
                        item=json.loads(record)
                        yield item["agent"],item

    def _passed_runs(self):
        """Load verified run_id -> (timestamp, fn_name) and verified-origin totals from SQLite in ~15ms."""
        db_path = self.root / "project.sqlite"
        if db_path.is_file():
            try:
                runs = {}
                fn_origins = {}
                with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True, timeout=5)) as db:
                    for run_id, finished, fn, origin in db.execute(
                        "SELECT run, finished, name, json_extract(result, '$.origin') "
                        "FROM builds WHERE verdict IN ('replay_passed','binary_verified') ORDER BY finished ASC"
                    ):
                        runs[run_id] = (finished, fn)
                        if fn not in fn_origins:
                            fn_origins[fn] = origin or "unknown"
                c_fns = sum(1 for o in fn_origins.values() if o.startswith("c_"))
                solver_fns = sum(1 for o in fn_origins.values() if o == "solver")
                local_fns = len(fn_origins) - c_fns - solver_fns
                self._project_totals = dict(
                    verified_total=len(fn_origins),
                    solver_verified=solver_fns,
                    c_converted=c_fns,
                    local_verified=local_fns,
                )
                return runs
            except sqlite3.Error:
                pass
        self._project_totals = {}
        runs = {}
        for file in (self.root / "runs").glob("*/run-*/result.json"):
            try:
                result = json.loads(file.read_text())
                if result.get("verdict") in ("replay_passed", "binary_verified"):
                    runs[file.parent.name] = (file.stat().st_mtime, file.parent.parent.name)
            except (OSError, ValueError):
                continue
        return runs

    def _rollout_index(self, home: Path):
        now = time.monotonic()
        if now - self._rollout_cache[0] < 15.0:
            return self._rollout_cache[1]
        idx = {}
        sessions_dir = home / "sessions"
        if sessions_dir.is_dir():
            for path in sessions_dir.glob("*/*/*/rollout-*.jsonl"):
                idx[path.stem[-36:]] = path
        self._rollout_cache = (now, idx)
        return idx

    def summary(self):
        with self.lock:
            now = time.monotonic()
            if self._summary_cache[1] is not None and (now - self._summary_cache[0]) < 10.0:
                return self._summary_cache[1]
            agents = dict(self.sessions())
            home = Path(os.environ.get("CODEX_HOME", Path.home() / ".codex"))
            runs = self._passed_runs()
            groups = defaultdict(lambda: dict(sessions=0, input=0, cached=0, output=0, functions=set()))
            model_groups = defaultdict(lambda: dict(
                sessions=0, unreported=0, input=0, cached=0, output=0,
                functions=set(), providers=set(), raw_models=set(), roles=set(),
                efforts=defaultdict(lambda: dict(
                    sessions=0, unreported=0, input=0, cached=0, output=0,
                    functions=set(), roles=set(),
                )),
            ))
            all_functions = set()
            rows = []
            from itertools import chain
            rollouts = self._rollout_index(home)
            cached_by_sid = {
                p.stem[-36:]: res
                for p, (_, res) in self.cache.items()
                if isinstance(res, dict)
            }
            seen_sids = set()

            def _iter_codex():
                for sid, agent in agents.items():
                    seen_sids.add(sid)
                    if sid in rollouts:
                        item = self.read(rollouts[sid])
                    else:
                        item = cached_by_sid.get(sid)
                    if item:
                        yield agent, item
                # Include historical project rollouts retained in rollout_cache.json
                # whose session IDs aged out of the 8 MB rotated *-session.log files.
                for sid, item in cached_by_sid.items():
                    if sid in seen_sids:
                        continue
                    seen_sids.add(sid)
                    # Only solver-1..6 logs rotated past 8 MB; orchestrator/reviewer/tooler
                    # remain in agents. Guard any non-solver model without solver runs.
                    has_runs = bool(item.get("runs"))
                    _, canon_m = canonical_model(item.get("model", ""))
                    agent = "solver-archived" if (has_runs and "astra" not in canon_m.lower()) else "codex-archived"
                    yield agent, item

            for agent, item in chain(_iter_codex(), self.provider_sessions()):
                if not item:
                    continue
                raw_model = item["model"]
                effort = item["effort"] or "default"
                provider_label, canon = canonical_model(raw_model)
                role = _agent_role(agent)

                group = groups[agent, raw_model, effort]
                group["sessions"] += 1
                group["unreported"] = group.get("unreported", 0) + item.get("unreported", 0)
                for field in ("input", "cached", "output"):
                    group[field] += item[field]

                mg = model_groups[canon]
                mg["sessions"] += 1
                mg["unreported"] += item.get("unreported", 0)
                mg["providers"].add(provider_label)
                mg["raw_models"].add(raw_model)
                mg["roles"].add(role)
                eg = mg["efforts"][effort]
                eg["sessions"] += 1
                eg["unreported"] += item.get("unreported", 0)
                eg["roles"].add(role)
                for field in ("input", "cached", "output"):
                    mg[field] += item[field]
                    eg[field] += item[field]

                matches = {
                    runs[r][1]
                    for r in item["runs"]
                    if r in runs and item["start"] <= runs[r][0] < item["end"] + 1
                }
                if matches and agent.startswith("solver-"):
                    for index, fn in enumerate(sorted(matches)):
                        group["functions"].add(fn)
                        mg["functions"].add(fn)
                        eg["functions"].add(fn)
                        all_functions.add(fn)
                        row = dict(agent=agent, function=fn, model=raw_model, canonical_model=canon, effort=effort, end=item["end"])
                        for field in ("input", "cached", "output"):
                            amount, remainder = divmod(item[field], len(matches))
                            row[field] = amount + int(index < remainder)
                        rows.append(row)
            totals = [
                dict(agent=a, model=m, canonical_model=canonical_model(m)[1], effort=e, **{**v, "functions": len(v["functions"])})
                for (a, m, e), v in sorted(groups.items())
            ]
            custom_rates = self.rates()
            effective_rates = dict(custom_rates)
            rate_meta = {}
            for row in totals:
                raw_m = row["model"]
                r_vals, _, _ = resolve_rate(raw_m, custom_rates)
                if r_vals is not None:
                    effective_rates[raw_m] = r_vals

            by_model = []
            grand_sessions = grand_in = grand_cached = grand_out = 0
            grand_cost = 0.0
            grand_all_priced = True
            for canon, mg in model_groups.items():
                # Check if any raw model or canonical model has a custom override or API default
                r_vals, r_src, r_note = resolve_rate(canon, custom_rates)
                if r_src != "custom":
                    for rm in sorted(mg["raw_models"]):
                        rv, rs, rn = resolve_rate(rm, custom_rates)
                        if rs == "custom":
                            r_vals, r_src, r_note = rv, rs, rn
                            break
                if r_vals is not None:
                    effective_rates[canon] = r_vals
                rate_meta[canon] = dict(
                    rates=r_vals,
                    source=r_src,
                    note=r_note,
                    providers=sorted(mg["providers"]),
                    raw_models=sorted(mg["raw_models"]),
                )

                effort_rows = []
                for eff, eg in sorted(
                    mg["efforts"].items(),
                    key=lambda kv: (_EFFORT_ORDER.get(kv[0], 99), kv[0]),
                ):
                    e_in, e_cached, e_out = eg["input"], eg["cached"], eg["output"]
                    e_uncached = max(0, e_in - e_cached)
                    e_fns = len(eg["functions"])
                    e_cost = token_cost_usd(e_in, e_cached, e_out, r_vals)
                    effort_rows.append(dict(
                        effort=eff,
                        sessions=eg["sessions"],
                        unreported=eg["unreported"],
                        functions=e_fns,
                        roles=sorted(eg["roles"]),
                        input=e_in,
                        cached=e_cached,
                        uncached=e_uncached,
                        output=e_out,
                        total_tokens=e_in + e_out,
                        cache_pct=round(100.0 * e_cached / e_in, 1) if e_in else None,
                        cost_usd=round(e_cost, 6) if e_cost is not None else None,
                        cost_per_fn=round(e_cost / e_fns, 6) if e_cost is not None and e_fns > 0 else None,
                    ))

                m_in, m_cached, m_out = mg["input"], mg["cached"], mg["output"]
                m_uncached = max(0, m_in - m_cached)
                m_fns = len(mg["functions"])
                m_cost = token_cost_usd(m_in, m_cached, m_out, r_vals)
                if m_cost is not None:
                    grand_cost += m_cost
                else:
                    grand_all_priced = False
                grand_sessions += mg["sessions"]
                grand_in += m_in
                grand_cached += m_cached
                grand_out += m_out

                by_model.append(dict(
                    model=canon,
                    providers=sorted(mg["providers"]),
                    raw_models=sorted(mg["raw_models"]),
                    roles=sorted(mg["roles"]),
                    sessions=mg["sessions"],
                    unreported=mg["unreported"],
                    functions=m_fns,
                    input=m_in,
                    cached=m_cached,
                    uncached=m_uncached,
                    output=m_out,
                    total_tokens=m_in + m_out,
                    cache_pct=round(100.0 * m_cached / m_in, 1) if m_in else None,
                    rate=r_vals,
                    rate_source=r_src,
                    rate_note=r_note,
                    cost_usd=round(m_cost, 6) if m_cost is not None else None,
                    cost_per_fn=round(m_cost / m_fns, 6) if m_cost is not None and m_fns > 0 else None,
                    efforts=effort_rows,
                ))

            by_model.sort(key=lambda m: (
                0 if m["functions"] > 0 else 1,
                -m["functions"],
                -(m["cost_usd"] or 0.0),
                -m["sessions"],
                m["model"],
            ))

            grand_fns = len(all_functions)
            grand_uncached = max(0, grand_in - grand_cached)
            grand_total = dict(
                sessions=grand_sessions,
                functions=grand_fns,
                input=grand_in,
                cached=grand_cached,
                uncached=grand_uncached,
                output=grand_out,
                total_tokens=grand_in + grand_out,
                cache_pct=round(100.0 * grand_cached / grand_in, 1) if grand_in else None,
                cost_usd=round(grand_cost, 6) if by_model else 0.0,
                all_priced=grand_all_priced,
                cost_per_fn=round(grand_cost / grand_fns, 6) if grand_fns > 0 else None,
            )

            by_function = {}
            for row in rows:
                key = tuple(row[k] for k in ("function", "agent", "model", "effort"))
                if key not in by_function:
                    by_function[key] = row
                else:
                    prior = by_function[key]
                    for field in ("input", "cached", "output"):
                        prior[field] += row[field]
                    prior["end"] = max(prior["end"], row["end"])
            self._save_rollout_cache()
            self._save_session_agents()
            out = dict(
                rates=effective_rates,
                custom_rates=custom_rates,
                rate_meta=rate_meta,
                pricing_updated=PRICING_UPDATED,
                project_totals=getattr(self, "_project_totals", {}),
                by_model=by_model,
                grand_total=grand_total,
                totals=totals,
                completed=sorted(by_function.values(), key=lambda r: -r["end"]),
            )
            self._summary_cache = (time.monotonic(), out)
            return out
