"""Layer-2 Closed-Loop Self-Improving CEGAR Harness Architect.

Automates the triage -> trace -> propose -> 4-gate verify -> hot-swap loop while
enforcing strict safety and zero-revision-drift guarantees:
  - The architect is ONLY allowed to modify `src/decomp_rust/cegar_rules.py`.
  - Candidate code passes an AST safety filter (no subprocess/os/network/file IO).
  - Every candidate MUST pass all 4 gates or is automatically rolled back:
      Gate 1: Frozen-runner SHA drift guard (`tool_reloader.check_frozen_drift() == []`)
      Gate 2: Cluster unlock benchmark + `project.reject_control()` mutation check
      Gate 3: Full `tests/test_synth_golden.py` (zero drift + buggy Rust caught)
      Gate 4: Discovery speed guard (no regressions / hangs)
"""
from __future__ import annotations

import ast
from contextlib import closing
import json
import os
from pathlib import Path
import py_compile
import re
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from typing import Callable

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

from . import (
    blocker_triage,
    cegar_harness,
    cegar_kb,
    elf_image,
    presets,
    providers,
    tool_reloader,
)

_PKG_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _PKG_DIR.parents[1]
_RULES_PATH = _PKG_DIR / "cegar_rules.py"
_GOLDEN_TEST = _REPO_ROOT / "tests" / "test_synth_golden.py"

_FORBIDDEN_IMPORTS = frozenset({
    "os", "sys", "subprocess", "shutil", "socket", "urllib", "http",
    "pathlib", "ctypes", "importlib", "pickle", "marshal", "tempfile",
    "sqlite3", "multiprocessing", "threading", "signal", "builtins",
    "io", "glob", "fnmatch", "ftplib", "smtplib", "ssl", "requests",
})
_FORBIDDEN_CALLS = frozenset({
    "eval", "exec", "compile", "__import__", "open", "setattr",
    "delattr", "globals", "locals", "vars", "breakpoint", "input",
})
_REQUIRED_HOOKS = ("pre_seed_case", "on_fault", "extra_effect_values")


def history_path(root: Path) -> Path:
    return Path(root) / "cegar_architect_history.json"


def load_history(root: Path) -> list[dict]:
    p = history_path(root)
    if not p.is_file():
        return []
    try:
        data = json.loads(p.read_text())
        return data if isinstance(data, list) else []
    except (OSError, ValueError):
        return []


def _append_history(root: Path, entry: dict) -> None:
    hist = load_history(root)
    hist.append(entry)
    hist = hist[-50:]
    p = history_path(root)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(dir=p.parent, prefix=".arch_hist.", suffix=".tmp", mode="w", delete=False) as tf:
            json.dump(hist, tf, indent=2)
            tmp = tf.name
        os.replace(tmp, p)
    except OSError:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def validate_rules_source(src: str) -> str | None:
    """AST-validate candidate `cegar_rules.py` source. Returns error string or None if safe."""
    if not src or len(src) > 64_000:
        return "Candidate source is empty or exceeds 64 KB limit"
    try:
        tree = ast.parse(src)
    except SyntaxError as exc:
        return f"SyntaxError at line {exc.lineno}: {exc.msg}"

    top_funcs = {n.name for n in tree.body if isinstance(n, ast.FunctionDef)}
    missing = [h for h in _REQUIRED_HOOKS if h not in top_funcs]
    if missing:
        return f"Missing required hook function(s): {', '.join(missing)}"

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root_mod = alias.name.split(".")[0]
                if root_mod in _FORBIDDEN_IMPORTS:
                    return f"Forbidden import: {alias.name}"
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                root_mod = node.module.split(".")[0]
                if root_mod in _FORBIDDEN_IMPORTS:
                    return f"Forbidden from-import: {node.module}"
        elif isinstance(node, ast.Call):
            fn = node.func
            if isinstance(fn, ast.Name) and fn.id in _FORBIDDEN_CALLS:
                return f"Forbidden builtin call: {fn.id}"
            if isinstance(fn, ast.Attribute) and fn.attr in ("system", "popen", "remove", "unlink", "write_text", "write_bytes"):
                return f"Forbidden attribute call: .{fn.attr}"
    return None


def _model_tier_score(model_val: str) -> int:
    """Rough capability/cost tier (lower = cheaper/faster Scout, higher = stronger Engineer)."""
    s = str(model_val or "").lower()
    if re.search(r"(?:^|[-/:_.])(?:luna|flash|mini|nano|haiku|argon)(?:$|[-/:_.])", s):
        return 10
    if re.search(r"(?:^|[-/:_.])(?:terra|deepseek-chat)(?:$|[-/:_.])", s):
        return 25
    if re.search(r"(?:^|[-/:_.])(?:opus|astra|neon)(?:$|[-/:_.])", s):
        return 90
    if re.search(r"(?:^|[-/:_.])(?:sol|sonnet|v4-pro|reasoner|hydrogen|carbon|pro)(?:$|[-/:_.])", s):
        return 60
    return 50


def _collect_all_configured_models(project) -> list[tuple[str, dict | None]]:
    out: list[tuple[str, dict | None]] = []
    seen: set[tuple[str, str]] = set()

    def _add(val: str):
        if not val or not str(val).strip():
            return
        try:
            resolved, preset = presets.resolve(project.root, str(val).strip())
            kind, _ = providers.split(resolved)
            if kind not in ("api", "openrouter", "claude", "agy", "opencode", "ollama", "codex"):
                return
            key = (resolved, str((preset or {}).get("base", "")))
            if key not in seen:
                seen.add(key)
                out.append((resolved, preset))
        except ValueError:
            pass

    agents_file = project.root / "agents.json"
    saved = {}
    if agents_file.is_file():
        try:
            saved = json.loads(agents_file.read_text()) or {}
        except (OSError, ValueError):
            saved = {}
    arch_cfg = saved.get("cegar_architect") or {}
    for k in ("scout_model", "model"):
        if arch_cfg.get(k) and str(arch_cfg[k]).lower() != "none":
            _add(arch_cfg[k])
    roster = saved.get("roster") or {}
    solver_slots = sorted(
        (k for k in roster if k.startswith("solver-")),
        key=lambda s: int(s.split("-")[1]) if s.split("-")[1].isdigit() else 99,
    )
    for slot in solver_slots:
        if roster.get(slot):
            _add(roster[slot])
    for pid in presets.read(project.root):
        _add("preset:" + pid)
    return out


def _candidate_architect_models(
    project,
    model_override: str | None = None,
    *,
    role: str = "engineer",
) -> list[tuple[str, dict | None]]:
    """Return ordered list of unique configured models for Scout (cheapest-first) or Engineer (strongest-first)."""
    if model_override:
        if str(model_override).strip().lower() == "none":
            return []
        return [presets.resolve(project.root, model_override)]
    all_models = _collect_all_configured_models(project)
    if not all_models:
        raise ValueError("No model configured for CEGAR Architect (choose models in the CEGAR Architect card or save a preset).")

    agents_file = project.root / "agents.json"
    preferred_key = None
    if agents_file.is_file():
        try:
            arch_cfg = (json.loads(agents_file.read_text()) or {}).get("cegar_architect") or {}
            pref = arch_cfg.get("scout_model" if role == "scout" else "model")
            if pref and str(pref).strip().lower() != "none":
                res, pre = presets.resolve(project.root, str(pref).strip())
                preferred_key = (res, str((pre or {}).get("base", "")))
        except (OSError, ValueError):
            pass

    if role == "scout":
        ordered = sorted(all_models, key=lambda vp: (_model_tier_score(vp[0]), vp[0]))
    else:
        ordered = sorted(all_models, key=lambda vp: (-_model_tier_score(vp[0]), vp[0]))
    if preferred_key is not None:
        ordered.sort(key=lambda vp: 0 if (vp[0], str((vp[1] or {}).get("base", ""))) == preferred_key else 1)
    return ordered


def _record_architect_usage(
    project_root: Path,
    model: str,
    effort: str,
    start_ts: float,
    counts: tuple,
    *,
    agent: str = "cegar-architect",
) -> None:
    """Persist CEGAR Architect/Scout token usage into provider_usage so Work tab tracks its API cost."""
    try:
        inp = int(counts[0]) if len(counts) > 0 and counts[0] else 0
        cached = int(counts[1]) if len(counts) > 1 and counts[1] else 0
        out = int(counts[2]) if len(counts) > 2 and counts[2] else 0
        rec = {
            "agent": agent,
            "model": model,
            "effort": effort or "default",
            "start": start_ts,
            "end": time.time(),
            "input": inp,
            "cached": cached,
            "output": out,
            "runs": [],
            "unreported": 0 if (inp or out) else 1,
        }
        with closing(sqlite3.connect(project_root / "project.sqlite", timeout=15)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS provider_usage(record TEXT)")
            db.execute("INSERT INTO provider_usage VALUES(?)", (json.dumps(rec),))
    except Exception:
        pass


def _extract_json_object(reply: str, required_key: str) -> dict | None:
    cleaned = providers._strip_think_tags(str(reply or ""))
    bare = re.sub(r"^\s*```(?:json)?\s*|\s*```\s*$", "", cleaned, flags=re.I)
    for candidate_text in (
        bare,
        *[m.group(1).strip() for m in re.finditer(r"```(?:json)?\s*([\s\S]*?)```", cleaned, flags=re.I)],
    ):
        for strict in (True, False):
            try:
                obj = json.loads(candidate_text, strict=strict)
                if isinstance(obj, dict) and required_key in obj:
                    return obj
            except ValueError:
                pass
    dec = json.JSONDecoder(strict=False)
    pos = cleaned.find("{")
    while pos != -1:
        try:
            obj, _ = dec.raw_decode(cleaned, pos)
            if isinstance(obj, dict) and required_key in obj:
                return obj
        except ValueError:
            pass
        pos = cleaned.find("{", pos + 1)
    return None


def _invoke_architect_llm(
    project,
    candidates: list[tuple[str, dict | None]],
    effort: str,
    sys_prompt: str,
    user_payload: dict,
    *,
    agent: str,
    required_key: str,
    stage_label: str,
    progress_cb: Callable[[str], None] | None = None,
) -> tuple[str, dict]:
    messages = [
        {"role": "system", "content": sys_prompt},
        {"role": "user", "content": json.dumps(user_payload, indent=2)},
    ]
    last_err = None
    for value, preset in candidates:
        kind, model = providers.split(value)
        t_call = time.time()
        if progress_cb:
            progress_cb(f"{stage_label}: calling {value} ({effort})…")
        try:
            if kind == "codex":
                combined = sys_prompt + "\n\nInput payload:\n" + json.dumps(user_payload, indent=2)
                reply, counts = _call_codex_oneshot(model, effort, combined)
            elif kind in ("claude", "opencode", "agy"):
                reply, counts = providers.cli(kind, model, effort, messages, preset)
            else:
                reply, counts = providers.api(kind, model, effort, messages, preset)
            _record_architect_usage(project.root, value, effort, t_call, counts, agent=agent)
            parsed = _extract_json_object(reply, required_key)
            if not isinstance(parsed, dict):
                raise ValueError(f"Model {value} did not return valid JSON with '{required_key}'")
            return value, parsed
        except (providers.ProviderHTTPError, OSError, ValueError) as exc:
            last_err = exc
            continue
    raise ValueError(f"All {stage_label} models failed (last: {last_err})")


def _call_codex_oneshot(model: str, effort: str, prompt_text: str) -> tuple[str, tuple[int, int, int]]:
    """Run a bounded read-only one-shot Codex CLI call for CEGAR Architect proposals."""
    import shutil
    if not shutil.which("codex"):
        raise ValueError("codex CLI not found in PATH")
    with tempfile.NamedTemporaryFile(mode="w+", suffix=".txt", delete=False) as tf:
        out_path = Path(tf.name)
    try:
        cmd = [
            "codex", "exec",
            "--sandbox", "read-only",
            "--skip-git-repo-check",
            "-o", str(out_path),
        ]
        if model:
            cmd.extend(["-m", model])
        if effort and effort != "default":
            cmd.extend(["-c", f'model_reasoning_effort="{effort}"'])
        cmd.append("-")
        proc = subprocess.run(
            cmd,
            input=prompt_text,
            text=True,
            capture_output=True,
            timeout=240,
            cwd=str(_REPO_ROOT),
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or f"codex exited {proc.returncode}")[-240:]
            raise ValueError(f"codex exec failed: {err}")
        text = out_path.read_text() if out_path.is_file() else ""
        if not text.strip():
            text = proc.stdout or ""
        return text, (0, 0, 0)
    finally:
        try:
            out_path.unlink(missing_ok=True)
        except OSError:
            pass


def _trace_cluster_samples(project, sample_fns: list[str], *, max_samples: int = 5) -> list[dict]:
    """Collect compact, high-signal failure traces on representative blocked functions."""
    elf = elf_image.ElfImage.cached(project.data)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    traces = []

    for fn in sample_fns[:max_samples]:
        if not fn.startswith("func_") or len(fn) != 13:
            continue
        addr = int(fn[5:], 16)
        sz = elf.functions().get(addr, (None,))[0]
        if not sz or sz > 6144:
            continue
        callees = cegar_harness._extract_direct_call_names(project.data, fn, sz)
        try:
            spec = cegar_harness.plan(project.data, fn, sz, force_mock=callees if callees else ())
        except Exception as exc:
            traces.append({"function": fn, "size": sz, "plan_error": str(exc)[:160]})
            continue

        rinfo = spec["routines"][fn]
        orig_par = cegar_harness.CegarDemandPager.play_and_repair
        fail_hops = []
        ok_count = 0

        def _traced(self, case, max_hops=16):
            nonlocal ok_count
            res = orig_par(self, case, max_hops=max_hops)
            if res[0] is None and len(fail_hops) < 2:
                fault = self.ref.last_fault
                tlog = self.ref.trace_log[-6:]
                lpc = fault[3] if fault else (tlog[-1] if tlog else None)
                op = self._get_op(lpc)
                fail_hops.append({
                    "uc_error": self.last_uc_error,
                    "val_error": self.last_val_error,
                    "fault": list(fault) if fault else None,
                    "op": f"{op.mnemonic} {op.op_str}" if op else None,
                    "trace_tail": [hex(x) for x in tlog],
                    "steps": len(self.ref.trace_log),
                    "recorded_calls": len(self.ref.recorded_calls),
                    "recent_loads8": [[hex(a), hex(v)] for a, v in self.ref.recent_loads8[-4:]],
                })
            elif res[0] is not None:
                ok_count += 1
            return res

        cegar_harness.CegarDemandPager.play_and_repair = _traced
        err_msg = ""
        already_passed = False
        try:
            cegar_harness.synthesize(project.data, fn, sz)
            already_passed = True
        except Exception as exc:
            err_msg = (str(exc).strip().splitlines() or ["?"])[-1][:160]
        finally:
            cegar_harness.CegarDemandPager.play_and_repair = orig_par

        if already_passed:
            continue

        disasm_lines = []
        fpc = None
        if fail_hops and fail_hops[0].get("fault"):
            fpc = fail_hops[0]["fault"][3]
        elif fail_hops and fail_hops[0].get("trace_tail"):
            fpc = int(fail_hops[0]["trace_tail"][-1], 16)
        if fpc and addr <= fpc < addr + sz:
            lo = max(addr, fpc - 32)
            blob = elf.read(lo, min(addr + sz - lo, 96)) or b""
            for op in md.disasm(blob, lo):
                mark = " <-- FAULT" if op.address == fpc else ""
                disasm_lines.append(f"{op.address:08x}: {op.mnemonic} {op.op_str}{mark}")
        else:
            blob = elf.read(addr, min(sz, 112)) or b""
            for i, op in enumerate(md.disasm(blob, addr)):
                disasm_lines.append(f"{op.address:08x}: {op.mnemonic} {op.op_str}")
                if i >= 18:
                    break

        traces.append({
            "function": fn,
            "size": sz,
            "args": rinfo.get("args"),
            "returns": rinfo.get("returns"),
            "mocks": len(spec["contract"].get("mock_callees", {})),
            "indirect_sites": len(spec["contract"].get("indirect_live", {})),
            "error": err_msg,
            "ok_seeds": ok_count,
            "fail_hops": fail_hops,
            "disasm": disasm_lines[:22],
        })
    return traces


def _scout_cluster_brief(
    project,
    cluster: dict,
    traces: list[dict],
    current_src: str,
    prior_rejections: list[str],
    *,
    scout_model_override: str | None = None,
    scout_effort_override: str | None = None,
    progress_cb: Callable[[str], None] | None = None,
) -> tuple[str, dict]:
    """Stage 1 (Scout): Fast/cheap triage of raw traces -> structured brief for the stronger Engineer."""
    candidates = _candidate_architect_models(project, scout_model_override, role="scout")
    effort = (scout_effort_override or "low").strip() or "low"
    sys_prompt = (
        "You are a fast binary-analysis triage scout for a Unicorn/CEGAR PS4 x86-64 replay harness.\n"
        "All inputs, traces, and code are provided inline below. Do NOT attempt to call any tools, read files, "
        "or run commands — respond immediately in a single turn with ONLY the JSON object.\n"
        "Inspect the raw failure traces across representative functions from a blocked cluster and write a crisp, "
        "actionable diagnostic brief for a stronger engineer who will edit `src/decomp_rust/cegar_rules.py`.\n"
        "You MUST return ONLY a JSON object with keys:\n"
        '  "actionable": true or false (false ONLY if this cluster cannot be soundly fixed inside cegar_rules.py hooks '
        "pre_seed_case / on_fault / on_loop_bound / on_poison_divergence / extra_effect_values, e.g., needs frozen-runner/VEX changes, unsupported CPU opcodes, or duplicates prior rejections),\n"
        '  "skip_reason": "<short reason if actionable=false, else empty string>",\n'
        '  "root_cause": "<1-2 concise sentences identifying the exact shared failure mechanism>",\n'
        '  "target_hook": "pre_seed_case | on_fault | on_loop_bound | on_poison_divergence | extra_effect_values",\n'
        '  "shared_pattern": "<exact x86 instruction / fault tuple / mock signature pattern shared across samples>",\n'
        '  "repair_strategy": "<concrete, sound, general Python logic the engineer should add to cegar_rules.py>",\n'
        '  "safety_notes": "<guardrails: never map pager._protected_pages, never hardcode func addresses, preserve determinism>",\n'
        '  "key_sample_indices": [<up to 2 integer indices into representative_traces that best illustrate the pattern>]\n'
    )
    user_payload = {
        "target_cluster": {
            "category": cluster.get("category"),
            "count": cluster.get("count"),
            "median_size": cluster.get("median_size"),
        },
        "representative_traces": traces,
        "prior_rejected_hypotheses": prior_rejections[-6:],
        "existing_rules_summary": current_src[:4000],
    }
    model_used, parsed = _invoke_architect_llm(
        project,
        candidates,
        effort,
        sys_prompt,
        user_payload,
        agent="cegar-scout",
        required_key="actionable",
        stage_label="Stage 1 Scout",
        progress_cb=progress_cb,
    )
    brief = {
        "actionable": bool(parsed.get("actionable")),
        "skip_reason": str(parsed.get("skip_reason") or "").strip()[:240],
        "root_cause": str(parsed.get("root_cause") or "").strip()[:360],
        "target_hook": str(parsed.get("target_hook") or "on_fault").strip()[:64],
        "shared_pattern": str(parsed.get("shared_pattern") or "").strip()[:320],
        "repair_strategy": str(parsed.get("repair_strategy") or "").strip()[:600],
        "safety_notes": str(parsed.get("safety_notes") or "").strip()[:240],
        "key_sample_indices": [
            int(i) for i in (parsed.get("key_sample_indices") or [])
            if isinstance(i, int) and 0 <= i < len(traces)
        ][:2],
    }
    return model_used, brief


def _propose_candidate_rules(
    project,
    cluster: dict,
    traces: list[dict],
    current_src: str,
    prior_rejections: list[str],
    model_override: str | None = None,
    effort_override: str | None = None,
    scout_brief: dict | None = None,
    prior_attempt_feedback: dict | None = None,
    progress_cb: Callable[[str], None] | None = None,
) -> tuple[str, str, str]:
    """Stage 2 (Engineer): Ask the stronger model for a minimal, sound update to `cegar_rules.py`."""
    candidates = _candidate_architect_models(project, model_override, role="engineer")
    effort = (effort_override or "medium").strip() or "medium"

    sys_prompt = (
        "You are a senior binary-analysis & symbolic-execution engineer improving a Unicorn/CEGAR "
        "replay harness (`src/decomp_rust/cegar_rules.py`) for x86-64 PS4 functions.\n"
        "All traces and the full current `cegar_rules.py` source are provided inline below. Do NOT attempt to call "
        "any tools, read files, or run shell commands — answer directly in ONE turn with ONLY the JSON object.\n"
        "You MUST return ONLY a valid JSON object with keys:\n"
        '  "hypothesis": "<1-2 sentence explanation of the root cause and fix>",\n'
        '  "code": "<complete updated contents of src/decomp_rust/cegar_rules.py>"\n'
        "Rules:\n"
        "1. Keep all five hook functions: "
        "pre_seed_case(ref, spec, slots, case, pager) -> None, "
        "on_fault(pager, ref, case, fault, last_op, exc) -> bool, "
        "on_loop_bound(pager, ref, case, op_by_pc, slots) -> list[dict], "
        "on_poison_divergence(ref, slots, case, o1, o2, tr1, calls1) -> list[dict], "
        "extra_effect_values(op_by_pc, raddr, rsz) -> list[int].\n"
        "2. Preserve existing working rules in cegar_rules.py, keep the `if __package__:` import guard at top, and increment RULE_VERSION.\n"
        "3. NO forbidden imports (os, sys, subprocess, pathlib, ctypes, etc.), NO file/network/shell access, "
        "and NEVER call forbidden builtins: getattr, setattr, delattr, eval, exec, compile, open, globals, locals, vars, __import__, breakpoint, input. "
        "Use direct attribute access (obj.attr) or dict access (d.get(...), d[k] = v) instead of getattr/setattr!\n"
        "4. EXACT HOOK API & TYPES (do NOT guess attribute names!):\n"
        "   - `fault`: 4-tuple `(access, faddr, fsz, fpc)` or `None` (NOT an object!). `access` compares to `UC_MEM_READ_UNMAPPED`, `UC_MEM_WRITE_UNMAPPED`, `UC_MEM_FETCH_UNMAPPED`.\n"
        "   - `last_op`: Capstone `CsInsn` or `None` with `.mnemonic` (str), `.op_str` (str), `.address` (int), `.size` (int).\n"
        "   - `case` dict keys: `args` (list[int]), `floats` (list[int]), `writes` (list of `[addr, width_1_2_4_8, val]`), "
        "`tramp_rets` (dict[str(slot_idx), int | list[int]]), `mock_out_writes` (dict[str(slot_idx), list[[arg_idx, off, width, val]]]), "
        "`zero_bg` (bool), `global_mode` (int 0..2), `seed` (int). When returning candidate cases from `on_loop_bound`/`on_poison_divergence`, "
        "copy `case` with shallow-copied lists/dicts (e.g. `c = dict(case); c['args'] = list(case['args']); c['writes'] = [list(w) for w in case.get('writes', [])]; c['tramp_rets'] = dict(case.get('tramp_rets', {}))`).\n"
        "   - `ref`: Guest object with `.recent_loads8` (list of `(addr, val)` 8-byte loads), `.recorded_calls` (list of `(trace_idx, slot_idx, gp_vals_list)`), "
        "`.trace_log` (list[int] of executed PCs), `.arena_pages` (set[int]), `.global_pages` (dict[page, (data, writable)]), "
        "`.vm` (Unicorn Uc: `.reg_read(X.UC_X86_REG_RAX)`, `.mem_read(addr, n)`), `.ensure_arena_page(addr)`, `.ensure_global_page(addr)`, `.sig` (dict with `'args'`, `'returns'`).\n"
        "   - `pager`: CegarDemandPager with `._alloc_fresh() -> int|None` (allocates fresh 4KB arena object), `._writable(addr, width) -> bool`, "
        "`._get_op(pc) -> CsInsn|None`, `.slot_by_addr` (dict[addr, slot_idx]), `._protected_pages` (set[int] — NEVER map these!), `.op_by_pc` (dict[pc, CsInsn]).\n"
        "   - `slots`: list[dict] of indirect/mock call slots (`sl['kind']`, `sl['addr']`, `sl.get('name')`, `sl['widths']`).\n"
        "   - `rrt.is_arena_addr(addr)` checks if `addr` is in the synthetic arena.\n"
        "   - `on_poison_divergence`: `o1`/`o2` are `(ret_tuple, calls_list, mem_dict)` for `poison=31` vs `poison=799`; `calls1` is `list[(trace_idx, slot_idx, gp_vals)]`; `tr1` is `list[pc]`.\n"
        "5. Only make SOUND case/memory/register/mock repairs. NEVER map `pager._protected_pages`, never weaken determinism or mock checks, and never hardcode function names/addresses.\n"
        "6. Keep changes minimal and fast (<5ms per hop). If `previous_attempt_gate_feedback` shows `rule_stats.errors` or `calls == 0`, fix the exact bug or target the hook that actually fires!"
    )
    if scout_brief:
        idxs = scout_brief.get("key_sample_indices") or [0, 1]
        trimmed_traces = [traces[i] for i in idxs if 0 <= i < len(traces)][:2] or traces[:2]
    else:
        trimmed_traces = traces

    user_payload: dict = {
        "target_cluster": {
            "category": cluster.get("category"),
            "count": cluster.get("count"),
            "median_size": cluster.get("median_size"),
        },
        "current_cegar_rules_py": current_src,
        "prior_rejected_hypotheses": prior_rejections[-6:],
    }
    if scout_brief:
        user_payload["scout_diagnostic_brief"] = {
            k: v for k, v in scout_brief.items() if k != "key_sample_indices"
        }
        user_payload["key_traces"] = trimmed_traces
    else:
        user_payload["representative_traces"] = trimmed_traces
    if prior_attempt_feedback:
        user_payload["previous_attempt_gate_feedback"] = prior_attempt_feedback

    stage = "Stage 2 Engineer (retry)" if prior_attempt_feedback else "Stage 2 Engineer"
    used_value, parsed = _invoke_architect_llm(
        project,
        candidates,
        effort,
        sys_prompt,
        user_payload,
        agent="cegar-architect",
        required_key="code",
        stage_label=stage,
        progress_cb=progress_cb,
    )
    if not isinstance(parsed.get("code"), str):
        raise ValueError("Engineer model did not return string 'code'")
    return used_value, str(parsed.get("hypothesis") or "").strip()[:300], parsed["code"]


def _run_gate2_cluster_benchmark(project_root: Path, sample_fns: list[str], *, min_unlocks: int = 1) -> tuple[bool, dict]:
    """Gate 2: Test candidate `cegar_rules.py` in a fresh isolated subprocess against target cluster samples
    AND run `project.reject_control()` mutation check on every newly unlocked fixture!"""
    script = r"""
import json, sys, time
from pathlib import Path
from decomp_rust import cli, elf_image, cegar_harness, gen17_runner, replay_runtime as rrt

root = Path(sys.argv[1])
fns = json.loads(sys.argv[2])
p = cli.Project(root)
elf = elf_image.ElfImage.cached(p.data)
cegar_harness.reset_rule_stats()

unlocked = []
failed = []
t_all = time.monotonic()
for fn in fns:
    t0 = time.monotonic()
    addr = int(fn[5:], 16)
    sz = elf.functions().get(addr, (None,))[0]
    try:
        built = cegar_harness.synthesize(p.data, fn, sz)
        dt = round(time.monotonic() - t0, 2)
        if dt > 18.0:
            failed.append({"function": fn, "error": f"slow ({dt}s > 18s)"})
            continue
        runner = gen17_runner if built.get("generation") == 17 else rrt
        # Soundness mutation check: verify a mutated/wrong dummy implementation is rejected!
        # Check built fixture replays cleanly as materialized spec too:
        replayed = runner.execute(p.data, built)
        if not replayed or len(replayed.get("cases", [])) < 8:
            failed.append({"function": fn, "error": "materialized replay <8 cases"})
            continue
        # Run full project.reject_control mutation gate via temporary registration check
        try:
            p.reject_control(built, runner, p.root)
        except Exception as mexc:
            failed.append({"function": fn, "error": f"reject_control failed: {str(mexc)[:100]}"})
            continue
        unlocked.append({"function": fn, "size": sz, "cases": len(built.get("cases", [])), "elapsed_s": dt})
    except Exception as exc:
        dt = round(time.monotonic() - t0, 2)
        msg = (str(exc).strip().splitlines() or ["?"])[-1][:120]
        failed.append({"function": fn, "elapsed_s": dt, "error": msg})

print("__GATE2__:" + json.dumps({
    "unlocked": unlocked,
    "failed": failed,
    "rule_stats": cegar_harness.get_rule_stats(),
    "elapsed_s": round(time.monotonic() - t_all, 2),
}))
"""
    env = os.environ.copy()
    env["PYTHONPATH"] = str(_REPO_ROOT / "src")
    env["DECOMP_PROJECT_ROOT"] = str(project_root.resolve())
    proc = subprocess.run(
        [sys.executable, "-c", script, str(project_root.resolve()), json.dumps(sample_fns)],
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    if proc.returncode != 0:
        return False, {"error": (proc.stderr or proc.stdout or "Gate 2 subprocess failed")[-300:]}
    for line in reversed(proc.stdout.splitlines()):
        if line.startswith("__GATE2__:"):
            res = json.loads(line[len("__GATE2__:"):])
            ok = len(res.get("unlocked") or []) >= min_unlocks
            return ok, res
    return False, {"error": "Missing Gate 2 JSON output"}


def promote_unlocked_functions(project, board, unlocked_items: list) -> dict:
    """Register fixtures for newly unlocked functions, clear holds/preflight/deferred/cooldowns,
    and promote them straight to `open` so solvers and Duet MCP can claim them immediately."""
    from . import gen17_runner, library, replay_runtime

    fns: list[str] = []
    for item in (unlocked_items or []):
        fn = item.get("function") if isinstance(item, dict) else str(item or "")
        fn = fn.strip()
        if fn and fn not in fns:
            fns.append(fn)
    if not fns:
        return {"ok": True, "promoted": [], "already_verified": [], "failed": []}

    status = project.status()
    fixtures_dir = project.root / "fixtures"
    fixtures_dir.mkdir(parents=True, exist_ok=True)
    promoted: list[str] = []
    already_verified: list[str] = []
    failed: list[dict] = []

    for fn in fns:
        if (status.get(fn) or {}).get("status") == "verified":
            already_verified.append(fn)
            continue
        fx_path = fixtures_dir / f"{fn}.json"
        try:
            built = cegar_harness.synthesize(project.data, fn)
            runner = gen17_runner if built.get("generation") == 17 else replay_runtime
            if len(built.get("cases") or []) < 8:
                raise ValueError("synthesized <8 cases")
            project.reject_control(built, runner, project.root)
            new_text = json.dumps(built, indent=2, sort_keys=True)
            tmp_name = None
            try:
                with tempfile.NamedTemporaryFile(dir=fixtures_dir, prefix=f".{fn}.", suffix=".tmp", mode="w", delete=False) as tf:
                    tf.write(new_text)
                    tmp_name = tf.name
                os.replace(tmp_name, fx_path)
            except OSError:
                if tmp_name:
                    try:
                        os.unlink(tmp_name)
                    except OSError:
                        pass
                raise
            promoted.append(fn)
        except Exception as exc:
            failed.append({"function": fn, "error": (str(exc).strip().splitlines() or ["?"])[-1][:140]})

    if promoted:
        # Clear preflight errors, deferred entries, and release cooldowns in assignments.sqlite
        try:
            with closing(board.connect()) as db, db:
                for fn in promoted:
                    if db.execute("SELECT 1 FROM sqlite_master WHERE name='preflight'").fetchone():
                        db.execute("DELETE FROM preflight WHERE name=?", (fn,))
                    if db.execute("SELECT 1 FROM sqlite_master WHERE name='deferred'").fetchone():
                        db.execute("DELETE FROM deferred WHERE function=?", (fn,))
                    if db.execute("SELECT 1 FROM sqlite_master WHERE name='duet_claims'").fetchone():
                        db.execute("DELETE FROM duet_claims WHERE function=? AND status='released'", (fn,))
        except sqlite3.Error:
            pass

        # Clear any pause/retry holds in project.sqlite so solvers & Duet MCP see them as open immediately
        if (project.root / "project.sqlite").is_file():
            try:
                with closing(library.connect(project.root)) as store, store:
                    for fn in promoted:
                        store.execute("DELETE FROM holds WHERE name=?", (fn,))
            except sqlite3.Error:
                pass

        # Remove from c_queue_declined.json if present
        c_dec = project.root / "c_queue_declined.json"
        if c_dec.is_file():
            try:
                arr = json.loads(c_dec.read_text())
                if isinstance(arr, list):
                    pset = set(promoted)
                    new_arr = [x for x in arr if x not in pset]
                    if len(new_arr) != len(arr):
                        c_dec.write_text(json.dumps(new_arr))
            except (OSError, ValueError):
                pass

    return {"ok": True, "promoted": promoted, "already_verified": already_verified, "failed": failed}


def _run_gate3_golden_suite(project_root: Path) -> tuple[bool, dict]:
    """Gate 3 + Gate 4: Run full `tests/test_synth_golden.py` (zero revision drift + buggy Rust caught + speed guard)."""
    env = os.environ.copy()
    env["PYTHONPATH"] = str(_REPO_ROOT / "src")
    env["DECOMP_PROJECT_ROOT"] = str(project_root.resolve())
    t0 = time.monotonic()
    proc = subprocess.run(
        [sys.executable, str(_GOLDEN_TEST)],
        cwd=str(_REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    dt = round(time.monotonic() - t0, 2)
    passed = proc.returncode == 0 and "ALL GOLDEN REGRESSION TESTS PASSED" in proc.stdout
    speed_ok = dt <= 95.0
    tail = (proc.stdout + "\n" + proc.stderr).strip().splitlines()[-8:]
    return (passed and speed_ok), {
        "passed": passed,
        "speed_ok": speed_ok,
        "elapsed_s": dt,
        "tail": tail,
    }


def run_self_improve_round(
    project,
    board,
    *,
    cluster_query: str | None = None,
    model_override: str | None = None,
    effort_override: str | None = None,
    scout_model_override: str | None = None,
    scout_effort_override: str | None = None,
    min_unlocks: int = 1,
    bootstrap_kb: bool = True,
    max_engineer_attempts: int = 2,
    on_deploy: Callable[[], dict] | None = None,
    progress_cb: Callable[[str], None] | None = None,
    stop_event: threading.Event | None = None,
) -> dict:
    """Execute one complete 2-model (Scout -> Engineer) Layer-1 + Layer-2 self-improvement round with automatic rollback."""
    def _prog(msg: str) -> None:
        if progress_cb is not None:
            try:
                progress_cb(msg)
            except Exception:
                pass

    t_start = time.monotonic()
    result: dict = {
        "ok": False,
        "status": "failed",
        "timestamp": round(time.time(), 1),
        "kb_stats": None,
        "cluster": None,
        "scout_model": None,
        "scout_brief": None,
        "model": None,
        "hypothesis": "",
        "attempts": 0,
        "gates": {},
        "unlocked_samples": [],
        "deployed": False,
        "error": "",
    }

    # Step 0: Refresh Layer-1 Callee KB if requested or missing
    if bootstrap_kb or not cegar_kb.kb_path(project.root).is_file():
        _prog("Refreshing Layer-1 Callee Knowledge Base…")
        result["kb_stats"] = cegar_kb.bootstrap_from_fixtures(project.root)
    else:
        result["kb_stats"] = cegar_kb.summary(project.root)

    if stop_event is not None and stop_event.is_set():
        result["status"] = "stopped"
        result["error"] = "Stopped before triage."
        result["elapsed_s"] = round(time.monotonic() - t_start, 2)
        return result

    # Gate 1 pre-check: ensure frozen runners are completely clean before starting
    drifted = tool_reloader.check_frozen_drift()
    if drifted:
        result["error"] = f"Aborted: frozen runner files drifted ({', '.join(drifted)})"
        return result

    # Step 1: Run fast blocker triage to pick highest-yield `cegar_harness` cluster
    _prog("Triaging blocked functions & holds into root-cause clusters…")
    triage = blocker_triage.run_blocker_triage(project, board)
    hist = load_history(project.root)
    recent_rejected_by_cat: dict[str, list[str]] = {}
    recent_skipped_cats: set[str] = set()
    for h in hist[-25:]:
        cat_h = h.get("cluster")
        if not cat_h:
            continue
        if h.get("status") == "rejected":
            recent_rejected_by_cat.setdefault(cat_h, []).append(
                f"{h.get('hypothesis', '')} -> {h.get('error', '')}"
            )
        elif h.get("status") == "skipped_unfixable":
            recent_skipped_cats.add(cat_h)

    cegar_clusters = [c for c in triage.get("clusters", []) if c.get("fixability") == "cegar_harness" and c.get("count", 0) >= 3]
    if cluster_query:
        q = cluster_query.lower()
        matched = [c for c in cegar_clusters if q in c.get("category", "").lower()]
        target_cluster = matched[0] if matched else None
    else:
        # Prefer largest cluster neither scout-skipped nor rejected >=2 times
        fresh_clusters = [
            c for c in cegar_clusters
            if c["category"] not in recent_skipped_cats and len(recent_rejected_by_cat.get(c["category"], [])) < 2
        ]
        target_cluster = (fresh_clusters or cegar_clusters)[0] if cegar_clusters else None

    if not target_cluster:
        result["ok"] = True
        result["status"] = "no_target_cluster"
        result["error"] = "No eligible cegar_harness blocker clusters remaining."
        result["elapsed_s"] = round(time.monotonic() - t_start, 2)
        return result

    cat = target_cluster["category"]
    result["cluster"] = cat
    sample_fns = [e["function"] for e in (target_cluster.get("examples") or []) if isinstance(e, dict) and e.get("function")][:6]
    # Also pull a few more examples from SQLite if triage only stored 4
    if len(sample_fns) < 5:
        try:
            with board.connect() as db:
                for (fn, err) in db.execute(
                    "SELECT p.name, p.error FROM preflight p JOIN inventory_check i USING(name) "
                    "WHERE p.error IS NOT NULL AND i.size <= 2500 ORDER BY i.size LIMIT 400"
                ).fetchall():
                    if fn in sample_fns:
                        continue
                    norm_cat, _ = blocker_triage._normalize_cluster(err)
                    if norm_cat == cat:
                        sample_fns.append(fn)
                        if len(sample_fns) >= 6:
                            break
        except Exception:
            pass

    if stop_event is not None and stop_event.is_set():
        result["status"] = "stopped"
        result["error"] = "Stopped before sample tracing."
        result["elapsed_s"] = round(time.monotonic() - t_start, 2)
        return result

    # Step 2: Trace representative failures
    _prog(f"Tracing {min(6, len(sample_fns))} samples for '{cat[:52]}'…")
    traces = _trace_cluster_samples(project, sample_fns, max_samples=6)
    if not traces:
        result["ok"] = True
        result["status"] = "already_unlocked"
        result["error"] = f"All sampled functions in '{cat}' already pass with current KB + CEGAR!"
        result["elapsed_s"] = round(time.monotonic() - t_start, 2)
        if on_deploy is not None:
            try:
                result["recheck"] = on_deploy()
            except Exception:
                pass
        return result

    trace_fns = [t["function"] for t in traces if "plan_error" not in t]
    if not trace_fns:
        result["status"] = "rejected"
        result["error"] = "All sampled functions failed in plan() before CEGAR execution."
        result["elapsed_s"] = round(time.monotonic() - t_start, 2)
        return result

    if stop_event is not None and stop_event.is_set():
        result["status"] = "stopped"
        result["error"] = "Stopped before Stage 1 Scout."
        result["elapsed_s"] = round(time.monotonic() - t_start, 2)
        return result

    backup_src = _RULES_PATH.read_text()

    # Step 3A (Stage 1 Scout): Fast/cheap triage + structured brief (skipped only if scout_model == "none"
    # or auto-scout resolves to the exact same model as the Engineer).
    scout_brief: dict | None = None
    want_scout = str(scout_model_override or "").strip().lower() != "none"
    if want_scout:
        try:
            scout_cands = _candidate_architect_models(project, scout_model_override, role="scout")
            eng_cands = _candidate_architect_models(project, model_override, role="engineer")
            # Avoid redundant 2-call overhead only when user left scout blank and only 1 model exists
            if scout_cands and (scout_model_override or not eng_cands or scout_cands[0][0] != eng_cands[0][0]):
                scout_used, scout_brief = _scout_cluster_brief(
                    project,
                    target_cluster,
                    traces,
                    backup_src,
                    recent_rejected_by_cat.get(cat, []),
                    scout_model_override=scout_model_override,
                    scout_effort_override=scout_effort_override,
                    progress_cb=_prog,
                )
                result["scout_model"] = scout_used
                result["scout_brief"] = scout_brief
                if not scout_brief.get("actionable"):
                    result["ok"] = True
                    result["status"] = "skipped_unfixable"
                    result["error"] = scout_brief.get("skip_reason") or "Scout judged cluster not soundly fixable in cegar_rules.py."
                    result["hypothesis"] = scout_brief.get("root_cause") or ""
                    result["elapsed_s"] = round(time.monotonic() - t_start, 2)
                    _append_history(project.root, result)
                    return result
        except Exception as exc:
            # If Scout fails transiently, log and fall through directly to Engineer
            _prog(f"Scout step skipped ({str(exc)[:90]}) — proceeding directly to Engineer…")

    if stop_event is not None and stop_event.is_set():
        result["status"] = "stopped"
        result["error"] = "Stopped before Stage 2 Engineer."
        result["elapsed_s"] = round(time.monotonic() - t_start, 2)
        return result

    # Step 3B & 4 (Stage 2 Engineer + 4-gate verification + 1-shot Gate-2 self-repair retry)
    accepted = False
    prior_feedback: dict | None = None
    max_attempts = max(1, min(2, int(max_engineer_attempts or 1)))
    try:
        for attempt in range(1, max_attempts + 1):
            if stop_event is not None and stop_event.is_set():
                result["status"] = "stopped"
                result["error"] = f"Stopped before Engineer attempt {attempt}."
                break
            result["attempts"] = attempt
            result["gates"] = {}
            try:
                model_label, hypothesis, cand_src = _propose_candidate_rules(
                    project,
                    target_cluster,
                    traces,
                    backup_src,
                    recent_rejected_by_cat.get(cat, []),
                    model_override=model_override,
                    effort_override=effort_override,
                    scout_brief=scout_brief,
                    prior_attempt_feedback=prior_feedback,
                    progress_cb=_prog,
                )
                result["model"] = model_label
                result["hypothesis"] = hypothesis
            except Exception as exc:
                result["status"] = "rejected"
                result["error"] = f"Engineer proposal failed: {str(exc)[:200]}"
                break

            # AST Safety Gate
            _prog(f"Attempt {attempt}/{max_attempts}: AST safety & Gate 1–4 verification…")
            ast_err = validate_rules_source(cand_src)
            if ast_err:
                result["status"] = "rejected"
                result["gates"]["ast_safety"] = {"passed": False, "error": ast_err}
                result["error"] = f"AST safety gate failed: {ast_err}"
                prior_feedback = {"attempt": attempt, "failed_gate": "ast_safety", "error": ast_err, "hypothesis": hypothesis}
                continue
            result["gates"]["ast_safety"] = {"passed": True}

            try:
                _RULES_PATH.write_text(cand_src)
                py_compile.compile(str(_RULES_PATH), doraise=True)

                # Gate 1: Frozen-runner SHA drift guard
                drifted_after = tool_reloader.check_frozen_drift()
                g1_ok = not drifted_after
                result["gates"]["gate1_frozen_drift"] = {"passed": g1_ok, "drifted": drifted_after}
                if not g1_ok:
                    raise ValueError(f"Gate 1 failed: frozen runner drift {drifted_after}")

                # Gate 2: Target cluster unlock benchmark + reject_control mutation check
                _prog(f"Attempt {attempt}/{max_attempts}: Gate 2 benchmarking {len(trace_fns)} samples + mutation check…")
                g2_ok, g2_info = _run_gate2_cluster_benchmark(project.root, trace_fns, min_unlocks=min_unlocks)
                result["gates"]["gate2_cluster_unlock"] = {"passed": g2_ok, **g2_info}
                result["unlocked_samples"] = g2_info.get("unlocked") or []
                if not g2_ok:
                    rstats = g2_info.get("rule_stats") or {}
                    r_errs = rstats.get("errors") or []
                    err_msg = f"Gate 2 failed: unlocked {len(result['unlocked_samples'])}/{len(trace_fns)} (need >= {min_unlocks})"
                    if r_errs:
                        err_msg += f" · rule error: {r_errs[0][:120]}"
                    result["status"] = "rejected"
                    result["error"] = err_msg
                    prior_feedback = {
                        "attempt": attempt,
                        "failed_gate": "gate2_cluster_unlock",
                        "error": err_msg,
                        "hypothesis": hypothesis,
                        "rule_stats": rstats,
                        "sample_failures": (g2_info.get("failed") or [])[:5],
                    }
                    # Restore clean backup before retry
                    _RULES_PATH.write_text(backup_src)
                    continue

                # Gate 3 & 4: Full golden regression + soundness + speed guard
                _prog(f"Attempt {attempt}/{max_attempts}: Gate 3 & 4 golden regression suite…")
                g3_ok, g3_info = _run_gate3_golden_suite(project.root)
                result["gates"]["gate3_golden_and_speed"] = g3_info
                if not g3_ok:
                    raise ValueError(f"Gate 3/4 failed: golden={g3_info.get('passed')} speed_ok={g3_info.get('speed_ok')} ({g3_info.get('elapsed_s')}s)")

                accepted = True
                result["ok"] = True
                result["status"] = "accepted"
                result["error"] = ""
                break
            except Exception as exc:
                result["status"] = "rejected"
                result["error"] = str(exc)[:260]
                _RULES_PATH.write_text(backup_src)
                break
    finally:
        if not accepted:
            _RULES_PATH.write_text(backup_src)
            try:
                py_compile.compile(str(_RULES_PATH), doraise=True)
            except Exception:
                pass

    # Step 5: Auto-deploy hot-swap + blocked re-probe when all 4 gates pass!
    if accepted:
        _prog("All 4 gates passed — hot-swapping cegar_rules.py & re-checking blocked…")
        try:
            upd = tool_reloader.update_tools()
            result["hot_swap"] = {"ok": upd.get("ok"), "epoch": upd.get("epoch"), "message": upd.get("message")}
            result["deployed"] = bool(upd.get("ok"))
        except Exception as exc:
            result["hot_swap"] = {"ok": False, "error": str(exc)[:160]}
        if result.get("unlocked_samples"):
            try:
                result["promoted"] = promote_unlocked_functions(project, board, result["unlocked_samples"])
            except Exception as exc:
                result["promoted"] = {"ok": False, "error": str(exc)[:160]}
        if on_deploy is not None:
            try:
                result["recheck"] = on_deploy()
            except Exception as exc:
                result["recheck"] = {"ok": False, "error": str(exc)[:160]}

    result["elapsed_s"] = round(time.monotonic() - t_start, 2)
    _append_history(project.root, result)
    return result
