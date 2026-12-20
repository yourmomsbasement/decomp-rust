"""Pre-compile source lint gate (no compile, no replay, zero revision drift).

`run_precheck(project, function, source)` runs every *pure-source* rejection check that
`Project._verify` already applies, but collects all violations instead of stopping at the first:

  raw_asm          accuracy_audit.check_no_raw_asm              (pre-compile today)
  pie_safety       accuracy_audit.check_source_pie_safety       (post-replay today; includes
                                                                 the function-anchor check)
  tail_passthrough accuracy_audit.check_source_tail_call_passthrough
  d_symbol_offset  accuracy_audit.check_source_d_symbol_offsets
  oracle_guards    accuracy_audit.check_source_oracle_guards
  extern_abi       extern "C" declarations vs verified callee ABIs (the last stage of
                   accuracy_audit.verify_caller_abi_consistency)

Every check except `raw_asm` is skipped when `DECOMP_NO_ABI_GATE=1`, exactly like
`verify_caller_abi_consistency`. Only checks that already reject candidates may produce a
`violation`; anything extra is reported under `advisory` and never rejects. A check that
crashes is listed in `internal_errors` and does not reject either (the post-replay gate in
`_verify` still runs as the backstop).
"""
from __future__ import annotations

import os
import re
import time

GATED_CHECKS = ("pie_safety", "tail_passthrough", "d_symbol_offset", "oracle_guards", "extern_abi")


def _va_sz(project, function: str):
    try:
        prof = project.profile(function)
        if prof and prof.get("address") is not None and prof.get("size"):
            return int(prof["address"]), int(prof["size"])
    except Exception:
        pass
    return None


def extern_abi_violations(project, fn_name: str, source: str) -> list[str]:
    """All extern-decl ABI mismatches against verified callees (mirrors the tail of
    `accuracy_audit.verify_caller_abi_consistency`, but returns every mismatch)."""
    from . import accuracy_audit, crate_export

    parsed = crate_export.parse_candidate_signatures(fn_name, source)
    extern_fns = parsed.get("extern_fns") or {}
    if not extern_fns:
        return []
    clean = crate_export._strip_comments(source)
    caller_body = re.sub(r'extern\s+"C"\s*\{[^}]*\}', "", clean, flags=re.DOTALL)
    errors: list[str] = []
    for callee, csig in extern_fns.items():
        if callee == fn_name or callee in crate_export.STANDARD_LIBC_FUNCS:
            continue
        if csig.get("transmuted"):
            continue
        if not re.search(r"\b" + re.escape(callee) + r"\s*\(", caller_body):
            continue
        tsig, decl = accuracy_audit._get_verified_callee_sig(project, callee)
        if tsig is None:
            continue
        ok, note = crate_export._check_abi_pair(csig, tsig)
        if ok:
            continue
        if note and note.startswith("Return ABI mismatch"):
            if tsig["abi_ret"] == "void":
                continue
            calls = re.findall(r"[^\n;]*" + re.escape(callee) + r"\s*\([^\n;]*;", caller_body)
            if calls and all(
                re.match(r"^\s*(?:unsafe\s*\{\s*)?(?:let\s+_\s*=\s*)?" + re.escape(callee) + r"\s*\(", c)
                for c in calls
            ):
                continue
        errors.append(f"{callee}: {note} (verified callee signature: `{decl}`)")
    return errors


def run_precheck(project, function: str, source: str, *, include_raw_asm: bool = True,
                 include_advisory: bool = True) -> dict:
    """Run all pure-source verify gates and return `{ok, violations, advisory, internal_errors, elapsed_ms}`."""
    from . import accuracy_audit

    started = time.perf_counter()
    violations: list[dict] = []
    advisory: list[dict] = []
    internal: list[dict] = []
    skipped: list[str] = []

    def run(check: str, fn):
        try:
            fn()
        except Exception as exc:  # never reject on a checker crash
            internal.append({"check": check, "message": f"{type(exc).__name__}: {exc}"[:400]})

    if include_raw_asm:
        def _raw():
            ok, err = accuracy_audit.check_no_raw_asm(source)
            if not ok:
                violations.append({"check": "raw_asm", "message": err})
        run("raw_asm", _raw)

    def _global_shadow():
        m = re.search(
            r"(?:#\[(?:no_mangle|export_name\s*=\s*\"[^\"]+\")\]\s*)?"
            r"(?:pub(?:\([^)]*\))?\s+)?static\s+(?:mut\s+)?(D_[0-9A-Fa-f]{6,16})\s*:(?:[^\n;=]|\[[^\]]*\])+=",
            source,
        )
        if m:
            violations.append({
                "check": "global_shadow",
                "message": (
                    f"Do not define retail global `{m.group(1)}` as a local Rust static (it shadows retail_links.ld "
                    f"in the hybrid ELF!). Declare it inside `extern \"C\" {{ static mut {m.group(1)}: u8; }}` instead."
                ),
            })
    run("global_shadow", _global_shadow)

    if os.environ.get("DECOMP_NO_ABI_GATE") == "1":
        skipped.extend(GATED_CHECKS)
    else:
        va_sz = _va_sz(project, function)
        data = getattr(project, "data", None)
        vaddr = va_sz[0] if va_sz else None
        size = va_sz[1] if va_sz else None

        def _pie():
            ok, err = accuracy_audit.check_source_pie_safety(
                source, fn_name=function, retail_bytes=data, vaddr=vaddr, size=size)
            if not ok:
                violations.append({"check": "pie_safety", "message": err})

        def _tail():
            ok, err = accuracy_audit.check_source_tail_call_passthrough(
                project, function, source, vaddr=vaddr, size=size)
            if not ok:
                violations.append({"check": "tail_passthrough", "message": err})

        def _doff():
            ok, err = accuracy_audit.check_source_d_symbol_offsets(
                source, retail_bytes=data, vaddr=vaddr, size=size)
            if not ok:
                violations.append({"check": "d_symbol_offset", "message": err})

        def _oracle():
            ok, err = accuracy_audit.check_source_oracle_guards(project, function, source)
            if not ok:
                violations.append({"check": "oracle_guards", "message": err})

        def _extern():
            for msg in extern_abi_violations(project, function, source):
                violations.append({"check": "extern_abi", "message": msg})

        run("pie_safety", _pie)
        run("tail_passthrough", _tail)
        run("d_symbol_offset", _doff)
        run("oracle_guards", _oracle)
        run("extern_abi", _extern)

    if include_advisory:
        def _sentinel():
            if re.search(r"(?:return\s+|^\s*)0x5a5a_?5a5a", source, re.IGNORECASE | re.MULTILINE):
                advisory.append({"check": "sentinel_return",
                                 "message": "Returns the 0x5a5a5a5a Unicorn poison sentinel literal; retail almost "
                                            "certainly computes a real return value (advisory, does not reject)."})
        run("sentinel_return", _sentinel)

    return {
        "ok": not violations,
        "function": function,
        "violations": violations,
        "advisory": advisory,
        "internal_errors": internal,
        "skipped": skipped,
        "elapsed_ms": round(1000 * (time.perf_counter() - started), 2),
    }


def format_violations(report: dict) -> str:
    parts = [f"[{v['check']}] {v['message']}" for v in report.get("violations") or []]
    return (f"Precheck rejected before compile ({len(parts)} violation{'s' if len(parts) != 1 else ''}): "
            + " || ".join(parts))


def gate(project, function: str, source: str) -> str | None:
    """`_verify` hook: return a rejection message if any existing pure-source gate fails, else None.
    `check_no_raw_asm` already ran just before this call, so it is not repeated. Never raises."""
    if os.environ.get("DECOMP_NO_PRECHECK") == "1":
        return None
    try:
        rep = run_precheck(project, function, source, include_raw_asm=False, include_advisory=False)
    except Exception:
        return None
    if rep["ok"]:
        return None
    return format_violations(rep)[:2990]
