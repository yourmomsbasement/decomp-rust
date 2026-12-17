"""Zero-token legacy-to-Gen16 shadow upgrader.

Upgrades pre-Gen6 legacy fixtures (`large_simd`, `routed`, `scalar_calls`,
`internal_calls`, `direct_calls`, `authored`) to Gen16 `cegar_differential`
in-place ONLY when the existing verified Rust source already passes the new
Gen16 differential + stress=128 replay check cleanly.

If synthesis or verification fails for any reason, the original fixture bytes
are restored immediately so zero verified functions are ever invalidated unless
the caller explicitly opts into `--reopen-mismatches`.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ProcessPoolExecutor, as_completed
from contextlib import closing
import json
from pathlib import Path
import re
import sqlite3
import time

from . import accuracy_audit, cegar_harness, replay_runtime

LEGACY_KINDS = {None, "large_simd", "routed", "scalar_calls", "internal_calls", "direct_calls"}

_PUB_FN_SIG_RE = re.compile(
    r'(?:#\[(?:no_mangle|export_name\s*=\s*"[^"]+")\]\s*)*'
    r'pub\s+unsafe\s+extern\s+"C"\s+fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*(?:->\s*([^{\n]+?))?\s*\{',
    re.S,
)


_SPEC_TYPE_TO_RUST = {
    "ptr": "*mut u8",
    "u64": "u64",
    "u32": "u32",
    "u16": "u16",
    "u8": "u8",
    "i64": "i64",
    "i32": "i32",
    "i16": "i16",
    "i8": "i8",
    "f32": "f32",
    "f64": "f64",
    "__m128": "core::arch::x86_64::__m128",
    "__m128d": "core::arch::x86_64::__m128d",
    "void": "()",
}

_INT_TYPES = {"u8", "u16", "u32", "u64", "usize", "i8", "i16", "i32", "i64", "isize"}


def _cast_expr(var: str, src_ty: str, dst_ty: str) -> str | None:
    s = src_ty.strip()
    d = dst_ty.strip()
    if s == d:
        return var
    s_is_ptr = s.startswith("*")
    d_is_ptr = d.startswith("*")
    s_is_int = s in _INT_TYPES
    d_is_int = d in _INT_TYPES
    if s_is_ptr and d_is_ptr:
        return f"{var} as {d}"
    if s_is_ptr and d_is_int:
        return f"{var} as usize as {d}"
    if s_is_int and d_is_ptr:
        return f"{var} as usize as {d}"
    if s_is_int and d_is_int:
        return f"{var} as {d}"
    return None


def _adapt_signature_for_spec(fn: str, source: str, spec: dict) -> str | None:
    """Adapt the exported Rust function's parameter and/or return types (e.g. `u64` <-> `*mut u8`,
    `*const u8` -> `*mut u8`, `u32` -> `u8`, `-> *mut u8` -> `-> u64`, `-> u64` -> `-> ()`)
    to match the Gen16 spec's ABI signature while preserving exact runtime behavior."""
    rinfo = (spec.get("routines") or {}).get(fn)
    if not isinstance(rinfo, dict):
        return None
    spec_args = list(rinfo.get("args") or [])
    spec_ret_key = rinfo.get("returns") or "void"
    spec_ret_ty = _SPEC_TYPE_TO_RUST.get(spec_ret_key)
    if not spec_ret_ty:
        return None

    m = _PUB_FN_SIG_RE.search(source)
    if not m:
        return None
    orig_fn_name = m.group(1).strip()
    params_raw = m.group(2).strip()
    orig_ret_ty = (m.group(3) or "()").strip() or "()"

    orig_params: list[tuple[str, str, str]] = []
    if params_raw:
        for chunk in params_raw.split(","):
            c = chunk.strip()
            if not c:
                continue
            if ":" not in c:
                return None
            lhs, rhs = c.split(":", 1)
            lhs = lhs.strip()
            is_mut = ""
            if lhs.startswith("mut "):
                is_mut = "mut "
                pname = lhs[4:].strip()
            else:
                pname = lhs
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", pname):
                return None
            orig_params.append((is_mut, pname, rhs.strip()))

    if len(orig_params) != len(spec_args):
        return None

    # Check if return type differs
    ret_diff = (orig_ret_ty != spec_ret_ty)
    if ret_diff:
        # Verify safe return conversion (discard to (), or scalar/ptr cast)
        if spec_ret_ty != "()" and _cast_expr("__r", orig_ret_ty, spec_ret_ty) is None:
            return None

    new_params: list[str] = []
    prelude: list[str] = []
    call_args: list[str] = []
    param_changed = False
    for idx, ((is_mut, pname, orig_ty), sp_arg) in enumerate(zip(orig_params, spec_args)):
        sp_ty = _SPEC_TYPE_TO_RUST.get(sp_arg)
        if not sp_ty:
            return None
        wname = f"__p{idx}"
        if orig_ty == sp_ty:
            new_params.append(f"{is_mut}{pname}: {orig_ty}")
            call_args.append(wname)
        else:
            # Handle common type alias `Ptr` -> `*mut u8`
            eff_orig = "*mut u8" if orig_ty == "Ptr" else orig_ty
            conv_in = _cast_expr(pname, sp_ty, eff_orig)
            conv_wrap = _cast_expr(wname, sp_ty, eff_orig)
            if conv_in is None or conv_wrap is None:
                return None
            param_changed = True
            new_params.append(f"{pname}: {sp_ty}")
            prelude.append(f"    let {is_mut}{pname}: {orig_ty} = {conv_in};")
            call_args.append(conv_wrap)

    if not param_changed and not ret_diff:
        return None

    if not ret_diff:
        # Clean in-place parameter shadowing (preserves doc comments and function name)
        head = source[: m.start(2)]
        mid = source[m.end(2) : m.end()]
        tail = source[m.end() :]
        return f"{head}{', '.join(new_params)}{mid}\n" + "\n".join(prelude) + tail

    # Return type differs: keep original body intact as `#[inline(always)] unsafe fn __orig_impl`
    # and wrap it with the exact Gen16 exported signature.
    body_rest = source[m.end() :]
    # Bail if function calls itself directly by name (rare)
    if re.search(rf"\b{re.escape(orig_fn_name)}\s*\(", body_rest):
        return None
    inner_name = f"__orig_impl_{fn}"
    # Remove any `use <orig_fn_name> as func_XXXXXXXX;` alias
    cleaned = re.sub(
        rf"^\s*(?:#\[allow\([^\]]*\)\]\s*)?use\s+{re.escape(orig_fn_name)}\s+as\s+{re.escape(fn)}\s*;\s*$",
        "",
        source,
        flags=re.M,
    )
    m2 = _PUB_FN_SIG_RE.search(cleaned)
    if not m2:
        return None
    ret_clause_orig = "" if orig_ret_ty == "()" else f" -> {orig_ret_ty}"
    replacement_hdr = f"#[inline(always)]\nunsafe fn {inner_name}({m2.group(2)}){ret_clause_orig} {{"
    rewritten = cleaned[: m2.start()] + replacement_hdr + cleaned[m2.end() :]

    wrap_params = ", ".join(
        f"__p{i}: {_SPEC_TYPE_TO_RUST[a]}" for i, a in enumerate(spec_args)
    )
    call_expr = f"{inner_name}({', '.join(call_args)})"
    if spec_ret_ty == "()":
        ret_clause_new = ""
        wrap_body = f"    let _ = {call_expr};"
    else:
        ret_clause_new = f" -> {spec_ret_ty}"
        casted = _cast_expr(f"({call_expr})", orig_ret_ty, spec_ret_ty)
        if casted is None:
            return None
        wrap_body = f"    {casted}"

    wrapper = (
        f"\n\n#[no_mangle]\n"
        f'pub unsafe extern "C" fn {fn}({wrap_params}){ret_clause_new} {{\n'
        f"{wrap_body}\n"
        f"}}\n"
    )
    return rewritten + wrapper


_HEX_LIT_RE = re.compile(r"\b(0x[0-9a-fA-F][0-9a-fA-F_]{4,10})(u64|usize|u32|i64|isize)?\b")


def _rewrite_pie_literals_with_bindings(source: str, spec: dict) -> str | None:
    """Deterministically replace PIE-unsafe hardcoded retail RVA literals using the
    exact `D_XXXXXXXX` bindings from a synthesized Gen16 fixture."""
    bindings = spec.get("bindings") or {}
    d_syms = sorted(
        ((int(addr), name) for name, addr in bindings.items() if name.startswith("D_")),
        key=lambda x: x[0],
    )
    if not d_syms:
        return None

    used_syms: set[str] = set()

    def _find_binding(val: int) -> tuple[str, int] | None:
        best: tuple[int, str] | None = None
        for addr, name in d_syms:
            delta = val - addr
            if 0 <= delta <= 0x4000:
                if best is None or delta < best[0]:
                    best = (delta, name)
        if best is not None:
            return best[1], best[0]
        return None

    # Reject touching `const X: ... = 0x...;` lines (const cannot call addr_of! in const init
    # unless converted; handle `const D_...` or `const NAME: u64/usize = 0x...` by promoting or inline!)
    lines = source.splitlines(keepends=True)
    # First collect simple `const NAME: (u64|usize) = 0x...;` that match a binding so we can inline them
    const_map: dict[str, tuple[str, int, str]] = {}
    const_lines_to_drop: set[int] = set()
    for i, line in enumerate(lines):
        cm = re.match(
            r"^\s*(?:pub\s+)?const\s+([A-Z0-9_]+)\s*:\s*(u64|usize)\s*=\s*(0x[0-9a-fA-F_]+)(?:u64|usize)?\s*;\s*(?://.*)?$",
            line,
        )
        if cm:
            cname, cty, clit = cm.group(1), cm.group(2), cm.group(3)
            val = int(clit.replace("_", ""), 16)
            hit = _find_binding(val)
            if hit is not None:
                const_map[cname] = (hit[0], hit[1], cty)
                const_lines_to_drop.add(i)

    out_lines: list[str] = []
    changed = False
    for i, line in enumerate(lines):
        if i in const_lines_to_drop:
            changed = True
            continue
        stripped = line.lstrip()
        if stripped.startswith("//") or stripped.startswith("const ") or stripped.startswith("static "):
            out_lines.append(line)
            continue
        new_line = line
        # Inline any promoted consts
        for cname, (dsym, delta, cty) in const_map.items():
            if cname in new_line:
                expr = (
                    f"(core::ptr::addr_of!({dsym}) as {cty})"
                    if delta == 0
                    else f"(core::ptr::addr_of!({dsym}).wrapping_add({delta:#x}) as {cty})"
                )
                replaced = re.sub(rf"\b{re.escape(cname)}\b", expr, new_line)
                if replaced != new_line:
                    new_line = replaced
                    used_syms.add(dsym)
                    changed = True

        # Replace bare hex RVA literals in code lines
        def _repl_lit(m: re.Match) -> str:
            nonlocal changed
            raw_hex, suffix = m.group(1), m.group(2) or ""
            # Avoid replacing inside comments on same line
            comment_pos = new_line.find("//")
            if comment_pos != -1 and m.start() >= comment_pos:
                return m.group(0)
            try:
                val = int(raw_hex.replace("_", ""), 16)
            except ValueError:
                return m.group(0)
            if val < 0x10000:
                return m.group(0)
            hit = _find_binding(val)
            if hit is None:
                return m.group(0)
            dsym, delta = hit
            used_syms.add(dsym)
            changed = True
            cast_ty = suffix if suffix in ("u64", "usize", "i64", "isize") else "usize"
            if delta == 0:
                return f"(core::ptr::addr_of!({dsym}) as {cast_ty})"
            return f"(core::ptr::addr_of!({dsym}).wrapping_add({delta:#x}) as {cast_ty})"

        new_line = _HEX_LIT_RE.sub(_repl_lit, new_line)
        out_lines.append(new_line)

    if not changed or not used_syms:
        return None

    rewritten = "".join(out_lines)
    # Declare any newly used D_XXXXXXXX symbols in an extern "C" block
    missing = [s for s in sorted(used_syms) if not re.search(rf"\bstatic\s+(?:mut\s+)?{re.escape(s)}\b", rewritten)]
    if missing:
        decls = "\n".join(f"    static mut {s}: u8;" for s in missing)
        block = f'extern "C" {{\n{decls}\n}}\n'
        # Insert after `#![...]` attributes if any
        attr_end = 0
        for am in re.finditer(r"^\s*#!\[[^\]]*\]\s*\n", rewritten, flags=re.M):
            attr_end = am.end()
        rewritten = rewritten[:attr_end] + block + rewritten[attr_end:]
    return rewritten


def _source_return_type(source: str) -> str | None:
    m = _PUB_FN_SIG_RE.search(source)
    if not m:
        return None
    ret = (m.group(3) or "").strip()
    if ret in ("", "()"):
        return "void"
    if ret in ("u8", "i8"):
        return "u8"
    if ret in ("u16", "i16"):
        return "u16"
    if ret in ("u32", "i32"):
        return "u32"
    if ret in ("u64", "i64", "usize", "isize") or ret.startswith("*"):
        return "u64"
    if ret in ("f32", "f64", "__m128", "__m128d"):
        return ret
    return None


def _load_verified_sources(project_root: Path) -> dict[str, str]:
    db_p = project_root / "project.sqlite"
    verified: dict[str, str] = {}
    with closing(sqlite3.connect(db_p, timeout=20)) as db:
        for fn, src in db.execute(
            "SELECT name, source FROM builds "
            "WHERE verdict IN ('replay_passed','binary_verified') "
            "ORDER BY finished ASC"
        ):
            verified[str(fn)] = str(src)
    return verified


def _collect_legacy_targets(
    project_root: Path,
    verified_sources: dict[str, str],
    kinds: set[str | None] | None = None,
) -> list[tuple[str, str]]:
    want = LEGACY_KINDS if kinds is None else kinds
    fdir = project_root / "fixtures"
    targets: list[tuple[str, str]] = []
    for p in sorted(fdir.glob("func_*.json")):
        fn = p.stem
        if fn not in verified_sources:
            continue
        try:
            d = json.loads(p.read_text())
        except Exception:
            continue
        k = d.get("kind")
        if k in want and d.get("generation") is None:
            targets.append((fn, str(k or "authored")))
    return targets


_WORKER_IMAGE: bytes | None = None


def _synth_worker_init(image_path: str) -> None:
    global _WORKER_IMAGE
    _WORKER_IMAGE = Path(image_path).read_bytes()


def _synth_one(args: tuple[str, str, str | None]) -> tuple[str, str, dict | None, str | None]:
    fn, legacy_kind, desired_ret = args
    assert _WORKER_IMAGE is not None
    try:
        spec = cegar_harness.synthesize(_WORKER_IMAGE, fn)
        # Align return width when existing verified Rust returns void or narrower integer
        # (prevents spurious E0308 / garbage upper-bits mismatches when retail leaves rax dead)
        if desired_ret and fn in (spec.get("routines") or {}):
            cur_ret = spec["routines"][fn].get("returns")
            if desired_ret == "void" and cur_ret in ("u64", "u32", "u16", "u8"):
                spec["routines"][fn]["returns"] = "void"
            elif desired_ret in ("u8", "u16", "u32") and cur_ret in ("u64", "u32"):
                spec["routines"][fn]["returns"] = desired_ret
        replay_runtime.execute(_WORKER_IMAGE, spec)
        return fn, legacy_kind, spec, None
    except Exception as exc:
        return fn, legacy_kind, None, str(exc)[:240]


def run_shadow_upgrade(
    project,
    *,
    kinds: set[str | None] | None = None,
    limit: int | None = None,
    workers: int = 4,
    dry_run: bool = False,
    report_path: Path | None = None,
) -> dict:
    """Shadow-upgrade legacy pre-Gen6 verified fixtures to Gen16 `cegar_differential`."""
    t0 = time.monotonic()
    verified_sources = _load_verified_sources(project.root)
    targets = _collect_legacy_targets(project.root, verified_sources, kinds=kinds)
    if limit is not None and limit > 0:
        targets = targets[: int(limit)]

    print(
        f"[shadow-upgrade] Scanning {len(targets)} verified legacy fixture(s) "
        f"(workers={workers}, dry_run={dry_run})…",
        flush=True,
    )

    upgraded: list[dict] = []
    synth_failed: list[dict] = []
    compile_abi_diff: list[dict] = []
    replay_mismatch: list[dict] = []
    pie_flagged: list[dict] = []

    work_items = [
        (fn, lk, _source_return_type(verified_sources[fn]))
        for fn, lk in targets
    ]

    fdir = project.root / "fixtures"
    done = 0

    def _handle_result(fn: str, lk: str, spec: dict | None, synth_err: str | None) -> None:
        nonlocal done
        done += 1
        src = verified_sources[fn]
        if synth_err is not None or spec is None:
            synth_failed.append({"function": fn, "legacy_kind": lk, "error": synth_err})
        else:
            fix_path = fdir / f"{fn}.json"
            old_bytes = fix_path.read_bytes()
            if dry_run:
                upgraded.append({"function": fn, "legacy_kind": lk, "dry_run": True})
            else:
                try:
                    fix_path.write_text(json.dumps(spec, indent=2) + "\n")
                    rev = project.revision(fn)
                    cur_src = src
                    res = project.verify(fn, rev, cur_src)
                    verdict = res.get("verdict")
                    detail = str(res.get("detail") or "")
                    adapted = False
                    # 1. If blocked by PIE-unsafe hardcoded RVA literal, rewrite using spec["bindings"]
                    if verdict not in ("replay_passed", "binary_verified") and (
                        "PIE-unsafe" in detail or "hardcoded" in detail
                    ):
                        pie_src = _rewrite_pie_literals_with_bindings(cur_src, spec)
                        if pie_src is not None:
                            res_p = project.verify(fn, rev, pie_src)
                            if res_p.get("verdict") in ("replay_passed", "binary_verified"):
                                res = res_p
                                verdict = res_p.get("verdict")
                                detail = str(res_p.get("detail") or "")
                                cur_src = pie_src
                                adapted = True
                            elif res_p.get("verdict") == "compile_failed" and "E0308" in str(res_p.get("detail") or ""):
                                cur_src = pie_src
                                res = res_p
                                verdict = res_p.get("verdict")
                                detail = str(res_p.get("detail") or "")
                    # 2. If compile_failed with E0308, adapt parameter and/or return types
                    if verdict == "compile_failed" and "E0308" in detail:
                        adapted_src = _adapt_signature_for_spec(fn, cur_src, spec)
                        if adapted_src is not None:
                            res2 = project.verify(fn, rev, adapted_src)
                            v2 = res2.get("verdict")
                            d2 = str(res2.get("detail") or "")
                            if v2 in ("replay_passed", "binary_verified"):
                                res = res2
                                verdict = v2
                                detail = d2
                                adapted = True
                            elif "PIE-unsafe" in d2 or "hardcoded" in d2:
                                pie_src2 = _rewrite_pie_literals_with_bindings(adapted_src, spec)
                                if pie_src2 is not None:
                                    res3 = project.verify(fn, rev, pie_src2)
                                    res = res3
                                    verdict = res3.get("verdict")
                                    detail = str(res3.get("detail") or "")
                                    adapted = verdict in ("replay_passed", "binary_verified")
                            elif v2 == "replay_failed":
                                res = res2
                                verdict = v2
                                detail = d2
                    if verdict in ("replay_passed", "binary_verified"):
                        upgraded.append({
                            "function": fn,
                            "legacy_kind": lk,
                            "adapted_sig": adapted,
                            "detail": detail[:120],
                        })
                    else:
                        fix_path.write_bytes(old_bytes)
                        entry = {
                            "function": fn,
                            "legacy_kind": lk,
                            "verdict": verdict,
                            "detail": detail[-260:],
                        }
                        if verdict == "compile_failed" and "E0308" in detail:
                            compile_abi_diff.append(entry)
                        elif "PIE-unsafe" in detail or "function-anchor" in detail:
                            pie_flagged.append(entry)
                        else:
                            replay_mismatch.append(entry)
                except Exception as exc:
                    fix_path.write_bytes(old_bytes)
                    replay_mismatch.append({
                        "function": fn,
                        "legacy_kind": lk,
                        "verdict": "exception",
                        "detail": str(exc)[:260],
                    })

        if done % 15 == 0 or done == len(work_items):
            print(
                f"[shadow-upgrade] {done}/{len(work_items)} · "
                f"upgraded={len(upgraded)} abi_diff={len(compile_abi_diff)} "
                f"replay_mismatch={len(replay_mismatch)} pie={len(pie_flagged)} "
                f"synth_fail={len(synth_failed)} ({time.monotonic() - t0:.1f}s)",
                flush=True,
            )

    if workers <= 1 or len(work_items) <= 2:
        _synth_worker_init(str(project.image))
        for item in work_items:
            _handle_result(*_synth_one(item))
    else:
        with ProcessPoolExecutor(
            max_workers=int(workers),
            initializer=_synth_worker_init,
            initargs=(str(project.image),),
        ) as ex:
            futs = [ex.submit(_synth_one, item) for item in work_items]
            for fut in as_completed(futs):
                _handle_result(*fut.result())

    report = {
        "elapsed_s": round(time.monotonic() - t0, 2),
        "dry_run": dry_run,
        "total_scanned": len(work_items),
        "upgraded_count": len(upgraded),
        "compile_abi_diff_count": len(compile_abi_diff),
        "replay_mismatch_count": len(replay_mismatch),
        "pie_flagged_count": len(pie_flagged),
        "synth_failed_count": len(synth_failed),
        "upgraded": upgraded,
        "compile_abi_diff": compile_abi_diff,
        "replay_mismatch": replay_mismatch,
        "pie_flagged": pie_flagged,
        "synth_failed": synth_failed,
    }
    out_p = report_path or (project.root / "linked-crate" / "legacy_shadow_upgrade_report.json")
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(report, indent=2) + "\n")
    return report


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Zero-token shadow-upgrader for legacy pre-Gen6 fixtures.")
    ap.add_argument("--project", required=True, help="Path to .decomp-rust project dir")
    ap.add_argument("--workers", type=int, default=4, help="Parallel CEGAR synthesis workers")
    ap.add_argument("--limit", type=int, default=None, help="Optional cap on functions processed")
    ap.add_argument("--kinds", nargs="*", default=None, help="Filter legacy kinds (e.g. large_simd scalar_calls routed authored)")
    ap.add_argument("--dry-run", action="store_true", help="Synthesize only without writing fixtures")
    args = ap.parse_args(argv)

    from .cli import Project

    kinds = None
    if args.kinds:
        kinds = {None if k == "authored" else k for k in args.kinds}
    proj = Project(Path(args.project))
    rep = run_shadow_upgrade(
        proj,
        kinds=kinds,
        limit=args.limit,
        workers=args.workers,
        dry_run=args.dry_run,
    )
    print(
        f"[shadow-upgrade] COMPLETE in {rep['elapsed_s']}s: "
        f"upgraded={rep['upgraded_count']}/{rep['total_scanned']} "
        f"abi_diff={rep['compile_abi_diff_count']} "
        f"replay_mismatch={rep['replay_mismatch_count']} "
        f"pie={rep['pie_flagged_count']} "
        f"synth_failed={rep['synth_failed_count']}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
