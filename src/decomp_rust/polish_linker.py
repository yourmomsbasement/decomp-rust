"""Phase 3 Polish, ABI Auto-Repair, Whole-Crate Compilation, & PS4 Orbis Hybrid ELF Linker.

Automatically starts once 100% of indexed functions are Rust-verified (or can be run on demand
at any verification percentage via `decomp-rust polish-link` or `POST /polish-link`).

Pipeline stages:
  1. Export whole-crate Rust workspace (`crate_export.export_crate`) with retail globals linker
     script (`retail_links.ld`), hybrid runtime dispatch table (`retail_runtime.rs`), and
     cross-function ABI consistency report (`abi_report.json`).
  2. ABI Polish & Auto-Repair: classifies caller/callee ABI mismatches, optionally auto-repairs
     extern "C" declaration drift with official `project._verify()` gating (zero regressions),
     and records remaining items for solver follow-up.
  3. Whole-Crate Compilation & Orbis Payload Link: compiles all verified Rust functions with
     `rustc` (`orbis_hybrid` feature, PIC, small code model, panic=abort) and links a PIE-safe
     Orbis payload ELF (`rust_payload.elf`) anchored above retail BSS (e.g. `0x8000000`) via
     `rust-lld` + `retail_links.ld`.
  4. PS4 Orbis Hybrid ELF Patcher: non-destructively clones retail `eboot.elf`, preserves all
     original Orbis program headers (`PT_SCE_DYNLIBDATA`, `PT_SCE_RELRO`, `PT_SCE_PROCPARAM`,
     `PT_DYNAMIC`, `PT_TLS`, `PT_GNU_EH_FRAME`), appends the Rust `PT_LOAD` segments into the
     free program-header padding, patches active verified entries (>=5B) with register-preserving
     5-byte PC-relative `E9 rel32` jumps, and emits a <=15-boot `bisect_ps4.py` helper.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import struct
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Callable

from . import crate_export, elf_image, verifier

PS4_PAGE_SIZE = 0x4000
PT_LOAD = 1
PF_X = 1
PF_W = 2
PF_R = 4

_DEFAULT_RUSTC = (
    "/home/Trist/Documents/Codex/2026-12-07/https-github-com-larpcity-larp-https/"
    "work/rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin/rustc"
)


def find_toolchain() -> dict[str, str | None]:
    """Locate rustc, cargo, rust-lld / ld, nm, and readelf."""
    rustc = os.environ.get("RUSTC") or shutil.which("rustc")
    if not rustc and Path(_DEFAULT_RUSTC).is_file():
        rustc = _DEFAULT_RUSTC
    cargo = shutil.which("cargo")
    rust_lld = None
    if rustc:
        rbin = Path(rustc).resolve().parent
        if not cargo and (rbin / "cargo").is_file():
            cargo = str(rbin / "cargo")
        cand_lld = rbin.parent / "lib" / "rustlib" / "x86_64-unknown-linux-gnu" / "bin" / "rust-lld"
        if cand_lld.is_file():
            rust_lld = str(cand_lld)
    lld = rust_lld or shutil.which("ld.lld") or shutil.which("lld") or shutil.which("ld")
    return dict(
        rustc=rustc,
        cargo=cargo,
        lld=lld,
        is_rust_lld=bool(rust_lld and lld == rust_lld),
        nm=shutil.which("nm"),
        readelf=shutil.which("readelf"),
    )


def _align_up(val: int, align: int) -> int:
    return (val + align - 1) & ~(align - 1)


def _pid_alive(pid: int) -> bool:
    if not isinstance(pid, int) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _write_state(project_root: Path, state: dict) -> None:
    path = project_root / "polish_link_state.json"
    out = dict(state)
    if out.get("status") == "running" and "pid" not in out:
        out["pid"] = os.getpid()
    try:
        with tempfile.NamedTemporaryFile(dir=project_root, mode="w", delete=False) as tf:
            json.dump(out, tf, indent=2)
            tf_name = tf.name
        os.replace(tf_name, path)
    except OSError:
        pass


def load_state(project_root: Path) -> dict | None:
    path = project_root / "polish_link_state.json"
    if not path.is_file():
        return None
    try:
        st = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    if isinstance(st, dict) and st.get("status") == "running":
        pid = st.get("pid")
        age = time.time() - float(st.get("updated_at") or st.get("started_at") or 0.0)
        stale = (pid is None and age > 15.0) or (pid is not None and not _pid_alive(int(pid)))
        if stale:
            st["status"] = "interrupted"
            st["message"] = "Previous Phase 3 run was interrupted — ready to run again."
            st["updated_at"] = time.time()
            st.pop("pid", None)
            _write_state(project_root, st)
    return st


def _patch_extern_decl_in_source(source: str, callee: str, callee_params: list[str], callee_ret: str) -> str | None:
    """Safely rewrite a caller's `extern "C"` declaration for `callee` to match the verified callee ABI."""
    # Match both `fn callee(...)` and `#[link_name = "callee"] fn readable(...)` inside extern "C" blocks
    pat = re.compile(
        r'(\bextern\s+"C"\s*\{[^}]*?(?:#\[\s*link_name\s*=\s*"' + re.escape(callee) + r'"\s*\]\s*fn\s+[A-Za-z_][A-Za-z0-9_]*|\bfn\s+' + re.escape(callee) + r')\s*)\(([^)]*)\)(\s*(?:->\s*[^;]+)?)\s*;',
        re.DOTALL,
    )
    m = pat.search(source)
    if not m:
        return None
    new_params = ", ".join(f"_p{i}: {ty}" for i, ty in enumerate(callee_params))
    ret_part = "" if callee_ret in ("()", "", "void") else f" -> {callee_ret}"
    repl = f"{m.group(1)}({new_params}){ret_part};"
    if repl == m.group(0):
        return None
    return source[: m.start()] + repl + source[m.end() :]


def polish_abi(
    project,
    dest_dir: Path,
    *,
    auto_fix: bool = False,
    max_fixes: int = 64,
    queue_critical_solvers: bool = True,
    stop=None,
    progress: Callable[[str], None] | None = None,
) -> dict:
    """Inspect abi_report.json, categorize mismatches, optionally auto-repair & re-verify callers,
    and enqueue remaining critical Return/Param/XMM ABI mismatches for solver repair."""
    abi_path = dest_dir / "abi_report.json"
    if not abi_path.is_file():
        return dict(checked=0, mismatches=0, auto_fixed=0, failed_fixes=0, categories={})
    abi = json.loads(abi_path.read_text())
    mismatches = abi.get("mismatches", [])
    categories: dict[str, int] = {}
    for item in mismatches:
        reason = item.get("reason", "other")
        cat = reason.split(":", 1)[0].strip()
        categories[cat] = categories.get(cat, 0) + 1

    fixed: list[dict] = []
    failed: list[dict] = []
    fixed_callers: set[str] = set()
    if auto_fix and mismatches:
        # Group by caller so each caller is patched & verified at most once
        by_caller: dict[str, list[dict]] = {}
        for item in mismatches:
            by_caller.setdefault(item["caller"], []).append(item)
        attempted = 0
        for caller, items in sorted(by_caller.items()):
            if (stop is not None and stop.is_set()) or attempted >= max_fixes:
                break
            info = verifier._verified_source(project, caller)
            if not info:
                continue
            # `_verified_source` returns (run_id, source, revision, source_sha256)
            _run_id, orig_src, rev, _sha = info
            patched = orig_src
            changed = []
            for item in items:
                nxt = _patch_extern_decl_in_source(
                    patched,
                    item["callee"],
                    item.get("callee_params", []),
                    item.get("callee_ret", "()"),
                )
                if nxt is not None:
                    patched = nxt
                    changed.append(item["callee"])
            if not changed:
                continue
            attempted += 1
            if progress:
                progress(f"ABI polish · auto-verifying {caller} ({attempted}/{min(len(by_caller), max_fixes)})")
            try:
                ver = project._verify(caller, rev, patched, origin="polish_abi_fix")
                if ver.get("verdict") == "replay_passed":
                    fixed.append(dict(caller=caller, callees=changed, run=ver.get("run")))
                    fixed_callers.add(caller)
                else:
                    failed.append(dict(caller=caller, callees=changed, verdict=ver.get("verdict")))
            except Exception as exc:
                failed.append(dict(caller=caller, callees=changed, error=str(exc)[:160]))

    # Enqueue unfixed high-severity ABI mismatches (under-passed GP/XMM, Return/Param ABI) for solvers
    queued_for_solvers = 0
    if queue_critical_solvers and mismatches:
        crit_by_caller: dict[str, tuple[float, list[str]]] = {}
        for item in mismatches:
            caller = item.get("caller")
            reason = item.get("reason", "")
            if not caller or caller in fixed_callers:
                continue
            if reason.startswith("CRITICAL under-passed GP"):
                prio = 215.0
            elif reason.startswith((
                "CRITICAL stack GP",
                "CRITICAL under-passed XMM",
                "CRITICAL non-register",
                "CRITICAL XMM param",
                "Return ABI mismatch",
                "Param ABI class mismatch",
            )):
                prio = 212.0
            else:
                continue
            prev_prio, prev_list = crit_by_caller.get(caller, (prio, []))
            prev_list.append(f"{item.get('callee')}: {reason}")
            crit_by_caller[caller] = (max(prev_prio, prio), prev_list)
        if crit_by_caller:
            import sqlite3
            from contextlib import closing
            db_p = project.root / "assignments.sqlite"
            if db_p.is_file():
                try:
                    with closing(sqlite3.connect(db_p, timeout=15)) as db, db:
                        db.execute(
                            "CREATE TABLE IF NOT EXISTS readability_queue("
                            "function TEXT PRIMARY KEY, score INTEGER, priority REAL, reason TEXT, status TEXT DEFAULT 'pending')"
                        )
                        for caller, (prio, reasons) in sorted(crit_by_caller.items()):
                            rtxt = "Cross-function ABI mismatch: " + "; ".join(reasons[:3])
                            cur = db.execute(
                                "INSERT OR IGNORE INTO readability_queue(function, score, priority, reason, status) "
                                "VALUES(?, 10, ?, ?, 'pending')",
                                (caller, prio, rtxt[:240]),
                            )
                            if cur.rowcount:
                                queued_for_solvers += 1
                except sqlite3.Error:
                    pass

    report = dict(
        verified_functions=abi.get("verified_functions", 0),
        verified_call_edges=abi.get("verified_call_edges", 0),
        abi_compatible=abi.get("abi_compatible", 0),
        abi_mismatches_before=len(mismatches),
        categories=categories,
        auto_fixed=len(fixed),
        failed_fixes=len(failed),
        queued_critical_abi=queued_for_solvers,
        fixed_items=fixed,
        failed_items=failed[:50],
        remaining_mismatches=max(0, len(mismatches) - sum(len(f["callees"]) for f in fixed)),
    )
    (dest_dir / "polish_abi_report.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


def _extract_compile_error_modules(stderr: str) -> list[str]:
    """Identify any `m_func_XXXXXXXX` modules or file lines mentioned in rustc diagnostics."""
    mods = sorted(set(re.findall(r"\bm_(func_[0-9A-Fa-f]{8})\b", stderr)))
    return mods


def _build_orbis_runtime_shims_rs(dest_dir: Path) -> Path:
    """Generate minimal panic/personality/abort shims so `orbis_hybrid` links cleanly without Linux glibc."""
    shim_path = dest_dir / "orbis_shims.rs"
    shim_path.write_text(
        """#![allow(warnings)]
#[no_mangle]
pub unsafe extern "C" fn rust_eh_personality() -> i32 { 0 }
#[no_mangle]
pub unsafe extern "C" fn __rust_probestack() {}
"""
    )
    return shim_path


def compile_and_link_payload(
    dest_dir: Path,
    *,
    timeout: float = 900.0,
    progress: Callable[[str], None] | None = None,
) -> dict:
    """Compile the exported Rust crate (`orbis_hybrid`) and link a PIE-safe Orbis payload ELF at payload_vaddr."""
    tc = find_toolchain()
    if not tc["rustc"]:
        return dict(ok=False, stage="toolchain", error="rustc not found")
    if not tc["lld"]:
        return dict(ok=False, stage="toolchain", error="rust-lld / ld not found")

    t0 = time.monotonic()
    src_lib = dest_dir / "src" / "lib.rs"
    ld_script = dest_dir / "retail_links.ld"
    syms_path = dest_dir / "verified_symbols.json"
    if not src_lib.is_file() or not ld_script.is_file() or not syms_path.is_file():
        return dict(ok=False, stage="inputs", error="Missing exported crate files (run export_crate first)")

    syms_meta = json.loads(syms_path.read_text())
    verified_syms = [s["symbol"] for s in syms_meta.get("symbols", [])]

    build_dir = dest_dir / "build"
    build_dir.mkdir(parents=True, exist_ok=True)
    staticlib_path = build_dir / "liborbis_hybrid.a"
    payload_elf = build_dir / "rust_payload.elf"

    # 1. Compile runtime core (`liborbis_runtime.a`) + each `shard_XX.rs` independently as a
    #    PIC object file (`build/objs/shard_XX.o`) with sha256 incremental caching.
    #    Per-shard compilation caps peak RAM to ~1 GiB (zero OOM on 16 GB hosts!) at full -O2.
    import hashlib as _hashlib
    from concurrent.futures import ThreadPoolExecutor as _TPE

    shards = sorted((dest_dir / "src").glob("shard_*.rs"))
    objs_dir = build_dir / "objs"
    objs_dir.mkdir(parents=True, exist_ok=True)
    runtime_lib = build_dir / "liborbis_runtime.a"
    link_inputs: list[Path] = []

    if shards:
        # 1a. Compile tiny runtime core staticlib (relocations + data_relocations + retail_runtime + libstd)
        rt_entry = objs_dir / "_runtime_core.rs"
        rt_src_lines = [
            "#![allow(warnings)]",
            f'#[path = {json.dumps(str((dest_dir / "src" / "relocations.rs").resolve()))}]',
            "pub mod relocations;",
        ]
        if (dest_dir / "src" / "data_relocations.rs").is_file():
            rt_src_lines.extend([
                f'#[path = {json.dumps(str((dest_dir / "src" / "data_relocations.rs").resolve()))}]',
                "pub mod data_relocations;",
            ])
        rt_src_lines.extend([
            f'#[path = {json.dumps(str((dest_dir / "src" / "retail_runtime.rs").resolve()))}]',
            "pub mod retail_runtime;",
        ])
        rt_entry.write_text("\n".join(rt_src_lines) + "\n")
        if progress:
            progress(f"Compiling runtime core + {len(shards)} shards ({len(verified_syms):,} verified Rust functions) at -O2…")
        rt_cmd = [
            tc["rustc"],
            "--edition=2021",
            "--crate-name=infamous_second_son_runtime",
            "--crate-type=staticlib",
            "--cfg", 'feature="orbis_hybrid"',
            "--cfg", 'feature="no_retail_stubs"',
            "--cfg", 'feature="no_stub_globals"',
            "-C", "opt-level=2",
            "-C", "codegen-units=1",
            "-C", "lto=off",
            "-C", "debuginfo=0",
            "-C", "panic=abort",
            "-C", "relocation-model=pic",
            "-C", "code-model=small",
            "-A", "warnings",
            str(rt_entry),
            "-o", str(runtime_lib),
        ]
        try:
            rt_proc = subprocess.run(rt_cmd, text=True, capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return dict(ok=False, stage="rustc", error=f"runtime core rustc timed out after {timeout:.0f}s")
        if rt_proc.returncode != 0:
            err_lines = [l for l in (rt_proc.stderr or "").splitlines() if l.strip()]
            (build_dir / "rustc_error.log").write_text(rt_proc.stderr or "")
            return dict(
                ok=False,
                stage="rustc",
                compile_s=round(time.monotonic() - t0, 2),
                returncode=rt_proc.returncode,
                offending_functions=[],
                error_tail="\n".join(err_lines[-30:]),
                error_log=str(build_dir / "rustc_error.log"),
            )

        # 1b. Compile each shard_XX.rs independently into build/objs/shard_XX.o (4 parallel workers)
        workers = max(1, min(4, int(os.environ.get("DECOMP_LINK_JOBS", "4") or 4)))

        def _compile_shard(sh_path: Path) -> tuple[str, Path, int, str]:
            stem = sh_path.stem
            obj_p = objs_dir / f"{stem}.o"
            stamp_p = objs_dir / f"{stem}.sha256"
            digest = _hashlib.sha256(sh_path.read_bytes()).hexdigest()
            if obj_p.is_file() and stamp_p.is_file() and stamp_p.read_text().strip() == digest:
                return stem, obj_p, 0, ""
            wrap_src = (
                "#![allow(warnings)]\n"
                "pub mod retail_runtime {\n"
                '    extern "C" {\n'
                "        pub fn decomp_thread_base_ptr() -> *mut u8;\n"
                "        pub static __retail_image_base: u8;\n"
                "    }\n"
                "    #[inline(always)]\n"
                "    pub unsafe fn decomp_thread_base_val<T: Copy>() -> T {\n"
                "        let p = decomp_thread_base_ptr() as usize;\n"
                "        core::mem::transmute_copy(&p)\n"
                "    }\n"
                "    pub trait RetailRvaInt: Copy { fn add_retail_base(self) -> Self; }\n"
                "    impl RetailRvaInt for u64 { #[inline(always)] fn add_retail_base(self) -> Self { (unsafe { core::ptr::addr_of!(__retail_image_base) as u64 }).wrapping_add(self) } }\n"
                "    impl RetailRvaInt for usize { #[inline(always)] fn add_retail_base(self) -> Self { (unsafe { core::ptr::addr_of!(__retail_image_base) as usize }).wrapping_add(self) } }\n"
                "    impl RetailRvaInt for i64 { #[inline(always)] fn add_retail_base(self) -> Self { (unsafe { core::ptr::addr_of!(__retail_image_base) as i64 }).wrapping_add(self) } }\n"
                "    impl RetailRvaInt for isize { #[inline(always)] fn add_retail_base(self) -> Self { (unsafe { core::ptr::addr_of!(__retail_image_base) as isize }).wrapping_add(self) } }\n"
                "    impl RetailRvaInt for i32 { #[inline(always)] fn add_retail_base(self) -> Self { self } }\n"
                "    impl RetailRvaInt for u32 { #[inline(always)] fn add_retail_base(self) -> Self { self } }\n"
                "    #[inline(always)]\n"
                "    pub fn retail_rva<T: RetailRvaInt>(rva: T) -> T { rva.add_retail_base() }\n"
                "}\n"
                f"#[path = {json.dumps(str(sh_path.resolve()))}]\n"
                f"pub mod {stem};\n"
            )
            wrap_p = objs_dir / f"_{stem}_wrap.rs"
            wrap_p.write_text(wrap_src)
            cmd = [
                tc["rustc"],
                "--edition=2021",
                f"--crate-name=iss_{stem}",
                "--crate-type=lib",
                "--emit=obj",
                "--cfg", 'feature="orbis_hybrid"',
                "--cfg", 'feature="no_retail_stubs"',
                "--cfg", 'feature="no_stub_globals"',
                "-C", "opt-level=2",
                "-C", "codegen-units=1",
                "-C", "lto=off",
                "-C", "debuginfo=0",
                "-C", "panic=abort",
                "-C", "relocation-model=pic",
                "-C", "code-model=small",
                "-A", "warnings",
                str(wrap_p),
                "-o", str(obj_p),
            ]
            proc = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)
            if proc.returncode == 0:
                stamp_p.write_text(digest + "\n")
                return stem, obj_p, 0, ""
            return stem, obj_p, proc.returncode, (proc.stderr or proc.stdout or "")

        failed_shards: list[tuple[str, int, str]] = []
        done_cnt = 0
        with _TPE(max_workers=workers) as ex:
            for stem, obj_p, rc, err in ex.map(_compile_shard, shards):
                done_cnt += 1
                if rc != 0:
                    failed_shards.append((stem, rc, err))
                else:
                    link_inputs.append(obj_p)
                if progress and (done_cnt % 16 == 0 or done_cnt == len(shards)):
                    progress(f"Compiled {done_cnt}/{len(shards)} shards ({len(verified_syms):,} verified Rust functions)…")
        compile_s = round(time.monotonic() - t0, 2)
        if failed_shards:
            combined_err = "\n\n".join(f"=== {st} (rc={rc}) ===\n{er}" for st, rc, er in failed_shards[:8])
            err_lines = [l for l in combined_err.splitlines() if l.strip()]
            offending = _extract_compile_error_modules(combined_err)
            (build_dir / "rustc_error.log").write_text(combined_err)
            return dict(
                ok=False,
                stage="rustc",
                compile_s=compile_s,
                returncode=failed_shards[0][1],
                offending_functions=offending[:50],
                error_tail="\n".join(err_lines[-30:]),
                error_log=str(build_dir / "rustc_error.log"),
            )
        link_inputs.append(runtime_lib)
        staticlib_path = runtime_lib
    else:
        if progress:
            progress(f"Compiling {len(verified_syms):,} verified Rust functions into PIC staticlib…")
        cproc = subprocess.run(
            [
                tc["rustc"],
                "--edition=2021",
                "--crate-name=infamous_second_son_rebuilt",
                "--crate-type=staticlib",
                "--cfg", 'feature="orbis_hybrid"',
                "--cfg", 'feature="no_retail_stubs"',
                "--cfg", 'feature="no_stub_globals"',
                "-C", "opt-level=2",
                "-C", "codegen-units=2",
                "-C", "lto=off",
                "-C", "debuginfo=0",
                "-C", "panic=abort",
                "-C", "relocation-model=pic",
                "-C", "code-model=small",
                "-A", "warnings",
                str(src_lib),
                "-o", str(staticlib_path),
            ],
            text=True,
            capture_output=True,
            timeout=timeout,
        )
        compile_s = round(time.monotonic() - t0, 2)
        if cproc.returncode != 0:
            err_lines = [l for l in (cproc.stderr or "").splitlines() if l.strip()]
            offending = _extract_compile_error_modules(cproc.stderr or "")
            (build_dir / "rustc_error.log").write_text(cproc.stderr or "")
            return dict(
                ok=False,
                stage="rustc",
                compile_s=compile_s,
                returncode=cproc.returncode,
                offending_functions=offending[:50],
                error_tail="\n".join(err_lines[-30:]),
                error_log=str(build_dir / "rustc_error.log"),
            )
        link_inputs = [staticlib_path]

    # 2. Build linker keep-symbol response file so --gc-sections keeps every verified Rust symbol
    #    plus the hybrid runtime exports while stripping unused libstd/runtime bloat.
    keep_rsp = build_dir / "keep_symbols.rsp"
    keep_lines = [
        "-u", "decomp_init_hybrid",
        "-u", "decomp_resolve_symbol",
        "-u", "DECOMP_THREAD_BASE",
        "-u", "RETAIL_IMAGE_BASE",
    ]
    for sym in verified_syms:
        keep_lines.extend(["-u", sym])
    keep_rsp.write_text("\n".join(keep_lines) + "\n")

    inputs_rsp = build_dir / "link_inputs.rsp"
    inputs_rsp.write_text("\n".join(f'"{p}"' for p in link_inputs) + "\n")

    # 2b. Auto-generate symbol_aliases.ld to eliminate NULL-pointer undefined calls:
    #     - LLVM-renamed duplicate externs (`func_XXXXXXXX.N` -> `func_XXXXXXXX`, `D_XXXXXXXX.N` -> `D_XXXXXXXX`)
    #     - Custom retail hex global aliases (`DAT_XXXXXXXX`, `GLOBAL_XXXXXXXX`, `global_XXXXXXXX`, `retail_global_XXXXXXXX`)
    #     - Verified PS4 retail PLT imports (`strcasecmp`, `strncasecmp`, `strrchr`, `bcmp`, `expf`, `powf`, `pow`, `free`, ...)
    aliases_ld = build_dir / "symbol_aliases.ld"
    alias_lines = [
        "/* Auto-generated symbol aliases & PS4 retail PLT bindings (eliminates NULL calls) */",
    ]
    _retail_guess = Path(syms_meta.get("retail_elf") or "")
    if not _retail_guess.is_file():
        _retail_guess = dest_dir.parent.parent / "eboot.elf"
    _PS4_RETAIL_PLT_BINDINGS = _resolve_orbis_plt_nids(_retail_guess if _retail_guess.is_file() else None)
    for cname, caddr in sorted(_PS4_RETAIL_PLT_BINDINGS.items()):
        alias_lines.append(f'PROVIDE("{cname}" = __retail_image_base + 0x{caddr:x});')
    obj_inputs = [str(p) for p in link_inputs if str(p).endswith(".o")]
    if tc["nm"] and obj_inputs:
        un_proc = subprocess.run([tc["nm"], "-u", *obj_inputs], text=True, capture_output=True, timeout=60)
        seen_alias: set[str] = set()
        for line in un_proc.stdout.splitlines():
            parts = line.strip().split()
            if len(parts) < 2 or parts[0] != "U":
                continue
            sym = parts[1]
            if sym in seen_alias:
                continue
            m_dot = re.match(r"^((?:func|D)_[0-9A-Fa-f]{8})\.\d+$", sym)
            if m_dot:
                base_sym = m_dot.group(1)
                alias_lines.append(f'PROVIDE("{sym}" = "{base_sym}");')
                seen_alias.add(sym)
                continue
            m_glob = re.match(r"^(?:DAT|GLOBAL|global|retail_global)_([0-9A-Fa-f]{8})$", sym)
            if m_glob:
                gaddr = int(m_glob.group(1), 16)
                alias_lines.append(f'PROVIDE("{sym}" = __retail_image_base + 0x{gaddr:x});')
                seen_alias.add(sym)
    aliases_ld.write_text("\n".join(alias_lines) + "\n")

    # 3. Link PIE Orbis payload ELF at payload_vaddr using rust-lld + retail_links.ld + symbol_aliases.ld
    if progress:
        progress(f"Linking Orbis payload ELF at {syms_meta.get('payload_vaddr_hex', '0x8000000')}…")
    t1 = time.monotonic()
    lld_cmd = [tc["lld"]]
    if tc["is_rust_lld"]:
        lld_cmd.extend(["-flavor", "gnu"])
    lld_cmd.extend([
        "-pie",
        "-Bsymbolic",
        "-z", "norelro",
        "-T", str(ld_script),
        "-T", str(aliases_ld),
        "--gc-sections",
        "-z", "max-page-size=0x4000",
        "--unresolved-symbols=ignore-all",
        "--allow-multiple-definition",
        f"@{keep_rsp}",
        f"@{inputs_rsp}",
        "-o", str(payload_elf),
    ])
    try:
        lproc = subprocess.run(lld_cmd, text=True, capture_output=True, timeout=300)
    except subprocess.TimeoutExpired:
        return dict(ok=False, stage="lld", compile_s=compile_s, error="linker timed out")
    link_s = round(time.monotonic() - t1, 2)

    if lproc.returncode != 0:
        err_lines = [l for l in (lproc.stderr or "").splitlines() if l.strip()]
        (build_dir / "lld_error.log").write_text(lproc.stderr or "")
        return dict(
            ok=False,
            stage="lld",
            compile_s=compile_s,
            link_s=link_s,
            returncode=lproc.returncode,
            error_tail="\n".join(err_lines[-30:]),
            error_log=str(build_dir / "lld_error.log"),
        )

    # 4. Extract linked symbol virtual addresses via nm & audit relocations via readelf
    linked_addrs: dict[str, int] = {}
    undefined_syms: list[str] = []
    if tc["nm"]:
        nproc = subprocess.run([tc["nm"], "-n", str(payload_elf)], text=True, capture_output=True, timeout=60)
        for line in nproc.stdout.splitlines():
            parts = line.strip().split()
            if len(parts) == 2 and parts[0] == "U":
                undefined_syms.append(parts[1])
            elif len(parts) >= 3:
                try:
                    addr = int(parts[0], 16)
                except ValueError:
                    continue
                stype = parts[1]
                sname = parts[2]
                if stype in ("T", "t", "W", "w", "D", "B", "R"):
                    linked_addrs[sname] = addr

    (build_dir / "linked_symbols.json").write_text(json.dumps(linked_addrs, indent=2) + "\n")

    reloc_count = 0
    if tc["readelf"]:
        rproc = subprocess.run([tc["readelf"], "-r", str(payload_elf)], text=True, capture_output=True, timeout=60)
        reloc_count = sum(1 for l in rproc.stdout.splitlines() if "R_X86_64_" in l)

    # 4b. Hard link-time gate against undefined game/libc/func_*.N/custom-global symbols
    #     (prevents `--unresolved-symbols=ignore-all` from silently emitting 0x0 NULL calls).
    _GAME_OR_LIBC_RE = re.compile(r"^(?:func_|D_|DAT_|GLOBAL_|global_|retail_global_)")
    _REQUIRED_LIBC = {
        "strcasecmp", "strncasecmp", "strrchr", "strstr", "strchr", "strcmp", "strncmp",
        "strcpy", "strncpy", "strlen", "memcpy", "memmove", "memset", "memcmp", "bcmp",
        "expf", "powf", "pow", "floor", "floorf", "ceil", "ceilf", "trunc", "truncf",
        "malloc", "free", "calloc", "realloc", "abort", "ldexpf", "frexpf",
    }
    bad_undefs = [s for s in undefined_syms if _GAME_OR_LIBC_RE.match(s) or s in _REQUIRED_LIBC]
    if bad_undefs:
        return dict(
            ok=False,
            stage="undef_gate",
            compile_s=compile_s,
            link_s=link_s,
            payload_elf=str(payload_elf),
            error=f"Hard link gate rejected {len(bad_undefs)} undefined game/libc symbol(s) (would become NULL calls): {bad_undefs[:15]}",
            bad_undefined_symbols=bad_undefs[:50],
        )

    verified_linked = sum(1 for s in verified_syms if s in linked_addrs)
    return dict(
        ok=True,
        stage="linked",
        compile_s=compile_s,
        link_s=link_s,
        staticlib=str(staticlib_path),
        staticlib_bytes=staticlib_path.stat().st_size,
        payload_elf=str(payload_elf),
        payload_elf_bytes=payload_elf.stat().st_size,
        verified_requested=len(verified_syms),
        verified_linked=verified_linked,
        undefined_symbol_count=len(undefined_syms),
        undefined_sample=undefined_syms[:25],
        elf_relocations=reloc_count,
    )


def _parse_elf64_load_segments(blob: bytes) -> list[dict]:
    """Parse PT_LOAD program headers from an ELF64 little-endian binary."""
    if len(blob) < 64 or blob[:4] != b"\x7fELF" or blob[4] != 2 or blob[5] != 1:
        raise ValueError("Not an ELF64 little-endian binary")
    e_phoff = struct.unpack_from("<Q", blob, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", blob, 54)
    loads = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(
            "<IIQQQQQQ", blob, off
        )
        if p_type == PT_LOAD and p_memsz > 0:
            loads.append(
                dict(
                    index=i,
                    type=p_type,
                    flags=p_flags,
                    offset=p_offset,
                    vaddr=p_vaddr,
                    paddr=p_paddr,
                    filesz=p_filesz,
                    memsz=p_memsz,
                    align=p_align,
                )
            )
    return loads


def _vaddr_to_foff(loads: list[dict], vaddr: int, size: int = 1) -> int | None:
    for seg in loads:
        if seg["vaddr"] <= vaddr and (vaddr + size) <= (seg["vaddr"] + seg["filesz"]):
            return seg["offset"] + (vaddr - seg["vaddr"])
    return None


def _resolve_orbis_plt_nids(retail_elf_path: Path | None) -> dict[str, int]:
    """Dynamically resolve standard C/libc/libm/C++ PLT stub addresses from retail Orbis eboot.elf
    via PS4 SHA-1 NID hashing (falls back to verified baseline map if retail ELF is unavailable)."""
    fallback = {
        "free": 0x984370, "memcpy": 0x9843A0, "memset": 0x9843B0, "sscanf": 0x9843C0,
        "memcmp": 0x984420, "bcmp": 0x984420, "sprintf": 0x984440, "strlen": 0x984450,
        "qsort": 0x984500, "expf": 0x984530, "powf": 0x984540, "bsearch": 0x984690,
        "strcmp": 0x9846B0, "strcasecmp": 0x9846D0, "strcpy": 0x9847B0, "strncmp": 0x9847C0,
        "strncasecmp": 0x9848A0, "strrchr": 0x9849D0, "ldexpf": 0x984F30, "printf": 0x984F50,
        "exit": 0x9852D0, "strncpy": 0x985310, "strstr": 0x985550, "frexpf": 0x985580,
        "pow": 0x985E70,
    }
    if not retail_elf_path or not Path(retail_elf_path).is_file():
        return fallback
    try:
        import base64, hashlib
        blob = Path(retail_elf_path).read_bytes()
        e_phoff = struct.unpack_from("<Q", blob, 32)[0]
        e_phentsize, e_phnum = struct.unpack_from("<HH", blob, 54)
        dyn_ph = dynlib_ph = None
        for i in range(e_phnum):
            pt, _pf, poff, _pva, _ppa, pfsz, _pmsz, _pal = struct.unpack_from("<IIQQQQQQ", blob, e_phoff + i * e_phentsize)
            if pt == 2:
                dyn_ph = (poff, pfsz)
            elif pt == 0x61000000:
                dynlib_ph = (poff, pfsz)
        if not dyn_ph or not dynlib_ph:
            return fallback
        tags: dict[int, int] = {}
        for pos in range(dyn_ph[0], dyn_ph[0] + dyn_ph[1], 16):
            t, v = struct.unpack_from("<QQ", blob, pos)
            if t == 0:
                break
            tags[t] = v
        dl_off = dynlib_ph[0]
        strtab = blob[dl_off + tags[0x61000035] : dl_off + tags[0x61000035] + tags[0x61000037]]
        symtab_off = dl_off + tags[0x61000039]
        symtab_sz = tags[0x6100003F]
        jmprel_off = dl_off + tags[0x61000029]
        jmprel_sz = tags[0x6100002D]
        suffix = bytes.fromhex("518d64a635ded8c1e6b039b1c3e55230")
        cands = (
            "free", "malloc", "calloc", "realloc", "memcpy", "memmove", "memset", "memcmp", "memchr",
            "strlen", "strcmp", "strncmp", "strcasecmp", "strncasecmp", "strcpy", "strncpy",
            "strcat", "strncat", "strchr", "strrchr", "strstr", "sscanf", "sprintf", "snprintf",
            "vsnprintf", "printf", "qsort", "bsearch", "exit", "abort", "fopen", "fclose",
            "fread", "fwrite", "fseek", "ftell", "fflush",
            "sin", "sinf", "cos", "cosf", "tan", "tanf", "asin", "asinf", "acos", "acosf",
            "atan", "atanf", "atan2", "atan2f", "sqrt", "sqrtf", "pow", "powf",
            "exp", "expf", "exp2", "exp2f", "log", "logf", "log2", "log2f", "log10", "log10f",
            "fmod", "fmodf", "ceil", "ceilf", "floor", "floorf", "round", "roundf", "trunc", "truncf",
            "ldexp", "ldexpf", "frexp", "frexpf", "hypot", "hypotf",
        )
        nid_map = {
            base64.b64encode(hashlib.sha1(n.encode() + suffix).digest()[:8][::-1], b"-_").decode().rstrip("="): n
            for n in cands
        }
        sym_nids: dict[int, str] = {}
        for idx in range(symtab_sz // 24):
            st_name = struct.unpack_from("<I", blob, symtab_off + idx * 24)[0]
            end = strtab.find(b"\x00", st_name)
            sym_nids[idx] = strtab[st_name:end].decode("ascii", "replace").split("#")[0]
        resolved = dict(fallback)
        for i in range(jmprel_sz // 24):
            _roff, rinfo, _radd = struct.unpack_from("<QQq", blob, jmprel_off + i * 24)
            nm = nid_map.get(sym_nids.get(rinfo >> 32, ""))
            if nm:
                resolved[nm] = 0x984360 + i * 16
        if "memcmp" in resolved:
            resolved["bcmp"] = resolved["memcmp"]
        return resolved
    except Exception:
        return fallback


def _extract_elf64_relative_relas(payload_bytes: bytes, min_r_offset: int) -> bytes:
    """Extract all R_X86_64_RELATIVE (type=8) Elf64_Rela entries from `payload_bytes`
    whose `r_offset >= min_r_offset` (pure struct parser, zero external deps)."""
    if len(payload_bytes) < 64 or payload_bytes[:4] != b"\x7fELF" or payload_bytes[4] != 2:
        return b""
    e_shoff = struct.unpack_from("<Q", payload_bytes, 40)[0]
    e_shentsize, e_shnum = struct.unpack_from("<HH", payload_bytes, 58)
    if not e_shoff or not e_shnum or e_shentsize < 64:
        return b""
    out = bytearray()
    seen_offsets: set[int] = set()
    for i in range(e_shnum):
        sh_off = e_shoff + i * e_shentsize
        if sh_off + 64 > len(payload_bytes):
            break
        sh_type = struct.unpack_from("<I", payload_bytes, sh_off + 4)[0]
        if sh_type != 4:  # SHT_RELA
            continue
        sec_off, sec_size = struct.unpack_from("<QQ", payload_bytes, sh_off + 24)
        sh_entsize = struct.unpack_from("<Q", payload_bytes, sh_off + 56)[0] or 24
        if sh_entsize != 24 or sec_off + sec_size > len(payload_bytes):
            continue
        for pos in range(sec_off, sec_off + sec_size, 24):
            r_offset, r_info, r_addend = struct.unpack_from("<QQq", payload_bytes, pos)
            r_type = r_info & 0xFFFFFFFF
            if r_type == 8 and r_offset >= min_r_offset and r_offset not in seen_offsets:
                seen_offsets.add(r_offset)
                out.extend(struct.pack("<QQq", r_offset, 8, r_addend))
    return bytes(out)


def _merge_rust_relas_into_sce_dynlibdata(retail_bytes: bytearray, rust_rela_bytes: bytes) -> dict:
    """Append Rust `R_X86_64_RELATIVE` entries into Orbis `PT_SCE_DYNLIBDATA` + `DT_SCE_RELA`/`DT_SCE_RELASZ`
    non-destructively (preserving every existing STRTAB/SYMTAB/JMPREL offset inside PT_SCE_DYNLIBDATA)."""
    if not rust_rela_bytes:
        return {"retail_rela_count": 0, "rust_rela_count": 0, "total_rela_count": 0, "updated": False}
    e_phoff = struct.unpack_from("<Q", retail_bytes, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", retail_bytes, 54)

    PT_DYNAMIC = 2
    PT_SCE_DYNLIBDATA = 0x61000000
    DT_SCE_RELA = 0x6100002F
    DT_SCE_RELASZ = 0x61000031

    dyn_ph = None
    dynlib_ph = None
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags, p_off, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from("<IIQQQQQQ", retail_bytes, off)
        if p_type == PT_DYNAMIC:
            dyn_ph = (off, p_off, p_filesz)
        elif p_type == PT_SCE_DYNLIBDATA:
            dynlib_ph = (off, p_off, p_filesz)
    if dyn_ph is None or dynlib_ph is None:
        return {"retail_rela_count": 0, "rust_rela_count": 0, "total_rela_count": 0, "updated": False, "reason": "missing PT_DYNAMIC or PT_SCE_DYNLIBDATA"}

    _dyn_ph_off, dyn_off, dyn_sz = dyn_ph
    dynlib_ph_off, orig_dynlib_off, orig_dynlib_sz = dynlib_ph

    rela_tag_pos = None
    relasz_tag_pos = None
    orig_rela_rel = 0
    orig_rela_sz = 0
    for pos in range(dyn_off, dyn_off + dyn_sz, 16):
        tag, val = struct.unpack_from("<QQ", retail_bytes, pos)
        if tag == 0:
            break
        if tag == DT_SCE_RELA:
            rela_tag_pos = pos
            orig_rela_rel = val
        elif tag == DT_SCE_RELASZ:
            relasz_tag_pos = pos
            orig_rela_sz = val
    if rela_tag_pos is None or relasz_tag_pos is None:
        return {"retail_rela_count": 0, "rust_rela_count": 0, "total_rela_count": 0, "updated": False, "reason": "missing DT_SCE_RELA/DT_SCE_RELASZ"}

    orig_rela_start = orig_dynlib_off + orig_rela_rel
    orig_rela_bytes = bytes(retail_bytes[orig_rela_start : orig_rela_start + orig_rela_sz])
    combined_rela = orig_rela_bytes + rust_rela_bytes

    # Clone entire original PT_SCE_DYNLIBDATA blob to the aligned EOF and append the combined RELA table
    new_dynlib_off = _align_up(len(retail_bytes), 16)
    if new_dynlib_off > len(retail_bytes):
        retail_bytes.extend(b"\x00" * (new_dynlib_off - len(retail_bytes)))
    orig_dynlib_blob = bytes(retail_bytes[orig_dynlib_off : orig_dynlib_off + orig_dynlib_sz])
    retail_bytes.extend(orig_dynlib_blob)

    new_rela_rel = _align_up(orig_dynlib_sz, 8)
    if new_rela_rel > orig_dynlib_sz:
        retail_bytes.extend(b"\x00" * (new_rela_rel - orig_dynlib_sz))
    retail_bytes.extend(combined_rela)
    new_dynlib_sz = new_rela_rel + len(combined_rela)

    # Update PT_SCE_DYNLIBDATA Phdr (p_offset and p_filesz)
    struct.pack_into("<Q", retail_bytes, dynlib_ph_off + 8, new_dynlib_off)
    struct.pack_into("<Q", retail_bytes, dynlib_ph_off + 32, new_dynlib_sz)

    # Update DT_SCE_RELA and DT_SCE_RELASZ in PT_DYNAMIC (and in cloned dynlibdata if PT_DYNAMIC overlaps it)
    struct.pack_into("<Q", retail_bytes, rela_tag_pos + 8, new_rela_rel)
    struct.pack_into("<Q", retail_bytes, relasz_tag_pos + 8, len(combined_rela))
    if orig_dynlib_off <= rela_tag_pos < orig_dynlib_off + orig_dynlib_sz:
        struct.pack_into("<Q", retail_bytes, new_dynlib_off + (rela_tag_pos - orig_dynlib_off) + 8, new_rela_rel)
    if orig_dynlib_off <= relasz_tag_pos < orig_dynlib_off + orig_dynlib_sz:
        struct.pack_into("<Q", retail_bytes, new_dynlib_off + (relasz_tag_pos - orig_dynlib_off) + 8, len(combined_rela))

    return {
        "updated": True,
        "retail_rela_count": len(orig_rela_bytes) // 24,
        "rust_rela_count": len(rust_rela_bytes) // 24,
        "total_rela_count": len(combined_rela) // 24,
        "new_dynlibdata_off_hex": f"0x{new_dynlib_off:x}",
        "new_dynlibdata_filesz_hex": f"0x{new_dynlib_sz:x}",
        "new_dt_sce_rela_hex": f"0x{new_rela_rel:x}",
        "new_dt_sce_relasz_hex": f"0x{len(combined_rela):x}",
    }


def _write_bisect_helper(dest_dir: Path, retail_elf: Path) -> Path:
    """Write a standalone <=15-boot binary-search bisection script for emulator testing."""
    script_path = dest_dir / "bisect_ps4.py"
    script_path.write_text(
        f"""#!/usr/bin/env python3
\"\"\"Binary-search bisection helper for testing eboot_rust_hybrid.elf in a PS4 emulator (<=15 boots).

Examples:
  # Enable only the first half of verified Rust functions [0 .. 10500):
  python3 bisect_ps4.py --range 0:10500 --out eboot_bisect.elf

  # Enable a specific slice while keeping all other functions retail:
  python3 bisect_ps4.py --range 5250:7875 --out eboot_bisect.elf

  # Enable ALL verified Rust functions:
  python3 bisect_ps4.py --out eboot_rust_hybrid.elf
\"\"\"
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC_DIR = Path({str(Path(__file__).resolve().parent.parent)!r})
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from decomp_rust import polish_linker


def main():
    ap = argparse.ArgumentParser(description="Emit a bisected PS4 hybrid eboot.elf in <1s without recompiling Rust")
    ap.add_argument("--retail", type=Path, default=Path({str(retail_elf.resolve())!r}))
    ap.add_argument("--range", dest="bisect", default=None, help="Half-open symbol index range LO:HI (e.g. 0:10000)")
    ap.add_argument("--out", type=Path, default=ROOT / "eboot_bisect.elf")
    ap.add_argument("--patch-all-vtables", action="store_true", help="Also rewrite vtable pointers for >=5B functions")
    args = ap.parse_args()
    br = None
    if args.bisect:
        lo_s, hi_s = args.bisect.split(":", 1)
        br = (int(lo_s), int(hi_s))
    res = polish_linker.patch_ps4_hybrid_elf(
        args.retail,
        ROOT / "build" / "rust_payload.elf",
        ROOT / "build" / "linked_symbols.json",
        ROOT / "verified_symbols.json",
        ROOT / "relocations.json",
        args.out,
        bisect_range=br,
        patch_all_vtables=args.patch_all_vtables,
    )
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
"""
    )
    try:
        script_path.chmod(0o755)
    except OSError:
        pass
    return script_path


def patch_ps4_hybrid_elf(
    retail_elf_path: Path,
    payload_elf_path: Path,
    linked_symbols_path: Path,
    verified_symbols_path: Path,
    relocations_path: Path,
    out_elf_path: Path,
    *,
    bisect_range: tuple[int, int] | None = None,
    exclude: set[str] | None = None,
    patch_all_vtables: bool = False,
) -> dict:
    """Non-destructively emit a PS4 Orbis Hybrid eboot.elf with appended Rust PT_LOAD segments
    and 5-byte PC-relative `E9 rel32` entry trampolines for active verified functions."""
    retail_bytes = bytearray(Path(retail_elf_path).read_bytes())
    payload_bytes = Path(payload_elf_path).read_bytes()
    linked_addrs: dict[str, int] = json.loads(Path(linked_symbols_path).read_text())
    verified_meta = json.loads(Path(verified_symbols_path).read_text())
    relocs_meta = json.loads(Path(relocations_path).read_text())

    # 1. Inspect retail Orbis ELF64 program header table
    if len(retail_bytes) < 64 or retail_bytes[:4] != b"\x7fELF" or retail_bytes[4] != 2:
        raise ValueError("Retail binary is not an ELF64 image")
    e_phoff = struct.unpack_from("<Q", retail_bytes, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", retail_bytes, 54)
    if e_phentsize != 56:
        raise ValueError(f"Unexpected Elf64_Phdr size: {e_phentsize}")

    retail_loads = _parse_elf64_load_segments(bytes(retail_bytes))
    min_seg_foff = min(
        (
            struct.unpack_from("<Q", retail_bytes, e_phoff + i * e_phentsize + 8)[0]
            for i in range(e_phnum)
            if struct.unpack_from("<Q", retail_bytes, e_phoff + i * e_phentsize + 8)[0] > 0
        ),
        default=0x4000,
    )

    payload_vaddr_min = int(verified_meta.get("payload_vaddr") or 0x8000000)
    # Guard: verify ZERO retail globals (D_XXXXXXXX) were shadowed into Rust payload .data/.bss (>= payload_vaddr_min)!
    try:
        nm_proc = subprocess.run(["nm", str(payload_elf_path)], capture_output=True, text=True, timeout=30)
        if nm_proc.returncode == 0:
            shadowed = []
            for line in nm_proc.stdout.splitlines():
                parts = line.split()
                if len(parts) == 3 and re.fullmatch(r"D_[0-9A-Fa-f]{6,16}", parts[2]):
                    try:
                        sym_va = int(parts[0], 16)
                    except ValueError:
                        continue
                    if sym_va >= payload_vaddr_min:
                        shadowed.append(f"{parts[2]}@0x{sym_va:x}")
            if shadowed:
                raise ValueError(
                    f"Refusing to patch hybrid ELF: {len(shadowed)} retail global(s) shadowed in Rust payload: "
                    + ", ".join(shadowed[:10])
                )
    except FileNotFoundError:
        pass
    payload_loads = [s for s in _parse_elf64_load_segments(payload_bytes) if s["vaddr"] >= payload_vaddr_min]
    if not payload_loads:
        raise ValueError("Linked rust_payload.elf has no Rust PT_LOAD segments >= payload_vaddr")

    for pseg in payload_loads:
        if (pseg["vaddr"] % 0x1000) != 0:
            raise ValueError(f"Rust PT_LOAD vaddr 0x{pseg['vaddr']:x} is not 4KB page-aligned")

    needed_phdr_end = e_phoff + (e_phnum + len(payload_loads)) * e_phentsize
    if needed_phdr_end > min_seg_foff:
        raise ValueError(
            f"Insufficient program-header padding in retail eboot.elf: need 0x{needed_phdr_end:x}, first segment at 0x{min_seg_foff:x}"
        )

    # 2. Append payload PT_LOAD segments at 16KB PS4-page aligned file offsets & register new Phdrs
    appended_segments = []
    cur_phnum = e_phnum
    for pseg in payload_loads:
        # Align output file size to PS4 page boundary matching (p_vaddr % PS4_PAGE_SIZE)
        aligned_foff = _align_up(len(retail_bytes), PS4_PAGE_SIZE)
        vaddr_page_off = pseg["vaddr"] % PS4_PAGE_SIZE
        if aligned_foff % PS4_PAGE_SIZE != vaddr_page_off:
            target_foff = aligned_foff + vaddr_page_off
        else:
            target_foff = aligned_foff
        if target_foff > len(retail_bytes):
            retail_bytes.extend(b"\x00" * (target_foff - len(retail_bytes)))

        seg_data = payload_bytes[pseg["offset"] : pseg["offset"] + pseg["filesz"]]
        retail_bytes.extend(seg_data)

        phdr_off = e_phoff + cur_phnum * e_phentsize
        struct.pack_into(
            "<IIQQQQQQ",
            retail_bytes,
            phdr_off,
            PT_LOAD,
            pseg["flags"],
            target_foff,
            pseg["vaddr"],
            pseg["vaddr"],
            pseg["filesz"],
            pseg["memsz"],
            PS4_PAGE_SIZE,
        )
        appended_segments.append(
            dict(
                phdr_index=cur_phnum,
                flags=pseg["flags"],
                file_offset=target_foff,
                file_offset_hex=f"0x{target_foff:x}",
                vaddr=pseg["vaddr"],
                vaddr_hex=f"0x{pseg['vaddr']:x}",
                filesz=pseg["filesz"],
                memsz=pseg["memsz"],
            )
        )
        cur_phnum += 1

    # Update e_phnum in ELF header
    struct.pack_into("<H", retail_bytes, 56, cur_phnum)

    # 2b. Merge all Rust R_X86_64_RELATIVE relocations from rust_payload.elf (.rela.dyn) into DT_SCE_RELA
    rust_rela_bytes = _extract_elf64_relative_relas(payload_bytes, payload_vaddr_min)
    rela_merge = _merge_rust_relas_into_sce_dynlibdata(retail_bytes, rust_rela_bytes)

    # 3. Select active functions (all, or bisect_range slice [lo, hi) minus excluded)
    all_syms = verified_meta.get("symbols", [])
    total_syms = len(all_syms)
    # Functions with >4 stack GP args exceed frozen general_synth.MAX_STACK_ARGS=4 and
    # cannot yet verify their 5th+ stack arg; keep them on retail until gen17 adds >4 stack args.
    excl = {s.strip() for s in (exclude or set()) if s.strip()} | {"func_002411E0"}
    if bisect_range is not None:
        lo = max(0, min(total_syms, int(bisect_range[0])))
        hi = max(lo, min(total_syms, int(bisect_range[1])))
        active_slice = all_syms[lo:hi]
    else:
        lo, hi = 0, total_syms
        active_slice = all_syms
    active_syms = [item for item in active_slice if item["symbol"] not in excl]
    active_names = {item["symbol"] for item in active_syms}

    patched_jmp5 = 0
    skipped_too_small = 0
    skipped_not_linked = 0
    skipped_out_of_range = 0
    skipped_no_foff = 0
    tiny_active_targets: dict[int, int] = {}
    all_active_targets: dict[int, int] = {}

    for item in active_syms:
        sym = item["symbol"]
        rvaddr = int(item["vaddr"])
        fsize = int(item.get("size") or 0)
        rust_vaddr = linked_addrs.get(sym)
        if rust_vaddr is None:
            skipped_not_linked += 1
            continue
        all_active_targets[rvaddr] = rust_vaddr
        if fsize < 5:
            skipped_too_small += 1
            tiny_active_targets[rvaddr] = rust_vaddr
            continue
        rel32 = rust_vaddr - (rvaddr + 5)
        if not (-0x80000000 <= rel32 <= 0x7FFFFFFF):
            skipped_out_of_range += 1
            continue
        foff = _vaddr_to_foff(retail_loads, rvaddr, 5)
        if foff is None:
            skipped_no_foff += 1
            continue
        retail_bytes[foff : foff + 5] = b"\xe9" + struct.pack("<i", rel32)
        patched_jmp5 += 1

    # 3b. True bisection isolation: for any inactive/excluded Rust function, patch a 5-byte
    #     `E9 rel32` bounce-back at the Rust entry inside appended `.text` back to retail vaddr
    #     so intra-payload `-Bsymbolic` Rust->Rust calls also route back to retail!
    rust_bouncebacks = 0
    if len(active_names) < total_syms and appended_segments:
        rust_loads = [
            dict(vaddr=s["vaddr"], offset=s["file_offset"], filesz=s["filesz"])
            for s in appended_segments
            if s["flags"] & 1  # PF_X
        ]
        sorted_rust_vas = sorted(set(linked_addrs.values()))
        import bisect as _bisect
        for item in all_syms:
            sym = item["symbol"]
            if sym in active_names:
                continue
            rust_vaddr = linked_addrs.get(sym)
            if rust_vaddr is None:
                continue
            # Ensure >= 5 bytes before next Rust symbol so we never overwrite an adjacent routine
            pos = _bisect.bisect_right(sorted_rust_vas, rust_vaddr)
            if pos < len(sorted_rust_vas) and (sorted_rust_vas[pos] - rust_vaddr) < 5:
                continue
            rvaddr = int(item["vaddr"])
            rel32 = rvaddr - (rust_vaddr + 5)
            if not (-0x80000000 <= rel32 <= 0x7FFFFFFF):
                continue
            rfoff = _vaddr_to_foff(rust_loads, rust_vaddr, 5)
            if rfoff is None:
                continue
            retail_bytes[rfoff : rfoff + 5] = b"\xe9" + struct.pack("<i", rel32)
            rust_bouncebacks += 1

    # 4. Patch vtable / function-pointer slots:
    #    - Always patch <5B tiny functions (since they couldn't receive a 5-byte E9 jump)
    #    - For >=5B functions, entry E9 jumps already intercept indirect calls AND preserve
    #      function-pointer equality unless patch_all_vtables=True is requested.
    vtable_targets = all_active_targets if patch_all_vtables else tiny_active_targets
    vtables_patched = 0
    for r in relocs_meta.get("relocations", []):
        tv = int(r["target_vaddr"])
        rust_vaddr = vtable_targets.get(tv)
        if rust_vaddr is None:
            continue
        sv = int(r["slot_vaddr"])
        sfoff = _vaddr_to_foff(retail_loads, sv, 8)
        if sfoff is None:
            continue
        struct.pack_into("<Q", retail_bytes, sfoff, rust_vaddr)
        vtables_patched += 1

    out_elf_path = Path(out_elf_path)
    out_elf_path.parent.mkdir(parents=True, exist_ok=True)
    out_elf_path.write_bytes(retail_bytes)

    manifest = dict(
        ok=True,
        retail_elf=str(retail_elf_path),
        output_elf=str(out_elf_path),
        output_bytes=len(retail_bytes),
        original_phnum=e_phnum,
        new_phnum=cur_phnum,
        appended_segments=appended_segments,
        bisect_range=[lo, hi],
        total_verified_symbols=total_syms,
        active_symbols=len(active_syms),
        patched_jmp5=patched_jmp5,
        rust_bouncebacks=rust_bouncebacks,
        skipped_too_small=skipped_too_small,
        skipped_not_linked=skipped_not_linked,
        skipped_out_of_range=skipped_out_of_range,
        skipped_no_foff=skipped_no_foff,
        vtables_patched=vtables_patched,
        patch_all_vtables=patch_all_vtables,
        rela_merge=rela_merge,
    )
    (out_elf_path.parent / "ps4_hybrid_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


def run_hybrid_preflight_audit(
    project,
    dest_dir: Path,
    *,
    queue_for_solvers: bool = True,
) -> dict:
    """Run all hybrid-ELF runtime safety audits (dropped explicit call args, tail-call
    passthrough wrappers, PIE-unsafe hardcoded RVAs, and 0x5a5a5a5a sentinel returns),
    write `hybrid_health_report.json`, and enqueue provably broken canonical sources for solvers."""
    from . import accuracy_audit

    abi_path = dest_dir / "abi_report.json"
    dropped_args = accuracy_audit.audit_dropped_call_args(project, abi_path)
    tail_calls = accuracy_audit.audit_tail_call_passthrough(project)
    pie_safety = accuracy_audit.audit_pie_safety(project)
    fake_xmm = accuracy_audit.audit_fake_xmm_returns(project)
    sentinels = accuracy_audit.audit_sentinel_returns(project)

    queued = 0
    if queue_for_solvers:
        import sqlite3
        from contextlib import closing

        to_queue: dict[str, tuple[float, str]] = {}
        for item in dropped_args.get("flagged") or []:
            fn = item.get("function")
            if fn:
                to_queue[fn] = (216.0, "Hybrid audit · " + str(item.get("reason") or ""))
        for item in tail_calls.get("flagged") or []:
            fn = item.get("function")
            if fn and (item.get("dropped_written_arg") or item.get("target_kind") == "internal"):
                to_queue.setdefault(fn, (216.0, "Hybrid audit · " + str(item.get("reason") or "")))
        for item in fake_xmm.get("flagged") or []:
            fn = item.get("function")
            if fn:
                to_queue.setdefault(fn, (216.0, "Hybrid audit · " + str(item.get("reason") or "")))
        for item in pie_safety.get("flagged") or []:
            fn = item.get("function")
            if fn:
                to_queue.setdefault(fn, (214.0, "Hybrid audit · " + str(item.get("reason") or "")))

        db_p = project.root / "assignments.sqlite"
        if to_queue and db_p.is_file():
            try:
                with closing(sqlite3.connect(db_p, timeout=15)) as db, db:
                    db.execute(
                        "CREATE TABLE IF NOT EXISTS readability_queue("
                        "function TEXT PRIMARY KEY, score INTEGER, priority REAL, reason TEXT, status TEXT DEFAULT 'pending')"
                    )
                    for fn, (prio, reason) in sorted(to_queue.items()):
                        cur = db.execute(
                            "INSERT INTO readability_queue(function, score, priority, reason, status) "
                            "VALUES(?, 10, ?, ?, 'pending') "
                            "ON CONFLICT(function) DO UPDATE SET priority=MAX(priority, excluded.priority), "
                            "reason=excluded.reason, status=CASE WHEN status='done' THEN 'pending' ELSE status END "
                            "WHERE priority < excluded.priority",
                            (fn, prio, reason[:240]),
                        )
                        if cur.rowcount:
                            queued += 1
            except sqlite3.Error:
                pass

    report = {
        "dropped_explicit_call_args": dropped_args.get("flagged_count", 0),
        "broken_tail_call_wrappers": sum(
            1 for x in (tail_calls.get("flagged") or [])
            if x.get("dropped_written_arg") or x.get("target_kind") == "internal"
        ),
        "tail_call_wrappers_total": tail_calls.get("flagged_count", 0),
        "pie_unsafe_canonical_sources": pie_safety.get("flagged_count", 0),
        "fake_xmm_returns": fake_xmm.get("flagged_count", 0),
        "sentinel_5a_returns": sentinels.get("flagged_count", 0),
        "queued_for_solvers": queued,
        "dropped_call_args_items": (dropped_args.get("flagged") or [])[:100],
        "tail_call_items": (tail_calls.get("flagged") or [])[:50],
        "fake_xmm_return_items": (fake_xmm.get("flagged") or [])[:50],
        "pie_safety_items": (pie_safety.get("flagged") or [])[:120],
    }
    (dest_dir / "hybrid_health_report.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


def run_unmocked_subsystem_sweep(
    project_root: Path,
    dest_dir: Path,
    *,
    limit: int = 120,
    timeout: float = 480.0,
) -> dict:
    """Run unmocked cross-function & subsystem replay verification in an isolated subprocess
    (swapping mocked callees with real verified Rust implementations) before emulator testing."""
    import sys

    cmd = [
        sys.executable,
        "-m",
        "decomp_rust.cli",
        "--project",
        str(project_root),
        "audit-verify",
        "--subsystems",
        "--unmocked",
        "--limit",
        str(int(limit)),
    ]
    try:
        proc = subprocess.run(
            cmd,
            text=True,
            capture_output=True,
            timeout=timeout,
            env=os.environ.copy(),
        )
    except subprocess.TimeoutExpired:
        rep = dict(ok=False, error=f"unmocked sweep timed out ({timeout:.0f}s)")
        (dest_dir / "unmocked_sweep_report.json").write_text(json.dumps(rep, indent=2) + "\n")
        return rep
    except subprocess.SubprocessError as exc:
        rep = dict(ok=False, error=f"unmocked sweep spawn error: {exc}")
        (dest_dir / "unmocked_sweep_report.json").write_text(json.dumps(rep, indent=2) + "\n")
        return rep
    if proc.returncode != 0:
        rep = dict(ok=False, returncode=proc.returncode, error=(proc.stderr or proc.stdout or "")[-800:])
        (dest_dir / "unmocked_sweep_report.json").write_text(json.dumps(rep, indent=2) + "\n")
        return rep
    try:
        data = json.loads(proc.stdout)
        rep = dict(ok=True, limit=limit, result=data)
    except ValueError:
        rep = dict(ok=False, error="malformed audit-verify JSON output")
    (dest_dir / "unmocked_sweep_report.json").write_text(json.dumps(rep, indent=2) + "\n")
    return rep


def run_pipeline(
    project,
    *,
    dest_dir: Path | None = None,
    auto_abi_fix: bool = False,
    skip_build: bool = False,
    run_readability: bool = True,
    run_windows_vulkan: bool = True,
    run_unmocked_sweep: bool = True,
    unmocked_limit: int = 120,
    queue_win_vulkan_solvers: int = 100,
    bisect_range: tuple[int, int] | None = None,
    progress: Callable[[str], None] | None = None,
    stop=None,
) -> dict:
    """Run the full Phase 3 Polish & PS4 Hybrid Linking pipeline."""
    dest = Path(dest_dir) if dest_dir is not None else (project.root / "linked-crate")
    dest.mkdir(parents=True, exist_ok=True)
    t0 = time.monotonic()

    state = dict(
        status="running",
        stage="export",
        message="Exporting verified Rust crate & linker script…",
        started_at=time.time(),
        dest=str(dest),
    )

    def _update(stage: str, msg: str, **extra):
        state.update(stage=stage, message=msg, updated_at=time.time(), **extra)
        _write_state(project.root, state)
        if progress:
            progress(msg)

    _update("export", "Phase 3 · Exporting verified Rust crate & PS4 linker script…")
    export_summary = crate_export.export_crate(project, dest, shards=64)

    _update(
        "abi_polish",
        f"Phase 3 · Auditing {export_summary['abi_verified_edges']:,} cross-function ABI edges "
        f"({export_summary['abi_mismatches']} mismatches)…",
        export=export_summary,
    )
    abi_report = polish_abi(
        project,
        dest,
        auto_fix=auto_abi_fix,
        stop=stop,
        progress=lambda m: _update("abi_polish", f"Phase 3 · {m}"),
    )
    if auto_abi_fix and abi_report.get("auto_fixed", 0) > 0:
        _update("export", f"Phase 3 · Re-exporting crate after {abi_report['auto_fixed']} ABI auto-fixes…")
        export_summary = crate_export.export_crate(project, dest, shards=64)

    _update("hybrid_preflight", "Phase 3 · Running hybrid pre-flight audits (dropped args, tail-calls, PIE safety)…")
    health_report = run_hybrid_preflight_audit(project, dest, queue_for_solvers=True)

    build_report: dict | None = None
    hybrid_report: dict | None = None
    bisect_script = str(_write_bisect_helper(dest, project.image))

    if not skip_build and not (stop is not None and stop.is_set()):
        _update("compile", f"Phase 3 · Compiling & linking {export_summary['verified_functions']:,} Rust functions…")
        build_report = compile_and_link_payload(
            dest,
            progress=lambda m: _update("compile", f"Phase 3 · {m}"),
        )
        if build_report.get("ok"):
            _update("ps4_hybrid_elf", "Phase 3 · Patching PS4 Orbis hybrid eboot.elf…", build=build_report)
            try:
                hybrid_report = patch_ps4_hybrid_elf(
                    project.image,
                    Path(build_report["payload_elf"]),
                    dest / "build" / "linked_symbols.json",
                    dest / "verified_symbols.json",
                    dest / "relocations.json",
                    dest / "eboot_rust_hybrid.elf",
                    bisect_range=bisect_range,
                )
            except Exception as exc:
                hybrid_report = dict(ok=False, error=str(exc))

    unmocked_report: dict | None = None
    if run_unmocked_sweep and not (stop is not None and stop.is_set()):
        _update("unmocked_sweep", f"Phase 3 · Running unmocked multi-function replay sweep (top {unmocked_limit} call trees)…")
        unmocked_report = run_unmocked_subsystem_sweep(project.root, dest, limit=unmocked_limit)

    readability_report: dict | None = None
    if run_readability and not (stop is not None and stop.is_set()):
        _update("readability", "Phase 3 · Running post-100% zero-token code readability & subsystem organization pass…")
        try:
            from . import readability_polish
            readability_report = readability_polish.run_readability_pass(
                project,
                dest_dir=project.root / "readable-crate",
                progress=lambda m: _update("readability", f"Phase 3 · {m}"),
            )
        except Exception as exc:
            readability_report = dict(ok=False, error=str(exc))

    win_vulkan_report: dict | None = None
    if run_windows_vulkan and not (stop is not None and stop.is_set()):
        _update("windows_vulkan", "Phase 4 · Generating separate Windows x86-64 + Vulkan workspace & rewrite queue…")
        try:
            from . import team, windows_vulkan_port
            win_vulkan_report = windows_vulkan_port.export_windows_vulkan_crate(
                project,
                dest_dir=project.root / "windows-vulkan-crate",
                progress=lambda m: _update("windows_vulkan", f"Phase 4 · {m}"),
            )
            win_vulkan_report["platform_compile"] = windows_vulkan_port.verify_windows_vulkan_platform(
                Path(win_vulkan_report["dest"])
            )
            if queue_win_vulkan_solvers > 0:
                win_vulkan_report["queued_subsystems"] = windows_vulkan_port.queue_windows_subsystems(
                    project,
                    team.WorkBoard(project.root),
                    dest_dir=Path(win_vulkan_report["dest"]),
                )
        except Exception as exc:
            win_vulkan_report = dict(ok=False, error=str(exc))

    elapsed_s = round(time.monotonic() - t0, 2)
    final_ok = bool(skip_build or (build_report and build_report.get("ok") and hybrid_report and hybrid_report.get("ok")))
    read_note = (
        f" · readability avg {readability_report['average_score']}/100 ({len(readability_report['subsystems'])} subsystems)"
        if readability_report and readability_report.get("ok")
        else ""
    )
    wv_note = (
        f" · Win/Vulkan queued {win_vulkan_report.get('queued_subsystems', {}).get('pending_total', 0)} native Windows subsystems"
        if win_vulkan_report and win_vulkan_report.get("ok")
        else ""
    )
    if final_ok and hybrid_report and hybrid_report.get("ok"):
        final_msg = (
            f"Phase 3/4 complete · {hybrid_report['patched_jmp5']:,} Rust functions linked into "
            f"eboot_rust_hybrid.elf ({abi_report['remaining_mismatches']} ABI mismatches){read_note}{wv_note}"
        )
    elif skip_build:
        final_msg = (
            f"Phase 3 export & ABI audit complete · {export_summary['verified_functions']:,} verified "
            f"({abi_report['remaining_mismatches']} ABI mismatches){read_note}{wv_note}"
        )
    else:
        err_stage = (build_report or {}).get("stage", "hybrid")
        final_msg = f"Phase 3 finished with build/link issues in {err_stage} (see polish_link_report.json){read_note}{wv_note}"

    full_report = dict(
        ok=final_ok,
        status="complete" if final_ok else "needs_polish",
        stage="complete" if final_ok else "needs_polish",
        message=final_msg,
        elapsed_s=elapsed_s,
        dest=str(dest),
        bisect_script=bisect_script,
        export=export_summary,
        abi_polish=abi_report,
        hybrid_health=health_report,
        build=build_report,
        ps4_hybrid=hybrid_report,
        unmocked_sweep=unmocked_report,
        readability=readability_report,
        windows_vulkan=win_vulkan_report,
    )
    (dest / "polish_link_report.json").write_text(json.dumps(full_report, indent=2) + "\n")
    _write_state(project.root, full_report)
    if progress:
        progress(final_msg)
    return full_report
