"""Local compilation cache and bounded, independent replay workers."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from . import library, patterns, artifact_cache

POOL = ThreadPoolExecutor(max_workers=min(6, max(2, (os.cpu_count() or 4) // 2)), thread_name_prefix="local-replay")

_RUSTC_IDENTITY_CACHE: dict[str, str] = {}


def _rustc_identity(rustc: str) -> str:
    ident = _RUSTC_IDENTITY_CACHE.get(rustc)
    if ident is None:
        ident = subprocess.check_output([rustc, "-vV"], text=True, timeout=10)
        _RUSTC_IDENTITY_CACHE[rustc] = ident
    return ident


def compile_candidate(root, work, rustc, source_file, revision, result, *, opt_flag: str = "-O"):
    args=[rustc,"--edition=2021","--crate-name","candidate","--crate-type=cdylib",opt_flag,source_file,"-o","candidate.so"]
    source=(work/source_file).read_bytes()
    identity=_rustc_identity(rustc)
    result["compiler"]=identity.splitlines()[0]
    key=hashlib.sha256(json.dumps([identity,args,revision,os.getenv("LD_LIBRARY_PATH"),
        os.getenv("RUSTUP_TOOLCHAIN"),os.getenv("PATH")]).encode()+source).hexdigest()
    def build():
        subprocess.run(args,cwd=work,capture_output=True,text=True,timeout=60,check=True)
    result["cache_hit"]=False
    if re.search(rb"\b(?:include(?:_str|_bytes)?|env|option_env|file|mod|link|path|extern\s+crate)\b",source):
        build()
        return
    directory=root/"cache"/"compiled"
    directory.mkdir(exist_ok=True,parents=True)
    artifact=directory/key
    with (directory/(key[:2]+".lock")).open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        try:
            shutil.copyfile(artifact,work/"candidate.so")
        except FileNotFoundError:
            build()
            artifact_cache.publish(artifact,(work/"candidate.so").read_bytes())
        else:
            result["cache_hit"]=True


_NEG_TOOLS_CACHE: dict[str, tuple[str | None, str | None, bool]] = {}


def _neg_link_tools(rustc: str) -> tuple[str | None, str | None, bool]:
    cached = _NEG_TOOLS_CACHE.get(rustc)
    if cached is not None:
        return cached
    objcopy = shutil.which("objcopy")
    rbin = Path(rustc).resolve().parent
    cand_lld = rbin.parent / "lib" / "rustlib" / "x86_64-unknown-linux-gnu" / "bin" / "rust-lld"
    if cand_lld.is_file():
        res = (objcopy, str(cand_lld), True)
    else:
        lld = shutil.which("ld.lld") or shutil.which("ld")
        res = (objcopy, lld, False)
    _NEG_TOOLS_CACHE[rustc] = res
    return res


def compile_negative_fast(root: Path, work: Path, rustc: str, fn_name: str, source_text: str) -> bool:
    """Fast ABI-template negative control builder (~5ms via objcopy + rust-lld instead of ~500ms rustc).

    Returns True if `work/candidate.so` was materialized cleanly, else False (caller falls back to rustc).
    """
    if not fn_name or fn_name not in source_text:
        return False
    # Only accelerate single-symbol negative stubs (the 99.9% case for gen6..gen16)
    if source_text.count("#[no_mangle]") != 1 or source_text.count(fn_name) != 1:
        return False
    objcopy, lld, is_rust_lld = _neg_link_tools(rustc)
    if not objcopy or not lld:
        return False
    placeholder = "DECOMP_NEG_PLACEHOLDER"
    template_src = source_text.replace(fn_name, placeholder, 1)
    identity = _rustc_identity(rustc)
    tkey = hashlib.sha256(("neg-v2-O1\n" + identity + "\n" + template_src).encode()).hexdigest()
    tdir = Path(root).resolve() / "cache" / "neg_templates"
    tdir.mkdir(parents=True, exist_ok=True)
    tobj = tdir / (tkey + ".o")

    if not tobj.is_file():
        with (tdir / (tkey[:2] + ".lock")).open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if not tobj.is_file():
                tmp_rs = work / "_neg_tpl.rs"
                tmp_o = work / "_neg_tpl.o"
                tmp_rs.write_text(template_src)
                try:
                    subprocess.run(
                        [
                            rustc,
                            "--edition=2021",
                            "--crate-name=neg_tpl",
                            "--crate-type=lib",
                            "--emit=obj",
                            "-C", "relocation-model=pic",
                            "-C", "opt-level=1",
                            "-C", "panic=abort",
                            str(tmp_rs),
                            "-o",
                            str(tmp_o),
                        ],
                        cwd=work,
                        capture_output=True,
                        text=True,
                        timeout=30,
                        check=True,
                    )
                    artifact_cache.publish(tobj, tmp_o.read_bytes())
                except subprocess.SubprocessError:
                    return False
                finally:
                    tmp_rs.unlink(missing_ok=True)
                    tmp_o.unlink(missing_ok=True)

    renamed_o = work / "neg_renamed.o"
    out_so = work / "candidate.so"
    try:
        subprocess.run(
            [objcopy, "--redefine-sym", f"{placeholder}={fn_name}", str(tobj), str(renamed_o)],
            cwd=work,
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        )
        lld_cmd = [lld] + (["-flavor", "gnu"] if is_rust_lld else []) + ["-shared", "--unresolved-symbols=ignore-all", str(renamed_o), "-o", str(out_so)]
        subprocess.run(lld_cmd, cwd=work, capture_output=True, text=True, timeout=10, check=True)
        return out_so.is_file()
    except subprocess.SubprocessError:
        out_so.unlink(missing_ok=True)
        return False
    finally:
        renamed_o.unlink(missing_ok=True)


def compatible(project,spec):
    if not spec or spec.get("kind") or spec.get("profile_release"):
        return None
    try:
        match=patterns.infer(project.data,spec["function"],spec["size"])
        if match and all(spec.get(k)==match[0][k] for k in ("argument","returns")) and spec["buffer_bytes"]>=match[0]["buffer_bytes"]:
            return match
    except (KeyError,ValueError,TypeError):
        pass
    return None


def challenge(project,spec,work):
    if not compatible(project,spec):
        return None
    path=work/"challenge.json"
    path.write_text(json.dumps(spec))
    proc=subprocess.run([sys.executable,"-E",str(Path(__file__).with_name("validation.py")),
        str(path),str(project.image),str(work/"candidate.so"),str(project.root/"cache"/"oracle")],
        cwd=work,text=True,capture_output=True,timeout=60,check=True)
    return json.loads(proc.stdout)


_SIMD_FFI_TY_RE = re.compile(r"\b(?:core::arch::x86_64::|std::arch::x86_64::)?__m(?:128|128i|128d|256|256i|256d)\b")


def _auto_fix_simd_ffi(source: str) -> str | None:
    """Auto-repair stable-Rust `use of SIMD type __m128 in FFI` and `#![feature(...)]` compile errors
    by rewriting SIMD-typed `extern "C"` callee declarations into zero-overhead `#[inline(always)]`
    `core::mem::transmute` wrappers (eliminating ~35% of compile retries at zero LLM tokens)."""
    out = re.sub(r"^\s*#!\[feature\([^\]]*\)\]\s*\n?", "", source, flags=re.MULTILINE)
    changed = out != source
    wrappers: list[str] = []

    def _rewrite_extern_block(bm: re.Match) -> str:
        nonlocal changed
        head = bm.group(1)
        body = bm.group(2)
        if not _SIMD_FFI_TY_RE.search(body):
            return bm.group(0)

        def _rewrite_decl(dm: re.Match) -> str:
            nonlocal changed
            attr = (dm.group(1) or "").strip()
            fname = dm.group(2)
            params_raw = dm.group(3).strip()
            ret_raw = (dm.group(4) or "").strip()
            if not (_SIMD_FFI_TY_RE.search(params_raw) or _SIMD_FFI_TY_RE.search(ret_raw)):
                return dm.group(0)
            link_m = re.search(r'#\[\s*link_name\s*=\s*"([^"]+)"\s*\]', attr)
            link_sym = link_m.group(1) if link_m else fname
            # Parse parameter names & types
            p_names: list[str] = []
            p_types: list[str] = []
            p_decls: list[str] = []
            if params_raw:
                for idx, part in enumerate(params_raw.split(",")):
                    part = part.strip()
                    if not part:
                        continue
                    if ":" in part:
                        pn, pt = part.split(":", 1)
                        pn = pn.strip().lstrip("mut ").strip() or f"_a{idx}"
                        if pn == "_":
                            pn = f"_a{idx}"
                        pt = pt.strip()
                    else:
                        pn = f"_a{idx}"
                        pt = part
                    p_names.append(pn)
                    p_types.append(pt)
                    p_decls.append(f"{pn}: {pt}")
            ret_clause = f" {ret_raw}" if ret_raw else ""
            raw_ident = f"__raw_simd_{fname}"
            wrappers.append(
                f"#[allow(non_snake_case, dead_code)]\n"
                f"#[inline(always)]\n"
                f"unsafe fn {fname}({', '.join(p_decls)}){ret_clause} {{\n"
                f"    let _f: unsafe extern \"C\" fn({', '.join(p_types)}){ret_clause} = "
                f"core::mem::transmute({raw_ident} as *const ());\n"
                f"    _f({', '.join(p_names)})\n"
                f"}}\n"
            )
            changed = True
            return f'    #[link_name = "{link_sym}"]\n    fn {raw_ident}();'

        new_body = re.sub(
            r'((?:#\[[^\]]*\]\s*)*)\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*(->\s*[^;]+)?\s*;',
            _rewrite_decl,
            body,
            flags=re.DOTALL,
        )
        return head + new_body + "}"

    out = re.sub(r'(\bextern\s+"C"\s*\{)([^}]*)\}', _rewrite_extern_block, out, flags=re.DOTALL)
    if not changed:
        return None
    if wrappers:
        out = out.rstrip() + "\n\n" + "\n".join(wrappers)
    return out


def repair(project,params,result):
    """Try one deterministic repair (SIMD FFI transmute wrap or inferred pattern). Never repair a judge or contract."""
    from .cli import CASES
    name=params["function"]
    if name in CASES or result.get("verdict") not in ("compile_failed","replay_failed"):
        return result
    if result.get("verdict") == "compile_failed":
        det = result.get("detail") or ""
        if "use of SIMD type" in det or "E0554" in det or "#![feature(" in params.get("source", ""):
            repaired_src = _auto_fix_simd_ffi(params["source"])
            if repaired_src and repaired_src.strip() != params["source"].strip():
                fixed = project._verify(name, params["revision"], repaired_src, origin="repair", parent_run=result["run"])
                if fixed["verdict"] == "replay_passed":
                    fixed["repair_source"] = repaired_src
                    return fixed
    spec=project.custom(name)
    match=compatible(project,spec)
    if not match and spec.get("lea"):
        from .family_selection import descriptor_source
        try:source=descriptor_source(project,name,spec)
        except (KeyError,ValueError):return result
        if source:match=(None,source)
    if not match and spec.get("kind")=="generated" and spec.get("generation") in (6,7,8,9,10,11,12,13,14,15,16):
        from . import lifter
        source=lifter.lift(project.data,name,spec)
        if source:match=(None,source)
    if not match or match[1].strip()==params["source"].strip():
        return result
    fixed=project._verify(name,params["revision"],match[1],origin="repair",parent_run=result["run"])
    if fixed["verdict"]=="replay_passed":
        fixed["repair_source"]=match[1]
        return fixed
    result["failed_repair"]=fixed["run"]
    return result


def solve(project, targets, stop=None, *, fast=False):
    from .cli import CASES
    def run(item):
        name,size=item
        if stop and stop.is_set():
            return dict(function=name,verdict="stopped")
        try:
            if name in CASES:
                return dict(function=name,verdict="built_in")
            if (project.root/"fixtures"/(name+".json")).exists():
                match=compatible(project,project.custom(name))
            else:
                match=patterns.infer(project.data,name,size)
                if match:
                    if fast:
                        from .binary import try_match
                        exact=try_match(project,name,match[1],origin="pattern")
                        if exact:return exact
                    project.create_fixture(**match[0])
            if not match:
                return dict(function=name,verdict="unsupported")
            return project._verify(name,project.revision(name),match[1],origin="pattern")
        except (ValueError,OSError) as exc:
            return dict(function=name,verdict="declined",reason=str(exc)[-300:])
    return list(POOL.map(run,dict(targets).items()))


def synth_lift_pass(project,board,stop=None):
    """Deterministically lift and replay-verify open generation-6 synthesized fixtures locally."""
    from . import lifter
    from .preflight_queue import protected_names
    protected=set()
    if board and (project.root/"c-matches.sqlite").exists():
        with closing(board.connect()) as db:
            protected=protected_names(project,db)|project.tooler.pending_functions()
    status=project.status()
    def attempt(item):
        n,source,revision=item
        if stop and stop.is_set():return dict(function=n,verdict="stopped")
        try:return project._verify(n,revision,source,origin="pattern")
        except (ValueError,OSError) as exc:return dict(function=n,verdict="declined",reason=str(exc)[-200:])
    work=[]
    for n,row in status.items():
        if n in protected or row["status"]!="open" or not (project.root/"fixtures"/(n+".json")).is_file():continue
        spec=project.custom(n)
        if spec.get("kind")!="generated" or spec.get("generation") not in (6,7,8,9,10,11,12,13,14,15,16):continue
        revision=project.revision(n)
        if any(r.get("origin")=="pattern" and r["revision"]==revision for r in project.history(n)):continue
        source=lifter.lift(project.data,n,spec)
        if source:work.append((n,source,revision))
    return list(POOL.map(attempt,work))


def local_pass(project,board,stop=None,*,queued=False):
    from .team import assigned_targets
    from .c_matches import names
    from .cli import CASES
    if not (project.root/"c-matches.sqlite").exists():
        return [] if queued else synth_lift_pass(project,board,stop)
    excluded=set(CASES)|names(project.root)
    if queued:
        with closing(project.tooler.db()) as db:
            pending={r[0] for r in db.execute("""SELECT json_extract(payload,'$.manifest.function')
                     FROM ticket GROUP BY 1 HAVING sum(stage='queued')>0 AND sum(stage IN ('claimed','tested'))=0""")}
        if not pending:
            return []
    else:
        excluded.update(project.tooler.pending_functions())
    status=project.status()
    excluded.update(n for n,s in status.items() if s["status"]=="verified")
    with closing(library.connect(project.root)) as db:
        excluded.update(r[0] for r in db.execute("SELECT name FROM holds WHERE release IS ?",(project.tooler.active(),)))
        excluded.update(r[0] for r in db.execute("SELECT name FROM builds WHERE json_extract(result,'$.origin')='pattern'"))
    with closing(board.connect()) as db:
        for task, in db.execute("SELECT task FROM jobs WHERE state!='done'"):
            excluded.update(assigned_targets(task))
        for table,col in (("deferred","function"),("polish","root")):
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",(table,)).fetchone():
                excluded.update(r[0] for r in db.execute(f"SELECT {col} FROM {table}"))
        targets=[(n,s) for n,s in db.execute("SELECT name,size FROM inventory_check WHERE kind='leaf'") if n not in excluded]
        callers=[(n,s) for n,s in db.execute("SELECT name,size FROM inventory_check WHERE kind='caller'") if n not in excluded and n not in status]
    if queued:
        results=propagate(project,[(n,s) for n,s in callers if n in pending],status,stop)
        with closing(project.tooler.db()) as db,db:
            for result in results:
                if result["verdict"]=="replay_passed":
                    db.execute("""UPDATE ticket SET stage='resolved',result=? WHERE stage='queued'
                               AND json_extract(payload,'$.manifest.function')=?""",(json.dumps(result),result["function"]))
        return results
    local=solve(project,targets,stop,fast=True)+propagate(project,callers,status,stop)
    out=local+descriptor_pass(project,board,stop)+synth_lift_pass(project,board,stop)
    if not (stop and stop.is_set()):
        try:
            from . import verifier
            verifier.verify_subsystems(project,limit=8)
        except Exception:
            pass
    return out


def descriptor_pass(project,board,stop=None):
    """One deterministic local attempt per approved layout and revision."""
    from .family_selection import descriptor_source
    from .preflight_queue import protected_names
    with closing(board.connect()) as db:
        protected=protected_names(project,db)|project.tooler.pending_functions()
    status=project.status()
    def attempt(item):
        n,source,revision=item
        if stop and stop.is_set():return dict(function=n,verdict="stopped")
        try:return project._verify(n,revision,source,origin="pattern")
        except (ValueError,OSError) as exc:return dict(function=n,verdict="declined",reason=str(exc)[-200:])
    work=[]
    for n,row in status.items():
        if n in protected or row['status']!='open' or not (project.root/'fixtures'/(n+'.json')).is_file():continue
        spec=project.custom(n)
        if spec.get("expected")!="8 descriptor replays passed" and spec.get("synthesis")!="static_calls":continue
        revision=project.revision(n)
        if any(r.get('origin')=='pattern' and r['revision']==revision for r in project.history(n)):continue
        try:
            if spec.get("synthesis")=="static_calls":
                from .synth_runner import translate
                source=translate(spec)
            else:source=descriptor_source(project,n,spec)
        except (ValueError,KeyError):continue
        if source:work.append((n,source,revision))
    return list(POOL.map(attempt,work))


def transplant(project, donor, name, size, source):
    """Relocate scalar fixtures only for identical control flow and recognized field accesses."""
    spec=project.custom(donor)
    if spec.get("kind")!="scalar_calls" or spec.get("profile_release") or name in spec["routines"]:
        return
    def body(fn,length):
        lines=project.inspect(fn,length)["assembly"]
        indices={int(line[:8],16):i for i,line in enumerate(lines)}
        result=[]
        for line in lines:
            op=line[9:]
            if re.fullmatch(r"j\w+ 0x[\da-f]+",op):
                branch,addr=op.split()
                if int(addr,16) in indices:
                    op=branch+" @"+str(indices[int(addr,16)])
            result.append(op)
        return result
    before=body(donor,spec["size"])
    after=body(name,size)
    if len(before)!=len(after) or source.count(donor)!=1:
        return
    changes={}
    for a,b in zip(before,after):
        if a==b:
            continue
        field=r"(mov rdi, qword ptr \[rbx \+ |add rbx, |cmp r12d, dword ptr \[r15 \+ |mov rax, qword ptr \[r15 \+ )(0x[\da-f]+|\d+)(\]?)"
        x,y=re.fullmatch(field,a),re.fullmatch(field,b)
        if not x or not y or x[1]!=y[1] or x[3]!=y[3]:
            return
        old,new=int(x[2],0),int(y[2],0)
        if changes.setdefault(old,new)!=new:
            return
    if changes:
        if any(v+8>spec["buffer_bytes"] for v in changes.values()):
            return
        # Replace only the receiver's field expression, leaving element strides untouched.
        def replace(m):
            old=int(m[2],0)
            if old in changes:
                changed.add(old)
                return m[1]+hex(changes[old])+")"
            return m[0]
        changed=set()
        source=re.sub(r"((?:receiver|table)\.add\()(0x[\da-f]+|\d+)\)",replace,source)
        if changed!=changes.keys():
            return
        for case in spec["cases"]:
            base=case["args"][0]
            offsets={base+k:base+v for k,v in changes.items()}
            for f in case["fields"]:
                f[0]=offsets.get(f[0],f[0])
                if f[1]=="ptr":
                    f[2]=offsets.get(f[2],f[2])
    routines=spec["routines"]
    routines[name]=dict(routines.pop(donor),size=size)
    return dict(function=name,buffer_bytes=spec["buffer_bytes"],routines=routines,cases=spec["cases"]),source.replace(donor,name)


def propagate(project,targets,status,stop=None):
    import copy
    with closing(library.connect(project.root)) as db:
        signatures=dict(db.execute("SELECT name,signature FROM shapes"))
    donors={}
    for name,info in status.items():
        if info["verified_runs"] and name in signatures and (project.root/"fixtures"/(name+".json")).exists():
            if project.custom(name).get("kind")=="scalar_calls":
                donors.setdefault(signatures[name],[]).append(name)
    def attempt(item):
        name,size=item
        if stop and stop.is_set():
            return
        for donor in donors.get(signatures.get(name),[])[:3]:
            run=status[donor]["verified_runs"][-1]
            path=project.root/"runs"/donor/run/"candidate.rs"
            try:
                source=path.read_text()
                record=json.loads((path.parent/"result.json").read_text())
                if record.get("source_sha256")!=hashlib.sha256(source.encode()).hexdigest():
                    continue
                pair=transplant(project,donor,name,size,source)
                if not pair:
                    continue
                manifest,candidate=pair
                # Keep experimental fixtures out of the project until smoke and candidate pass.
                with tempfile.TemporaryDirectory(dir=project.root) as tmp:
                    trial=copy.copy(project)
                    trial.root=Path(tmp)
                    trial.cache_root=project.root
                    brief=trial.create_scalar_fixture(**manifest)
                    test=trial._verify(name,brief["revision"],candidate,origin="family",parent_run=run)
                    if test["verdict"]!="replay_passed":
                        continue
                    project.create_scalar_fixture(**manifest)
                    return project._verify(name,brief["revision"],candidate,origin="family",parent_run=run)
            except (ValueError,OSError,KeyError):
                continue
    available=[item for item in targets if signatures.get(item[0]) in donors]
    return [r for r in POOL.map(attempt,available) if r]
