"""Small assignment-scoped tool surface for automatic solver sessions."""
import inspect
import json
from functools import wraps
from contextlib import closing
from . import library, budget


def tools(project, board, agent, targets):
    assigned_subsys = (
        targets[0][len("subsys:"):]
        if len(targets) == 1 and isinstance(targets[0], str) and targets[0].startswith("subsys:")
        else None
    )
    fn_targets = [] if assigned_subsys else list(targets)
    allowed={fn:{fn,*library.helper_scope(project.root,fn)} for fn in fn_targets}
    readable=set().union(*allowed.values()) if allowed else set()
    failures={}
    seen={}
    complete=set()
    limited=set()
    attempts={}
    closed=[False]
    caps={fn:budget.limits(len(project.brief(fn)["assembly"]))["attempts"]
          for fn in fn_targets if (project.root/"fixtures"/(fn+".json")).exists()}

    def note(function: str,text: str) -> dict:
        """Save a finding for the next agent handling this symbol."""
        if function not in targets:
            raise ValueError("Choose an assigned function")
        return library.add_note(project.root,function,agent,text)

    def lookup(function: str,offset: int=0) -> dict:
        """Read up to 120 assembly lines and the latest notes for a related routine."""
        if offset<0:
            raise ValueError("offset must be nonnegative")
        if function not in readable:
            sample = ", ".join(sorted(readable)[:16])
            raise ValueError(
                f"{function} is outside this target's helper scope. "
                f"Allowed symbols ({len(readable)}): {sample}"
            )
        data=library.helper_info(project,function)
        with closing(library.connect(project.root)) as db:
            notes=[r[0][:300] for r in db.execute("SELECT note FROM notes WHERE name=? ORDER BY created DESC LIMIT 2",(function,))]
        lines = data["assembly"].splitlines()
        return dict(assembly=lines[offset:offset+120], total_lines=len(lines),
                    boundary=data.get("boundary"),size=data["size"],notes=notes)

    def saved_source(function: str,run: str,offset: int=0) -> dict:
        """Read a 12000-character page of a previous Rust candidate for an assigned function."""
        if function not in targets or offset<0:
            raise ValueError("Choose an assigned target and a nonnegative offset")
        data=library.entry(project.root,function,run)
        if not data["result"]:
            raise ValueError("Unknown run")
        return dict(source=data["source"][offset:offset+12000],length=len(data["source"]))

    def finish_assignment(solver: str,result: str) -> dict:
        """Record outcomes and release the whole assignment."""
        if solver!=agent:
            raise ValueError("Wrong solver")
        if closed[0]:
            return {"solver":agent,"state":"done","already_closed":True}
        for fn in fn_targets:
            if fn in complete:
                pass
            elif fn in failures and fn not in limited:
                project.tooler.enqueue_failure(failures[fn],"")
            elif fn not in limited and attempts.get(fn,0)>0:
                budget.hold(project,fn)
            note(fn,result)
        closed[0]=True
        return board.finish_slice(agent,result,targets)

    def submit_blocker(function: str,source: str) -> dict:
        """Attach Rust to a failed fixture request and send it to the Tooler."""
        if function not in failures:
            return {"error":"First submit the failing fixture request"}
        request=failures[function]
        ticket=project.tooler.enqueue_failure(request,source)
        limited.add(function)
        return ticket

    def stop_target(fn,result):
        limited.add(fn)
        if fn in failures:
            result["ticket"]=project.tooler.enqueue_failure(failures[fn],"")["ticket"]
        else:
            result["next"]=budget.hold(project,fn)
        result["stop"]="Failure limit reached. Continue with remaining targets."

    def verify_inferred(function: str,source: str) -> dict:
        """Infer an integer ABI and replay the Rust source against a bounded retail graph."""
        from . import routing
        from .cli import CASES
        if function in CASES or (project.root/"fixtures"/(function+".json")).exists():
            raise ValueError("Use the registered revision with rust_verify")
        from .binary import try_match
        match=try_match(project,function,source)
        if match:return match
        brief=routing.register_inferred(project,project,function,source)
        return project.verify(function,brief["revision"],source)

    def compact(method):
        signature=inspect.signature(method)
        @wraps(method)
        def call(*args,**kwargs):
            params=dict(signature.bind(*args,**kwargs).arguments)
            fn=params["function"]
            if fn not in targets or fn in limited or (fn in complete and method.__name__!="mixed_replay"):
                return {"error":"Target closed or outside assignment. Continue with remaining targets."}
            references=set()
            for field in ("helpers","routines","replacements"):
                references.update(params.get(field,{}))
            references.update((params.get("extension") or {}).get("routines",{}))
            if references-allowed[fn]:
                return {"error":"Routine outside this target's supplied helper tree"}
            key=(method.__name__,json.dumps(params,sort_keys=True))
            attempts[fn]=attempts.get(fn,0)+1
            if key in seen:
                result=dict(seen[key])
                if attempts[fn]>=caps.get(fn,3):
                    stop_target(fn,result)
                return result
            try:
                result=project.verify_fast(**params) if method.__name__=="verify" else method(**params)
                if method.__name__=="verify_inferred":
                    failures.pop(fn,None)
                if method.__name__=="verify" and result.get("verdict","").endswith("_failed"):
                    from .acceleration import repair
                    result=repair(project,params,result)
            except (ValueError,KeyError,TypeError) as exc:
                result={"error":str(exc)[-600:]}
            if "assembly" in result:
                attempts[fn]=0
                failures.pop(fn,None)
                return {k:result[k] for k in ("function","revision","abi","coverage")}
            if result.get("verdict") in ("replay_passed","binary_verified"):
                complete.add(fn)
                if complete==set(targets) and not closed[0]:
                    try:
                        board.finish_slice(agent,"Verified "+", ".join(sorted(complete)),targets)
                        closed[0]=True
                        result["assignment_closed"]=True
                        result["stop"]="All targets verified and assignment closed. Reply Done."
                    except ValueError:
                        pass
            if "error" in result or result.get("verdict","").endswith("_failed"):
                reason=result.get("error") or result["detail"][-600:]
                note(fn,method.__name__+": "+reason)
                if method.__name__=="verify_inferred" and "error" in result:
                    failures[fn]=dict(method="verify_inferred",params={"function":fn,"size":library.entry(project.root,fn)["size"]},error=reason)
                if method.__name__.startswith("create_"):
                    failures[fn]=dict(method=method.__name__,params=params,error=reason)
                count=attempts[fn]
                if count>=caps.get(fn,3):
                    stop_target(fn,result)
                seen[key]=result
            if method.__name__ in ("verify","verify_inferred"):
                slim={k:result[k] for k in ("function","verdict","run","detail","error","origin","parent_run",
                      "repair_source","stop","ticket","next","assignment_closed","failed_repair","binary_version") if k in result}
                if "detail" in slim:
                    slim["detail"]=slim["detail"][-600:]
                return slim
            if "detail" in result:
                result["detail"]=result["detail"][-600:]
            return result
        return call

    def win_vulkan_read(function: str, domain: str = "") -> dict:
        """Read an assigned function from the separate Windows/Vulkan rewrite workspace plus its platform API."""
        if function not in targets:
            raise ValueError("Choose an assigned target")
        from . import windows_vulkan_port
        return windows_vulkan_port.read_rewrite_function(project.root, function, domain=domain)

    def win_vulkan_write_and_check(function: str, domain: str, source: str) -> dict:
        """Compile-check and commit a Windows/Vulkan rewrite into `.decomp-rust/windows-vulkan-crate/src/rewrites/<domain>.rs`."""
        if function not in targets or function in limited:
            return {"error": "Target closed or outside assignment."}
        from . import windows_vulkan_port
        res = windows_vulkan_port.write_and_check_rewrite_function(project.root, function, domain, source)
        if res.get("ok"):
            complete.add(function)
            if complete == set(targets) and not closed[0]:
                try:
                    board.finish_slice(agent, "Windows/Vulkan rewritten " + ", ".join(sorted(complete)), targets)
                    closed[0] = True
                    res["assignment_closed"] = True
                    res["stop"] = "All Windows/Vulkan targets compiled and saved. Reply Done."
                except ValueError:
                    pass
        return res

    def subsys_overview(subsystem: str) -> dict:
        """Inspect this Windows subsystem's architecture, boundary contracts, internal functions, and workspace files."""
        if assigned_subsys and subsystem != assigned_subsys:
            raise ValueError(f"Assigned subsystem is {assigned_subsys!r}, not {subsystem!r}")
        from . import windows_vulkan_port
        return windows_vulkan_port.subsys_overview(project.root, subsystem)

    def subsys_read(subsystem: str, target: str = "mod.rs", offset: int = 0) -> dict:
        """Read a `.rs`/`.json` file inside `src/subsystems/<subsystem>/` or a `func_XXXXXXXX` PS4 reference body."""
        if assigned_subsys and subsystem != assigned_subsys:
            raise ValueError(f"Assigned subsystem is {assigned_subsys!r}, not {subsystem!r}")
        from . import windows_vulkan_port
        return windows_vulkan_port.subsys_read(project.root, subsystem, target=target, offset=offset)

    def subsys_write_and_test(subsystem: str, files: dict[str, str], mark_complete: bool = False) -> dict:
        """Write `.rs` files in `src/subsystems/<subsystem>/`, enforce boundary ABI exports, compile with rustc, and run live `rustc --test` behavioral tests."""
        if assigned_subsys and subsystem != assigned_subsys:
            return {"ok": False, "error": f"Assigned subsystem is {assigned_subsys!r}, not {subsystem!r}"}
        from . import windows_vulkan_port
        res = windows_vulkan_port.subsys_write_and_test(project.root, subsystem, files, mark_complete=mark_complete)
        if res.get("ok") and mark_complete and not closed[0]:
            try:
                board.finish_slice(agent, f"Completed native Windows subsystem {subsystem}", targets)
                closed[0] = True
                res["assignment_closed"] = True
                res["stop"] = f"Native Windows subsystem {subsystem} compiled, passed all tests, and closed. Reply Done."
            except ValueError:
                pass
        return res

    def rename_symbol(symbol: str, readable_name: str, summary: str = "", module: str = "") -> dict:
        """Register a human-readable name for a function (`func_XXXXXXXX`) or global (`D_XXXXXXXX`) and automatically rename all call sites & references across the readable and Windows/Vulkan workspaces (preserving binary ABI via `#[link_name]`)."""
        is_global = symbol.startswith("D_")
        if not is_global and symbol not in readable:
            raise ValueError(f"{symbol} is outside this target's assigned scope")
        from . import readability_polish
        return readability_polish.propagate_symbol_rename(
            project.root, symbol, readable_name, module=module, summary=summary
        )

    def precheck(function: str, source: str) -> dict:
        """Lint Rust source against every pure-source verify gate (raw asm, PIE/RVA literals, tail-call passthrough, D_ offsets, ABI oracle, extern decls) without compiling. Returns all violations; does not count as a verify attempt."""
        if function not in targets:
            raise ValueError("Choose an assigned target")
        from . import precheck as _precheck
        return _precheck.run_precheck(project, function, source)

    return (note,lookup,saved_source,finish_assignment,submit_blocker,precheck,win_vulkan_read,win_vulkan_write_and_check,subsys_overview,subsys_read,subsys_write_and_test,rename_symbol,*(compact(method) for method in (
        verify_inferred,project.create_fixture,project.create_call_fixture,project.create_internal_fixture,
        project.create_scalar_fixture,project.create_large_fixture,project.verify,project.mixed_replay)))
