"""Persistent handoff between an orchestrator and named solver slots."""
import os
import sqlite3
import json
import re
import time
from pathlib import Path
from contextlib import closing


def assigned_targets(task):
    """Resolve explicit symbols in a manual assignment or an app-generated batch."""
    text = task or ""
    m = re.match(r"Rewrite Windows subsystem ([a-z0-9_]+)\b", text)
    if m:
        return [f"subsys:{m.group(1)}"]
    if text.startswith("Fix audit finding in verified Rust function "):
        found: list[str] = []
        m0 = re.match(r"Fix audit finding in verified Rust function func_([0-9a-fA-F]{8})\b", text)
        if m0:
            found.append("func_" + m0.group(1).upper())
        m_rel = re.search(r"Related audit targets:\s*([^\(\.]+)", text)
        if m_rel:
            for addr in re.findall(r"\bfunc_([0-9a-fA-F]{8})\b", m_rel.group(1)):
                found.append("func_" + addr.upper())
        if found:
            return list(dict.fromkeys(found))
    if text.startswith("Refactor verified Rust function "):
        found = []
        m0 = re.match(r"Refactor verified Rust function func_([0-9a-fA-F]{8})\b", text)
        if m0:
            found.append("func_" + m0.group(1).upper())
        m_rel = re.search(r"Related targets:\s*([^\(\.]+)", text)
        if m_rel:
            for addr in re.findall(r"\bfunc_([0-9a-fA-F]{8})\b", m_rel.group(1)):
                found.append("func_" + addr.upper())
        if found:
            return list(dict.fromkeys(found))
    return list(dict.fromkeys("func_" + addr.upper() for addr in
                              re.findall(r"\bfunc_([0-9a-fA-F]{8})\b", text)))


_WEB_FUNCTION_NAMES: list[str] | None = None


def _web_function_names() -> list[str]:
    global _WEB_FUNCTION_NAMES
    if _WEB_FUNCTION_NAMES is None:
        inventory = json.loads((Path(__file__).parent / "web" / "functions.json").read_text())
        addresses = inventory["addresses"]
        _WEB_FUNCTION_NAMES = [inventory["names"].get(str(a), f"func_{a:08X}") for a in addresses]
    return _WEB_FUNCTION_NAMES


class WorkBoard:
    def __init__(self,root):
        self.path=root/"assignments.sqlite"

    def connect(self):
        db=sqlite3.connect(self.path,timeout=15)
        db.row_factory=sqlite3.Row
        db.execute("CREATE TABLE IF NOT EXISTS jobs(solver TEXT PRIMARY KEY, task TEXT, state TEXT, result TEXT)")
        return db

    def session_limit(self):
        path=self.path.parent/"agents.json"
        return json.loads(path.read_text()).get("session_limit",3) if path.exists() else 3

    def assignments(self):
        """Read solver assignments and their reported replay results."""
        with closing(self.connect()) as db:
            return [dict(r) for r in db.execute("SELECT * FROM jobs ORDER BY solver")]

    def assign_solver(self,solver: str,task: str):
        """Queue one concrete task for a configured solver."""
        import json
        settings=self.path.parent/"agents.json"
        saved=json.loads(settings.read_text()) if settings.exists() else {}
        roster=saved.get("roster",{"solver-1":""})
        if not solver.startswith("solver-") or solver not in roster or not task.strip() or len(task)>4096:
            raise ValueError("Choose a saved solver slot and supply a task")
        targets=assigned_targets(task)
        if not targets:
            raise ValueError("Include the target function, for example func_0000B310")
        catalog=self.path.parent/"project.sqlite"
        if catalog.exists():
            with closing(sqlite3.connect(catalog.as_uri()+"?mode=ro",uri=True)) as data:
                for fn in targets:
                    if not data.execute("SELECT 1 FROM symbols WHERE name=?",(fn,)).fetchone():
                        raise ValueError(f"Unknown target {fn}")
        with closing(self.connect()) as db,db:
            cursor=db.execute("""INSERT INTO jobs VALUES(?,?,'queued','') ON CONFLICT(solver)
                DO UPDATE SET task=excluded.task,state='queued',result='' WHERE jobs.state='done'""",(solver,task))
            if not cursor.rowcount:
                raise ValueError("Solver already has an unfinished assignment")
        return {"solver":solver,"task":task}

    def pick_open(self,project,solvers,*,supply=None,total_slots=None,solver_modes=None):
        """Reserve one distinct open map function for each idle solver in one transaction."""
        from .c_matches import names as matched_names
        c_matched = matched_names(project.root)
        blocked = project.tooler.pending_functions()
        limit=self.session_limit()
        status=project.status()
        names=_web_function_names()
        modes = dict(solver_modes or {})
        # Prioritize open replay fixtures, then short bodies with a known return boundary.
        candidates=[(n,None) for n in names if n in status and status[n]["status"]=="open"]
        if supply is None:
            from .inventory import refresh
            refresh(self,project)
        from . import library
        catalog=(project.root/"c-matches.sqlite").exists()
        families={}
        holds=set()
        fail_counts: dict[str, int] = {}
        last_fail_detail: dict[str, str] = {}
        if catalog:
            if not (project.root/"project.sqlite").exists():
                library.sync(project)
            families=supply.families if supply else library.eligible(project.root)
            with closing(library.connect(project.root)) as store, store:
                active_rel=project.tooler.active()
                holds={r[0] for r in store.execute("SELECT name FROM holds WHERE reason='pause' AND release IS ?",(active_rel,))}
                # Track failed-attempt counts + latest failure reason on current revisions for Hard/Holds Specialists.
                open_set={n for n,_ in candidates if n in status}
                if open_set:
                    for fn,rev,fails,detail in store.execute(
                        """SELECT name,revision,count(*),max(json_extract(result,'$.detail')) FROM builds
                           WHERE verdict NOT IN ('replay_passed','binary_verified')
                           GROUP BY name,revision"""):
                        if fn in open_set and project.revision(fn)==rev:
                            fail_counts[fn] = int(fails or 0)
                            if detail:
                                last_fail_detail[fn] = str(detail).strip().splitlines()[-1][:140]
                            if fails >= 8 and fn not in holds:
                                holds.add(fn)
                                store.execute("INSERT OR REPLACE INTO holds VALUES(?,?,?)",(fn,"pause",active_rel))

        # Pre-compute open fixture metadata (sizes + kind/gen keys) OUTSIDE the SQLite write transaction
        # so BEGIN IMMEDIATE holds the lock for <2ms instead of blocking FixtureQueue & solvers on disk I/O!
        open_meta: dict[str, tuple[int, tuple | None]] = {}
        hard_meta: dict[str, int] = {}
        has_hard_slots = any(modes.get(s) == "hard" for s in solvers)
        pre_skip = blocked | holds
        for n, _ in candidates:
            if n in blocked:
                continue
            try:
                sz = project.profile(n)["size"]
                fp = project.root / "fixtures" / (n + ".json")
                if n in holds:
                    if has_hard_slots and fp.is_file():
                        hard_meta[n] = sz
                    continue
                fkey = None
                if fp.is_file():
                    sp = project.custom(n)
                    fkey = (sp.get("kind", "leaf"), sp.get("generation"))
                open_meta[n] = (sz, fkey)
                if has_hard_slots and fp.is_file() and (fail_counts.get(n, 0) >= 2 or (sz >= 768 and fail_counts.get(n, 0) >= 1)):
                    hard_meta[n] = sz
            except (OSError, ValueError):
                continue

        with closing(self.connect()) as db,db:
            if catalog and supply is None:
                candidates.extend((n,size) for n,size in db.execute(
                    """SELECT name,size FROM inventory_check WHERE kind IN ('leaf','caller')
                       ORDER BY CASE kind WHEN 'leaf' THEN 0 WHEN 'caller' THEN 1 ELSE 2 END,size,name""")
                    if n in families and n.startswith("func_") and n not in status and n not in c_matched)
            elif not catalog:
                inventory=json.loads((Path(__file__).parent/"web"/"functions.json").read_text())
                addresses=inventory["addresses"]
                from .inventory import classify
                from capstone import Cs,CS_ARCH_X86,CS_MODE_64
                decoder=Cs(CS_ARCH_X86,CS_MODE_64)
                for i,addr in enumerate(addresses[:-1]):
                    size=addresses[i+1]-addr
                    if size<=64 and names[i].startswith("func_") and names[i] not in status:
                        kind,_,extent=classify(decoder,project.data,addr,size)
                        if kind in ("body","caller"):
                            candidates.append((names[i],extent))
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS deferred(function TEXT PRIMARY KEY)")
            non_c_excluded={r[0] for r in db.execute("SELECT function FROM deferred")}
            non_c_excluded.update(blocked | holds)
            busy=set()
            for row in db.execute("SELECT * FROM jobs WHERE state!='done'"):
                busy.add(row["solver"])
                non_c_excluded.update(re.findall(r"\b\w+\b",row["task"]))
            if db.execute("SELECT 1 FROM sqlite_master WHERE name='duet_claims'").fetchone():
                non_c_excluded.update(
                    r[0] for r in db.execute("SELECT function FROM duet_claims WHERE status='claimed'").fetchall()
                )
            db.execute("CREATE TABLE IF NOT EXISTS dispatch_order(function TEXT PRIMARY KEY, sequence INTEGER)")
            prior = dict(db.execute("SELECT function,sequence FROM dispatch_order"))
            sequence = max(prior.values(), default=0)
            db.execute("CREATE TABLE IF NOT EXISTS polish(root TEXT PRIMARY KEY)")
            non_c_excluded.update(r[0] for r in db.execute("SELECT root FROM polish"))
            excluded = non_c_excluded | c_matched
            available=[(n,size) for n,size in candidates if n not in excluded]
            impact={}
            if catalog and supply is None:
                from .routing import dependency_scores
                solved={n for n,s in status.items() if s["status"]=="verified"}|c_matched
                # The emulated judge can also prove bodies outside the native leaf subset.
                extra={n:size for n,size in db.execute("SELECT name,size FROM inventory_check WHERE kind='body'")
                       if n.startswith("func_") and n not in excluded and n not in status}
                active={n for n,_ in available}
                impact=dependency_scores(project.root,active|extra.keys(),blocked,solved,roots=active|blocked)
                available.extend(extra.items())
            # Fast in-memory selection from pre-loaded open_meta (zero disk I/O inside BEGIN IMMEDIATE!)
            if supply:
                impact=supply.impact
                available=[(n,open_meta[n][0]) for n,_ in available if n not in excluded and n in open_meta]
                available.sort(key=lambda pair:(prior.get(pair[0],0),-impact.get(pair[0],0),pair[1],pair[0]))
            elif catalog:
                from .dispatch import screen
                available=screen(project,db,available,impact,prior,families,len(set(solvers)-busy))
            else:
                available.sort(key=lambda item:(prior.get(item[0],0),-impact.get(item[0],0)))

            # Phase 2: Once ALL non-C open fixtures are exhausted, automatically dispatch open C-matched fixtures
            # so solvers convert remaining C functions using rust_c_donors!
            c_conversion_mode = False
            if not available and catalog and c_matched:
                c_open = [
                    (n, open_meta[n][0])
                    for n in names
                    if n in c_matched and n not in non_c_excluded and n in open_meta and open_meta[n][1] is not None
                ]
                if c_open:
                    c_open.sort(key=lambda pair: (prior.get(pair[0], 0), pair[1] or 0, pair[0]))
                    available = c_open
                    c_conversion_mode = True
            polish = iter([r[0] for r in db.execute("SELECT root FROM polish ORDER BY rowid")
                           if r[0] not in blocked and r[0] not in {word for j in db.execute("SELECT task FROM jobs WHERE state!='done'")
                                           for word in j[0].split()}])
            has_rq = bool(db.execute("SELECT 1 FROM sqlite_master WHERE name='readability_queue'").fetchone())
            active_jobs = db.execute("SELECT solver, task FROM jobs WHERE state!='done'").fetchall()
            in_flight_syms = {word for (_slv, t) in active_jobs for word in (t or "").split()}
            active_polish_count = sum(
                1 for (_slv, t) in active_jobs if (t or "").startswith("Refactor verified Rust function ")
            )
            all_known_slots = {r[0] for r in db.execute("SELECT solver FROM jobs").fetchall()} | set(solvers)
            effective_total_slots = int(total_slots) if total_slots is not None else len(all_known_slots)

            # Mid-run polish/rename split: once verified Rust coverage reaches >= 75% (DECOMP_POLISH_START_PCT),
            # peel off up to 2 solvers (DECOMP_POLISH_SOLVERS) to continuously refactor & semantically rename
            # verified functions while the remaining solvers keep pushing conversions to 100%.
            verified_cnt = sum(1 for n in names if status.get(n, {}).get("status") == "verified")
            verified_pct = 100.0 * verified_cnt / max(1, len(names))
            try:
                polish_start_pct = float(os.getenv("DECOMP_POLISH_START_PCT", "75"))
            except ValueError:
                polish_start_pct = 75.0
            try:
                polish_target = max(0, int(os.getenv("DECOMP_POLISH_SOLVERS", "2")))
            except ValueError:
                polish_target = 2
            early_polish_enabled = (
                has_rq
                and polish_target > 0
                and verified_pct >= polish_start_pct
                and effective_total_slots >= polish_target + 2
            )

            def _dispatch_polish_refactor(slot_name: str, *, max_prio: float | None = None) -> str | None:
                if not has_rq:
                    return None
                if max_prio is not None:
                    rcands = db.execute(
                        "SELECT function, score, reason FROM readability_queue "
                        "WHERE status='pending' AND priority < ? "
                        "ORDER BY priority DESC, score ASC LIMIT 12",
                        (max_prio,),
                    ).fetchall()
                else:
                    rcands = db.execute(
                        "SELECT function, score, reason FROM readability_queue "
                        "WHERE status='pending' ORDER BY priority DESC, score ASC LIMIT 12"
                    ).fetchall()
                rcands = [c for c in rcands if c[0] not in in_flight_syms]
                if not rcands:
                    return None
                rfn, rscore, rreason = rcands[0]
                sz_map = {}
                try:
                    sz_map = {
                        r[0]: int(r[1] or 0)
                        for r in db.execute(
                            "SELECT name, size FROM inventory_check WHERE name IN ("
                            + ",".join("?" for _ in rcands)
                            + ")",
                            [c[0] for c in rcands],
                        ).fetchall()
                    }
                except sqlite3.Error:
                    pass
                batch_fns = [rfn]
                batch_sz = sz_map.get(rfn, 512)
                if batch_sz <= 512 and limit > 1:
                    for ofn, _osc, _orea in rcands[1:]:
                        if len(batch_fns) >= limit:
                            break
                        osz = sz_map.get(ofn, 512)
                        if osz <= 512 and batch_sz + osz <= 1024:
                            batch_fns.append(ofn)
                            batch_sz += osz
                rtask = (
                    f"Refactor verified Rust function {rfn} for code readability and semantic naming "
                    f"(current readability score {rscore}/100; issues: {rreason}). "
                    + (f"Related targets: {' '.join(batch_fns[1:])}. " if len(batch_fns) > 1 else "")
                    + f"Inspect each current verified source, retail assembly, `rodata_strings`, `callee_names`, and `field_evidence`. "
                    f"Give each a descriptive snake_case function name via `#[export_name = \"func_XXXXXXXX\"] pub unsafe extern \"C\" fn <descriptive_name>(...)` "
                    f"(plus `#[allow(unused_imports)] use <descriptive_name> as func_XXXXXXXX;` and `// @module: <subsystem>`), "
                    f"add concise `///` doc comments explaining its purpose and parameters, and rename all parameters, local variables, "
                    f"and struct fields into clear meaningful names while preserving exact ABI and behavior. "
                    f"Verify each with rust_verify so replay passes with zero behavioral changes."
                )
                db.execute("INSERT OR REPLACE INTO jobs VALUES(?,?,'queued','')", (slot_name, rtask))
                for bfn in batch_fns:
                    db.execute("UPDATE readability_queue SET status='done' WHERE function=?", (bfn,))
                    in_flight_syms.add(bfn)
                return rfn

            free_solvers = [s for s in solvers if s not in busy]
            # Build dedicated Hard & Holds Specialist pool (paused holds first, then multi-attempt hard open fixtures)
            hard_pool: list[tuple[str, int, bool, int]] = []
            if has_hard_slots and hard_meta:
                db.execute("CREATE TABLE IF NOT EXISTS hard_attempts(function TEXT PRIMARY KEY, tries INTEGER, last_at REAL)")
                hard_hist = {r[0]: (int(r[1] or 0), float(r[2] or 0.0)) for r in db.execute("SELECT function, tries, last_at FROM hard_attempts").fetchall()}
                deferred_set = {r[0] for r in db.execute("SELECT function FROM deferred")}
                hard_skip = deferred_set | blocked | in_flight_syms
                if db.execute("SELECT 1 FROM sqlite_master WHERE name='duet_claims'").fetchone():
                    hard_skip.update(r[0] for r in db.execute("SELECT function FROM duet_claims WHERE status='claimed'").fetchall())
                for hfn, hsz in hard_meta.items():
                    if hfn in hard_skip:
                        continue
                    is_held = hfn in holds
                    tries, last_at = hard_hist.get(hfn, (0, 0.0))
                    # Avoid immediately re-spinning the exact same held function if a specialist just tried it (<20 min)
                    if tries > 0 and (time.time() - last_at) < 1200:
                        continue
                    hard_pool.append((hfn, hsz, is_held, tries))
                # Round-robin least-retried specialists first, paused holds prioritized over non-held multi-attempt, then higher fail count
                hard_pool.sort(key=lambda t: (t[3], 0 if t[2] else 1, -fail_counts.get(t[0], 0), t[1], t[0]))

            result={}
            for idx, solver in enumerate(free_solvers):
                if modes.get(solver) == "hard":
                    # Hard & Holds Specialist: ONLY takes paused holds & multi-attempt hard functions (1 per session)
                    if not hard_pool:
                        continue
                    hfn, hsz, is_held, prev_tries = hard_pool.pop(0)
                    fails = fail_counts.get(hfn, 0)
                    last_err = last_fail_detail.get(hfn, "")
                    tag = "paused hold" if is_held else f"{fails} failed attempts"
                    task = (
                        f"Solve difficult / held function {hfn} ({hsz} bytes; {tag}"
                        + (f"; last failure: {last_err}" if last_err else "")
                        + "). Carefully analyze the prior failing build(s), retail assembly, ABI, SIMD/float edge cases, "
                        "and mock callee contracts before submitting genuine Rust 2021 via rust_verify. "
                        "If the fixture itself has an unfixable mock/signature bug, record the exact root cause in rust_finish_assignment."
                    )
                    db.execute("INSERT OR REPLACE INTO jobs VALUES(?,?,'queued','')", (solver, task))
                    db.execute(
                        "INSERT INTO hard_attempts(function, tries, last_at) VALUES(?, 1, ?) "
                        "ON CONFLICT(function) DO UPDATE SET tries=tries+1, last_at=excluded.last_at",
                        (hfn, time.time()),
                    )
                    in_flight_syms.add(hfn)
                    # Remove from standard available list so a standard solver can't double-claim it in the same tick
                    available = [(a, b) for (a, b) in available if a != hfn]
                    result[solver] = hfn
                    continue
                rem_free = len(free_solvers) - idx
                root = next(polish,None)
                if root:
                    task = (f"Polish subsystem {root} using rust_c_donors for the root and its callees. "
                            "Translate the related matched C routines into Rust. Verify each replacement and "
                            "replay the tree, checking observable call order, returns and final state. "
                            "Report verification evidence and remaining original calls.")
                    db.execute("INSERT OR REPLACE INTO jobs VALUES(?,?,'queued','')",(solver,task))
                    db.execute("DELETE FROM polish WHERE root=?",(root,))
                    result[solver]=root
                    continue
                # Front of queue: dispatch critical correctness/concurrency/ABI/raw-asm audit fixes (priority >= 190) immediately!
                # Batch up to `limit` small audit items (<= 1024 combined bytes) to cut Codex startup overhead 2-3x!
                if has_rq:
                    crit_cands = [
                        cand for cand in db.execute(
                            "SELECT function, score, reason FROM readability_queue "
                            "WHERE status='pending' AND priority >= 190 "
                            "ORDER BY priority DESC, score ASC, function ASC LIMIT 32"
                        ).fetchall()
                        if cand[0] not in in_flight_syms
                    ]
                    if crit_cands:
                        rfn, _rscore, rreason = crit_cands[0]
                        sz_map = {}
                        try:
                            sz_map = {
                                r[0]: int(r[1] or 0)
                                for r in db.execute(
                                    "SELECT name, size FROM inventory_check WHERE name IN ("
                                    + ",".join("?" for _ in crit_cands[:12])
                                    + ")",
                                    [c[0] for c in crit_cands[:12]],
                                ).fetchall()
                            }
                        except sqlite3.Error:
                            pass
                        batch_fns = [rfn]
                        batch_reasons = [f"{rfn}: {rreason}"]
                        batch_sz = sz_map.get(rfn, 512)
                        if batch_sz <= 512 and limit > 1:
                            for ofn, _osc, orea in crit_cands[1:]:
                                if len(batch_fns) >= limit:
                                    break
                                osz = sz_map.get(ofn, 512)
                                if osz <= 512 and batch_sz + osz <= 1024:
                                    batch_fns.append(ofn)
                                    batch_reasons.append(f"{ofn}: {orea}")
                                    batch_sz += osz
                        task = (
                            f"Fix audit finding in verified Rust function {rfn} ({rreason}). "
                            + (f"Related audit targets: {' '.join(batch_fns[1:])} ({'; '.join(batch_reasons[1:])}). " if len(batch_fns) > 1 else "")
                            + f"Inspect `previous`/`prior_pass` (or call rust_saved_source) and retail assembly, "
                            f"write genuine Rust 2021 (NO naked_asm!, global_asm!, or multi-line asm!; use core::arch::x86_64 intrinsics and core::sync::atomic) "
                            f"fixing the exact defect while preserving exact exported C ABI, "
                            f"and verify each target with rust_verify so replay and post-compile concurrency/ABI/raw-asm gates pass."
                        )
                        db.execute("INSERT OR REPLACE INTO jobs VALUES(?,?,'queued','')", (solver, task))
                        for bfn in batch_fns:
                            db.execute("UPDATE readability_queue SET status='done' WHERE function=?", (bfn,))
                            in_flight_syms.add(bfn)
                        result[solver] = rfn
                        continue
                # Early polish/rename reserve (>= 75% verified): reserve the tail `polish_target` (default 2)
                # slots for continuous readability & semantic naming while earlier slots push conversions to 100%.
                need_polish = max(0, polish_target - active_polish_count) if early_polish_enabled else 0
                if need_polish > 0 and (not available or rem_free <= need_polish):
                    pfn = _dispatch_polish_refactor(solver, max_prio=190.0)
                    if pfn:
                        active_polish_count += 1
                        result[solver] = pfn
                        continue
                if not available:
                    # Phase 3: Full-team replay-gated readability & semantic naming queue (once conversions are exhausted)
                    pfn = _dispatch_polish_refactor(solver)
                    if pfn:
                        active_polish_count += 1
                        result[solver] = pfn
                        continue
                    # Phase 4A: Native Windows Subsystem-level rewrites (whole-subsystem ownership in bottom-up tier order)
                    has_subq = db.execute("SELECT 1 FROM sqlite_master WHERE name='win_subsystem_queue'").fetchone()
                    if has_subq:
                        from . import windows_vulkan_port as _wvp
                        all_srows = db.execute(
                            "SELECT subsystem, tier, boundary_count, internal_count, prx_summary, goal, status "
                            "FROM win_subsystem_queue ORDER BY tier ASC, subsystem ASC"
                        ).fetchall()
                        status_by_sub = {r[0]: r[6] for r in all_srows}
                        picked_sub = None
                        for sr in all_srows:
                            if sr[6] != "pending":
                                continue
                            deps = (_wvp.SUBSYSTEM_BY_NAME.get(sr[0]) or {}).get("deps", [])
                            if all(status_by_sub.get(d, "complete") == "complete" for d in deps):
                                picked_sub = sr
                                break
                        if picked_sub:
                            sname, stier, bcnt, icnt, prx_s, sgoal, _ = picked_sub
                            task = (
                                f"Rewrite Windows subsystem {sname} (tier {stier}) as a clean native Windows x86-64 + Vulkan Rust module. "
                                f"Goal: {sgoal} "
                                f"Scope: {bcnt} boundary exports (preserve exact `extern \"sysv64\"` ABI), "
                                f"{icnt} internal PS4 helpers (free to redesign/delete). "
                                + (f"PS4 PRX imports replaced: {prx_s}. " if prx_s else "")
                                + "Use rust_subsys_overview, rust_subsys_read, and rust_subsys_write_and_test "
                                "(with comprehensive #[test] behavioral tests) in the separate Windows/Vulkan workspace."
                            )
                            db.execute("INSERT OR REPLACE INTO jobs VALUES(?,?,'queued','')", (solver, task))
                            db.execute("UPDATE win_subsystem_queue SET status='in_progress' WHERE subsystem=?", (sname,))
                            result[solver] = f"subsys:{sname}"
                            continue
                    # Phase 4B: Legacy per-function Windows x86-64 + Vulkan rewrite queue (fallback)
                    has_wvq = db.execute("SELECT 1 FROM sqlite_master WHERE name='win_vulkan_queue'").fetchone()
                    wrow = (
                        db.execute(
                            "SELECT function, domain, prx_calls, target_file, reasons FROM win_vulkan_queue "
                            "WHERE status='pending' ORDER BY priority DESC, function ASC LIMIT 1"
                        ).fetchone()
                        if has_wvq
                        else None
                    )
                    if wrow:
                        wfn, wdom, wprx, wfile, wreasons = wrow
                        domain_guidance = {
                            "memory_management": (
                                "Replace PS4 Onion/Garlic/Direct/Flexible memory allocations and raw memory management "
                                "with `crate::platform::memory::WindowsMemoryManager` (Win32 VirtualAlloc + Vulkan "
                                "HostVisible/DeviceLocal memory domains)."
                            ),
                            "graphics_vulkan": (
                                "Replace PS4 libSceGnmDriver / PM4 command packets / libSceVideoOut graphics pipeline "
                                "and presentation calls with `crate::platform::vulkan_gfx::VulkanRenderer` "
                                "(Vulkan pipelines, render passes, command buffers, descriptor sets, swapchain)."
                            ),
                            "cpu_threading": (
                                "Replace PS4 scePthread / Equeue / EventFlag / Sema / Jaguar affinity / %fs TLS / "
                                "inline asm! with `crate::platform::cpu_win64::Win64CpuRuntime` (native Windows threads, "
                                "QPC timers, thread_local!, portable Rust atomics and core::arch::x86_64 SIMD)."
                            ),
                        }.get(
                            wdom,
                            "Replace PS4 OS PRX calls with `crate::platform::os_shims` Windows equivalents.",
                        )
                        task = (
                            f"Rewrite Windows/Vulkan {wdom} function {wfn} in the separate Windows/Vulkan workspace "
                            f"({wfile}). Do NOT modify the PS4 verified source or runs. "
                            f"Domain guidance: {domain_guidance} "
                            + (f"PS4 PRX calls: {wprx}. " if wprx else "")
                            + (f"Triggers: {wreasons}. " if wreasons else "")
                            + f"Keep the `extern \"sysv64\"` signature compatible with portable callers and ensure "
                            f"the separate Windows/Vulkan crate compiles cleanly with rustc."
                        )
                        db.execute("INSERT OR REPLACE INTO jobs VALUES(?,?,'queued','')", (solver, task))
                        db.execute("UPDATE win_vulkan_queue SET status='done' WHERE function=?", (wfn,))
                        result[solver] = wfn
                        continue
                    break
                name,size=available.pop(0)
                if c_conversion_mode:
                    task=(f"Convert matched C function {name} to Rust and verify against its retail replay. "
                          f"Use the supplied byte-matched C source in `donors`"
                          + (f" ({size} bytes)" if size else "")
                          + ", translate it faithfully to Rust matching the fixture ABI, and verify via rust_verify.")
                else:
                    task=f"Rebuild and verify {name} against its retail replay."
                    if size: task+=f" Inspect its {size}-byte body and use the supplied fixture route."
                    if impact.get(name): task+=f" Dependency of {impact[name]} open or blocked callers."
                db.execute("INSERT OR REPLACE INTO jobs VALUES(?,?,'queued','')",(solver,task))
                batch=[name]
                batch_bytes=size or 0
                remaining_idle=sum(1 for s in solvers[solvers.index(solver)+1:] if s not in busy)
                if size and size<=128 and name in families:
                    for other,length in available[:]:
                        if len(batch)>=limit or len(available)<=remaining_idle:
                            break
                        if length and length<=128 and families.get(other)==families[name]:
                            batch.append(other)
                            batch_bytes+=length
                            available.remove((other,length))
                # Also batch modest already-registered fixtures to amortize session startup overhead.
                def _fix_key(fn):
                    if fn in open_meta:
                        return open_meta[fn][1]
                    fp=project.root/"fixtures"/(fn+".json")
                    if not fp.is_file():
                        return None
                    try:
                        sp=project.custom(fn)
                        return (sp.get("kind","leaf"),sp.get("generation"))
                    except (OSError,ValueError):
                        return None
                base_key=_fix_key(name)
                if base_key is not None and batch_bytes<=512 and len(batch)<limit:
                    for pass_same in (True,False):
                        for other,length in available[:]:
                            if len(batch)>=limit or len(available)<=remaining_idle:
                                break
                            if not length or length>384 or batch_bytes+length>1024:
                                continue
                            okey=_fix_key(other)
                            if okey is None or (pass_same and okey!=base_key):
                                continue
                            batch.append(other)
                            batch_bytes+=length
                            available.remove((other,length))
                if len(batch)>1:
                    task+=" Related targets: "+" ".join(batch[1:])
                    db.execute("UPDATE jobs SET task=? WHERE solver=?",(task,solver))
                for target in batch:
                    sequence += 1
                    db.execute("INSERT OR REPLACE INTO dispatch_order VALUES(?,?)", (target, sequence))
                result[solver]=name
        return result

    def take_assignment(self,solver: str):
        """Claim or resume your slot's assignment."""
        with closing(self.connect()) as db,db:
            db.execute("UPDATE jobs SET state='working' WHERE solver=? AND state='queued'",(solver,))
            row=db.execute("SELECT * FROM jobs WHERE solver=? AND state='working'",(solver,)).fetchone()
            return dict(row) if row else {}

    def finish_slice(self,solver,result,targets):
        """Atomically release only the slice the app supplied to this process."""
        if not result.strip():
            raise ValueError("Supply the result")
        with closing(self.connect()) as db,db:
            db.execute("BEGIN IMMEDIATE")
            row=db.execute("SELECT task FROM jobs WHERE solver=? AND state='working'",(solver,)).fetchone()
            if not row or assigned_targets(row["task"])[:len(targets)]!=targets:
                raise ValueError("Assignment changed")
            remaining=assigned_targets(row["task"])[len(targets):]
            if remaining:
                task=re.sub(r"\bfunc_([a-fA-F0-9]{8})\b",lambda m:
                            m[0] if "func_"+m[1].upper() in remaining else "[previous target]",row["task"])
                if task.startswith("Rebuild and verify "):
                    task=f"Rebuild and verify {remaining[0]} against its retail replay."
                    if len(remaining)>1:
                        task+=" Related targets: "+" ".join(remaining[1:])
                elif task.startswith("Convert matched C function "):
                    task=(f"Convert matched C function {remaining[0]} to Rust and verify against its retail replay. "
                          f"Use the supplied byte-matched C source in `donors`, "
                          "translate it faithfully to Rust matching the fixture ABI, and verify via rust_verify.")
                    if len(remaining)>1:
                        task+=" Related targets: "+" ".join(remaining[1:])
                db.execute("UPDATE jobs SET task=?,state='queued',result=? WHERE solver=?",(task,result,solver))
                return {"solver":solver,"state":"queued","remaining":len(remaining)}
            db.execute("UPDATE jobs SET state='done',result=? WHERE solver=?",(result,solver))
            return {"solver":solver,"state":"done"}

    def finish_assignment(self,solver: str,result: str):
        """Send the orchestrator the replay verdict or concrete blocker."""
        if not result.strip(): raise ValueError("Supply the result")
        with closing(self.connect()) as db,db:
            if not db.execute("UPDATE jobs SET state='done',result=? WHERE solver=? AND state='working'",(result,solver)).rowcount:
                raise ValueError("No working assignment")
        return {"solver":solver,"state":"done"}

    def clear_solver(self, solver: str, reason: str = "Solver cleared or removed") -> dict:
        """Clear a solver's queued/working assignment and return any claimed polish/audit/Windows
        work back to pending queues so other active solvers can pick it up immediately."""
        released_targets: list[str] = []
        had_active = False
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT task, state FROM jobs WHERE solver=?", (solver,)).fetchone()
            if row:
                task = row["task"] or ""
                state = row["state"] or ""
                if state != "done":
                    had_active = True
                    released_targets = assigned_targets(task)
                    has_rq = bool(db.execute("SELECT 1 FROM sqlite_master WHERE name='readability_queue'").fetchone())
                    has_sn = bool(db.execute("SELECT 1 FROM sqlite_master WHERE name='symbol_names'").fetchone())
                    if has_rq and released_targets:
                        if task.startswith("Refactor verified Rust function "):
                            named = {r[0] for r in db.execute("SELECT function FROM symbol_names").fetchall()} if has_sn else set()
                            for fn in released_targets:
                                if fn not in named:
                                    db.execute(
                                        "UPDATE readability_queue SET status='pending' WHERE function=? AND status='done' AND priority < 190",
                                        (fn,),
                                    )
                        elif task.startswith("Fix audit finding "):
                            for fn in released_targets:
                                db.execute(
                                    "UPDATE readability_queue SET status='pending' WHERE function=? AND status='done' AND priority >= 190",
                                    (fn,),
                                )
                    if task.startswith("Rewrite Windows subsystem "):
                        m_sub = re.match(r"Rewrite Windows subsystem\s+([A-Za-z0-9_]+)\b", task)
                        if m_sub and db.execute("SELECT 1 FROM sqlite_master WHERE name='win_subsystem_queue'").fetchone():
                            db.execute(
                                "UPDATE win_subsystem_queue SET status='pending' WHERE subsystem=? AND status='in_progress'",
                                (m_sub.group(1),),
                            )
                    elif task.startswith("Rewrite Windows/Vulkan ") and released_targets:
                        if db.execute("SELECT 1 FROM sqlite_master WHERE name='win_vulkan_queue'").fetchone():
                            for fn in released_targets:
                                db.execute(
                                    "UPDATE win_vulkan_queue SET status='pending' WHERE function=? AND status='done'",
                                    (fn,),
                                )
                db.execute("DELETE FROM jobs WHERE solver=?", (solver,))
        return {"solver": solver, "cleared": had_active, "targets": released_targets, "reason": reason}
