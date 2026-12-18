"""Local admission before Tooler escalation. Failed contracts never earn a verdict."""
from concurrent.futures import FIRST_COMPLETED, wait
from contextlib import closing
from pathlib import Path
import hashlib
import json
import os
import sqlite3
import threading
import time

from . import acceleration,cegar_harness,dispatch,elf_image,gen10_synth,gen11_synth,gen12_synth,gen13_synth,gen14_synth,gen15_synth,gen7_synth,gen8_synth,gen9_synth,general_synth,layout_runner,preflight_queue,ps4_nids,replay_runtime,synth_v2 as engine,synth_v3 as extended,synth_v4 as paths,universal_binary

_SYNTH_PLAN_LOCK = threading.Lock()

def version():
    digest=hashlib.sha256()
    seen=set()
    for module in (replay_runtime,cegar_harness,gen15_synth,*gen15_synth.modules,paths,*paths.modules):
        path=Path(module.__file__).resolve()
        if path in seen:continue
        seen.add(path)
        digest.update(path.read_bytes())
    return digest.hexdigest()

def setup(db):
    db.execute("""CREATE TABLE IF NOT EXISTS synthesis(
        name TEXT PRIMARY KEY, stamp TEXT, strategy TEXT, revision TEXT, reason TEXT, checked REAL)""")

def reserved(project):
    with closing(project.tooler.db()) as db:
        protected=set()
        for ticket,payload,stage in db.execute("SELECT id,payload,stage FROM ticket WHERE stage IN ('queued','claimed','tested')"):
            case=json.loads(payload)
            if case.get('method')!='preflight' or stage!='queued':
                protected.add(case['manifest']['function'])
                if stage=="tested" or (stage=="claimed" and case.get("category") not in ("Unsupported loop or indirect jump","Unproven virtual receiver or slot")):protected.update(n for n,_ in preflight_queue.members(db,ticket))
        return protected

def _general_plan(data,n,size=None):
    with _SYNTH_PLAN_LOCK:
        if data[:4] != b"\x7fELF":
            return gen15_synth.plan(data,n,size)
        if size is not None and size > general_synth.MAX_ROOT_SIZE:
            try:return gen15_synth.plan(data,n,size)
            except ValueError as exc:
                if 'disagrees with ELF boundary' in str(exc):
                    return gen15_synth.plan(data,n,None)
                raise
        try:return general_synth.plan(data,n,size)
        except KeyError:
            return cegar_harness.plan(data,n,size)
        except ValueError as exc:
            msg=str(exc)
            if size is not None and 'disagrees with ELF boundary' in msg:
                try:return general_synth.plan(data,n,None)
                except ValueError as exc2:
                    if 'too large' in str(exc2).lower() or 'too many mocked' in str(exc2).lower():
                        return gen15_synth.plan(data,n,None)
                    raise
            if 'too large' in msg.lower() or 'too many mocked' in msg.lower():
                return gen15_synth.plan(data,n,size)
            if 'incomplete instruction decode' in msg.lower():
                return cegar_harness.plan(data,n,size)
            raise

def candidate(project,n,size=None):
    if not getattr(project,'is_second_son',True):
        try:return _general_plan(project.data,n,size),None
        except (ValueError,KeyError,TypeError,IndexError,OverflowError,StopIteration) as exc:
            return None,(str(exc)[:160] or type(exc).__name__)
    try:return engine.plan(project.data,n,size),None
    except (ValueError,KeyError,TypeError,IndexError,OverflowError) as exc:
        try:return extended.plan(project.data,n,size),None
        except (ValueError,KeyError,TypeError,IndexError,OverflowError) as why:
            try:return paths.plan(project.data,n,size),None
            except (ValueError,KeyError,TypeError,IndexError,OverflowError,StopIteration):pass
            try:return _general_plan(project.data,n,size),None
            except (ValueError,KeyError,TypeError,IndexError,OverflowError,StopIteration) as gexc:
                reason=str(gexc) or (str(exc) if str(exc) in ("Unknown dependency","Unknown indirect contract") else str(why))
                return None,reason[:160] or type(gexc).__name__

def _runner_for(spec):
    gen=spec.get('generation')
    if gen==17:
        from . import gen17_runner
        return gen17_runner
    if gen==16:return replay_runtime
    if gen==15:return gen15_synth
    if gen==14:return gen14_synth
    if gen==13:return gen13_synth
    if gen==12:return gen12_synth
    if gen==11:return gen11_synth
    if gen==10:return gen10_synth
    if gen==9:return gen9_synth
    if gen==8:return gen8_synth
    if gen==7:return gen7_synth
    if gen==6:return general_synth
    if gen==5:return layout_runner
    if gen==4:return paths
    if gen==3:return extended
    return engine

def _has_ps4_mem_intrinsic(image, spec):
    nid_imports = gen9_synth.resolve_all_ps4_imports(image)
    if not nid_imports:
        return False
    mocks = spec.get("contract", {}).get("mock_callees", {})
    return any(nid_imports.get(m.get("address")) in gen9_synth.ALL_GEN9_INTRINSICS for m in mocks.values())

def _has_gen10_intrinsic(image, spec):
    nid_imports = gen10_synth.resolve_gen10_ps4_imports(image)
    if not nid_imports:
        return False
    mocks = spec.get("contract", {}).get("mock_callees", {})
    return any(nid_imports.get(m.get("address")) in gen10_synth.EXTRA_GEN10_SYMBOLS for m in mocks.values())

def _has_overlapping_mock(spec):
    lo = spec.get("address", 0)
    hi = lo + (spec.get("size") or 0)
    mocks = spec.get("contract", {}).get("mock_callees", {})
    return any(lo <= m.get("address", -1) < hi for m in mocks.values())

def _register_cegar(project, n, spec):
    from . import gen17_runner
    orig_fm = tuple(spec.get("contract", {}).get("force_mock", ()))
    direct_callees = set(cegar_harness._extract_direct_call_names(project.data, n, spec.get("code_size") or spec.get("size")))
    callees = tuple(sorted(set(orig_fm) | {k for k in spec.get("routines", {}) if k != n} | direct_callees))
    direct_force_mock = bool(
        orig_fm
        or (callees and ((spec.get("size") or 0) > 256 or len(callees) >= 2))
    )

    def _reg_with_promo(sp):
        runner = gen17_runner if sp.get("generation") == 17 else replay_runtime
        try:
            return project.register(n, sp, runner)["revision"]
        except ValueError as exc:
            msg = str(exc)
            if sp.get("generation") != 17 and ("Oversize memset" in msg or "Unsupported VEX" in msg):
                sp17 = dict(sp, generation=17)
                return project.register(n, sp17, gen17_runner)["revision"]
            raise

    try:
        with _SYNTH_PLAN_LOCK:
            spec16 = cegar_harness.plan(project.data, n, spec.get("size"), force_mock=callees if direct_force_mock else ())
        return _reg_with_promo(spec16), None
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, IndexError, OverflowError, StopIteration) as exc:
        err = (str(exc).strip().splitlines() or ["CEGAR harness declined"])[-1][:220]
        if (
            not direct_force_mock
            and not (project.root / "fixtures" / (n + ".json")).exists()
            and callees
        ):
            try:
                with _SYNTH_PLAN_LOCK:
                    spec16m = cegar_harness.plan(project.data, n, spec.get("size"), force_mock=callees)
                return _reg_with_promo(spec16m), None
            except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, IndexError, OverflowError, StopIteration) as exc2:
                err = (str(exc2).strip().splitlines() or [err])[-1][:220]
        return None, err

def _register_gen15(project, n, spec):
    orig_fm = tuple(spec.get("contract", {}).get("force_mock", ()))
    callees = tuple(sorted(set(orig_fm) | {k for k in spec.get("routines", {}) if k != n}))
    direct_force_mock = bool(
        orig_fm
        or (callees and ((spec.get("size") or 0) > 512 or len(callees) >= 4))
    )
    try:
        with _SYNTH_PLAN_LOCK:
            spec15 = gen15_synth.plan(project.data, n, spec.get("size"), force_mock=callees if direct_force_mock else ())
        return project.register(n, spec15, gen15_synth)["revision"], None
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, IndexError, OverflowError, StopIteration) as exc:
        err = (str(exc).strip().splitlines() or ["Replay declined"])[-1][:220]
        if (
            not direct_force_mock
            and not (project.root / "fixtures" / (n + ".json")).exists()
            and callees
        ):
            try:
                with _SYNTH_PLAN_LOCK:
                    spec15m = gen15_synth.plan(project.data, n, spec.get("size"), force_mock=callees)
                return project.register(n, spec15m, gen15_synth)["revision"], None
            except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, IndexError, OverflowError, StopIteration) as exc2:
                err = (str(exc2).strip().splitlines() or [err])[-1][:220]
        return None, err

def _register_gen14(project, n, spec):
    callees = tuple(sorted(k for k in spec.get("routines", {}) if k != n))
    direct_force_mock = bool(
        callees
        and not spec.get("contract", {}).get("force_mock")
        and ((spec.get("size") or 0) > 512 or len(callees) >= 4)
    )
    try:
        with _SYNTH_PLAN_LOCK:
            spec14 = gen14_synth.plan(project.data, n, spec.get("size"), force_mock=callees if direct_force_mock else ())
        return project.register(n, spec14, gen14_synth)["revision"], None
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, IndexError, OverflowError, StopIteration) as exc:
        err = (str(exc).strip().splitlines() or ["Replay declined"])[-1][:220]
        if (
            not direct_force_mock
            and not (project.root / "fixtures" / (n + ".json")).exists()
            and callees
            and not spec.get("contract", {}).get("force_mock")
        ):
            try:
                with _SYNTH_PLAN_LOCK:
                    spec14m = gen14_synth.plan(project.data, n, spec.get("size"), force_mock=callees)
                return project.register(n, spec14m, gen14_synth)["revision"], None
            except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, IndexError, OverflowError, StopIteration) as exc2:
                err = (str(exc2).strip().splitlines() or [err])[-1][:220]
        return None, err

def _register_gen13(project, n, spec):
    callees = tuple(sorted(k for k in spec.get("routines", {}) if k != n))
    direct_force_mock = bool(
        callees
        and not spec.get("contract", {}).get("force_mock")
        and ((spec.get("size") or 0) > 512 or len(callees) >= 4)
    )
    try:
        with _SYNTH_PLAN_LOCK:
            spec13 = gen13_synth.plan(project.data, n, spec.get("size"), force_mock=callees if direct_force_mock else ())
        return project.register(n, spec13, gen13_synth)["revision"], None
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, IndexError, OverflowError, StopIteration) as exc:
        err = (str(exc).strip().splitlines() or ["Replay declined"])[-1][:220]
        if (
            not direct_force_mock
            and not (project.root / "fixtures" / (n + ".json")).exists()
            and callees
            and not spec.get("contract", {}).get("force_mock")
        ):
            try:
                with _SYNTH_PLAN_LOCK:
                    spec13m = gen13_synth.plan(project.data, n, spec.get("size"), force_mock=callees)
                return project.register(n, spec13m, gen13_synth)["revision"], None
            except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, IndexError, OverflowError, StopIteration) as exc2:
                err = (str(exc2).strip().splitlines() or [err])[-1][:220]
        return None, err

def _register_gen12(project, n, spec):
    callees = tuple(sorted(k for k in spec.get("routines", {}) if k != n))
    direct_force_mock = bool(
        callees
        and not spec.get("contract", {}).get("force_mock")
        and ((spec.get("size") or 0) > 512 or len(callees) >= 4)
    )
    try:
        with _SYNTH_PLAN_LOCK:
            spec12 = gen12_synth.plan(project.data, n, spec.get("size"), force_mock=callees if direct_force_mock else ())
        return project.register(n, spec12, gen12_synth)["revision"], None
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, IndexError, OverflowError, StopIteration) as exc:
        err = (str(exc).strip().splitlines() or ["Replay declined"])[-1][:220]
        if (
            not direct_force_mock
            and not (project.root / "fixtures" / (n + ".json")).exists()
            and callees
            and not spec.get("contract", {}).get("force_mock")
        ):
            try:
                with _SYNTH_PLAN_LOCK:
                    spec12m = gen12_synth.plan(project.data, n, spec.get("size"), force_mock=callees)
                return project.register(n, spec12m, gen12_synth)["revision"], None
            except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, IndexError, OverflowError, StopIteration) as exc2:
                err = (str(exc2).strip().splitlines() or [err])[-1][:220]
        return None, err

def _register_gen11(project, n, spec):
    callees = tuple(sorted(k for k in spec.get("routines", {}) if k != n))
    direct_force_mock = bool(
        callees
        and not spec.get("contract", {}).get("force_mock")
        and ((spec.get("size") or 0) > 512 or len(callees) >= 4)
    )
    try:
        spec11 = gen11_synth.plan(project.data, n, spec.get("size"), force_mock=callees if direct_force_mock else ())
        return project.register(n, spec11, gen11_synth)["revision"], None
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, IndexError, OverflowError, StopIteration) as exc:
        err = (str(exc).strip().splitlines() or ["Replay declined"])[-1][:220]
        if (
            not direct_force_mock
            and not (project.root / "fixtures" / (n + ".json")).exists()
            and callees
            and not spec.get("contract", {}).get("force_mock")
        ):
            try:
                spec11m = gen11_synth.plan(project.data, n, spec.get("size"), force_mock=callees)
                return project.register(n, spec11m, gen11_synth)["revision"], None
            except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, IndexError, OverflowError, StopIteration) as exc2:
                err = (str(exc2).strip().splitlines() or [err])[-1][:220]
        return None, err

def _register_gen10(project, n, spec):
    callees = tuple(sorted(k for k in spec.get("routines", {}) if k != n))
    direct_force_mock = bool(
        callees
        and not spec.get("contract", {}).get("force_mock")
        and ((spec.get("size") or 0) > 512 or len(callees) >= 4)
    )
    try:
        spec10 = gen10_synth.plan(project.data, n, spec.get("size"), force_mock=callees if direct_force_mock else ())
        return project.register(n, spec10, gen10_synth)["revision"], None
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, IndexError, OverflowError, StopIteration) as exc:
        err = (str(exc).strip().splitlines() or ["Replay declined"])[-1][:220]
        if (
            not direct_force_mock
            and not (project.root / "fixtures" / (n + ".json")).exists()
            and callees
            and not spec.get("contract", {}).get("force_mock")
        ):
            try:
                spec10m = gen10_synth.plan(project.data, n, spec.get("size"), force_mock=callees)
                return project.register(n, spec10m, gen10_synth)["revision"], None
            except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, IndexError, OverflowError, StopIteration) as exc2:
                err = (str(exc2).strip().splitlines() or [err])[-1][:220]
        return None, err

def _register_gen9(project, n, spec):
    orig_fm = tuple(spec.get("contract", {}).get("force_mock", ()))
    callees = tuple(sorted(set(orig_fm) | {k for k in spec.get("routines", {}) if k != n}))
    direct_force_mock = bool(
        orig_fm
        or (callees and ((spec.get("size") or 0) > 512 or len(callees) >= 4))
    )
    try:
        with _SYNTH_PLAN_LOCK:
            spec9 = gen9_synth.plan(project.data, n, spec.get("size"), force_mock=callees if direct_force_mock else ())
        return project.register(n, spec9, gen9_synth)["revision"], None
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, IndexError, OverflowError, StopIteration) as exc:
        err = (str(exc).strip().splitlines() or ["Replay declined"])[-1][:220]
        if (
            not direct_force_mock
            and not (project.root / "fixtures" / (n + ".json")).exists()
            and callees
        ):
            try:
                with _SYNTH_PLAN_LOCK:
                    spec9m = gen9_synth.plan(project.data, n, spec.get("size"), force_mock=callees)
                return project.register(n, spec9m, gen9_synth)["revision"], None
            except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, IndexError, OverflowError, StopIteration) as exc2:
                err = (str(exc2).strip().splitlines() or [err])[-1][:220]
        return None, err

def _register_gen8(project, n, spec):
    callees = tuple(sorted(k for k in spec.get("routines", {}) if k != n))
    direct_force_mock = bool(
        callees
        and not spec.get("contract", {}).get("force_mock")
        and ((spec.get("size") or 0) > 512 or len(callees) >= 4)
    )
    try:
        spec8 = gen8_synth.plan(project.data, n, spec.get("size"), force_mock=callees if direct_force_mock else ())
        return project.register(n, spec8, gen8_synth)["revision"], None
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, IndexError, OverflowError, StopIteration) as exc:
        err = (str(exc).strip().splitlines() or ["Replay declined"])[-1][:220]
        if (
            not direct_force_mock
            and not (project.root / "fixtures" / (n + ".json")).exists()
            and callees
            and not spec.get("contract", {}).get("force_mock")
        ):
            try:
                spec8m = gen8_synth.plan(project.data, n, spec.get("size"), force_mock=callees)
                return project.register(n, spec8m, gen8_synth)["revision"], None
            except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, IndexError, OverflowError, StopIteration) as exc2:
                err = (str(exc2).strip().splitlines() or [err])[-1][:220]
        return None, err

def _register_gen7(project, n, spec):
    spec7 = dict(spec, generation=7)
    callees = tuple(sorted(k for k in spec7.get("routines", {}) if k != n))
    # On large functions (>512B) or high-callee graphs (>=4 callees), go straight to force_mock
    # to avoid burning a full discovery pass trying to inline complex callee graphs first.
    direct_force_mock = bool(
        callees
        and not spec7.get("contract", {}).get("force_mock")
        and ((spec7.get("size") or 0) > 512 or len(callees) >= 4)
    )
    if direct_force_mock:
        try:
            spec7m = gen7_synth.plan(project.data, n, spec7.get("size"), force_mock=callees)
            return project.register(n, spec7m, gen7_synth)["revision"], None
        except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, IndexError, OverflowError, StopIteration) as exc:
            return None, (str(exc).strip().splitlines() or ["Replay declined"])[-1][:220]
    try:
        return project.register(n, spec7, gen7_synth)["revision"], None
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as exc:
        err = (str(exc).strip().splitlines() or ["Replay declined"])[-1][:220]
        if (
            not (project.root / "fixtures" / (n + ".json")).exists()
            and callees
            and not spec7.get("contract", {}).get("force_mock")
        ):
            try:
                spec7m = gen7_synth.plan(project.data, n, spec7.get("size"), force_mock=callees)
                return project.register(n, spec7m, gen7_synth)["revision"], None
            except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, IndexError, OverflowError, StopIteration) as exc2:
                err = (str(exc2).strip().splitlines() or [err])[-1][:220]
        return None, err

def _register_general(project, n, spec):
    """Fast-track fixture registration: direct Generation-16 CEGAR for complex/medium/large functions,
    or fast gen-6 -> gen-16 (at most 2 attempts instead of 8 serial subprocesses!)."""
    orig_spec = spec
    gen = spec.get("generation")
    if gen in (16, 17):
        return _register_cegar(project, n, orig_spec)
    if gen == 8:
        return _register_gen8(project, n, spec)
    if gen == 7:
        return _register_gen7(project, n, spec)

    contract = spec.get("contract") or {}
    callees = tuple(sorted(k for k in spec.get("routines", {}) if k != n))
    sz = spec.get("size") or 0

    # Fast-track straight to Generation-16 CEGAR (inherits all gen15 Guest15/VEX/DemandPager/must-dataflow!)
    # Eliminates burning 60-90s across doomed gen6 -> gen9 -> gen15 full-coverage attempts first.
    direct_cegar = bool(
        gen in (9, 10, 11, 12, 13, 14, 15)
        or sz > 256
        or len(callees) >= 2
        or contract.get("indirect_live")
        or contract.get("tls")
        or _has_overlapping_mock(spec)
        or _has_ps4_mem_intrinsic(project.data, spec)
        or _has_gen10_intrinsic(project.data, spec)
    )
    if direct_cegar:
        return _register_cegar(project, n, orig_spec)

    # Tiny, simple <=256B function (0-1 callees, no indirect/TLS): try 1 fast gen6 pass, then straight to gen16 CEGAR!
    try:
        return project.register(n, spec, general_synth)["revision"], None
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as exc:
        err = (str(exc).strip().splitlines() or ["Replay declined"])[-1][:220]
        if not (project.root / "fixtures" / (n + ".json")).exists():
            rev16, err16 = _register_cegar(project, n, orig_spec)
            if not err16:
                return rev16, None
            return None, err16 or err
        return None, err

def register(project,n,spec):
    if (project.root/'fixtures'/(n+'.json')).exists():return None,'Existing fixture'
    if spec.get('generation') in (6,7,8,9,10,11,12,13,14,15,16,17):
        return _register_general(project,n,spec)
    try:
        return project.register(n,spec,_runner_for(spec))['revision'],None
    except (OSError,ValueError,KeyError,TypeError,sqlite3.Error) as exc:
        err=(str(exc).strip().splitlines() or ['Replay declined'])[-1][:220]
        if not (project.root/'fixtures'/(n+'.json')).exists():
            try:
                gspec=_general_plan(project.data,n,spec.get('size'))
                rev,gerr=_register_general(project,n,gspec)
                if not gerr:return rev,None
            except (OSError,ValueError,KeyError,TypeError,sqlite3.Error,IndexError,OverflowError,StopIteration):
                pass
        return None,err

def record(db,name,stamp,strategy,revision,error):
    db.execute('INSERT OR REPLACE INTO synthesis VALUES(?,?,?,?,?,?)',
               (name,stamp,strategy,revision,error,time.time()))

def sweep(project,db,stop=None,progress=None,max_register=None):
    setup(db)
    if not db.execute("SELECT 1 FROM sqlite_master WHERE name='preflight'").fetchone():
        return dict(scanned=0,registered=[],declined=0,cached=0)
    generation=dispatch.version(project,db)
    stamp=version()+generation
    protected=preflight_queue.protected_names(project,db)|reserved(project)|set(project.status())
    cache={n for n, in db.execute("SELECT name FROM synthesis WHERE stamp=? AND revision IS NULL",(stamp,))}
    is_ss = getattr(project, "is_second_son", False)
    rows=[(n,z) for n,z in db.execute("""SELECT p.name,i.size FROM preflight p
        JOIN inventory_check i USING(name)
        LEFT JOIN synthesis s USING(name)
        WHERE p.version=? AND p.error IS NOT NULL AND i.kind IN ('body','leaf','caller')
        ORDER BY
            (CASE
                WHEN i.size<=512 AND s.name IS NULL THEN 0
                WHEN i.size<=512 THEN 1
                WHEN coalesce(s.reason,p.error) LIKE '%Synthesis plan changed%' THEN 2
                WHEN coalesce(s.reason,p.error) LIKE '%Object allocation limit%' THEN 2
                WHEN coalesce(s.reason,p.error) LIKE '%Too many mocked%' THEN 2
                WHEN coalesce(s.reason,p.error) LIKE '%overlaps root code%' THEN 2
                WHEN coalesce(s.reason,p.error) LIKE '%External import%' THEN 3
                WHEN coalesce(s.reason,p.error) LIKE '%Discovery search budget%' THEN 4
                ELSE 5
            END),
            (s.name IS NOT NULL),
            i.size,
            p.name""",(generation,))
        if n not in protected and not (is_ss and n.startswith("func_") and len(n) == 13 and int(n[5:], 16) >= 0x984350)]
    todo=[pair for pair in rows if pair[0] not in cache]
    report=dict(scanned=0,registered=[],declined=0,cached=len(rows)-len(todo))
    if not todo:
        preflight_queue.sync(project,db,generation)
        return report

    # Continuous sliding-window parallel pipeline (zero batch barriers + parallel candidate planning!)
    work_cap = max_register * 5 if max_register else len(todo)
    work_items = todo[:work_cap]
    max_in_flight = min(10, max(2, (os.cpu_count() or 4) - 2))

    def _plan_and_register(item):
        n, size = item
        if stop and stop.is_set():
            return n, None, None, "stopped"
        spec, reason = candidate(project, n, size)
        if not spec:
            return n, None, None, reason
        revision, error = register(project, n, spec)
        return n, spec.get("synthesis"), revision, error

    pending = {}
    idx = 0
    total_work = len(work_items)
    skip = preflight_queue.protected_names(project, db) | reserved(project)

    def _submit_more():
        nonlocal idx
        while idx < total_work and len(pending) < max_in_flight:
            if stop and stop.is_set():
                break
            if max_register and len(report['registered']) >= max_register:
                break
            pair = work_items[idx]
            idx += 1
            if pair[0] in skip or (project.root / "fixtures" / (pair[0] + ".json")).exists():
                continue
            fut = acceleration.POOL.submit(_plan_and_register, pair)
            pending[fut] = pair[0]

    _submit_more()
    while pending:
        done, _ = wait(pending.keys(), return_when=FIRST_COMPLETED)
        with db:
            for fut in done:
                pending.pop(fut, None)
                try:
                    name, strat, revision, error = fut.result()
                except Exception as exc:
                    report['scanned'] += 1
                    report['declined'] += 1
                    continue
                if error == "stopped":
                    continue
                report['scanned'] += 1
                if not error:
                    db.execute("UPDATE preflight SET checked=?,revision=?,error=NULL WHERE name=? AND version=?",
                               (time.time(), revision, name, generation))
                    report['registered'].append(name)
                else:
                    report['declined'] += 1
                if not error or not any(k in error.lower() for k in ('timed out', 'timeout', 'database is locked', 'table is locked', 'space left', 'temporarily', 'permission denied')):
                    record(db, name, stamp, strat, revision, error)
        if progress:
            progress(report['scanned'], total_work, len(report['registered']))
        if (stop and stop.is_set()) or (max_register and len(report['registered']) >= max_register):
            break
        _submit_more()
    preflight_queue.sync(project,db,generation)
    return report

def fallback(project,pair,result):
    """Give a fresh preflight decline one local synthesis attempt before queueing."""
    if not result[1]:return result
    spec,reason=candidate(project,*pair)
    if not spec:return (None,reason) if reason else result
    revision,error=register(project,pair[0],spec)
    return (None,error) if error else (revision,None)

def sweep_elf(project,names=None,limit=None,stop=None,progress=None):
    """Automatically synthesize deterministic replay fixtures for any x86-64 title (ELF64, PE32+, Mach-O 64)."""
    img=universal_binary.load_binary(project.data)
    existing=set(project.status())
    if names:
        targets=[]
        for n in names:
            if n in existing or (project.root/'fixtures'/(n+'.json')).exists():continue
            targets.append((n,None))
    else:
        funcs=img.functions()
        targets=[]
        for addr,(size,name,_) in sorted(funcs.items(),key=lambda kv:(kv[1][0],kv[0])):
            if name in existing or (project.root/'fixtures'/(name+'.json')).exists():continue
            if size>gen15_synth.MAX_ROOT_SIZE or img.is_import_stub(addr):continue
            targets.append((name,None))
            if limit and len(targets)>=limit:break
    report=dict(scanned=0,registered=[],declined=0,errors={})
    plans=[]
    for n,sz in targets:
        if stop and stop.is_set():break
        spec,reason=candidate(project,n,sz)
        if spec:plans.append((n,spec))
        else:
            report['scanned']+=1
            report['declined']+=1
            report['errors'][n]=reason
    for start in range(0,len(plans),4):
        if stop and stop.is_set():break
        if progress:progress(start,len(plans),len(report['registered']))
        batch=plans[start:start+4]
        outcomes=list(acceleration.POOL.map(lambda pair:register(project,*pair),batch))
        for (name,_),(revision,error) in zip(batch,outcomes):
            report['scanned']+=1
            if not error:report['registered'].append(name)
            else:
                report['declined']+=1
                report['errors'][name]=error
    return report


def resynthesize_holds(project, board, *, limit: int = 30, unhold_upgraded: bool = True) -> dict:
    """Non-destructively re-synthesize stale paused-hold fixtures using upgraded Round-7 + Callee-KB + Gen-17 CEGAR.

    Only replaces an existing fixture if the new fixture passes >=8 deterministic cases AND `project.reject_control()`.
    If re-synthesis declines, the existing fixture is left completely untouched.
    """
    import os
    import tempfile
    from . import gen17_runner, library

    status = project.status()
    held_fns: list[tuple[int, str, str]] = []
    if (project.root / "project.sqlite").is_file():
        with closing(library.connect(project.root)) as store:
            active_rel = project.tooler.active()
            rows = store.execute(
                "SELECT name FROM holds WHERE reason='pause' AND release IS ?",
                (active_rel,),
            ).fetchall()
            for (fn,) in rows:
                st = status.get(fn)
                if not st or st.get("status") != "open":
                    continue
                b = store.execute(
                    "SELECT verdict, json_extract(result,'$.detail') FROM builds WHERE name=? ORDER BY finished DESC LIMIT 1",
                    (fn,),
                ).fetchone()
                detail = str((b[1] if b and b[1] else "") or "")
                low = detail.lower()
                # Prioritize holds most likely caused by stale fixture mocks / return types / prot writes
                prio = 0 if any(k in low for k in ("write_prot", "mock", "return", "instruction bound", "stack")) else 1
                held_fns.append((prio, fn, detail[:120]))

    held_fns.sort(key=lambda t: (t[0], t[1]))
    targets = held_fns[: max(1, int(limit))]
    upgraded: list[dict] = []
    unchanged = 0
    declined = 0
    errors: dict[str, str] = {}

    for _prio, fn, prev_detail in targets:
        fx_path = project.root / "fixtures" / f"{fn}.json"
        if not fx_path.is_file():
            continue
        old_bytes = fx_path.read_bytes()
        try:
            built = cegar_harness.synthesize(project.data, fn)
            runner = gen17_runner if built.get("generation") == 17 else replay_runtime
            if len(built.get("cases") or []) < 8:
                declined += 1
                continue
            project.reject_control(built, runner, project.root)
            new_text = json.dumps(built, indent=2, sort_keys=True)
            if new_text.encode() == old_bytes:
                unchanged += 1
                continue
            with tempfile.NamedTemporaryFile(dir=fx_path.parent, mode="w", delete=False) as tf:
                tf.write(new_text)
                tmp_name = tf.name
            os.replace(tmp_name, fx_path)
            if unhold_upgraded and (project.root / "project.sqlite").is_file():
                with closing(library.connect(project.root)) as store, store:
                    store.execute("DELETE FROM holds WHERE name=?", (fn,))
            upgraded.append({
                "function": fn,
                "generation": built.get("generation"),
                "cases": len(built.get("cases") or []),
                "prev_error": prev_detail[:100],
            })
        except Exception as exc:
            declined += 1
            errors[fn] = (str(exc).strip().splitlines() or ["Declined"])[-1][:140]

    return {
        "ok": True,
        "held_total": len(held_fns),
        "checked": len(targets),
        "upgraded": len(upgraded),
        "unchanged": unchanged,
        "declined": declined,
        "samples": upgraded[:20],
        "errors": dict(list(errors.items())[:10]),
        "message": f"Checked {len(targets)} held fixture(s): {len(upgraded)} upgraded & unheld, {unchanged} unchanged, {declined} kept as-is.",
    }

def blockers(board):
    with closing(board.connect()) as db:
        tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {'synthesis','preflight'}<=tables:return []
        counts={}
        for n,reason in db.execute("""SELECT name,coalesce(s.reason,p.error) FROM preflight p
            LEFT JOIN synthesis s USING(name) WHERE p.error IS NOT NULL ORDER BY name"""):
            label=reason.splitlines()[-1][:100] if reason else 'Pending analysis'
            if 'coverage' in label.lower():label='Insufficient replay coverage'
            if 'Unknown dependency' in label:label='Internal call dependencies'
            if 'Unknown indirect' in label:label='Indirect call contracts'
            group=counts.setdefault(label,dict(label=label,count=0,example=n))
            group['count']+=1
        return sorted(counts.values(),key=lambda r:-r['count'])
