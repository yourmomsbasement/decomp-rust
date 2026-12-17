"""One app-selected blocker and its supplied runner, with scoped test tools."""
from contextlib import closing
from pathlib import Path
from . import authored, library, bulk, diagnostics
from .tooler import digest


def base_source(service,base):
    path=service.directory/"releases"/base/"authored.py" if base else Path(authored.__file__)
    data=path.read_bytes()
    if base and digest(data)!=base:
        raise ValueError("Runner content changed")
    return data.decode()


def assignment(project,case):
    fn=case["manifest"]["function"]
    packet=library.packet(project,fn)
    with closing(project.tooler.db()) as db:
        failure=diagnostics.latest(db,case["ticket"])
        if failure:
            packet["last_test_failure"]=failure
        peers=bulk.peers(db,case["ticket"])
        packet["related_blockers"]=dict(count=len({r["function"] for r in peers}),
            examples=list(dict.fromkeys(r["function"] for r in peers))[:6])
        if db.execute("SELECT 1 FROM sqlite_master WHERE name='recovery'").fetchone():
            row=db.execute("SELECT outcome FROM recovery WHERE name=?",(fn,)).fetchone()
            if row:
                import json
                packet["recovery_errors"]=json.loads(row[0]).get("errors",[])[:3]
    packet["profile_contract"]=("make_spec(image: bytes, function: str) returns a dict with kind='large_simd', "
        "function, size, abi and expected (nonempty success prefix). Runner arguments are fixture JSON path, "
        "image path and optional Rust library path. Refuse unrelated functions with ValueError.")
    manifest=case["manifest"]
    if manifest.get("argument") in ("none","u32") and "inputs" in manifest:
        count=258*(4+len(manifest["inputs"]) if manifest["argument"]=="u32" else 2)
        packet["leaf_summary"]=f"After completing every check the leaf runner must print a line starting with {count} return and whole-buffer comparisons passed"
    if case.get("method")=="preflight":
        packet["guidance"]=("No candidate exists. Use rust_test_native_profile for a reusable bounded make_spec(image,function) "
            "profile with kind large_simd, function, size, abi and expected. Reject unrelated functions. "
            "The runner receives fixture path, image path and optionally candidate library. Compare actual behavior "
            "and produce a mismatch for the wrong Rust control. The app tests all group members.")
        packet["peer_samples"]=[library.helper_info(project,r["function"])["assembly"][:600] for r in peers[:3]]
    if case.get("category","").startswith("family:"):
        packet["family"]=case["category"]
        from .family_selection import infer_layout
        packet["layout_evidence"]=infer_layout(project.data,fn,manifest["size"])
        packet["guidance"]=("Use rust_test_family for this assembly family. It embeds a versioned guest runtime and FAMILY_SIZES, "
           "a dict of confirmed symbols and byte lengths. Never use addresses alone as proof. Validate the complete body of each "
           "member, vary inputs and check every result, side effect and call. A single-symbol pass is insufficient. "
           "Use rust_lookup to inspect sampled peers. For a custom extension set recipe=custom and supply Python defining "
           "make_spec and the __main__ replay entry point in extension. The app prepends the runtime. "
           "Available classes: Layout(seed=0,base=0x30000000,capacity=65536), array(name,count,stride,values=()) returns address, "
           "link(parent,offset,child_or_None), put(name,offset,width,value), vtable(receiver,slot_indices). "
           "ReplayVM() has vm (Unicorn x86_64), map(address,size,RX or RW), load(path,name,bindings) returning Rust entry, "
           "install(layout,argument_bit_widths,return_value), run(entry,args=(),limit=10000,seed=0) returning RAX, read(addr,n), "
           "visited (PC set), events (receiver/slot,arguments,whole arena at dispatch). Use fresh instances or reset between trials.")
        if case["category"]=="family:descriptor-init":
            packet["guidance"]=("Call rust_test_family first with recipe=descriptor-init, extension empty, negative a Rust no-op "
                "export of this target with unsafe extern C fn() and no return. Built-in full-body guest replay runs original "
                "func_00640FD0, checks 6 register and 8 stack arguments, pre-call memory, 128-byte output and ABI exit. "
                "No standalone runner needed. If changes requested, use recipe=custom and provide corrected extension. "
                "Read descriptor extension via rust_runner_lines.")
        return dict(case={k:v for k,v in case.items() if k!="runner_path"},target=packet)
    source=base_source(project.tooler,case["base"])
    return dict(case={k:v for k,v in case.items() if k!="runner_path"},target=packet,
                runner_chars=len(source),runner_start=source[:6000],
                sections=[(i,line[:120]) for i,line in enumerate(source.splitlines(),1)
                          if line.startswith(("def ","class "))])


def tools(project,ticket):
    service=project.tooler
    with closing(service.db()) as db:
        row=db.execute("SELECT owner,payload FROM ticket WHERE id=? AND stage='claimed'",(ticket,)).fetchone()
    if not row:
        raise ValueError("Ticket is no longer claimed")
    import json
    case=json.loads(row["payload"])
    fn=case["manifest"]["function"]
    owner=row["owner"]
    source=base_source(service,case["base"])
    allowed={fn,*library.helper_scope(project.root,fn)}
    family=case.get("category","").startswith("family:")
    if family:
        from . import preflight_queue
        with closing(service.db()) as db:
            sizes=dict(preflight_queue.members(db,ticket))
        allowed.update(sizes)
        if case["category"]=="family:descriptor-init":
            source=Path(__file__).with_name("descriptor_profile.py").read_text()
        else:
            source=Path(__file__).with_name("family_runtime.py").read_text()

    def runner_lines(start: int=1) -> dict:
        """Read 80 lines of the supplied base runner, starting at a one-based line number."""
        if start<1:
            raise ValueError("Use a positive line number")
        return dict(start=start,lines=source.splitlines()[start-1:start+79])

    def lookup(function: str,offset: int=0) -> dict:
        """Read a page of assembly for this ticket or its supplied helper tree."""
        if function not in allowed or offset<0:
            raise ValueError("Outside the ticket's helper tree")
        data=library.helper_info(project,function)
        return dict(assembly=data["assembly"].splitlines()[offset:offset+40],
                    size=data["size"],boundary=data.get("boundary"))

    def test_patch(edits: list[dict[str,str]],negative: str,correction: dict | None=None) -> dict:
        """Test exact, unique old/new replacements against the supplied base. Include a wrong Rust candidate."""
        patched=source
        if not edits:
            raise ValueError("Supply a runner change")
        for index,edit in enumerate(edits,1):
            if set(edit)!={"old","new"} or not edit["old"] or patched.count(edit["old"])!=1:
                count=patched.count(edit.get("old","")) if edit.get("old") else 0
                raise ValueError(f"Edit {index} matched {count} times. Supply exactly old and new with one unique nonempty old string. Read the base with rust_runner_lines.")
            patched=patched.replace(edit["old"],edit["new"],1)
        return service.test_tooler(ticket,owner,patched,negative,correction)

    def test_native_profile(runner_source: str,negative: str) -> dict:
        """Test a standalone pinned profile for this ticket and a wrong Rust candidate."""
        return service.test_native_profile(ticket,owner,runner_source,negative)

    def test_family(recipe:str,extension:str,negative:str)->dict:
        """Test descriptor-init with empty extension, or custom with a Python extension. Supply an incorrect Rust control."""
        from . import family_selection
        if not family or recipe not in ("descriptor-init","custom"):
            raise ValueError("Choose a recipe for the assigned family")
        if recipe=="descriptor-init" and (case["category"]!="family:descriptor-init" or extension):
            raise ValueError("Descriptor recipe requires its family and an empty extension")
        if recipe=="custom" and not extension.strip():raise ValueError("Supply a family extension")
        return service.test_native_profile(ticket,owner,family_selection.source(sizes,extension or None),negative)

    methods=(runner_lines,lookup,test_native_profile,test_family) if family else (runner_lines,lookup,test_patch,test_native_profile)
    return tuple(diagnostics.guarded(service,ticket,method) for method in methods)
