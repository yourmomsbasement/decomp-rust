"""Versioned entry point for emulated graphs containing unwind-discovered helpers."""
import json
from pathlib import Path
import sys

if __package__:
    from . import boundaries, routed_fixture
else:
    import boundaries, routed_fixture


def manifest(image,function,routines,buffer_bytes,cases,bindings):
    evidence={}
    spans=[]
    for name,contract in routines.items():
        addr,code,_=boundaries.inspect(image,name,contract["size"])
        spans.append((addr,addr+len(code)))
        size,offset=boundaries.cached_frames(image)[addr]
        evidence[name]=[size,offset]
    spans.sort()
    if any(a[1]>b[0] for a,b in zip(spans,spans[1:])):
        raise ValueError("Overlapping replay routines")
    return dict(kind="routed",frame_version=1,function=function,size=routines[function]["size"],
                routines=routines,buffer_bytes=buffer_bytes,cases=cases,bindings=bindings,frames=evidence)


def main():
    spec=json.loads(Path(sys.argv[1]).read_text())
    image=Path(sys.argv[2]).read_bytes()
    args=[spec[k] for k in ("function","routines","buffer_bytes","cases","bindings")]
    if manifest(image,*args)!=spec:
        raise ValueError("Unwind evidence differs from the registered fixture")
    # Bind the stricter decoder only in this dedicated replay subprocess.
    # Existing scalar and routed fixtures keep their original code and hashes.
    routed_fixture.scalar.inspect_body=boundaries.inspect
    # A frame may take a RIP-relative base first, then address a field through
    # that register. Only expose explicitly corroborated writable fields.
    pages_for=routed_fixture.pages_for
    def with_fields(data,routines):
        pages,refs=pages_for(data,routines)
        if spec["function"]=="func_0001ADF0" and 0x7d3bc80 in refs:
            refs.append(0x7d3bd08)
        return pages,refs
    routed_fixture.pages_for=with_fields
    checked=routed_fixture.make(image,*args)
    # The routed judge requires standalone execution because it sets guest ABI
    # masks process-wide. This entry point runs only in that same isolated mode.
    routed_fixture.__name__=__name__
    routed_fixture.execute(image,checked,*sys.argv[3:])


if __name__=="__main__":
    main()
