"""Isolated guest, heap layout, dispatch identity and bounded loop regressions."""
from decomp_rust.family_runtime import Layout,ReplayVM,RX
from decomp_rust.family_selection import select,shape
from unicorn import UcError
layout=Layout(44)
obj=layout.array("root",1,32)
other=layout.array("other",1,32)
values=layout.array("values",3,8,[17,18,19])
layout.link("root",8,"values")
layout.put("root",16,4,3)
layout.vtable("root",[3])
layout.vtable("other",[3])
try:layout.put("root",29,4,0)
except ValueError:pass
else:raise AssertionError("out-of-bounds field")
vm=ReplayVM()
vm.install(layout,[64],77)
vm.map(0x100000,256,RX)
vm.vm.mem_write(0x100000,bytes.fromhex('488b07ff6018'))
for ptr,name in ((obj,"root"),(other,"other")):
    assert vm.run(0x100000,[ptr])==77
    assert vm.events[0][:2]==((name,3),(ptr,))
# Sum an inferred pointer/count layout with a bounded backward edge.
vm.vm.mem_write(0x100020,bytes.fromhex('488b57088b4f1031c04803024883c208ffc975f5c3'))
assert vm.run(0x100020,[obj])==54
vm.vm.mem_write(0x100080,b'\xeb\xfe')
try:vm.run(0x100080,limit=32)
except ValueError:pass
else:raise AssertionError("unbounded guest accepted")
assert shape(0x1000,b'\xb8\x01\x00\x00\x00\xc3')==shape(0x2000,b'\xb8\x02\x00\x00\x00\xc3')
assert select([dict(stage="claimed",affected=1300),dict(stage="queued",family_size=30)])["family_size"]==30
print("Bounded loops, object graph, tables, slot identity and prioritization passed")

if __name__=="__main__":
    import sys
    if len(sys.argv)>1:
        from pathlib import Path
        from decomp_rust.cli import Project
        from decomp_rust.family_selection import infer_layout
        image=Project(Path(sys.argv[1])).data
        scan=infer_layout(image,'func_00061DF0',51)
        assert scan['back_edges'] and scan['indexed'][0]['stride']==8
        assert scan['indexed'][0]['path']==[0,168,0]
        assert infer_layout(image,'func_002AD1D0',28)['indexed'][0]['stride']==8
        stack=infer_layout(image,'func_00654E70',192)['stack_args_7_to_14']
        assert [r[2] for r in stack]==[8,4,8,4,8,8,4,4]
        print('Retail array, loop and stack inference passed')
