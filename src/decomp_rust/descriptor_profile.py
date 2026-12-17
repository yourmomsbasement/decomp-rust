"""Append to family_runtime.py for the pinned stack-argument initializer family."""
HELPER=0x640fd0
HELPER_BYTES=bytes.fromhex('48893748895708894f1044894f14488b442408488947188b442410894720448b442440448b4c2438488b542430488b7424288b442420488b4c241848894f28894730488977384889574044894f484489474cc3')
WIDTHS=[64,64,64,32,32,32,64,32,64,32,64,64,32,32]
SUMMARY="8 descriptor replays passed"

def candidate_abi_check(function):
    return 'const _: unsafe extern "C" fn() = '+function+';'

def make_spec(image,function):
    size=FAMILY_SIZES.get(function)
    if size is None:raise ValueError("Unrelated descriptor family")
    entry=int(function[5:],16)
    body=image[entry+16384:entry+16384+size]
    decoder=Cs(CS_ARCH_X86,CS_MODE_64)
    decoder.detail=True
    ops=list(decoder.disasm(body,entry))
    if image[HELPER+16384:HELPER+16384+83]!=HELPER_BYTES or sum(o.size for o in ops)!=size:
        raise ValueError("Unconfirmed descriptor body")
    if ([o.op_str for o in ops if o.mnemonic=='call']!=['0x640fd0'] or
        [o.op_str for o in ops[:4]]!=['rbp','rbp, rsp','rbx','rsp, 0x48'] or
        [o.mnemonic for o in ops[-4:]]!=['add','pop','pop','ret'] or
        [o.op_str for o in ops[-4:]]!=['rsp, 0x48','rbx','rbp','']):
        raise ValueError("Unrelated frame or call")
    refs={}
    slots={}
    called=False
    writes=[]
    for i,o in enumerate(ops[4:-4],4):
        if o.mnemonic=='call':
            called=True
            continue
        if o.mnemonic not in ('mov','lea','xor','add'):raise ValueError("Unsupported opcode")
        dst,src=o.operands
        if o.mnemonic=='lea':
            if src.type!=3 or o.reg_name(src.mem.base)!='rip' or src.mem.index or src.mem.segment:
                raise ValueError("Unsupported address")
            refs[i]=o.address+o.size+src.mem.disp
        elif src.type==3:raise ValueError("Unexpected data read")
        if dst.type==3:
            if dst.mem.index or dst.mem.segment:raise ValueError("Indexed destination")
            base=o.reg_name(dst.mem.base)
            if not called and base=='rsp':slots[dst.mem.disp]=dst.size
            elif called and base=='rax' and dst.size==8:writes.append(dst.mem.disp)
            else:raise ValueError("Unsupported output")
    if slots!={0:8,8:4,16:8,24:4,32:8,40:8,48:4,56:4} or writes!=list(range(0,48,8)):
        raise ValueError("Unsupported stack or record layout")
    def address(reg):
        value,=[v for i,v in refs.items() if ops[i].op_str.startswith(reg+',')]
        return value
    output=address('rdi')
    post=[v for i,v in refs.items() if ops[i].op_str.startswith('rax,') and i>next(j for j,r in enumerate(ops) if r.mnemonic=='call')]
    if post!=[output+80] or not 0x1000000<=output<0x10000000:raise ValueError("Unconfirmed output extent")
    names={f'D_{v:08X}':v for v in refs.values()}
    return dict(kind='large_simd',function=function,size=size,expected=SUMMARY,
        body_sha256=hashlib.sha256(body).hexdigest(),bindings=names,output=output,
        abi='unsafe extern "C" fn() -> (). Call original func_00640FD0('+','.join('u'+str(w) for w in WIDTHS)+')->(). Use the listed extern static mut u8 addresses for RIP-relative LEAs, never dereference address constants. Output is 128 bytes at D_%08X. Store the trailing descriptor at +80 after the call.'%output,
        lea={hex(ops[i].address):f'D_{v:08X}' for i,v in refs.items()})

def replay(image,spec,path=None):
    name=spec['function']
    if make_spec(image,name)!=spec:raise ValueError("Descriptor manifest changed")
    root=int(name[5:],16)
    dest=spec['output']
    def guest(lib):
        g=ReplayVM()
        g.map(HELPER,len(HELPER_BYTES),RX)
        g.vm.mem_write(HELPER,HELPER_BYTES)
        g.map(dest,128,RW)
        def bounds(vm,access,addr,size,value,data):
            if not dest<=addr<=dest+128-size:raise ValueError("Descriptor write out of bounds")
        g.vm.hook_add(UC_HOOK_MEM_WRITE,bounds,begin=dest&~4095,end=(dest+127)|4095)
        def observe(vm,addr):
            if vm.vm.reg_read(X.UC_X86_REG_RSP)%16!=8:raise ValueError("Unaligned call")
            vm.events.append((vm.arguments(WIDTHS),vm.read(dest,128)))
        g.watch[HELPER]=observe
        if lib:entry=g.load(lib,name,dict(spec['bindings'],func_00640FD0=HELPER))
        else:
            entry=root
            g.map(root,spec['size'],RX)
            g.vm.mem_write(root,image[root+16384:root+16384+spec['size']])
        initial=g.vm.context_save()
        def run(i):
            g.vm.context_restore(initial)
            g.vm.mem_write(dest,random.Random(i*317).randbytes(128))
            g.run(entry,seed=i)
            return list(g.events),g.read(dest,128)
        return run
    reference=guest(None)
    candidate=guest(path) if path else None
    prior=None
    for i in range(8):
        events,state=reference(i)
        if len(events)!=1 or events[0][0][0]!=dest or (prior and events[0][0]!=prior):
            raise ValueError("Unconfirmed descriptor ABI")
        prior=events[0][0]
        if candidate:
            calls,actual=candidate(i)
            if calls!=events:raise ValueError("Descriptor call arguments, order or pre-call state mismatch")
            if state!=actual:raise ValueError("Descriptor final state mismatch")
    print(SUMMARY)

if __name__=='__main__':
    replay(Path(sys.argv[2]).read_bytes(),json.loads(Path(sys.argv[1]).read_text()),*sys.argv[3:])
