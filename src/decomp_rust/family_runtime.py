"""Embedded into Tooler releases so an approved runner stays self-contained."""
import ctypes
import hashlib
import json
import random
import struct
import sys
from pathlib import Path
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE,UC_HOOK_MEM_WRITE,UC_PROT_READ,UC_PROT_WRITE,UC_PROT_EXEC
from unicorn import x86_const as X

GP=(X.UC_X86_REG_RDI,X.UC_X86_REG_RSI,X.UC_X86_REG_RDX,X.UC_X86_REG_RCX,X.UC_X86_REG_R8,X.UC_X86_REG_R9)
SAVED=(X.UC_X86_REG_RBX,X.UC_X86_REG_RBP,X.UC_X86_REG_R12,X.UC_X86_REG_R13,X.UC_X86_REG_R14,X.UC_X86_REG_R15)
RX=UC_PROT_READ|UC_PROT_EXEC
RW=UC_PROT_READ|UC_PROT_WRITE
STACK_BASE=0x40000000
END_PC=0x50000000
RUST_BASE=0x60000000

class Layout:
    """Named bounded allocations, strided arrays, pointer edges and distinct vtables."""
    def __init__(self,seed=0,base=0x30000000,capacity=65536):
        self.base=base
        self.rng=random.Random(seed)
        self.data=bytearray(self.rng.randbytes(capacity))
        self.regions={}
        self.cursor=0
        self.virtual={}
    def array(self,name,count,stride,values=()):
        if name in self.regions or not 0<=count<=4096 or not 1<=stride<=4096:
            raise ValueError("Invalid array contract")
        start=(self.cursor+15)&~15
        end=start+count*stride
        if end>len(self.data):raise ValueError("Arena exhausted")
        self.regions[name]=(start,end)
        self.cursor=end+16
        for i,v in enumerate(values):self.put(name,i*stride,stride,v)
        return self.base+start
    def put(self,name,offset,width,value):
        start,end=self.regions[name]
        if offset<0 or width<=0 or start+offset+width>end:raise ValueError("Field outside allocation")
        self.data[start+offset:start+offset+width]=value.to_bytes(width,'little')
    def link(self,parent,offset,child):
        self.put(parent,offset,8,0 if child is None else self.base+self.regions[child][0])
    def vtable(self,receiver,slots):
        table=('vtable',receiver)
        self.array(table,max(slots)+1,8)
        self.link(receiver,0,table)
        for slot in slots:
            if not 0<=slot<128:raise ValueError("Invalid virtual slot")
            addr=0x23000000+16*len(self.virtual)
            self.put(table,8*slot,8,addr)
            self.virtual[addr]=(receiver,slot)

class ReplayVM:
    """Bounded x86 guest with observable memory, call traces and ABI checks."""
    def __init__(self):
        self.vm=Uc(UC_ARCH_X86,UC_MODE_64)
        self.pages={}
        self.watch={}
        self.events=[]
        self.visited=set()
        self.map(STACK_BASE,65536,RW)
        self.vm.hook_add(UC_HOOK_CODE,self.trace)
    def map(self,addr,size,flags):
        if not 0<size<=16777216:raise ValueError("Invalid mapped extent")
        for page in range(addr&~4095,addr+size,4096):
            if page not in self.pages:
                self.vm.mem_map(page,4096,flags)
                self.pages[page]=flags
            elif self.pages[page]!=flags:raise ValueError("Mapping protection conflict")
    def trace(self,vm,addr,size,data):
        self.visited.add(addr)
        if addr in self.watch:self.watch[addr](self,addr)
    def install(self,layout,widths=(),result=0):
        self.map(layout.base,len(layout.data),RW)
        self.vm.mem_write(layout.base,bytes(layout.data))
        def record(guest,addr):
            guest.events.append((layout.virtual[addr],guest.arguments(widths),guest.read(layout.base,len(layout.data))))
            guest.vm.reg_write(X.UC_X86_REG_RAX,result)
        for addr in layout.virtual:
            self.map(addr,1,RX)
            self.vm.mem_write(addr,b'\xc3')
            self.watch[addr]=record
    def read(self,addr,n):return bytes(self.vm.mem_read(addr,n))
    def arguments(self,widths):
        sp=self.vm.reg_read(X.UC_X86_REG_RSP)
        return tuple((self.vm.reg_read(GP[i]) if i<6 else int.from_bytes(self.read(sp+8*(i-5),8),'little'))&((1<<w)-1)
                     for i,w in enumerate(widths))
    def run(self,entry,args=(),limit=10000,seed=0):
        if len(args)>6 or not 1<=limit<=100000:raise ValueError("Unsupported entry contract")
        vm=self.vm
        self.events.clear()
        self.visited.clear()
        rng=random.Random(seed)
        vm.mem_write(STACK_BASE,rng.randbytes(65536))
        sp=STACK_BASE+65536-8
        vm.mem_write(sp,struct.pack('<Q',END_PC))
        vm.reg_write(X.UC_X86_REG_RSP,sp)
        for r in GP+SAVED+(X.UC_X86_REG_RAX,):vm.reg_write(r,rng.getrandbits(64))
        for r,v in zip(GP,args):vm.reg_write(r,v)
        saved=[vm.reg_read(r) for r in SAVED]
        vm.emu_start(entry,END_PC,count=limit,timeout=500000)
        if vm.reg_read(X.UC_X86_REG_RIP)!=END_PC or vm.reg_read(X.UC_X86_REG_RSP)!=sp+8 or saved!=[vm.reg_read(r) for r in SAVED]:
            raise ValueError("Instruction bound or ABI exit mismatch")
        return vm.reg_read(X.UC_X86_REG_RAX)
    def load(self,path,name,bindings):
        with open(path,'rb') as stream:
            elf=ELFFile(stream)
            if elf['e_machine']!='EM_X86_64' or elf['e_type']!='ET_DYN':raise ValueError("Invalid Rust ELF")
            for segment in elf.iter_segments():
                if segment['p_type']!='PT_LOAD' or not segment['p_memsz']:continue
                addr=RUST_BASE+segment['p_vaddr']
                if addr+segment['p_memsz']>RUST_BASE+0x1000000:raise ValueError("Rust image too large")
                self.map(addr,segment['p_memsz'],RX if segment['p_flags']&1 else RW)
                self.vm.mem_write(addr,segment.data())
            for section in elf.iter_sections():
                if section['sh_type']!='SHT_RELA':continue
                table=elf.get_section(section['sh_link'])
                for rel in section.iter_relocations():
                    kind=rel['r_info_type']
                    symbol=table.get_symbol(rel['r_info_sym'])
                    if kind==8:value=RUST_BASE
                    elif kind in (1,6,7):
                        value=bindings.get(symbol.name,0) if symbol['st_shndx']=='SHN_UNDEF' else RUST_BASE+symbol['st_value']
                    else:continue
                    self.vm.mem_write(RUST_BASE+rel['r_offset'],struct.pack('<Q',(value+rel['r_addend'])&((1<<64)-1)))
            symbol,=elf.get_section_by_name('.dynsym').get_symbol_by_name(name)
            if symbol['st_shndx']=='SHN_UNDEF' or symbol['st_info']['type']!='STT_FUNC':raise ValueError("Missing Rust export")
            return RUST_BASE+symbol['st_value']
