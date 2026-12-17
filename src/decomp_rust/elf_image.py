"""Title-agnostic x86-64 ELF introspection: segments, unwind frames, symbols, imports."""
from functools import lru_cache
import hashlib
import io
import re
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

PT_LOAD = 1
PT_DYNAMIC = 2
PT_TLS = 7
PT_GNU_EH_FRAME = 0x6474E550
PT_GNU_RELRO = 0x6474E552
PT_SCE_DYNLIBDATA = 0x61000000
PT_SCE_RELRO = 0x61000010

PF_X = 1
PF_W = 2
PF_R = 4

SYMBOL_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
HEX_SYMBOL = re.compile(r"func_([0-9A-Fa-f]{4,16})")
LIMIT = 4096


def _uleb128(data, pos):
    result = 0
    shift = 0
    while pos < len(data):
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, pos
        shift += 7
    raise ValueError("Truncated ULEB128 in unwind metadata")


def _sleb128(data, pos):
    result = 0
    shift = 0
    while pos < len(data):
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        shift += 7
        if not (byte & 0x80):
            if byte & 0x40:
                result -= 1 << shift
            return result, pos
    raise ValueError("Truncated SLEB128 in unwind metadata")


def _read_eh_pe(data, pos, enc, field_vaddr, base_vaddr):
    """Decode one DWARF Exception Header pointer encoding."""
    if enc == 0xFF:
        return None, pos
    fmt = enc & 0x0F
    app = enc & 0x70
    if fmt in (0x00, 0x04):  # absptr (64-bit) / udata8
        val, = struct.unpack_from("<Q", data, pos)
        pos += 8
    elif fmt == 0x01:
        val, pos = _uleb128(data, pos)
    elif fmt == 0x02:
        val, = struct.unpack_from("<H", data, pos)
        pos += 2
    elif fmt == 0x03:
        val, = struct.unpack_from("<I", data, pos)
        pos += 4
    elif fmt == 0x09:
        val, pos = _sleb128(data, pos)
    elif fmt == 0x0A:
        val, = struct.unpack_from("<h", data, pos)
        pos += 2
    elif fmt == 0x0B:
        val, = struct.unpack_from("<i", data, pos)
        pos += 4
    elif fmt == 0x0C:
        val, = struct.unpack_from("<q", data, pos)
        pos += 8
    else:
        raise ValueError(f"Unsupported DWARF pointer encoding {enc:#x}")
    if app == 0x00:
        addr = val
    elif app == 0x10:  # DW_EH_PE_pcrel
        addr = field_vaddr + val
    elif app == 0x30:  # DW_EH_PE_datarel
        addr = base_vaddr + val
    else:
        raise ValueError(f"Unsupported DWARF pointer base {enc:#x}")
    return addr, pos


def _cie_fde_encoding(data, cie_off):
    """Extract the FDE pointer encoding ('R') from a DWARF CIE record."""
    if cie_off < 0 or cie_off + 12 > len(data):
        return 0x00
    length, = struct.unpack_from("<I", data, cie_off)
    pos = cie_off + 4
    if length == 0xFFFFFFFF:
        length, = struct.unpack_from("<Q", data, pos)
        pos += 8
    end = pos + length
    if end > len(data) or length < 8:
        return 0x00
    cie_id, = struct.unpack_from("<I", data, pos)
    if cie_id != 0:
        return 0x00
    pos += 4
    version = data[pos]
    pos += 1
    nul = data.find(b"\x00", pos, end)
    if nul < 0:
        return 0x00
    aug = data[pos:nul].decode("ascii", errors="ignore")
    pos = nul + 1
    if version >= 4:
        pos += 2  # address_size, segment_size
    _, pos = _uleb128(data, pos)  # code_alignment_factor
    _, pos = _sleb128(data, pos)  # data_alignment_factor
    if version == 1:
        pos += 1  # return_address_register
    else:
        _, pos = _uleb128(data, pos)
    if not aug.startswith("z"):
        return 0x00
    aug_len, pos = _uleb128(data, pos)
    aug_end = min(end, pos + aug_len)
    for ch in aug[1:]:
        if pos >= aug_end:
            break
        if ch == "R":
            return data[pos]
        if ch == "L":
            pos += 1
        elif ch == "P":
            penc = data[pos]
            pos += 1
            _, pos = _read_eh_pe(data, pos, penc & 0x7F, 0, 0)
        elif ch == "S":
            continue
        else:
            break
    return 0x00


class ElfImage:
    """Parsed view of any 64-bit little-endian x86-64 ELF binary."""

    def __init__(self, data: bytes):
        if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
            raise ValueError("Expected a 64-bit little-endian ELF image")
        self.data = data
        self.sha1 = hashlib.sha1(data).hexdigest()
        elf = ELFFile(io.BytesIO(data))
        if elf["e_machine"] != "EM_X86_64":
            raise ValueError(f"Unsupported ELF architecture {elf['e_machine']}")
        self.e_type = elf["e_type"]
        self.segments = []
        self.eh_frame_hdr = None
        self.tls = None
        self.relro = []
        self.dynlibdata = None

        raw_phdrs = []
        phoff = elf["e_phoff"]
        phentsize = elf["e_phentsize"]
        phnum = elf["e_phnum"]
        for i in range(phnum):
            off = phoff + i * phentsize
            p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _p_align = struct.unpack_from(
                "<IIQQQQQQ", data, off
            )
            raw_phdrs.append((p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz))
            if p_type in (PT_LOAD, PT_SCE_RELRO) and p_memsz > 0:
                self.segments.append((p_vaddr, p_vaddr + p_filesz, p_vaddr + p_memsz, p_offset, p_flags))
            elif p_type == PT_GNU_EH_FRAME and p_filesz >= 12:
                self.eh_frame_hdr = (p_vaddr, p_offset, p_filesz)
            elif p_type == PT_TLS and p_memsz > 0:
                self.tls = (p_vaddr, p_offset, p_filesz, p_memsz)
            elif p_type in (PT_GNU_RELRO, PT_SCE_RELRO) and p_memsz > 0:
                self.relro.append((p_vaddr, p_vaddr + p_memsz))
            elif p_type == PT_SCE_DYNLIBDATA and p_filesz > 0:
                self.dynlibdata = (p_offset, p_filesz)

        if not self.segments:
            raise ValueError("ELF image contains no loadable segments")
        self.segments.sort(key=lambda s: s[0])

        self._functions = None
        self._symbols = {}
        self._by_name = {}
        self._imports = None
        self._plt_ranges = []
        self._import_names = {}
        self._eh_table_meta = None
        self._eh_entry_cache = {}
        self._cie_cache = {}
        self._parse_sections(elf)

    def _parse_sections(self, elf):
        if not elf["e_shnum"]:
            return
        got_names = {}
        for sec in elf.iter_sections():
            name = sec.name
            if name in (".plt", ".plt.got", ".plt.sec") and sec["sh_size"] > 0:
                self._plt_ranges.append((sec["sh_addr"], sec["sh_addr"] + sec["sh_size"]))
            if sec["sh_type"] == "SHT_RELA" and sec.name in (".rela.plt", ".rela.dyn"):
                try:
                    symtab = elf.get_section(sec["sh_link"])
                    for rel in sec.iter_relocations():
                        sym = symtab.get_symbol(rel["r_info_sym"])
                        if sym and sym.name:
                            got_names[rel["r_offset"]] = sym.name.split("@")[0]
                except Exception:
                    pass
            if sec["sh_type"] not in ("SHT_SYMTAB", "SHT_DYNSYM"):
                continue
            for sym in sec.iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC":
                    continue
                addr = sym["st_value"]
                size = sym["st_size"]
                sname = sym.name
                if not addr or not sname:
                    continue
                if SYMBOL_NAME.fullmatch(sname):
                    self._symbols.setdefault(addr, sname)
                    self._by_name.setdefault(sname, (addr, size))
        # Map PLT stub addresses to imported symbol names via `jmp qword ptr [rip + disp]`.
        for lo, hi in self._plt_ranges:
            for stub in range(lo, hi, 16):
                code = self.read(stub, 16)
                if not code:
                    continue
                off = 4 if code[:4] == b"\xf3\x0f\x1e\xfa" else 0
                if code[off : off + 2] == b"\xff\x25" and len(code) >= off + 6:
                    disp, = struct.unpack_from("<i", code, off + 2)
                    slot = stub + off + 6 + disp
                    if slot in got_names:
                        self._import_names[stub] = got_names[slot]

    def import_name(self, addr: int):
        """Return imported symbol name if addr is a known PLT stub, else None."""
        if addr in self._import_names:
            return self._import_names[addr]
        return None

    def vaddr_to_offset(self, vaddr: int):
        for start, file_end, _mem_end, offset, _flags in self.segments:
            if start <= vaddr < file_end:
                return offset + (vaddr - start)
        return None

    def find_segment(self, vaddr: int, size: int = 1):
        end = vaddr + size
        for seg in self.segments:
            if seg[0] <= vaddr and end <= seg[2]:
                return seg
        return None

    def is_tls(self, vaddr: int, size: int = 1) -> bool:
        if not self.tls:
            return False
        t_start, _, _, t_memsz = self.tls
        return vaddr < t_start + t_memsz and vaddr + size > t_start

    def is_executable(self, vaddr: int, size: int = 1) -> bool:
        seg = self.find_segment(vaddr, size)
        return bool(seg and (seg[4] & PF_X))

    def is_writable(self, vaddr: int, size: int = 1) -> bool:
        seg = self.find_segment(vaddr, size)
        if not seg or not (seg[4] & PF_W):
            return False
        for r_start, r_end in self.relro:
            if vaddr >= r_start and vaddr + size <= r_end:
                return False
        return True

    def max_vaddr(self) -> int:
        return max(seg[2] for seg in self.segments)

    def read(self, vaddr: int, size: int):
        """Read virtual memory bytes from ELF segments (zero-filling BSS)."""
        if size <= 0:
            return b""
        seg = self.find_segment(vaddr, size)
        if not seg:
            return None
        start, file_end, _mem_end, offset, _flags = seg
        end = vaddr + size
        if end <= file_end:
            pos = offset + (vaddr - start)
            return self.data[pos : pos + size]
        if vaddr >= file_end:
            return bytes(size)
        head = file_end - vaddr
        pos = offset + (vaddr - start)
        return self.data[pos : pos + head] + bytes(size - head)

    def page(self, page_vaddr: int):
        """Return (4096-byte page contents, writable: bool, executable: bool) or None."""
        page_vaddr &= ~4095
        end = page_vaddr + 4096
        buf = bytearray(4096)
        found = False
        writable = False
        executable = False
        for start, file_end, mem_end, offset, flags in self.segments:
            lo = max(page_vaddr, start)
            hi = min(end, mem_end)
            if lo >= hi:
                continue
            found = True
            if flags & PF_W:
                writable = True
            if flags & PF_X:
                executable = True
            f_hi = min(hi, file_end)
            if lo < f_hi:
                pos = offset + (lo - start)
                buf[lo - page_vaddr : f_hi - page_vaddr] = self.data[pos : pos + (f_hi - lo)]
        if not found:
            return None
        # Respect GNU/SCE RELRO for pages fully inside a RELRO range.
        if writable:
            for r_start, r_end in self.relro:
                if page_vaddr >= r_start and end <= r_end:
                    writable = False
                    break
        return bytes(buf), writable, executable

    def _decode_fde_at(self, init_loc, fde_vaddr, hdr_vaddr):
        data = self.data
        fde_off = self.vaddr_to_offset(fde_vaddr)
        if fde_off is None or fde_off + 16 > len(data):
            return None
        length, = struct.unpack_from("<I", data, fde_off)
        if length < 12 or length == 0xFFFFFFFF or fde_off + 4 + length > len(data):
            return None
        cie_ptr, = struct.unpack_from("<I", data, fde_off + 4)
        if not cie_ptr:
            return None
        cie_off = fde_off + 4 - cie_ptr
        fde_enc = self._cie_cache.get(cie_off)
        if fde_enc is None:
            fde_enc = _cie_fde_encoding(data, cie_off)
            self._cie_cache[cie_off] = fde_enc
        try:
            pc_begin, p2 = _read_eh_pe(data, fde_off + 8, fde_enc & 0x7F, fde_vaddr + 8, hdr_vaddr)
            pc_range, _ = _read_eh_pe(data, p2, fde_enc & 0x0F, 0, 0)
        except (ValueError, struct.error):
            return None
        if pc_begin != init_loc or not pc_range or pc_range > 0x100000:
            return None
        if not self.is_executable(pc_begin, pc_range):
            return None
        return pc_range, fde_off

    def _eh_header_meta(self):
        if self._eh_table_meta is not None:
            return self._eh_table_meta
        if not self.eh_frame_hdr:
            self._eh_table_meta = False
            return False
        hdr_vaddr, hdr_off, hdr_size = self.eh_frame_hdr
        data = self.data
        if hdr_off + 12 > len(data) or data[hdr_off] != 1:
            self._eh_table_meta = False
            return False
        eh_ptr_enc, count_enc, table_enc = data[hdr_off + 1], data[hdr_off + 2], data[hdr_off + 3]
        pos = hdr_off + 4
        try:
            _, pos = _read_eh_pe(data, pos, eh_ptr_enc, hdr_vaddr + (pos - hdr_off), hdr_vaddr)
            fde_count, pos = _read_eh_pe(data, pos, count_enc, hdr_vaddr + (pos - hdr_off), hdr_vaddr)
        except (ValueError, struct.error):
            self._eh_table_meta = False
            return False
        if not fde_count or fde_count > 500000:
            self._eh_table_meta = False
            return False
        self._eh_table_meta = (hdr_vaddr, hdr_off, hdr_size, pos, fde_count, table_enc)
        return self._eh_table_meta

    def lookup_eh_frame(self, addr: int):
        """O(log N) binary search in .eh_frame_hdr for a single function address."""
        if addr in self._eh_entry_cache:
            return self._eh_entry_cache[addr]
        meta = self._eh_header_meta()
        if not meta:
            return None
        hdr_vaddr, hdr_off, hdr_size, table_pos, fde_count, table_enc = meta
        fmt = table_enc & 0x0F
        field_sz = {0x00: 8, 0x02: 2, 0x03: 4, 0x04: 8, 0x0A: 2, 0x0B: 4, 0x0C: 8}.get(fmt)
        if not field_sz:
            # Variable-width LEB128 table; fall back to full table
            entry = self.functions().get(addr)
            return (entry[0], entry[2]) if entry else None
        entry_sz = 2 * field_sz
        if table_pos + fde_count * entry_sz > hdr_off + hdr_size:
            return None
        lo, hi = 0, fde_count - 1
        data = self.data
        while lo <= hi:
            mid = (lo + hi) >> 1
            epos = table_pos + mid * entry_sz
            try:
                init_loc, p2 = _read_eh_pe(data, epos, table_enc, hdr_vaddr + (epos - hdr_off), hdr_vaddr)
            except (ValueError, struct.error):
                break
            if init_loc == addr:
                try:
                    fde_vaddr, _ = _read_eh_pe(data, p2, table_enc, hdr_vaddr + (p2 - hdr_off), hdr_vaddr)
                except (ValueError, struct.error):
                    break
                res = self._decode_fde_at(init_loc, fde_vaddr, hdr_vaddr)
                self._eh_entry_cache[addr] = res
                return res
            if init_loc < addr:
                lo = mid + 1
            else:
                hi = mid - 1
        self._eh_entry_cache[addr] = None
        return None

    def _parse_eh_frame_hdr(self):
        result = {}
        meta = self._eh_header_meta()
        if not meta:
            return result
        hdr_vaddr, hdr_off, hdr_size, pos, fde_count, table_enc = meta
        data = self.data
        for _ in range(fde_count):
            if pos >= hdr_off + hdr_size:
                break
            try:
                init_loc, pos = _read_eh_pe(data, pos, table_enc, hdr_vaddr + (pos - hdr_off), hdr_vaddr)
                fde_vaddr, pos = _read_eh_pe(data, pos, table_enc, hdr_vaddr + (pos - hdr_off), hdr_vaddr)
            except (ValueError, struct.error):
                break
            decoded = self._decode_fde_at(init_loc, fde_vaddr, hdr_vaddr)
            if decoded:
                result[init_loc] = decoded
        return result

    def functions(self):
        """Return dict[addr -> (size, name, evidence_offset)] from unwind + symbol tables."""
        if self._functions is not None:
            return self._functions
        found = {}
        for addr, (size, evidence) in self._parse_eh_frame_hdr().items():
            name = self._symbols.get(addr, f"func_{addr:08X}")
            found[addr] = (size, name, evidence)
        for name, (addr, size) in self._by_name.items():
            if addr not in found and size > 0 and self.is_executable(addr, size):
                found[addr] = (size, name, 0)
        self._functions = found
        return found

    def is_import_stub(self, addr: int) -> bool:
        """Return True if addr is a PLT / dynamic import stub."""
        for lo, hi in self._plt_ranges:
            if lo <= addr < hi:
                return True
        code = self.read(addr, 16)
        if not code:
            return False
        # Direct `jmp qword ptr [rip + disp]` or `endbr64; jmp qword ptr [rip + disp]`
        if code[:2] == b"\xff\x25" or code[:6] == b"\xf3\x0f\x1e\xfa\xff\x25":
            return True
        return False

    def resolve_symbol(self, name_or_addr):
        """Resolve a symbol name, func_HEX string, or integer address to (addr, frame_size, canonical_name)."""
        if isinstance(name_or_addr, int):
            addr = name_or_addr
            if self._functions is not None:
                if addr not in self._functions:
                    raise ValueError(f"Unconfirmed function at {addr:#x}")
                size, name, _ = self._functions[addr]
                return addr, size, name
            eh = self.lookup_eh_frame(addr)
            if eh is not None:
                return addr, eh[0], self._symbols.get(addr, f"func_{addr:08X}")
            sname = self._symbols.get(addr)
            if sname and sname in self._by_name and self._by_name[sname][1] > 0:
                return addr, self._by_name[sname][1], sname
            raise ValueError(f"Unconfirmed function at {addr:#x}")
        if name_or_addr in self._by_name:
            addr, sym_size = self._by_name[name_or_addr]
            eh = self.lookup_eh_frame(addr)
            if eh is not None:
                return addr, eh[0], name_or_addr
            if sym_size > 0 and self.is_executable(addr, sym_size):
                return addr, sym_size, name_or_addr
        m = HEX_SYMBOL.fullmatch(name_or_addr)
        if m:
            addr = int(m.group(1), 16)
            eh = self.lookup_eh_frame(addr)
            if eh is not None:
                return addr, eh[0], name_or_addr
            sname = self._symbols.get(addr)
            if sname and sname in self._by_name and self._by_name[sname][1] > 0:
                return addr, self._by_name[sname][1], name_or_addr
        raise ValueError(f"Unknown or unconfirmed function {name_or_addr}")

    def is_cold_trap(self, addr: int) -> bool:
        """Return True if addr is a cold trap stub (`ud2` or `endbr64; ud2`)."""
        raw = self.read(addr, 6)
        if not raw:
            return False
        return raw[:2] == b"\x0f\x0b" or raw[:6] == b"\xf3\x0f\x1e\xfa\x0f\x0b"

    def decode_extent(self, addr: int, frame_size: int, limit: int = LIMIT):
        """Disassemble and validate contiguous decode and intra-frame branches."""
        if not 0 < frame_size <= limit:
            raise ValueError(f"Function size {frame_size} outside limit {limit}")
        code = self.read(addr, frame_size)
        if not code or len(code) != frame_size:
            raise ValueError(f"Unmapped code at {addr:#x}")
        decoder = Cs(CS_ARCH_X86, CS_MODE_64)
        decoder.detail = True
        ops = list(decoder.disasm(code, addr))
        if not ops or ops[-1].address + ops[-1].size != addr + frame_size:
            raise ValueError(f"Incomplete instruction decode at {addr:#x}")
        while ops and ops[-1].mnemonic in ("nop", "int3"):
            ops.pop()
        if not ops or ops[0].mnemonic in ("nop", "int3"):
            raise ValueError(f"Padding-only function at {addr:#x}")
        extent = ops[-1].address + ops[-1].size - addr
        positions = {op.address for op in ops}
        for op in ops:
            if op.mnemonic.startswith("j") and op.operands and op.operands[0].type == 2:
                dest = op.operands[0].imm
                if addr <= dest < addr + extent:
                    if dest not in positions:
                        raise ValueError(f"Invalid intra-frame branch at {op.address:#x}")
                elif op.mnemonic != "jmp" and not self.is_cold_trap(dest):
                    raise ValueError(f"External conditional branch at {op.address:#x}")
        return extent, code[:extent], ops

    def inspect(self, name_or_addr, size=None, limit: int = LIMIT):
        """Return (addr, canonical_name, code_bytes, ops) validated against ELF metadata."""
        addr, frame_size, canonical = self.resolve_symbol(name_or_addr)
        if self.is_import_stub(addr):
            raise ValueError(f"Import stub requires a helper contract: {canonical}")
        extent, code, ops = self.decode_extent(addr, frame_size, limit=limit)
        if size is not None and size not in (extent, frame_size):
            raise ValueError(f"Size {size} disagrees with ELF boundary ({extent}/{frame_size}) for {canonical}")
        if size == frame_size and size != extent:
            # Caller passed padded frame_size; trim to non-padding extent if exact.
            pass
        return addr, canonical, code, ops

    @classmethod
    def cached(cls, data: bytes):
        key = (len(data), hashlib.sha256(data[:8192] + data[-8192:]).digest())
        return _cached_elf(key, data)


_ELF_CACHE = {}


def _cached_elf(key, data):
    img = _ELF_CACHE.get(key)
    if img is None or img.data is not data and hashlib.sha1(data).hexdigest() != img.sha1:
        if len(_ELF_CACHE) >= 4:
            _ELF_CACHE.clear()
        img = ElfImage(data)
        _ELF_CACHE[key] = img
    return img
