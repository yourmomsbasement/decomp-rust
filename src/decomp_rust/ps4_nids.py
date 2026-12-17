"""Title-agnostic PS4 (Orbis) PT_SCE_DYNLIBDATA NID resolver for stripped PLT stubs.

Computes cryptographic PS4 NIDs (SHA-1 + Orbis suffix, little-endian u64 base64)
and maps verified PLT jmp [rip+disp32] stubs to their standard C symbol names.
Returns an empty dict for non-PS4 ELF binaries.
"""
import base64
import hashlib
import io
import struct
from elftools.elf.elffile import ELFFile

_NID_SUFFIX = bytes.fromhex("518D64A635DED8C1E6B039B1C3E55230")
_PT_SCE_DYNLIBDATA = 0x61000000
_DT_SCE_JMPREL = 0x61000029
_DT_SCE_PLTRELSZ = 0x6100002D
_DT_SCE_STRTAB = 0x61000035
_DT_SCE_SYMTAB = 0x61000039

KNOWN_SYMBOLS = (
    "memcpy",
    "memset",
    "memmove",
    "memcmp",
    "bcmp",
    "strlen",
    "__stack_chk_fail",
    "abort",
    "__assert_fail",
)


def compute_nid(name: str) -> str:
    digest = hashlib.sha1(name.encode("ascii") + _NID_SUFFIX).digest()
    return base64.b64encode(digest[:8][::-1], b"-_").decode("ascii").rstrip("=")


_NID_TO_NAME = {compute_nid(n): n for n in KNOWN_SYMBOLS}
_CACHE = {}


def resolve_plt_imports(image: bytes) -> dict[int, str]:
    """Return {plt_vaddr: symbol_name} for cryptographically matched PS4 PLT stubs."""
    key = (len(image), hashlib.sha256(image[:4096]).digest())
    cached = _CACHE.get(key)
    if cached is not None:
        return cached

    result: dict[int, str] = {}
    try:
        ef = ELFFile(io.BytesIO(image))
        dyn_seg = None
        dynlib_seg = None
        rx_segs = []
        for seg in ef.iter_segments():
            ptype = seg["p_type"]
            if ptype == "PT_DYNAMIC":
                dyn_seg = seg
            elif ptype == _PT_SCE_DYNLIBDATA:
                dynlib_seg = seg
            elif ptype == "PT_LOAD" and (seg["p_flags"] & 1):
                rx_segs.append((seg["p_vaddr"], seg["p_offset"], seg["p_filesz"]))
        if dyn_seg is None or dynlib_seg is None:
            _CACHE[key] = result
            return result

        ddata = image[dynlib_seg["p_offset"] : dynlib_seg["p_offset"] + dynlib_seg["p_filesz"]]
        raw_dyn = image[dyn_seg["p_offset"] : dyn_seg["p_offset"] + dyn_seg["p_filesz"]]
        tags = {}
        for off in range(0, len(raw_dyn) - 15, 16):
            tag, val = struct.unpack_from("<qQ", raw_dyn, off)
            if tag == 0:
                break
            tags[tag] = val

        strtab = tags.get(_DT_SCE_STRTAB)
        symtab = tags.get(_DT_SCE_SYMTAB)
        jmprel = tags.get(_DT_SCE_JMPREL)
        pltrelsz = tags.get(_DT_SCE_PLTRELSZ, 0)
        if None in (strtab, symtab, jmprel) or not pltrelsz:
            _CACHE[key] = result
            return result

        got_to_name = {}
        for off in range(jmprel, min(jmprel + pltrelsz, len(ddata) - 23), 24):
            r_offset, r_info, _ = struct.unpack_from("<QQq", ddata, off)
            sym_idx = r_info >> 32
            sym_off = symtab + sym_idx * 24
            if sym_off + 4 > len(ddata):
                continue
            st_name = struct.unpack_from("<I", ddata, sym_off)[0]
            s_start = strtab + st_name
            if s_start >= len(ddata):
                continue
            s_end = ddata.find(b"\x00", s_start, min(len(ddata), s_start + 128))
            if s_end < 0:
                continue
            nid = ddata[s_start:s_end].decode("ascii", "ignore").split("#", 1)[0]
            if nid in _NID_TO_NAME:
                got_to_name[r_offset] = _NID_TO_NAME[nid]

        if got_to_name:
            for base, off0, sz in rx_segs:
                code = image[off0 : off0 + sz]
                idx = 0
                while True:
                    pos = code.find(b"\xff\x25", idx)
                    if pos < 0 or pos + 6 > len(code):
                        break
                    idx = pos + 1
                    disp = struct.unpack_from("<i", code, pos + 2)[0]
                    pc = base + pos
                    target_got = pc + 6 + disp
                    if target_got in got_to_name:
                        result[pc] = got_to_name[target_got]
    except Exception:
        result = {}

    _CACHE[key] = result
    return result
