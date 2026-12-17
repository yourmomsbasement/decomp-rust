//! Native Rust CEGAR Fixture Discovery & Mutation Accelerator (`decomp-cegar-rs`).
//!
//! Zero external crates — links dynamically via dlopen() to Unicorn 2.1 (`libunicorn.so.2`)
//! so every UC_HOOK_CODE / UC_HOOK_MEM_UNMAPPED / UC_HOOK_MEM_READ / mock dispatch callback
//! executes 100% in compiled Rust machine code with zero Python/ctypes overhead.
//!
//! Protocol (`--worker` mode):
//!   Reads one line of JSON per function request from stdin, runs demand-paged native Rust
//!   Unicorn seed discovery + edge-guided mutation fuzzing, and writes one line prefixed with
//!   `__RS_CEGAR__:` to stdout.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::env;
use std::ffi::{c_char, c_int, c_void, CString};
use std::fs;
use std::io::{self, BufRead, Write};
use std::ptr;
use std::time::{Duration, Instant};

// --- POSIX dlopen / dlsym FFI ---
const RTLD_NOW: c_int = 2;
const RTLD_LOCAL: c_int = 0;

extern "C" {
    fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    fn dlclose(handle: *mut c_void) -> c_int;
}

// --- Unicorn 2.1 exact ABI constants (verified against .venv unicorn 2.1.4) ---
const UC_ARCH_X86: c_int = 4;
const UC_MODE_64: c_int = 8;
const UC_ERR_OK: c_int = 0;
const UC_PROT_READ: u32 = 1;
const UC_PROT_WRITE: u32 = 2;
const UC_PROT_EXEC: u32 = 4;
const UC_PROT_ALL: u32 = 7;

const UC_HOOK_CODE: c_int = 4;
const UC_HOOK_MEM_UNMAPPED: c_int = 112;
const UC_HOOK_MEM_READ: c_int = 1024;
const UC_HOOK_MEM_WRITE: c_int = 2048;

const UC_X86_REG_EFLAGS: c_int = 25;
const UC_X86_REG_RAX: c_int = 35;
const UC_X86_REG_RBP: c_int = 36;
const UC_X86_REG_RBX: c_int = 37;
const UC_X86_REG_RCX: c_int = 38;
const UC_X86_REG_RDI: c_int = 39;
const UC_X86_REG_RDX: c_int = 40;
const UC_X86_REG_RIP: c_int = 41;
const UC_X86_REG_RSI: c_int = 43;
const UC_X86_REG_RSP: c_int = 44;
const UC_X86_REG_R8: c_int = 106;
const UC_X86_REG_R9: c_int = 107;
const UC_X86_REG_R12: c_int = 110;
const UC_X86_REG_R13: c_int = 111;
const UC_X86_REG_R14: c_int = 112;
const UC_X86_REG_R15: c_int = 113;
const UC_X86_REG_XMM0: c_int = 122;
const UC_X86_REG_MXCSR: c_int = 249;

const GP_ARG_REGS: [c_int; 6] = [
    UC_X86_REG_RDI,
    UC_X86_REG_RSI,
    UC_X86_REG_RDX,
    UC_X86_REG_RCX,
    UC_X86_REG_R8,
    UC_X86_REG_R9,
];

// --- Exact replay_runtime / Guest15 memory map constants ---
const ARENA_BASE: u64 = 0x3000_0000;
const OBJ_STRIDE: u64 = 0x0020_0000;
const EXT_ARENA_BASE: u64 = 0x20_0000_0000;
const EXT_OBJ_STRIDE: u64 = 0x0020_0000;
const TLS_BASE: u64 = 0x3900_0000;
const TLS_DATA_BASE: u64 = 0x3900_1000;
const TLS_DATA_SIZE: u64 = 0x2000;
const STACK_BASE: u64 = 0x4000_0000;
const STACK_SIZE: u64 = 0x1_0000;
const END_PC: u64 = 0x5000_0000;
const MOCK_TRAMP_BASE: u64 = 0x5200_0000;
const RUST_SO_BASE: u64 = 0x6000_0000;
const MAX_STEPS: u32 = 4096;
const MAX_STRESS_STEPS: usize = 40_000;
const MAX_GLOBAL_PAGES: usize = 64;
const MAX_ARENA_PAGES: usize = 96;

type UcEngine = *mut c_void;
type UcHook = usize;

type FnUcOpen = unsafe extern "C" fn(c_int, c_int, *mut UcEngine) -> c_int;
type FnUcClose = unsafe extern "C" fn(UcEngine) -> c_int;
type FnUcMemMap = unsafe extern "C" fn(UcEngine, u64, usize, u32) -> c_int;
type FnUcMemWrite = unsafe extern "C" fn(UcEngine, u64, *const u8, usize) -> c_int;
type FnUcMemRead = unsafe extern "C" fn(UcEngine, u64, *mut u8, usize) -> c_int;
type FnUcRegWrite = unsafe extern "C" fn(UcEngine, c_int, *const c_void) -> c_int;
type FnUcRegRead = unsafe extern "C" fn(UcEngine, c_int, *mut c_void) -> c_int;
type FnUcEmuStart = unsafe extern "C" fn(UcEngine, u64, u64, u64, usize) -> c_int;
type FnUcEmuStop = unsafe extern "C" fn(UcEngine) -> c_int;
type FnUcHookAdd =
    unsafe extern "C" fn(UcEngine, *mut UcHook, c_int, *mut c_void, *mut c_void, u64, u64) -> c_int;

type FnUcHookDel = unsafe extern "C" fn(UcEngine, UcHook) -> c_int;

struct UcApi {
    open: FnUcOpen,
    close: FnUcClose,
    mem_map: FnUcMemMap,
    mem_write: FnUcMemWrite,
    mem_read: FnUcMemRead,
    reg_write: FnUcRegWrite,
    reg_read: FnUcRegRead,
    emu_start: FnUcEmuStart,
    emu_stop: FnUcEmuStop,
    hook_add: FnUcHookAdd,
    hook_del: FnUcHookDel,
}

impl UcApi {
    unsafe fn load(path: &str) -> Result<Self, String> {
        let cpath = CString::new(path).map_err(|e| e.to_string())?;
        let handle = dlopen(cpath.as_ptr(), RTLD_NOW | RTLD_LOCAL);
        if handle.is_null() {
            return Err(format!("dlopen failed for {}", path));
        }
        macro_rules! sym {
            ($name:expr, $ty:ty) => {{
                let cname = CString::new($name).unwrap();
                let ptr = dlsym(handle, cname.as_ptr());
                if ptr.is_null() {
                    return Err(format!("dlsym missing {}", $name));
                }
                std::mem::transmute::<*mut c_void, $ty>(ptr)
            }};
        }
        Ok(Self {
            open: sym!("uc_open", FnUcOpen),
            close: sym!("uc_close", FnUcClose),
            mem_map: sym!("uc_mem_map", FnUcMemMap),
            mem_write: sym!("uc_mem_write", FnUcMemWrite),
            mem_read: sym!("uc_mem_read", FnUcMemRead),
            reg_write: sym!("uc_reg_write", FnUcRegWrite),
            reg_read: sym!("uc_reg_read", FnUcRegRead),
            emu_start: sym!("uc_emu_start", FnUcEmuStart),
            emu_stop: sym!("uc_emu_stop", FnUcEmuStop),
            hook_add: sym!("uc_hook_add", FnUcHookAdd),
            hook_del: sym!("uc_hook_del", FnUcHookDel),
        })
    }
}

/// Reusable Unicorn VM holding the static 13 MB ELF .text segment mapped ONCE across all jobs!
struct PersistentVm {
    uc: UcEngine,
    mapped_rx_ranges: Vec<(u64, u64)>,
    mapped_arena_pages: BTreeSet<u64>,
    mapped_global_pages: HashMap<u64, (Vec<u8>, bool)>,
}

impl PersistentVm {
    unsafe fn new(api: &UcApi, elf: &ElfImg) -> Result<Self, String> {
        let mut uc: UcEngine = ptr::null_mut();
        if (api.open)(UC_ARCH_X86, UC_MODE_64, &mut uc) != UC_ERR_OK {
            return Err("uc_open failed".to_string());
        }
        let mut mapped_rx_ranges = Vec::new();
        for s in &elf.segs {
            if (s.flags & 1) != 0 {
                let lo = s.vstart & !4095u64;
                let hi = (s.mend + 4095) & !4095u64;
                let sz = (hi - lo) as usize;
                if (api.mem_map)(uc, lo, sz, UC_PROT_READ | UC_PROT_EXEC) == UC_ERR_OK {
                    let fsz = (s.fend - s.vstart) as usize;
                    if s.foff + fsz <= elf.data.len() {
                        let _ = (api.mem_write)(uc, s.vstart, elf.data[s.foff..].as_ptr(), fsz);
                    }
                    mapped_rx_ranges.push((lo, hi));
                }
            }
        }
        let _ = (api.mem_map)(uc, END_PC, 4096, UC_PROT_READ | UC_PROT_EXEC);
        let _ = (api.mem_write)(uc, END_PC, [0x90u8, 0xC3].as_ptr(), 2);
        let _ = (api.mem_map)(uc, STACK_BASE, STACK_SIZE as usize, UC_PROT_READ | UC_PROT_WRITE);
        let _ = (api.mem_map)(uc, TLS_BASE, 4096, UC_PROT_READ | UC_PROT_WRITE);
        let _ = (api.mem_map)(uc, TLS_DATA_BASE, TLS_DATA_SIZE as usize, UC_PROT_READ | UC_PROT_WRITE);
        let tls_ptr = TLS_DATA_BASE.to_le_bytes();
        let _ = (api.mem_write)(uc, TLS_BASE, tls_ptr.as_ptr(), 8);
        Ok(Self {
            uc,
            mapped_rx_ranges,
            mapped_arena_pages: BTreeSet::new(),
            mapped_global_pages: HashMap::new(),
        })
    }

    fn in_rx(&self, page: u64) -> bool {
        self.mapped_rx_ranges.iter().any(|&(lo, hi)| page >= lo && page < hi)
    }
}

// --- Native Hardware x86-64 / AVX2 / FMA3 Runner FFI (libnative_runner.so) ---
#[repr(C, align(16))]
struct NativeCallState {
    gp_in: [u64; 6],
    xmm_in: [[u8; 16]; 8],
    rax_out: u64,
    rdx_out: u64,
    xmm0_out: [u8; 16],
    xmm1_out: [u8; 16],
    signal_caught: i32,
    _pad: u32,
    fault_addr: u64,
}

type FnNativeAllocRx = unsafe extern "C" fn(*const u8, usize) -> *mut c_void;
type FnNativeFreeMem = unsafe extern "C" fn(*mut c_void, usize);
type FnNativeCall = unsafe extern "C" fn(*mut c_void, *mut NativeCallState, c_int) -> c_int;

struct NativeApi {
    alloc_rx: FnNativeAllocRx,
    free_mem: FnNativeFreeMem,
    call: FnNativeCall,
}

impl NativeApi {
    unsafe fn load(path: &str) -> Option<Self> {
        let cpath = CString::new(path).ok()?;
        let handle = dlopen(cpath.as_ptr(), RTLD_NOW | RTLD_LOCAL);
        if handle.is_null() {
            return None;
        }
        let s_alloc = dlsym(handle, CString::new("native_alloc_rx").unwrap().as_ptr());
        let s_free = dlsym(handle, CString::new("native_free_mem").unwrap().as_ptr());
        let s_call = dlsym(handle, CString::new("native_call").unwrap().as_ptr());
        if s_alloc.is_null() || s_free.is_null() || s_call.is_null() {
            return None;
        }
        Some(Self {
            alloc_rx: std::mem::transmute(s_alloc),
            free_mem: std::mem::transmute(s_free),
            call: std::mem::transmute(s_call),
        })
    }
}

fn read_elf_slice(elf: &ElfImg, vaddr: u64, size: usize) -> Option<Vec<u8>> {
    for s in &elf.segs {
        if vaddr >= s.vstart && vaddr + (size as u64) <= s.fend {
            let off = s.foff + (vaddr - s.vstart) as usize;
            if off + size <= elf.data.len() {
                return Some(elf.data[off..off + size].to_vec());
            }
        }
    }
    None
}

fn handle_native_leaf_fuzz(
    native: Option<&NativeApi>,
    elf: &ElfImg,
    obj: &HashMap<String, JVal>,
) -> String {
    let t0 = Instant::now();
    let napi = match native {
        Some(n) => n,
        None => return r#"{"ok":false,"error":"libnative_runner.so not loaded"}"#.to_string(),
    };
    let fn_addr = obj.get("addr").and_then(|v| v.as_u64()).unwrap_or(0);
    let fn_size = obj.get("size").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
    let count = obj.get("count").and_then(|v| v.as_u64()).unwrap_or(1024).min(8192) as usize;
    let lib_so = obj.get("lib_so").and_then(|v| v.as_str()).unwrap_or("");
    let sym_name = obj.get("symbol").and_then(|v| v.as_str()).unwrap_or("");
    let ret_kind = obj.get("ret_kind").and_then(|v| v.as_str()).unwrap_or("u64");

    let code = match read_elf_slice(elf, fn_addr, fn_size) {
        Some(c) if !c.is_empty() => c,
        _ => return r#"{"ok":false,"error":"cannot read retail bytes"}"#.to_string(),
    };
    let rx = unsafe { (napi.alloc_rx)(code.as_ptr(), code.len()) };
    if rx.is_null() {
        return r#"{"ok":false,"error":"native_alloc_rx failed"}"#.to_string();
    }

    let mut cand_handle: *mut c_void = ptr::null_mut();
    let mut cand_fn: *mut c_void = ptr::null_mut();
    if !lib_so.is_empty() && !sym_name.is_empty() {
        unsafe {
            if let (Ok(cl), Ok(cs)) = (CString::new(lib_so), CString::new(sym_name)) {
                let h = dlopen(cl.as_ptr(), RTLD_NOW | RTLD_LOCAL);
                if !h.is_null() {
                    cand_handle = h;
                    cand_fn = dlsym(h, cs.as_ptr());
                }
            }
        }
    }

    let mut rng = Rng(0xDEADBEEF_CAFEBABEu64 ^ fn_addr);
    let edge_scalars: [u64; 8] = [0, 1, 2, 0xFFFF_FFFF, u64::MAX, 0x7FFF_FFFF, 0x8000_0000, 42];
    let edge_f32: [u32; 8] = [0x0000_0000, 0x8000_0000, 0x3F80_0000, 0xBF80_0000, 0x3F00_0000, 0x4049_0FDB, 0x42C8_0000, 0xC2C8_0000];
    let mut tested = 0usize;
    let mut signals = 0usize;
    let mut mismatch: Option<String> = None;

    for i in 0..count {
        let mut st_ref = NativeCallState {
            gp_in: [0; 6],
            xmm_in: [[0; 16]; 8],
            rax_out: 0,
            rdx_out: 0,
            xmm0_out: [0; 16],
            xmm1_out: [0; 16],
            signal_caught: 0,
            _pad: 0,
            fault_addr: 0,
        };
        for g in 0..6 {
            st_ref.gp_in[g] = if i < edge_scalars.len() {
                edge_scalars[(i + g) % edge_scalars.len()]
            } else {
                rng.next()
            };
        }
        for x in 0..8 {
            let fv = if i < edge_f32.len() {
                edge_f32[(i + x) % edge_f32.len()]
            } else {
                (rng.next() as u32) & 0x7F7F_FFFF
            };
            st_ref.xmm_in[x][0..4].copy_from_slice(&fv.to_le_bytes());
        }
        let mut st_cand = NativeCallState {
            gp_in: st_ref.gp_in,
            xmm_in: st_ref.xmm_in,
            rax_out: 0,
            rdx_out: 0,
            xmm0_out: [0; 16],
            xmm1_out: [0; 16],
            signal_caught: 0,
            _pad: 0,
            fault_addr: 0,
        };

        let sig_r = unsafe { (napi.call)(rx, &mut st_ref as *mut NativeCallState, 5000) };
        if sig_r != 0 {
            signals += 1;
            continue;
        }
        tested += 1;
        if !cand_fn.is_null() {
            let sig_c = unsafe { (napi.call)(cand_fn, &mut st_cand as *mut NativeCallState, 5000) };
            let eq = if sig_c != 0 {
                false
            } else {
                match ret_kind {
                    "void" => true,
                    "u32" | "i32" => (st_ref.rax_out as u32) == (st_cand.rax_out as u32),
                    "u16" | "i16" => (st_ref.rax_out as u16) == (st_cand.rax_out as u16),
                    "u8" | "i8" | "bool" => (st_ref.rax_out as u8) == (st_cand.rax_out as u8),
                    "f32" => st_ref.xmm0_out[0..4] == st_cand.xmm0_out[0..4],
                    "f64" => st_ref.xmm0_out[0..8] == st_cand.xmm0_out[0..8],
                    "__m128" | "__m128i" | "__m128d" => st_ref.xmm0_out == st_cand.xmm0_out,
                    _ => st_ref.rax_out == st_cand.rax_out,
                }
            };
            if !eq {
                mismatch = Some(format!(
                    "native AVX2/x86 mismatch at case {}: ref_rax=0x{:x} cand_rax=0x{:x} sig_c={}",
                    i, st_ref.rax_out, st_cand.rax_out, sig_c
                ));
                break;
            }
        }
    }
    unsafe {
        (napi.free_mem)(rx, code.len());
        if !cand_handle.is_null() {
            let _ = dlclose(cand_handle);
        }
    }
    let ms = t0.elapsed().as_millis();
    match mismatch {
        Some(m) => format!(
            r#"{{"ok":false,"mode":"native_leaf_fuzz","tested":{},"signals":{},"elapsed_ms":{},"mismatch":"{}"}}"#,
            tested, signals, ms, m
        ),
        None => format!(
            r#"{{"ok":true,"mode":"native_leaf_fuzz","tested":{},"signals":{},"elapsed_ms":{}}}"#,
            tested, signals, ms
        ),
    }
}

// --- Lightweight ELF64 loader (supports Linux ELF64 & PS4 Orbis ET_SCE_DYNEXEC) ---
#[derive(Clone)]
struct ElfSeg {
    vstart: u64,
    fend: u64,
    mend: u64,
    foff: usize,
    flags: u32,
}

struct ElfImg {
    data: Vec<u8>,
    segs: Vec<ElfSeg>,
}

impl ElfImg {
    fn load(path: &str) -> Result<Self, String> {
        let data = fs::read(path).map_err(|e| format!("read {}: {}", path, e))?;
        if data.len() < 64 || &data[0..4] != b"\x7fELF" || data[4] != 2 {
            return Err("not an ELF64 binary".to_string());
        }
        let phoff = u64::from_le_bytes(data[32..40].try_into().unwrap()) as usize;
        let phentsize = u16::from_le_bytes(data[54..56].try_into().unwrap()) as usize;
        let phnum = u16::from_le_bytes(data[56..58].try_into().unwrap()) as usize;
        let mut segs = Vec::new();
        for i in 0..phnum {
            let off = phoff + i * phentsize;
            if off + 56 > data.len() {
                break;
            }
            let ptype = u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
            let pflags = u32::from_le_bytes(data[off + 4..off + 8].try_into().unwrap());
            let poff = u64::from_le_bytes(data[off + 8..off + 16].try_into().unwrap()) as usize;
            let pvaddr = u64::from_le_bytes(data[off + 16..off + 24].try_into().unwrap());
            let pfilesz = u64::from_le_bytes(data[off + 32..off + 40].try_into().unwrap());
            let pmemsz = u64::from_le_bytes(data[off + 40..off + 48].try_into().unwrap());
            if (ptype == 1 || ptype == 0x6100_0010) && pmemsz > 0 {
                segs.push(ElfSeg {
                    vstart: pvaddr,
                    fend: pvaddr.saturating_add(pfilesz),
                    mend: pvaddr.saturating_add(pmemsz),
                    foff: poff,
                    flags: pflags,
                });
            }
        }
        Ok(Self { data, segs })
    }

    fn find_page(&self, page: u64) -> Option<(Vec<u8>, bool)> {
        let mut buf = vec![0u8; 4096];
        let mut hit = false;
        let mut writable = false;
        for s in &self.segs {
            let lo = page.max(s.vstart);
            let hi = (page + 4096).min(s.mend);
            if lo < hi {
                hit = true;
                if (s.flags & 2) != 0 {
                    writable = true;
                }
                let fhi = hi.min(s.fend);
                if lo < fhi {
                    let src_off = s.foff + (lo - s.vstart) as usize;
                    let len = (fhi - lo) as usize;
                    if src_off + len <= self.data.len() {
                        let dst_off = (lo - page) as usize;
                        buf[dst_off..dst_off + len].copy_from_slice(&self.data[src_off..src_off + len]);
                    }
                }
            }
        }
        if hit {
            Some((buf, writable))
        } else {
            None
        }
    }
}

// --- Minimal zero-dependency JSON parser for our flat request schema ---
#[derive(Debug, Clone)]
enum JVal {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Arr(Vec<JVal>),
    Obj(HashMap<String, JVal>),
}

struct JParser<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> JParser<'a> {
    fn skip_ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\r' | b'\n') {
            self.i += 1;
        }
    }
    fn parse(&mut self) -> Option<JVal> {
        self.skip_ws();
        if self.i >= self.b.len() {
            return None;
        }
        match self.b[self.i] {
            b'{' => self.parse_obj(),
            b'[' => self.parse_arr(),
            b'"' => self.parse_str().map(JVal::Str),
            b't' => {
                self.i += 4;
                Some(JVal::Bool(true))
            }
            b'f' => {
                self.i += 5;
                Some(JVal::Bool(false))
            }
            b'n' => {
                self.i += 4;
                Some(JVal::Null)
            }
            _ => self.parse_int(),
        }
    }
    fn parse_str(&mut self) -> Option<String> {
        self.i += 1; // skip '"'
        let mut out = String::new();
        while self.i < self.b.len() {
            let c = self.b[self.i];
            self.i += 1;
            if c == b'"' {
                return Some(out);
            }
            if c == b'\\' && self.i < self.b.len() {
                let e = self.b[self.i];
                self.i += 1;
                match e {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'n' => out.push('\n'),
                    b't' => out.push('\t'),
                    _ => out.push(e as char),
                }
            } else {
                out.push(c as char);
            }
        }
        None
    }
    fn parse_int(&mut self) -> Option<JVal> {
        let start = self.i;
        if self.i < self.b.len() && self.b[self.i] == b'-' {
            self.i += 1;
        }
        while self.i < self.b.len() && (self.b[self.i].is_ascii_digit() || self.b[self.i] == b'.' || self.b[self.i] == b'e' || self.b[self.i] == b'E' || self.b[self.i] == b'+') {
            self.i += 1;
        }
        let s = std::str::from_utf8(&self.b[start..self.i]).ok()?;
        if let Ok(v) = s.parse::<i64>() {
            Some(JVal::Int(v))
        } else if let Ok(v) = s.parse::<u64>() {
            Some(JVal::Int(v as i64))
        } else {
            s.parse::<f64>().ok().map(|f| JVal::Int(f as i64))
        }
    }
    fn parse_arr(&mut self) -> Option<JVal> {
        self.i += 1;
        let mut arr = Vec::new();
        loop {
            self.skip_ws();
            if self.i >= self.b.len() {
                return None;
            }
            if self.b[self.i] == b']' {
                self.i += 1;
                return Some(JVal::Arr(arr));
            }
            arr.push(self.parse()?);
            self.skip_ws();
            if self.i < self.b.len() && self.b[self.i] == b',' {
                self.i += 1;
            }
        }
    }
    fn parse_obj(&mut self) -> Option<JVal> {
        self.i += 1;
        let mut map = HashMap::new();
        loop {
            self.skip_ws();
            if self.i >= self.b.len() {
                return None;
            }
            if self.b[self.i] == b'}' {
                self.i += 1;
                return Some(JVal::Obj(map));
            }
            let k = self.parse_str()?;
            self.skip_ws();
            if self.i < self.b.len() && self.b[self.i] == b':' {
                self.i += 1;
            }
            let v = self.parse()?;
            map.insert(k, v);
            self.skip_ws();
            if self.i < self.b.len() && self.b[self.i] == b',' {
                self.i += 1;
            }
        }
    }
}

impl JVal {
    fn as_obj(&self) -> Option<&HashMap<String, JVal>> {
        if let JVal::Obj(m) = self { Some(m) } else { None }
    }
    fn as_arr(&self) -> Option<&Vec<JVal>> {
        if let JVal::Arr(v) = self { Some(v) } else { None }
    }
    fn as_u64(&self) -> Option<u64> {
        if let JVal::Int(v) = self { Some(*v as u64) } else { None }
    }
    fn as_bool(&self) -> Option<bool> {
        if let JVal::Bool(b) = self { Some(*b) } else { None }
    }
    fn as_str(&self) -> Option<&str> {
        if let JVal::Str(s) = self { Some(s.as_str()) } else { None }
    }
}

// --- Fast xorshift64 PRNG ---
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

// --- Candidate case compatible with generation-16 replay_runtime.py ---
#[derive(Clone)]
struct Case {
    seed: u64,
    zero_bg: bool,
    global_mode: u32,
    args: Vec<u64>,
    floats: Vec<u32>,
    writes: Vec<(u64, u32, u64)>,
    tramp_rets: Vec<u64>,
}

// --- Per-run hook state ---
struct RunCtx<'a> {
    api: &'a UcApi,
    elf: &'a ElfImg,
    fn_lo: u64,
    fn_hi: u64,
    mocks: &'a HashMap<u64, usize>,
    tramp_rets: &'a [u64],
    vm_arena: &'a mut BTreeSet<u64>,
    vm_globals: &'a mut HashMap<u64, (Vec<u8>, bool)>,
    used_arena: &'a mut BTreeSet<u64>,
    used_globals: &'a mut BTreeSet<u64>,
    steps: u32,
    prev_pc: u64,
    pcs: HashSet<u64>,
    edges: HashSet<(u64, u64)>,
    mock_calls: Vec<(usize, u64, u64)>,
    mem_reads: Vec<(u64, u32)>,
    mem_writes_count: u32,
    faulted: bool,
    fault_addr: u64,
    timed_out: bool,
}

unsafe extern "C" fn hook_code(uc: UcEngine, addr: u64, _size: u32, user_data: *mut c_void) {
    let ctx = &mut *(user_data as *mut RunCtx);
    ctx.steps += 1;
    if ctx.steps > MAX_STEPS {
        ctx.timed_out = true;
        (ctx.api.emu_stop)(uc);
        return;
    }
    if addr >= ctx.fn_lo && addr < ctx.fn_hi {
        ctx.pcs.insert(addr);
        if ctx.prev_pc != 0 {
            ctx.edges.insert((ctx.prev_pc, addr));
        }
        ctx.prev_pc = addr;
        return;
    }
    if let Some(&slot_id) = ctx.mocks.get(&addr) {
        let mut rsp: u64 = 0;
        let mut rdi: u64 = 0;
        let mut rsi: u64 = 0;
        (ctx.api.reg_read)(uc, UC_X86_REG_RSP, &mut rsp as *mut u64 as *mut c_void);
        (ctx.api.reg_read)(uc, UC_X86_REG_RDI, &mut rdi as *mut u64 as *mut c_void);
        (ctx.api.reg_read)(uc, UC_X86_REG_RSI, &mut rsi as *mut u64 as *mut c_void);
        let mut ret_pc_bytes = [0u8; 8];
        if (ctx.api.mem_read)(uc, rsp, ret_pc_bytes.as_mut_ptr(), 8) != UC_ERR_OK {
            ctx.faulted = true;
            (ctx.api.emu_stop)(uc);
            return;
        }
        let ret_pc = u64::from_le_bytes(ret_pc_bytes);
        let new_rsp = rsp.wrapping_add(8);
        let rval = *ctx.tramp_rets.get(slot_id).unwrap_or(&0);
        (ctx.api.reg_write)(uc, UC_X86_REG_RAX, &rval as *const u64 as *const c_void);
        (ctx.api.reg_write)(uc, UC_X86_REG_RSP, &new_rsp as *const u64 as *const c_void);
        (ctx.api.reg_write)(uc, UC_X86_REG_RIP, &ret_pc as *const u64 as *const c_void);
        if ctx.mock_calls.len() < 32 {
            ctx.mock_calls.push((slot_id, rdi, rsi));
        }
        ctx.prev_pc = 0;
    }
}

unsafe extern "C" fn hook_unmapped(
    uc: UcEngine,
    _access: c_int,
    addr: u64,
    _size: c_int,
    _value: i64,
    user_data: *mut c_void,
) -> bool {
    let ctx = &mut *(user_data as *mut RunCtx);
    let page = addr & !4095u64;
    // Arena demand-paging
    if page >= ARENA_BASE && page < ARENA_BASE + 0x0800_0000 {
        if ctx.used_arena.len() < MAX_ARENA_PAGES {
            if !ctx.vm_arena.contains(&page) {
                if (ctx.api.mem_map)(uc, page, 4096, UC_PROT_READ | UC_PROT_WRITE) == UC_ERR_OK {
                    ctx.vm_arena.insert(page);
                    ctx.used_arena.insert(page);
                    return true;
                }
            } else {
                ctx.used_arena.insert(page);
                return true;
            }
        }
    }
    // ELF global/data/bss demand-paging
    if page >= 0x4000 && page < ARENA_BASE {
        if ctx.used_globals.len() < MAX_GLOBAL_PAGES {
            if !ctx.vm_globals.contains_key(&page) {
                if let Some((bytes, writable)) = ctx.elf.find_page(page) {
                    let prot = if writable { UC_PROT_READ | UC_PROT_WRITE } else { UC_PROT_READ };
                    if (ctx.api.mem_map)(uc, page, 4096, prot) == UC_ERR_OK {
                        let _ = (ctx.api.mem_write)(uc, page, bytes.as_ptr(), 4096);
                        ctx.vm_globals.insert(page, (bytes, writable));
                        ctx.used_globals.insert(page);
                        return true;
                    }
                }
            } else {
                ctx.used_globals.insert(page);
                return true;
            }
        }
    }
    ctx.faulted = true;
    ctx.fault_addr = addr;
    false
}

unsafe extern "C" fn hook_mem_read(
    _uc: UcEngine,
    _access: c_int,
    addr: u64,
    size: c_int,
    _value: i64,
    user_data: *mut c_void,
) {
    let ctx = &mut *(user_data as *mut RunCtx);
    if ctx.mem_reads.len() < 48 && matches!(size, 1 | 2 | 4 | 8) {
        if addr >= ARENA_BASE && addr < ARENA_BASE + 0x0800_0000 {
            ctx.mem_reads.push((addr, size as u32));
        }
    }
}

unsafe extern "C" fn hook_mem_write(
    _uc: UcEngine,
    _access: c_int,
    addr: u64,
    _size: c_int,
    _value: i64,
    user_data: *mut c_void,
) {
    let ctx = &mut *(user_data as *mut RunCtx);
    if addr < STACK_BASE || addr >= STACK_BASE + STACK_SIZE {
        ctx.mem_writes_count += 1;
    }
}

fn fill_pattern(buf: &mut [u8], seed: u64, zero_bg: bool) {
    if zero_bg {
        buf.fill(0);
    } else {
        let mut r = Rng(seed ^ 0x9E37_79B9_7F4A_7C15 | 1);
        for chunk in buf.chunks_mut(8) {
            let v = r.next().to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&v[..n]);
        }
    }
}

fn is_arena(addr: u64) -> bool {
    addr >= ARENA_BASE && addr < ARENA_BASE + 0x0800_0000
}

#[derive(Clone, PartialEq, Eq)]
struct RunOutcome {
    rax: u64,
    xmm0_lo: u64,
    mock_calls: Vec<(usize, u64, u64)>,
    mem_writes_count: u32,
}

unsafe fn run_case(
    api: &UcApi,
    vm: &mut PersistentVm,
    elf: &ElfImg,
    fn_addr: u64,
    fn_size: u64,
    mocks: &HashMap<u64, usize>,
    pre_globals: &[u64],
    case: &Case,
    poison: u64,
    used_arena: &mut BTreeSet<u64>,
    used_globals: &mut BTreeSet<u64>,
) -> Option<(RunOutcome, HashSet<u64>, HashSet<(u64, u64)>, Vec<(u64, u32)>, u64)> {
    let uc = vm.uc;
    // Reset only the top 8 KB of stack (instead of 64 KB) + END_PC sentinel for blazing speed
    let mut stack_buf = [((poison & 0xFF) as u8); 8192];
    let sp = STACK_BASE + STACK_SIZE - 8;
    stack_buf[8192 - 8..].copy_from_slice(&END_PC.to_le_bytes());
    let _ = (api.mem_write)(uc, STACK_BASE + STACK_SIZE - 8192, stack_buf.as_ptr(), 8192);

    // Pre-map known global pages once in persistent VM
    for &pg in pre_globals {
        if pg >= 0x4000 && pg < ARENA_BASE && !vm.in_rx(pg) {
            if !vm.mapped_global_pages.contains_key(&pg) {
                if let Some((bytes, writable)) = elf.find_page(pg) {
                    let prot = if writable { UC_PROT_READ | UC_PROT_WRITE } else { UC_PROT_READ };
                    if (api.mem_map)(uc, pg, 4096, prot) == UC_ERR_OK {
                        let _ = (api.mem_write)(uc, pg, bytes.as_ptr(), 4096);
                        vm.mapped_global_pages.insert(pg, (bytes, writable));
                    }
                }
            }
            if vm.mapped_global_pages.contains_key(&pg) {
                used_globals.insert(pg);
            }
        }
    }
    // Reset only writable global pages used by this function
    for &pg in used_globals.iter() {
        if let Some((bytes, writable)) = vm.mapped_global_pages.get(&pg) {
            if *writable {
                if case.global_mode == 2 {
                    let mut gbuf = [0u8; 4096];
                    fill_pattern(&mut gbuf, case.seed ^ pg, false);
                    let _ = (api.mem_write)(uc, pg, gbuf.as_ptr(), 4096);
                } else {
                    let _ = (api.mem_write)(uc, pg, bytes.as_ptr(), 4096);
                }
            }
        }
    }

    // Ensure arena pages for pointer args and explicit writes
    for &a in &case.args {
        if is_arena(a) {
            used_arena.insert(a & !4095u64);
        }
    }
    for &(waddr, _, wval) in &case.writes {
        if is_arena(waddr) {
            used_arena.insert(waddr & !4095u64);
        }
        if is_arena(wval) {
            used_arena.insert(wval & !4095u64);
        }
    }
    let mut pbuf = [0u8; 4096];
    for &pg in used_arena.iter() {
        if !vm.mapped_arena_pages.contains(&pg) {
            if (api.mem_map)(uc, pg, 4096, UC_PROT_READ | UC_PROT_WRITE) == UC_ERR_OK {
                vm.mapped_arena_pages.insert(pg);
            }
        }
        if vm.mapped_arena_pages.contains(&pg) {
            fill_pattern(&mut pbuf, case.seed ^ pg ^ (poison.wrapping_mul(0x9E37_79B1)), case.zero_bg);
            let _ = (api.mem_write)(uc, pg, pbuf.as_ptr(), 4096);
        }
    }
    // Apply explicit case writes
    for &(waddr, width, wval) in &case.writes {
        let bytes = wval.to_le_bytes();
        let n = (width as usize).min(8);
        let _ = (api.mem_write)(uc, waddr, bytes.as_ptr(), n);
    }

    // Initialize registers
    let _ = (api.reg_write)(uc, UC_X86_REG_RSP, &sp as *const u64 as *const c_void);
    let _ = (api.reg_write)(uc, UC_X86_REG_RBP, &sp as *const u64 as *const c_void);
    let eflags: u64 = 0x202;
    let mxcsr: u32 = 0x1F80;
    let _ = (api.reg_write)(uc, UC_X86_REG_EFLAGS, &eflags as *const u64 as *const c_void);
    let _ = (api.reg_write)(uc, UC_X86_REG_MXCSR, &mxcsr as *const u32 as *const c_void);
    let callee_saved: u64 = 0x5555_0000_0000_0000 | poison;
    for r in [UC_X86_REG_RBX, UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15] {
        let _ = (api.reg_write)(uc, r, &callee_saved as *const u64 as *const c_void);
    }
    for (idx, &val) in case.args.iter().take(6).enumerate() {
        let _ = (api.reg_write)(uc, GP_ARG_REGS[idx], &val as *const u64 as *const c_void);
    }
    for (idx, &fval) in case.floats.iter().take(8).enumerate() {
        let mut xmm = [0u8; 16];
        xmm[0..4].copy_from_slice(&fval.to_le_bytes());
        let _ = (api.reg_write)(uc, UC_X86_REG_XMM0 + idx as c_int, xmm.as_ptr() as *const c_void);
    }

    let mut ctx = RunCtx {
        api,
        elf,
        fn_lo: fn_addr,
        fn_hi: fn_addr + fn_size,
        mocks,
        tramp_rets: &case.tramp_rets,
        vm_arena: &mut vm.mapped_arena_pages,
        vm_globals: &mut vm.mapped_global_pages,
        used_arena,
        used_globals,
        steps: 0,
        prev_pc: 0,
        pcs: HashSet::new(),
        edges: HashSet::new(),
        mock_calls: Vec::new(),
        mem_reads: Vec::new(),
        mem_writes_count: 0,
        faulted: false,
        fault_addr: 0,
        timed_out: false,
    };

    let ud = &mut ctx as *mut RunCtx as *mut c_void;
    let mut h1: UcHook = 0;
    let mut h2: UcHook = 0;
    let mut h3: UcHook = 0;
    let mut h4: UcHook = 0;
    let _ = (api.hook_add)(uc, &mut h1, UC_HOOK_CODE, hook_code as *mut c_void, ud, 1, 0);
    let _ = (api.hook_add)(uc, &mut h2, UC_HOOK_MEM_UNMAPPED, hook_unmapped as *mut c_void, ud, 1, 0);
    let _ = (api.hook_add)(uc, &mut h3, UC_HOOK_MEM_READ, hook_mem_read as *mut c_void, ud, 1, 0);
    let _ = (api.hook_add)(uc, &mut h4, UC_HOOK_MEM_WRITE, hook_mem_write as *mut c_void, ud, 1, 0);

    let err = (api.emu_start)(uc, fn_addr, END_PC, 0, 0);
    let _ = (api.hook_del)(uc, h1);
    let _ = (api.hook_del)(uc, h2);
    let _ = (api.hook_del)(uc, h3);
    let _ = (api.hook_del)(uc, h4);

    let mut rip: u64 = 0;
    let mut rax: u64 = 0;
    let mut xmm0 = [0u8; 16];
    let _ = (api.reg_read)(uc, UC_X86_REG_RIP, &mut rip as *mut u64 as *mut c_void);
    let _ = (api.reg_read)(uc, UC_X86_REG_RAX, &mut rax as *mut u64 as *mut c_void);
    let _ = (api.reg_read)(uc, UC_X86_REG_XMM0, xmm0.as_mut_ptr() as *mut c_void);

    if err != UC_ERR_OK || ctx.faulted || ctx.timed_out || rip != END_PC {
        return None;
    }
    let xmm0_lo = u64::from_le_bytes(xmm0[0..8].try_into().unwrap());
    let outcome = RunOutcome {
        rax,
        xmm0_lo,
        mock_calls: ctx.mock_calls,
        mem_writes_count: ctx.mem_writes_count,
    };
    Some((outcome, ctx.pcs, ctx.edges, ctx.mem_reads, ctx.fault_addr))
}

fn is_arena_any(addr: u64) -> bool {
    (addr >= ARENA_BASE && addr < ARENA_BASE + 64 * OBJ_STRIDE)
        || (addr >= EXT_ARENA_BASE && addr < EXT_ARENA_BASE + 256 * EXT_OBJ_STRIDE)
}

fn json_escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

#[derive(Clone)]
struct MockSlotSpec {
    id: usize,
    name: String,
}

#[derive(Clone)]
struct StressCase {
    seed: u64,
    zero_bg: bool,
    global_mode: u32,
    args: Vec<u64>,
    floats: Vec<u64>,
    writes: Vec<(u64, u32, u64)>,
    tramp_rets: HashMap<usize, Vec<u64>>,
}

struct StressRunCtx<'a> {
    api: &'a UcApi,
    mocks_by_addr: &'a HashMap<u64, usize>,
    mock_widths: &'a HashMap<usize, Vec<u32>>,
    tramp_rets: &'a HashMap<usize, Vec<u64>>,
    slot_call_idx: HashMap<usize, usize>,
    mock_calls: Vec<(usize, Vec<u64>)>,
    dirty_pages: BTreeSet<u64>,
    saw_stack_ptr_arg: bool,
    faulted: bool,
}

unsafe extern "C" fn hook_stress_mock(uc: UcEngine, addr: u64, _size: u32, user_data: *mut c_void) {
    let ctx = &mut *(user_data as *mut StressRunCtx);
    let Some(&slot_id) = ctx.mocks_by_addr.get(&addr) else {
        return;
    };
    let mut rsp: u64 = 0;
    (ctx.api.reg_read)(uc, UC_X86_REG_RSP, &mut rsp as *mut u64 as *mut c_void);
    let mut ret_pc_bytes = [0u8; 8];
    if (ctx.api.mem_read)(uc, rsp, ret_pc_bytes.as_mut_ptr(), 8) != UC_ERR_OK {
        ctx.faulted = true;
        (ctx.api.emu_stop)(uc);
        return;
    }
    let ret_pc = u64::from_le_bytes(ret_pc_bytes);
    let widths = ctx.mock_widths.get(&slot_id).map(|v| v.as_slice()).unwrap_or(&[]);
    let n_args = widths.len().min(6);
    let mut args_cap = Vec::with_capacity(n_args);
    for (ai, &w) in widths.iter().take(6).enumerate() {
        let mut v: u64 = 0;
        (ctx.api.reg_read)(uc, GP_ARG_REGS[ai], &mut v as *mut u64 as *mut c_void);
        let mask = if w >= 64 { u64::MAX } else if w == 0 { 0 } else { (1u64 << w) - 1 };
        let mv = v & mask;
        if mv >= STACK_BASE && mv < STACK_BASE + STACK_SIZE {
            ctx.saw_stack_ptr_arg = true;
        }
        args_cap.push(mv);
    }
    if ctx.mock_calls.len() < 128 {
        ctx.mock_calls.push((slot_id, args_cap));
    }
    let ci = ctx.slot_call_idx.entry(slot_id).or_insert(0);
    let rval = if let Some(seq) = ctx.tramp_rets.get(&slot_id) {
        if seq.is_empty() { 0 } else { seq[*ci % seq.len()] }
    } else {
        0
    };
    *ci += 1;
    let new_rsp = rsp.wrapping_add(8);
    (ctx.api.reg_write)(uc, UC_X86_REG_RAX, &rval as *const u64 as *const c_void);
    let mut xmm = [0u8; 16];
    xmm[0..8].copy_from_slice(&rval.to_le_bytes());
    (ctx.api.reg_write)(uc, UC_X86_REG_XMM0, xmm.as_ptr() as *const c_void);
    (ctx.api.reg_write)(uc, UC_X86_REG_RSP, &new_rsp as *const u64 as *const c_void);
    (ctx.api.reg_write)(uc, UC_X86_REG_RIP, &ret_pc as *const u64 as *const c_void);
}

unsafe extern "C" fn hook_stress_write(
    _uc: UcEngine,
    _access: c_int,
    addr: u64,
    size: c_int,
    _value: i64,
    user_data: *mut c_void,
) {
    let ctx = &mut *(user_data as *mut StressRunCtx);
    if addr >= STACK_BASE && addr < STACK_BASE + STACK_SIZE {
        return;
    }
    let p0 = addr & !4095u64;
    ctx.dirty_pages.insert(p0);
    let end = addr.saturating_add((size.max(1) as u64) - 1) & !4095u64;
    if end != p0 {
        ctx.dirty_pages.insert(end);
    }
}

fn read_cstr(buf: &[u8], off: usize) -> &str {
    if off >= buf.len() {
        return "";
    }
    let end = buf[off..].iter().position(|&b| b == 0).map(|p| off + p).unwrap_or(buf.len());
    std::str::from_utf8(&buf[off..end]).unwrap_or("")
}

unsafe fn load_candidate_so_vm(
    api: &UcApi,
    so_path: &str,
    symbol: &str,
    mock_slots: &[MockSlotSpec],
    elf: &ElfImg,
    arena_pages: &[u64],
    global_pages: &[u64],
) -> Result<(UcEngine, u64, HashMap<u64, usize>, HashMap<u64, (Vec<u8>, bool)>), String> {
    let data = fs::read(so_path).map_err(|e| format!("read so: {}", e))?;
    if data.len() < 64 || &data[0..4] != b"\x7fELF" || data[4] != 2 {
        return Err("not elf64".to_string());
    }
    let phoff = u64::from_le_bytes(data[32..40].try_into().unwrap()) as usize;
    let shoff = u64::from_le_bytes(data[40..48].try_into().unwrap()) as usize;
    let phentsize = u16::from_le_bytes(data[54..56].try_into().unwrap()) as usize;
    let phnum = u16::from_le_bytes(data[56..58].try_into().unwrap()) as usize;
    let shentsize = u16::from_le_bytes(data[58..60].try_into().unwrap()) as usize;
    let shnum = u16::from_le_bytes(data[60..62].try_into().unwrap()) as usize;

    let mut uc: UcEngine = ptr::null_mut();
    if (api.open)(UC_ARCH_X86, UC_MODE_64, &mut uc) != UC_ERR_OK {
        return Err("uc_open rust_vm failed".to_string());
    }

    // Collect union of all PT_LOAD pages and map them RWX to avoid boundary collisions
    let mut so_pages: BTreeSet<u64> = BTreeSet::new();
    let mut seg_writes: Vec<(u64, usize, usize)> = Vec::new();
    for i in 0..phnum {
        let off = phoff + i * phentsize;
        if off + 56 > data.len() { break; }
        let ptype = u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
        if ptype != 1 { continue; }
        let poff = u64::from_le_bytes(data[off + 8..off + 16].try_into().unwrap()) as usize;
        let pvaddr = u64::from_le_bytes(data[off + 16..off + 24].try_into().unwrap());
        let pfilesz = u64::from_le_bytes(data[off + 32..off + 40].try_into().unwrap()) as usize;
        let pmemsz = u64::from_le_bytes(data[off + 40..off + 48].try_into().unwrap()) as usize;
        if pmemsz == 0 { continue; }
        let lo = (RUST_SO_BASE + pvaddr) & !4095u64;
        let hi = (RUST_SO_BASE + pvaddr + pmemsz as u64 + 4095) & !4095u64;
        let mut pg = lo;
        while pg < hi {
            so_pages.insert(pg);
            pg += 4096;
        }
        if pfilesz > 0 && poff + pfilesz <= data.len() {
            seg_writes.push((RUST_SO_BASE + pvaddr, poff, pfilesz));
        }
    }
    for &pg in &so_pages {
        if (api.mem_map)(uc, pg, 4096, UC_PROT_ALL) != UC_ERR_OK {
            let _ = (api.close)(uc);
            return Err("mem_map so page failed".to_string());
        }
    }
    for (vaddr, poff, fsz) in seg_writes {
        let _ = (api.mem_write)(uc, vaddr, data[poff..].as_ptr(), fsz);
    }

    // Parse section headers for SHT_DYNSYM (11) and SHT_RELA (4)
    let mut dynsym_off = 0usize;
    let mut dynsym_sz = 0usize;
    let mut dynsym_entsz = 24usize;
    let mut dynstr_idx = 0usize;
    let mut sh_entries: Vec<(u32, usize, usize, usize, usize)> = Vec::with_capacity(shnum);
    for i in 0..shnum {
        let off = shoff + i * shentsize;
        if off + 64 > data.len() { break; }
        let stype = u32::from_le_bytes(data[off + 4..off + 8].try_into().unwrap());
        let s_off = u64::from_le_bytes(data[off + 24..off + 32].try_into().unwrap()) as usize;
        let s_sz = u64::from_le_bytes(data[off + 32..off + 40].try_into().unwrap()) as usize;
        let s_link = u32::from_le_bytes(data[off + 40..off + 44].try_into().unwrap()) as usize;
        let s_entsz = u64::from_le_bytes(data[off + 56..off + 64].try_into().unwrap()) as usize;
        sh_entries.push((stype, s_off, s_sz, s_link, s_entsz));
        if stype == 11 {
            dynsym_off = s_off;
            dynsym_sz = s_sz;
            if s_entsz >= 24 { dynsym_entsz = s_entsz; }
            dynstr_idx = s_link;
        }
    }
    let dynstr: &[u8] = if dynstr_idx < sh_entries.len() {
        let (_, so, ss, _, _) = sh_entries[dynstr_idx];
        if so + ss <= data.len() { &data[so..so + ss] } else { &[] }
    } else {
        &[]
    };

    // Build mock trampoline table for rust_vm
    let mut rust_mocks: HashMap<u64, usize> = HashMap::new();
    let mut mock_by_name: HashMap<String, u64> = HashMap::new();
    let _ = (api.mem_map)(uc, MOCK_TRAMP_BASE, 4096, UC_PROT_READ | UC_PROT_EXEC);
    let nops = [0x90u8; 4096];
    let _ = (api.mem_write)(uc, MOCK_TRAMP_BASE, nops.as_ptr(), 4096);
    for ms in mock_slots {
        let taddr = MOCK_TRAMP_BASE + (ms.id as u64) * 16;
        rust_mocks.insert(taddr, ms.id);
        mock_by_name.insert(ms.name.clone(), taddr);
    }

    // Locate target symbol in .dynsym
    let mut entry_addr: Option<u64> = None;
    let mut syms: Vec<(String, u8, u16, u64)> = Vec::new();
    if dynsym_off > 0 && dynsym_off + dynsym_sz <= data.len() {
        let count = dynsym_sz / dynsym_entsz;
        for idx in 0..count {
            let off = dynsym_off + idx * dynsym_entsz;
            let st_name = u32::from_le_bytes(data[off..off + 4].try_into().unwrap()) as usize;
            let st_info = data[off + 4];
            let st_shndx = u16::from_le_bytes(data[off + 6..off + 8].try_into().unwrap());
            let st_value = u64::from_le_bytes(data[off + 8..off + 16].try_into().unwrap());
            let sname = read_cstr(dynstr, st_name).to_string();
            if sname == symbol && st_shndx != 0 {
                entry_addr = Some(RUST_SO_BASE + st_value);
            }
            syms.push((sname, st_info, st_shndx, st_value));
        }
    }
    let Some(entry) = entry_addr else {
        let _ = (api.close)(uc);
        return Err(format!("symbol {} not found in candidate.so", symbol));
    };

    // Apply all SHT_RELA relocations cleanly
    for &(stype, r_off, r_sz, _, r_entsz) in &sh_entries {
        if stype != 4 { continue; }
        let esz = if r_entsz >= 24 { r_entsz } else { 24 };
        if r_off + r_sz > data.len() { continue; }
        let n_rel = r_sz / esz;
        for ri in 0..n_rel {
            let off = r_off + ri * esz;
            let rel_offset = u64::from_le_bytes(data[off..off + 8].try_into().unwrap());
            let rel_info = u64::from_le_bytes(data[off + 8..off + 16].try_into().unwrap());
            let rel_addend = i64::from_le_bytes(data[off + 16..off + 24].try_into().unwrap());
            let r_type = (rel_info & 0xFFFF_FFFF) as u32;
            let sym_idx = (rel_info >> 32) as usize;
            let dst = RUST_SO_BASE.wrapping_add(rel_offset);
            match r_type {
                0 => {} // R_X86_64_NONE
                8 => {
                    // R_X86_64_RELATIVE
                    let val = RUST_SO_BASE.wrapping_add(rel_addend as u64);
                    let _ = (api.mem_write)(uc, dst, val.to_le_bytes().as_ptr(), 8);
                }
                1 | 6 | 7 => {
                    // R_X86_64_64, R_X86_64_GLOB_DAT, R_X86_64_JUMP_SLOT
                    let Some((sname, sinfo, sshndx, sval)) = syms.get(sym_idx) else {
                        let _ = (api.close)(uc);
                        return Err("bad reloc sym_idx".to_string());
                    };
                    let resolved: u64 = if *sshndx != 0 {
                        RUST_SO_BASE.wrapping_add(*sval)
                    } else if let Some(&maddr) = mock_by_name.get(sname) {
                        maddr
                    } else if sname.starts_with("D_") && sname.len() >= 6 {
                        u64::from_str_radix(&sname[2..], 16).unwrap_or(0)
                    } else {
                        // Matches family_runtime.py: bindings.get(symbol.name, 0) for libstd/unwind/weak relocs
                        let _ = sinfo;
                        0
                    };
                    let val = resolved.wrapping_add(rel_addend as u64);
                    let _ = (api.mem_write)(uc, dst, val.to_le_bytes().as_ptr(), 8);
                }
                _ => {
                    // Ignore TLS / DTPMOD64 / IRELATIVE relocs (matches family_runtime.py line 128)
                }
            }
        }
    }

    // Map END_PC, STACK, arena_pages, and global_pages identically to retail_vm
    let _ = (api.mem_map)(uc, END_PC, 4096, UC_PROT_READ | UC_PROT_EXEC);
    let _ = (api.mem_write)(uc, END_PC, [0x90u8, 0xC3].as_ptr(), 2);
    let _ = (api.mem_map)(uc, STACK_BASE, STACK_SIZE as usize, UC_PROT_READ | UC_PROT_WRITE);
    for &pg in arena_pages {
        let _ = (api.mem_map)(uc, pg, 4096, UC_PROT_READ | UC_PROT_WRITE);
    }
    let mut rust_globals: HashMap<u64, (Vec<u8>, bool)> = HashMap::new();
    for &pg in global_pages {
        if let Some((bytes, writable)) = elf.find_page(pg) {
            let prot = if writable { UC_PROT_READ | UC_PROT_WRITE } else { UC_PROT_READ };
            if (api.mem_map)(uc, pg, 4096, prot) == UC_ERR_OK {
                let _ = (api.mem_write)(uc, pg, bytes.as_ptr(), 4096);
                rust_globals.insert(pg, (bytes, writable));
            }
        }
    }
    Ok((uc, entry, rust_mocks, rust_globals))
}

fn mask_ret_bytes(ret_type: &str, rax: u64, xmm0: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    match ret_type {
        "void" => {}
        "u8" | "i8" | "bool" => out[0] = rax as u8,
        "u16" | "i16" => out[0..2].copy_from_slice(&(rax as u16).to_le_bytes()),
        "u32" | "i32" => out[0..4].copy_from_slice(&(rax as u32).to_le_bytes()),
        "f32" => out[0..4].copy_from_slice(&xmm0[0..4]),
        "f64" => out[0..8].copy_from_slice(&xmm0[0..8]),
        "__m128" | "__m128i" | "__m128d" => out.copy_from_slice(xmm0),
        _ => out[0..8].copy_from_slice(&rax.to_le_bytes()),
    }
    out
}

unsafe fn run_stress_once(
    api: &UcApi,
    uc: UcEngine,
    entry: u64,
    fl_types: &[String],
    ret_type: &str,
    case: &StressCase,
    poison: u64,
    invert_stack: bool,
    check_callee_saved: bool,
    arena_pages: &[u64],
    global_pages: &HashMap<u64, (Vec<u8>, bool)>,
    got_slots: &[(u64, u64)],
    mocks_by_addr: &HashMap<u64, usize>,
    mock_widths: &HashMap<usize, Vec<u32>>,
) -> Result<([u8; 16], Vec<(usize, Vec<u64>)>, BTreeSet<u64>, bool), String> {
    let fill_b = if invert_stack { !((poison & 0xFF) as u8) } else { (poison & 0xFF) as u8 };
    let mut stack_buf = [fill_b; 8192];
    let extra_gp = case.args.len().saturating_sub(6);
    let frame_extra = ((extra_gp + 1) / 2) * 16; // keep sp % 16 == 8 at entry
    let sp = STACK_BASE + STACK_SIZE - 8 - frame_extra as u64;
    let sp_off = (sp - (STACK_BASE + STACK_SIZE - 8192)) as usize;
    stack_buf[sp_off..sp_off + 8].copy_from_slice(&END_PC.to_le_bytes());
    for (k, &arg) in case.args.iter().skip(6).enumerate() {
        let aoff = sp_off + 8 + k * 8;
        if aoff + 8 <= stack_buf.len() {
            stack_buf[aoff..aoff + 8].copy_from_slice(&arg.to_le_bytes());
        }
    }
    let _ = (api.mem_write)(uc, STACK_BASE + STACK_SIZE - 8192, stack_buf.as_ptr(), 8192);

    // Deterministic arena init (NEVER mixed with stack poison!)
    let mut pbuf = [0u8; 4096];
    for &pg in arena_pages {
        fill_pattern(&mut pbuf, case.seed ^ pg, case.zero_bg);
        let _ = (api.mem_write)(uc, pg, pbuf.as_ptr(), 4096);
    }
    // Deterministic writable global init
    for (&pg, (bytes, writable)) in global_pages {
        if *writable {
            if case.global_mode == 2 {
                fill_pattern(&mut pbuf, case.seed ^ pg, false);
                let _ = (api.mem_write)(uc, pg, pbuf.as_ptr(), 4096);
            } else {
                let _ = (api.mem_write)(uc, pg, bytes.as_ptr(), 4096);
            }
        }
    }
    // Apply GOT slots & explicit case writes
    for &(gaddr, gval) in got_slots {
        let _ = (api.mem_write)(uc, gaddr, gval.to_le_bytes().as_ptr(), 8);
    }
    for &(waddr, width, wval) in &case.writes {
        let n = (width as usize).min(8);
        let _ = (api.mem_write)(uc, waddr, wval.to_le_bytes().as_ptr(), n);
    }

    // Registers
    let _ = (api.reg_write)(uc, UC_X86_REG_RSP, &sp as *const u64 as *const c_void);
    let _ = (api.reg_write)(uc, UC_X86_REG_RBP, &sp as *const u64 as *const c_void);
    let eflags: u64 = 0x202;
    let mxcsr: u32 = 0x1F80;
    let _ = (api.reg_write)(uc, UC_X86_REG_EFLAGS, &eflags as *const u64 as *const c_void);
    let _ = (api.reg_write)(uc, UC_X86_REG_MXCSR, &mxcsr as *const u32 as *const c_void);
    let callee_saved: u64 = 0x5555_0000_0000_0000 | poison;
    for r in [UC_X86_REG_RBX, UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15] {
        let _ = (api.reg_write)(uc, r, &callee_saved as *const u64 as *const c_void);
    }
    for (idx, &val) in case.args.iter().take(6).enumerate() {
        let _ = (api.reg_write)(uc, GP_ARG_REGS[idx], &val as *const u64 as *const c_void);
    }
    for (idx, &fval) in case.floats.iter().take(8).enumerate() {
        let mut xmm = [0u8; 16];
        let is_f64 = fl_types.get(idx).map(|s| s == "f64").unwrap_or(false);
        if is_f64 {
            xmm[0..8].copy_from_slice(&fval.to_le_bytes());
        } else {
            xmm[0..4].copy_from_slice(&(fval as u32).to_le_bytes());
        }
        let _ = (api.reg_write)(uc, UC_X86_REG_XMM0 + idx as c_int, xmm.as_ptr() as *const c_void);
    }

    let mut ctx = StressRunCtx {
        api,
        mocks_by_addr,
        mock_widths,
        tramp_rets: &case.tramp_rets,
        slot_call_idx: HashMap::new(),
        mock_calls: Vec::new(),
        dirty_pages: BTreeSet::new(),
        saw_stack_ptr_arg: false,
        faulted: false,
    };
    let ud = &mut ctx as *mut StressRunCtx as *mut c_void;
    let mut hooks: Vec<UcHook> = Vec::with_capacity(mocks_by_addr.len() + 1);
    let mut hw: UcHook = 0;
    let _ = (api.hook_add)(uc, &mut hw, UC_HOOK_MEM_WRITE, hook_stress_write as *mut c_void, ud, 1, 0);
    hooks.push(hw);
    for &maddr in mocks_by_addr.keys() {
        let mut hm: UcHook = 0;
        let _ = (api.hook_add)(uc, &mut hm, UC_HOOK_CODE, hook_stress_mock as *mut c_void, ud, maddr, maddr);
        hooks.push(hm);
    }

    let err = (api.emu_start)(uc, entry, END_PC, 0, MAX_STRESS_STEPS);
    for h in hooks {
        let _ = (api.hook_del)(uc, h);
    }

    let mut rip: u64 = 0;
    let mut rax: u64 = 0;
    let mut xmm0 = [0u8; 16];
    let _ = (api.reg_read)(uc, UC_X86_REG_RIP, &mut rip as *mut u64 as *mut c_void);
    let _ = (api.reg_read)(uc, UC_X86_REG_RAX, &mut rax as *mut u64 as *mut c_void);
    let _ = (api.reg_read)(uc, UC_X86_REG_XMM0, xmm0.as_mut_ptr() as *mut c_void);

    if err != UC_ERR_OK || ctx.faulted || rip != END_PC {
        return Err(format!("uc_err={} faulted={} rip=0x{:x}", err, ctx.faulted, rip));
    }
    if check_callee_saved {
        for r in [UC_X86_REG_RBX, UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15] {
            let mut rv: u64 = 0;
            let _ = (api.reg_read)(uc, r, &mut rv as *mut u64 as *mut c_void);
            if rv != callee_saved {
                return Err(format!("callee_saved clobbered reg={} expected=0x{:x} got=0x{:x}", r, callee_saved, rv));
            }
        }
    }
    let ret_b = mask_ret_bytes(ret_type, rax, &xmm0);
    Ok((ret_b, ctx.mock_calls, ctx.dirty_pages, ctx.saw_stack_ptr_arg))
}

fn int_mask(ty: &str) -> u64 {
    match ty {
        "u8" | "i8" | "bool" => 0xFF,
        "u16" | "i16" => 0xFFFF,
        "u32" | "i32" => 0xFFFF_FFFF,
        _ => u64::MAX,
    }
}

fn handle_stress_diff(
    api: &UcApi,
    native: Option<&NativeApi>,
    vm: &mut PersistentVm,
    elf: &ElfImg,
    obj: &HashMap<String, JVal>,
) -> String {
    let t0 = Instant::now();
    let fn_addr = obj.get("addr").and_then(|v| v.as_u64()).unwrap_or(0);
    let fn_size = obj.get("size").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
    let lib_so = obj.get("lib_so").and_then(|v| v.as_str()).unwrap_or("");
    let symbol = obj.get("symbol").and_then(|v| v.as_str()).unwrap_or("");
    let ret_type = obj.get("ret_type").and_then(|v| v.as_str()).unwrap_or("u64");
    let count = obj.get("count").and_then(|v| v.as_u64()).unwrap_or(128).min(512) as usize;

    let gp_types: Vec<String> = obj.get("gp_types").and_then(|v| v.as_arr())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default();
    let fl_types: Vec<String> = obj.get("fl_types").and_then(|v| v.as_arr())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default();
    let arena_pages: Vec<u64> = obj.get("arena_pages").and_then(|v| v.as_arr())
        .map(|a| a.iter().filter_map(|x| x.as_u64()).collect())
        .unwrap_or_default();
    let global_pages: Vec<u64> = obj.get("global_pages").and_then(|v| v.as_arr())
        .map(|a| a.iter().filter_map(|x| x.as_u64()).collect())
        .unwrap_or_default();
    let got_slots: Vec<(u64, u64)> = obj.get("got_slots").and_then(|v| v.as_arr())
        .map(|a| a.iter().filter_map(|x| {
            let pair = x.as_arr()?;
            if pair.len() >= 2 { Some((pair[0].as_u64()?, pair[1].as_u64()?)) } else { None }
        }).collect())
        .unwrap_or_default();

    let mut mock_slots: Vec<MockSlotSpec> = Vec::new();
    let mut retail_mocks: HashMap<u64, usize> = HashMap::new();
    let mut mock_widths: HashMap<usize, Vec<u32>> = HashMap::new();
    if let Some(marr) = obj.get("mock_slots").and_then(|v| v.as_arr()) {
        for m in marr {
            if let Some(mo) = m.as_obj() {
                if let (Some(id), Some(name), Some(addr)) = (
                    mo.get("id").and_then(|v| v.as_u64()),
                    mo.get("name").and_then(|v| v.as_str()),
                    mo.get("address").and_then(|v| v.as_u64()),
                ) {
                    let widths: Vec<u32> = mo.get("widths").and_then(|v| v.as_arr())
                        .map(|a| a.iter().filter_map(|x| x.as_u64().map(|u| u as u32)).collect())
                        .unwrap_or_default();
                    let sid = id as usize;
                    retail_mocks.insert(addr, sid);
                    mock_widths.insert(sid, widths.clone());
                    mock_slots.push(MockSlotSpec { id: sid, name: name.to_string() });
                }
            }
        }
    }

    let mut base_cases: Vec<StressCase> = Vec::new();
    if let Some(carr) = obj.get("cases").and_then(|v| v.as_arr()) {
        for cv in carr {
            let Some(co) = cv.as_obj() else { continue };
            let seed = co.get("seed").and_then(|v| v.as_u64()).unwrap_or(16000);
            let zero_bg = co.get("zero_bg").and_then(|v| v.as_bool()).unwrap_or(false);
            let global_mode = co.get("global_mode").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
            let args: Vec<u64> = co.get("args").and_then(|v| v.as_arr())
                .map(|a| a.iter().filter_map(|x| x.as_u64()).collect())
                .unwrap_or_default();
            let floats: Vec<u64> = co.get("floats").and_then(|v| v.as_arr())
                .map(|a| a.iter().filter_map(|x| x.as_u64()).collect())
                .unwrap_or_default();
            let writes: Vec<(u64, u32, u64)> = co.get("writes").and_then(|v| v.as_arr())
                .map(|a| a.iter().filter_map(|x| {
                    let w = x.as_arr()?;
                    if w.len() >= 3 { Some((w[0].as_u64()?, w[1].as_u64()? as u32, w[2].as_u64()?)) } else { None }
                }).collect())
                .unwrap_or_default();
            let mut tramp_rets: HashMap<usize, Vec<u64>> = HashMap::new();
            if let Some(to) = co.get("tramp_rets").and_then(|v| v.as_obj()) {
                for (k, v) in to {
                    if let Ok(kid) = k.parse::<usize>() {
                        if let Some(arr) = v.as_arr() {
                            tramp_rets.insert(kid, arr.iter().filter_map(|x| x.as_u64()).collect());
                        } else if let Some(u) = v.as_u64() {
                            tramp_rets.insert(kid, vec![u]);
                        }
                    }
                }
            }
            base_cases.push(StressCase { seed, zero_bg, global_mode, args, floats, writes, tramp_rets });
        }
    }
    if base_cases.is_empty() || lib_so.is_empty() || symbol.is_empty() {
        return r#"{"ok":true,"fallback":true,"reason":"missing_inputs"}"#.to_string();
    }

    // Ensure retail_vm has all arena_pages and global_pages mapped
    let mut retail_globals: HashMap<u64, (Vec<u8>, bool)> = HashMap::new();
    unsafe {
        for &pg in &arena_pages {
            if !vm.mapped_arena_pages.contains(&pg) {
                if (api.mem_map)(vm.uc, pg, 4096, UC_PROT_READ | UC_PROT_WRITE) == UC_ERR_OK {
                    vm.mapped_arena_pages.insert(pg);
                }
            }
        }
        for &pg in &global_pages {
            if !vm.in_rx(pg) && !vm.mapped_global_pages.contains_key(&pg) {
                if let Some((bytes, writable)) = elf.find_page(pg) {
                    let prot = if writable { UC_PROT_READ | UC_PROT_WRITE } else { UC_PROT_READ };
                    if (api.mem_map)(vm.uc, pg, 4096, prot) == UC_ERR_OK {
                        let _ = (api.mem_write)(vm.uc, pg, bytes.as_ptr(), 4096);
                        vm.mapped_global_pages.insert(pg, (bytes, writable));
                    }
                }
            }
            if let Some(entry) = vm.mapped_global_pages.get(&pg) {
                retail_globals.insert(pg, entry.clone());
            }
        }
    }

    // Load candidate.so into dedicated rust_vm
    let (rust_uc, rust_entry, rust_mocks, rust_globals) = match unsafe {
        load_candidate_so_vm(api, lib_so, symbol, &mock_slots, elf, &arena_pages, &global_pages)
    } {
        Ok(v) => v,
        Err(reason) => {
            return format!(
                r#"{{"ok":true,"fallback":true,"reason":"{}","elapsed_ms":{}}}"#,
                json_escape_str(&reason),
                t0.elapsed().as_millis()
            );
        }
    };

    let mut rng = Rng(0xCE6A_716u64 ^ fn_addr | 1);
    let edge_ints: [u64; 15] = [0, 1, 2, 3, 4, 7, 8, 15, 16, 32, 64, 0xFF, 0x7FFF_FFFF, 0x8000_0000, 0xFFFF_FFFF];
    let edge_f32: [u64; 10] = [
        0x0000_0000, 0x8000_0000, 0x3F80_0000, 0xBF80_0000, 0x3F00_0000,
        0x4000_0000, 0x42C8_0000, 0xC2C8_0000, 0x4E80_0000, 0x3400_0000,
    ];
    let edge_f64: [u64; 8] = [
        0x0000_0000_0000_0000, 0x8000_0000_0000_0000, 0x3FF0_0000_0000_0000, 0xBFF0_0000_0000_0000,
        0x3FE0_0000_0000_0000, 0x4000_0000_0000_0000, 0x4059_0000_0000_0000, 0xC059_0000_0000_0000,
    ];

    let mut tested = 0usize;
    let mut mismatch: Option<String> = None;
    let mut need_fallback_reason: Option<&'static str> = None;

    let deadline = t0 + Duration::from_millis(1200);
    for i in 0..count {
        if Instant::now() >= deadline {
            if tested < 4 {
                need_fallback_reason = Some("budget_exceeded");
            }
            break;
        }
        let src = &base_cases[i % base_cases.len()];
        let mut args = src.args.clone();
        for (j, t) in gp_types.iter().enumerate() {
            if j >= args.len() { break; }
            if t != "ptr" && !is_arena_any(args[j]) && (rng.next() % 100) < 72 {
                let mask = int_mask(t);
                let pick = rng.next() % 100;
                if pick < 30 {
                    let deltas: [i64; 6] = [-2, -1, 0, 1, 2, 4];
                    let d = deltas[(rng.next() as usize) % deltas.len()];
                    args[j] = (args[j].wrapping_add(d as u64)) & mask;
                } else if pick < 55 {
                    args[j] = edge_ints[(rng.next() as usize) % edge_ints.len()] & mask;
                } else {
                    args[j] = rng.next() & mask;
                }
            }
        }
        let mut floats = src.floats.clone();
        for (j, t) in fl_types.iter().enumerate() {
            if j >= floats.len() { break; }
            if (rng.next() % 100) < 72 {
                if t == "f64" {
                    floats[j] = edge_f64[(rng.next() as usize) % edge_f64.len()];
                } else {
                    floats[j] = edge_f32[(rng.next() as usize) % edge_f32.len()];
                }
            }
        }
        let mut writes = Vec::with_capacity(src.writes.len());
        for &(waddr, width, wval) in &src.writes {
            if width == 8 && (is_arena_any(wval) || (wval >= 0x5200_0000 && wval < 0x5220_0000)) {
                writes.push((waddr, width, wval));
            } else if (rng.next() % 100) < 45 {
                let mask = if width >= 8 { u64::MAX } else { (1u64 << (8 * width)) - 1 };
                let nv = if (rng.next() % 100) < 40 {
                    edge_ints[(rng.next() as usize) % edge_ints.len()] & mask
                } else {
                    rng.next() & mask
                };
                writes.push((waddr, width, nv));
            } else {
                writes.push((waddr, width, wval));
            }
        }
        let mut tramp_rets = HashMap::new();
        for (&k, seq) in &src.tramp_rets {
            if seq.len() > 1 {
                tramp_rets.insert(k, seq.clone());
            } else if let Some(&v) = seq.first() {
                if is_arena_any(v) {
                    tramp_rets.insert(k, vec![v]);
                } else if (rng.next() % 100) < 45 {
                    let nv = match rng.next() % 5 {
                        0 => 0,
                        1 => 1,
                        2 => 2,
                        3 => 0xFFFF_FFFF,
                        _ => rng.next() & 0xFFFF_FFFF,
                    };
                    tramp_rets.insert(k, vec![nv]);
                } else {
                    tramp_rets.insert(k, vec![v]);
                }
            }
        }
        let case = StressCase {
            seed: 160000 + i as u64,
            zero_bg: (i % 3) == 0,
            global_mode: src.global_mode,
            args,
            floats,
            writes,
            tramp_rets,
        };

        // 1. Retail run (poison=31)
        let Ok((ret1, calls1, dirty1, stack_arg1)) = (unsafe {
            run_stress_once(
                api, vm.uc, fn_addr, &fl_types, ret_type, &case, 31, false, false,
                &arena_pages, &retail_globals, &got_slots, &retail_mocks, &mock_widths,
            )
        }) else {
            continue;
        };
        if stack_arg1 {
            need_fallback_reason = Some("stack_ptr_mock_arg");
            break;
        }
        let mut mem1: HashMap<u64, [u8; 4096]> = HashMap::with_capacity(dirty1.len());
        unsafe {
            for &pg in &dirty1 {
                let mut buf = [0u8; 4096];
                if (api.mem_read)(vm.uc, pg, buf.as_mut_ptr(), 4096) == UC_ERR_OK {
                    mem1.insert(pg, buf);
                }
            }
        }

        // 2. Retail determinism check (poison=799, inverted stack)
        let Ok((ret2, calls2, dirty2, _)) = (unsafe {
            run_stress_once(
                api, vm.uc, fn_addr, &fl_types, ret_type, &case, 799, true, false,
                &arena_pages, &retail_globals, &got_slots, &retail_mocks, &mock_widths,
            )
        }) else {
            continue;
        };
        if ret2 != ret1 || calls2 != calls1 || dirty2 != dirty1 {
            continue;
        }
        let mut det_mem_ok = true;
        unsafe {
            let mut buf = [0u8; 4096];
            for (&pg, ref_b) in &mem1 {
                if (api.mem_read)(vm.uc, pg, buf.as_mut_ptr(), 4096) != UC_ERR_OK || &buf != ref_b {
                    det_mem_ok = false;
                    break;
                }
            }
        }
        if !det_mem_ok {
            continue;
        }

        // 3. Rust candidate run (poison=987 + callee-saved ABI check)
        let (ret_r, calls_r, dirty_r, stack_arg_r) = match unsafe {
            run_stress_once(
                api, rust_uc, rust_entry, &fl_types, ret_type, &case, 987, false, true,
                &arena_pages, &rust_globals, &got_slots, &rust_mocks, &mock_widths,
            )
        } {
            Ok(v) => v,
            Err(e) => {
                mismatch = Some(format!(
                    "Native stress mismatch in execution (fuzz {}): candidate faulted/clobbered ({}) | args={:?}",
                    i, e, &case.args[..case.args.len().min(6)]
                ));
                break;
            }
        };
        if stack_arg_r {
            need_fallback_reason = Some("stack_ptr_mock_arg");
            break;
        }

        if ret_r != ret1 {
            let r1_u64 = u64::from_le_bytes(ret1[0..8].try_into().unwrap());
            let rr_u64 = u64::from_le_bytes(ret_r[0..8].try_into().unwrap());
            mismatch = Some(format!(
                "Native stress mismatch in return (fuzz {}): expected=0x{:x} actual=0x{:x} (ret_type={}) | args={:?}",
                i, r1_u64, rr_u64, ret_type, &case.args[..case.args.len().min(6)]
            ));
            break;
        }
        if calls_r != calls1 {
            mismatch = Some(format!(
                "Native stress mismatch in calls (fuzz {}): expected={:?} actual={:?} | args={:?}",
                i, &calls1[..calls1.len().min(4)], &calls_r[..calls_r.len().min(4)], &case.args[..case.args.len().min(6)]
            ));
            break;
        }
        // Byte-for-byte memory comparison on union of dirty pages
        let mut all_dirty: BTreeSet<u64> = dirty1.clone();
        all_dirty.extend(dirty_r.iter().copied());
        let mut mem_diff: Option<String> = None;
        unsafe {
            let mut r_buf = [0u8; 4096];
            let mut ref_fallback = [0u8; 4096];
            for pg in all_dirty {
                if (api.mem_read)(rust_uc, pg, r_buf.as_mut_ptr(), 4096) != UC_ERR_OK {
                    mem_diff = Some(format!("candidate unmapped dirty page 0x{:x}", pg));
                    break;
                }
                let expected_slice: &[u8; 4096] = if let Some(b) = mem1.get(&pg) {
                    b
                } else {
                    let _ = (api.mem_read)(vm.uc, pg, ref_fallback.as_mut_ptr(), 4096);
                    &ref_fallback
                };
                if &r_buf != expected_slice {
                    let off = r_buf.iter().zip(expected_slice.iter()).position(|(a, b)| a != b).unwrap_or(0);
                    mem_diff = Some(format!(
                        "memory diff at 0x{:x} (page 0x{:x}+0x{:x}): expected=0x{:02x} actual=0x{:02x}",
                        pg + off as u64, pg, off, expected_slice[off], r_buf[off]
                    ));
                    break;
                }
            }
        }
        if let Some(md) = mem_diff {
            mismatch = Some(format!(
                "Native stress mismatch in memory (fuzz {}): {} | args={:?}",
                i, md, &case.args[..case.args.len().min(6)]
            ));
            break;
        }
        tested += 1;
    }

    unsafe {
        let _ = (api.close)(rust_uc);
    }

    if let Some(reason) = need_fallback_reason {
        return format!(
            r#"{{"ok":true,"fallback":true,"reason":"{}","tested":{},"elapsed_ms":{}}}"#,
            reason,
            tested,
            t0.elapsed().as_millis()
        );
    }
    if let Some(m) = mismatch {
        return format!(
            r#"{{"ok":true,"passed":false,"fallback":false,"tested":{},"elapsed_ms":{},"mismatch":"{}"}}"#,
            tested,
            t0.elapsed().as_millis(),
            json_escape_str(&m)
        );
    }
    if tested < 4 && count >= 8 {
        return format!(
            r#"{{"ok":true,"fallback":true,"reason":"too_few_native_cases","tested":{},"elapsed_ms":{}}}"#,
            tested,
            t0.elapsed().as_millis()
        );
    }

    // Bonus hardware AVX2/FMA3 differential burst for pure register-only leaves!
    let mut native_tested = 0usize;
    if mock_slots.is_empty() && global_pages.is_empty() && arena_pages.is_empty() && native.is_some() && fn_size > 0 {
        let mut nobj = HashMap::new();
        nobj.insert("addr".to_string(), JVal::Int(fn_addr as i64));
        nobj.insert("size".to_string(), JVal::Int(fn_size as i64));
        nobj.insert("lib_so".to_string(), JVal::Str(lib_so.to_string()));
        nobj.insert("symbol".to_string(), JVal::Str(symbol.to_string()));
        nobj.insert("ret_kind".to_string(), JVal::Str(ret_type.to_string()));
        nobj.insert("count".to_string(), JVal::Int(256));
        let nres = handle_native_leaf_fuzz(native, elf, &nobj);
        if nres.contains(r#""ok":false"#) && nres.contains(r#""mismatch":"#) {
            return format!(
                r#"{{"ok":true,"passed":false,"fallback":false,"tested":{},"elapsed_ms":{},"mismatch":"{}"}}"#,
                tested,
                t0.elapsed().as_millis(),
                json_escape_str(&nres)
            );
        }
        if let Some(pos) = nres.find(r#""tested":"#) {
            let tail = &nres[pos + 9..];
            let end = tail.bytes().take_while(|b| b.is_ascii_digit()).count();
            native_tested = tail[..end].parse().unwrap_or(0);
        }
    }

    format!(
        r#"{{"ok":true,"passed":true,"fallback":false,"tested":{},"native_tested":{},"elapsed_ms":{}}}"#,
        tested,
        native_tested,
        t0.elapsed().as_millis()
    )
}

fn handle_request(api: &UcApi, native: Option<&NativeApi>, vm: &mut PersistentVm, elf: &ElfImg, line: &str) -> String {
    let t0 = Instant::now();
    let mut jp = JParser { b: line.as_bytes(), i: 0 };
    let root = match jp.parse() {
        Some(v) => v,
        None => return r#"{"ok":false,"error":"invalid json"}"#.to_string(),
    };
    let obj = match root.as_obj() {
        Some(m) => m,
        None => return r#"{"ok":false,"error":"expected object"}"#.to_string(),
    };
    if obj.get("mode").and_then(|v| v.as_str()) == Some("native_leaf_fuzz") {
        return handle_native_leaf_fuzz(native, elf, obj);
    }
    if obj.get("mode").and_then(|v| v.as_str()) == Some("stress_diff") {
        return handle_stress_diff(api, native, vm, elf, obj);
    }
    let fn_addr = obj.get("addr").and_then(|v| v.as_u64()).unwrap_or(0);
    let fn_size = obj.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
    let target_cases = obj.get("target_cases").and_then(|v| v.as_u64()).unwrap_or(14) as usize;
    let budget_ms = obj.get("budget_ms").and_then(|v| v.as_u64()).unwrap_or(180);
    let deadline = t0 + Duration::from_millis(budget_ms);

    let gp_types: Vec<String> = obj
        .get("gp_types")
        .and_then(|v| v.as_arr())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default();
    let fl_count = obj.get("fl_count").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
    let pre_globals: Vec<u64> = obj
        .get("pre_global_pages")
        .and_then(|v| v.as_arr())
        .map(|a| a.iter().filter_map(|x| x.as_u64()).collect())
        .unwrap_or_default();
    let hints: Vec<u64> = obj
        .get("hints")
        .and_then(|v| v.as_arr())
        .map(|a| a.iter().filter_map(|x| x.as_u64()).collect())
        .unwrap_or_else(|| vec![0, 1, 2, 3, 4, 8, 16, 255, u64::MAX]);

    let mut mocks: HashMap<u64, usize> = HashMap::new();
    let mut num_mocks = 0usize;
    if let Some(marr) = obj.get("mocks").and_then(|v| v.as_arr()) {
        for m in marr {
            if let Some(mo) = m.as_obj() {
                if let (Some(id), Some(ad)) = (
                    mo.get("id").and_then(|v| v.as_u64()),
                    mo.get("addr").and_then(|v| v.as_u64()),
                ) {
                    mocks.insert(ad, id as usize);
                    num_mocks = num_mocks.max(id as usize + 1);
                }
            }
        }
    }

    let mut used_arena: BTreeSet<u64> = BTreeSet::new();
    let mut used_globals: BTreeSet<u64> = BTreeSet::new();
    let mut next_obj: u64 = 0;
    let mut alloc_obj = || -> u64 {
        let a = ARENA_BASE + next_obj * OBJ_STRIDE;
        next_obj = (next_obj + 1) % 64;
        a
    };

    let mut selected: Vec<Case> = Vec::new();
    let mut all_pcs: HashSet<u64> = HashSet::new();
    let mut all_edges: HashSet<(u64, u64)> = HashSet::new();
    let mut read_pool: Vec<(u64, u32)> = Vec::new();
    let mut evals: u32 = 0;

    let try_case = |cand: &Case,
                    vm: &mut PersistentVm,
                    selected: &mut Vec<Case>,
                    all_pcs: &mut HashSet<u64>,
                    all_edges: &mut HashSet<(u64, u64)>,
                    read_pool: &mut Vec<(u64, u32)>,
                    used_arena: &mut BTreeSet<u64>,
                    used_globals: &mut BTreeSet<u64>,
                    evals: &mut u32|
     -> bool {
        *evals += 1;
        let r1 = unsafe {
            run_case(api, vm, elf, fn_addr, fn_size, &mocks, &pre_globals, cand, 31, used_arena, used_globals)
        };
        let (o1, pcs1, edges1, reads1, _) = match r1 {
            Some(v) => v,
            None => return false,
        };
        // Fast double-poison determinism filter natively in Rust!
        *evals += 1;
        let r2 = unsafe {
            run_case(api, vm, elf, fn_addr, fn_size, &mocks, &pre_globals, cand, 799, used_arena, used_globals)
        };
        let (o2, _, _, _, _) = match r2 {
            Some(v) => v,
            None => return false,
        };
        if o1 != o2 {
            return false;
        }
        let new_edge = edges1.iter().any(|e| !all_edges.contains(e));
        let new_pc = pcs1.iter().any(|p| !all_pcs.contains(p));
        if selected.len() < 4 || new_edge || new_pc || selected.len() < target_cases {
            all_pcs.extend(pcs1);
            all_edges.extend(edges1);
            for rd in reads1 {
                if read_pool.len() < 64 && !read_pool.contains(&rd) {
                    read_pool.push(rd);
                }
            }
            selected.push(cand.clone());
            return true;
        }
        false
    };

    // Phase 1: Diverse initial seeds (pointers, hints, scalar->ptr promotion, mock ptr promotion)
    let scalar_vals: [u64; 10] = [0, 1, 2, 4, 8, 16, 0xFF, 0xFFFF_FFFF, 3, 64];
    let float_vals: [u32; 6] = [0x0000_0000, 0x3F80_0000, 0xBF80_0000, 0x3F00_0000, 0x4000_0000, 0x42C8_0000];
    for si in 0..10 {
        if selected.len() >= target_cases || Instant::now() >= deadline {
            break;
        }
        let mut args = Vec::with_capacity(gp_types.len());
        for t in &gp_types {
            if t == "ptr" {
                args.push(alloc_obj());
            } else {
                args.push(scalar_vals[si]);
            }
        }
        let floats = (0..fl_count).map(|fi| float_vals[(si + fi) % float_vals.len()]).collect();
        let tramp_rets = (0..num_mocks).map(|_| if si % 2 == 0 { 0 } else { 1 }).collect();
        let cand = Case {
            seed: 26000 + si as u64,
            zero_bg: si % 2 == 0,
            global_mode: (si % 3) as u32,
            args,
            floats,
            writes: Vec::new(),
            tramp_rets,
        };
        if !try_case(&cand, vm, &mut selected, &mut all_pcs, &mut all_edges, &mut read_pool, &mut used_arena, &mut used_globals, &mut evals) {
            // Try scalar->ptr promotion on u64 args + mock return pointer promotion
            let mut cand_p = cand.clone();
            let mut changed = false;
            for (idx, t) in gp_types.iter().enumerate() {
                if t == "u64" && !is_arena(cand_p.args[idx]) {
                    cand_p.args[idx] = alloc_obj();
                    changed = true;
                }
            }
            for k in 0..num_mocks {
                cand_p.tramp_rets[k] = alloc_obj();
                changed = true;
            }
            if changed {
                try_case(&cand_p, vm, &mut selected, &mut all_pcs, &mut all_edges, &mut read_pool, &mut used_arena, &mut used_globals, &mut evals);
            }
        }
    }

    // Phase 2: Fast native edge-guided mutation fuzzing on discovered cases + observed memory reads!
    let mut rng = Rng(0xA5A5_1234_5678_9ABC ^ fn_addr);
    let mut mut_i = 0u64;
    while !selected.is_empty() && selected.len() < target_cases && Instant::now() < deadline && mut_i < 64 {
        mut_i += 1;
        let base_idx = (rng.next() as usize) % selected.len();
        let mut cand = selected[base_idx].clone();
        cand.seed = 27000 + mut_i;
        cand.zero_bg = (mut_i % 2) == 0;
        let mode = rng.next() % 4;
        if mode == 0 && !gp_types.is_empty() {
            let idx = (rng.next() as usize) % gp_types.len();
            if gp_types[idx] != "ptr" && !hints.is_empty() {
                cand.args[idx] = hints[(rng.next() as usize) % hints.len()];
            }
        } else if mode == 1 && !read_pool.is_empty() {
            let (raddr, rsz) = read_pool[(rng.next() as usize) % read_pool.len()];
            let val = if !hints.is_empty() { hints[(rng.next() as usize) % hints.len()] } else { 1 };
            if cand.writes.len() < 8 {
                cand.writes.push((raddr, rsz, val));
            }
        } else if mode == 2 && fl_count > 0 {
            let fi = (rng.next() as usize) % fl_count;
            cand.floats[fi] = float_vals[(rng.next() as usize) % float_vals.len()];
        } else if num_mocks > 0 {
            let mi = (rng.next() as usize) % num_mocks;
            cand.tramp_rets[mi] = if !hints.is_empty() { hints[(rng.next() as usize) % hints.len()] } else { 1 };
        }
        try_case(&cand, vm, &mut selected, &mut all_pcs, &mut all_edges, &mut read_pool, &mut used_arena, &mut used_globals, &mut evals);
    }

    // Serialize JSON response cleanly
    let mut out = String::with_capacity(4096);
    out.push_str(r#"{"ok":true,"elapsed_ms":"#);
    out.push_str(&t0.elapsed().as_millis().to_string());
    out.push_str(r#","evals":"#);
    out.push_str(&evals.to_string());
    out.push_str(r#","pcs_hit":"#);
    out.push_str(&all_pcs.len().to_string());
    out.push_str(r#","edges_hit":"#);
    out.push_str(&all_edges.len().to_string());
    out.push_str(r#","arena_pages":["#);
    for (i, p) in used_arena.iter().enumerate() {
        if i > 0 { out.push(','); }
        out.push_str(&p.to_string());
    }
    out.push_str(r#"],"global_pages":["#);
    for (i, p) in used_globals.iter().enumerate() {
        if i > 0 { out.push(','); }
        out.push_str(&p.to_string());
    }
    out.push_str(r#"],"cases":["#);
    for (ci, c) in selected.iter().enumerate() {
        if ci > 0 { out.push(','); }
        out.push_str(&format!(
            r#"{{"seed":{},"zero_bg":{},"global_mode":{},"args":["#,
            c.seed,
            if c.zero_bg { "true" } else { "false" },
            c.global_mode
        ));
        for (i, a) in c.args.iter().enumerate() {
            if i > 0 { out.push(','); }
            out.push_str(&a.to_string());
        }
        out.push_str(r#"],"floats":["#);
        for (i, f) in c.floats.iter().enumerate() {
            if i > 0 { out.push(','); }
            out.push_str(&f.to_string());
        }
        out.push_str(r#"],"writes":["#);
        for (i, (wa, ws, wv)) in c.writes.iter().enumerate() {
            if i > 0 { out.push(','); }
            out.push_str(&format!("[{},{},{}]", wa, ws, wv));
        }
        out.push_str(r#"],"tramp_rets":{"#);
        for (i, tr) in c.tramp_rets.iter().enumerate() {
            if i > 0 { out.push(','); }
            out.push_str(&format!(r#""{}":{}"#, i, tr));
        }
        out.push_str("}}");
    }
    out.push_str("]}");
    out
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut elf_path = String::new();
    let mut uc_path = String::new();
    let mut native_path = String::new();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--elf" if i + 1 < args.len() => {
                elf_path = args[i + 1].clone();
                i += 2;
            }
            "--unicorn" if i + 1 < args.len() => {
                uc_path = args[i + 1].clone();
                i += 2;
            }
            "--native-lib" if i + 1 < args.len() => {
                native_path = args[i + 1].clone();
                i += 2;
            }
            _ => i += 1,
        }
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        eprintln!("Usage: decomp-cegar-rs --elf <eboot.elf> --unicorn <libunicorn.so.2> [--native-lib <libnative_runner.so>]");
        std::process::exit(0);
    }
    if elf_path.is_empty() || uc_path.is_empty() {
        eprintln!("Usage: decomp-cegar-rs --elf <eboot.elf> --unicorn <libunicorn.so.2> [--native-lib <libnative_runner.so>]");
        std::process::exit(2);
    }
    let api = unsafe {
        match UcApi::load(&uc_path) {
            Ok(a) => a,
            Err(e) => {
                eprintln!("decomp-cegar-rs: {}", e);
                std::process::exit(1);
            }
        }
    };
    let native_api = if !native_path.is_empty() {
        unsafe { NativeApi::load(&native_path) }
    } else {
        None
    };
    let elf = match ElfImg::load(&elf_path) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("decomp-cegar-rs: {}", e);
            std::process::exit(1);
        }
    };
    let mut vm = unsafe {
        match PersistentVm::new(&api, &elf) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("decomp-cegar-rs: {}", e);
                std::process::exit(1);
            }
        }
    };

    let stdin = io::stdin();
    let mut stdout = io::stdout().lock();
    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(_) => break,
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = handle_request(&api, native_api.as_ref(), &mut vm, &elf, trimmed);
        let _ = writeln!(stdout, "__RS_CEGAR__:{}", resp);
        let _ = stdout.flush();
    }
    unsafe {
        let _ = (api.close)(vm.uc);
    }
}
