# Windows RTX 5070 Ti Agent Handoff: Testing & Debugging `eboot_rust_hybrid.elf` (25,577 Rust Functions)

**Project:** inFAMOUS Second Son (`CUSA00004` 1.07) — PS4 Orbis Hybrid Rust ELF Verification  
**Bundle Location:** `\\TRUENAS\Personal\infamous-hybrid-elf-test\`  
**Goal:** Boot-test our freshly linked **25,577-function Rust Hybrid ELF** (`eboot_rust_hybrid.elf`), capture any runtime crash or visual/behavioral regression, symbolize exact faulting `func_XXXXXXXX` functions, bisect if needed (≤15 boots), and write structured crash reports back to `crash_reports.json` on the share so the Linux `decomp-rust` pipeline can fix and re-link them.

---

## 1. What's in This Bundle (`\\TRUENAS\Personal\infamous-hybrid-elf-test\`)

| File | Size | Purpose |
|---|---:|---|
| `eboot_rust_hybrid.elf` | `28.8 MB` | Retail Orbis ELF with **4 appended Rust `PT_LOAD` segments (`0x8000000`–`0x8b21000`)** and **25,577** active 5-byte `E9 rel32` jumps into our `-O2` Rust code (`0` unlinked, `0` ELF relocations). Remaining ~3% unverified functions stay retail. |
| `rust_payload.elf` | `17.3 MB` | Linked Rust PIE payload (`25,605` verified functions at `0x8000000`) used by `bisect_hybrid.py`. |
| `linked_symbols.json` | ~`1 MB` | Exact virtual address (`0x8000000+`) of every Rust function for instant RIP symbolization. |
| `verified_symbols.json` | `2.5 MB` | Ordered list (`0..25604`) of retail addresses & sizes for bisection and `--exclude`. |
| `relocations.json` | `3.1 MB` | Vtable/pointer relocation metadata for `bisect_hybrid.py`. |
| `ps4_hybrid_manifest.json` | `1.5 KB` | Exact appended `PT_LOAD` segment offsets, virtual addresses, and patch counts. |
| `polish_abi_report.json` | `9.2 KB` | Known cross-function ABI mismatch list (`925` mismatches; prime suspects if a function crashes on bad register/stack args!). |
| `bisect_hybrid.py` | standalone | Zero-dependency Windows Python 3 tool for **RIP symbolization**, **≤15-boot binary search (`--range LO:HI`)**, and **single-function exclusion (`--exclude func_XXXXXXXX`)**. |

*(Note: Retail `eboot.elf` is intentionally NOT included — point `--retail` at your own local decrypted `CUSA00004` 1.07 `eboot.bin` / `eboot.elf` when running `bisect_hybrid.py`.)*

---

## 2. Two Boot & Debug Paths (Pick Whichever Gets You a Stack Trace Fastest)

### Option A — Fastest Native Debugging: Local Build of `Castlesea/infamous-second-son-pc-port` + WinDbg/CDB
Castlesea's prebuilt release rejects modified ELFs via a hardcoded SHA-256 whitelist (`ExpectedEboots` in `pc-port/launcher/prepare_game.cpp:43-53`), **but building it locally from source with 2 tiny dev-only loader changes gives you 90+ FPS native x86-64 execution + instant CDB/WinDbg stack traces**:

1. Clone `https://github.com/Castlesea/infamous-second-son-pc-port` into a local scratch build folder (do **not** copy any GPL code into our Rust workspace — use strictly as an external Windows test runner!).
2. In `pc-port/launcher/prepare_game.cpp`:
   - Bypass or add a dev flag (`ISS_ALLOW_HYBRID_ELF=1`) skipping the `ExpectedEboots` SHA-256 check when loading `eboot_rust_hybrid.elf`.
   - Ensure the ELF segment mapper maps **all `PT_LOAD` segments** (`original_phnum = 11` → `new_phnum = 15`, mapping the 4 appended Rust segments at `vaddr 0x8000000`, `0x87d2000`, `0x8930988`, `0x8b21000` with `PF_R`/`PF_W`/`PF_X` permissions as specified in `ps4_hybrid_manifest.json`).
3. Run under **CDB / WinDbg** (or attach crash minidump handler). Whenever an access violation / illegal instruction occurs:
   - Record the **image base** (`base`) and faulting **`RIP`**, plus `RSP`, `RBP`, `RDI`, `RSI`, `RDX`, `RCX`, `R8`, `R9`, `RAX`, and the faulting instruction bytes.
   - Compute `rva = RIP - image_base` and immediately symbolize it:
     ```powershell
     python bisect_hybrid.py --symbolize 0x<rva_hex>
     ```
   - If `rva >= 0x8000000`, `bisect_hybrid.py` tells you the **exact Rust `func_XXXXXXXX` + byte offset** that faulted!
   - If `rva < 0x8000000` (inside retail code or trampoline), also symbolize the top 8 return addresses on the stack (`dq rsp L16`) to find the **most recent Rust caller** in `0x8000000..0x8b21000`!

### Option B — Zero-Build Quick Boot Test: `shadPS4`
`shadPS4` loads decrypted Orbis ELFs with appended `PT_LOAD` segments directly with **no SHA-256 check**:
1. Back up your local decrypted `CUSA00004` `eboot.bin`.
2. Copy `eboot_rust_hybrid.elf` in place as `eboot.bin`.
3. Launch under `shadPS4` with logging enabled (`shad_log.txt`).
4. Extract any faulting guest RIP / backtrace addresses from the log and symbolize them with:
   ```powershell
   python bisect_hybrid.py --symbolize 0x<rip_rva_hex>
   ```

---

## 3. Binary-Search Bisection & Single-Function Exclusion Workflow

If a crash occurs inside retail/runtime code (or causes a hang/black screen without a clear Rust stack frame), use `bisect_hybrid.py` to isolate the exact culprit function in **≤15 boots** (`log2(25605) ≈ 15`):

```powershell
# 1. Test first half [0 .. 12802) of Rust functions (rest stay retail):
python bisect_hybrid.py --retail C:\path\to\retail_eboot.elf --range 0:12802 --out eboot_bisect.elf

# 2. If 0:12802 crashes -> bisect 0:6401; if 0:12802 boots cleanly -> bisect 12802:25605!
# Repeat until HI - LO == 1, which prints the exact single culprit function!

# 3. Once you find a bad function (e.g. func_003A12C0), exclude ONLY it and test the other 25,576!
python bisect_hybrid.py --retail C:\path\to\retail_eboot.elf --exclude func_003A12C0 --out eboot_test.elf
```

### Quick Sanity Triage Before Deep Debugging
- Check `polish_abi_report.json` first! We already know there are `249` critical ABI mismatches queued on Linux (under-passed GP/XMM args or return ABI mismatches). If a crashing function or its caller appears in `polish_abi_report.json`, flag `"known_abi_mismatch": true` in your crash report — those are trivial 1-minute fixes back on Linux!
- Also check for **TLS (`DECOMP_THREAD_BASE` / `decomp_thread_base_ptr`)** crashes: if the crash is a `NULL` or `0x0+offset` read right after calling `decomp_thread_base_ptr`, note the exact RIP and `FS`/`GS` base so we verify our Orbis hybrid TLS bootstrap in `retail_runtime.rs`!

---

## 4. Reporting Results Back to Linux (`crash_reports.json`)

Write your test log and every isolated crash/bug to:
`\\TRUENAS\Personal\infamous-hybrid-elf-test\crash_reports.json`

Use this clean schema so the Linux pipeline can ingest and fix them immediately:

```json
{
  "runner": "castlesea-local | shadps4",
  "boot_stage_reached": "init | logos | main_menu | loading | ingame | crash_on_entry",
  "excluded_to_reach_stage": ["func_XXXXXXXX"],
  "crashes": [
    {
      "id": 1,
      "stage": "init",
      "exception": "ACCESS_VIOLATION_READ",
      "fault_addr": "0x0000000000000018",
      "rip_rva": "0x08123456",
      "symbolized": "func_003A12C0+0x46",
      "stack_rust_callers": ["func_003A12C0+0x46", "func_003A0110+0x120"],
      "registers": {"rax": "0x0", "rdi": "0x...", "rsi": "0x...", "rsp": "0x..."},
      "bisect_confirmed_culprit": "func_003A12C0",
      "known_abi_mismatch": false,
      "notes": "Brief description of what happened right before the crash"
    }
  ]
}
```
