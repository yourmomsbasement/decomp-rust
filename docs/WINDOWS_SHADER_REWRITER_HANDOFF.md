# Windows RTX 5070 Ti Agent Handoff: Deterministic PC-Native HLSL Rewriter (`spv_native/`)

**Project:** inFAMOUS Second Son (`CUSA00004`) — Native Windows x86-64 + Vulkan Port  
**Corpus Location:** `\\TRUENAS\Personal\infamous-shader-decomp-results\`  
**Target Hardware:** NVIDIA GeForce RTX 5070 Ti (Vulkan 1.3, `dxc` SPIR-V backend)  
**Goal:** Build a **100% deterministic Python/Rust HLSL rewriter + `dxc` compiler + RTX 5070 Ti differential verifier** that strips remaining AMD GCN / shadPS4 emulator artifacts from `hlsl_native/` across all **21,050 verified variants (`10,367` base hashes / `1,643` families)** at **\$0 LLM cost** for 99.5% of shaders, reserving targeted LLM/manual review strictly for the **8 Wave64-ballot families (9 shaders)** identified below.

---

## 1. Empirical Full-Corpus Audit (All 1,643 / 1,643 Unique Families)

A full static audit across every unique `family_id` in `hlsl_native/` (`339` VS, `1,981` PS, `8,047` CS base hashes) established:

| Artifact / Pattern | Families Affected | % of Corpus | Action |
|---|---:|---:|---|
| `buf_offsets0..2` shadPS4 sub-offset bit-unpacking | `1,643 / 1,643` | **100.0%** | **Deterministic:** fold to `0u` & simplify arithmetic |
| `ud_regs0..3` push-constant block (`PushConstants`/`AuxData`) | `1,643 / 1,643` | **100.0%** | **Deterministic:** preserve active `ud_regs` byte offsets; dead-eliminate unused `buf_offsets` reads |
| `precise` qualifiers (disables GPU FMA/fast-math) | `1,633 / 1,643` | **99.4%** | **Deterministic:** strip `precise`, auto-revert per shader if 5070 Ti ULP gate fails |
| `#ifdef ISS_NATIVE_PC ... #else` dead shadPS4 barycentric blocks | `822 / 1,643` | **50.0%** | **Deterministic:** bake `ISS_NATIVE_PC=1` and delete `#else` branches |
| `globallycoherent` on SSBOs (`618` total vs `607` with `Interlocked*`) | `618 / 1,643` | **37.6%** | **Deterministic:** keep `globallycoherent` **only** on buffers actually passed to `Interlocked*`; strip on all others |
| `WaveReadLaneFirst` (uniform scalar broadcast) | `427 / 1,643` | **26.0%** | Already Warp32-safe on NVIDIA; keep as-is |
| `gds_*` PS4 GDS counter SSBO (`1,738` base hashes) | `168 / 1,643` | **10.2%** | Keep binding index & `Interlocked*` semantics intact for Stage-A drop-in compatibility |
| `groupshared` LDS compute shaders | `30 / 1,643` | **1.8%** | **All 30 already have explicit `GroupMemoryBarrierWithGroupSync()`** (`0` barrier-free!) — verify under Warp32 on 5070 Ti |
| **Non-`WaveReadLaneFirst` Wave64 ops** (`WaveActiveBallot`, `WaveGetLaneIndex`, `WaveReadLaneAt`) | **`8 / 1,643`** | **0.5%** | **Targeted review (ONLY 9 shaders total — see Section 4)** |

---

## 2. Exact Integration Contract with Linux `windows-vulkan-crate`

The Linux decompilation workspace (`.decomp-rust/windows-vulkan-crate/src/subsystems/vulkan_renderer/shader_catalog.rs`) has **already ingested `shader_manifest.json`** (`10,367` base hashes, `86,719` descriptor bindings) into `shader_index.bin`.

At runtime, `ShaderCatalog::resolve_spv_path()` **automatically checks `spv_native/` FIRST** and falls back to `spv_compiled/`:

```text
\\TRUENAS\Personal\infamous-shader-decomp-results\
├── shader_manifest.json          # Existing input (READ-ONLY — never overwrite!)
├── hlsl_native\                  # Existing input (READ-ONLY)
├── spv_compiled\                 # Existing RTX 5070 Ti reference SPIR-V (READ-ONLY oracle!)
├── hlsl_pc_clean\                # NEW OUTPUT: cleaned PC-native HLSL ({vs,ps,cs}\*.hlsl + common\)
├── spv_native\                   # NEW OUTPUT: dxc -O3 compiled SPIR-V matching spv_compiled filenames!
└── shader_manifest_native.json   # NEW OUTPUT: per-hash rewrite stats, ULP delta, stripped flags, push-constant mask
```

### Critical Compatibility Rules (DO NOT BREAK)
1. **Filename parity:** Every output binary in `spv_native/` MUST use the **exact same basename** as `spv_verified` in `shader_manifest.json` (e.g., `spv_compiled/0x000000000003b61b.spv` → `spv_native/0x000000000003b61b.spv`).
2. **Preserve descriptor set 0 binding indices & buffer byte layouts:** Do **NOT** renumber `[[vk::binding(N, 0)]]` or change `ByteAddressBuffer` field byte offsets in Stage A! The decompiled Rust CPU code already fills GPU buffers in these exact byte layouts, and `shader_index.bin` encodes these exact binding numbers.
3. **Preserve `PushConstants` / `AuxData` byte offsets for `ud_regs0..3`, `xoffset..yscale`, `motion_param`, `scene_size`:** Only remove the runtime reads of `buf_offsets0..2` (folding buffer sub-offsets to `0u`). Keep the 128-byte push constant struct layout binary-compatible so CPU callers don't have to repack `ud_regs` yet.

---

## 3. Deterministic HLSL Rewriter Pipeline (Zero LLM Tokens)

Build a fast multi-process Python script (e.g. `rewrite_hlsl_native.py`) implementing these exact 6 passes per shader:

### Pass 1 — Preprocessor Bake (`ISS_NATIVE_PC = 1`)
- Remove `#define ISS_NATIVE_PC 1` guard boilerplate and evaluate `#ifdef ISS_NATIVE_PC ... #else ... #endif` / `#ifndef ISS_NATIVE_PC ... #endif` blocks deterministically, keeping only the `ISS_NATIVE_PC` branch.
- Eliminate trivial `RESOLVE_INTERP(field)` macro wrappers (`RESOLVE_INTERP(foo)` → `raw_in.foo`) and strip `#define RESOLVE_INTERP(...)`.

### Pass 2 — shadPS4 `buf_offsets0..2` Elimination & Constant Folding
- Detect local sub-offset declarations of the form:
  ```hlsl
  uint <var>_off = ((push_data.buf_offsets[012].[xyzw] >> <shift>u) & 0xFFu) >> 2u;
  ```
  (and any direct inline `(push_data.buf_offsets[012].[xyzw] ...)` expressions).
- Replace each `<var>_off` initializer with `0u` (or substitute `0u` directly at every use site and delete the unused local declaration).
- Apply algebraic simplification on address expressions:
  - `(0u + expr)` / `(expr + 0u)` → `expr`
  - `(0u * 4u)` → `0u`
  - `buf.Load((0u + idx) * 4u)` → `buf.Load(idx * 4u)`
  - `buf.Load(0u * 4u)` → `buf.Load(0u)`
- **Verification note:** In the RTX 5070 Ti differential harness, pass `buf_offsets0 = buf_offsets1 = buf_offsets2 = 0` to the `spv_compiled` reference run (matching native Vulkan where `VkDescriptorBufferInfo.offset` handles buffer alignment at bind time).

### Pass 3 — Per-Buffer `globallycoherent` Pruning
- Parse all `[[vk::binding(N, 0)]] globallycoherent RWByteAddressBuffer <buf_name>;` declarations.
- Scan the shader body for any atomic intrinsic referencing `<buf_name>` (`<buf_name>.InterlockedAdd`, `InterlockedMin`, `InterlockedMax`, `InterlockedAnd`, `InterlockedOr`, `InterlockedXor`, `InterlockedCompareExchange`, `InterlockedExchange`, `InterlockedCompareStore`, or passing `<buf_name>` into a helper function that performs `Interlocked*`).
- **Keep `globallycoherent`** on any buffer touched by atomics (including `gds_counter_buf`) and on any buffer where a `DeviceMemoryBarrier` is used; **remove `globallycoherent`** from all plain read/write SSBOs that have no cross-workgroup atomics.

### Pass 4 — `precise` Fast-Math Stripping (With Automatic Per-Shader Fallback)
- Strip standalone `precise` keyword qualifiers (`\bprecise\s+` → `""`) so `dxc -O3` and the NVIDIA driver can emit native `FFMA` / fast transcendentals.
- **Safety fallback:** If Pass 5's RTX 5070 Ti differential test reports `max_ulp > max(ref_max_ulp * 2, 64)` or any NaN/Inf/sign mismatch on a shader, automatically re-run compilation for that shader **with `precise` preserved** and record `"kept_precise": true` in `shader_manifest_native.json`.

### Pass 5 — `dxc` SPIR-V Compilation + RTX 5070 Ti Differential Gate
- Compile each cleaned shader with:
  ```powershell
  dxc.exe -T <stage>_6_5 -E main -spirv -fspv-target-env=vulkan1.3 -O3 `
      -I hlsl_pc_clean\common `
      -Fo spv_native\<hash>.spv `
      hlsl_pc_clean\<stage>\<file>.hlsl
  ```
  *(Use `-T vs_6_5` / `ps_6_5` / `cs_6_5` or `_6_6` as required by `WaveReadLaneFirst`; validate with `spirv-val` if installed.)*
- Run your existing RTX 5070 Ti Vulkan differential verifier comparing **`spv_native/<hash>.spv`** against **`spv_compiled/<hash>.spv`** (with `buf_offsets* = 0`, 32–64 randomized input cases per shader):
  - **Pass criteria:** identical atomic counters/buffers, bit-exact integers, float outputs within `max(ref_max_ulp * 2, 64)` ULP, zero NaN/Inf divergence.
  - **Auto-retry ladder on failure:**
    1. Full clean (Passes 1–4) → if fail:
    2. Keep `precise` (Passes 1–3 only) → if fail:
    3. Keep `precise` + `globallycoherent` (Passes 1–2 only) → if fail:
    4. Record in `failed_rewrites.json` and do **not** emit a broken `spv_native/<hash>.spv` (so `ShaderCatalog` safely falls back to `spv_compiled/<hash>.spv`).

### Pass 6 — Emit `shader_manifest_native.json`
Write a summary manifest in `\\TRUENAS\Personal\infamous-shader-decomp-results\shader_manifest_native.json`:
```json
{
  "rewriter_version": 1,
  "target_gpu_verified": "NVIDIA GeForce RTX 5070 Ti",
  "total_processed": 10367,
  "passed_full_clean": 0,
  "passed_with_precise": 0,
  "passed_minimal": 0,
  "reverted_to_compiled": 0,
  "wave64_audited": 8,
  "shaders": {
    "0x000000000003b61b": {
      "spv_native": "spv_native/0x000000000003b61b.spv",
      "tier": "full_clean",
      "max_ulp_vs_compiled": 1,
      "stripped_buf_offsets": true,
      "stripped_precise": true,
      "stripped_coherent_count": 2,
      "active_ud_regs": ["ud_regs0.x", "ud_regs0.y"]
    }
  }
}
```

---

## 4. Exact Tail Requiring Targeted Wave64 → Warp32 Review (ONLY 8 Families / 9 Shaders!)

Out of all **1,643 families**, **only these 8 families** use Wave intrinsics beyond `WaveReadLaneFirst`:

1. **`fam_1186_co`** (2 CS shaders) — `hlsl_native/cs/0x000000003cb121fc_0_tiled_image_wave_cull_lds_shared_f1186_cs.hlsl` (`WaveActiveBallot`, `WaveGetLaneIndex`)
2. **`fam_1455_co`** (1 CS shader) — `hlsl_native/cs/0x000000002523a250_0_tiled_image_wave_cull_lds_shared_f1455_cs.hlsl` (`WaveActiveBallot`, `WaveGetLaneIndex`)
3. **`fam_1259_co`** (1 CS shader) — `hlsl_native/cs/0x00000000c73c37c1_0_wave_cull_gds_compact_f1259_cs.hlsl` (`WaveActiveBallot`, `WaveGetLaneIndex`)
4. **`fam_0814_co`** (1 CS shader) — `hlsl_native/cs/0x00000000ce1675e0_0_tiled_image_wave_cull_lds_shared_f0814_cs.hlsl` (`WaveActiveBallot`, `WaveGetLaneIndex`)
5. **`fam_1507_fr`** (1 PS shader) — `hlsl_native/ps/0x0000000017f8dcf6_0_gbuffer_pbr_f1507_ps.hlsl` (`WaveGetLaneIndex`, `WaveReadLaneAt`)
6. **`fam_0483_fr`** (1 PS shader) — `hlsl_native/ps/0x000000002b2522ff_0_alpha_cutout_f0483_ps.hlsl` (`WaveActiveBallot`, `WaveGetLaneIndex`)
7. **`fam_0503_fr`** (1 PS shader) — `hlsl_native/ps/0x00000000961c93ba_0_material_shade_f0503_ps.hlsl` (`WaveActiveBallot`, `WaveGetLaneIndex`)
8. **`fam_0521_fr`** (1 PS shader) — `hlsl_native/ps/0x00000000f3ce73fa_0_alpha_cutout_f0521_ps.hlsl` (`WaveActiveBallot`, `WaveGetLaneIndex`)

**What to check on these 8 families (for NVIDIA Warp32 compatibility):**
- Anywhere `WaveActiveBallot(cond)` unpacks `.xy` expecting 64 lanes (`uint2` mask with lanes `32..63` in `.y`): verify `.y` is `0` on Warp32 and replace 64-lane ballot/prefix-sum/compaction with either `WavePrefixCountBits(cond)` + `WaveActiveCountBits(cond)` (subgroup-size-agnostic!) or `groupshared` workgroup-level compaction across 2 warps (`[numthreads(64,1,1)]`).
- Anywhere `WaveReadLaneAt(val, idx)` indexes `idx >= 32` in `fam_1507_fr`: replace with `groupshared` or quad-helper (`QuadReadAcrossX/Y/Diagonal`) if it's a 2×2 pixel derivative op.
- Re-verify all 9 shaders on the RTX 5070 Ti against `spv_compiled/`.

*(All 30 `groupshared` compute families already contain `GroupMemoryBarrierWithGroupSync()`, so Pass 5's 5070 Ti differential gate will validate them automatically — flag only if any show race/order nondeterminism across repeated runs.)*

---

## 5. Execution Checklist for the Windows Agent

1. **Dry-run on 50 diverse shaders** (15 CS + 15 PS + 15 VS + 5 `groupshared`/GDS) and verify `dxc` compile + RTX 5070 Ti differential pass rate (`>=98%`).
2. **Run full corpus (`10,367` base hashes)** across all CPU cores for `dxc` + batched GPU verification into `hlsl_pc_clean/` and `spv_native/`.
3. **Inspect & fix the 8 Wave64 families (9 shaders)** listed in Section 4.
4. **Write `shader_manifest_native.json`** and verify zero broken `.spv` files in `spv_native/` (every file starts with little-endian SPIR-V magic `0x07230203`).
5. **Done:** Once `spv_native/` is populated on `\\TRUENAS\Personal\infamous-shader-decomp-results\`, the Linux/Windows Rust `vulkan_renderer::shader_catalog::ShaderCatalog` automatically picks up every `spv_native/*.spv` with zero code changes!
