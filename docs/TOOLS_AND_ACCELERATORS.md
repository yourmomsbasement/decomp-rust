# Tools, Native Accelerators, MCP Bridge, and Hot-Swapping

Technical reference for the performance, worker-pool, MCP bridge, and live hot-swap subsystems in `decomp-rust`.

---

## 1. Architecture Overview

```text
Desktop UI (web/app.js)
  ├─ GET /state, GET /tools/status, POST /tools/update
  └─ Dashboard Daemon (dashboard.py, single warm process)
       ├─ Project + ElfImage (17 MB eboot.elf loaded once)
       ├─ ReplayWorkerPool (replay_pool.py, 6 LifoQueue crash-isolated workers)
       ├─ Rust CEGAR Worker (rust_accel.py -> decomp_cegar_rs + libnative_runner.so)
       ├─ Fast Negative-Control Cache (acceleration.py: objcopy + rust-lld, ~14.5ms)
       ├─ Native Status Scanner (decomp_status_rs, 12 threads, ~0.68s)
       ├─ Native Crate Exporter (decomp_export_rs, 12 threads, ~66ms harvest)
       ├─ Tool Reloader (tool_reloader.py, epoch-stamped pools + frozen SHA guard)
       └─ Loopback MCP RPC (/mcp/init, /mcp/list, /mcp/call; X-Decomp-MCP-Token)
            ▲
            │ HTTP/1.1 loopback (127.0.0.1)
            │
   Codex Solver (read-only sandbox, shell_tool disabled)
     └─ stdio JSON-RPC 2.0 ──▶ decomp_mcp_rs (~2ms startup, ~2 MB RSS)
```

---

## 2. Native Accelerators

All Rust binaries use **zero external crates** and compile directly with `rustc --edition=2021 -C opt-level=3 -A warnings`:

### `decomp_cegar_rs` (`native/decomp-cegar-rs/main.rs`)
- Persistent Unicorn VM process communicating via line-delimited JSON (`__RS_CEGAR__:`) managed by `src/decomp_rust/rust_accel.py`.
- Supports three modes:
  1. **Default CEGAR discovery & edge-guided mutation fuzzing**: demand-paged Unicorn execution (`5–12ms` per discovery batch).
  2. **`native_leaf_fuzz`**: loads `libnative_runner.so` via `dlopen` for hardware-speed x86-64 / AVX2 / FMA3 leaf execution (`~186k execs/sec`).
  3. **`stress_diff`**: native `stress=128` differential replay (loads `candidate.so` ELF64 `PT_LOAD` + `.dynsym`/`.rela.*` into a second Unicorn VM, runs mutated differential cases with return/mock-call/dirty-page memory/callee-saved verification, plus optional 256-case hardware AVX2 burst). Cuts eligible gen-16 `stress=128` latency from `1–7s` → `~12–390ms` with automatic fallback to frozen Python `replay_runtime.stress()` on any unsupported fixture or divergence.
- Build command:
  ```bash
  $RUSTC --edition=2021 -C opt-level=3 -A warnings native/decomp-cegar-rs/main.rs -o src/decomp_rust/decomp_cegar_rs -l dl
  ```
- Disable fallback env: `DECOMP_NO_RUST_ACCEL=1` (disables all `decomp_cegar_rs` modes) or `DECOMP_NO_RUST_STRESS=1` (disables `stress_diff` only).

### `decomp_status_rs` (`native/decomp-status-rs/main.rs`)
- Multi-threaded (up to 12 threads) scanner wired into `Project.status()` (`src/decomp_rust/cli.py`), using runner-SHA-validated `.decomp-rust/revision_cache.json`.
- Cuts cold `status(activity=True)` from `~39.4s` → `~0.68s` (`58×` faster, 0 diffs).
- Build command:
  ```bash
  $RUSTC --edition=2021 -C opt-level=3 -A warnings native/decomp-status-rs/main.rs -o src/decomp_rust/decomp_status_rs
  ```
- Disable fallback env: `DECOMP_NO_RUST_STATUS=1`.

### `decomp_export_rs` (`native/decomp-export-rs/main.rs`)
- Multi-threaded (up to 12 threads) Phase 3/4, readability, and audit accelerator wired into `crate_export.py`, `readability_polish.py`, `accuracy_audit.py`, and `windows_vulkan_port.py`:
  - `--harvest-runs <root> <runs.tsv>`: resolves latest verified `candidate.rs` paths across 22k+ functions in `~66ms`.
  - `--scan-relocs <elf> <addrs.tsv>`: scans retail `.rodata`/`.data`/`PT_SCE_RELRO` for 8-byte function pointers (`~87ms`, bit-for-bit parity with Python).
  - `--rename-symbol <dirs_csv> <retail_sym> <new_name> <kind> [prev_name]` & `--apply-renames <dirs_csv> <renames.tsv>`: 12-thread token-safe Rust symbol renamer preserving `#[link_name]` / `#[export_name]` ABI across workspaces (exact byte-for-byte parity with Python).
  - `--audit-scan <paths.tsv>`: 12-thread full-corpus `naked_asm!`/`global_asm!`/heavy-`asm!` audit scanner (`4×+` faster than Python, 100% parity).
  - `--port-analyze <paths.tsv>` & `--write-win-shards <shards.tsv>`: 12-thread callee/global/asm/TLS analyzer and parallel `extern "sysv64"` + Win64 TLS shard writer (cuts `export_windows_vulkan_crate` from `~28.9s` → `~9.5s`).
- Build command:
  ```bash
  $RUSTC --edition=2021 -C opt-level=3 -A warnings native/decomp-export-rs/main.rs -o src/decomp_rust/decomp_export_rs
  ```
- Disable fallback env: `DECOMP_NO_RUST_EXPORT=1`.

### `decomp_mcp_rs` (`native/decomp-mcp-rs/main.rs`)
- Zero-dependency stdio MCP JSON-RPC 2.0 bridge (supports both NDJSON and `Content-Length` framing) forwarding `initialize`, `ping`, `tools/list`, and `tools/call` to the running dashboard over `127.0.0.1` with `X-Decomp-MCP-Token`.
- Eliminates per-solver cold Python MCP startup (`~700ms / 90 MB` → `~2ms / 2 MB`) and routes `rust_verify` into the dashboard's already-warm `ReplayWorkerPool` and negative-control cache.
- Also supports direct CLI invocation:
  ```bash
  DECOMP_MCP_TOKEN=<token> src/decomp_rust/decomp_mcp_rs \
    --url http://127.0.0.1:<port> --role solver --session cli-1 \
    --cli rust_lookup '{"function":"func_0000B310","offset":0}'
  ```
- Build command:
  ```bash
  $RUSTC --edition=2021 -C opt-level=3 -A warnings native/decomp-mcp-rs/main.rs -o src/decomp_rust/decomp_mcp_rs
  ```
- Disable fallback env: `DECOMP_NO_RUST_MCP=1` (falls back to `python -m decomp_rust.cli serve`).

### `libnative_runner.so` (`src/decomp_rust/native_runner.c`)
- Hardware x86-64/AVX2/FMA3 executor with `sigsetjmp`/`SIGSEGV` fault isolation.
- Build command:
  ```bash
  gcc -O3 -shared -fPIC src/decomp_rust/native_runner.c -o src/decomp_rust/libnative_runner.so
  ```

---

## 3. Persistent Worker Pools & Fast Negative-Control Cache

- **Replay Worker Pool (`src/decomp_rust/replay_pool.py`)**:
  - 6-slot `queue.LifoQueue` pool running `python -u -m decomp_rust.replay_pool --worker <image>`.
  - Keeps `eboot.elf`, frozen runners, and `decomp_cegar_rs` hot (`0.45s` cold → `0.13s` warm, auto-recycles every 120 jobs, crash-isolated).
  - Disable env: `DECOMP_NO_REPLAY_POOL=1`.
- **Fast Negative-Control Cache (`acceleration.compile_negative_fast`)**:
  - Caches ABI-shape `.o` templates under `.decomp-rust/cache/neg_templates/`, renames `DECOMP_NEG_PLACEHOLDER` with `objcopy --redefine-sym`, and links a `1,984 B` `.so` with `rust-lld` in `~14.5ms` warm (automatic `rustc` fallback).
- **C-Donor Worker Pool (`c_convert_v2.PersistentDonorPool`)**:
  - Single-threaded, crash-isolated `LifoQueue` worker pool with `DECOMP_INPROCESS_REJECT=1` enabled strictly inside isolated child workers.

---

## 4. Hot-Swappable Tools (`tool_reloader.py`)

### Endpoints
- `GET /tools/status`: returns `{epoch, pending_count, native_changed, py_changed, web_changed, core_changed, frozen_drifted, restart_required, last_update}`.
- `POST /tools/update` (body `{}` or `{"force": true}`): runs drift guard → Python `py_compile` check → atomic native rebuilds → `importlib.reload()` → `epoch += 1` → graceful idle worker recycling.

### Lifecycle & Safety Guarantees
1. **Frozen-Runner Drift Guard**: Checks SHA-256 of all 22 frozen runner files against startup baseline. Returns HTTP `409` (`status: "blocked_drift"`) if any frozen file changed.
2. **Atomic Swap + Rollback**: Native binaries compile to `.<name>.new.<pid>`, pass `--help` sanity check, and swap via `os.replace()`. Running processes continue cleanly on the old inode until recycled.
3. **Zero Interrupted Solvers**: Bumping `tool_reloader.current_epoch()` immediately recycles idle slots in `replay_pool`, `rust_accel`, and `PersistentDonorPool`; busy workers complete their in-flight job and recycle on return. Active Codex solvers immediately pick up new tools on their next MCP `tools/call`.
4. **Core Server Boundary**: Edits to `dashboard.py`, `team.py`, `cli.py`, `desktop.py`, or `providers.py` are surfaced in `core_changed` so the UI displays `Update tools · restart` instead of attempting an unsafe partial reload.

---

## 5. Verification Checklist

Before concluding any tool or accelerator change:
1. Run the golden regression suite (must pass **7/7** with **0 revision drift**):
   ```bash
   PYTHONPATH=src RUSTC=/home/Trist/Documents/Codex/2026-12-07/https-github-com-larpcity-larp-https/work/rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin/rustc \
     .venv/bin/python tests/test_synth_golden.py
   ```
2. If you edited only hot-swappable tools/accelerators/UI: click **Update tools** in the desktop app (or `POST /tools/update`) — no restart needed.
3. If you edited core server files (`dashboard.py`, `team.py`, `cli.py`): restart the desktop app cleanly.
