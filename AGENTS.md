# Agent Engineering Guide (`decomp-rust`)

Authoritative reference for coding agents and developers working in this repository.

## 1. Non-Negotiable Safety Rules

1. **ZERO Revision Drift on Verified Fixtures (`22,383+` verified Rust functions)**
   - **NEVER edit frozen replay/runner modules** listed in `tool_reloader.FROZEN_RUNNER_FILES`:
     `authored.py`, `call_fixture.py`, `elf_image.py`, `family_runtime.py`, `general_synth.py`, `gen7_synth.py`..`gen15_synth.py`, `generated_runner.py`, `internal_fixture.py`, `ps4_nids.py`, `replay_runtime.py`, `scalar_fixture.py`, `universal_binary.py`, `universal_vex.py`, `vex_emu.py`.
   - Any edit to these files alters `Project._runner_mods_digest()`, invalidating verified runs and triggering the hot-swap drift guard.
   - Always verify zero drift before finishing any change by running:
     ```bash
     PYTHONPATH=src RUSTC=/home/Trist/Documents/Codex/2026-12-07/https-github-com-larpcity-larp-https/work/rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin/rustc \
       .venv/bin/python tests/test_synth_golden.py
     ```
2. **Read-Only Retail Artifacts**
   - **NEVER modify** `.decomp-rust/c-matches.sqlite` (open read-only `?mode=ro`) or retail `/home/Trist/Desktop/REA Infamous Second Son/eboot.elf`.
3. **Solver Sandbox Boundary**
   - Solvers run `--sandbox read-only` with `shell_tool` and `unified_exec` disabled. They interact exclusively through typed MCP tools served via `decomp_mcp_rs`. Never re-enable shell access for solver agents.

---

## 2. Native Accelerators & Tool Binaries

All native binaries live in `src/decomp_rust/` and compile from `native/` (zero external crates):

| Binary | Source | Purpose |
|---|---|---|
| `decomp_cegar_rs` | `native/decomp-cegar-rs/main.rs` | Persistent Unicorn CEGAR discovery + edge-guided mutation fuzzing + native `stress=128` differential replay (`stress_diff`) + hardware AVX2/FMA3 leaf fuzzing via `libnative_runner.so` |
| `decomp_status_rs` | `native/decomp-status-rs/main.rs` | 12-thread project status scanner (`~0.68s` vs `~39s` Python; 58× faster) backed by `.decomp-rust/revision_cache.json` |
| `decomp_export_rs` | `native/decomp-export-rs/main.rs` | 12-thread verified-run harvester (`--harvest-runs`), ELF relocation scanner (`--scan-relocs`), workspace symbol renamer (`--rename-symbol`/`--apply-renames`), raw-asm audit scanner (`--audit-scan`), and Windows/Vulkan port analyzer & shard writer (`--port-analyze`/`--write-win-shards`) |
| `decomp_mcp_rs` | `native/decomp-mcp-rs/main.rs` | Lightweight (`~2ms` / `~2 MB`) stdio MCP JSON-RPC 2.0 bridge + `--cli` runner forwarding to the warm dashboard daemon |
| `libnative_runner.so` | `src/decomp_rust/native_runner.c` | Hardware x86-64/AVX2/FMA3 fault-isolated (`sigsetjmp`) native executor |

See [docs/TOOLS_AND_ACCELERATORS.md](docs/TOOLS_AND_ACCELERATORS.md) for exact build commands, worker-pool architecture, and `DECOMP_NO_*` kill-switches.

---

## 3. Hot-Swapping Tools Without Restarting the App

Use `tool_reloader.py` and the **Update tools** button in the dashboard header (or `POST /tools/update`) whenever you modify:
- Any native accelerator source in `native/*/main.rs` or `src/decomp_rust/native_runner.c`
- Hot-swappable Python tool modules (`cegar_harness.py`, `rust_accel.py`, `acceleration.py`, `c_convert_v2.py`, `synthesis.py`, `preflight_queue.py`, `crate_export.py`, `polish_linker.py`, `readability_polish.py`, `windows_vulkan_port.py`, `verifier.py`, `solver.py`, `library.py`, `budget.py`, `routing.py`, `efficiency.py`)
- Frontend UI assets (`src/decomp_rust/web/*`)

What happens on **Update tools**:
1. **Frozen-runner SHA guard** verifies all 22 frozen files are untouched (blocks on drift).
2. **`py_compile` syntax check** validates changed Python modules before reloading (rolls back on error).
3. **Incremental atomic native rebuild** compiles changed binaries to `.new.<pid>`, runs a `--help` sanity probe, and atomically `os.replace()`s them.
4. **Epoch-based worker recycling** bumps `tool_reloader.current_epoch()` so idle workers in `replay_pool`, `rust_accel`, and `PersistentDonorPool` recycle immediately while busy workers finish their active job cleanly — **zero interrupted LLM solver turns**.
5. **Core server files** (`dashboard.py`, `team.py`, `cli.py`, `desktop.py`, `providers.py`) are detected as `restart_required` and still require a normal desktop app restart.

---

## 4. Solver MCP Surface (`decomp_mcp_rs`)

When Codex launches a solver/tooler/orchestrator/reviewer, `Dashboard.launch()` spawns `decomp_mcp_rs --url http://127.0.0.1:<port> --role <role> --session <id>` authenticated with `DECOMP_MCP_TOKEN`:
- **Automatic replay / C-conversion / audit solvers**: `rust_verify`, `rust_lookup`, `rust_saved_source`, `rust_finish_assignment`
- **Readability & semantic naming polish solvers**: `rust_verify`, `rust_lookup`, `rust_saved_source`, `rust_rename_symbol`, `rust_finish_assignment`
- **Native Windows Subsystem Architects (Phase 4 default, tiers 1–8)**: `rust_subsys_overview`, `rust_subsys_read`, `rust_subsys_write_and_test`, `rust_finish_assignment`
- **Legacy per-function Windows/Vulkan port solvers**: `rust_win_vulkan_read`, `rust_win_vulkan_write_and_check`, `rust_lookup`, `rust_finish_assignment`
- **Direct CLI debugging** (for humans/scripts against a live dashboard):
  ```bash
  DECOMP_MCP_TOKEN=<token> src/decomp_rust/decomp_mcp_rs \
    --url http://127.0.0.1:<port> --role solver --cli rust_status '{}'
  ```
- **Local-Only Operations & Diagnostics MCP (`local_mcp.py`)** — for local coding agents (Antigravity, Claude Code, Codex, Gemini CLI) to inspect dashboard status, SQLite schemas/read-only queries, queues, audit reports, oracles, git status, and processes without writing ad-hoc scripts:
  - **Stdio MCP** (zero open ports): `PYTHONPATH=src .venv/bin/python -m decomp_rust.local_mcp --project .decomp-rust`
  - **Loopback-Only Streamable HTTP** (auto-started by dashboard on `http://127.0.0.1:43721/mcp`, strictly rejects non-loopback `Host` and proxy/tunnel headers with HTTP 403): `PYTHONPATH=src .venv/bin/python -m decomp_rust.cli --project .decomp-rust local-mcp --http`
  - **One-shot CLI**: `PYTHONPATH=src .venv/bin/python -m decomp_rust.cli --project .decomp-rust local-mcp --cli local_queue_summary '{}'`
  - **Tools**: `local_dashboard_status`, `local_queue_summary`, `local_db_schema`, `local_db_query`, `local_function_inspect`, `local_search_functions`, `local_audit_summary`, `local_oracle_query`, `local_list_reports`, `local_queue_manage` (`enqueue_audit`/`enqueue_polish`/`requeue_function`/`mark_done`/`reset_stuck_jobs`/`reset_subsystem`), `local_app_control` (`status`/`start`/`stop`/`restart`), `local_update_tools` (`update`/`status`/`drain_restart`/`cancel_drain`), `local_team_control` (`start`/`stop`/`duet_start`/`duet_stop`), `local_git_status`, `local_processes`.
- **Cloud Sole CEGAR Architect MCP (`duet_mcp.py`)**: `/mcp/CEGARArchitect/<token>` (separate 256-bit token in `.decomp-rust/cegar_architect_mcp_token.txt`) on the Duet MCP server (`127.0.0.1:43720`, works through Cloudflare Tunnel). Exposes 7 sole-architect tools (`cegar_arch_clusters`, `cegar_arch_trace_samples`, `cegar_arch_read_rules`, `cegar_arch_inspect_function`, `cegar_arch_test_rules`, `cegar_arch_submit_rules`, `cegar_arch_history`) scoped strictly to `cegar_rules.py` with AST safety + 4-gate verification + auto-rollback + hot-swap.
- **Cloud Windows/Vulkan Port MCP (`duet_mcp.py`)**: `/mcp/WinVulkan/<token>` (separate 256-bit token in `.decomp-rust/win_vulkan_mcp_token.txt`) on the Duet MCP server (`127.0.0.1:43720` + Docker bridge `172.17.0.1:43720`). Exposes 6 Phase 4A subsystem tools (`win_vulkan_status`, `win_vulkan_overview`, `win_vulkan_read`, `win_vulkan_read_platform`, `win_vulkan_write_and_test`, `win_vulkan_lookup`) confined strictly to `.decomp-rust/windows-vulkan-crate/src/subsystems/`.
- **Git Workflow**: Commit all repository changes to `origin` (`https://github.com/yourmomsbasement/decomp-rust`) with clear commit messages referencing what changed and what tests passed.

---

## 5. Multi-Phase Pipeline Commands

- **Desktop App**:
  ```bash
  PYTHONPATH=src RUSTC=/home/Trist/Documents/Codex/2026-12-07/https-github-com-larpcity-larp-https/work/rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin/rustc \
    .venv/bin/python -m decomp_rust.cli --project .decomp-rust desktop
  ```
- **Phase 3 (PS4 Polish & Hybrid ELF Linker)**: `cli.py --project .decomp-rust polish-link --auto-abi-fix` (outputs `.decomp-rust/linked-crate/eboot_rust_hybrid.elf`)
- **Post-100% Readability Layer**: `cli.py --project .decomp-rust polish-readability` (outputs `.decomp-rust/readable-crate/`)
- **Phase 4 (Separate Windows x86-64 + Vulkan Workspace + Native Subsystems)**: `cli.py --project .decomp-rust port-windows-vulkan --verify-platform --queue-subsystems` (outputs `.decomp-rust/windows-vulkan-crate/` with 8 bottom-up native Windows subsystems in `src/subsystems/`)
