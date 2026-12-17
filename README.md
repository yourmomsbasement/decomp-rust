# decomp-rust

A local fork of decompdecomp for reconstructing game routines in Rust. An agent receives assembly and an ABI, submits Rust, and checks a replay verdict. Project status tracks successful replays for the current reference and fixture revision. Each attempt records its source, compiler, digest and diagnostics. Use a verified module as the starting point for a larger Rust program.

## Model presets

Under Agents, select New preset, choose a provider, enter its model ID and save. Select the named preset under Provider for each role and save the team. Stop active workers before changing a preset. Claude Code can use its CLI login or an Anthropic key. OpenRouter requires a key. Ollama and compatible API presets take a base URL including /v1 and an optional key. Keyed remote endpoints require HTTPS.

The app stores each project's presets in a user-only file under the XDG configuration directory in decomp-rust (mode 0600, plaintext). The roster contains only preset IDs. A blank key retains the previous key on edits. Clear it explicitly or replace it when changing providers or endpoints.

## Binary verification

Use `decomp-rust verify-fast FUNCTION candidate.rs` to try an exact match before preparing a fixture. The solver also tries this during verification. Eligible x86-64 leaves must have a confirmed unwind range of at most 512 bytes, a supported inferred scalar ABI and identical exported object and linked bytes. Calls, relocations and uncertain dependencies fall back to the replay workflow. Explicit `verify` still requires replay. A binary verdict applies to the tested build. It does not establish behavior under a different compiler or at integration boundaries.

Run `decomp-rust benchmark-binary > scan.json` to scan one current replay pass per function. Use `--alternate-rustc PATH` for a second recorded compiler. Run `python tests/confirm_binary.py .decomp-rust scan.json confirmed.json` with the matching compiler to check eligible sources in a disposable project with fixture registration and replay disabled.

## Run the Second Son profile

Use Linux x86-64, Python 3.12+, Rust, and a C compiler. The helper-call fixture uses AVX. Install with `python -m pip install .` in a virtual environment. Put rustc on PATH or set RUSTC. Supply your own supported retail ELF.

```sh
decomp-rust init /path/to/eboot.elf
decomp-rust status
decomp-rust brief func_00433130
decomp-rust verify func_00433130 candidate.rs
decomp-rust history func_00433130
decomp-rust export func_00433130 run-ID rebuilt.rs
```

Commands use .decomp-rust in the working directory. Set an absolute directory with the global --project option. Export requires a new destination path. For agents, launch `decomp-rust --project /absolute/project serve` as a local stdio MCP server. It exposes rust_status, rust_brief, rust_verify and rust_history. The agent supplies the fixture revision when submitting an edit.

The included profile covers one scalar function, one state update, and one caller with 28 observable helper invocations per update. Assembly is decoded from the local image on request. A passing result means agreement on the fixture's covered inputs and observations. The call-order fixture runs the original two callees; an exported caller still needs Rust implementations of those symbols for a standalone program.

Verification executes native candidate code with the current process user's privileges. Use this prototype for trusted local submissions in an isolated development environment. Its checks are functional regression tests, not an adversarial grading sandbox.

## Adding a replay

Register the address, function size, ABI, coverage and completion summary in src/decomp_rust/fixtures/second-son.json. Provide the trusted function-specific replay.py in the same directory layout as the existing fixtures. Its arguments are the compiled library and the reference ELF. It must exit nonzero on disagreement and print the completion summary only after checking the full oracle. Changes to the fixture or manifest entry invalidate previous passes for that function.

The fork starts from decompdecomp commit acecc5e and retains its history and license files.

### Agent-authored leaf fixtures

Agents can call `rust_inspect(function, size)` with an image-relative symbol and the byte count through its final return. After inspecting the assembly, call `rust_create_fixture(function, size, buffer_bytes, argument, returns, inputs)`. Use `none` or `u32` for the optional second argument, and `void`, `u8` or `u32` for the result. The first argument points to a writable byte buffer. Supply up to 32 additional u32 examples. For CLI access use `inspect SYMBOL SIZE` and `create-fixture manifest.json` with the same six fields.

Registration checks the entire body against a restricted integer instruction set, fixed buffer bounds and forward in-body branches, and runs a reference smoke replay. Project-local registrations are atomic and idempotent. Each candidate gets the same deterministic fill patterns, repeated calls and full-buffer comparison including guard bytes. The fixture revision includes the runner and declared inputs. Provide symbol boundaries and ABI from the function map and caller evidence; the decoder checks instructions but cannot establish a C or Rust type signature. Functions with nested pointers or helper calls still need a specialized oracle.

To reproduce the three-function MCP integration test with the project dependencies and rustc available, run `python tests/fixture_batch.py /path/to/eboot.elf`. It uses a fresh temporary project.

### Agent-authored direct calls

Use `rust_create_call_fixture(function, size, buffer_bytes, helpers)` after `rust_inspect`, or pass the same fields as JSON to `create-call-fixture`. The initial helper contract is `fill`: a pointer into the receiver, a 32-bit fill value and a byte count, returning the destination pointer. Registration resolves each declared target through the pinned Second Son ELF's import table and requires the memset NID. For example, func_00802770 uses size 225, buffer_bytes 17156 and helpers {"func_009843B0":"fill"}.

The runner validates a straight-line, single-object caller with a recognized stack frame. It tracks pointer offsets and defined scalar arguments through register assignments and rejects out-of-bounds writes and undeclared targets. The original caller and candidate both dispatch through recording wrappers backed by host memset. Each event includes helper identity, destination offset, full integer value, length and pre-call memory. The judge compares those events in order, then compares the full object and guard bytes. Two updates on each of 32 initial states exercise fresh and previously updated objects. Shared buffer addresses permit exact comparison of self-pointers.

This contract does not model arbitrary internal callees, virtual calls, or other helper side effects. Use a specialized oracle for those. Run `python tests/call_fixture_batch.py /path/to/eboot.elf` for the two-caller MCP regression batch.

For a straight-line game initializer with direct internal calls, use
`rust_create_internal_fixture` or `create-internal-fixture manifest.json`.
Supply the caller symbol and byte size, the receiver allocation size, and the
byte size of every reachable helper. For example:

```json
{"function":"func_00083A40","size":64,"buffer_bytes":240,"helpers":{"func_00061A90":160,"func_00276120":76,"func_00278DB0":18}}
```

The supported ABI is a single object pointer and a void return. Rust candidates
declare the helpers as external C functions. Both runs execute the original
helper bodies. Replay compares the nested sequence of symbols, receiver offsets,
object bytes at each helper entry, and the complete object after each update.
Registration checks stores against the supplied allocation and rejects unknown
instructions, indirect calls, undeclared targets, and recursion.

For integer arguments and results, use `rust_create_scalar_fixture` or
`create-scalar-fixture manifest.json`. Declare the caller and each exercised
helper in `routines` with a byte `size`, an ordered `args` list (up to six
SysV integer registers, types `ptr`, `u8`, `u32`, or `u64`), and a scalar
`returns` type. Each case supplies caller `args` and initial arena `fields`
as triples of byte offset, type and value. Pointer values are offsets into
the shared arena. See `tests/scalar_fixture_batch.py` for two working examples.

The judge emulates the original x86-64 helpers on both sides. It compares the
sequence of calls and returns, width-masked arguments and results, the caller's
result, and every arena byte. Each case uses eight deterministic random initial
states and two successive calls. Only retail instructions in the declared bodies
may execute. A path that reaches another routine requires a declaration and
appropriate fixture data.

### Assigning a local Tooler

Start a long-lived MCP server for each assigned role, sharing the same project
directory: `decomp-rust --project PATH serve --role solver`, `--role tooler`,
and `--role reviewer`. The solver role is the default. These are trusted local
processes; the role setting selects their tool menus.

A solver calls `rust_report_blocker(manifest, source)` when fixed-offset leaf
fixture creation fails. The server reproduces the failure and returns a durable
ticket. The dashboard prioritizes groups by the number of affected functions.
A Tooler receives one case and tests its change with a deliberate regression.
The reviewer records a decision for the tested revision. The app promotes
approved changes locally, replays the saved case and checks the remaining queue.
Solvers can poll `rust_tooler_status` for the verdict. Existing fixtures keep
their original runners. A successful promotion applies to new leaf fixtures
in that project. Role servers do not launch model processes.

Run `python tests/tooler_workflow.py /path/to/eboot.elf` with the project
environment and Rust compiler configured to repeat the three-role integration
test in a temporary project.

### Mixed Rust/original replay

For a registered scalar fixture, run
`decomp-rust mixed-replay func_00020A40 tests/mixed_replay/nested.json`,
then run it with `tests/mixed_replay/both.json`. Each manifest maps selected
symbols to Rust source paths relative to the manifest. Agents can call
`rust_mixed_replay(function, replacements)` with source strings instead.
Unselected declared routines execute retail code. The report counts observed
entries for each implementation on the candidate side; the reference side
always executes retail code. Checks cover the fixture's exercised paths.

The `tests/mixed_replay/all.json` manifest replaces the caller and both helpers
on the fast path. Add `--extend tests/mixed_replay/slow.json` to exercise the
nested helper's four direct callees using retail implementations. The extension
adds four successful slow-path cases and one early rejection. Each successful
case repeats the update after the nested helper sets the row's low flag bit.

### Drop in the supported Second Son build

Run `decomp-rust drop-in /path/to/eboot.elf` or give the directory containing
that file. On Linux x86-64 with AVX and an available Rust compiler, this checks
the image fingerprint, selects the bundled trajectory scenario, compiles the
Rust sampler and compares it with the retail sampler. The command writes the
compiled library and JSON report under the project's `drop-in/` directory.
The vertical arc uses fixture inputs and a fixture sample provider. No controller
recording or game runtime is bundled; the report identifies this coverage limit.

### Local dashboard

Run `decomp-rust ui` and open the printed loopback address. Replay accepts
the supported eboot.elf. Under Agents, select a Tooler model from the local
Codex catalog or enter a model ID and save it. Run Tooler launches one Codex
worker with that model and the project's Tooler MCP role when a blocker is
waiting. An empty model uses the Codex CLI default. Worker output goes to
`tooler-session.log` in the project directory.

The Agents tab uses the upstream Agents & models grid, design tokens and Archivo
font. Save one model per orchestrator, Tooler and numbered solver. Queue tasks
directly or start the orchestrator to allocate them. Start each assigned solver
to work its task; results are recorded on the shared assignment board. The
orchestrator runs one planning pass per start. Sessions write per-slot logs in
the project directory.

### Native Second Son project window

Run `./open-decomp-rust.sh` from the source checkout or `decomp-rust desktop`
from the project environment. The Linux desktop entry point uses decompdecomp's
GTK/WebKit window and its source project layout, sidebar, fonts and styles.
Overview and Functions use the Rust project's registered fixtures and current
replay verdicts. Replay and Agents operate on the same project. The desktop
server uses a free loopback port and exits when the window closes.

**Start team** runs until stopped. With the imported C catalog present, a local
pass checks open leaf routines and verified scalar-call families before dispatch.
The app also tries family replacements for queued blockers at team startup.
It skips active claims, deferred work and matched C. Each solver session gets a
bounded group of related functions. A newly completed session triggers another
local scan, throttled to once every 30 seconds.

Run `decomp-rust local-solve` for open functions without starting agents. The
local pool schedules up to four jobs. Rust compilation and native replay run in
separate subprocesses. The compiled artifact and reference trace caches each
use up to 64 MiB and skip new entries below a 160 MiB free-space reserve.
A cache hit always runs the candidate. The project and Rust sources must be trusted.

Solver packets include RDI-relative field observations and similar C or Rust
bodies. Shape matches are hints. Automatic scalar reuse checks local branches,
external targets and supported receiver offsets before running a temporary
fixture and repeating verification in the project. For a recognized leaf the
solver can receive one independently tested repair with its own run ID.

**Fixtures** distinguishes ordinary replay, stress testing and subsystem replay.
The scalar stress test adds 40 deterministic cases. Generated fixtures use a
bounded input search instead. Both require instruction and branch coverage
and a distinguishable zero/no-op control. Subsystem replay requires
every declared routine to execute in Rust and the root source to match a
current passing run. These labels describe tested inputs only.

**Agents · Work** shows first passes per hour, instruction throughput, local
share, timings, cache hits, queue results and usage. Automatic model selection
is opt-in under **Agents**. It compares roster models at the requested effort
after at least two sessions and three completions per model. Missing prices
switch the comparison to tokens. Explicit effort choices keep the assigned model.

Run `python tests/efficiency_batch.py .decomp-rust` against a local project
with the two verified scalar donors used by this test. It builds a temporary
project and leaves the supplied project's assignments and verdicts alone.

### Fixture routing and queue recovery

With the Second Son catalog, automatic dispatch ranks fresh targets using
family replay history, previous failures, fixture availability, body size and
the number of dependent callers. It checks up to 32 candidates per scheduling
tick, four at a time. The app selects a supported engine and smoke-tests the
original body in isolation before sending a new fixture to a solver. Existing
fixtures retain their revisions. The preflight table in the assignments
database caches declines by inventory, active release and engine code. A
decline is visible as blocked on the map and earns no verification credit.
Manual assignments retain fixture authoring tools for unsupported cases.

Automatic solvers receive the revision, ABI, global bindings and supported
tools. Each entry has an attempt limit. For batches, add the individual
budgets to get the session limits. The app stops a worker when its reported
uncached input or output reaches the limit. A provider response can exceed
the threshold before usage is reported. If usage events are missing, the
attempt limits still apply.

| Instructions | Attempts | Uncached input | Output |
|---|---:|---:|---:|
| 1–16 | 2 | 14,000 | 2,200 |
| 17–64 | 3 | 26,000 | 4,500 |
| 65–200 | 4 | 48,000 | 9,000 |
| 201+ | 6 | 96,000 | 18,000 |

Tooler staging checks queued peers with the same failure category. Import
contracts are grouped by exact import symbol. Review evidence includes each
peer verdict. The approved release must pass each applicable saved case
again locally. A source-free smoke pass only registers a fixture. A failed
peer remains queued.

Run `python tests/dispatch_batch.py .decomp-rust` to check screening, token
accounting and promotion with a deliberately incorrect peer. Run
`python tests/measure_dispatch.py .decomp-rust START_A START_B` with Unix
timestamps to compare five-minute windows. The report counts first passes
and the latest reported usage through the cutoff for project sessions
launched in each window. It excludes sessions already running at the start.

Run `decomp-rust recover-queue --preview` to stage archived candidates without
publishing fixtures or closing tickets. Run `decomp-rust recover-queue` to
repeat successful cases in the project. The app also checks on startup and
after Tooler releases. Existing C matches and current Rust passes retire
redundant queued reports without adding completion credit. Active assignments,
claims, deferred functions and pending reviews are excluded.

Routed replay uses isolated guest memory for the pinned image's referenced
data pages. It checks helper events, declared returns, the arena and modified
global pages across repeated calls. Tests include file-backed and zero-filled
data, selected writable input variants and explicit pointer layouts for two
known callers. Runtime initialization, dynamic imports, TLS and arbitrary
object graphs remain outside this runner. Inspect `tooler/last-recovery.json`
for individual outcomes. Run `python tests/routing_batch.py .decomp-rust` to
exercise an isolated snapshot with archived candidates and behavioral mutations.

### Automatic helper boundaries

The Second Son inventory decodes the pinned ELF unwind search table and checks
each frame against its record, encoding, start address, extent and neighboring
entries. The helper index is separate from the map and C matches. It follows
direct calls and tail jumps, removes trailing padding and identifies external
stubs using jump relocations. Interior labels do not become new functions.
The replay limit is 4,096 bytes per discovered helper. An unresolved import,
indirect exit or incomplete decode still needs separate support.

Run `decomp-rust helper-boundaries func_002776C0 func_009843A0` to inspect
a split catalog entry and an import. Evidence is a file offset for an unwind
record or a guest relocation slot for an import. The router, dependency
scheduler and assignment-scoped lookups use the same index. Existing fixtures
keep their original revisions. New frame-based replays recheck the range
evidence in an isolated process. Run `python tests/boundary_batch.py .decomp-rust`
to test archived callers, malformed metadata and candidate mutations on a copy.

### Nested helper contracts

Run `decomp-rust infer-abi func_0085E1C0` to see register inputs, observed
return-register widths, call sites and argument forwarding through the
unwind-confirmed tree. A null forwarding entry means a locally computed
argument. A write to RAX alone does not establish a source-language return
type. The solver packet includes inferred argument hints when available.

With `rust_verify_inferred` or queue recovery, keep the Rust entry signature
and extern declarations for helpers Rust calls directly. For undeclared
nested helpers the router works from leaves to callers, tracking register
copies, saved registers, tail calls and caller-saved clobbers. The judge
checks the recorded evidence against the image before replay. Only the
entry point is replaced. The original nested routines run on both sides.

This path supports straight-line integer contracts in trees of at most 32
routines. Unsupported branches, cycles, imported calls, vector arguments,
stack arguments and inconsistent declarations still require other fixtures.
The versioned runner permits address-only RELRO references and implements
VEX zeroing, pinned constant loads and bounded arena stores for the supported
`vxorps`, `vmovups` and `vmovss` forms. Run
`python tests/recursive_abi_batch.py .decomp-rust` for the snapshot recovery,
mutation and vector tests. Omit the project argument to run just the unit tests.

### Replay the large SIMD decoder

From this checkout, use the pinned Second Son ELF and an AVX-capable Linux x86-64 host with glibc. The fixture passes seven arguments on the stack and a floating-point argument in XMM0. On hosts without SSE4a, the retail runner handles EXTRQ at the 48 known instruction offsets. Both sides use the host's floating-point behavior.

```sh
decomp-rust create-large-fixture func_0088FD70
decomp-rust verify func_0088FD70 tests/large_replay/candidate.rs
```

The decoder returns void. The judge compares the entire output arena for each case, checks the original write footprint, and protects the input arena against writes.

### Automatic fixture generation and Tooler handoff

For a Second Son project with the matching symbol inventory, Start team runs
local preflight before assigning a solver. If an existing route declines a
supported case, the app derives a fixture from the pinned ELF. To request one
directly for a confirmed, unregistered symbol, run
\`decomp-rust generate-fixture func_000276F0\`.

The generator follows bounded forward paths and conditional moves, tracks
fixed-offset object links, and recognizes a first-nonzero linked search up to
four nodes. It tries threshold neighbors, null links, different object contents
and floating-point edge cases. It supports selected homogeneous scalar and
128-bit XMM operations. It compares return bits, the whole declared arena,
writable global pages and ordered helper calls with arguments and returns.

For supported nullable virtual calls and tail jumps, the runner uses synthetic
receivers and different relocation-backed tables from the supplied image.
Each non-null case must read the selected slot and enter the expected original
method. These targets are compatible examples. They do not identify the actual
runtime object type. General loops, arbitrary indirect calls, mixed vector
ABIs and unknown layouts can still require a Tooler profile.

The generator searches at most 256 cases. Registration requires all decoded
root instructions, both outcomes of each modeled branch or conditional move,
every selected virtual target, and an observable mismatch from compiled
incorrect Rust. A crash or compiler failure cannot satisfy the control.
The project keeps the fixture JSON and a revision-indexed copy in the
\`generated_fixtures\` table of project.sqlite. The solver gets the signature,
links, dispatch details and coverage. Registration leaves the function open
until an actual Rust submission passes.

Current preflight declines are grouped by normalized error and prioritized by
affected function count. Active assignments, held functions, C matches and
existing fixtures stay out of new groups. A reviewed local release rechecks
the group, reopens supported cases and keeps remaining failures queued.
Changes to the runner or inventory invalidate old preflight results.

Run these checks on a populated project with its archived Tooler releases.
They use disposable snapshots and require the local Rust toolchain.

\`\`\`sh
python tests/generated_batch.py .decomp-rust
python tests/generated_survey.py .decomp-rust
python tests/preflight_queue_batch.py .decomp-rust
\`\`\`

### Background fixture queue

With the Second Son catalog loaded, Start team maintains three ready fixtures
per solver, with a minimum of eight and a maximum of 48. The four-worker
local replay pool is shared with recovery and repair. The scheduler can assign
an open fixture while preflight checks other functions. It checks for ready
work on each scheduler tick and keeps the existing cooldown for failed agent
launches. Stop team stops new probes and waits for in-flight checks to finish.

The Agents tab reports queue state, ready and in-flight counts, registrations
and declines. The fixture files are the durable queue. Startup rebuilds the
ready list from their current revisions, assignments, holds and replay results.
Permanent declines are cached by engine and inventory version. New candidates
take priority over previously declined functions when a version changes.
Failures are grouped into Tooler tickets. A registration gives no match credit.

The scoped Tooler receives an explicit `ok` flag for each staging test. On
failure it gets the stage, exception, location, bounded error text and repeat
count. Expand a claimed ticket on the Agents tab to see the latest failure.
The next Tooler session receives the same diagnostic. Only a successful
staging result with a digest can advance to review. Rejected proposals
cannot alter the active runner.

Run `python tests/fixture_queue_batch.py .decomp-rust` for queue checks and
`python tests/tooler_diagnostics.py .decomp-rust` for a subprocess MCP test.
Both use temporary copies of the populated project.

### Choosing a provider

On **Agents**, choose a provider and enter its model ID for each slot. Save
the roster before launching a single worker. The reviewer inherits the
orchestrator selection. Start team still schedules locally. Cost-based model
routing stays within Codex. Existing unprefixed roster entries use Codex.

| Provider | Setup before opening the desktop app |
| --- | --- |
| Claude Code CLI | Sign in using the installed claude executable. Enter a model alias or ID. |
| OpenCode CLI | Configure the CLI and enter provider/model. |
| Ollama API | Use an installed model tag. Set DECOMP_OLLAMA_BASE_URL for a remote server. The default is http://127.0.0.1:11434/v1. |
| OpenRouter API | Set OPENROUTER_API_KEY and enter the provider/model ID. |
| Compatible API | Set DECOMP_API_BASE_URL to the base ending in /v1 and optionally DECOMP_API_KEY. |

For the LAN Ollama machine, launch from the checkout with
`DECOMP_OLLAMA_BASE_URL=http://192.168.1.246:11434/v1 ./open-decomp-rust.sh`.
Use only trusted endpoints. HTTP sends the assigned code without encryption.
API keys are read from the environment and never entered into the roster.
Use HTTPS for remote servers with credentials. The API runner appends
/chat/completions. Leave effort at default if the model rejects reasoning settings.

The adapters ask for one JSON tool request at a time. The app checks the tool
and arguments against the role and uses the existing local replay judge.
External providers receive code and evidence for their assigned role. Tooler
proposals can execute Python locally during staging. Use trusted models and
an isolated environment. Sessions have a 24-request ceiling and automatic
solvers also stop on their reported token budget. Agents Work flags missing
usage reports. CLI and API token accounting may differ between providers.
Run `python tests/provider_batch.py .decomp-rust` for the offline adapter test.
