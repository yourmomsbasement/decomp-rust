# decomp-rust

A local fork of decompdecomp for reconstructing game routines in Rust. An agent receives assembly and an ABI, submits Rust, and checks a replay verdict. Project status tracks successful replays for the current reference and fixture revision. Each attempt records its source, compiler, digest and diagnostics. Use a verified module as the starting point for a larger Rust program.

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
ticket. A Tooler polls `rust_claim_tooler(agent)`, edits the returned runner
source, and calls `rust_test_tooler` with the replacement and a deliberately
wrong Rust candidate. The reviewer compares the tested digest's
`PATH/tooler/releases/DIGEST/authored.py` with the claim's base runner, then
uses `rust_ship_tooler` to retry the saved request and promote that digest.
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

**Start team** runs one batch using the saved roster. The orchestrator reserves
one open map function per idle solver, prioritizing stale registered fixtures
and then short candidate leaves. Queued and claimed functions appear as
Working; only a passing replay on the current revision counts as Complete.
Assignments and solver results are visible on Agents.

### Replay the large SIMD decoder

From this checkout, use the pinned Second Son ELF and an AVX-capable Linux x86-64 host with glibc. The fixture passes seven arguments on the stack and a floating-point argument in XMM0. On hosts without SSE4a, the retail runner handles EXTRQ at the 48 known instruction offsets. Both sides use the host's floating-point behavior.

```sh
decomp-rust create-large-fixture func_0088FD70
decomp-rust verify func_0088FD70 tests/large_replay/candidate.rs
```

The decoder returns void. The judge compares the entire output arena for each case, checks the original write footprint, and protects the input arena against writes.
