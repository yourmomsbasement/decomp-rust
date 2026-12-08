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
