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
