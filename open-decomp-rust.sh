#!/bin/sh
set -eu
cd "$(dirname "$0")"
export PYTHONPATH="$PWD/src${PYTHONPATH:+:$PYTHONPATH}"
if [ -z "${RUSTC:-}" ] && ! command -v rustc >/dev/null && [ -x /tmp/iss-rust-tool/sysroot/usr/bin/rustc ]; then
  export RUSTC=/tmp/iss-rust-tool/sysroot/usr/bin/rustc
  export LD_LIBRARY_PATH="/tmp/iss-rust-tool/sysroot/usr/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi
for python in "${DECOMP_RUST_PYTHON:-}" "$PWD/.venv/bin/python" /tmp/scalar-replay-env/bin/python; do
  if [ -x "$python" ]; then exec "$python" -m decomp_rust.cli desktop "$@"; fi
done
exec decomp-rust desktop "$@"
