#!/bin/sh
set -eu
cd "$(dirname "$0")"
export PYTHONPATH="$PWD/src${PYTHONPATH:+:$PYTHONPATH}"
if [ -z "${RUSTC:-}" ] && ! command -v rustc >/dev/null; then
  if [ -x /tmp/iss-rust-tool/sysroot/usr/bin/rustc ]; then
    export RUSTC=/tmp/iss-rust-tool/sysroot/usr/bin/rustc
    export LD_LIBRARY_PATH="/tmp/iss-rust-tool/sysroot/usr/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
  elif [ -x /home/Trist/Documents/Codex/2026-12-07/https-github-com-larpcity-larp-https/work/rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin/rustc ]; then
    export RUSTC=/home/Trist/Documents/Codex/2026-12-07/https-github-com-larpcity-larp-https/work/rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin/rustc
  fi
fi
for python in "${DECOMP_RUST_PYTHON:-}" "$PWD/.venv/bin/python" /tmp/scalar-replay-env/bin/python; do
  if [ -x "$python" ]; then exec "$python" -m decomp_rust.cli desktop "$@"; fi
done
exec decomp-rust desktop "$@"
