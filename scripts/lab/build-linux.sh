#!/bin/sh
# Installs a Rust toolchain on a Linux lab host if it has none, and builds the uploaded
# caarea source without the window. Meant to run under nohup: the build takes a while.
set -e
cd "$HOME"
if ! command -v cc >/dev/null 2>&1; then sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq build-essential; fi
if [ ! -x "$HOME/.cargo/bin/cargo" ]; then curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal; fi
. "$HOME/.cargo/env"
rm -rf caarea-src && mkdir -p caarea-src
tar xzf caarea-src.tgz -C caarea-src --strip-components=1
cd caarea-src
cargo build --release --no-default-features 2>&1 | tail -3
ls -la target/release/caarea
echo BUILD-DONE
