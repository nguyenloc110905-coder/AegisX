#!/bin/bash
# Build test executables as the ordinary account; no privileged Cargo execution.
set -euo pipefail
test "$(id -u)" -ne 0
cd "$HOME/source"
export CARGO_BUILD_JOBS=1 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
cargo test --locked --no-run --manifest-path components/ebpf-helper/Cargo.toml --message-format=json > "$HOME/native-build-logs/rust-test-artifacts.jsonl" 2> "$HOME/native-build-logs/rust-test-build.log"
