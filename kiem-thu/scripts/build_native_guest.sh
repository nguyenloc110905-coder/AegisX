#!/bin/bash
# Ordinary-user build in the isolated VM. Administrator installs artifacts later.
set -euo pipefail
test "$(id -u)" -ne 0
cd "$HOME/source"
mkdir -p "$HOME/native-build-logs" "$HOME/native-reports"
chmod 700 "$HOME/native-reports"
export PATH="$HOME/.local/bin:$PATH"
export UV_PYTHON=3.12
export CARGO_BUILD_JOBS=1
export CARGO_PROFILE_RELEASE_DEBUG=0
uv python install 3.12 > "$HOME/native-build-logs/python.log" 2>&1
for project in apps/api apps/agent tools/launcher; do
    name="${project##*/}"
    uv sync --frozen --all-groups --project "$project" > "$HOME/native-build-logs/sync-$name.log" 2>&1
    uv pip install --python "$project/.venv/bin/python" coverage==7.18.0 >> "$HOME/native-build-logs/sync-$name.log" 2>&1
done
cargo build --locked --release --manifest-path components/ebpf-helper/Cargo.toml > "$HOME/native-build-logs/release.log" 2>&1
for fault in read-fault load-fault; do
    copy="$HOME/native-build-$fault"
    mkdir "$copy"
    cp -r components/ebpf-helper/{Cargo.toml,Cargo.lock,build.rs,src,bpf,protocol} "$copy/"
    patch -d "$copy" -p1 < "components/ebpf-helper/tests/provenance-faults/$fault.patch" > "$HOME/native-build-logs/patch-$fault.log"
    CARGO_TARGET_DIR="$HOME/native-target-$fault" cargo build --locked --release --manifest-path "$copy/Cargo.toml" > "$HOME/native-build-logs/$fault.log" 2>&1
done
cc -Wall -Wextra -Werror -pthread components/ebpf-helper/tests/credential_fixture.c -o "$HOME/credential-fixture"
sha256sum components/ebpf-helper/target/release/aegisx-ebpf-helper "$HOME"/native-target-*/release/aegisx-ebpf-helper > "$HOME/native-build-logs/helper-hashes.txt"
printf 'COMPLETE\n' > "$HOME/native-build-logs/status"
