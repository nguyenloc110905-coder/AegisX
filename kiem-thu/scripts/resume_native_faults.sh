#!/bin/bash
# Reuse registry dependencies by copying files, never share Cargo target dirs.
# Remove this package's artifacts in each copied target before compiling faults.
set -euo pipefail
test "$(id -u)" -ne 0
cd "$HOME/source"
export CARGO_BUILD_JOBS=1 CARGO_PROFILE_RELEASE_DEBUG=0
for fault in read-fault load-fault; do
    copy="$HOME/native-build-$fault"
    target="$HOME/native-target-$fault"
    if ! test -d "$copy"; then
        mkdir "$copy"
        cp -r components/ebpf-helper/{Cargo.toml,Cargo.lock,build.rs,src,bpf,protocol} "$copy/"
        patch -d "$copy" -p1 < "components/ebpf-helper/tests/provenance-faults/$fault.patch" > "$HOME/native-build-logs/patch-$fault.log"
    fi
    patch --dry-run --reverse -d "$copy" -p1 < "components/ebpf-helper/tests/provenance-faults/$fault.patch" > "$HOME/native-build-logs/verify-patch-$fault.log"
    mkdir -p "$target"
    cp -a components/ebpf-helper/target/. "$target/"
    CARGO_TARGET_DIR="$target" cargo clean --release --manifest-path "$copy/Cargo.toml" -p aegisx-ebpf-helper > "$HOME/native-build-logs/clean-$fault.log" 2>&1
    CARGO_TARGET_DIR="$target" cargo build --locked --release --manifest-path "$copy/Cargo.toml" > "$HOME/native-build-logs/rebuild-$fault.log" 2>&1
done
cc -Wall -Wextra -Werror -pthread components/ebpf-helper/tests/credential_fixture.c -o "$HOME/credential-fixture"
sha256sum components/ebpf-helper/target/release/aegisx-ebpf-helper "$HOME"/native-target-*/release/aegisx-ebpf-helper > "$HOME/native-build-logs/helper-hashes.txt"
test "$(cut -d ' ' -f 1 "$HOME/native-build-logs/helper-hashes.txt" | sort -u | wc -l)" -eq 3
printf 'COMPLETE\n' > "$HOME/native-build-logs/status"
