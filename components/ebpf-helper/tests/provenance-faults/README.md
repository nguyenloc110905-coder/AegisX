# Native provenance fault artifacts

Test assets only; never patch/install the daily-host helper. No production fault
switch exists. Copy Cargo.toml/lock, build.rs, src/, bpf/ and protocol/ to two
private source directories under this plan's ignored workspace. Apply exactly one
patch to each copy. Build with **distinct absolute CARGO_TARGET_DIRs** and one
build job; check that both hashes differ from each other and the release helper.
Shared-target reuse between same-name/version source copies can return a stale
artifact; a successful cargo exit alone is not proof of the intended fault build.

- `read-fault.patch`: the final checked metadata read deliberately reads address1
  using `bpf_probe_read_kernel`, returning EFAULT after earlier local reads. No
  kernel memory is changed. Every valid EXEC must retain lifecycle evidence and
  emit `unknown/read_failure` without any partial/zero-filled scalar identity.
- `load-fault.patch`: substitutes an invalid ELF only for the optional enriched
  object. The actual libbpf open fails; the untouched legacy object must be selected
  before attachment. This tests the load-failure boundary, **not** a different
  kernel's absent BTF-field compatibility. Exactly one EXEC per subject is required.

Inside a separately authorized disposable VM only, root-admin stages the artifacts
as `/opt/aegisx-provenance-lab/{read-fault,load-fault}-helper`, root:root0755 with
exactly cap_bpf,cap_perfmon=ep. Python/agent/test runner remain ordinary-user.
`test_provenance_fault_native.py` requires explicit VM identity, recorded root-owned
authorization and opt-in environment, and tests credentials independently off/on.
It writes a new private bounded report and checks real journal reopen. No product
consent receipt or installed lifecycle helper is changed. Remove test capabilities
and power off the guests after testing, including failures.
