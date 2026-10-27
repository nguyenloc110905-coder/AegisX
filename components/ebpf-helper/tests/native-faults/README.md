# Native credential fault fixtures

Test assets only. Never patch the installed daily-host helper or grant additional
capabilities to run these tests. No runtime fault switch exists in the helper.

Copy `Cargo.toml`, `Cargo.lock`, `build.rs`, `src/`, `bpf/`, `protocol/` into a
private directory under the plan's ignored `.superpowers/sdd/` workspace. Apply
exactly one patch to that copy with `git apply --unidiff-zero --directory=COPY`.
Build it with a separate `CARGO_TARGET_DIR` and `CARGO_BUILD_JOBS=1`. Keep the
result explicitly named `read-fault` or `unsupported`, separate from release output.

- `read-fault.patch`: force a real `bpf_probe_read_kernel` EFAULT from address1
  instead of reading the current credential pointer. This tests native read-error
  handling without modifying kernel memory. No output may substitute UID0 for a
  failed read. Only apply in the private source copy.
- `unsupported.patch`: request a deliberately nonexistent fentry target. This
  tests optional-hook startup failure while the unmodified lifecycle object works;
  it is not evidence of another distro's native compatibility.

Inside the explicitly authorized disposable guest only, stage one candidate at
`/usr/libexec/aegisx/aegisx-ebpf-helper`, root:root0755, with exactly
`cap_bpf,cap_perfmon=ep`. The ordinary-user Python parent runs
`scripts/test-credential-helper.sh HELPER ROOT_FIXTURE_PID SCENARIO` using the fixed
C fixture as guest root. Require the VM's recorded machine identity and known SSH
host key in the external runner; the marker file alone is not attestation.

Restore the normal candidate and its exact two capabilities after each fault test,
including failures. Do not run the product installer against a fault artifact.
Archive private scalar JSON/diagnostics with candidate hashes; do not commit logs,
keys, tokens or kernel addresses. Normal, extended, overflow, reentry, ring-loss and
actual PID-reuse cases use the normal artifact, not these patched ones.

The PID-reuse fixture temporarily changes **only the guest** allocator limit to1024,
restoring its original value before exit. Record and independently check restoration.
An interrupted test must restore that known original value before further testing.
The ring-loss case SIGSTOP/SIGCONTs only its own helper during a bounded workload;
the parent resumes it even on failure. No actual malware or exploitation is used.
