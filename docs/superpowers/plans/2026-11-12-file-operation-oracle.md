# File-operation oracle implementation plan

**Goal:** Produce real, bounded filesystem operations and an independent userspace
oracle for future native collector acceptance. This is not a detector or attack.

**Design:** Use Python standard-library calls in a new private TemporaryDirectory;
accept no target path. Exercise write, pwrite, writev, rejected write, rename,
truncate and mmap. Report actual return values, final sizes and content checks,
with monotonic operation intervals. Remove only the directory created by this run.
Never read user documents, collect content in the report, load BPF or require sudo.
The mmap case is a deliberate future collector blind-spot control.

**Boundary:** No Event schema, helper, permissions, scoring, Incident or CLI change.
Userspace st_dev/st_ino are oracle identifiers, not promised kernel identity keys.
Success means the fixture worked, not that AegisX observed or detected it.

**Files:** labs/file-operation-oracle/{oracle.py,test_oracle.py,README.md}.

## Ordered tasks

- [x] Write real filesystem tests for exact byte results, rejected writes,
  rename/truncate/mmap, cleanup, repeatability and subprocess JSON output.
- [x] Observe RED before implementing the oracle.
- [x] Implement run_oracle() -> dict with fixed operations and bounded payloads.
- [x] Run the complete standalone unittest suite, Ruff and strict mypy.
- [x] Document the invocation and native-acceptance boundary; record results.

## Review focus

No caller-selected path; no content in JSON; failed writes must not count as
success; mmap must not be labeled write-syscall evidence; cleanup must finish
before success is reported. Kernel capture comparison remains a separate gate.
