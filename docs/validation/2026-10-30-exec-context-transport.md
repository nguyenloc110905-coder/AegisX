# Exec kernel context — Task3 transport and durable delivery

Scope: the `feature/exec-file-provenance` worktree, on top of `0483bfe`.
This is not full native release acceptance or improved malware classification.
No daily-host helper, service, consent receipt, configuration or database was
replaced. Detection rules, scores, correlation and Incident semantics are unchanged.

## Transport and evidence

- Provenance off selects AGXR1, or AGXR2 with separately requested credentials.
  Provenance explicitly requested selects AGXR3 even when enriched loading falls
  back. Old golden-v1/v2 files are unchanged; shared golden-v3 fixtures pin bytes.
- AGXR3 retains the12byte header,16KiB payload bound, existing message types,
  global sequence,10000 shared pending-data bound, ACK and shutdown contracts.
  There is one exec packet and Event, not a separate metadata evidence queue.
- Only EXEC carries required metadata2. FORK/EXIT forbid the field, including null.
  Strict available/unknown/unavailable evidence validation preserves unsigned64
  values and rejects coercion, partial scalars, extras and false identity scopes.
- AGXR3 HELLO reports the actual selected collector. Only v3 loads the collector
  before HELLO; legacy ordering stays unchanged. Fatal initialization emits an
  unavailable HELLO followed by FATAL, never a false active state.
- HELLO/HEALTH expose independent provenance status. Credential objects retain
  v2 meaning when separately requested; otherwise v3 wire credentials are null.
  HEALTH attempted/available/unknown describe consumed enriched execs, not all
  kernel exec attempts or backend deliveries. Unknown reads are not ring loss.
  Legacy fallback has zero provenance counters and explicit unavailable execs.
- The source verifies fixed protocol version, requested components, stable
  capture mode and exact counter agreement with received enriched execs. Mixed
  session/version packets and regressed/overreported counters close the source.
- Normalization retains the existing UUID inputs and Event schema1. Legacy
  metadata remains omitted; unknown metadata does not discard valid exec evidence.
  Metadata names kernel inode/superblock context, not portable fstat identity,
  a unique file key, trust, malware attribution or a response target.

## Persistence and operational state

SQLite commit precedes helper ACK. Reopening/retrying preserves exact metadata.
Identical payload replay does not reset ACKED/quarantine state. A conflicting
payload under the same UUID retains the original row, raises the existing
LocalStoreIntegrityError and receives no new ACK. This is deliberately stricter
than backend first-write-wins: the backend accepts a duplicate without replacing
or rescoring its original Event. No collision checks were weakened.

Coordinator/runtime schema3 exposes the independent counters without raw inode,
paths or telemetry. The read-only API runtime reader understands schema3 while
preserving legacy schema1/2 behavior. This reader change is needed so the new
producer is not misreported as unknown solely because of its schema version.
Runtime status is advisory and never authoritative evidence or a consent receipt.

`AEGISX_EXEC_PROVENANCE` defaults false. The internal source accepts explicit
`provenance_requested`; the subprocess allowlist forwards only
`AEGISX_EBPF_EXEC_PROVENANCE=1`. Other supplied helper values are rejected.
The ordinary service intentionally does not forward this setting yet: independent
hash-bound receipt validation and service activation are Task4. An old realtime
or credential receipt must never silently authorize this new feature.

## Verification

Whole suites: API457passed/1private-native-report skip with dedicated PostgreSQL;
agent366passed/1authorized-native-VM skip; launcher167passed; Rust43passed/
1native opt-in ignored. The native skips are not counted as Task6 acceptance.
Ruff check/format, strict mypy(API62/agent31source files), Rustfmt/clippy,
foundation, Podman Compose config and whitespace pass. Alembic current/heads
remain0008; drift check reports no new upgrade operations.
The cross-project integration test decodes a shared wire fixture using the actual
agent, normalizes it, POSTs it through FastAPI and reads exact nested PostgreSQL/
SQLite JSON. This is a controlled protocol round trip, not native VM capture.

TDD observed failures before adding metadata/protocol/source/helper/runtime
support. It also caught Pydantic Literal integer/float coercion, now rejected
explicitly without changing legacy models. Existing mixed-data session tests
exercise the10000 bound unchanged. Real SQLite tests cover commit-before-ACK,
capacity refusal, changed-payload collision, repeated exec/PID reuse and offline
HTTP503 retry after reopen. Dedicated PostgreSQL only; development DB untouched.

Verification commands: `make api-lint api-type agent-lint agent-type helper-lint`;
project-scoped `ruff format --check`; full `pytest apps/api/tests` with the
dedicated `AEGISX_TEST_POSTGRES_URL`, full agent/launcher pytest suites;
`cargo test --manifest-path components/ebpf-helper/Cargo.toml`; dedicated-DB
`alembic current`, `heads`, `check`; `sh scripts/check-foundation.sh`;
`podman compose --env-file .env.example config --quiet`; `git diff --check`.
An initial API mypy command from repository root missed its project-local asyncpg
override and failed; the prescribed `cd apps/api && uv run mypy` passed. No source
or type-check exclusions were changed to hide that command-context error.

## Remaining gates

Task4: independent consent/check/install/rollback and service wiring.
Task5: bounded CLI Event evidence presentation and user manual.
Task6: shipped-helper/agent native VM pipeline, supported-host fallback, pressure/
overhead measurements and final whole-branch independent review. Task2's native
ELF/shebang feasibility remains a separate proof and is not reused as Task6 success.
No daily-host activation, universal filesystem support or release-readiness claim.
