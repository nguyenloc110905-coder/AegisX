# Exec File Provenance — Task1 API acceptance

Date: 2026-10-29. Scope: API validation/persistence only, on
`feature/exec-file-provenance`, base `dcb7a79`. Not native capture, agent delivery,
consent, or malware-detection acceptance.

## Changes

Optional `exec_file_provenance` on `process.exec_observed` has a strict, frozen,
version1 schema. Populated metadata requires source `process_ebpf` and existing
complete kernel identity. Other Event types reject the reserved field instead of
discarding it. Unrelated legacy extra fields keep their previous behavior.

Available evidence requires all bounded scalars. Unknown/unavailable require their
matching reasons and omit every scalar, including null/zero. Integer fields reject
booleans/strings/floats. File type is a POSIX type tag, not permission bits. Actual
zero inode/link count remain available observations, not missing evidence.

Default serialization preserves unknown without fabricated null scalars and legacy
absence/null without introducing a new stored key. Existing ingestion stores nested
Event JSON; inode is never promoted to signed bigint. No migration, new rule, score,
Event ID, correlation or Incident change. Retries retain first evidence, not enrich
it. Invalid metadata rejects a batch before any partial persistence.

## Evidence

- Baseline279passed/48external-service skips before PostgreSQL was configured.
- Initial RED70failed/5passed reproduced field loss and accepted bad metadata;
  schema GREEN75passed. Serialization/HTTP RED4failed/76passed/2PostgreSQL skips
  caught forbidden null scalars and legacy field insertion before correction.
- Final focused82passed:78schema and4real HTTP/DB cases (2SQLite,2PostgreSQL).
  Exact inode18446744073709551615, available/unknown/unavailable, legacy absence/
  null, changed-payload replay, unchanged FD low/10 matches, no automatic Candidate/
  Incident and whole-batch rejection were checked.
- Full API with dedicated PostgreSQL408passed/1skipped in147.53s. The skip,
  `test_postgres_credentials.py:178`, requires a private native VM report. No new
  native credential acceptance is claimed by this API slice.
- API Ruff check/format and strict mypy62source files pass. Alembic0001..0008
  upgrade, current/head0008 and drift check pass; no new upgrade operations.
- Foundation script, Podman Compose config and scoped whitespace pass.
- Fresh read-only review found no Critical/Important/Minor finding; reviewer also
  independently ran78schema tests successfully.

Dedicated PostgreSQL17-alpine container `aegisx-provenance-tests-20261029` binds
only127.0.0.1:55439, database `aegisx_provenance_test`; no development volume/data
is shared. Local test-only trust authentication is not production configuration.
No daily-host helper/consent/service/database change. Private logs remain in this
plan's ignored `.superpowers/sdd/` workspace.

## Repeat

From the feature worktree, export a migrated dedicated `AEGISX_TEST_POSTGRES_URL`:

```bash
uv run --project apps/api pytest apps/api/tests/test_exec_provenance.py apps/api/tests/integration/test_postgres_provenance.py -q
```

Without that URL, PostgreSQL cases skip; this is not PostgreSQL acceptance. Never
point integration/migration tests at the development database.

## Scope rulings and limits

- Task1 is the requested first slice; Tasks2..6 remain pending. This API's ability
  to store metadata does not mean the helper captures it yet.
- Reviewer set native/agent/installer/VM behavior aside because it was untouched.
  It remains unverified, not implicitly healthy. Final docs/full-suite results
  were left to the executor and subsequently checked before commit.
- No deferred minor from this review. Pre-existing FD-summary date-underflow debt
  is unchanged. No suppression, blocking, or malware-accuracy improvement claim.
