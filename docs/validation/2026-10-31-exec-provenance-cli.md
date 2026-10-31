# Exec provenance: bounded read-only evidence inspection

Date: 2026-10-31. Feature worktree only; not daily-host activation.

## Scope

`show event ID --json` and text detail expose only the strictly validated nested
`exec_file_provenance` object for an existing `process.exec_observed` from
`process_ebpf`. The CLI uses `OperatorQueries.show`; `OperatorRepository.load_event`
also projects it into an optional `EventRow` field. Lists, grouping, pagination,
rules, scores, Incident semantics and stored Events are unchanged.

One original JSON container is validated to preserve bool-versus-integer and
unsigned-64-bit distinctions across SQLite/PostgreSQL. Arbitrary Event data,
argv, environment, content and additional raw paths are not emitted. Non-exec
repository detail reads still do not select Event.data at all.

Malformed stored context is omitted, not repaired or relabeled as a collector
failure. Legacy absence stays absent. Available/unknown/unavailable retain their
original meanings. A fixed display note alongside metadata says v1 has unspecified
identity scope; v2 is kernel inode/superblock context, not portable file identity
or a malware verdict. No note is inserted into authoritative evidence.

## Verification

- New projection tests first failed for missing output, then passed all28 real
  SQLite/PostgreSQL cases, including maximum u64, malformed types, legacy absence,
  wrong source and no raw-payload leakage.
- Actual CLI subprocess JSON/text tests pass, including exact integer output,
  old v1 scope warning, absent metadata and secret/raw-data exclusion.
- Full-suite regression exposed unnecessary payload selection on non-exec
  `load_event`. Its existing failing SQL-boundary test now passes without weakening
  the assertion: payload is fetched only after confirming exact exec type/source.
- Focused regression plus projection:29passed. Full API/PostgreSQL486passed,
  1private credential-native-report skip. Launcher216passed; Ruff check/format
  and project-configured strict mypy63source files pass.

## Limits

CLI output proves stored evidence inspection, not live capture. Native full
pipeline/pressure/release acceptance is Task6. Full CLI→sudo/PAM installation is
still unverified; the lab user has no preexisting sudo authorization. Task4's
separate ordinary-user native proof is not counted as that installation test.
