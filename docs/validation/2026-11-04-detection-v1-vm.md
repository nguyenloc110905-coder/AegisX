# Detection v1 integrated VM acceptance — 2026-11-04

## Current gate

**Updated checkpoint:** a new768MiB Ubuntu24.04 disposable guest has now been
provisioned and tested; see [actual results](2026-11-04-low-memory-vm-results.md).
VM0–5,VM7–8 have named native evidence; VM6 has nonleader/namespace controls but not
new PID-reuse proof; VM9 has bounded30-process trials, not sustained-load
certification. A real reconciliation timeout under the1s-heartbeat constrained
profile remains open. No full release-readiness or all-native-gates completion.

## Initial preflight gate (historical)

The user requested real VM tests and safe attack-behavior simulations today.
No QEMU/VirtualBox/VMware guest is currently running in the inspected host process
inventory; the new guest's address/user/SSH port has not been supplied. Existing
older lab images remain powered off and untouched. An Ubuntu26.04.1 desktop ISO
is present. Its SHA256 matches the official HTTPS manifest (see below), but that
does not establish installation or AegisX compatibility on this new guest.
**No new native VM or attack-simulation result is claimed.**

Host daily API/PostgreSQL/services, installed helper/consent and main's uncommitted
user documentation are not test targets. Do not probe arbitrary LAN addresses or
reuse an old guest identity/credential as if it identified this new VM.

## Candidate source

Isolated branch `test/detection-v1-vm` from main7e1d6b8 integrates:

- `feature/exec-unlinked-detection` atd7f4be8;
- `feature/exec-credential-sequence` at5895ec6.

Merge commits6c07fd4 and798c4c8. Three documentation-only merge conflicts were
resolved by retaining both feature sections. Runtime code merged without conflict.
This is a lab candidate, not a merge into main or a public release. No new
collector, Incident policy, response execution or privilege change is added.

## Automated preflight

- Combined pure detection/correlation169passed.
- First full API run on an empty temporary PostgreSQL database:
  **583passed,1private native-report skip,14fixture setup errors**. Actual error:
  `UndefinedTableError: relation devices does not exist`. The new sequence tests
  run before migration tests; their shared PostgreSQL fixture expects a migrated
  database. This is recorded as missing test-environment preparation, not a rule
  regression or a native result. No assertion was weakened or production code
  patched to hide it.
- Corrected preparation: new dedicated `aegisx_vm_candidate_migrated` database,
  explicit Alembic upgrade head, then the unchanged full suite. Final result:
  **597passed,1private credential-native-report skip**,93.89seconds. No assertion
  changes or production code changes were required. This is backend preflight,
  not native attack or new-kernel acceptance.
- Agent407passed/5native opt-ins; launcher255passed/1native installer opt-in.
  API/agent/launcher Ruff checks and strict mypy66/31/14sourcefiles passed;
  API format113files, foundation, Compose config and branch whitespace passed.

## ISO integrity check

Local `/home/nguyenloc/Downloads/ubuntu-26.04.1-desktop-amd64.iso`,6482409472bytes:

```text
601e30fbf5d97759367c632e2c33630665039b7e2158fd068403da3ccf1bda1f
```

This exact SHA256 matches the desktop-amd64 entry in the
[official Ubuntu SHA256SUMS](https://releases.ubuntu.com/26.04.1/SHA256SUMS)
retrieved2026-11-04. This check compares local bytes with the official HTTPS
manifest; an independent detached-signature verification is not claimed.

## Actual VM matrix — all initially pending

| Case | Controlled behavior | Expected evidence/result | Status |
|---|---|---|---|
| VM0 | install matching source/API/helper with separate feature consents | real healthy capture, matching hash/receipts; no root Python | pending guest access |
| VM1 | ordinary `/usr/bin/true` | exec Event, no execution-context Detection for that Event | pending |
| VM2 | execute an owned copy from a temporary path as ordinary user | EXEC_TEMP_PATH low10, exact Event reference; no malware verdict | pending |
| VM3 | linked FD exec, then unlinked owned-copy FD exec | FD matches may appear for both; EXEC_ZERO_LINK_FILE only for strict v2 available regular final file/link_count0 | pending |
| VM4 | controlled native leader drop/regain EUID, no exploit | actual credential transitions and low10 EUID-zero Detection, not confirmed exploitation | pending scoped guest fixture |
| VM5 | FD exec of the approved controlled native fixture, then leader regain | exact-incarnation sequence Candidate low20 with both Event/Detection links, no Incident/block | pending scoped guest fixture |
| VM6 | nonleader change / separate process incarnation | standalone evidence remains; must not be joined to the leader/wrong incarnation | pending |
| VM7 | owned loopback listener held across complete polling cycles, then closed | truthful listener transitions/low5, not remote attack or backdoor attribution | pending |
| VM8 | disconnect only the lab backend, capture, reconnect and restart agent | retained journal, replay/UUID idempotency, no invented transition | pending |
| VM9 | bounded owned exec burst, never a fork bomb | measured capture/drop/health and latency; loss reported rather than hidden | pending separately bounded run |

Reuse existing harmless fixtures where possible. Credential fixture code has
root-in-disposable-guest checks and separate fault/stress modes; do not invoke
overflow, reentry, pid-max or ring-loss modes as part of basic acceptance. A guest
administrator may launch the specifically reviewed native fixture; never install
SUID/file capabilities on that fixture or run Python as root to manufacture a
positive. Exact paths, trigger and cleanup require the identified guest first.

These cases validate selected observable behaviors, not detection of real malware
families, ransomware, brute force or arbitrary privilege-escalation exploits.
Do not execute genuine malware or attack external/bridged networks.

## Gate before any guest mutation

Confirm exact guest OS/kernel/machine identity and normal-user SSH/terminal,
snapshot/rollback point, isolated network and no personal shared directories.
Use only guest-scoped installation/administration consent; no chat passwords.
Record candidate commit/hash and actual runtime coverage before fixtures. Failed
or unavailable capture is an inconclusive case, not a negative detection result.

Every completed case must record fixture PID/time, raw Event IDs and metadata,
Detection/Candidate links, benign controls, misses/loss, cleanup and the actual
CLI readback. HTTP-injected fixtures and old VM reports do not satisfy this table.
