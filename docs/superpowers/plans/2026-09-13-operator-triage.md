# Operator Triage and Signal Summarization Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make `aegisx run` open on a bounded, evidence-first Overview that shows active Incidents before compact 24-hour Detection summaries and supports ID-based drill-down.

**Architecture:** Extend the read-only console repository with server-side aggregate and evidence queries, map them to immutable console-only dataclasses, and render them in Textual. Existing Event, Detection, CorrelationCandidate, Incident, retention, and agent semantics remain unchanged; no database migration is added.

**Tech Stack:** Python 3.12, SQLAlchemy 2 async, PostgreSQL, SQLite unit fixtures, Textual 8, pytest/pytest-asyncio, Ruff, strict mypy, uv.

**Spec:** `docs/superpowers/specs/2026-09-13-operator-triage-design.md`

## Global Constraints

- The console remains read-only and creates no Incident, policy decision, response action, or threat attribution.
- `Needs attention` contains only `OPEN` and `INVESTIGATING` Incidents.
- Active Incident ordering is severity rank, risk descending, last evidence descending, then Incident ID.
- Detection activity uses the inclusive interval `[now - 24 hours, now]` and groups by `(device_id, rule_id, severity, score_contribution)`.
- `PROCESS_STARTED` score zero and `LISTENER_OPENED` score five retain their current semantics.
- CorrelationCandidates never enter `Needs attention` without an already-persisted active Incident.
- SQL performs aggregation and filtering; the console never loads complete history to aggregate in memory.
- Detail result sets are capped at 200 rows per evidence type.
- A refresh failure retains the last successful snapshot and never converts unavailable data to zero.
- No raw payload, token, digest, unrestricted command line, environment secret, or exception payload is rendered.
- No Alembic migration, new Detection rule, correlation strategy, Incident promotion policy, AI, response/blocking, WebSocket, or realtime claim is allowed.
- Real-machine acceptance uses only unprivileged temporary processes and loopback listeners and cleans them up.

## File map

- `apps/api/src/aegisx_api/console/types.py`: immutable Overview, group, evidence-detail, and data-source contracts.
- `apps/api/src/aegisx_api/console/repository.py`: bounded server-side Overview and drill-down queries.
- `apps/api/src/aegisx_api/console/app.py`: default Overview tab, selection navigation, stale state, and tables.
- `apps/api/src/aegisx_api/console/main.py`: inject the repository through the console data-source contract.
- `apps/api/tests/console/test_repository.py`: fast query/read-model behavior tests.
- `apps/api/tests/console/test_app.py`: Textual rendering, navigation, empty, and stale-state tests.
- `apps/api/tests/integration/test_postgres_console.py`: real PostgreSQL aggregation, boundary, and ordering proof.
- `docs/aegisx-cli-manual.md`: operator workflow and keys.
- `docs/implementation-map.md`: console component and data-flow map.
- `docs/progress.md`: task and final verification evidence.

---

### Task 1: Overview read model and server-side aggregation

**Files:**
- Modify: `apps/api/src/aegisx_api/console/types.py`
- Modify: `apps/api/src/aegisx_api/console/repository.py`
- Modify: `apps/api/tests/console/test_repository.py`
- Modify: `docs/progress.md`

**Interfaces:**
- Consumes: accepted `Device`, `Detection`, and `Incident` ORM rows and injected `ConsoleRepository._now`.
- Produces: `OverviewCounts`, `AttentionIncidentRow`, `DetectionGroupRow`, `OverviewSnapshot`, and `DashboardSnapshot.overview`; `ConsoleRepository.load(limit: int = 200) -> DashboardSnapshot` remains the top-level snapshot method.

- [ ] **Step 1: Add failing immutable-type and aggregate tests**

Extend `apps/api/tests/console/test_repository.py` with fixed timestamps and two devices. Insert:

```python
evaluation_time = datetime(2026, 9, 13, 12, 0, tzinfo=UTC)
cutoff = evaluation_time - timedelta(hours=24)
```

Create `OPEN`, `INVESTIGATING`, and `RESOLVED` Incidents with risk/severity combinations, plus Detections at `cutoff`, inside the window, and one microsecond before the cutoff. Assert:

```python
snapshot = await repository.load(limit=20)

assert [row.status for row in snapshot.overview.attention] == [
    "OPEN",
    "INVESTIGATING",
]
assert [row.severity for row in snapshot.overview.attention] == ["critical", "high"]
assert snapshot.overview.counts.active_incidents == 2
assert snapshot.overview.counts.detection_matches_24h == 3
assert snapshot.overview.detection_groups[0].match_count == 2
assert snapshot.overview.detection_groups[0].first_match_at == cutoff
assert snapshot.overview.generated_at == evaluation_time
assert not hasattr(snapshot.overview.detection_groups[0], "payload")
assert not hasattr(snapshot.overview.attention[0], "token_digest")
```

Add a tie-break case with identical severity, risk, and timestamp and assert UUID string order. Add 1,000 `PROCESS_STARTED` rows for one device and assert one group with `match_count == 1000`, while the legacy stored Detection count remains 1,000.

- [ ] **Step 2: Run the focused tests and verify RED**

Run:

```bash
uv run --project apps/api pytest apps/api/tests/console/test_repository.py -q
```

Expected: failure because `DashboardSnapshot.overview` and the Overview dataclasses do not exist.

- [ ] **Step 3: Define the immutable console read models**

Add these shapes to `apps/api/src/aegisx_api/console/types.py`:

```python
@dataclass(frozen=True)
class OverviewCounts:
    active_devices: int
    recent_devices: int
    active_incidents: int
    detection_groups_24h: int
    detection_matches_24h: int


@dataclass(frozen=True)
class AttentionIncidentRow:
    id: UUID
    device_id: UUID
    device_name: str
    title: str
    severity: str
    risk_score: int
    status: str
    confidence: str
    disposition: str
    last_evidence_at: datetime


@dataclass(frozen=True)
class DetectionGroupRow:
    device_id: UUID
    device_name: str
    rule_id: str
    severity: str
    score: int
    match_count: int
    first_match_at: datetime
    last_match_at: datetime


@dataclass(frozen=True)
class OverviewSnapshot:
    counts: OverviewCounts
    attention: tuple[AttentionIncidentRow, ...]
    detection_groups: tuple[DetectionGroupRow, ...]
    generated_at: datetime
```

Add `overview: OverviewSnapshot` to `DashboardSnapshot`. Keep the existing lifetime `DashboardCounts` and domain tabs for historical evidence.

- [ ] **Step 4: Implement PostgreSQL-compatible aggregate queries**

In `ConsoleRepository.load`, capture `current_time = self._now()` once and construct:

```python
cutoff = current_time - timedelta(hours=24)
severity_rank = case(
    (Incident.severity == "critical", 4),
    (Incident.severity == "high", 3),
    (Incident.severity == "medium", 2),
    (Incident.severity == "low", 1),
    else_=0,
)
```

Query attention rows with `JOIN devices`, `Incident.status.in_(("OPEN", "INVESTIGATING"))`, the required deterministic ordering, and `LIMIT bounded_limit`. Query Detection groups with `JOIN devices`, `Detection.timestamp >= cutoff`, `Detection.timestamp <= current_time`, SQL `count/min/max`, the exact grouping tuple, a Detection-specific severity `case(...)`, deterministic ordering, and `LIMIT bounded_limit`. Compute the match total with a separate bounded-window `count(*)`. Compute the total group count in SQL by counting a subquery containing the exact grouping columns and time predicates; do not use the length of the limited display result as the total.

Count recent Devices using the same `_telemetry_status` boundary expressed as `Device.is_active IS TRUE` and `Device.last_seen_at >= current_time - self._stale_after`. Map query tuples directly to frozen rows; never select `Event.data`, `Event.metadata_`, `Device.token_digest`, or command-line fields.

- [ ] **Step 5: Run Task 1 verification**

Run:

```bash
uv run --project apps/api pytest apps/api/tests/console/test_repository.py -q
uv run --project apps/api ruff check apps/api/src/aegisx_api/console apps/api/tests/console
cd apps/api && uv run mypy
```

Expected: all pass.

- [ ] **Step 6: Update progress and commit**

Record the exact focused test counts and the `[now - 24h, now]` grouping semantics in `docs/progress.md`, then run:

```bash
git add apps/api/src/aegisx_api/console/types.py \
  apps/api/src/aegisx_api/console/repository.py \
  apps/api/tests/console/test_repository.py docs/progress.md
git commit -m "feat(console): add bounded triage overview queries"
```

---

### Task 2: ID-based bounded evidence drill-down

**Files:**
- Modify: `apps/api/src/aegisx_api/console/types.py`
- Modify: `apps/api/src/aegisx_api/console/repository.py`
- Modify: `apps/api/tests/console/test_repository.py`
- Modify: `docs/progress.md`

**Interfaces:**
- Consumes: `DetectionGroupRow.device_id/rule_id`, `AttentionIncidentRow.id`, accepted Incident association tables, and the existing display-row dataclasses.
- Produces: `IncidentEvidenceSnapshot`; `ConsoleRepository.load_detection_group(device_id: UUID, rule_id: str, limit: int = 200) -> tuple[DetectionRow, ...]`; `ConsoleRepository.load_incident_evidence(incident_id: UUID, limit: int = 200) -> IncidentEvidenceSnapshot | None`.

- [ ] **Step 1: Write failing group and Incident evidence tests**

Add fixtures with two devices sharing a rule ID, an Incident linked to two Candidates, Detections, and Events, and more unrelated rows. Assert exact filtering and hard caps:

```python
rows = await repository.load_detection_group(device_one.id, "PROCESS_STARTED", limit=1)
assert len(rows) == 1
assert rows[0].id == newest_matching_detection.id

evidence = await repository.load_incident_evidence(incident.id, limit=1)
assert evidence is not None
assert evidence.incident_id == incident.id
assert len(evidence.candidates) == 1
assert len(evidence.detections) == 1
assert len(evidence.events) == 1
assert await repository.load_incident_evidence(uuid4()) is None
```

Assert returned `EventRow` has promoted safe fields only and no `data` or `metadata_` attribute. Assert `limit=0` becomes one and `limit=9999` becomes 200 for drill-down queries, while evidence types are independently capped by that normalized limit.

- [ ] **Step 2: Run the focused tests and verify RED**

Run:

```bash
uv run --project apps/api pytest apps/api/tests/console/test_repository.py -q
```

Expected: failure because the drill-down methods and `IncidentEvidenceSnapshot` do not exist.

- [ ] **Step 3: Add the data-source and evidence contracts**

Add to `console/types.py`:

```python
@dataclass(frozen=True)
class IncidentEvidenceSnapshot:
    incident_id: UUID
    candidates: tuple[CandidateRow, ...]
    detections: tuple[DetectionRow, ...]
    events: tuple[EventRow, ...]


class ConsoleDataSource(Protocol):
    async def load(self, limit: int = 200) -> DashboardSnapshot: ...
    async def load_detection_group(
        self, device_id: UUID, rule_id: str, limit: int = 200
    ) -> tuple[DetectionRow, ...]: ...
    async def load_incident_evidence(
        self, incident_id: UUID, limit: int = 200
    ) -> IncidentEvidenceSnapshot | None: ...
```

Import `Protocol` from `typing`. This protocol is the only database-facing dependency used by the Textual app.

- [ ] **Step 4: Implement bounded drill-down queries**

Add `_bounded_limit(limit: int, *, maximum: int = 500) -> int`. The dashboard load keeps its existing maximum of 500; both drill-down methods pass `maximum=200`. `load_detection_group` filters by both immutable Device UUID and exact rule ID, orders by `(Detection.timestamp DESC, Detection.id ASC)`, and selects no Event payload.

`load_incident_evidence` first verifies the Incident ID exists, then issues three separate server-bounded queries through `incident_correlation_candidates`, `incident_detections`, and `incident_events`. Each query filters by the exact Incident UUID, orders by its domain timestamp descending plus ID, and applies the normalized limit before mapping. Do not eager-load complete relationship collections and slice them in Python.

- [ ] **Step 5: Run Task 2 verification**

Run:

```bash
uv run --project apps/api pytest apps/api/tests/console/test_repository.py -q
uv run --project apps/api ruff check apps/api/src/aegisx_api/console apps/api/tests/console
cd apps/api && uv run mypy
```

Expected: all pass.

- [ ] **Step 6: Update progress and commit**

Record drill-down caps and redaction evidence in `docs/progress.md`, then run:

```bash
git add apps/api/src/aegisx_api/console/types.py \
  apps/api/src/aegisx_api/console/repository.py \
  apps/api/tests/console/test_repository.py docs/progress.md
git commit -m "feat(console): add bounded evidence drilldown"
```

---

### Task 3: Real PostgreSQL query verification

**Files:**
- Create: `apps/api/tests/integration/test_postgres_console.py`
- Modify: `docs/progress.md`

**Interfaces:**
- Consumes: `ConsoleRepository`, `AEGISX_TEST_POSTGRES_URL`, and migrated PostgreSQL models.
- Produces: PostgreSQL proof for exact time boundaries, grouping, ordering, UUID filtering, and read-only behavior.

- [ ] **Step 1: Write the PostgreSQL integration test**

Create `test_postgres_console.py` following the repository's existing environment-gated pattern:

```python
database_url = os.getenv("AEGISX_TEST_POSTGRES_URL")
if database_url is None:
    pytest.skip("AEGISX_TEST_POSTGRES_URL is not configured")
assert database_url.startswith("postgresql+asyncpg://")
```

Use a unique external Device ID and fixed `evaluation_time`. Insert:

- two matching Detections at the exact cutoff and inside the window;
- one Detection before cutoff and one after `evaluation_time` that must be excluded;
- active Incidents spanning every severity and one resolved Incident;
- same-sort-key Incidents with deterministic UUID ordering;
- linked and unrelated Candidate/Detection/Event evidence.

Load Overview and both drill-down methods, assert exact group count/min/max, severity/risk/time/UUID ordering, cross-device exclusion, and association filtering. Count all inserted ORM rows before and after the reads and assert counts are unchanged.

- [ ] **Step 2: Run once without PostgreSQL and confirm the gate**

Run:

```bash
uv run --project apps/api pytest apps/api/tests/integration/test_postgres_console.py -q
```

Expected without `AEGISX_TEST_POSTGRES_URL`: one explicit skip, not a false pass.

- [ ] **Step 3: Run against a fresh migrated PostgreSQL database**

Start the already-configured Compose PostgreSQL service, select its validated provider, create only the dedicated test database, migrate it through `DATABASE_URL`, and run only the new test. The example below uses Podman; replace the first word with `docker` when `aegisx doctor` selected Docker:

```bash
podman compose --env-file .env up -d --wait postgres
podman compose --env-file .env exec -T postgres sh -lc \
  'psql -U "$POSTGRES_USER" -d postgres -v ON_ERROR_STOP=1 -c "CREATE DATABASE aegisx_console_test"'
export AEGISX_TEST_POSTGRES_URL='postgresql+asyncpg://aegisx:aegisx_dev_only@127.0.0.1:5432/aegisx_console_test'
DATABASE_URL="$AEGISX_TEST_POSTGRES_URL" \
  uv run --project apps/api alembic -c apps/api/alembic.ini upgrade head
uv run --project apps/api pytest apps/api/tests/integration/test_postgres_console.py -q
```

Expected: pass on PostgreSQL. After pytest has disposed its connection pool, drop only the explicit test database; never reset the development database:

```bash
podman compose --env-file .env exec -T postgres sh -lc \
  'psql -U "$POSTGRES_USER" -d postgres -v ON_ERROR_STOP=1 -c "DROP DATABASE aegisx_console_test"'
```

- [ ] **Step 4: Run Task 3 static checks**

Run:

```bash
uv run --project apps/api ruff check apps/api/tests/integration/test_postgres_console.py
cd apps/api && uv run mypy
git diff --check
```

Expected: all pass.

- [ ] **Step 5: Update progress and commit**

Record the PostgreSQL URL class (not its password), migration head, and exact pass count in `docs/progress.md`, then run:

```bash
git add apps/api/tests/integration/test_postgres_console.py docs/progress.md
git commit -m "test(console): verify triage queries on PostgreSQL"
```

---

### Task 4: Default Overview, navigation, and honest stale state

**Files:**
- Modify: `apps/api/src/aegisx_api/console/app.py`
- Modify: `apps/api/src/aegisx_api/console/main.py`
- Modify: `apps/api/tests/console/test_app.py`
- Modify: `docs/progress.md`

**Interfaces:**
- Consumes: `ConsoleDataSource`, `DashboardSnapshot.overview`, immutable Incident IDs, and Detection group `(device_id, rule_id)` keys.
- Produces: `AegisXConsole(data_source: ConsoleDataSource)`, default Overview tables, Enter drill-down, `c` clear-filter action, and last-successful-snapshot retention.

- [ ] **Step 1: Replace loader-only fixtures with a fake data source and add RED tests**

Define a `FakeConsoleDataSource` in `test_app.py` with recorded calls and configurable failure. Build snapshots with fixed `generated_at`. Add tests asserting:

```python
assert app.query_one("#tabs", TabbedContent).active == "overview"
assert app.query_one("#tbl-attention", DataTable).row_count == 1
assert app.query_one("#tbl-signal-groups", DataTable).row_count == 2
assert "No active incidents detected" in str(app.query_one("#attention-empty").render())
```

Add navigation tests:

- select a signal group and press Enter; assert `load_detection_group` received the exact UUID/rule ID, the Detection table contains only returned rows, and the active tab is `detections`;
- select an Incident and press Enter; assert `load_incident_evidence` received the immutable Incident UUID and existing Candidate/Detection/Event tables contain only its returned evidence;
- press `c`; assert a fresh main snapshot replaces filtered tables;
- load successfully once, configure the source to raise `RuntimeError("password=must-not-leak")`, press `r`, and assert old rows remain while status contains `Data stale` and the last timestamp but not the exception text;
- fail on first load and assert `Data unavailable`, not zero;
- empty Incident copy never contains `safe`, `clean`, or `attack-free`.

- [ ] **Step 2: Run the Textual tests and verify RED**

Run:

```bash
uv run --project apps/api pytest apps/api/tests/console/test_app.py -q
```

Expected: failure because Overview widgets, data-source methods, and stale-state behavior are absent.

- [ ] **Step 3: Build the Overview and keyboard contract**

Change the app constructor to:

```python
def __init__(self, data_source: ConsoleDataSource) -> None:
    super().__init__()
    self._data_source = data_source
    self._last_snapshot: DashboardSnapshot | None = None
```

Add Overview as tab `1`, shift existing tabs to `2` through `6`, bind Enter to `drill_down`, and bind `c` to `clear_filter`. Overview contains:

- health cards for recent/active Devices, active Incidents, 24-hour match total, and generated time;
- `#tbl-attention` with priority fields and immutable Incident ID row keys;
- `#attention-empty` with the exact non-verdict copy;
- `#tbl-signal-groups` with rule, device, severity, score, count, first, and last times.

Update the persistent warning to keep the existing polling limitation. Label lifetime counts as stored evidence in their domain tabs/status rather than primary attention totals.

- [ ] **Step 4: Implement ID-based navigation and stale behavior**

Store a private mapping from Textual row keys to the immutable identifiers supplied by the current snapshot. Never parse UUIDs, rule IDs, or device names out of rendered text.

On Incident Enter, call `load_incident_evidence`, replace all three evidence tables from the returned bounded snapshot, annotate the status with the selected Incident ID, and switch to `candidates`. On group Enter, call `load_detection_group`, replace only the Detection table, annotate the exact device/rule filter, and switch to `detections`. If a referenced row disappeared, retain the current snapshot and show a bounded `Evidence no longer available` message.

On successful refresh, assign `_last_snapshot` only after all widgets are populated. On failure with a prior snapshot, leave every table unchanged and show `Data stale · last successful <timestamp> · run aegisx doctor`. On initial failure, show `Data unavailable · run aegisx doctor`; do not render numeric zeroes. `c` reloads the unfiltered snapshot.

Update `console/main.py` from `AegisXConsole(repository.load)` to `AegisXConsole(repository)`.

- [ ] **Step 5: Run Task 4 verification**

Run:

```bash
uv run --project apps/api pytest apps/api/tests/console -q
uv run --project apps/api ruff check apps/api/src/aegisx_api/console apps/api/tests/console
cd apps/api && uv run mypy
```

Expected: all pass.

- [ ] **Step 6: Update progress and commit**

Record the Overview default, navigation keys, empty wording, and stale refresh proof in `docs/progress.md`, then run:

```bash
git add apps/api/src/aegisx_api/console/app.py \
  apps/api/src/aegisx_api/console/main.py \
  apps/api/tests/console/test_app.py docs/progress.md
git commit -m "feat(console): prioritize operator attention"
```

---

### Task 5: Documentation, full verification, and controlled host acceptance

**Files:**
- Modify: `docs/aegisx-cli-manual.md`
- Modify: `docs/implementation-map.md`
- Modify: `docs/progress.md`

**Interfaces:**
- Consumes: completed Overview and drill-down behavior from Tasks 1-4.
- Produces: beginner-facing operator instructions, architecture map, reproducible verification evidence, and a clean host after safe acceptance.

- [ ] **Step 1: Update operator documentation**

Document in `aegisx-cli-manual.md`:

- `1` Overview, `2` Devices, `3` Events, `4` Detections, `5` Candidates, `6` Incidents;
- Enter follows the selected Incident/group evidence and `c` clears a filter;
- `Needs attention` means active workflow, not confirmed malware;
- Activity summary is the inclusive trailing 24 hours and does not delete evidence;
- `No active incidents detected` is not a guarantee that the endpoint is safe;
- polling and current rule-pack limitations remain.

Update `implementation-map.md` with the `ConsoleDataSource -> ConsoleRepository -> OverviewSnapshot -> AegisXConsole` boundary and no-migration statement. Update `progress.md` with the completed scope before inserting final command results.

- [ ] **Step 2: Run format, focused, and complete test suites**

Run:

```bash
uv run --project apps/api ruff format --check apps/api/src apps/api/tests
uv run --project apps/agent ruff format --check apps/agent/src apps/agent/tests
uv run --project tools/launcher ruff format --check tools/launcher/src tools/launcher/tests
uv run --project apps/api pytest apps/api/tests -q
uv run --project apps/agent pytest apps/agent/tests -q
uv run --project tools/launcher pytest tools/launcher/tests -q
```

Expected: every suite passes. A PostgreSQL skip is not acceptable for the integration run in Step 4.

- [ ] **Step 3: Run complete static and repository checks**

Run:

```bash
uv run --project apps/api ruff check apps/api/src apps/api/tests
uv run --project apps/agent ruff check apps/agent/src apps/agent/tests
uv run --project tools/launcher ruff check tools/launcher/src tools/launcher/tests
(cd apps/api && uv run mypy)
(cd apps/agent && uv run mypy)
(cd tools/launcher && uv run mypy)
sh scripts/check-foundation.sh
docker compose --env-file .env.example config --quiet || \
  podman compose --env-file .env.example config --quiet
git diff --check
```

Expected: all pass with one valid Compose provider.

- [ ] **Step 4: Verify migrations and all integration tests on fresh PostgreSQL**

Create the dedicated `aegisx_console_test` database exactly as in Task 3 without touching the development database. Set `AEGISX_TEST_POSTGRES_URL`, then run:

```bash
DATABASE_URL="$AEGISX_TEST_POSTGRES_URL" \
  uv run --project apps/api alembic -c apps/api/alembic.ini upgrade head
AEGISX_TEST_POSTGRES_URL="$AEGISX_TEST_POSTGRES_URL" \
  uv run --project apps/api pytest apps/api/tests/integration -q
DATABASE_URL="$AEGISX_TEST_POSTGRES_URL" \
  uv run --project apps/api alembic -c apps/api/alembic.ini current
DATABASE_URL="$AEGISX_TEST_POSTGRES_URL" \
  uv run --project apps/api alembic -c apps/api/alembic.ini heads
```

Expected: all integration tests execute rather than skip; `current` equals the single `heads` revision. Dispose pools, terminate sessions for only the temporary database, and drop only that named database.

- [ ] **Step 5: Run controlled real-machine acceptance**

First run `aegisx doctor`, `aegisx local-verify`, and `aegisx run`. Record the pre-test Event/Detection/Candidate/Incident counts. Wait through one complete 30-second baseline cycle before creating activity.

In a second terminal, confirm the chosen high port is free, then start an unprivileged loopback server:

```bash
ss -ltn '( sport = :49152 )'
python3 -m http.server 49152 --bind 127.0.0.1
```

Keep it alive for at least two full collection intervals, refresh Overview, then stop it with Ctrl-C and wait two more full intervals. Run a separate short-lived benign process before a complete scan and accept that polling may truthfully miss it. Verify:

- listener-opened/closed evidence appears only if consecutive complete snapshots prove it;
- the Python listener remains low severity and creates no new Incident;
- repeated snapshots do not create repeated transition Detections;
- Overview aggregates the low signal and drill-down reaches its immutable source evidence;
- stopping the server leaves no process listening on `127.0.0.1:49152`;
- `aegisx local-verify` remains valid and no unrelated evidence is deleted.

Do not use external targets, exploit payloads, persistence, credential attempts, privilege escalation, firewall changes, or response/blocking. Report missed short-lived activity as a polling limitation, not a pass.

- [ ] **Step 6: Record evidence and commit documentation**

Write exact test counts, migration head, Compose provider, controlled commands, before/after IDs/counts, cleanup proof, and remaining limitations to `docs/progress.md`. Then run:

```bash
git add docs/aegisx-cli-manual.md docs/implementation-map.md docs/progress.md
git commit -m "docs(console): document triage workflow and verification"
git status --short
```

Expected: only the pre-existing user-owned `docs/cau-hoi-trien-khai-thuc-te.md` may remain untracked; no implementation file is dirty.

- [ ] **Step 7: Review and push only after verified handoff**

Review every milestone commit and run `git diff <pre-milestone-commit>..HEAD --check`. Push `main` only after all verification and controlled cleanup succeed:

```bash
git push origin main
```

Final report must include commits, exact UI/query semantics, PostgreSQL and suite results, safe host-test observations, all limitations, and the files to open in learning order.
