"""Journal validation and transactional fault injection against temporary SQLite only."""
from datetime import datetime, timezone, timedelta
import json
import sqlite3
from uuid import UUID

import pytest
from aegisx_agent.events import NormalizedEvent
from aegisx_agent.local_store import LocalTelemetryStore, LocalStoreError, LocalStoreIntegrityError, LocalStoreMigrationError, LocalStorePathError
from aegisx_agent.local_types import CoverageGapCategory, DeliveryState, RecoveryMode

NOW = datetime(2026,12,15,tzinfo=timezone.utc)


def event(number=1):
    return NormalizedEvent(id=str(UUID(int=number)),timestamp=NOW,event_type="system.status",source="course_qa",
                           severity_hint="normal",data={"value":number},metadata={})


@pytest.fixture
def journal(tmp_path):
    path = tmp_path/"state/journal.sqlite3"
    store = LocalTelemetryStore(path, 20, 1024*1024, clock=lambda:NOW)
    yield path, store
    store.close()


@pytest.mark.parametrize("max_events,max_bytes", [(0,1),(-1,1),(1,0),(1,-1)])
def test_nonpositive_bounds_rejected_without_database(tmp_path,max_events,max_bytes):
    """BVA: zero/negative storage bounds must fail before creating journal."""
    path=tmp_path/"journal.sqlite3"
    with pytest.raises(ValueError): LocalTelemetryStore(path,max_events,max_bytes)
    assert not path.exists()


@pytest.mark.parametrize("version", [1,4,99])
def test_unknown_schema_does_not_destroy_database(tmp_path,version):
    """Unsupported/future schema versions must preserve existing database bytes and user version."""
    path=tmp_path/"journal.sqlite3"
    with sqlite3.connect(path) as conn: conn.execute(f"PRAGMA user_version={version}")
    with pytest.raises(LocalStoreMigrationError): LocalTelemetryStore(path,20,1024*1024)
    with sqlite3.connect(path) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == version


@pytest.mark.parametrize("reason", ["", "422", "http_", "http_error", "xhttp_422", "http_"+"4"*60])
def test_invalid_quarantine_reason_preserves_pending(journal,reason):
    """Invalid quarantine categories cannot change immutable event delivery state."""
    _,store=journal; sample=event(); store.enqueue([sample])
    with pytest.raises(ValueError): store.quarantine([sample.id],reason)
    assert store.delivery_state(sample.id) == DeliveryState.PENDING
    assert store.verify().valid


@pytest.mark.parametrize("kind", ["symlink","directory","oversized","bad-json","missing-field","negative-count","naive-date","bad-category"])
def test_invalid_gap_sidecar_fails_closed(tmp_path,kind):
    """Unsafe or malformed gap sidecars are retained as evidence and never silently imported."""
    state=tmp_path/"state"; state.mkdir(mode=0o700)
    side=state/"coverage-gap.json"
    good={"category":"STORAGE_LIMIT","started_at":NOW.isoformat(),"dropped_event_count":1}
    if kind == "symlink":
        other=tmp_path/"other"; other.write_text("keep"); side.symlink_to(other)
    elif kind == "directory": side.mkdir()
    elif kind == "oversized": side.write_bytes(b"x"*4097)
    elif kind == "bad-json": side.write_text("{")
    else:
        if kind == "missing-field": del good["category"]
        elif kind == "negative-count": good["dropped_event_count"]=-1
        elif kind == "naive-date": good["started_at"]="2026-12-15T00:00:00"
        elif kind == "bad-category": good["category"]="unknown"
        side.write_text(json.dumps(good))
    with pytest.raises((LocalStorePathError,LocalStoreIntegrityError)):
        LocalTelemetryStore(state/"journal.sqlite3",20,1024*1024)
    assert side.exists() or side.is_symlink()


def test_gap_report_is_atomic_and_idempotent(journal):
    """Closed gap reporting journals one event, preserves replay, and rejects conflicting report identity."""
    _,store=journal
    category=CoverageGapCategory.HELPER_DISCONNECTED
    gap=store.open_gap(category,2,at=NOW)
    with pytest.raises(LocalStoreIntegrityError): store.report_gap(gap,event())
    assert store.count() == 0
    closed=store.close_gap(category,RecoveryMode.POLLING,at=NOW)
    assert closed.id == gap
    store.report_gap(gap,event()); store.report_gap(gap,event())
    assert store.count() == 1
    assert store.unreported_closed_gaps() == ()
    with pytest.raises(LocalStoreIntegrityError): store.report_gap(gap,event(2))
    assert store.count() == 1 and store.verify().valid


@pytest.mark.parametrize("method", ["open","close","mark","dry-run","prune"])
def test_naive_clock_is_rejected(journal,method):
    """Every externally supplied gap/report/prune time must carry timezone information."""
    _,store=journal; naive=NOW.replace(tzinfo=None)
    with pytest.raises(ValueError):
        if method == "open": store.open_gap(CoverageGapCategory.STORAGE_LIMIT,0,at=naive)
        elif method == "close": store.close_gap(CoverageGapCategory.STORAGE_LIMIT,RecoveryMode.POLLING,at=naive)
        elif method == "mark": store.mark_gap_reported(1,str(UUID(int=1)),naive)
        elif method == "dry-run": store.dry_run(naive)
        else: store.prune(naive)


def test_pending_payload_corruption_is_detected(journal):
    """Corrupted JSON in a pending event must not be delivered as a valid event."""
    path,store=journal; store.enqueue([event()])
    with sqlite3.connect(path) as conn: conn.execute("UPDATE local_events SET payload='{' ")
    with pytest.raises(LocalStoreIntegrityError): store.peek(1)
    assert not store.verify().valid


def test_unknown_gap_and_unjournaled_report_are_rejected(journal):
    """A nonexistent/open gap or unjournaled report cannot be marked as reported."""
    _,store=journal
    assert store.close_gap(CoverageGapCategory.STORAGE_LIMIT,RecoveryMode.POLLING,at=NOW) is None
    with pytest.raises(LocalStoreIntegrityError): store.report_gap(999,event())
    with pytest.raises(LocalStoreIntegrityError): store.mark_gap_reported(999,event().id,NOW)
    assert store.count() == 0


@pytest.mark.parametrize("operation", ["enqueue","acknowledge","quarantine","open-gap","close-gap","report-gap","mark-gap","prune"])
def test_readonly_storage_failure_rolls_back_without_losing_evidence(journal,operation):
    """SQLite write failures must surface as LocalStoreError and retain previously persisted evidence/state."""
    path,store=journal;sample=event();store.enqueue([sample])
    category=CoverageGapCategory.HELPER_DISCONNECTED
    gap=store.open_gap(category,1,at=NOW)
    if operation in {"report-gap","mark-gap"}:store.close_gap(category,RecoveryMode.POLLING,at=NOW)
    if operation == "prune":store.acknowledge([sample.id])
    before=store._connection.execute("SELECT * FROM local_events").fetchall()
    store._connection.execute("PRAGMA query_only=ON")
    try:
        with pytest.raises(LocalStoreError):
            if operation == "enqueue":store.enqueue([event(2)])
            elif operation == "acknowledge":store.acknowledge([sample.id])
            elif operation == "quarantine":store.quarantine([sample.id],"http_422")
            elif operation == "open-gap":store.open_gap(CoverageGapCategory.STORAGE_LIMIT,1,at=NOW)
            elif operation == "close-gap":store.close_gap(category,RecoveryMode.POLLING,at=NOW)
            elif operation == "report-gap":store.report_gap(gap,event(2))
            elif operation == "mark-gap":store.mark_gap_reported(gap,sample.id,NOW)
            else:store.prune(NOW+timedelta(days=365))
    finally:store._connection.execute("PRAGMA query_only=OFF")
    assert store._connection.execute("SELECT * FROM local_events").fetchall() == before
    assert store.verify().valid
