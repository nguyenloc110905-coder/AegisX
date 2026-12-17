"""Legacy fallback must drain evidence safely, never append or silently corrupt it."""
import json
import sqlite3
from datetime import datetime, timezone
from uuid import UUID
import pytest
from aegisx_agent.events import NormalizedEvent
from aegisx_agent.local_store import LocalStoreCapacityError,LocalStoreIntegrityError,LocalStoreMigrationError
from aegisx_agent.local_types import CoverageGapCategory,RecoveryMode,DeliveryState
from aegisx_agent.outbox import LegacyDeliveryStore


@pytest.fixture
def legacy(tmp_path):
    path=tmp_path/"legacy.sqlite3"
    with sqlite3.connect(path) as c:
        c.execute("CREATE TABLE pending_events(sequence INTEGER PRIMARY KEY,event_id TEXT UNIQUE,payload TEXT)")
        c.execute("CREATE TABLE quarantined_events(sequence INTEGER PRIMARY KEY,event_id TEXT UNIQUE,payload TEXT,reason TEXT)")
    store=LegacyDeliveryStore(path)
    yield path,store
    store.close()


@pytest.mark.parametrize("kind", ["missing-schema","future-schema"])
def test_legacy_fallback_requires_complete_v0_schema(tmp_path,kind):
    """Incomplete or future schema cannot be silently treated as delivery-only v0."""
    path=tmp_path/"invalid.sqlite3"
    with sqlite3.connect(path) as c:
        if kind == "future-schema": c.execute("PRAGMA user_version=99")
    with pytest.raises(LocalStoreMigrationError): LegacyDeliveryStore(path)


def test_delivery_only_store_refuses_new_telemetry_and_gaps(legacy):
    """Fallback drains only; enqueue and persistent gap creation are explicitly refused."""
    _,store=legacy
    assert store.delivery_only
    for action in [lambda:store.enqueue([]),lambda:store.enqueue_batch([]),lambda:store.open_gap(CoverageGapCategory.STORAGE_LIMIT,1)]:
        with pytest.raises(LocalStoreCapacityError): action()
    assert store.close_gap(CoverageGapCategory.STORAGE_LIMIT,RecoveryMode.POLLING) is None
    assert store.unreported_closed_gaps() == ()


@pytest.mark.parametrize("kind", ["invalid-json","wrong-uuid"])
def test_legacy_peek_detects_malformed_authoritative_evidence(legacy,kind):
    """Legacy delivery rejects malformed JSON and inconsistent row/payload event identity."""
    path,store=legacy
    sample=NormalizedEvent(id=str(UUID(int=1)),timestamp=datetime.now(timezone.utc),event_type="system.status",source="course",severity_hint="normal",data={},metadata={})
    with sqlite3.connect(path) as c:
        c.execute("INSERT INTO pending_events VALUES(1,?,?)",(str(UUID(int=2)),"{" if kind == "invalid-json" else sample.model_dump_json()))
    with pytest.raises(LocalStoreIntegrityError): store.peek(10)
    assert store.count() == 1


def test_legacy_quarantine_and_ack_are_idempotent(legacy):
    """Drain/quarantine transitions preserve rows until acknowledged and tolerate empty replays."""
    path,store=legacy; one=str(UUID(int=1)); two=str(UUID(int=2))
    with sqlite3.connect(path) as c:
        c.executemany("INSERT INTO pending_events(event_id,payload) VALUES(?,?)",[(one,"{}"),(two,"{}")])
    store.acknowledge([]); store.quarantine([],"ignored")
    assert store.delivery_state(one) == DeliveryState.PENDING
    store.quarantine([one],"http_422")
    assert store.delivery_state(one) == DeliveryState.QUARANTINED
    assert store.quarantine_reasons() == ["http_422"]
    store.acknowledge([two]); store.acknowledge([two])
    assert store.count() == 0 and store.quarantine_count() == 1
    assert store.delivery_state(two) is None


@pytest.mark.parametrize("operation", ["acknowledge","quarantine"])
def test_legacy_readonly_write_failure_preserves_pending(legacy,operation):
    """Read-only fallback failures roll back and never lose a pending delivery row."""
    path,store=legacy;one=str(UUID(int=1))
    with sqlite3.connect(path) as c:c.execute("INSERT INTO pending_events(event_id,payload) VALUES(?,?)",(one,"{}"))
    store._connection.execute("PRAGMA query_only=ON")
    try:
        with pytest.raises(sqlite3.Error):
            if operation == "acknowledge":store.acknowledge([one])
            else:store.quarantine([one],"http_422")
    finally:store._connection.execute("PRAGMA query_only=OFF")
    assert store.count() == 1 and store.quarantine_count() == 0
