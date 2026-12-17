"""Independent journal state-transition and corruption-detection experiments."""

from datetime import UTC, datetime
import sqlite3
from uuid import UUID

import pytest

from aegisx_agent.events import NormalizedEvent
from aegisx_agent.local_store import (
    LocalStoreCapacityError, LocalStoreIntegrityError, LocalTelemetryStore,
)
from aegisx_agent.local_types import DeliveryState


NOW = datetime(2026, 12, 15, 0, 0, tzinfo=UTC)


def event(number, value="original"):
    return NormalizedEvent(id=str(UUID(int=number)), timestamp=NOW, event_type="system.status",
                           source="independent_qa", severity_hint="normal",
                           data={"value": value}, metadata={})


@pytest.fixture
def journal(tmp_path):
    path = tmp_path / "private" / "journal.sqlite3"
    store = LocalTelemetryStore(path, max_events=2, max_payload_bytes=1024 * 1024,
                                clock=lambda: NOW)
    try:
        yield path, store
    finally:
        store.close()


@pytest.mark.parametrize("case_id,state", [
    ("AX-AG-001", "PENDING"), ("AX-AG-002", "ACKED"), ("AX-AG-003", "QUARANTINED"),
], ids=["AX-AG-001", "AX-AG-002", "AX-AG-003"])
def test_replay_after_reopen_keeps_state(journal, record_property, case_id, state):
    record_property("case_id", case_id)
    path, store = journal
    original = event(1)
    store.enqueue([original])
    if state == "ACKED":
        store.acknowledge([original.id])
    elif state == "QUARANTINED":
        store.quarantine([original.id], "http_422")
    with sqlite3.connect(path) as connection:
        before = connection.execute("SELECT sequence, payload, payload_hash FROM local_events").fetchall()
    store.close()
    # Reopen the persisted database; this is not an abrupt process-crash simulation.
    reopened = LocalTelemetryStore(path, 2, 1024 * 1024, clock=lambda: NOW)
    try:
        reopened.enqueue([original, original])
        assert reopened.delivery_state(original.id) == DeliveryState(state)
        assert reopened.peek(10) == ([original] if state == "PENDING" else [])
        assert reopened.verify().valid
    finally:
        reopened.close()
    with sqlite3.connect(path) as connection:
        after = connection.execute("SELECT sequence, payload, payload_hash FROM local_events").fetchall()
    assert before == after and len(after) == 1


@pytest.mark.parametrize("case_id", ["AX-AG-004"])
def test_conflicting_batch_rolls_back_new_event(journal, record_property, case_id):
    record_property("case_id", case_id)
    path, store = journal
    original = event(1)
    store.enqueue([original])
    with pytest.raises(LocalStoreIntegrityError):
        store.enqueue([event(2), event(1, "changed")])
    assert store.peek(10) == [original]
    with sqlite3.connect(path) as connection:
        assert connection.execute("SELECT COUNT(*) FROM local_events").fetchone() == (1,)
    assert store.verify().valid


@pytest.mark.parametrize("case_id", ["AX-AG-005"])
def test_full_backlog_keeps_pending_and_quarantine(journal, record_property, case_id):
    record_property("case_id", case_id)
    path, store = journal
    first, second = event(1), event(2)
    store.enqueue([first, second])
    store.quarantine([second.id], "http_422")
    with pytest.raises(LocalStoreCapacityError):
        store.enqueue([event(3)])
    assert store.delivery_state(first.id) == DeliveryState.PENDING
    assert store.delivery_state(second.id) == DeliveryState.QUARANTINED
    assert store.delivery_state(event(3).id) is None
    assert store.peek(10) == [first]
    assert store.count() + store.quarantine_count() == 2
    assert store.verify().valid


@pytest.mark.parametrize("case_id,kind,category", [
    ("AX-AG-006", "hash", "payload_hash_mismatch"),
    ("AX-AG-007", "size", "payload_size_mismatch"),
    ("AX-AG-008", "identity", "event_id_mismatch"),
], ids=["AX-AG-006", "AX-AG-007", "AX-AG-008"])
def test_verify_reports_injected_corruption(journal, record_property, case_id, kind, category):
    record_property("case_id", case_id)
    path, store = journal
    store.enqueue([event(1)])
    assert store.verify().valid
    with sqlite3.connect(path) as connection:
        if kind == "hash":
            connection.execute("UPDATE local_events SET payload_hash = ?", ("0" * 64,))
        elif kind == "size":
            connection.execute("UPDATE local_events SET payload_bytes = payload_bytes + 1")
        else:
            connection.execute("UPDATE local_events SET event_id = ?", (event(9).id,))
    result = store.verify()
    record_property("failure_category", result.failure_category)
    assert not result.valid
    assert result.failure_category == category
    assert result.first_bad_sequence == 1
