"""Real SQLite quota correctness and bounded hot-path query work."""

from datetime import timedelta
from pathlib import Path

import pytest
from test_local_store import FIRST_ID, FIXED_TIME, SECOND_ID, event, make_store

from aegisx_agent.local_store import (
    LocalStoreCapacityError,
    LocalStoreError,
    LocalStoreIntegrityError,
)
from aegisx_agent.local_types import CoverageGapCategory, RecoveryMode

THIRD_ID = "00000000-0000-0000-0000-000000000003"
FOURTH_ID = "00000000-0000-0000-0000-000000000004"


@pytest.mark.parametrize("transition", ["acknowledge", "quarantine"])
def test_delivery_metadata_does_not_rescan_immutable_payloads(
    tmp_path: Path, transition: str
) -> None:
    store = make_store(tmp_path / "journal.sqlite3")
    statements: list[str] = []
    store._connection.set_trace_callback(statements.append)
    try:
        for event_id in (FIRST_ID, SECOND_ID, THIRD_ID):
            store.enqueue([event(event_id)])
            if transition == "acknowledge":
                store.acknowledge([event_id])
            else:
                store.quarantine([event_id], "http_422")
        store.enqueue([event(FOURTH_ID)])
        assert len([s for s in statements if "SUM(payload_bytes)" in s]) == 1
        assert store.data_status().event_count == 4
        assert store.verify().valid
    finally:
        store.close()


@pytest.mark.parametrize("transition", ["acknowledge", "quarantine"])
def test_delivery_update_cannot_bless_external_payload_changes(
    tmp_path: Path, transition: str
) -> None:
    path = tmp_path / "journal.sqlite3"
    store = make_store(path)
    other = make_store(path)
    try:
        store.enqueue([event(FIRST_ID)])
        size = store.data_status().logical_payload_bytes
        store._max_payload_bytes = size * 2
        other.enqueue([event(SECOND_ID)])
        if transition == "acknowledge":
            store.acknowledge([FIRST_ID])
        else:
            store.quarantine([FIRST_ID], "http_422")
        with pytest.raises(LocalStoreCapacityError):
            store.enqueue([event(THIRD_ID)])
        assert store.data_status().logical_payload_bytes == size * 2
    finally:
        other.close()
        store.close()


@pytest.mark.parametrize("transition", ["acknowledge", "quarantine"])
def test_external_commit_after_delivery_commit_invalidates_usage(
    tmp_path: Path, transition: str
) -> None:
    path = tmp_path / "journal.sqlite3"
    store = make_store(path)
    other = make_store(path)
    connection = store._connection

    class CommitInterleave:
        def __getattr__(self, name):
            return getattr(connection, name)

        def commit(self):
            connection.commit()
            other.enqueue([event(SECOND_ID)])

    try:
        store.enqueue([event(FIRST_ID)])
        size = store.data_status().logical_payload_bytes
        store._max_payload_bytes = size * 2
        store._connection = CommitInterleave()
        if transition == "acknowledge":
            store.acknowledge([FIRST_ID])
        else:
            store.quarantine([FIRST_ID], "http_422")
        store._connection = connection
        with pytest.raises(LocalStoreCapacityError):
            store.enqueue([event(THIRD_ID)])
        assert store.data_status().logical_payload_bytes == size * 2
    finally:
        store._connection = connection
        other.close()
        store.close()


def test_quota_pruning_stops_reading_after_enough_space_is_found(tmp_path: Path) -> None:
    store = make_store(tmp_path / "journal.sqlite3")
    # Plenty of expired rows, but the incoming Event only needs one row's space.
    items = [event(f"10000000-0000-0000-0000-{number:012d}") for number in range(5000)]
    store._max_events = 6000
    store._max_payload_bytes = 10 * 1024 * 1024
    steps = [0]

    def progressed() -> int:
        steps[0] += 1000
        return 0

    try:
        store.enqueue(items)
        store.acknowledge([item.id for item in items])
        store._max_payload_bytes = store.data_status().logical_payload_bytes
        store._clock = lambda: FIXED_TIME + timedelta(days=8)
        store.enqueue([items[0]])  # Warm valid usage independently of ACK optimization.
        store._connection.set_progress_handler(progressed, 1000)
        store.enqueue([event(FIRST_ID)])
        store._connection.set_progress_handler(None, 0)
        assert steps[0] < 10000, "quota eviction must not enumerate all retained expired rows"
        assert store.data_status().event_count == 5000
        assert store.delivery_state(items[0].id) is None
        assert store.delivery_state(items[1].id).value == "ACKED"
        assert store.verify().valid
    finally:
        store._connection.set_progress_handler(None, 0)
        store.close()


def test_sequential_appends_do_not_rescan_retained_payloads(tmp_path: Path) -> None:
    store = make_store(tmp_path / "journal.sqlite3")
    statements: list[str] = []
    store._connection.set_trace_callback(statements.append)
    try:
        store.enqueue([event(FIRST_ID)])
        store.enqueue([event(SECOND_ID)])
        store.enqueue([event(SECOND_ID), event(SECOND_ID)])
        store.enqueue([event(THIRD_ID)])
        scans = [s for s in statements if "SUM(payload_bytes)" in s]
        assert len(scans) == 1
        assert store.data_status().event_count == 3
        assert store.verify().valid
    finally:
        store.close()


def test_cached_quota_still_counts_acknowledged_history(tmp_path: Path) -> None:
    store = make_store(tmp_path / "journal.sqlite3")
    try:
        store.enqueue([event(FIRST_ID)])
        size = store.data_status().logical_payload_bytes
        store._max_payload_bytes = size * 2
        store.acknowledge([FIRST_ID])
        store.enqueue([event(SECOND_ID)])
        with pytest.raises(LocalStoreCapacityError):
            store.enqueue([event(THIRD_ID)])
        assert store.data_status().event_count == 2
        assert store.data_status().logical_payload_bytes == size * 2
    finally:
        store.close()


def test_other_connection_append_invalidates_cached_quota(tmp_path: Path) -> None:
    path = tmp_path / "journal.sqlite3"
    first = make_store(path)
    second = make_store(path)
    try:
        first.enqueue([event(FIRST_ID)])
        size = first.data_status().logical_payload_bytes
        first._max_payload_bytes = size * 2
        second.enqueue([event(SECOND_ID)])
        with pytest.raises(LocalStoreCapacityError):
            first.enqueue([event(THIRD_ID)])
        assert first.data_status().logical_payload_bytes == size * 2
    finally:
        first.close()
        second.close()


@pytest.mark.parametrize("external", [False, True])
def test_prune_invalidates_usage_and_reclaims_quota(tmp_path: Path, external: bool) -> None:
    path = tmp_path / "journal.sqlite3"
    store = make_store(path)
    other = make_store(path) if external else store
    try:
        store.enqueue([event(FIRST_ID), event(SECOND_ID)])
        store._max_payload_bytes = store.data_status().logical_payload_bytes
        store.acknowledge([FIRST_ID, SECOND_ID])
        # Warm usage after ACK mutation, then prune with either connection.
        store.enqueue([event(SECOND_ID)])
        other.prune(FIXED_TIME + timedelta(days=8))
        store.enqueue([event(THIRD_ID), event(FOURTH_ID)])
        assert {e.id for e in store.peek(10)} == {THIRD_ID, FOURTH_ID}
    finally:
        if external:
            other.close()
        store.close()


def test_rolled_back_partial_append_does_not_poison_usage(tmp_path: Path) -> None:
    store = make_store(tmp_path / "journal.sqlite3")
    try:
        store.enqueue([event(FIRST_ID)])
        size = store.data_status().logical_payload_bytes
        store._max_payload_bytes = size * 3
        with pytest.raises(LocalStoreIntegrityError):
            store.enqueue([event(SECOND_ID), event(FIRST_ID, value=2)])
        store.enqueue([event(SECOND_ID), event(THIRD_ID)])
        assert store.data_status().logical_payload_bytes == size * 3
        assert store.verify().valid
    finally:
        store.close()


def test_restart_recomputes_usage_before_enforcing_quota(tmp_path: Path) -> None:
    path = tmp_path / "journal.sqlite3"
    first = make_store(path)
    first.enqueue([event(FIRST_ID)])
    size = first.data_status().logical_payload_bytes
    first.close()
    second = make_store(path)
    try:
        second._max_payload_bytes = size
        with pytest.raises(LocalStoreCapacityError):
            second.enqueue([event(SECOND_ID)])
        assert second.data_status().event_count == 1
    finally:
        second.close()


def test_commit_failure_recomputes_usage_after_rollback(tmp_path: Path) -> None:
    store = make_store(tmp_path / "journal.sqlite3")
    try:
        store.enqueue([event(FIRST_ID)])
        size = store.data_status().logical_payload_bytes
        store._max_payload_bytes = size * 3
        # A real deferred FK violation fails COMMIT after Event insert, not before it.
        store._connection.executescript(
            "CREATE TABLE guard_parent(id INTEGER PRIMARY KEY);"
            "CREATE TABLE guard_child(parent_id INTEGER REFERENCES guard_parent(id) "
            "DEFERRABLE INITIALLY DEFERRED);"
            "CREATE TRIGGER fail_commit AFTER INSERT ON local_events BEGIN "
            "INSERT INTO guard_child VALUES (99); END;"
        )
        with pytest.raises(LocalStoreError):
            store.enqueue([event(SECOND_ID)])
        store._connection.execute("DROP TRIGGER fail_commit")
        store.enqueue([event(SECOND_ID), event(THIRD_ID)])
        assert store.data_status().logical_payload_bytes == size * 3
        assert store.verify().valid
        assert store._connection.execute("SELECT COUNT(*) FROM guard_child").fetchone() == (0,)
    finally:
        store.close()


def test_external_commit_after_our_commit_cannot_bless_stale_usage(tmp_path: Path) -> None:
    path = tmp_path / "journal.sqlite3"
    store = make_store(path)
    other = make_store(path)
    connection = store._connection

    class CommitInterleave:
        """Real connections; only schedule the other writer at the dangerous boundary."""

        armed = True

        def __getattr__(self, name):
            return getattr(connection, name)

        def commit(self):
            connection.commit()
            if self.armed:
                self.armed = False
                other.enqueue([event(SECOND_ID)])

    try:
        store._connection = CommitInterleave()
        store.enqueue([event(FIRST_ID)])
        size = store.data_status().logical_payload_bytes
        store._max_payload_bytes = size
        with pytest.raises(LocalStoreCapacityError):
            store.enqueue([event(THIRD_ID)])
        assert store.data_status().event_count == 2
    finally:
        store.close()
        other.close()


def test_gap_report_insert_invalidates_cached_quota(tmp_path: Path) -> None:
    store = make_store(tmp_path / "journal.sqlite3")
    try:
        store.enqueue([event(FIRST_ID)])
        size = store.data_status().logical_payload_bytes
        store._max_payload_bytes = size * 2
        gap_id = store.open_gap(CoverageGapCategory.HELPER_DISCONNECTED, None)
        store.close_gap(CoverageGapCategory.HELPER_DISCONNECTED, RecoveryMode.REALTIME)
        # Warm the cache after gap bookkeeping, then insert through report_gap.
        store.enqueue([event(FIRST_ID)])
        store.report_gap(gap_id, event(SECOND_ID))
        with pytest.raises(LocalStoreCapacityError):
            store.enqueue([event(THIRD_ID)])
        assert store.data_status().logical_payload_bytes == size * 2
    finally:
        store.close()


def test_automatic_prune_preserves_incoming_duplicate_and_exact_quota(tmp_path: Path) -> None:
    store = make_store(tmp_path / "journal.sqlite3")
    try:
        store.enqueue([event(FIRST_ID), event(SECOND_ID), event(FOURTH_ID)])
        size = store.data_status().logical_payload_bytes // 3
        store.acknowledge([FIRST_ID, FOURTH_ID])
        store._max_payload_bytes = size * 3
        store._clock = lambda: FIXED_TIME + timedelta(days=8)
        store.enqueue([event(FIRST_ID), event(THIRD_ID)])
        # Prune FOURTH, not the retried FIRST; SECOND is still pending/protected.
        assert store.delivery_state(FIRST_ID).value == "ACKED"
        assert store.delivery_state(FOURTH_ID) is None
        assert store.data_status().logical_payload_bytes == size * 3
        with pytest.raises(LocalStoreCapacityError):
            store.enqueue([event(FIRST_ID), event(FOURTH_ID)])
        assert store.data_status().logical_payload_bytes <= size * 3
    finally:
        store.close()
