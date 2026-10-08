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
