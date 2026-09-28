import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from aegisx_agent.coverage import CoverageReporter
from aegisx_agent.local_store import (
    LocalStoreError,
    LocalStoreMigrationError,
    LocalTelemetryStore,
)
from aegisx_agent.local_types import CoverageGapCategory, DeliveryState, RecoveryMode

FIXED_TIME = datetime(2026, 9, 28, 12, tzinfo=UTC)


def store(path: Path) -> LocalTelemetryStore:
    return LocalTelemetryStore(
        path,
        max_events=100,
        max_payload_bytes=1024 * 1024,
        clock=lambda: FIXED_TIME,
    )


def test_gap_open_coalesces_unknown_loss_and_close_exposes_unreported_gap(tmp_path: Path) -> None:
    journal = store(tmp_path / "outbox.sqlite3")

    first_id = journal.open_gap(CoverageGapCategory.RING_BUFFER_LOSS, dropped_event_count=4)
    repeated_id = journal.open_gap(
        CoverageGapCategory.RING_BUFFER_LOSS,
        dropped_event_count=None,
        at=FIXED_TIME + timedelta(seconds=1),
    )
    closed = journal.close_gap(
        CoverageGapCategory.RING_BUFFER_LOSS,
        recovery_mode=RecoveryMode.REALTIME,
        at=FIXED_TIME + timedelta(seconds=2),
    )

    assert repeated_id == first_id
    assert closed is not None
    assert closed.dropped_event_count is None
    assert closed.started_at == FIXED_TIME
    assert closed.ended_at == FIXED_TIME + timedelta(seconds=2)
    assert journal.unreported_closed_gaps() == (closed,)
    journal.close()


def test_invalid_gap_close_time_rolls_back_and_gap_can_recover(tmp_path: Path) -> None:
    journal = store(tmp_path / "outbox.sqlite3")
    journal.open_gap(
        CoverageGapCategory.HELPER_DISCONNECTED,
        dropped_event_count=None,
        at=FIXED_TIME,
    )

    with pytest.raises(ValueError, match="must not precede"):
        journal.close_gap(
            CoverageGapCategory.HELPER_DISCONNECTED,
            recovery_mode=RecoveryMode.POLLING,
            at=FIXED_TIME - timedelta(seconds=1),
        )

    assert journal._connection.in_transaction is False
    recovered = journal.close_gap(
        CoverageGapCategory.HELPER_DISCONNECTED,
        recovery_mode=RecoveryMode.POLLING,
        at=FIXED_TIME + timedelta(seconds=1),
    )
    assert recovered is not None
    journal.close()


def test_reporter_enqueues_exactly_one_deterministic_gap_event(tmp_path: Path) -> None:
    journal = store(tmp_path / "outbox.sqlite3")
    journal.open_gap(CoverageGapCategory.HELPER_DISCONNECTED, dropped_event_count=None)
    gap = journal.close_gap(
        CoverageGapCategory.HELPER_DISCONNECTED,
        recovery_mode=RecoveryMode.POLLING,
        at=FIXED_TIME + timedelta(seconds=5),
    )
    assert gap is not None
    reporter = CoverageReporter("device-123")

    assert reporter.flush(journal) == 1
    assert reporter.flush(journal) == 0

    [event] = journal.peek(10)
    assert event.id == "7167c37e-2f69-5da2-aad8-b69cb3afed39"
    assert event.event_type == "telemetry.coverage_gap"
    assert event.source == "coverage_reporter"
    assert event.data == {
        "gap_id": "7167c37e-2f69-5da2-aad8-b69cb3afed39",
        "component": "realtime_process",
        "category": "HELPER_DISCONNECTED",
        "started_at": "2026-09-28T12:00:00+00:00",
        "ended_at": "2026-09-28T12:00:05+00:00",
        "dropped_event_count": None,
        "recovery_mode": "polling",
        "reason": "realtime process helper disconnected",
    }
    reported = journal.unreported_closed_gaps()
    assert reported == ()
    assert journal.delivery_state(event.id) is DeliveryState.PENDING
    journal.acknowledge([event.id])
    assert journal.delivery_state(event.id) is DeliveryState.ACKED
    journal.close()


def test_reporting_failure_leaves_gap_unreported_for_retry(tmp_path: Path) -> None:
    journal = store(tmp_path / "outbox.sqlite3")
    journal.open_gap(CoverageGapCategory.HELPER_PROTOCOL_ERROR, dropped_event_count=1)
    journal.close_gap(
        CoverageGapCategory.HELPER_PROTOCOL_ERROR,
        recovery_mode=RecoveryMode.POLLING,
    )
    journal._connection.execute(
        "CREATE TRIGGER reject_gap_event BEFORE INSERT ON local_events "
        "WHEN NEW.event_type = 'telemetry.coverage_gap' "
        "BEGIN SELECT RAISE(ABORT, 'test'); END"
    )

    with pytest.raises(LocalStoreError, match="coverage gap report"):
        CoverageReporter("device-123").flush(journal)

    assert len(journal.unreported_closed_gaps()) == 1
    journal._connection.execute("DROP TRIGGER reject_gap_event")
    assert CoverageReporter("device-123").flush(journal) == 1
    journal.close()


def test_v2_database_migrates_transactionally_and_preserves_rows(tmp_path: Path) -> None:
    path = tmp_path / "outbox.sqlite3"
    with sqlite3.connect(path) as connection:
        connection.executescript(
            """
            PRAGMA user_version = 2;
            CREATE TABLE local_events (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL UNIQUE,
                schema_version INTEGER NOT NULL,
                event_type TEXT NOT NULL,
                event_timestamp TEXT NOT NULL,
                recorded_at TEXT NOT NULL,
                priority TEXT NOT NULL,
                payload TEXT NOT NULL,
                payload_bytes INTEGER NOT NULL,
                payload_hash TEXT NOT NULL,
                delivery_state TEXT NOT NULL,
                acknowledged_at TEXT,
                quarantine_reason TEXT
            );
            CREATE TABLE coverage_gaps (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                started_at TEXT NOT NULL,
                ended_at TEXT,
                category TEXT NOT NULL,
                reason TEXT NOT NULL,
                dropped_event_count INTEGER NOT NULL CHECK (dropped_event_count >= 0)
            );
            CREATE TABLE local_store_metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            INSERT INTO local_store_metadata VALUES ('policy_version', '1');
            INSERT INTO local_events VALUES (
                7, '00000000-0000-0000-0000-000000000007', 1, 'test',
                '2026-09-28T12:00:00+00:00', '2026-09-28T12:00:00+00:00',
                'UNCLASSIFIED', '{}', 2,
                '44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a',
                'ACKED', '2026-09-28T12:00:01+00:00', NULL
            );
            INSERT INTO coverage_gaps VALUES (
                3, '2026-09-28T12:00:00+00:00', '2026-09-28T12:00:01+00:00',
                'CLOCK_REGRESSION', 'local clock moved backwards', 0
            );
            """
        )

    journal = store(path)
    journal.close()

    with sqlite3.connect(path) as connection:
        assert connection.execute("PRAGMA user_version").fetchone() == (3,)
        assert connection.execute(
            "SELECT sequence, event_id, delivery_state FROM local_events"
        ).fetchone() == (7, "00000000-0000-0000-0000-000000000007", "ACKED")
        columns = {row[1]: row for row in connection.execute("PRAGMA table_info(coverage_gaps)")}
        assert columns["dropped_event_count"][3] == 0
        assert {"recovery_mode", "reported_event_id", "reported_at"} <= columns.keys()


def test_failed_v2_migration_rolls_back_without_renaming_evidence_table(tmp_path: Path) -> None:
    path = tmp_path / "outbox.sqlite3"
    with sqlite3.connect(path) as connection:
        connection.executescript(
            """
            PRAGMA user_version = 2;
            CREATE TABLE coverage_gaps (
                id INTEGER PRIMARY KEY, started_at TEXT NOT NULL, ended_at TEXT,
                category TEXT NOT NULL, reason TEXT NOT NULL,
                dropped_event_count INTEGER NOT NULL
            );
            CREATE TABLE coverage_gaps_v2 (collision INTEGER);
            """
        )

    with pytest.raises(LocalStoreMigrationError, match="schema v2 migration failed"):
        store(path)

    with sqlite3.connect(path) as connection:
        assert connection.execute("PRAGMA user_version").fetchone() == (2,)
        assert connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='coverage_gaps'"
        ).fetchone() == ("coverage_gaps",)


def test_sidecar_preserves_unknown_loss_count_across_recovery(tmp_path: Path) -> None:
    path = tmp_path / "outbox.sqlite3"
    journal = store(path)
    journal._write_gap_sidecar(
        CoverageGapCategory.HELPER_DISCONNECTED,
        FIXED_TIME,
        None,
    )
    journal.close()

    recovered = store(path)
    row = recovered._connection.execute(
        "SELECT category, dropped_event_count FROM coverage_gaps"
    ).fetchone()
    assert row == ("HELPER_DISCONNECTED", None)
    recovered.close()


def test_gap_bound_deletes_only_reported_closed_rows(tmp_path: Path) -> None:
    journal = store(tmp_path / "outbox.sqlite3")
    rows = [
        (
            f"2026-09-27T00:00:{index % 60:02d}+00:00",
            f"2026-09-27T00:01:{index % 60:02d}+00:00",
            "CLOCK_REGRESSION",
            "old",
            0,
            "unavailable",
            f"00000000-0000-0000-0000-{index:012d}",
            "2026-09-27T00:02:00+00:00",
        )
        for index in range(999)
    ]
    journal._connection.executemany(
        "INSERT INTO coverage_gaps "
        "(started_at, ended_at, category, reason, dropped_event_count, recovery_mode, "
        "reported_event_id, reported_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        rows,
    )
    journal._connection.execute(
        "INSERT INTO coverage_gaps "
        "(started_at, ended_at, category, reason, dropped_event_count, recovery_mode) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (
            "2026-09-28T10:00:00+00:00",
            "2026-09-28T10:01:00+00:00",
            "HELPER_PROTOCOL_ERROR",
            "unreported",
            1,
            "polling",
        ),
    )
    journal._connection.commit()

    open_id = journal.open_gap(CoverageGapCategory.RING_BUFFER_LOSS, 1)

    assert journal._connection.execute("SELECT COUNT(*) FROM coverage_gaps").fetchone() == (1000,)
    assert journal._connection.execute(
        "SELECT 1 FROM coverage_gaps WHERE id = ? AND ended_at IS NULL", (open_id,)
    ).fetchone() == (1,)
    assert journal._connection.execute(
        "SELECT COUNT(*) FROM coverage_gaps WHERE ended_at IS NOT NULL "
        "AND reported_event_id IS NULL"
    ).fetchone() == (1,)
    journal.close()
