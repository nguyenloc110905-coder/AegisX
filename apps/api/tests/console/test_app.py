from dataclasses import replace
from datetime import UTC, datetime
from uuid import UUID

import pytest
from textual.widgets import DataTable, Static, TabbedContent

from aegisx_api.console.app import AegisXConsole
from aegisx_api.console.types import (
    AttentionIncidentRow,
    CandidateRow,
    DashboardCounts,
    DashboardSnapshot,
    DetectionGroupRow,
    DetectionRow,
    DeviceRow,
    EventRow,
    IncidentEvidenceSnapshot,
    IncidentRow,
    OverviewCounts,
    OverviewSnapshot,
)

GENERATED_AT = datetime(2026, 9, 13, 12, 0, tzinfo=UTC)
DEVICE_ID = UUID("00000000-0000-0000-0000-000000000001")
OTHER_DEVICE_ID = UUID("00000000-0000-0000-0000-000000000002")
INCIDENT_ID = UUID("00000000-0000-0000-0000-000000000101")


def snapshot(*, attention: bool = True) -> DashboardSnapshot:
    attention_rows = (
        (
            AttentionIncidentRow(
                id=INCIDENT_ID,
                device_id=DEVICE_ID,
                device_name="workstation",
                title="Investigate listener activity",
                severity="medium",
                risk_score=40,
                status="OPEN",
                confidence="medium",
                disposition="UNDETERMINED",
                last_evidence_at=GENERATED_AT,
            ),
        )
        if attention
        else ()
    )
    return DashboardSnapshot(
        counts=DashboardCounts(1, 1, 1, 1, 1),
        overview=OverviewSnapshot(
            counts=OverviewCounts(
                active_devices=1,
                recent_devices=1,
                active_incidents=len(attention_rows),
                detection_groups_24h=2,
                detection_matches_24h=3,
            ),
            attention=attention_rows,
            detection_groups=(
                DetectionGroupRow(
                    device_id=DEVICE_ID,
                    device_name="workstation",
                    rule_id="LISTENER_OPENED",
                    severity="low",
                    score=5,
                    match_count=2,
                    first_match_at=GENERATED_AT,
                    last_match_at=GENERATED_AT,
                ),
                DetectionGroupRow(
                    device_id=OTHER_DEVICE_ID,
                    device_name="server",
                    rule_id="PROCESS_STARTED",
                    severity="informational",
                    score=0,
                    match_count=1,
                    first_match_at=GENERATED_AT,
                    last_match_at=GENERATED_AT,
                ),
            ),
            generated_at=GENERATED_AT,
        ),
        devices=(
            DeviceRow(
                id=DEVICE_ID,
                name="workstation",
                os="Linux",
                os_version="Fedora",
                kernel="6.12",
                architecture="x86_64",
                enrollment="enabled",
                telemetry_status="recent",
                last_seen_at=GENERATED_AT,
            ),
        ),
        events=(
            EventRow(
                id=UUID("00000000-0000-0000-0000-000000000201"),
                timestamp=GENERATED_AT,
                event_type="process.started",
                process_id=42,
                executable="/usr/bin/python",
                local_ip=None,
                local_port=None,
                remote_ip=None,
                remote_port=None,
                severity="normal",
            ),
        ),
        detections=(
            DetectionRow(
                id=UUID("00000000-0000-0000-0000-000000000301"),
                timestamp=GENERATED_AT,
                rule_id="PROCESS_STARTED",
                severity="informational",
                score=0,
                reason="Verified process start.",
            ),
        ),
        candidates=(
            CandidateRow(
                id=UUID("00000000-0000-0000-0000-000000000401"),
                timestamp=GENERATED_AT,
                strategy_id="PROCESS_LISTENER_ACTIVITY",
                confidence="low",
                score=5,
                reason="Observed activity.",
            ),
        ),
        incidents=(
            IncidentRow(
                id=INCIDENT_ID,
                timestamp=GENERATED_AT,
                title="Investigate listener activity",
                severity="medium",
                risk_score=40,
                status="OPEN",
                confidence="medium",
                disposition="UNDETERMINED",
            ),
        ),
    )


def group_detections() -> tuple[DetectionRow, ...]:
    return (
        DetectionRow(
            id=UUID("00000000-0000-0000-0000-000000000302"),
            timestamp=GENERATED_AT,
            rule_id="LISTENER_OPENED",
            severity="low",
            score=5,
            reason="Bounded group detail.",
        ),
    )


def incident_evidence() -> IncidentEvidenceSnapshot:
    return IncidentEvidenceSnapshot(
        incident_id=INCIDENT_ID,
        candidates=(
            CandidateRow(
                id=UUID("00000000-0000-0000-0000-000000000402"),
                timestamp=GENERATED_AT,
                strategy_id="INCIDENT_CANDIDATE",
                confidence="medium",
                score=40,
                reason="Incident-only candidate.",
            ),
        ),
        detections=(
            DetectionRow(
                id=UUID("00000000-0000-0000-0000-000000000303"),
                timestamp=GENERATED_AT,
                rule_id="INCIDENT_DETECTION",
                severity="medium",
                score=40,
                reason="Incident-only detection.",
            ),
        ),
        events=(
            EventRow(
                id=UUID("00000000-0000-0000-0000-000000000202"),
                timestamp=GENERATED_AT,
                event_type="incident.evidence",
                process_id=None,
                executable=None,
                local_ip=None,
                local_port=None,
                remote_ip=None,
                remote_port=None,
                severity="medium",
            ),
        ),
    )


class FakeConsoleDataSource:
    def __init__(self, main_snapshot: DashboardSnapshot) -> None:
        self.main_snapshot = main_snapshot
        self.failure: Exception | None = None
        self.load_calls: list[int] = []
        self.detection_group_calls: list[tuple[UUID, str, int]] = []
        self.incident_evidence_calls: list[tuple[UUID, int]] = []
        self.detection_group_result = group_detections()
        self.incident_evidence_result: IncidentEvidenceSnapshot | None = incident_evidence()

    async def load(self, limit: int = 200) -> DashboardSnapshot:
        self.load_calls.append(limit)
        if self.failure is not None:
            raise self.failure
        return self.main_snapshot

    async def load_detection_group(
        self, device_id: UUID, rule_id: str, limit: int = 200
    ) -> tuple[DetectionRow, ...]:
        self.detection_group_calls.append((device_id, rule_id, limit))
        return self.detection_group_result

    async def load_incident_evidence(
        self, incident_id: UUID, limit: int = 200
    ) -> IncidentEvidenceSnapshot | None:
        self.incident_evidence_calls.append((incident_id, limit))
        return self.incident_evidence_result


@pytest.mark.asyncio
async def test_console_opens_on_overview_and_populates_attention_tables() -> None:
    source = FakeConsoleDataSource(snapshot())
    app = AegisXConsole(source)

    async with app.run_test() as pilot:
        await pilot.pause()

        assert app.query_one("#tabs", TabbedContent).active == "overview"
        attention = app.query_one("#tbl-attention", DataTable)
        assert attention.row_count == 1
        assert attention.coordinate_to_cell_key(attention.cursor_coordinate).row_key.value == str(
            INCIDENT_ID
        )
        assert app.query_one("#tbl-signal-groups", DataTable).row_count == 2
        assert app.query_one("#tbl-devices", DataTable).row_count == 1
        assert str(app.query_one("#coverage-panel", Static).render()) == (
            "Polling telemetry only; AegisX does not prevent attacks and may miss activity "
            "between snapshots."
        )
        assert "rule matches are not automatic alerts" in str(
            app.query_one("#log-panel", Static).render()
        )
        await pilot.press("6")
        assert app.query_one("#tabs", TabbedContent).active == "incidents"
        await pilot.press("1")
        assert app.query_one("#tabs", TabbedContent).active == "overview"

    assert source.load_calls == [200]


@pytest.mark.asyncio
async def test_empty_attention_uses_non_verdict_copy() -> None:
    app = AegisXConsole(FakeConsoleDataSource(snapshot(attention=False)))

    async with app.run_test() as pilot:
        await pilot.pause()
        empty_state = app.query_one("#attention-empty", Static)
        empty_copy = str(empty_state.render())
        empty_display = empty_state.display

    assert empty_display is True
    assert "No active incidents detected" in empty_copy
    assert all(word not in empty_copy.lower() for word in ("safe", "clean", "attack-free"))


@pytest.mark.asyncio
async def test_enter_on_signal_group_filters_detections_by_immutable_keys() -> None:
    source = FakeConsoleDataSource(snapshot())
    app = AegisXConsole(source)

    async with app.run_test() as pilot:
        await pilot.pause()
        groups = app.query_one("#tbl-signal-groups", DataTable)
        groups.focus()
        groups.move_cursor(row=0)
        await pilot.press("enter")
        await pilot.pause()

        assert source.detection_group_calls == [(DEVICE_ID, "LISTENER_OPENED", 200)]
        assert app.query_one("#tbl-detections", DataTable).row_count == 1
        assert "LISTENER_OPENED" in str(app.query_one("#tbl-detections", DataTable).get_row_at(0))
        assert app.query_one("#tabs", TabbedContent).active == "detections"


@pytest.mark.asyncio
async def test_queued_group_selection_cannot_retarget_after_reordered_refresh() -> None:
    initial_snapshot = snapshot()
    source = FakeConsoleDataSource(initial_snapshot)
    app = AegisXConsole(source)

    async with app.run_test() as pilot:
        await pilot.pause()
        groups = app.query_one("#tbl-signal-groups", DataTable)
        old_row_key = groups.coordinate_to_cell_key(groups.cursor_coordinate).row_key
        queued_selection = DataTable.RowSelected(groups, 0, old_row_key)
        source.main_snapshot = replace(
            initial_snapshot,
            overview=replace(
                initial_snapshot.overview,
                detection_groups=tuple(reversed(initial_snapshot.overview.detection_groups)),
            ),
        )

        await pilot.press("r")
        await pilot.pause()
        groups.post_message(queued_selection)
        await pilot.pause()

        assert source.detection_group_calls == []
        assert "Evidence no longer available" in str(app.query_one("#log-panel", Static).render())
        assert app.query_one("#tabs", TabbedContent).active == "overview"


@pytest.mark.asyncio
async def test_enter_on_incident_replaces_all_evidence_tables_by_incident_id() -> None:
    source = FakeConsoleDataSource(snapshot())
    app = AegisXConsole(source)

    async with app.run_test() as pilot:
        await pilot.pause()
        attention = app.query_one("#tbl-attention", DataTable)
        attention.focus()
        attention.move_cursor(row=0)
        await pilot.press("enter")
        await pilot.pause()

        assert source.incident_evidence_calls == [(INCIDENT_ID, 200)]
        assert app.query_one("#tbl-candidates", DataTable).row_count == 1
        assert "INCIDENT_CANDIDATE" in str(
            app.query_one("#tbl-candidates", DataTable).get_row_at(0)
        )
        assert app.query_one("#tbl-detections", DataTable).row_count == 1
        assert "INCIDENT_DETECTION" in str(
            app.query_one("#tbl-detections", DataTable).get_row_at(0)
        )
        assert app.query_one("#tbl-events", DataTable).row_count == 1
        assert "incident.evidence" in str(app.query_one("#tbl-events", DataTable).get_row_at(0))
        assert app.query_one("#tabs", TabbedContent).active == "candidates"


@pytest.mark.asyncio
async def test_disappeared_signal_group_retains_current_snapshot() -> None:
    source = FakeConsoleDataSource(snapshot())
    source.detection_group_result = ()
    app = AegisXConsole(source)

    async with app.run_test() as pilot:
        await pilot.pause()
        groups = app.query_one("#tbl-signal-groups", DataTable)
        groups.focus()
        groups.move_cursor(row=0)
        await pilot.press("enter")
        await pilot.pause()

        detections = app.query_one("#tbl-detections", DataTable)
        assert detections.row_count == 1
        assert "PROCESS_STARTED" in str(detections.get_row_at(0))
        assert "Evidence no longer available" in str(app.query_one("#log-panel", Static).render())
        assert app.query_one("#tabs", TabbedContent).active == "overview"


@pytest.mark.asyncio
async def test_disappeared_incident_retains_current_snapshot() -> None:
    source = FakeConsoleDataSource(snapshot())
    source.incident_evidence_result = None
    app = AegisXConsole(source)

    async with app.run_test() as pilot:
        await pilot.pause()
        attention = app.query_one("#tbl-attention", DataTable)
        attention.focus()
        attention.move_cursor(row=0)
        await pilot.press("enter")
        await pilot.pause()

        assert app.query_one("#tbl-candidates", DataTable).row_count == 1
        assert "PROCESS_LISTENER_ACTIVITY" in str(
            app.query_one("#tbl-candidates", DataTable).get_row_at(0)
        )
        assert "Evidence no longer available" in str(app.query_one("#log-panel", Static).render())
        assert app.query_one("#tabs", TabbedContent).active == "overview"


@pytest.mark.asyncio
async def test_clear_filter_reloads_main_snapshot() -> None:
    source = FakeConsoleDataSource(snapshot())
    app = AegisXConsole(source)

    async with app.run_test() as pilot:
        await pilot.pause()
        groups = app.query_one("#tbl-signal-groups", DataTable)
        groups.focus()
        groups.move_cursor(row=0)
        await pilot.press("enter")
        await pilot.pause()
        await pilot.press("c")
        await pilot.pause()

        detections = app.query_one("#tbl-detections", DataTable)
        assert source.load_calls == [200, 200]
        assert detections.row_count == 1
        assert "PROCESS_STARTED" in str(detections.get_row_at(0))


@pytest.mark.asyncio
async def test_failed_refresh_retains_last_snapshot_and_marks_data_stale() -> None:
    source = FakeConsoleDataSource(snapshot())
    app = AegisXConsole(source)

    async with app.run_test() as pilot:
        await pilot.pause()
        source.failure = RuntimeError("password=must-not-leak")
        await pilot.press("r")
        await pilot.pause()

        log_text = str(app.query_one("#log-panel", Static).render())
        assert app.query_one("#tbl-attention", DataTable).row_count == 1
        assert app.query_one("#tbl-signal-groups", DataTable).row_count == 2
        source.failure = None
        await pilot.press("r")
        await pilot.pause()
        refreshed_log_text = str(app.query_one("#log-panel", Static).render())

    assert "Data stale" in log_text
    assert GENERATED_AT.astimezone().strftime("%Y-%m-%d %H:%M:%S") in log_text
    assert "must-not-leak" not in log_text
    assert "Connected" in refreshed_log_text
    assert "Data stale" not in refreshed_log_text


@pytest.mark.asyncio
async def test_successful_drilldown_preserves_stale_warning() -> None:
    source = FakeConsoleDataSource(snapshot())
    app = AegisXConsole(source)

    async with app.run_test() as pilot:
        await pilot.pause()
        source.failure = RuntimeError("password=must-not-leak")
        await pilot.press("r")
        await pilot.pause()
        groups = app.query_one("#tbl-signal-groups", DataTable)
        groups.focus()
        groups.move_cursor(row=0)
        await pilot.press("enter")
        await pilot.pause()
        log_text = str(app.query_one("#log-panel", Static).render())

    assert "Data stale" in log_text
    assert "Detection filter" in log_text
    assert GENERATED_AT.astimezone().strftime("%Y-%m-%d %H:%M:%S") in log_text
    assert "must-not-leak" not in log_text


@pytest.mark.asyncio
async def test_failed_drilldown_preserves_stale_warning() -> None:
    source = FakeConsoleDataSource(snapshot())
    source.detection_group_result = ()
    app = AegisXConsole(source)

    async with app.run_test() as pilot:
        await pilot.pause()
        source.failure = RuntimeError("password=must-not-leak")
        await pilot.press("r")
        await pilot.pause()
        groups = app.query_one("#tbl-signal-groups", DataTable)
        groups.focus()
        groups.move_cursor(row=0)
        await pilot.press("enter")
        await pilot.pause()
        log_text = str(app.query_one("#log-panel", Static).render())

    assert "Data stale" in log_text
    assert "Evidence no longer available" in log_text
    assert GENERATED_AT.astimezone().strftime("%Y-%m-%d %H:%M:%S") in log_text
    assert "must-not-leak" not in log_text


@pytest.mark.asyncio
async def test_initial_failure_shows_unavailable_without_zero_counts() -> None:
    source = FakeConsoleDataSource(snapshot())
    source.failure = RuntimeError("password=must-not-leak")
    app = AegisXConsole(source)

    async with app.run_test() as pilot:
        await pilot.pause()
        log_text = str(app.query_one("#log-panel", Static).render())
        empty_state = app.query_one("#attention-empty", Static)
        empty_display = empty_state.display
        stats_text = " ".join(
            str(app.query_one(f"#{widget_id}", Static).render())
            for widget_id in (
                "stat-devices",
                "stat-incidents",
                "stat-matches",
                "stat-generated",
            )
        )

    assert "Data unavailable" in log_text
    assert empty_display is False
    assert "must-not-leak" not in log_text
    assert "0" not in stats_text
