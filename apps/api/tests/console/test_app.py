import asyncio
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


@pytest.mark.asyncio
async def test_auto_refresh_updates_counts_but_keeps_evidence_reading_stable() -> None:
    source = FakeConsoleDataSource(snapshot())
    app = AegisXConsole(source)
    async with app.run_test() as pilot:
        await pilot.pause()
        await pilot.press("3")
        table = app.query_one("#tbl-events", DataTable)
        old_row = table.get_row_at(0)
        source.main_snapshot = replace(
            snapshot(), counts=DashboardCounts(1, 999, 1, 1, 1), events=()
        )
        app._auto_tick()
        await pilot.pause()
        assert app._last_snapshot.counts.events == 999
        assert table.get_row_at(0) == old_row
        await pilot.press("r")
        await pilot.pause()
        assert table.row_count == 0


@pytest.mark.asyncio
async def test_pause_prevents_automatic_reads_and_resume_refreshes() -> None:
    source = FakeConsoleDataSource(snapshot())
    app = AegisXConsole(source)
    async with app.run_test() as pilot:
        await pilot.pause()
        await pilot.press("p")
        app._auto_tick()
        await pilot.pause()
        assert len(source.load_calls) == 1
        await pilot.press("p")
        app._auto_tick()
        await pilot.pause()
        assert len(source.load_calls) == 2


@pytest.mark.asyncio
async def test_auto_refresh_preserves_filtered_evidence_and_skips_inflight_read() -> None:
    source = FakeConsoleDataSource(snapshot())
    app = AegisXConsole(source)
    async with app.run_test() as pilot:
        await pilot.pause()
        app.query_one("#tbl-signal-groups", DataTable).focus()
        await pilot.press("enter")
        await pilot.pause()
        detail = app.query_one("#tbl-detections", DataTable).get_row_at(0)
        app._auto_tick()
        await pilot.pause()
        assert app.query_one("#tbl-detections", DataTable).get_row_at(0) == detail
        assert app.query_one("#tabs", TabbedContent).active == "detections"
        assert "Detection filter" in str(app.query_one("#log-panel", Static).render())
        count = len(source.load_calls)
        app._read_in_progress = True
        app._auto_tick()
        await pilot.pause()
        assert len(source.load_calls) == count
        app._read_in_progress = False


@pytest.mark.asyncio
async def test_timer_updates_overview_without_a_refresh_key() -> None:
    source = FakeConsoleDataSource(snapshot())
    app = AegisXConsole(source)
    async with app.run_test() as pilot:
        await pilot.pause()
        source.main_snapshot = replace(
            snapshot(),
            overview=replace(
                snapshot().overview,
                counts=replace(snapshot().overview.counts, recent_devices=2, stale_devices=1),
            ),
        )
        await asyncio.sleep(5.2)
        await pilot.pause()
        assert "3 / 2 / 1" in str(app.query_one("#stat-devices", Static).render())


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
                enrolled_devices=3,
                recent_devices=1,
                stale_devices=2,
                evidence_backed_incidents=len(attention_rows),
                invalid_active_incidents=2,
                security_signal_groups_24h=1,
                security_signal_matches_24h=2,
                informational_matches_24h=1,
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
                source_event_id=UUID("00000000-0000-0000-0000-000000000201"),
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
            source_event_id=UUID("00000000-0000-0000-0000-000000000203"),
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
                source_event_id=UUID("00000000-0000-0000-0000-000000000202"),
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
        self.group_filters: list[tuple[str | None, int | None]] = []
        self.event_result: EventRow | None = replace(
            main_snapshot.events[0],
            id=group_detections()[0].source_event_id,
            event_type="outside.snapshot",
        )
        self.incident_evidence_result: IncidentEvidenceSnapshot | None = incident_evidence()

    async def load(self, limit: int = 200) -> DashboardSnapshot:
        self.load_calls.append(limit)
        if self.failure is not None:
            raise self.failure
        return self.main_snapshot

    async def load_detection_group(
        self,
        device_id: UUID,
        rule_id: str,
        limit: int = 200,
        *,
        severity: str | None = None,
        score: int | None = None,
    ) -> tuple[DetectionRow, ...]:
        self.detection_group_calls.append((device_id, rule_id, limit))
        self.group_filters.append((severity, score))
        return self.detection_group_result

    async def load_event(self, event_id: UUID) -> EventRow | None:
        assert event_id == group_detections()[0].source_event_id
        return self.event_result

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
        assert app.query_one("#tbl-signal-groups", DataTable).row_count == 1
        assert app.query_one("#tbl-devices", DataTable).row_count == 1
        coverage = str(app.query_one("#coverage-panel", Static).render())
        assert "status unavailable or stale" in coverage
        assert "does not prevent attacks" in coverage
        assert "rule matches are not automatic alerts" in str(
            app.query_one("#log-panel", Static).render()
        )
        assert "3 / 1 / 2" in str(app.query_one("#stat-devices", Static).render())
        assert "ENROLLED / RECENT / STALE" in str(app.query_one("#stat-devices", Static).render())
        assert "SECURITY SIGNALS" in str(app.query_one("#stat-matches", Static).render())
        assert "1 informational matches" in str(
            app.query_one("#informational-summary", Static).render()
        )
        assert "2 active incident records missing complete evidence" in str(
            app.query_one("#incident-quality-warning", Static).render()
        )
        await pilot.press("6")
        assert app.query_one("#tabs", TabbedContent).active == "incidents"
        await pilot.press("1")
        assert app.query_one("#tabs", TabbedContent).active == "overview"

    assert source.load_calls == [200]


@pytest.mark.asyncio
async def test_empty_attention_uses_non_verdict_copy() -> None:
    empty_snapshot = snapshot(attention=False)
    empty_snapshot = replace(
        empty_snapshot,
        overview=replace(
            empty_snapshot.overview,
            counts=replace(
                empty_snapshot.overview.counts,
                invalid_active_incidents=0,
                informational_matches_24h=0,
            ),
        ),
    )
    app = AegisXConsole(FakeConsoleDataSource(empty_snapshot))

    async with app.run_test() as pilot:
        await pilot.pause()
        empty_state = app.query_one("#attention-empty", Static)
        empty_copy = str(empty_state.render())
        empty_display = empty_state.display
        warning_display = app.query_one("#incident-quality-warning", Static).display
        informational_display = app.query_one("#informational-summary", Static).display

    assert empty_display is True
    assert warning_display is False
    assert informational_display is False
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
        assert app.query_one("#tbl-signal-groups", DataTable).row_count == 1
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


@pytest.mark.asyncio
async def test_detection_enter_loads_exact_source_event_outside_default_list() -> None:
    source = FakeConsoleDataSource(snapshot())
    app = AegisXConsole(source)
    async with app.run_test() as pilot:
        await pilot.pause()
        app.query_one("#tbl-signal-groups", DataTable).focus()
        await pilot.press("enter")
        await pilot.pause()
        await pilot.press("enter")
        await pilot.pause()
        assert app.query_one("#tabs", TabbedContent).active == "events"
        events = app.query_one("#tbl-events", DataTable)
        assert events.row_count == 1
        assert events.coordinate_to_cell_key(events.cursor_coordinate).row_key.value == str(
            group_detections()[0].source_event_id
        )
        text = str(app.query_one("#log-panel", Static).render())
        assert str(group_detections()[0].id) in text
        assert str(group_detections()[0].source_event_id) in text


@pytest.mark.asyncio
async def test_mixed_detail_navigation_reports_retained_scope_and_staleness() -> None:
    source = FakeConsoleDataSource(snapshot())
    app = AegisXConsole(source)
    async with app.run_test() as pilot:
        await pilot.pause()
        app.query_one("#tbl-attention", DataTable).focus()
        await pilot.press("enter")
        await pilot.pause()
        source.failure = RuntimeError("password=must-not-leak")
        await pilot.press("r")
        await pilot.pause()
        await pilot.press("1")
        app.query_one("#tbl-signal-groups", DataTable).focus()
        await pilot.press("enter")
        await pilot.pause()
        assert "Detection filter" in str(app.query_one("#log-panel", Static).render())
        for key in ("3", "5"):
            await pilot.press(key)
            text = str(app.query_one("#log-panel", Static).render())
            assert "Incident evidence" in text
            assert str(INCIDENT_ID) in text
            assert "Data stale" in text
            assert "Detection filter" not in text
            assert "must-not-leak" not in text


class DelayedConsoleDataSource(FakeConsoleDataSource):
    def __init__(self) -> None:
        super().__init__(snapshot())
        self.started = asyncio.Event()
        self.release = asyncio.Event()
        self.finished = asyncio.Event()
        self.cancelled = False

    async def load_incident_evidence(
        self,
        incident_id: UUID,
        limit: int = 200,
    ) -> IncidentEvidenceSnapshot | None:
        self.started.set()
        try:
            await self.release.wait()
        except asyncio.CancelledError:
            # A slow dependency may finish despite cancellation: results still must be ignored.
            self.cancelled = True
            await self.release.wait()
        self.finished.set()
        return self.incident_evidence_result


@pytest.mark.asyncio
@pytest.mark.parametrize("action", ["tab", "quit", "selection", "refresh"])
async def test_slow_detail_keeps_navigation_responsive_and_discards_superseded_results(
    action,
) -> None:
    source = DelayedConsoleDataSource()
    app = AegisXConsole(source)
    async with app.run_test() as pilot:
        await pilot.pause()
        attention = app.query_one("#tbl-attention", DataTable)
        attention.focus()
        row_key = attention.coordinate_to_cell_key(attention.cursor_coordinate).row_key
        attention.post_message(DataTable.RowSelected(attention, 0, row_key))
        await asyncio.wait_for(source.started.wait(), timeout=2)
        try:
            async with asyncio.timeout(2):
                if action == "tab":
                    await pilot.press("3")
                    await pilot.pause()
                    assert app.query_one("#tabs", TabbedContent).active == "events"
                elif action == "quit":
                    await pilot.press("q")
                    assert app._exit is True
                elif action == "selection":
                    app.query_one("#tbl-signal-groups", DataTable).focus()
                    await pilot.press("enter")
                    await pilot.pause()
                    assert "LISTENER_OPENED" in str(
                        app.query_one("#tbl-detections", DataTable).get_row_at(0)
                    )
                else:
                    await pilot.press("r")
                    await pilot.pause()
                    assert len(source.load_calls) == 2
        finally:
            source.release.set()
        await asyncio.wait_for(source.finished.wait(), timeout=2)
        if action in {"selection", "refresh"}:
            await pilot.pause()
            assert source.cancelled is True
            expected_rule = "LISTENER_OPENED" if action == "selection" else "PROCESS_STARTED"
            assert expected_rule in str(app.query_one("#tbl-detections", DataTable).get_row_at(0))
            assert "INCIDENT_CANDIDATE" not in str(
                app.query_one("#tbl-candidates", DataTable).get_row_at(0)
            )


@pytest.mark.asyncio
async def test_group_enter_uses_severity_score_and_overview_shows_truncation() -> None:
    initial = snapshot()
    groups = tuple(
        replace(initial.overview.detection_groups[0], severity=severity, score=score)
        for severity, score in (("low", 5), ("low", 8), ("medium", 8))
    )
    initial = replace(
        initial,
        overview=replace(
            initial.overview,
            detection_groups=groups,
            counts=replace(
                initial.overview.counts,
                security_signal_groups_24h=10,
                evidence_backed_incidents=12,
            ),
        ),
    )
    source = FakeConsoleDataSource(initial)
    app = AegisXConsole(source)
    async with app.run_test() as pilot:
        await pilot.pause()
        assert "3 of 10" in str(app.query_one("#groups-title", Static).render())
        assert "1 of 12" in str(app.query_one("#attention-title", Static).render())
        for index in range(3):
            await pilot.press("1")
            table = app.query_one("#tbl-signal-groups", DataTable)
            table.focus()
            table.move_cursor(row=index)
            await pilot.press("enter")
            await pilot.pause()
        assert source.group_filters == [("low", 5), ("low", 8), ("medium", 8)]
