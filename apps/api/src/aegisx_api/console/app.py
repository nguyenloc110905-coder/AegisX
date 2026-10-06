import asyncio
from collections.abc import Callable, Coroutine
from datetime import datetime
from pathlib import Path
from typing import ClassVar
from uuid import UUID

from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.widgets import DataTable, Footer, Header, Static, TabbedContent, TabPane

from aegisx_api.console.runtime import runtime_summary
from aegisx_api.console.types import (
    CandidateRow,
    ConsoleDataSource,
    DashboardSnapshot,
    DetectionRow,
    EventRow,
)


def _timestamp(value: datetime | None) -> str:
    return value.astimezone().strftime("%Y-%m-%d %H:%M:%S") if value else "—"


def _endpoint(address: str | None, port: int | None) -> str:
    return f"{address}:{port}" if address is not None and port is not None else "—"


def _severity(value: str) -> Text:
    colors = {
        "informational": "dim",
        "normal": "dim",
        "low": "green",
        "medium": "yellow",
        "high": "bold orange1",
        "critical": "bold red",
    }
    return Text(value, style=colors.get(value.lower(), "white"))


class AegisXConsole(App[None]):
    TITLE = "AegisX — Operator Console"
    CSS = """
    Screen { background: #060d14; }
    Header, Footer { background: #0a1628; color: #4fc3f7; }
    #stats { height: 5; padding: 0 1; }
    .stat { width: 1fr; height: 100%; border: round #1e3a5f;
            background: #0d1b2a; content-align: center middle; }
    TabbedContent { height: 1fr; }
    TabPane { padding: 0; }
    .section-title { height: 1; padding: 0 1; color: #8fb8d8; }
    .quality-note { display: none; height: 1; padding: 0 1; color: #e0a84f; }
    #informational-summary { color: #8fb8d8; }
    #attention-empty { display: none; height: 1; padding: 0 1; color: #8fb8d8; }
    #tbl-attention, #tbl-signal-groups { height: 1fr; }
    DataTable { height: 1fr; border: round #1e3a5f; background: #060d14; }
    #coverage-panel { height: 3; padding: 0 1; color: #e0a84f; }
    #log-panel { height: 3; padding: 0 1; color: #8fb8d8; }
    """
    BINDINGS: ClassVar[list[Binding | tuple[str, str] | tuple[str, str, str]]] = [
        Binding("q", "quit", "Quit"),
        Binding("r", "refresh_data", "Refresh"),
        Binding("p", "toggle_auto_refresh", "Pause/resume"),
        Binding("c", "clear_filter", "Clear filter"),
        Binding("enter", "drill_down", "Drill down"),
        Binding("1", "switch_tab('overview')", "Overview"),
        Binding("2", "switch_tab('devices')", "Devices"),
        Binding("3", "switch_tab('events')", "Events"),
        Binding("4", "switch_tab('detections')", "Detections"),
        Binding("5", "switch_tab('candidates')", "Candidates"),
        Binding("6", "switch_tab('incidents')", "Incidents"),
    ]

    def __init__(self, data_source: ConsoleDataSource, *, runtime_path: Path | None = None) -> None:
        super().__init__()
        self._data_source = data_source
        self._runtime_path = runtime_path
        self._auto_refresh = True
        self._read_in_progress = False
        self._last_snapshot: DashboardSnapshot | None = None
        self._data_stale = False
        self._snapshot_generation = 0
        self._request_generation = 0
        self._table_scopes: dict[str, str] = {}
        self._snapshot_status = "Starting…"
        self._incident_row_ids: dict[str, UUID] = {}
        self._detection_group_keys: dict[str, tuple[UUID, str, str, int]] = {}
        self._detection_sources: dict[str, UUID] = {}

    def compose(self) -> ComposeResult:
        yield Header()
        with Vertical():
            with Horizontal(id="stats"):
                yield Static("…", id="stat-devices", classes="stat")
                yield Static("…", id="stat-incidents", classes="stat")
                yield Static("…", id="stat-matches", classes="stat")
                yield Static("…", id="stat-generated", classes="stat")
            with TabbedContent(id="tabs"):
                with TabPane("Overview [1]", id="overview"):
                    yield Static("Needs attention", id="attention-title", classes="section-title")
                    yield Static(
                        "No active incidents detected; monitoring remains active.",
                        id="attention-empty",
                    )
                    yield Static("", id="incident-quality-warning", classes="quality-note")
                    yield DataTable(id="tbl-attention", cursor_type="row", zebra_stripes=True)
                    yield Static(
                        "Detection activity · trailing 24 hours",
                        id="groups-title",
                        classes="section-title",
                    )
                    yield Static("", id="informational-summary", classes="quality-note")
                    yield DataTable(id="tbl-signal-groups", cursor_type="row", zebra_stripes=True)
                with TabPane("Devices [2]", id="devices"):
                    yield DataTable(id="tbl-devices", cursor_type="row", zebra_stripes=True)
                with TabPane("Events [3]", id="events"):
                    yield DataTable(id="tbl-events", cursor_type="row", zebra_stripes=True)
                with TabPane("Detections [4]", id="detections"):
                    yield DataTable(id="tbl-detections", cursor_type="row", zebra_stripes=True)
                with TabPane("Candidates [5]", id="candidates"):
                    yield DataTable(id="tbl-candidates", cursor_type="row", zebra_stripes=True)
                with TabPane("Incidents [6]", id="incidents"):
                    yield DataTable(id="tbl-incidents", cursor_type="row", zebra_stripes=True)
            yield Static(
                "Checking local agent status… "
                "System/network still poll; AegisX does not prevent attacks.",
                id="coverage-panel",
            )
            yield Static("Starting…", id="log-panel")
        yield Footer()

    def on_mount(self) -> None:
        self._configure_tables()
        self.action_refresh_data()
        self.set_interval(5, self._auto_tick)

    def _update_runtime(self) -> None:
        self.query_one("#coverage-panel", Static).update(
            Text(
                f"{runtime_summary(self._runtime_path)}\n"
                "System/network still poll; AegisX does not prevent attacks."
            )
        )

    def _auto_tick(self) -> None:
        self._update_runtime()
        if self._auto_refresh and not self._read_in_progress:
            self._start_read(lambda generation: self._refresh(generation, automatic=True))

    def action_toggle_auto_refresh(self) -> None:
        self._auto_refresh = not self._auto_refresh
        self._set_status("")

    def _start_read(self, read: Callable[[int], Coroutine[None, None, None]]) -> None:
        self._request_generation += 1
        generation = self._request_generation
        self._read_in_progress = True

        async def guarded_read() -> None:
            try:
                await read(generation)
            finally:
                if generation == self._request_generation:
                    self._read_in_progress = False

        self.run_worker(guarded_read(), group="data", exclusive=True)

    def _is_current(self, generation: int) -> bool:
        return generation == self._request_generation and not self._exit

    def action_refresh_data(self) -> None:
        self._update_runtime()
        self._set_status("Refreshing…")
        self._start_read(self._refresh)

    def action_clear_filter(self) -> None:
        self._set_status("Reloading unfiltered snapshot…")
        self._start_read(self._refresh)

    def action_switch_tab(self, tab_id: str) -> None:
        self.query_one("#tabs", TabbedContent).active = tab_id
        table_id = "attention" if tab_id == "overview" else tab_id
        self.query_one(f"#tbl-{table_id}", DataTable).focus()

    def on_tabbed_content_tab_activated(self, event: TabbedContent.TabActivated) -> None:
        self._set_status("")

    def action_drill_down(self) -> None:
        focused = self.focused
        if not isinstance(focused, DataTable):
            return
        row_key = self._selected_row_key(focused)
        if row_key is None:
            return
        self._drill_down(focused, row_key)

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.row_key.value is not None:
            self._drill_down(event.data_table, event.row_key.value)

    def _drill_down(self, table: DataTable[object], row_key: str) -> None:
        if table.id in {"tbl-attention", "tbl-incidents"}:
            incident_id = self._incident_row_ids.get(row_key)
            if incident_id is None:
                self._show_missing_evidence()
                return
            self._start_read(
                lambda generation: self._load_incident_evidence(incident_id, generation)
            )
        elif table.id == "tbl-signal-groups":
            group_key = self._detection_group_keys.get(row_key)
            if group_key is None:
                self._show_missing_evidence()
                return
            self._start_read(lambda generation: self._load_detection_group(*group_key, generation))
        elif table.id == "tbl-detections":
            event_id = self._detection_sources.get(row_key)
            if event_id is None:
                self._show_missing_evidence()
                return
            self._start_read(
                lambda generation: self._load_source_event(row_key, event_id, generation)
            )

    async def _refresh(self, generation: int, *, automatic: bool = False) -> None:
        try:
            async with asyncio.timeout(15):
                snapshot = await self._data_source.load()
        except Exception:
            if not self._is_current(generation):
                return
            if self._last_snapshot is None:
                self._snapshot_status = "Data unavailable"
                self._set_status("Data unavailable", recommend_doctor=True)
            else:
                self._data_stale = True
                self._set_status("")
            return
        if not self._is_current(generation):
            return
        self._update_overview_stats(snapshot)
        overview_only = automatic
        self._fill_tables(snapshot, overview_only=overview_only)
        self._last_snapshot = snapshot
        self._data_stale = False
        if not automatic:
            self._table_scopes.clear()
        for tab, rows, total in (
            ("events", snapshot.events, snapshot.counts.events),
            ("detections", snapshot.detections, snapshot.counts.detections),
            ("candidates", snapshot.candidates, snapshot.counts.candidates),
        ):
            if not automatic:
                self._table_scopes[tab] = f"Stored {tab} · showing {len(rows)} of {total}"
        self._snapshot_status = (
            f"Connected · generated {_timestamp(snapshot.overview.generated_at)} · "
            f"stored evidence: {snapshot.counts.events} events, "
            f"{snapshot.counts.detections} detections, "
            f"{snapshot.counts.candidates} candidates, "
            f"{snapshot.counts.open_incidents} open incident records · "
            "rule matches are not automatic alerts · press Enter to inspect or c to clear filter"
        )
        self._set_status("")

    async def _load_detection_group(
        self,
        device_id: UUID,
        rule_id: str,
        severity: str,
        score: int,
        generation: int,
    ) -> None:
        try:
            rows = await self._data_source.load_detection_group(
                device_id,
                rule_id,
                severity=severity,
                score=score,
            )
        except Exception:
            if self._is_current(generation):
                self._show_missing_evidence()
            return
        if not self._is_current(generation):
            return
        if not rows:
            self._show_missing_evidence()
            return
        self._fill_detections(rows)
        self._table_scopes["detections"] = (
            f"Detection filter · device {device_id} · rule {rule_id} · {severity} / {score} · "
            f"{len(rows)} rows (limit 200; retained history) · c clears filter"
        )
        self.query_one("#tabs", TabbedContent).active = "detections"
        self.query_one("#tbl-detections", DataTable).focus()
        self._set_status("")

    async def _load_incident_evidence(self, incident_id: UUID, generation: int) -> None:
        try:
            evidence = await self._data_source.load_incident_evidence(incident_id)
        except Exception:
            if self._is_current(generation):
                self._show_missing_evidence()
            return
        if not self._is_current(generation):
            return
        if evidence is None:
            self._show_missing_evidence()
            return
        self._fill_candidates(evidence.candidates)
        self._fill_detections(evidence.detections)
        self._fill_events(evidence.events)
        for tab, rows in (
            ("candidates", evidence.candidates),
            ("detections", evidence.detections),
            ("events", evidence.events),
        ):
            self._table_scopes[tab] = (
                f"Incident evidence · {incident_id} · {len(rows)} {tab} "
                "(limit 200) · c clears filter"
            )
        self.query_one("#tabs", TabbedContent).active = "candidates"
        self.query_one("#tbl-candidates", DataTable).focus()
        self._set_status("")

    async def _load_source_event(self, detection_id: str, event_id: UUID, generation: int) -> None:
        try:
            event = await self._data_source.load_event(event_id)
        except Exception:
            if self._is_current(generation):
                self._show_missing_evidence()
            return
        if not self._is_current(generation):
            return
        if event is None:
            self._show_missing_evidence()
            return
        self._fill_events((event,))
        self._table_scopes["events"] = (
            f"Detection {detection_id} · source Event {event_id} · c clears filter"
        )
        self.query_one("#tabs", TabbedContent).active = "events"
        self.query_one("#tbl-events", DataTable).focus()
        self._set_status("")

    def _show_missing_evidence(self) -> None:
        self._set_status(
            "Evidence no longer available · refresh with r",
            recommend_doctor=True,
        )

    def _set_status(self, detail: str, *, recommend_doctor: bool = False) -> None:
        parts: list[str] = []
        parts.append("Overview auto 5s" if self._auto_refresh else "Overview paused")
        if self.query_one("#tabs", TabbedContent).active != "overview":
            parts.append("Evidence snapshot held · r loads latest")
            if self._last_snapshot is not None:
                parts.append(f"latest stored events={self._last_snapshot.counts.events}")
        if self._data_stale and self._last_snapshot is not None:
            parts.extend(
                (
                    "Data stale",
                    f"last successful {_timestamp(self._last_snapshot.overview.generated_at)}",
                )
            )
        if detail:
            parts.append(detail)
        scope = self._table_scopes.get(self.query_one("#tabs", TabbedContent).active)
        if scope:
            parts.append(scope)
        elif not detail:
            parts.append(self._snapshot_status)
        if self._data_stale or recommend_doctor:
            parts.append("run aegisx doctor")
        self.query_one("#log-panel", Static).update(" · ".join(parts))

    @staticmethod
    def _selected_row_key(table: DataTable[object]) -> str | None:
        if table.row_count == 0:
            return None
        return table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value

    def _configure_tables(self) -> None:
        self.query_one("#tbl-attention", DataTable).add_columns(
            "Severity",
            "Risk",
            "Status",
            "Disposition",
            "Device",
            "Incident",
            "Confidence",
            "Last evidence",
        )
        self.query_one("#tbl-signal-groups", DataTable).add_columns(
            "Rule", "Device", "Severity", "Score", "Count", "First", "Last"
        )
        self.query_one("#tbl-devices", DataTable).add_columns(
            "Name",
            "Enrollment",
            "Telemetry",
            "Last seen",
            "OS",
            "Version",
            "Kernel",
            "Arch",
        )
        self.query_one("#tbl-events", DataTable).add_columns(
            "Time", "Type", "PID", "Executable", "Local", "Remote", "Severity"
        )
        self.query_one("#tbl-detections", DataTable).add_columns(
            "Time", "Rule", "Severity", "Score", "Reason"
        )
        self.query_one("#tbl-candidates", DataTable).add_columns(
            "Time", "Strategy", "Confidence", "Score", "Reason"
        )
        self.query_one("#tbl-incidents", DataTable).add_columns(
            "Time", "Title", "Severity", "Risk", "Status", "Confidence", "Disposition"
        )

    def _update_overview_stats(self, snapshot: DashboardSnapshot) -> None:
        overview = snapshot.overview
        self.query_one("#attention-title", Static).update(
            f"Needs attention · showing {len(overview.attention)} of "
            f"{overview.counts.evidence_backed_incidents}"
        )
        self.query_one("#groups-title", Static).update(
            "Security signals · trailing 24 hours · "
            f"showing {len(overview.detection_groups)} of "
            f"{overview.counts.security_signal_groups_24h} groups"
        )
        incident_warning = self.query_one("#incident-quality-warning", Static)
        incident_warning.update(
            f"{overview.counts.invalid_active_incidents} active incident records missing complete "
            "evidence links; excluded from Needs attention."
        )
        incident_warning.display = overview.counts.invalid_active_incidents > 0
        informational_summary = self.query_one("#informational-summary", Static)
        informational_summary.update(
            f"{overview.counts.informational_matches_24h} informational matches retained; "
            "open Detections [4] to inspect."
        )
        informational_summary.display = overview.counts.informational_matches_24h > 0
        values = {
            "stat-devices": (
                f"{overview.counts.enrolled_devices} / {overview.counts.recent_devices} / "
                f"{overview.counts.stale_devices}",
                "ENROLLED / RECENT / STALE",
            ),
            "stat-incidents": (
                overview.counts.evidence_backed_incidents,
                "NEEDS ATTENTION",
            ),
            "stat-matches": (
                overview.counts.security_signal_matches_24h,
                "SECURITY SIGNALS · 24H",
            ),
            "stat-generated": (_timestamp(overview.generated_at), "GENERATED"),
        }
        for widget_id, (value, label) in values.items():
            self.query_one(f"#{widget_id}", Static).update(
                f"[bold]{value}[/bold]\n[dim]{label}[/dim]"
            )

    def _fill_tables(self, snapshot: DashboardSnapshot, *, overview_only: bool = False) -> None:
        tables = [
            table
            for table in self.query(DataTable)
            if not overview_only or table.id in {"tbl-attention", "tbl-signal-groups"}
        ]
        selections = {table.id: self._selected_row_key(table) for table in tables}
        scroll_positions = {table.id: table.scroll_offset for table in tables}
        selected_group = self._detection_group_keys.get(selections.get("tbl-signal-groups") or "")
        self._render_tables(snapshot, overview_only=overview_only)
        if selected_group is not None:
            selections["tbl-signal-groups"] = next(
                (
                    key
                    for key, value in self._detection_group_keys.items()
                    if value == selected_group
                ),
                None,
            )
        for table in tables:
            key = selections.get(table.id)
            if key is not None and key in table.rows:
                table.move_cursor(row=table.get_row_index(key), animate=False)
            position = scroll_positions[table.id]
            table.scroll_to(x=position.x, y=position.y, animate=False)

    def _render_tables(self, snapshot: DashboardSnapshot, *, overview_only: bool) -> None:
        attention = self.query_one("#tbl-attention", DataTable)
        groups = self.query_one("#tbl-signal-groups", DataTable)
        devices = self.query_one("#tbl-devices", DataTable)
        incidents = self.query_one("#tbl-incidents", DataTable)
        refreshed_tables = (
            (attention, groups) if overview_only else (attention, groups, devices, incidents)
        )
        for table in refreshed_tables:
            table.clear()

        incident_row_ids: dict[str, UUID] = {}
        detection_group_keys: dict[str, tuple[UUID, str, str, int]] = {}
        next_generation = self._snapshot_generation + 1
        for incident_row in snapshot.overview.attention:
            row_key = str(incident_row.id)
            attention.add_row(
                _severity(incident_row.severity),
                str(incident_row.risk_score),
                incident_row.status,
                incident_row.disposition,
                incident_row.device_name,
                incident_row.title[:60],
                incident_row.confidence,
                _timestamp(incident_row.last_evidence_at),
                key=row_key,
            )
            incident_row_ids[row_key] = incident_row.id
        self.query_one("#attention-empty", Static).display = not snapshot.overview.attention

        for index, group_row in enumerate(snapshot.overview.detection_groups):
            row_key = f"group-{next_generation}-{index}"
            groups.add_row(
                group_row.rule_id,
                group_row.device_name,
                _severity(group_row.severity),
                str(group_row.score),
                str(group_row.match_count),
                _timestamp(group_row.first_match_at),
                _timestamp(group_row.last_match_at),
                key=row_key,
            )
            detection_group_keys[row_key] = (
                group_row.device_id,
                group_row.rule_id,
                group_row.severity,
                group_row.score,
            )

        self._detection_group_keys = detection_group_keys
        self._snapshot_generation = next_generation
        if overview_only:
            self._incident_row_ids = {
                key: value for key, value in self._incident_row_ids.items() if key in incidents.rows
            }
            self._incident_row_ids.update(incident_row_ids)
            return

        for device_row in snapshot.devices:
            devices.add_row(
                device_row.name,
                device_row.enrollment,
                device_row.telemetry_status,
                _timestamp(device_row.last_seen_at),
                device_row.os,
                device_row.os_version[:28],
                device_row.kernel[:22],
                device_row.architecture,
                key=str(device_row.id),
            )
        self._fill_events(snapshot.events)
        self._fill_detections(snapshot.detections)
        self._fill_candidates(snapshot.candidates)
        for domain_incident_row in snapshot.incidents:
            row_key = str(domain_incident_row.id)
            incidents.add_row(
                _timestamp(domain_incident_row.timestamp),
                domain_incident_row.title[:60],
                _severity(domain_incident_row.severity),
                str(domain_incident_row.risk_score),
                domain_incident_row.status,
                domain_incident_row.confidence,
                domain_incident_row.disposition,
                key=row_key,
            )
            incident_row_ids[row_key] = domain_incident_row.id
        self._incident_row_ids = incident_row_ids

    def _fill_events(self, rows: tuple[EventRow, ...]) -> None:
        table = self.query_one("#tbl-events", DataTable)
        table.clear()
        for row in rows:
            table.add_row(
                _timestamp(row.timestamp),
                row.event_type,
                str(row.process_id or "—"),
                (row.executable or "—")[-36:],
                _endpoint(row.local_ip, row.local_port),
                _endpoint(row.remote_ip, row.remote_port),
                _severity(row.severity),
                key=str(row.id),
            )

    def _fill_detections(self, rows: tuple[DetectionRow, ...]) -> None:
        table = self.query_one("#tbl-detections", DataTable)
        table.clear()
        self._detection_sources = {str(row.id): row.source_event_id for row in rows}
        for row in rows:
            table.add_row(
                _timestamp(row.timestamp),
                row.rule_id,
                _severity(row.severity),
                str(row.score),
                row.reason[:80],
                key=str(row.id),
            )

    def _fill_candidates(self, rows: tuple[CandidateRow, ...]) -> None:
        table = self.query_one("#tbl-candidates", DataTable)
        table.clear()
        for row in rows:
            table.add_row(
                _timestamp(row.timestamp),
                row.strategy_id,
                row.confidence,
                str(row.score),
                row.reason[:80],
                key=str(row.id),
            )
