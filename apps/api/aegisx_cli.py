"""
AegisX Operator CLI — reads REAL data from PostgreSQL + AI Investigator via Gemini.
Usage:
    DATABASE_URL=postgresql+asyncpg://aegisx:aegisx_dev_only@localhost:5432/aegisx \
    GEMINI_API_KEY=your-key-here \
        uv run python aegisx_cli.py
"""

import asyncio
import os
from datetime import datetime
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import selectinload

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, Container, ScrollableContainer
from textual.widgets import (
    DataTable, Footer, Header, RichLog, Static,
    Button, TabbedContent, TabPane, LoadingIndicator,
)
from textual.reactive import reactive
from rich.text import Text

from aegisx_api.models.device import Device
from aegisx_api.models.event import Event
from aegisx_api.models.detection import Detection
from aegisx_api.models.correlation import CorrelationCandidate
from aegisx_api.models.incident import Incident

DB_URL = os.environ.get(
    "DATABASE_URL",
    "postgresql+asyncpg://aegisx:aegisx_dev_only@localhost:5432/aegisx",
)

# ---------------------------------------------------------------------------
# DB helpers
# ---------------------------------------------------------------------------

def _make_session() -> async_sessionmaker[AsyncSession]:
    engine = create_async_engine(DB_URL, pool_pre_ping=True)
    return async_sessionmaker(engine, expire_on_commit=False)


SF = _make_session()


async def load_devices() -> list[Device]:
    async with SF() as s:
        return list((await s.scalars(
            select(Device).order_by(Device.last_seen_at.desc().nullslast())
        )).all())


async def load_events(device_id: UUID | None = None, limit: int = 150) -> list[Event]:
    async with SF() as s:
        q = select(Event).order_by(Event.timestamp.desc()).limit(limit)
        if device_id:
            q = q.where(Event.device_id == device_id)
        return list((await s.scalars(q)).all())


async def load_detections(device_id: UUID | None = None, limit: int = 100) -> list[Detection]:
    async with SF() as s:
        q = select(Detection).order_by(Detection.timestamp.desc()).limit(limit)
        if device_id:
            q = q.where(Detection.device_id == device_id)
        return list((await s.scalars(q)).all())


async def load_candidates() -> list[CorrelationCandidate]:
    async with SF() as s:
        return list((await s.scalars(
            select(CorrelationCandidate).order_by(CorrelationCandidate.created_at.desc())
        )).all())


async def load_incidents() -> list[Incident]:
    async with SF() as s:
        return list((await s.scalars(
            select(Incident)
            .options(selectinload(Incident.decisions))
            .order_by(Incident.last_evidence_at.desc())
        )).all())


async def load_stats() -> dict:
    async with SF() as s:
        return dict(
            devices  = await s.scalar(select(func.count()).select_from(Device).where(Device.is_active == True)),
            events   = await s.scalar(select(func.count()).select_from(Event)),
            dets     = await s.scalar(select(func.count()).select_from(Detection)),
            cands    = await s.scalar(select(func.count()).select_from(CorrelationCandidate)),
            inc_open = await s.scalar(select(func.count()).select_from(Incident).where(Incident.status == "OPEN")),
        )


# ---------------------------------------------------------------------------
# Main App
# ---------------------------------------------------------------------------

class AegisXCLI(App):
    TITLE = "AegisX — Operator Console"

    CSS = """
    Screen { background: #060d14; }
    Header { background: #0a1628; color: #4fc3f7; }
    Footer { background: #0a1628; }

    #stats-bar { layout: horizontal; height: 5; margin-bottom: 1; padding: 0 1; }
    .stat-box {
        width: 1fr; height: 100%;
        border: round #1e3a5f; background: #0d1b2a;
        content-align: center middle; padding: 0 1;
    }
    #s-devices { border: round #4fc3f7; }
    #s-events  { border: round #26a69a; }
    #s-dets    { border: round #ff8c00; }
    #s-cands   { border: round #9c27b0; }
    #s-open    { border: round red; }

    TabbedContent { height: 1fr; }
    TabPane { padding: 0; }

    DataTable { height: 1fr; border: round #1e3a5f; background: #060d14; }
    DataTable > .datatable--header { background: #0d1b2a; color: #4fc3f7; }
    DataTable > .datatable--cursor { background: #1e3a5f; }

    #log-panel { height: 8; border: round #1e3a5f; background: #060d14; margin: 0 1; }
    """

    BINDINGS = [
        Binding("q", "quit", "Quit"),
        Binding("r", "do_refresh", "Refresh"),
        Binding("1", "switch_tab('devices')",   "Devices"),
        Binding("2", "switch_tab('events')",    "Events"),
        Binding("3", "switch_tab('detections')", "Detections"),
        Binding("4", "switch_tab('incidents')",  "Incidents"),
        Binding("5", "switch_tab('critical')",   "Critical"),
    ]

    # in-memory cache for AI context
    _devices:    list[Device]              = []
    _events:     list[Event]               = []
    _dets:       list[Detection]           = []
    _candidates: list[CorrelationCandidate] = []
    _incidents:  list[Incident]            = []

    def compose(self) -> ComposeResult:
        yield Header()
        with Vertical():
            with Horizontal(id="stats-bar"):
                yield Static("…", id="s-devices", classes="stat-box")
                yield Static("…", id="s-events",  classes="stat-box")
                yield Static("…", id="s-dets",    classes="stat-box")
                yield Static("…", id="s-cands",   classes="stat-box")
                yield Static("…", id="s-open",    classes="stat-box")
            with TabbedContent(id="tabs"):
                with TabPane("Devices [1]", id="devices"):
                    yield DataTable(id="tbl-devices", cursor_type="row", zebra_stripes=True)
                with TabPane("Events [2]", id="events"):
                    yield DataTable(id="tbl-events", cursor_type="row", zebra_stripes=True)
                with TabPane("Detections [3]", id="detections"):
                    yield DataTable(id="tbl-dets", cursor_type="row", zebra_stripes=True)
                with TabPane("Incidents [4]", id="incidents"):
                    yield DataTable(id="tbl-incs", cursor_type="row", zebra_stripes=True)
                with TabPane("Critical Dets [5]", id="critical"):
                    yield DataTable(id="tbl-critical", cursor_type="row", zebra_stripes=True)
            yield RichLog(id="log-panel", max_lines=300, markup=True)
        yield Footer()

    def on_mount(self) -> None:
        self.run_worker(self._load_all(), exclusive=True)

    # ---------------------------------------------------------------- load

    async def _load_all(self) -> None:
        self._log("[cyan]Connecting to PostgreSQL…[/cyan]")
        try:
            stats = await load_stats()
            self._devices    = await load_devices()
            self._events     = await load_events(limit=200)
            self._dets       = await load_detections(limit=200)
            self._candidates = await load_candidates()
            self._incidents  = await load_incidents()
        except Exception as exc:
            self._log(f"[bold red]DB error: {exc}[/bold red]")
            return

        self._update_stats(stats)
        self._fill_devices(self._devices)
        self._fill_events(self._events)
        self._fill_dets(self._dets)
        self._fill_critical([d for d in self._dets if d.severity in ("high", "critical")])
        self._fill_incidents(self._incidents)
        self._log(
            f"[green]✓ {stats['devices']} devices · {stats['events']} events · "
            f"{stats['dets']} detections · {stats['cands']} candidates · "
            f"{stats['inc_open']} open incidents[/green]"
        )

    # ---------------------------------------------------------------- stats

    def _update_stats(self, s: dict) -> None:
        self.query_one("#s-devices", Static).update(f"[bold #4fc3f7]{s['devices']}[/bold #4fc3f7]\n[dim]DEVICES[/dim]")
        self.query_one("#s-events",  Static).update(f"[bold #26a69a]{s['events']}[/bold #26a69a]\n[dim]EVENTS[/dim]")
        self.query_one("#s-dets",    Static).update(f"[bold #ff8c00]{s['dets']}[/bold #ff8c00]\n[dim]DETECTIONS[/dim]")
        self.query_one("#s-cands",   Static).update(f"[bold #9c27b0]{s['cands']}[/bold #9c27b0]\n[dim]CANDIDATES[/dim]")
        self.query_one("#s-open",    Static).update(f"[bold red]{s['inc_open']}[/bold red]\n[dim]OPEN INC[/dim]")

    # ---------------------------------------------------------------- tables

    def _fill_devices(self, rows: list[Device]) -> None:
        t = self.query_one("#tbl-devices", DataTable)
        t.clear(columns=True)
        t.add_columns("Name", "OS", "Version", "Kernel", "Arch", "✓", "Last seen")
        for d in rows:
            t.add_row(
                Text(d.name, style="bold cyan"), d.os, d.os_version[:28],
                d.kernel[:22], d.architecture,
                Text("✓", style="green") if d.is_active else Text("✗", style="red"),
                _ts(d.last_seen_at), key=str(d.id),
            )

    def _fill_events(self, rows: list[Event]) -> None:
        t = self.query_one("#tbl-events", DataTable)
        t.clear(columns=True)
        t.add_columns("Time", "Type", "PID", "Executable", "Local", "Remote", "Sev")
        for e in rows:
            local  = f"{e.local_ip}:{e.local_port}"  if e.local_ip  else "—"
            remote = f"{e.remote_ip}:{e.remote_port}" if e.remote_ip else "—"
            t.add_row(
                _ts(e.timestamp), Text(e.event_type, style="cyan"),
                str(e.process_id or "—"), (e.executable or "")[-32:] or "—",
                local, remote, _sev(e.severity_hint or "normal"),
                key=str(e.id),
            )

    def _fill_dets(self, rows: list[Detection]) -> None:
        t = self.query_one("#tbl-dets", DataTable)
        t.clear(columns=True)
        t.add_columns("Time", "Rule", "Severity", "Score", "Reason")
        for d in rows:
            t.add_row(
                _ts(d.timestamp), Text(d.rule_id, style="bold yellow"),
                _sev(d.severity), str(d.score_contribution),
                (d.reason or "")[:65], key=str(d.id),
            )

    def _fill_critical(self, rows: list[Detection]) -> None:
        t = self.query_one("#tbl-critical", DataTable)
        t.clear(columns=True)
        t.add_columns("Time", "Rule", "Severity", "Score", "Reason")
        for d in rows:
            t.add_row(
                _ts(d.timestamp), Text(d.rule_id, style="bold red"),
                _sev(d.severity), str(d.score_contribution),
                (d.reason or "")[:65], key=str(d.id),
            )

    def _fill_incidents(self, rows: list[Incident]) -> None:
        t = self.query_one("#tbl-incs", DataTable)
        t.clear(columns=True)
        t.add_columns("ID", "Title", "Sev", "Risk", "Status", "Conf", "First seen", "Decision")
        for inc in rows:
            action = inc.decisions[-1].recommended_action if inc.decisions else "—"
            t.add_row(
                Text(str(inc.id)[:8] + "…", style="dim"), inc.title[:42],
                _sev(inc.severity),
                Text(str(inc.risk_score), style="red" if inc.risk_score >= 70 else "yellow"),
                _sts(inc.status), inc.confidence, _ts(inc.first_evidence_at),
                Text(action, style="bold red" if action not in ("—","NO_ACTION") else "dim"),
                key=str(inc.id),
            )

    # ---------------------------------------------------------------- actions

    def action_do_refresh(self) -> None:
        self._log("[cyan]↻ Refreshing…[/cyan]")
        self.run_worker(self._load_all(), exclusive=True)

    def action_switch_tab(self, tab_id: str) -> None:
        self.query_one("#tabs", TabbedContent).active = tab_id

    # ---------------------------------------------------------------- log

    def _log(self, msg: str) -> None:
        log = self.query_one("#log-panel", RichLog)
        ts = datetime.now().strftime("%H:%M:%S")
        log.write(Text.from_markup(f"[dim]{ts}[/dim]  {msg}"))


if __name__ == "__main__":
    AegisXCLI().run()
