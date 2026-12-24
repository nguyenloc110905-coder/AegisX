"""The Protect daemon: one loop that guards downloads and running software.

Loop (single thread; popups answer through a queue):

* inotify fd ready → scan each finished file. Anything unusual (score >= 60 in a
  download folder, >= 80 in a temp folder) is HELD at once (moved into quarantine,
  non-executable), then the user is asked: keep it, or delete it (to the Trash).
* every ``process_interval`` → inspect NEW processes (behavior + traits + code).
  Critical runtime behavior (>= 90) is PAUSED at once (SIGSTOP) and the user is
  asked: release or end it. Anything else unusual (>= 60) only asks: pause / end /
  ignore. Every alert opens a details window explaining, in plain Vietnamese, what
  the program or file does and why that is worrying.
* every ``full_sweep_minutes`` → re-inspect every process.
* the user answered → carry out exactly that decision.

Why act first for the dangerous cases: a reverse shell or wiper does its damage while
a popup waits. Both first actions are reversible (a held file is restored, a paused
program resumes), so a false alarm costs seconds, not data. Nothing is ever deleted
or killed without the user pressing that button; protected system processes and the
daemon's own lineage are never touched; with no answer the safe state is kept.
"""

from __future__ import annotations

import json
import os
import queue
import re
import select
import shutil
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import ClassVar
from uuid import uuid4

from aegisx_api.detection.defaults import create_default_engine
from aegisx_api.detection.types import DetectionResult
from aegisx_api.operator.respond import Responder
from aegisx_api.operator.scan import ScanReport, scan_bytes, scan_file
from aegisx_api.protect import dialogs
from aegisx_api.protect.builds import BuildLog
from aegisx_api.protect.chain import ChainTracker, event_findings
from aegisx_api.protect.config import ProtectConfig, state_home
from aegisx_api.protect.execstream import ExecEvent, ExecStream, helper_usable
from aegisx_api.protect.explain import (
    blocked_details,
    file_details,
    frozen_details,
    persist_details,
    process_details,
    program_name,
    short_reason,
)
from aegisx_api.protect.facts import BUILDER
from aegisx_api.protect.gate import Feeders, GateClient, Request, feeding
from aegisx_api.protect.inotify import InotifyWatcher
from aegisx_api.protect.persistence import PersistenceMonitor, PersistItem
from aegisx_api.protect.procscan import (
    _CLK_TCK,
    Finding,
    ProcessInspector,
    ProcessVerdict,
    ProcInfo,
    behavior_findings,
    is_bare_shell,
    list_pids,
    pipe_feeder,
    read_proc,
    stdio_socket_findings,
    trait_findings,
)
from aegisx_api.protect.quarantine import Quarantine, TrustList, sha256_file

GUARD_DIR = Path("/run/aegisx-guard")
_TEMP_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/")  # noqa: S108 - matching paths
_SENDERS = frozenset({"nc", "ncat", "netcat", "socat", "curl", "wget", "telnet", "ftp"})
_SECRET_ARG = __import__("re").compile(
    r"\.ssh(?:/id_(?:rsa|dsa|ecdsa|ed25519)(?!\.pub)\b|/?$)|\.gnupg/?|\.aws/credentials|"
    r"Login Data|logins\.json|key[34]\.db|\.kube/config")
_WATCH_YOUNG = frozenset({"bash", "sh", "dash", "zsh", "ksh", "fish", "nc", "ncat", "netcat",
                          "socat", "python", "python3", "perl", "ruby", "php"})
SKIP_SUFFIXES = (".part", ".crdownload", ".download", ".tmp", ".swp", ".swx", ".lock", "~",
                 ".partial", ".!qB")
_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
_RESET, _BOLD, _DIM, _RED, _YEL = (
    ("\033[0m", "\033[1m", "\033[2m", "\033[1;31m", "\033[33m") if _COLOR else ("",) * 5
)


def events_path() -> Path:
    return state_home() / "protect-events.jsonl"


def status_path() -> Path:
    return state_home() / "protect-status.json"


def frozen_path() -> Path:
    return state_home() / "frozen.json"


class EventLog:
    """Durable JSONL record of everything Protect saw and did (rotates at 5 MiB)."""

    def __init__(self, path: Path | None = None, max_bytes: int = 5 * 1024 * 1024) -> None:
        self.path = path or events_path()
        self.max_bytes = max_bytes

    def write(self, kind: str, **fields: object) -> dict[str, object]:
        record: dict[str, object] = {"ts": datetime.now(UTC).isoformat(), "kind": kind, **fields}
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if self.path.exists() and self.path.stat().st_size > self.max_bytes:
                self.path.replace(self.path.with_suffix(".jsonl.1"))
            with open(self.path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        except OSError:
            pass
        return record


def read_events(limit: int = 50, path: Path | None = None) -> list[dict[str, object]]:
    path = path or events_path()
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    out: list[dict[str, object]] = []
    for line in lines[-limit:]:
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


class FrozenStore:
    """Processes Protect froze, persisted so `aegisx thaw` works from any terminal and
    a frozen process stays accounted for across daemon restarts."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path or frozen_path()

    def load(self) -> dict[str, dict[str, object]]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def save(self, data: dict[str, dict[str, object]]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(self.path)

    def add(self, pid: int, start_ticks: int, command: str, score: int, rules: list[str],
            family: list[tuple[int, int]] | None = None) -> None:
        data = self.load()
        data[str(pid)] = {"start_ticks": start_ticks, "command": command[:400], "score": score,
                          "rules": rules, "family": family or [],
                          "frozen_at": datetime.now(UTC).isoformat()}
        self.save(data)

    def remove(self, pid: int) -> None:
        data = self.load()
        if data.pop(str(pid), None) is not None:
            self.save(data)

    def live(self) -> dict[int, dict[str, object]]:
        """Entries whose process still exists as the same incarnation (no pid reuse)."""
        out: dict[int, dict[str, object]] = {}
        for key, entry in self.load().items():
            info = read_proc(int(key))
            if info is not None and info.start_ticks == entry.get("start_ticks"):
                out[int(key)] = entry
        return out


def same_process(pid: int, start_ticks: int) -> bool:
    info = read_proc(pid)
    return info is not None and info.start_ticks == start_ticks


def _signal_quietly(pid: int, sig: int) -> bool:
    try:
        os.kill(pid, sig)
    except OSError:
        return False
    return True


def pause_children(pid: int) -> list[tuple[int, int]]:
    """Stop everything the (already stopped) process started, e.g. the `sh` and `nc` of
    a pipeline it had time to launch. Returns (pid, start_ticks) of each."""
    family: dict[int, int] = {}
    for _ in range(3):  # a child may fork between listing and stopping it
        before = len(family)
        queue_ = [pid, *family]
        while queue_:
            parent = queue_.pop()
            try:
                listed = Path(f"/proc/{parent}/task/{parent}/children").read_text().split()
            except OSError:
                continue
            for child in map(int, listed):
                info = read_proc(child)
                if child in family or info is None:
                    continue
                if _signal_quietly(child, signal.SIGSTOP):
                    family[child] = info.start_ticks
                    queue_.append(child)
        if len(family) == before:
            break
    return list(family.items())


def _settle_family(entry: dict[str, object], store: FrozenStore, *, kill: bool) -> None:
    """Release or end what was stopped together with a paused process."""
    family = entry.get("family")
    for member in family if isinstance(family, list) else []:
        child, ticks = int(member[0]), int(member[1])
        if same_process(child, ticks):
            if kill:
                _signal_quietly(child, signal.SIGKILL)
            _signal_quietly(child, signal.SIGCONT)
        store.remove(child)


def thaw_process(pid: int, *, store: FrozenStore | None = None, kill: bool = False) -> str:
    """Release (SIGCONT) or end (SIGKILL) a process Protect froze. Refuses a pid it did
    not freeze, or one that was reused by a different process."""
    store = store or FrozenStore()
    entry = store.load().get(str(pid))
    if entry is None:
        return "not-frozen-by-aegisx"
    if not same_process(pid, _int(entry, "start_ticks") if "start_ticks" in entry else -1):
        store.remove(pid)
        _settle_family(entry, store, kill=kill)
        return "gone"
    try:
        if kill:
            os.kill(pid, signal.SIGKILL)
            try:
                os.kill(pid, signal.SIGCONT)  # let a stopped process be reaped promptly
            except ProcessLookupError:
                pass
        else:
            os.kill(pid, signal.SIGCONT)
    except ProcessLookupError:
        store.remove(pid)
        return "gone"
    except PermissionError:
        return "permission-denied"
    store.remove(pid)
    _settle_family(entry, store, kill=kill)
    EventLog().write("killed" if kill else "released", pid=pid, command=entry.get("command"))
    return "killed" if kill else "released"


@dataclass
class PopupAnswer:
    action: str
    context: dict[str, object]


class Popups:
    """Desktop notifications with buttons; answers arrive on ``self.answers``.

    Each popup is one ``notify-send --wait`` child. Its notification id is read from
    the first output line (``-p``) and the clicked button from the next one. When the
    daemon stops, every popup still open is closed (SIGINT makes notify-send withdraw
    its own notification): a popup whose buttons nobody can answer any more must not
    linger on screen."""

    def __init__(self, enabled: bool = True, app_name: str = "AegisX Protect") -> None:
        self.notify_send = shutil.which("notify-send") if enabled else None
        self.app_name = app_name
        self.answers: queue.Queue[PopupAnswer] = queue.Queue()
        self.sent = 0
        self.open: dict[int, subprocess.Popen[str]] = {}  # notification id -> its process
        self.contexts: dict[int, dict[str, object]] = {}  # notification id -> what it asks
        self.on_shown: Callable[[int, dict[str, object]], None] | None = None
        self._lock = threading.Lock()

    @property
    def available(self) -> bool:
        return self.notify_send is not None

    def show(self, title: str, body: str, *, urgency: str = "critical",
             actions: dict[str, str] | None = None,
             context: dict[str, object] | None = None) -> bool:
        if self.notify_send is None:
            return False
        argv = [self.notify_send, "-a", self.app_name, "-u", urgency, "-i", "security-high",
                "-p"]
        for key, label in (actions or {}).items():
            argv += ["-A", f"{key}={label}"]
        argv += [title, body]
        try:
            proc = subprocess.Popen(  # noqa: S603 - fixed notify-send path, argv list
                argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, text=True,
            )
        except OSError:
            return False
        self.sent += 1
        threading.Thread(target=self._wait, args=(proc, context or {}), daemon=True).start()
        return True

    def _wait(self, proc: subprocess.Popen[str], context: dict[str, object]) -> None:
        if proc.stdout is None:
            return
        nid = -1
        try:
            first = proc.stdout.readline().strip()
            if first.isdigit():
                nid = int(first)
                with self._lock:
                    self.open[nid] = proc
                    self.contexts[nid] = context
                if self.on_shown is not None:
                    self.on_shown(nid, context)
            action = proc.stdout.readline().strip()
            proc.wait(timeout=24 * 3600)
        except (OSError, ValueError, subprocess.TimeoutExpired):
            proc.kill()
            return
        finally:
            with self._lock:
                self.open.pop(nid, None)
                self.contexts.pop(nid, None)
        if action:
            self.answers.put(PopupAnswer(action, context))
        elif context.get("kind") == "waiting":  # closed without a choice: do not leave it hanging
            self.answers.put(PopupAnswer("closed", context))

    def withdraw_where(self, stale: Callable[[dict[str, object]], bool]) -> int:
        """Withdraw open popups whose question no longer makes sense."""
        with self._lock:
            victims = [(nid, self.open[nid]) for nid, ctx in self.contexts.items()
                       if nid in self.open and stale(ctx)]
        for _nid, proc in victims:
            try:
                proc.send_signal(signal.SIGINT)
            except OSError:
                pass
        return len(victims)

    def close_all(self) -> int:
        with self._lock:
            procs = list(self.open.values())
            self.open.clear()
        for proc in procs:
            try:
                proc.send_signal(signal.SIGINT)
                proc.wait(timeout=3)
            except (OSError, subprocess.TimeoutExpired):
                proc.kill()
        return len(procs)


# Recorded-only steps also worth a small notice. Left out: what build tools and test suites
# do all day (scripts in /tmp, nohup, deleting a file they hold open).
NOTICE_RULES = frozenset({
    "CONTEXT_SHELL_FROM_PIPE", "CONTEXT_SCRIPT_FROM_PIPE", "CONTEXT_SUID_SEARCH",
    "CONTEXT_CAP_SEARCH", "CONTEXT_SECRET_SEARCH", "CONTEXT_TIMESTOMP", "CONTEXT_PATH_TEMP",
    "CONTEXT_RECON_SWEEP", "CONTEXT_CHAIN", "CRED_FILE_READ",
    "CONTEXT_RAW_CONNECT", "CONTEXT_PRELOAD_TEMP",
    "CONTEXT_ENVIRON_READ", "CONTEXT_CRON_EDIT",
})
GATE_WAIT = 120.0  # seconds a held command waits for the user; then it may run…
GATE_WAIT_CRITICAL = 3500.0  # …unless it is critical: then it is refused in the end
GATE_REMEMBER = 600.0  # seconds "let it run" holds for the very same command
DONE_GROUP = 2.0  # seconds in which finished commands of one origin share a popup
NOTICE_AGAIN = 600.0  # seconds before the same kind of notice is shown again
NOTE_AGAIN = 60.0  # seconds before the same quiet observation is recorded again


def _run_root(pid: int, argv: list[str]) -> tuple[int, int]:
    """(pid, start_ticks) of the topmost ancestor running the same command line."""
    root = read_proc(pid)
    if root is None:
        return (pid, -1)
    for _ in range(64):
        parent = read_proc(root.ppid) if root.ppid > 1 else None
        if parent is None or parent.argv != argv:
            break
        root = parent
    return (root.pid, root.start_ticks)


def _same_program(info: ProcInfo, event: ExecEvent) -> bool:
    """Is the live process still the program this event started? The kernel record cuts a
    long command line short, so its last argument may only be a prefix."""
    argv = list(event.argv)
    return (info.argv[: len(argv) - 1] == argv[:-1] and len(info.argv) >= len(argv)
            and info.argv[len(argv) - 1].startswith(argv[-1].rstrip("\ufffd")))


def _same_start(request: Request, verdict: ProcessVerdict) -> tuple[object, ...]:
    """What a "let it run" covers: this command, fed by the same thing (`curl URL | bash` is
    just "bash" by itself), from the same unchanged file."""
    try:
        stat = os.stat(request.file)
        file: tuple[int, ...] = (stat.st_dev, stat.st_ino, stat.st_mtime_ns)
    except OSError:
        file = ()
    return (verdict.command, request.file, file,
            frozenset((f.rule_id, f.detail) for f in verdict.findings))


def _guard_status() -> dict[str, object] | None:
    try:
        data = json.loads((GUARD_DIR / "status.json").read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _int(ctx: dict[str, object], key: str) -> int:
    value = ctx.get(key)
    return value if isinstance(value, int) else int(str(value))


def _strs(ctx: dict[str, object], key: str) -> list[str]:
    value = ctx.get(key)
    return [str(v) for v in value] if isinstance(value, list | tuple) else []


def _results(verdict: ProcessVerdict) -> list[DetectionResult]:
    now = datetime.now(UTC)
    return [
        DetectionResult(
            device_id=uuid4(), source_event_id=uuid4(), rule_id=f.rule_id, timestamp=now,
            severity=f.severity,  # type: ignore[arg-type]
            score_contribution=f.score, reason=f.detail, evidence_event_ids=(),
        )
        for f in verdict.findings
    ]


class Guardian:
    def __init__(
        self,
        config: ProtectConfig,
        *,
        popups: Popups | None = None,
        log: EventLog | None = None,
        quarantine: Quarantine | None = None,
        trust: TrustList | None = None,
        frozen: FrozenStore | None = None,
        verbose: bool = True,
    ) -> None:
        self.config = config
        self.engine = create_default_engine()
        self.inspector = ProcessInspector(self.engine, scan_code=config.scan_executables)
        self.persistence = PersistenceMonitor(self.engine, threshold=config.notify_threshold)
        self.popups = popups or Popups(enabled=config.desktop_notifications)
        self.popups.on_shown = self._popup_shown
        self.log = log or EventLog()
        self.quarantine = quarantine or Quarantine()
        self.trust = trust or TrustList()
        self.frozen = frozen or FrozenStore()
        self.responder = Responder(arm=config.mode == "freeze", threshold=config.freeze_threshold)
        self.verbose = verbose
        # How the details window is shown (tests substitute a fake one).
        self.asker: dialogs.Asker | None = None
        self.remind_frozen = True  # `aegisx try` cleans its own fixture: no reminder
        self.phase = "starting"  # → "running" once the first sweep is done
        self.seen_procs: set[tuple[int, int]] = set()
        self.young: dict[tuple[int, int], float] = {}
        self.exec_stream: ExecStream | None = None
        self.exec_stream_retry = 0.0
        # stopped by the reflex, not yet confirmed: pid → the children stopped with it
        self.fast_paused: dict[int, list[tuple[int, int]]] = {}
        self.exec_stream_failures = 0
        self.recent_execs: dict[int, list[tuple[float, int, tuple[str, ...]]]] = {}
        self.recent_downloads: dict[tuple[int, str], float] = {}
        # pid -> (parent pid, command) from exec events: the call chain of programs that
        # already exited, which /proc can no longer tell.
        self.lineage_cache: dict[int, tuple[int, str]] = {}
        self.chain = ChainTracker()
        self.builds = BuildLog()
        self.done_shown: dict[int, tuple[float, int]] = {}  # origin → last "already ran" popup
        self.gate: GateClient | None = None
        self.feeders = Feeders()
        self.gate_waiting: dict[int, tuple[Request, ProcessVerdict, float]] = {}
        self.gate_allowed: dict[int, float] = {}  # pid the user let run → when
        self.gate_remembered: dict[tuple[object, ...], float] = {}
        self._judge_lock = threading.Lock()
        self.chain.barriers.add(os.getpid())  # AegisX's own helpers are not one story
        self.guard_events = GUARD_DIR / "events.jsonl"
        self.guard_offset: int | None = None  # start at the end: old refusals are history
        self.guard_last_poll = 0.0
        self.guard_shown: dict[tuple[str, str], float] = {}
        self.internal_errors: set[str] = set()
        self.noticed: dict[str, float] = {}
        self.noted: dict[tuple[object, ...], float] = {}
        self.alerted: dict[tuple[object, ...], float] = {}
        self.file_cache: dict[tuple[int, int, int, int], int] = {}
        self.counts = {"files_scanned": 0, "files_flagged": 0, "quarantined": 0,
                       "processes_inspected": 0, "processes_flagged": 0, "frozen": 0,
                       "sweeps": 0}
        self.started_at = datetime.now(UTC).isoformat()
        self.watcher: InotifyWatcher | None = None
        self._stop = False
        self._dirty = False

    # ---------- output ----------
    def say(self, text: str) -> None:
        if self.verbose:
            print(f"{_DIM}{time.strftime('%H:%M:%S')}{_RESET} {text}", flush=True)

    # ---------- files ----------
    def _should_scan(self, path: str) -> bool:
        name = path.rsplit("/", 1)[-1]
        if name.startswith(".") or name.endswith(SKIP_SUFFIXES):
            return False
        try:
            st = os.lstat(path)
        except OSError:
            return False
        import stat as stat_mod
        if not stat_mod.S_ISREG(st.st_mode) or st.st_size == 0:
            return False
        if st.st_size > self.config.max_file_bytes:
            return False
        return st.st_uid == os.geteuid() or os.geteuid() == 0

    def _in_temp(self, path: str) -> bool:
        return any(path.startswith(t.rstrip("/") + "/") for t in self.config.temp_dirs)

    def handle_file(self, path: str, *, origin: str = "download") -> ScanReport | None:
        if not self._should_scan(path):
            return None
        try:
            st = os.stat(path)
        except OSError:
            return None
        key = (st.st_dev, st.st_ino, int(st.st_mtime_ns), st.st_size)
        if key in self.file_cache:
            return None
        try:
            report = scan_file(path, engine=self.engine)
        except OSError:
            return None
        self.file_cache[key] = report.score
        if len(self.file_cache) > 20000:
            self.file_cache.clear()
        self.counts["files_scanned"] += 1
        if not report.hits or report.score < self.config.notify_threshold:
            return report
        if report.sha256 in self.trust:
            self.say(f"{_DIM}trusted by user, skipped: {path}{_RESET}")
            return report
        rules = [h.rule_id for h in report.hits]
        top = report.hits[0]
        # Temp folders are where programs churn files: only a strong signal acts there.
        in_temp = self._in_temp(path)
        hold_at = self.config.quarantine_threshold if in_temp else self.config.notify_threshold
        if report.score < hold_at:
            self.log.write("file_flagged", path=path, origin=origin, score=report.score,
                           severity=report.severity, rules=rules, sha256=report.sha256,
                           response="logged")
            return report
        self.counts["files_flagged"] += 1
        self._dirty = True
        if self.config.download_action == "quarantine":
            try:
                entry = self.quarantine.add(path, sha256=report.sha256, score=report.score,
                                            severity=report.severity, rules=rules)
            except (OSError, ValueError) as error:
                self.say(f"{_RED}could not hold {path}: {error}{_RESET}")
            else:
                self.counts["quarantined"] += 1
                self.log.write("file_quarantined", path=path, origin=origin, id=entry.id,
                               score=report.score, severity=report.severity, rules=rules,
                               sha256=report.sha256)
                self.say(f"{_RED}⛔ HELD{_RESET} {path}  score={report.score} {top.rule_id}"
                         f"  (waiting for the user: keep / delete)")
                self._alert(self._held_context(entry.id, path, report))
                return report
        self.log.write("file_flagged", path=path, origin=origin, score=report.score,
                       severity=report.severity, rules=rules, sha256=report.sha256,
                       response="asked")
        self.say(f"{_YEL}⚠ UNUSUAL FILE{_RESET} {path}  score={report.score} {top.rule_id}")
        self._alert({
            "kind": "file", "path": path, "sha256": report.sha256, "score": report.score,
            "severity": report.severity, "rules": rules, "name": Path(path).name,
            "reason": short_reason(rules),
            "details": file_details(report, path, held=False),
        })
        return report

    def _held_context(self, entry_id: str, path: str, report: ScanReport) -> dict[str, object]:
        rules = [h.rule_id for h in report.hits]
        return {"kind": "held", "id": entry_id, "name": Path(path).name,
                "reason": short_reason(rules), "score": report.score,
                "details": file_details(report, path, held=True)}

    def initial_file_scan(self) -> int:
        cutoff = time.time() - self.config.initial_scan_hours * 3600
        count = 0
        for root in self.config.watch_dirs:
            for dirpath, dirnames, filenames in os.walk(root):
                depth = dirpath[len(root):].count("/")
                dirnames[:] = [d for d in dirnames if not d.startswith(".")]
                if depth >= self.config.watch_depth:
                    dirnames[:] = []
                for name in filenames:
                    path = os.path.join(dirpath, name)
                    try:
                        if os.stat(path).st_mtime < cutoff:
                            continue
                    except OSError:
                        continue
                    self.handle_file(path, origin="startup-scan")
                    count += 1
        return count

    # ---------- processes ----------
    def _controllable(self, verdict: ProcessVerdict) -> bool:
        """Can (and may) AegisX pause or end this process? Never for protected system
        processes or its own lineage; only for the user's own processes unless root."""
        if os.geteuid() != 0 and verdict.uid != os.geteuid():
            return False
        return not self.responder.is_protected(verdict.pid)

    def handle_process(self, verdict: ProcessVerdict, *, origin: str) -> None:
        self.counts["processes_inspected"] += 1
        verdict.findings = self.builds.soften(verdict.exe, verdict.findings)
        if not verdict.findings:
            return
        rules = frozenset(f.rule_id for f in verdict.findings)
        if verdict.score < self.config.notify_threshold:
            # Context only (timestomp, SUID search, …): on record, never a popup.
            # Once per command from one terminal/script, but again when it is re-run later.
            note_key = (rules, verdict.command, self.chain.origin(verdict.pid))
            now = time.monotonic()
            if verdict.score >= 30 and now - self.noted.get(note_key, -1e9) > NOTE_AGAIN:
                self.noted[note_key] = now
                if len(self.noted) > 50000:
                    self.noted.clear()
                self.log.write("process_noted", origin=origin, pid=verdict.pid,
                               command=verdict.command[:400], score=verdict.score,
                               findings=[{"rule": f.rule_id, "score": f.score,
                                          "detail": f.detail} for f in verdict.findings],
                               lineage=self._lineage(verdict.pid))
                self._notice(verdict)
            return
        if self._user_allowed(verdict.pid):  # asked and answered before it started
            return
        if verdict.runtime_score >= self.config.notify_threshold:
            alert_key: tuple[object, ...] = (verdict.key, rules)  # this process incarnation
        else:
            # Only the file it runs is suspicious. A script forks subshells that carry
            # its exact command line; they belong to the same run, so they share one
            # alert keyed by the run's root process. A NEW run of the same script is a
            # new root and alerts again (keying by command alone silenced a re-run).
            alert_key = (verdict.command, rules, *_run_root(verdict.pid, verdict.argv))
        last = self.alerted.get(alert_key)
        if last is not None and time.monotonic() - last < 3600:
            return
        self.alerted[alert_key] = time.monotonic()
        if len(self.alerted) > 50000:
            self.alerted.clear()
        self.counts["processes_flagged"] += 1
        self._dirty = True
        top = verdict.findings[0]
        command = verdict.command
        alive = same_process(verdict.pid, verdict.start_ticks)
        controllable = alive and self._controllable(verdict)
        outcome = None
        if controllable and verdict.runtime_score >= self.config.freeze_threshold:
            outcome = self.responder.consider(
                verdict.pid, command,
                [r for r in _results(verdict) if not r.rule_id.startswith("CODE:")],
            )
        # `download && chmod && run && …` on one line is one event for the user: the strongest
        # of several already finished commands is shown, all are on record.
        grouped = False
        if not alive:
            origin_pid, now = self.chain.origin(verdict.pid), time.monotonic()
            shown_at, shown_score = self.done_shown.get(origin_pid, (-1e9, 0))
            grouped = now - shown_at < DONE_GROUP and verdict.score <= shown_score
            if not grouped:
                self.done_shown[origin_pid] = (now, verdict.score)
                if len(self.done_shown) > 1000:
                    del self.done_shown[next(iter(self.done_shown))]
        lineage = self._lineage(verdict.pid)
        self.log.write(
            "process_flagged", origin=origin, pid=verdict.pid, uid=verdict.uid, lineage=lineage,
            exe=verdict.exe, command=command[:400], score=verdict.score,
            severity=verdict.severity, response=outcome or ("grouped" if grouped else "asked"),
            findings=[{"rule": f.rule_id, "score": f.score, "source": f.source,
                       "detail": f.detail} for f in verdict.findings],
        )
        shown = command if len(command) <= 90 else command[:87] + "..."
        cwd = ""
        info = read_proc(verdict.pid)
        if info is not None and info.start_ticks == verdict.start_ticks:
            cwd = info.cwd
        base: dict[str, object] = {
            "pid": verdict.pid, "start_ticks": verdict.start_ticks, "command": command,
            "score": verdict.score, "rules": sorted(rules), "name": program_name(verdict),
            "reason": short_reason(f.rule_id for f in verdict.findings),
        }
        if outcome == "frozen":
            self.counts["frozen"] += 1
            self.frozen.add(verdict.pid, verdict.start_ticks, command, verdict.score,
                            sorted(rules), pause_children(verdict.pid))
            self.say(f"{_RED}⏸ PAUSED pid {verdict.pid}{_RESET} score={verdict.score} "
                     f"{top.rule_id}  {shown}   (waiting for the user: release / end)")
            self._alert({**base, "kind": "frozen",
                         "details": process_details(verdict, frozen=True, cwd=cwd, chain=lineage)})
            return
        self.say(f"{_YEL}⚠ {verdict.severity.upper()} process{_RESET} pid={verdict.pid} "
                 f"score={verdict.score} {top.rule_id}  {shown}")
        if grouped:
            return
        kind = "process" if controllable else "process-info" if alive else "process-done"
        self._alert({**base, "kind": kind,
                     "details": process_details(verdict, frozen=False, cwd=cwd, done=not alive,
                                                     chain=lineage)})

    def _notice(self, verdict: ProcessVerdict) -> None:
        """Say that a weak step was seen: no question, no buttons, gone by itself."""
        now = time.monotonic()
        fresh = [f for f in verdict.findings if f.rule_id in NOTICE_RULES
                 and now - self.noticed.get(f.rule_id, -1e9) > NOTICE_AGAIN]
        if not fresh or not self.config.quiet_notices:
            return
        for finding in fresh:
            self.noticed[finding.rule_id] = now
        self.popups.show("AegisX đã ghi nhận một việc hơi lạ",
                         f"{verdict.command[:80]}\n{short_reason([fresh[0].rule_id])}\n"
                         "Chưa đủ để cảnh báo, bạn không cần làm gì.",
                         urgency="low", context={"kind": "noted", "pid": verdict.pid,
                                                 "name": program_name(verdict)})

    def _lineage(self, pid: int, depth: int = 5) -> list[str]:
        """Call chain parent ← … for pid: live /proc first, then what exec events told us."""
        chain: list[str] = []
        current = pid
        for _ in range(depth):
            info = read_proc(current)
            if info is not None and current != pid:
                chain.append(f"{' '.join(info.argv)[:60]} (pid {current})")
            known = self.lineage_cache.get(current)
            parent = info.ppid if info is not None else (known[0] if known else 0)
            if current != pid and info is None and known:
                chain.append(f"{known[1][:60]} (pid {current}, đã kết thúc)")
            if parent <= 1:
                break
            current = parent
        if current != pid and current > 1 and read_proc(current) is None and \
                current not in self.lineage_cache:
            chain.append(f"pid {current}")
        return chain

    # ---------- in-kernel exec guard (aegisx-exec-guard, BPF LSM) ----------
    def poll_guard(self) -> int:
        """Show the refusals the kernel guard made for this user's programs."""
        now = time.monotonic()
        if now - self.guard_last_poll < 0.5:
            return 0
        self.guard_last_poll = now
        try:
            size = self.guard_events.stat().st_size
        except OSError:
            return 0
        if self.guard_offset is None or size < self.guard_offset:  # first look / rotated
            self.guard_offset = size if self.guard_offset is None else 0
            return 0
        if size == self.guard_offset:
            return 0
        try:
            with open(self.guard_events, encoding="utf-8", errors="replace") as handle:
                handle.seek(self.guard_offset)
                chunk = handle.read(256 * 1024)
                self.guard_offset = handle.tell()
        except OSError:
            return 0
        shown = 0
        for line in chunk.splitlines():
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if event.get("kind") == "guard_breaker":
                self.popups.show("⚠ AegisX exec guard chuyển sang chỉ ghi nhận",
                                 "Chặn quá nhiều trong một phút nên guard tự an toàn: chỉ ghi "
                                 "nhận, không chặn. Xem: aegisx alerts", urgency="normal")
                continue
            if event.get("uid") != os.geteuid():
                continue
            if event.get("kind") == "exec_observed" and self.exec_stream is not None:
                continue  # the exec stream sees the same start, with its command line
            if event.get("kind") == "exec_observed" and event.get("reason") == "SHELL_PIPE":
                self.log.write("process_noted", origin="exec-guard", pid=event.get("pid"),
                               command=str(event.get("filename"))[:400], score=35,
                               findings=[{"rule": "CONTEXT_SHELL_FROM_PIPE", "score": 35,
                                          "detail": f"started by {event.get('comm')}"}],
                               lineage=self._lineage(int(event.get("pid") or 0)))
                continue
            if event.get("kind") != "exec_blocked":
                continue
            key = (str(event.get("reason")), str(event.get("name")))
            if now - self.guard_shown.get(key, -1e9) < 60:
                continue
            self.guard_shown[key] = now
            reason = str(event.get("reason"))
            self.log.write("exec_blocked", pid=event.get("pid"), reason=reason,
                           name=event.get("name"), filename=event.get("filename"),
                           comm=event.get("comm"))
            self.say(f"{_RED}🛡 BLOCKED by kernel{_RESET} {event.get('filename')} ({reason}) "
                     f"started by {event.get('comm')}")
            rule = {"SHELL_SOCKET": "GUARD_SHELL_SOCKET", "MEMFD": "GUARD_MEMFD",
                    "SHM": "GUARD_SHM"}.get(reason, reason)
            self._alert({"kind": "blocked", "name": f"{event.get('filename')}",
                         "reason": short_reason([rule]), "pid": event.get("pid"),
                         "details": blocked_details(event)})
            shown += 1
        return shown

    # ---------- kernel exec stream ----------
    @staticmethod
    def _excuse_own_cli(verdict: ProcessVerdict, ppid: int) -> None:
        """`aegisx off` itself stopping the service is not tampering."""
        if any(f.rule_id == "AEGISX_TAMPER" for f in verdict.findings):
            parent = read_proc(ppid)
            if parent is not None and "aegisx_api.protect.cli" in " ".join(parent.argv):
                verdict.findings = [f for f in verdict.findings if f.rule_id != "AEGISX_TAMPER"]

    # ---------- commands the kernel keeps waiting until AegisX answers ----------

    def _user_allowed(self, pid: int) -> bool:
        """Did the user let this program, or the one that started it, run?"""
        if not self.gate_allowed:
            return False
        for _ in range(16):
            if pid in self.gate_allowed:
                return True
            info = read_proc(pid)
            if info is None or info.ppid <= 1:
                return False
            pid = info.ppid
        return False

    def warm_up(self) -> None:
        """The first judgement loads rules and libraries, and once took 350 ms. Do that before
        real commands wait for an answer: one that takes too long lets them through."""
        try:
            self.inspector.inspect(ProcInfo(os.getpid(), os.getppid(), os.getuid(), 0,
                                            "/usr/bin/bash", ["bash", "-c", "true"], "/"))
        except Exception as error:
            self.say(f"warm-up skipped: {error}")

    def judge_start(self, request: Request) -> ProcessVerdict | None:
        """Worker thread: a verdict to ask the user about, or None to let the command start."""
        if not self.responder.arm or not self.popups.available or not request.argv:
            return None
        self.feeders.note(request)
        event = request.event()
        now = read_proc(request.pid)
        if BUILDER.search(Path(event.argv[0]).name):  # remember what is being built, first hand
            self.builds.observe(replace(event, cwd=now.cwd if now else ""))
        if self._user_allowed(request.pid):
            return None
        info = ProcInfo(request.pid, request.ppid, request.uid, now.start_ticks if now else 0,
                        event.executable, list(event.argv), now.cwd if now else "")
        with self._judge_lock:
            verdict = self.inspector.inspect(info)
        self._excuse_own_cli(verdict, request.ppid)
        fed = feeding(request, self.feeders)
        known = {f.rule_id for f in verdict.findings}
        verdict.findings += [f for f in [*event_findings(event), *([fed] if fed else [])]
                             if f.rule_id not in known]
        # `gcc … && ./hello`: the main loop may be a moment behind in noting what gcc wrote.
        deadline = time.monotonic() + 0.15
        while any(f.rule_id == "PROC_EXEC_FROM_TEMP" for f in verdict.findings):
            verdict.findings = self.builds.soften(verdict.exe, verdict.findings)
            if time.monotonic() > deadline:
                break
            time.sleep(0.01)
        verdict.findings.sort(key=lambda f: -f.score)
        if verdict.score < self.config.notify_threshold:
            return None
        key = _same_start(request, verdict)
        if time.monotonic() - self.gate_remembered.get(key, -1e9) < GATE_REMEMBER:
            self.gate_allowed[request.pid] = time.monotonic()
            return None
        return verdict

    def drain_gate(self) -> int:
        """Main loop: ask about held commands, forget those that ended, answer for the absent."""
        if self.gate is None:
            return 0
        handled = 0
        while True:
            try:
                request, verdict = self.gate.held.get_nowait()
            except queue.Empty:
                break
            handled += 1
            critical = verdict.score >= self.config.freeze_threshold
            self.gate_waiting[request.id] = (
                request, verdict,
                time.monotonic() + (GATE_WAIT_CRITICAL if critical else GATE_WAIT))
            self.counts["processes_flagged"] += 1
            lineage = self._lineage(request.pid)
            rules = [f.rule_id for f in verdict.findings]
            self.log.write("exec_held", pid=request.pid, command=verdict.command[:400],
                           score=verdict.score, lineage=lineage,
                           findings=[{"rule": f.rule_id, "score": f.score, "detail": f.detail}
                                     for f in verdict.findings])
            self.say(f"{_RED}⏳ HELD before start{_RESET} pid={request.pid} "
                     f"score={verdict.score} {rules[0]}  {verdict.command[:90]}")
            shown = self._alert({
                "kind": "waiting", "gate_id": request.id, "pid": request.pid,
                "command": verdict.command, "score": verdict.score, "rules": sorted(rules),
                "name": program_name(verdict), "reason": short_reason(rules),
                "details": process_details(verdict, frozen=False, waiting=True, chain=lineage)})
            if not shown:
                self._settle_waiting(request.id, not critical, "no_popup")
        while True:
            try:
                gone = self.gate.gone.get_nowait()
            except queue.Empty:
                break
            entry = self.gate_waiting.pop(gone, None)
            if entry is not None:
                self.log.write("exec_abandoned", pid=entry[0].pid, command=entry[1].command[:400])
        now = time.monotonic()
        for request_id, (_request, verdict, until) in list(self.gate_waiting.items()):
            if not self.gate.connected:
                self.gate_waiting.pop(request_id)  # the gate has settled it by itself
            elif now >= until:
                self._settle_waiting(request_id, verdict.score < self.config.freeze_threshold,
                                     "nobody_answered")
        self.popups.withdraw_where(lambda ctx: ctx.get("kind") == "waiting"
                                   and ctx.get("gate_id") not in self.gate_waiting)
        for pid, when in list(self.gate_allowed.items()):
            if now - when > 60 and read_proc(pid) is None:
                del self.gate_allowed[pid]
        return handled

    def _settle_waiting(self, request_id: int, allow: bool, by: str) -> None:
        entry = self.gate_waiting.pop(request_id, None)
        if entry is None or self.gate is None:
            return
        request, verdict, _until = entry
        now = time.monotonic()
        if allow:
            self.gate_allowed[request.pid] = now
            if by == "user":
                self.gate_remembered[_same_start(request, verdict)] = now
        sent = self.gate.answer(request_id, "allow" if allow else "deny")
        self.log.write("exec_allowed" if allow else "exec_refused", pid=request.pid, by=by,
                       command=verdict.command[:400], score=verdict.score, delivered=sent)
        self.say(f"{'allowed' if allow else 'refused'} by {by}: {verdict.command[:90]}")

    def _answer_waiting(self, ctx: dict[str, object], action: str) -> None:
        request_id = _int(ctx, "gate_id")
        if request_id not in self.gate_waiting:
            return
        if action in ("allow", "deny", "closed"):
            self._settle_waiting(request_id, action == "allow", "user")
        elif action in ("default", "details"):
            self._open_details(ctx)
        else:
            self._alert(ctx)

    def pause_at_once(self, event: ExecEvent) -> bool:
        """Reader-thread reflex: stop a critical command line NOW; the main loop, which may
        be showing a popup or scanning a download, confirms and explains it afterwards
        (or releases it: `release_unconfirmed`)."""
        if not self.responder.arm or not event.argv or event.pid == os.getpid():
            return False
        if os.geteuid() not in (0, event.uid):
            return False
        info = read_proc(event.pid)
        if info is None or not _same_program(info, event):
            return False
        if self._user_allowed(event.pid):
            return False
        findings = behavior_findings(self.engine, info, self.inspector.boot_epoch)
        findings += trait_findings(info) + stdio_socket_findings(info)
        if max((f.score for f in findings if f.source != "code"), default=0) \
                < self.config.freeze_threshold or self.responder.is_protected(event.pid):
            return False
        try:
            os.kill(event.pid, signal.SIGSTOP)
        except OSError:
            return False
        self.fast_paused[event.pid] = pause_children(event.pid)
        return True

    def release_unconfirmed(self, event: ExecEvent) -> None:
        """Undo a reflex pause the full look did not turn into a recorded, askable one:
        nothing may stay stopped without the user being told."""
        family = self.fast_paused.pop(event.pid, None)
        if family is not None and str(event.pid) not in self.frozen.load():
            for pid in (*(child for child, _ in family), event.pid):
                _signal_quietly(pid, signal.SIGCONT)

    def handle_exec(self, event: ExecEvent) -> None:
        """One program start reported by the eBPF helper (even if it already exited)."""
        if event.pid == os.getpid() or not event.argv:
            return
        self.lineage_cache[event.pid] = (event.ppid, " ".join(event.argv)[:80])
        if len(self.lineage_cache) > 20000:
            for stale in list(self.lineage_cache)[:5000]:
                del self.lineage_cache[stale]
        info = read_proc(event.pid)
        if info is None or not _same_program(info, event):
            ticks = int(event.start_boottime_ns * _CLK_TCK // 1_000_000_000)
            info = ProcInfo(event.pid, event.ppid, event.uid, ticks,
                            event.exe_real or event.executable, list(event.argv), event.cwd)
        self.seen_procs.add(info.key)
        self.builds.observe(event)
        verdict = self.inspector.inspect(info)
        verdict.findings = self.builds.soften(verdict.exe, verdict.findings)
        self._excuse_own_cli(verdict, event.ppid)
        for target, finding in self._pipeline(event, info):
            if target is info:
                verdict.findings.append(finding)
            else:
                other = self.inspector.inspect(target)
                other.findings.append(finding)
                other.findings = self.chain.observe(
                    replace(event, pid=target.pid, ppid=target.ppid, argv=tuple(target.argv),
                            executable=target.exe_raw), other.findings)
                other.findings.sort(key=lambda f: -f.score)
                self.handle_process(other, origin="exec-stream")
        known = {f.rule_id for f in verdict.findings}
        verdict.findings += [f for f in event_findings(event) if f.rule_id not in known]
        verdict.findings = self.chain.observe(event, verdict.findings)
        verdict.findings.sort(key=lambda f: -f.score)
        self.handle_process(verdict, origin="exec-stream")

    def _pipeline(self, event: ExecEvent, info: ProcInfo) -> list[tuple[ProcInfo, Finding]]:
        """`… | base64 -d | sh`, `curl … | sh`: a bare shell started alongside a decoder or
        downloader by the same parent, within a moment — the pipeline, seen from outside."""
        now = event.event_monotonic
        siblings = [x for x in self.recent_execs.get(event.ppid, []) if now - x[0] < 3.0]
        out: list[tuple[ProcInfo, Finding]] = []
        if is_bare_shell(event.argv):
            for _t, pid, argv in siblings:
                fed = pipe_feeder(argv)
                if fed and pid != event.pid:
                    out.append((info, Finding(fed[0], fed[1], "behavior",
                                              f"{' '.join(argv)[:100]} | {' '.join(event.argv)}")))
                    break
        else:
            fed = pipe_feeder(event.argv)
            if fed:
                for _t, pid, argv in siblings:
                    if is_bare_shell(argv) and pid != event.pid:
                        shell = read_proc(pid) or ProcInfo(pid, event.ppid, event.uid, -1,
                                                           "/usr/bin/" + argv[0].rsplit("/", 1)[-1],
                                                           list(argv), "")
                        pipe = f"{' '.join(event.argv)[:100]} | {' '.join(argv)}"
                        out.append((shell, Finding(fed[0], fed[1], "behavior", pipe)))
                        break
        # Typed one by one: `curl … -o /tmp/x` then `chmod +x /tmp/x` (then `/tmp/x`).
        name = Path(event.argv[0]).name
        if name in ("curl", "wget"):
            words = list(event.argv)
            for i, arg in enumerate(words[:-1]):
                if arg in ("-o", "-O", "--output", "--output-document") and \
                        words[i + 1].startswith(_TEMP_PREFIXES):
                    self.recent_downloads[(event.ppid, words[i + 1])] = now
        elif name == "chmod" and any("+x" in a or re.fullmatch(r"[0-7]?[157][0-7]{2}", a)
                                     for a in event.argv[1:]):
            for target in event.argv[1:]:
                seen = self.recent_downloads.get((event.ppid, target))
                if seen is not None and now - seen < 60:
                    out.append((info, Finding("DOWNLOAD_CHMOD_EXEC", 75, "behavior",
                                              f"downloaded {target}, now making it executable")))
                    break
        if len(self.recent_downloads) > 1000:
            self.recent_downloads.clear()
        # `tar cz ~/.ssh | nc host port`: a secret read next to a network sender.
        if Path(event.argv[0]).name in _SENDERS:
            for _t, pid, argv in siblings:
                if pid != event.pid and any(_SECRET_ARG.search(a) for a in argv[1:]):
                    pipe = f"{' '.join(argv)[:80]} | {' '.join(event.argv)[:60]}"
                    out.append((info, Finding("CRED_EXFIL", 85, "behavior", pipe)))
                    break
        elif any(_SECRET_ARG.search(a) for a in event.argv[1:]):
            for _t, pid, argv in siblings:
                if pid != event.pid and Path(argv[0]).name in _SENDERS:
                    sender = read_proc(pid) or ProcInfo(pid, event.ppid, event.uid, -1,
                                                        "/usr/bin/" + Path(argv[0]).name,
                                                        list(argv), "")
                    pipe = f"{' '.join(event.argv)[:80]} | {' '.join(argv)[:60]}"
                    out.append((sender, Finding("CRED_EXFIL", 85, "behavior", pipe)))
                    break
        siblings.append((now, event.pid, event.argv))
        self.recent_execs[event.ppid] = siblings[-32:]
        if len(self.recent_execs) > 4096:
            self.recent_execs = {k: v for k, v in self.recent_execs.items()
                                 if v and now - v[-1][0] < 3.0}
        return out

    def drain_exec_stream(self, limit: int = 2000) -> int:
        stream = self.exec_stream
        if stream is None:
            return 0
        handled = 0
        while handled < limit:
            try:
                event = stream.events.get_nowait()
            except queue.Empty:
                break
            handled += 1
            try:
                self.handle_exec(event)
            except Exception as error:  # one odd event must never stop protection
                self.say(f"exec event skipped: {error}")
                self._internal_error(error)
            finally:
                self.release_unconfirmed(event)
        if stream.error and not stream.running and handled == 0:
            self.say(f"{_YEL}eBPF exec stream stopped ({stream.error}); restarting{_RESET}")
            self.log.write("exec_stream_lost", error=stream.error)
            stream.close()
            self.exec_stream = None
            self.exec_stream_retry = time.monotonic() + 2
        return handled

    def _internal_error(self, error: Exception) -> None:
        """A failing rule means missed attacks: put it on record, once per kind of failure."""
        key = f"{type(error).__name__}: {error}"[:200]
        if key not in self.internal_errors and len(self.internal_errors) < 100:
            self.internal_errors.add(key)
            self.log.write("internal_error", error=key)

    def ensure_exec_stream(self) -> None:
        """Keep the real-time view alive: a lost helper is restarted (backing off)."""
        if self.exec_stream is not None or not self.config.use_ebpf:
            return
        if time.monotonic() < self.exec_stream_retry:
            return
        stream = ExecStream(react=self.pause_at_once, undo=self.release_unconfirmed,
                            on_fork=self.chain.fork)
        if helper_usable() and stream.start():
            self.exec_stream = stream
            self.exec_stream_failures = 0
            self.say("eBPF exec stream (re)started")
            self.log.write("exec_stream_started")
        else:
            self.exec_stream_failures += 1
            self.exec_stream_retry = time.monotonic() + min(300, 2 ** self.exec_stream_failures)

    def check_new_processes(self) -> int:
        new = 0
        me = os.getpid()
        for pid in list_pids():
            if pid == me:
                continue
            info = read_proc(pid)
            if info is None or info.key in self.seen_procs:
                continue
            self.seen_procs.add(info.key)
            new += 1
            self.handle_process(self.inspector.inspect(info), origin="new-process")
            if Path(info.argv[0]).name in _WATCH_YOUNG:
                self.young[info.key] = time.monotonic()
        # A shell may connect, and netcat may start listening, after we first saw it:
        # look again at young shells/network tools for their first ~20 seconds.
        cutoff = time.monotonic() - 20
        for key, first_seen in list(self.young.items()):
            if first_seen < cutoff:
                del self.young[key]
                continue
            info = read_proc(key[0])
            if info is None or info.key != key:
                del self.young[key]
                continue
            self.handle_process(self.inspector.inspect(info), origin="young-recheck")
        return new

    def full_sweep(self, origin: str = "sweep") -> list[ProcessVerdict]:
        verdicts = self.inspector.sweep()
        live = set()
        for pid in list_pids():
            info = read_proc(pid)
            if info is not None:
                live.add(info.key)
        self.seen_procs = live | {v.key for v in verdicts}
        self.counts["processes_inspected"] += max(0, len(live) - len(verdicts))
        for verdict in verdicts:
            self.handle_process(verdict, origin=origin)
        self.counts["sweeps"] += 1
        return verdicts

    # ---------- alerts and decisions ----------
    # kind -> (notification title, question, buttons, dialog choices [primary, secondary, later])
    _ALERTS: ClassVar[dict[str, tuple[str, str, dict[str, str], list[dialogs.Choice]]]] = {
        "waiting": (
            "🛑 AegisX đang giữ một lệnh đáng ngờ",
            "Lệnh CHƯA chạy, đang chờ bạn. Cho chạy hay chặn?",
            {"deny": "Chặn", "allow": "Cho chạy"},
            [dialogs.Choice("deny", "Chặn, không cho chạy"),
             dialogs.Choice("allow", "Cho chạy (tôi biết lệnh này)"),
             dialogs.Choice("later", "Quay lại thông báo")],
        ),
        "held": (
            "⚠ File tải về có dấu hiệu lạ — đã tạm giữ",
            "Bạn muốn giữ lại hay xoá file này?",
            {"keep": "Giữ lại", "delete": "Xoá"},
            [dialogs.Choice("delete", "Xoá file (vào Thùng rác)"),
             dialogs.Choice("keep", "Giữ lại file (tôi tin nó)"),
             dialogs.Choice("later", "Để sau")],
        ),
        "file": (
            "⚠ File tải về có dấu hiệu lạ",
            "Bạn muốn tạm giữ file này không?",
            {"quarantine": "Tạm giữ", "trust": "Tin cậy"},
            [dialogs.Choice("quarantine", "Tạm giữ file"),
             dialogs.Choice("trust", "Tin cậy file này"),
             dialogs.Choice("later", "Để sau")],
        ),
        "frozen": (
            "🛑 Đã tạm dừng một chương trình nguy hiểm",
            "Chương trình đang đứng yên (chưa bị tắt). Thả ra hay kết thúc?",
            {"release": "Thả ra", "kill": "Kết thúc"},
            [dialogs.Choice("kill", "Kết thúc chương trình"),
             dialogs.Choice("release", "Thả ra (tôi tin nó)"),
             dialogs.Choice("later", "Để tạm dừng")],
        ),
        "process": (
            "⚠ Chương trình có hành vi lạ",
            "Bạn muốn tạm dừng hay kết thúc nó?",
            {"freeze": "Tạm dừng", "kill": "Kết thúc"},
            [dialogs.Choice("freeze", "Tạm dừng"),
             dialogs.Choice("kill", "Kết thúc chương trình"),
             dialogs.Choice("later", "Bỏ qua")],
        ),
        "persist": (
            "⚠ Phát hiện mục tự chạy đáng ngờ",
            "Gỡ bỏ để nó không tự chạy lại nữa?",
            {"remove": "Gỡ bỏ", "keep": "Giữ lại"},
            [dialogs.Choice("remove", "Gỡ bỏ (khuyên dùng)"),
             dialogs.Choice("keep", "Giữ lại (tôi tự tạo)"),
             dialogs.Choice("later", "Để sau")],
        ),
        "blocked": (
            "🛡 AegisX đã CHẶN không cho chạy",
            "Chương trình bị kernel từ chối trước khi kịp chạy — bấm để xem chi tiết.",
            {},
            [dialogs.Choice("later", "Đóng")],
        ),
        "process-done": (
            "⚠ Vừa có một lệnh đáng ngờ chạy trên máy",
            "Nó đã chạy xong nên không còn gì để dừng — bấm để xem nó đã làm gì.",
            {},
            [dialogs.Choice("later", "Đóng")],
        ),
        "process-info": (
            "⚠ Chương trình có hành vi lạ",
            "AegisX không có quyền can thiệp tiến trình này — bấm để xem chi tiết.",
            {},
            [dialogs.Choice("later", "Đóng")],
        ),
    }

    def _alert(self, ctx: dict[str, object], *, with_details: bool = True) -> bool:
        title, question, buttons, _choices = self._ALERTS[str(ctx["kind"])]
        actions: dict[str, str] = {}
        if with_details:
            # "default" = clicking the notification itself; most desktops do not draw it.
            actions = {"default": "Xem chi tiết", "details": "Xem chi tiết"}
        actions.update(buttons)
        body = f"{ctx.get('name')}\n{ctx.get('reason')}\n{question}"
        if ctx.get("kind") in ("process", "frozen", "process-info", "process-done", "blocked",
                               "waiting"):
            body = f"{ctx.get('name')} (pid {ctx.get('pid')})\n{ctx.get('reason')}\n{question}"
        return self.popups.show(title, body, actions=actions, context=ctx)

    def replace_ended(self) -> None:
        """A question about a program that has since ended is moot: take its buttons away, and
        say that it finished instead of letting the user press "Kết thúc" on nothing."""
        ended: list[dict[str, object]] = []
        moot = self._moot(set(self.frozen.live()))

        def stale(ctx: dict[str, object]) -> bool:
            if ctx.get("kind") == "waiting" or not moot(ctx):
                return False
            if ctx.get("kind") == "process":
                ended.append(ctx)
            return True

        self.popups.withdraw_where(stale)
        for ctx in ended:
            self._alert({**ctx, "kind": "process-done", "details": str(
                ctx.get("details", "")).replace(
                    "AegisX <b>chưa can thiệp</b> — chương trình vẫn đang chạy.",
                    "Chương trình này <b>đã tự chạy xong</b>, không còn gì để dừng.")})

    def _moot(self, paused: set[int]) -> Callable[[dict[str, object]], bool]:
        """A question nobody can act on any more: its program exited, or a paused
        program was released/ended from elsewhere (e.g. `aegisx thaw`)."""
        def moot(ctx: dict[str, object]) -> bool:
            if self._process_gone(ctx):
                return True
            return ctx.get("kind") == "frozen" and ctx.get("pid") not in paused
        return moot

    @staticmethod
    def _process_gone(ctx: dict[str, object]) -> bool:
        if ctx.get("kind") not in ("frozen", "process", "process-info"):
            return False
        try:
            return not same_process(_int(ctx, "pid"), _int(ctx, "start_ticks"))
        except (TypeError, ValueError):
            return False

    def _popup_shown(self, notification_id: int, ctx: dict[str, object]) -> None:
        if ctx.get("kind") == "noted":
            return  # a notice, not a question; the observation itself is already on record
        self.log.write("asked_user", notification=notification_id, about=ctx.get("kind"),
                       pid=ctx.get("pid"), id=ctx.get("id"), name=ctx.get("name"))

    def _open_details(self, ctx: dict[str, object]) -> None:
        title, _question, _buttons, choices = self._ALERTS[str(ctx["kind"])]
        has_dialog = dialogs.available_backend() is not None

        def answered(key: str | None) -> None:
            if key is None and not has_dialog and len(choices) > 1:
                key = "reshow"  # details went to the browser: bring the buttons back
            self.popups.answers.put(PopupAnswer(key or "later", ctx))

        dialogs.ask_async(f"AegisX — {title}", str(ctx.get("details", "")), choices, answered,
                          asker=self.asker)

    def _kill(self, pid: int, ticks: int) -> str:
        if not same_process(pid, ticks):
            return "gone"
        if self.responder.is_protected(pid):
            return "protected"
        try:
            os.kill(pid, signal.SIGKILL)
            try:
                os.kill(pid, signal.SIGCONT)
            except ProcessLookupError:
                pass
        except ProcessLookupError:
            return "gone"
        except PermissionError:
            return "permission-denied"
        return "killed"

    def handle_answer(self, answer: PopupAnswer) -> None:
        ctx = answer.context
        kind, action = ctx.get("kind"), answer.action
        if kind == "waiting":
            self._answer_waiting(ctx, action)
            return
        if action in ("dismiss", "later"):
            return
        if action in ("default", "details"):
            self._open_details(ctx)
            return
        if action == "reshow":
            self._alert(ctx, with_details=False)
            return
        if kind == "frozen" and action in ("release", "kill"):
            pid = _int(ctx, "pid")
            result = thaw_process(pid, store=self.frozen, kill=action == "kill")
            self.responder.frozen.pop(pid, None)
            self.say(f"user chose {action} for pid {pid}: {result}")
        elif kind == "process" and action == "kill":
            pid = _int(ctx, "pid")
            result = self._kill(pid, _int(ctx, "start_ticks"))
            ended = result == "killed"
            self.log.write("killed_by_user" if ended else "kill_failed", pid=pid,
                           command=str(ctx.get("command"))[:400], result=result)
            if not ended:  # never let the user believe something was stopped when it was not
                self.popups.show(
                    "AegisX không kịp kết thúc chương trình",
                    f"{ctx.get('name')} (pid {pid})\n" + (
                        "Nó đã tự chạy xong trước khi bạn bấm. Hãy xem lại lệnh đó đã làm gì."
                        if result == "gone" else "Hệ thống không cho phép AegisX dừng nó."),
                    urgency="normal", context={"kind": "noted", "pid": pid})
            self.say(f"user ended pid {pid}: {result}")
        elif kind == "process" and action == "freeze":
            pid, ticks = _int(ctx, "pid"), _int(ctx, "start_ticks")
            if not same_process(pid, ticks) or self.responder.is_protected(pid):
                self.say(f"cannot pause pid {pid} (gone or protected)")
                return
            if self.responder.freeze(pid, str(ctx.get("command", "")), _int(ctx, "score")):
                self.frozen.add(pid, ticks, str(ctx.get("command", "")),
                                _int(ctx, "score"), _strs(ctx, "rules"), pause_children(pid))
                self.counts["frozen"] += 1
                self.log.write("frozen_by_user", pid=pid, command=str(ctx.get("command"))[:400])
                self.say(f"{_RED}⏸ paused pid {pid} on user request{_RESET}")
                # A paused program needs a way out: ask release / end from now on.
                details = str(ctx.get("details", "")).replace(
                    "AegisX <b>chưa can thiệp</b> — chương trình vẫn đang chạy.",
                    "<b>Bạn đã TẠM DỪNG chương trình này</b> (chưa tắt).")
                self._alert({**ctx, "kind": "frozen", "details": details})
        elif kind == "held" and action in ("keep", "delete"):
            try:
                entry = self.quarantine.get(str(ctx["id"]))
                if action == "keep":
                    self.trust.add(entry.sha256, entry.original_path)
                    dest = self.quarantine.restore(entry.id)
                    self.log.write("file_restored", id=entry.id, path=str(dest),
                                   sha256=entry.sha256)
                    self.say(f"user kept {dest} (trusted from now on)")
                else:
                    dest = self.quarantine.trash(entry.id)
                    self.log.write("file_trashed", id=entry.id, path=entry.original_path,
                                   trash=str(dest), sha256=entry.sha256)
                    self.say(f"user deleted {entry.original_path} (moved to the Trash)")
            except (KeyError, OSError, ValueError) as error:
                self.say(f"could not {action} held file: {error}")
        elif kind == "file" and action == "quarantine":
            path = str(ctx["path"])
            try:
                if sha256_file(path) != ctx["sha256"]:
                    self.say(f"{path} changed since the scan; rescanning instead")
                    self.handle_file(path)
                    return
                entry = self.quarantine.add(path, sha256=str(ctx["sha256"]),
                                            score=_int(ctx, "score"),
                                            severity=str(ctx["severity"]),
                                            rules=_strs(ctx, "rules"))
            except (OSError, ValueError) as error:
                self.say(f"quarantine failed: {error}")
                return
            self.counts["quarantined"] += 1
            self.log.write("file_quarantined", path=path, origin="user", id=entry.id,
                           score=entry.score, rules=entry.rules, sha256=entry.sha256)
            self.say(f"{_RED}⛔ held on user request{_RESET} {path} ({entry.id})")
        elif kind == "file" and action == "trust":
            self.trust.add(str(ctx["sha256"]), str(ctx.get("path", "")))
            self.log.write("file_trusted", path=ctx.get("path"), sha256=ctx["sha256"])
        elif kind == "persist" and action in ("remove", "keep"):
            item = self.persistence.items.get(str(ctx["key"]))
            if item is None:
                return
            if action == "keep":
                self.persistence.keep(item.key)
                self.log.write("persistence_kept", where=item.where, path=item.path,
                               entry=item.entry[:300])
                self.say(f"user kept {item.where} entry: {item.entry[:80]}")
            else:
                result = self.persistence.remove(item)
                self.log.write("persistence_removed", where=item.where, path=item.path,
                               entry=item.entry[:300], result=result)
                self.say(f"user removed {item.where} entry: {result}")

    def check_persistence(self) -> int:
        found = self.persistence.check()
        for item in found:
            self.handle_persist(item)
        return len(found)

    def handle_persist(self, item: PersistItem) -> None:
        top = item.findings[0]
        self._dirty = True
        self.log.write("persistence_flagged", where=item.where, path=item.path,
                       entry=item.entry[:300], score=item.score,
                       findings=[{"rule": f.rule_id, "score": f.score, "detail": f.detail}
                                 for f in item.findings])
        self.say(f"{_YEL}⚠ PERSISTENCE{_RESET} {item.where} score={item.score} "
                 f"{top.rule_id}  {item.entry[:90]}")
        label = {"crontab": "crontab", "autostart": "tự chạy khi đăng nhập",
                 "systemd": "dịch vụ systemd", "shellrc": Path(item.path).name,
                 "ssh_keys": "khoá SSH mới"}[item.where]
        self._alert({
            "kind": "persist", "key": item.key, "name": f"{label}: {item.entry[:70]}",
            "reason": short_reason(f.rule_id for f in item.findings), "score": item.score,
            "details": persist_details(item),
        })

    def reraise_pending(self, max_files: int = 5) -> int:
        """At start-up, ask again about decisions still open from an earlier run:
        programs still paused, and the newest files still held."""
        count = 0
        for pid, entry in sorted(self.frozen.live().items()):
            self._alert({
                "kind": "frozen", "pid": pid, "start_ticks": entry.get("start_ticks"),
                "command": entry.get("command"), "score": entry.get("score"),
                "rules": entry.get("rules") or [], "name": str(entry.get("command", ""))[:40],
                "reason": short_reason(str(r) for r in entry.get("rules") or []),  # type: ignore[attr-defined]
                "details": frozen_details(pid, entry),
            })
            count += 1
        held = sorted(self.quarantine.entries(), key=lambda e: e.quarantined_at)
        for item in held[-max_files:]:
            try:
                data = self.quarantine.payload(item).read_bytes()
            except OSError:
                continue
            report = scan_bytes(data, item.original_path, engine=self.engine)
            if not report.hits:
                continue
            self._alert(self._held_context(item.id, item.original_path, report))
            count += 1
        return count

    # ---------- status ----------
    def write_status(self) -> None:
        status = {
            "pid": os.getpid(), "started_at": self.started_at, "phase": self.phase,
            "heartbeat": datetime.now(UTC).isoformat(), "mode": self.config.mode,
            "download_action": self.config.download_action,
            "thresholds": {"notify": self.config.notify_threshold,
                           "quarantine": self.config.quarantine_threshold,
                           "freeze": self.config.freeze_threshold},
            "watching": self.watcher.watched()[:50] if self.watcher else [],
            "watch_count": self.watcher.watch_count if self.watcher else 0,
            "desktop_popups": self.popups.available, "counts": self.counts,
            "exec_source": "ebpf" if self.exec_stream is not None else "polling",
            "exec_guard": _guard_status(),
            "exec_gate": {"connected": self.gate is not None and self.gate.connected,
                          "slow": self.gate.slow if self.gate is not None else 0,
                          "waiting": len(self.gate_waiting)},
            "euid": os.geteuid(),
        }
        try:
            path = status_path()
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(".tmp")
            tmp.write_text(json.dumps(status, indent=2), encoding="utf-8")
            tmp.replace(path)
        except OSError:
            pass

    def stop(self, *_args: object) -> None:
        """First SIGTERM/SIGINT: finish the current step, then exit cleanly. A second
        one interrupts whatever is running (the `finally` cleanup still runs), so the
        daemon can never be left unkillable short of SIGKILL."""
        if self._stop:
            raise KeyboardInterrupt
        self._stop = True

    # ---------- main loop ----------
    def run(self, *, max_seconds: float | None = None) -> int:
        cfg = self.config
        # The reader thread must get in while the main loop computes: with Python's default
        # 5 ms turns it can miss a program that lives for 1 ms.
        sys.setswitchinterval(0.0005)
        if cfg.use_ebpf and helper_usable():
            stream = ExecStream(react=self.pause_at_once, undo=self.release_unconfirmed,
                                on_fork=self.chain.fork)
            if stream.start():
                self.exec_stream = stream
            else:
                self.say(f"{_YEL}eBPF exec stream unavailable ({stream.error}); "
                         f"polling only{_RESET}")
        self.watcher = InotifyWatcher()
        for root in cfg.watch_dirs:
            if os.path.isdir(root):
                self.watcher.add_tree(root, cfg.watch_depth)
        for root in cfg.temp_dirs:
            if os.path.isdir(root):
                self.watcher.add_tree(root, 0)
        pause = (f"{_RED}tự tạm dừng khi điểm ≥ {cfg.freeze_threshold}, rồi hỏi{_RESET}"
                 if cfg.mode == "freeze" else "không tự tạm dừng, chỉ hỏi")
        hold = ("tạm giữ rồi hỏi" if cfg.download_action == "quarantine" else "chỉ hỏi")
        print(f"{_BOLD}AegisX Protect{_RESET} — chương trình: {pause}", flush=True)
        print(f"{_DIM}  file tải về: {hold} khi điểm ≥ {cfg.notify_threshold} "
              f"(thư mục tạm: ≥ {cfg.quarantine_threshold}); đang theo dõi "
              f"{self.watcher.watch_count} thư mục "
              f"({', '.join(cfg.watch_dirs + cfg.temp_dirs) or 'none'}){_RESET}", flush=True)
        src = ("eBPF thời gian thực (thấy cả lệnh chạy 1 ms)" if self.exec_stream is not None
               else f"quét /proc mỗi {cfg.process_interval:g} s")
        print(f"{_DIM}  theo dõi chương trình: {src}{_RESET}", flush=True)
        print(f"{_DIM}  hỏi qua: {'popup desktop + ' if self.popups.available else ''}"
              f"nhật ký → {self.log.path}{_RESET}", flush=True)
        self.log.write("started", mode=cfg.mode, watch=cfg.watch_dirs + cfg.temp_dirs)

        self.write_status()  # "starting": status shows it before the first sweep ends
        flagged = self.full_sweep(origin="startup-sweep")
        self.say(f"startup: {len(self.seen_procs)} processes checked, "
                 f"{len(flagged)} with findings")
        if cfg.initial_scan_hours > 0:
            n = self.initial_file_scan()
            self.say(f"startup: {n} recent file(s) in download folders checked")
        persist = self.check_persistence()
        self.say(f"startup: persistence checked (crontab, autostart, systemd user, shell rc): "
                 f"{persist} suspicious")
        self.phase = "running"
        pending = self.reraise_pending()
        if pending:
            self.say(f"startup: re-asked about {pending} decision(s) still open")
        self.write_status()

        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, self.stop)
        deadline = time.monotonic() + max_seconds if max_seconds else None
        next_proc = time.monotonic()
        next_sweep = time.monotonic() + cfg.full_sweep_minutes * 60
        next_status = time.monotonic() + 10
        next_persist = time.monotonic() + 15
        next_moot = 0.0
        self.gate = GateClient(self.judge_start)
        self.warm_up()
        self.gate.start()
        try:
            while not self._stop:
                now = time.monotonic()
                if deadline is not None and now >= deadline:
                    break
                timeout = max(0.0, min(next_proc, next_status) - now)
                try:
                    fds = [self.watcher.fd]
                    if self.exec_stream is not None:
                        fds.append(self.exec_stream.wake_r)
                    fds.append(self.gate.wake_r)
                    ready, _, _ = select.select(fds, [], [], min(timeout, 1.0))
                except InterruptedError:
                    ready = []
                if self.watcher.fd in ready:
                    for path in list(self.watcher.read()):
                        self.handle_file(path)
                if self.exec_stream is not None:
                    self.exec_stream.clear_wake()
                self.gate.clear_wake()
                self.drain_gate()
                self.drain_exec_stream()
                self.ensure_exec_stream()
                self.poll_guard()
                while True:
                    try:
                        self.handle_answer(self.popups.answers.get_nowait())
                    except queue.Empty:
                        break
                now = time.monotonic()
                if now >= next_proc:
                    self.check_new_processes()
                    next_proc = now + cfg.process_interval
                if now >= next_persist:
                    self.check_persistence()
                    next_persist = now + 15
                if now >= next_sweep:
                    self.full_sweep()
                    next_sweep = now + cfg.full_sweep_minutes * 60
                if now >= next_status or self._dirty:
                    self._dirty = False
                    self.write_status()
                    next_status = now + 10
                if self.popups.open and now >= next_moot:
                    next_moot = now + 1
                    self.replace_ended()
        finally:
            self.gate.close()  # what still waits: critical is refused, the rest may start
            if self.exec_stream is not None:
                self.exec_stream.close()
                self.drain_exec_stream()  # confirm or release every reflex pause
            closed = self.popups.close_all() + dialogs.close_all()
            if closed:
                self.say(f"closed {closed} unanswered popup(s); they will be asked again "
                         "at the next start")
            self.watcher.close()
            self.log.write("stopped", counts=self.counts)
            self.write_status()
            still = self.frozen.live() if self.remind_frozen else {}
            print(f"\n{_BOLD}AegisX Protect stopped.{_RESET} {self.counts}", flush=True)
            if still:
                print(f"{_YEL}{len(still)} process(es) remain frozen — release with "
                      f"`aegisx thaw PID` or end with `aegisx thaw PID --kill`.{_RESET}")
        return 0
