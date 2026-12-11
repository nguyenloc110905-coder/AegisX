"""Active response: alert a human without them watching a terminal.

AegisX does not block (that waits on higher accuracy — a false kill is worse than
a missed alert). The response it *can* do safely is **notify**: when a dangerous
behavior is detected, push a desktop notification (`notify-send`, the standard
freedesktop/libnotify channel used by GNOME, KDE, etc.) so a user who never opens
the CLI still sees a popup, and append a durable line to an alert log for a record.

This is advisory only. It executes nothing, kills nothing, and changes no system
state; it just tells a person something worth looking at happened.
"""

from __future__ import annotations

import json
import os
import pwd
import shutil
import subprocess
import time
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from pathlib import Path

from aegisx_api.detection.types import DetectionResult

# Only high/critical behaviors are worth interrupting a person for. Context-only
# rules (informational/low/medium) are recorded but do not raise a popup.
DEFAULT_NOTIFY_THRESHOLD = 60

# libnotify urgency per severity band. "critical" popups persist until dismissed
# on most desktops; "normal" ones auto-expire. Nothing here maps to silent.
_URGENCY = {
    "informational": "low",
    "low": "low",
    "medium": "normal",
    "high": "critical",
    "critical": "critical",
}


def _default_log_path() -> Path:
    state = os.environ.get("XDG_STATE_HOME") or f"{os.path.expanduser('~')}/.local/state"
    return Path(state) / "aegisx" / "alerts.log"


class AlertNotifier:
    """Turns a detection into a desktop popup + an alert-log line, once per source.

    `desktop` controls the popup; it degrades to log-only when `notify-send` is
    absent or the popup call fails, so a headless or server run still records
    alerts. Deduplication stops the same process raising the same alert every poll.
    """

    def __init__(
        self,
        *,
        threshold: int = DEFAULT_NOTIFY_THRESHOLD,
        log_path: Path | None = None,
        desktop: bool = True,
        app_name: str = "AegisX",
        expire_ms: int = 0,
        dismiss_label: str | None = "Đóng",
        notify_as_uid: int | None = None,
    ) -> None:
        self.threshold = threshold
        self.app_name = app_name
        # When a root daemon raises the popup, deliver it to this user's graphical
        # session (their bus) instead of root's non-existent one. None = inherit the
        # caller's own session, which is right for a user-session process.
        self.notify_as_uid = notify_as_uid
        # 0 = stay until the user dismisses it (so an away user does not miss a
        # malware alert). >0 auto-dismisses after this many ms, for callers that
        # explicitly want transient toasts.
        self.expire_ms = max(0, expire_ms)
        # Adds an explicit button to close the alert; None omits it.
        self.dismiss_label = dismiss_label
        self._popups: list[subprocess.Popen[bytes]] = []
        self.log_path = log_path if log_path is not None else _default_log_path()
        self._notify_send = shutil.which("notify-send") if desktop else None
        self._seen: set[tuple[int, frozenset[str]]] = set()
        self.sent = 0
        self.suppressed_dupes = 0

    @property
    def desktop_available(self) -> bool:
        return self._notify_send is not None

    def notify(self, pid: int, command: str, results: Iterable[DetectionResult]) -> bool:
        """Raise one alert for `results` on `pid`. Returns True if it fired now.

        No-op (returns False) when nothing clears the threshold or this exact
        (pid, rule-set) was already alerted on.
        """
        results = list(results)
        actionable = [r for r in results if r.score_contribution >= self.threshold]
        if not actionable:
            return False

        rule_ids = frozenset(r.rule_id for r in actionable)
        key = (pid, rule_ids)
        if key in self._seen:
            self.suppressed_dupes += 1
            return False
        self._seen.add(key)

        top = max(actionable, key=lambda r: r.score_contribution)
        self._append_log(pid, command, actionable, top)
        self._popup(pid, command, top, len(actionable))
        self.sent += 1
        return True

    def notify_action(self, title: str, body: str) -> bool:
        """Pop an alert for an ACTION AegisX took (froze a process, denied a file
        open) — always, with no threshold or dedup — so a block is never silent, and
        append it to the alert log. Returns True if a desktop popup was fired."""
        self._append_action_log(title, body)
        if self._notify_send is None:
            return False
        self._raise(title, body, "critical")
        return True

    def _popup(self, pid: int, command: str, top: DetectionResult, count: int) -> None:
        if self._notify_send is None:
            return
        shown = command if len(command) <= 80 else command[:77] + "..."
        title = f"AegisX: {top.severity.upper()} behavior detected"
        extra = f" (+{count - 1} more)" if count > 1 else ""
        body = f"{top.rule_id} score={top.score_contribution}{extra}\npid {pid}: {shown}"
        self._raise(title, body, _URGENCY.get(top.severity, "normal"))

    def _raise(self, title: str, body: str, urgency: str) -> None:
        if self._notify_send is None:
            return
        # A timeout only takes effect for non-critical urgency; most desktops keep
        # "critical" until dismissed. When the caller asks for auto-dismiss, drop
        # to "normal" so the timeout is honored; the title still says CRITICAL.
        if self.expire_ms > 0 and urgency == "critical":
            urgency = "normal"
        argv = [self._notify_send, "-a", self.app_name, "-u", urgency, "-i", "security-high"]
        if self.expire_ms > 0:
            argv += ["-t", str(self.expire_ms)]
        if self.dismiss_label:
            argv += ["-A", f"dismiss={self.dismiss_label}"]
        argv += [title, body]
        # Reap any popups the user has already closed, then fire this one without
        # waiting: a persistent "-A" popup keeps notify-send alive until dismissed,
        # so blocking here would stall the monitor.
        self._popups = [p for p in self._popups if p.poll() is None]
        env, preexec = self._session_delivery()
        try:
            self._popups.append(
                subprocess.Popen(  # noqa: S603 -- fixed notify-send path + argv list, no shell
                    argv,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    env=env,
                    preexec_fn=preexec,
                )
            )
        except (OSError, ValueError):
            pass  # popup is best-effort; the alert log is the durable record

    def _session_delivery(
        self,
    ) -> tuple[dict[str, str] | None, Callable[[], None] | None]:
        """Return (env, preexec_fn) to deliver the popup to notify_as_uid's session.

        A root daemon's own session has no desktop bus, so to reach the logged-in
        user we set their bus/runtime-dir and drop to their uid for the notify-send
        child. Returns (None, None) when no target uid is set (ordinary user run).
        """
        uid = self.notify_as_uid
        if uid is None:
            return None, None
        runtime_dir = f"/run/user/{uid}"
        env = {
            **os.environ,
            "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime_dir}/bus",
            "XDG_RUNTIME_DIR": runtime_dir,
        }
        try:
            gid = pwd.getpwuid(uid).pw_gid
        except KeyError:
            gid = uid

        def _drop() -> None:  # runs in the child before exec
            os.setgid(gid)
            os.setuid(uid)

        return env, _drop

    def _append_action_log(self, title: str, body: str) -> None:
        line = json.dumps(
            {"ts": datetime.now(UTC).isoformat(), "action": "block", "title": title,
             "body": body[:512]},
            ensure_ascii=False,
        )
        try:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.log_path, "a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        except OSError:
            pass  # the console line already reported the action

    def _append_log(
        self, pid: int, command: str, results: list[DetectionResult], top: DetectionResult
    ) -> None:
        line = json.dumps(
            {
                "ts": datetime.now(UTC).isoformat(),
                "pid": pid,
                "command": command[:512],
                "max_score": top.score_contribution,
                "severity": top.severity,
                "rules": sorted(r.rule_id for r in results),
            },
            ensure_ascii=False,
        )
        try:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.log_path, "a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        except OSError:
            pass  # never let a logging failure break the monitor

    def summary(self) -> str:
        channel = "desktop+log" if self.desktop_available else "log-only (no notify-send)"
        return (
            f"alerts: {self.sent} sent, {self.suppressed_dupes} dupes suppressed "
            f"[{channel}] → {self.log_path}"
        )


def send_test(app_name: str = "AegisX") -> bool:
    """Fire one harmless sample popup so a user can confirm notifications work."""
    notify_send = shutil.which("notify-send")
    if notify_send is None:
        return False
    now = time.strftime("%H:%M:%S")
    body = f"Notifications are working — you will see alerts like this. {now}"
    try:
        subprocess.run(  # noqa: S603 -- fixed notify-send path + argv list, no shell
            [
                notify_send, "-a", app_name, "-u", "normal", "-i", "security-high",
                "AegisX response test", body,
            ],
            check=False,
            timeout=5,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return True
    except (OSError, subprocess.SubprocessError):
        return False
