"""Reversible active response: FREEZE a process, never (yet) kill it.

AegisX's first blocking capability is deliberately conservative. Instead of an
irreversible SIGKILL, a high-confidence detection can FREEZE the process with
SIGSTOP — fully reversible with SIGCONT — so a false action is undone, not fatal.

Three safety gates:
  * Dry-run by default. Nothing is frozen unless ``arm=True``; otherwise the
    responder only reports what it *would* freeze.
  * An allowlist protects critical infrastructure (pid 1, systemd, sshd, dbus,
    the responder's own process ancestry, kernel threads) so blocking can never
    lock the operator out or stop the monitor itself.
  * Every decision is written to an audit log, and every freeze is remembered so
    it can be thawed — on request or automatically when the monitor exits.

Auto-freeze without confirmation stays off until detection accuracy is proven;
this module provides the mechanism, not an always-on kill switch.
"""

from __future__ import annotations

import json
import os
import signal
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from pathlib import Path

from aegisx_api.detection.types import DetectionResult

DEFAULT_FREEZE_THRESHOLD = 90  # only the strongest, critical behaviors
PROTECTED_NAMES = frozenset({
    "systemd", "init", "systemd-journald", "systemd-logind", "systemd-udevd",
    "dbus-daemon", "dbus-broker", "sshd", "NetworkManager", "wpa_supplicant",
    "agetty", "login", "gdm", "gdm3", "sddm", "gnome-shell", "plasmashell",
    "containerd", "dockerd", "aegisx", "aegisx-agent",
})


def _default_log() -> Path:
    state = os.environ.get("XDG_STATE_HOME") or f"{os.path.expanduser('~')}/.local/state"
    return Path(state) / "aegisx" / "response.log"


def _ancestry(pid: int) -> set[int]:
    """The chain pid → … → 1, so the responder never freezes its own lineage."""
    chain: set[int] = set()
    cur = pid
    for _ in range(64):
        if cur <= 0 or cur in chain:
            break
        chain.add(cur)
        ppid = 0
        try:
            with open(f"/proc/{cur}/status", encoding="ascii", errors="replace") as fh:
                for line in fh:
                    if line.startswith("PPid:"):
                        ppid = int(line.split()[1])
                        break
        except OSError:
            break
        cur = ppid
    return chain


def _proc_name(pid: int) -> str:
    try:
        return Path(os.readlink(f"/proc/{pid}/exe")).name.removesuffix(" (deleted)")
    except OSError:
        return ""


def proc_state(pid: int) -> str:
    """Single-letter process state from /proc (R running, S sleeping, T stopped)."""
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii", errors="replace") as fh:
            return fh.read().rpartition(")")[2].split()[0]
    except OSError:
        return "?"


class Responder:
    """Decides whether to freeze a flagged process, and can thaw it again."""

    def __init__(
        self,
        *,
        arm: bool = False,
        threshold: int = DEFAULT_FREEZE_THRESHOLD,
        log_path: Path | None = None,
        protected_names: Iterable[str] = PROTECTED_NAMES,
        self_pid: int | None = None,
        signaller: Callable[[int, int], None] = os.kill,
    ) -> None:
        self.arm = arm
        self.threshold = threshold
        self.log_path = log_path if log_path is not None else _default_log()
        self.protected_names = frozenset(protected_names)
        self._signal = signaller
        self.frozen: dict[int, str] = {}  # pid -> command (frozen by us, resumable)
        self.would_freeze = 0
        self.froze = 0
        # Never act on our own process lineage.
        self.protected_pids = _ancestry(self_pid if self_pid is not None else os.getpid())
        self.protected_pids.add(1)

    def is_protected(self, pid: int, name: str | None = None) -> bool:
        if pid <= 1 or pid in self.protected_pids:
            return True
        name = name if name is not None else _proc_name(pid)
        if not name:  # kernel thread / unreadable exe
            return True
        return name in self.protected_names

    def consider(self, pid: int, command: str, results: list[DetectionResult]) -> str | None:
        """Evaluate a detection. Returns 'frozen', 'would-freeze', 'protected', or None."""
        top = max((r.score_contribution for r in results), default=0)
        if top < self.threshold:
            return None
        name = _proc_name(pid)
        if self.is_protected(pid, name):
            self._log("protected", pid, command, top)
            return "protected"
        if not self.arm:
            self.would_freeze += 1
            self._log("would-freeze", pid, command, top)
            return "would-freeze"
        return "frozen" if self.freeze(pid, command, top) else None

    def freeze(self, pid: int, command: str = "", score: int = 0) -> bool:
        try:
            self._signal(pid, signal.SIGSTOP)
        except (ProcessLookupError, PermissionError, OSError):
            self._log("freeze-failed", pid, command, score)
            return False
        self.frozen[pid] = command
        self.froze += 1
        self._log("frozen", pid, command, score)
        return True

    def thaw(self, pid: int) -> bool:
        try:
            self._signal(pid, signal.SIGCONT)
        except (ProcessLookupError, PermissionError, OSError):
            return False
        self.frozen.pop(pid, None)
        self._log("thawed", pid, "", 0)
        return True

    def thaw_all(self) -> int:
        count = 0
        for pid in list(self.frozen):
            if self.thaw(pid):
                count += 1
        return count

    def _log(self, action: str, pid: int, command: str, score: int) -> None:
        line = json.dumps({
            "ts": datetime.now(UTC).isoformat(), "action": action, "pid": pid,
            "score": score, "armed": self.arm, "command": command[:400],
        }, ensure_ascii=False)
        try:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.log_path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except OSError:
            pass

    def summary(self) -> str:
        mode = "ARMED (đóng băng thật)" if self.arm else "dry-run (chỉ quan sát)"
        return (f"response [{mode}]: froze={self.froze}, would-freeze={self.would_freeze}, "
                f"còn đóng băng={len(self.frozen)} → {self.log_path}")
