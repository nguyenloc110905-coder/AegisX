"""Persistence: the places a program installs itself to run again later.

Malware that ran once wants to run again after a reboot or every minute. On a
desktop Linux account the usual places are:

* the user's crontab                       (``crontab -l``)
* XDG autostart entries                    (``~/.config/autostart/*.desktop``)
* systemd user units                       (``~/.config/systemd/user/*.service|*.timer``)
* login/shell start-up files               (``~/.bashrc``, ``~/.profile``, …)

Every command those places would run is scored with the same detection rules as
a running process, plus two facts benign software almost never shows: running
something from a temp folder (``/tmp``, ``/dev/shm``), and a Windows system
program name (``svchost``) on a Linux box — a classic disguise.

Checks are polls (cheap: a few small files and one ``crontab -l``). Existing
suspicious entries are reported once at start-up, new ones when they appear.
Undoing is reversible: a crontab or shell-file line is removed after the whole
file is backed up; an autostart entry or unit is moved into the quarantine.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from aegisx_api.detection.engine import DetectionEngine
from aegisx_api.operator.scan import _scan_lines
from aegisx_api.protect.config import config_home, state_home
from aegisx_api.protect.procscan import TEMP_PREFIXES, Finding

SHELL_RC = (".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc", ".zprofile")
WINDOWS_NAMES = frozenset({
    "svchost", "svchost.exe", "lsass", "lsass.exe", "csrss", "csrss.exe", "winlogon",
    "winlogon.exe", "explorer.exe", "rundll32", "rundll32.exe", "services.exe", "smss.exe",
    "taskhost", "taskhostw.exe", "conhost.exe", "dllhost.exe", "spoolsv.exe",
})
_ENV_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_PATH_TOKEN = re.compile(r"""(?:^|[\s'"=;|&(])(/[^\s'";|&()<>]+)""")


@dataclass
class PersistItem:
    where: str  # "crontab" | "autostart" | "systemd" | "shellrc"
    path: str   # the file, or "crontab"
    entry: str  # the line / command that would run
    findings: list[Finding] = field(default_factory=list)

    @property
    def score(self) -> int:
        return max((f.score for f in self.findings), default=0)

    @property
    def key(self) -> str:
        digest = hashlib.sha256(self.entry.encode()).hexdigest()[:16]
        return f"{self.where}:{self.path}:{digest}"


def command_findings(engine: DetectionEngine, command: str) -> list[Finding]:
    """Score one command that a persistence location would run."""
    command = command.strip()
    if not command:
        return []
    found = [Finding(h.rule_id, h.score, "persist", command[:200])
             for h in _scan_lines(engine, [command]).values()]
    for path in _PATH_TOKEN.findall(" " + command):
        if path.startswith(TEMP_PREFIXES):
            found.append(Finding("PERSIST_RUNS_FROM_TEMP", 85, "persist",
                                 f"runs {path} from a temp folder, on a schedule/at login"))
            break
    for token in re.split(r"[\s/'\"]+", command):
        if token.lower() in WINDOWS_NAMES:
            found.append(Finding("PERSIST_WINDOWS_NAME", 60, "persist",
                                 f"Windows system program name '{token}' on Linux"))
            break
    best: dict[str, Finding] = {}
    for item in found:
        if item.rule_id not in best or item.score > best[item.rule_id].score:
            best[item.rule_id] = item
    return sorted(best.values(), key=lambda f: -f.score)


def cron_command(line: str) -> str | None:
    """The command part of one crontab line, or None for comments/env/blank."""
    line = line.strip()
    if not line or line.startswith("#") or _ENV_ASSIGN.match(line):
        return None
    if line.startswith("@"):
        parts = line.split(None, 1)
        return parts[1] if len(parts) == 2 else None
    parts = line.split(None, 5)
    return parts[5] if len(parts) == 6 else None


class Crontab:
    def __init__(self, binary: str | None = None) -> None:
        self.binary = binary or shutil.which("crontab")

    def read(self) -> list[str] | None:
        if self.binary is None:
            return None
        try:
            result = subprocess.run([self.binary, "-l"], capture_output=True, text=True,  # noqa: S603
                                    timeout=10, check=False)
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode != 0:
            return []  # "no crontab for user"
        return result.stdout.splitlines()

    def write(self, lines: list[str]) -> bool:
        if self.binary is None:
            return False
        text = "\n".join(lines) + ("\n" if lines else "")
        try:
            result = subprocess.run([self.binary, "-"], input=text, text=True,  # noqa: S603
                                    capture_output=True, timeout=10, check=False)
        except (OSError, subprocess.SubprocessError):
            return False
        return result.returncode == 0


def _desktop_commands(text: str) -> list[str]:
    return [m.group(1).strip() for m in re.finditer(r"(?im)^\s*(?:Try)?Exec\s*=\s*(.+)$", text)]


def _unit_commands(text: str) -> list[str]:
    out = []
    for match in re.finditer(r"(?im)^\s*Exec[A-Za-z]*\s*=\s*(.+)$", text):
        out.append(match.group(1).strip().lstrip("-@:+!"))  # systemd command prefixes
    return out


def _shell_lines(text: str) -> list[str]:
    return [ln.strip() for ln in text.splitlines()
            if ln.strip() and not ln.strip().startswith("#")]


class PersistenceMonitor:
    """Finds suspicious persistence entries; remembers what was reported/kept."""

    def __init__(self, engine: DetectionEngine, *, threshold: int = 60,
                 home: Path | None = None, crontab: Crontab | None = None) -> None:
        self.engine = engine
        self.threshold = threshold
        self.home = home or Path.home()
        self.crontab = crontab or Crontab()
        self.reported: set[str] = set()
        self.ack_path = config_home() / "persistence-kept.json"
        self.items: dict[str, PersistItem] = {}

    # ---- what the user said is fine ----
    def _kept(self) -> set[str]:
        try:
            data = json.loads(self.ack_path.read_text(encoding="utf-8"))
            return set(data) if isinstance(data, list) else set()
        except (OSError, ValueError):
            return set()

    def keep(self, key: str) -> None:
        kept = self._kept() | {key}
        self.ack_path.parent.mkdir(parents=True, exist_ok=True)
        self.ack_path.write_text(json.dumps(sorted(kept), indent=1), encoding="utf-8")

    # ---- scanning ----
    def scan_all(self) -> list[PersistItem]:
        items: list[PersistItem] = []
        for line in self.crontab.read() or []:
            command = cron_command(line)
            if command:
                items.append(PersistItem("crontab", "crontab", line.strip(),
                                         command_findings(self.engine, command)))
        locations = [
            ("autostart", self.home / ".config/autostart", ("*.desktop",), _desktop_commands),
            ("systemd", self.home / ".config/systemd/user", ("*.service", "*.timer"),
             _unit_commands),
        ]
        for where, folder, patterns, extract in locations:
            for pattern in patterns:
                for path in sorted(folder.glob(pattern)) if folder.is_dir() else []:
                    if path.is_symlink() and os.path.realpath(path) == "/dev/null":
                        continue  # a masked unit runs nothing
                    try:
                        text = path.read_text(encoding="utf-8", errors="replace")[:65536]
                    except OSError:
                        continue
                    for command in extract(text):
                        items.append(PersistItem(where, str(path), command,
                                                 command_findings(self.engine, command)))
        items += self._new_ssh_keys()
        for name in SHELL_RC:
            path = self.home / name
            try:
                text = path.read_text(encoding="utf-8", errors="replace")[:262144]
            except OSError:
                continue
            for line in _shell_lines(text)[:2000]:
                items.append(PersistItem("shellrc", str(path), line,
                                         command_findings(self.engine, line)))
        return [i for i in items if i.score >= self.threshold]

    def _new_ssh_keys(self) -> list[PersistItem]:
        """Keys added to authorized_keys since AegisX first looked: whoever holds one can log
        in. The keys present the first time are the baseline (yours), never asked about."""
        path = self.home / ".ssh/authorized_keys"
        try:
            keys = [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines()
                    if ln.strip() and not ln.strip().startswith("#")]
        except OSError:
            keys = []
        seen_path = state_home() / "ssh-keys-baseline.json"
        try:
            baseline = set(json.loads(seen_path.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            seen_path.parent.mkdir(parents=True, exist_ok=True)
            seen_path.write_text(json.dumps(sorted(keys)), encoding="utf-8")
            return []
        out = []
        for key in keys:
            if key in baseline:
                continue
            comment = key.split()[-1] if len(key.split()) >= 3 else "?"
            out.append(PersistItem("ssh_keys", str(path), key, [Finding(
                "SSH_KEY_ADDED", 70, "persist",
                f"new key '{comment}' can log in to this account over SSH")]))
        return out

    def check(self) -> list[PersistItem]:
        """Suspicious entries not reported yet in this run and not kept by the user."""
        kept = self._kept()
        fresh = []
        for item in self.scan_all():
            if item.key in self.reported or item.key in kept:
                continue
            self.reported.add(item.key)
            self.items[item.key] = item
            fresh.append(item)
        return fresh

    # ---- undo ----
    def _backup(self, name: str, text: str) -> Path:
        folder = state_home() / "backups"
        folder.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
        path = folder / f"{stamp}-{name}"
        path.write_text(text, encoding="utf-8")
        path.chmod(0o600)
        return path

    def remove(self, item: PersistItem) -> str:
        """Undo one entry. Returns a short description of what was done."""
        if item.where == "crontab":
            lines = self.crontab.read()
            if lines is None:
                return "crontab unavailable"
            if item.entry not in (ln.strip() for ln in lines):
                return "already gone"
            backup = self._backup("crontab.txt", "\n".join(lines) + "\n")
            kept = [ln for ln in lines if ln.strip() != item.entry]
            if not self.crontab.write(kept):
                return "could not write the crontab"
            return f"removed from crontab (backup: {backup})"
        path = Path(item.path)
        if item.where in ("shellrc", "ssh_keys"):
            try:
                text = path.read_text(encoding="utf-8")
            except OSError:
                return "file unreadable"
            backup = self._backup(path.name, text)
            lines = text.splitlines(keepends=True)
            kept = [ln for ln in lines if ln.strip() != item.entry]
            if len(kept) == len(lines):
                return "already gone"
            tmp = path.with_name(path.name + ".aegisx-tmp")
            tmp.write_text("".join(kept), encoding="utf-8")
            os.chmod(tmp, path.stat().st_mode & 0o7777)
            tmp.replace(path)
            return f"line removed from {path} (backup: {backup})"
        # autostart entry / systemd unit: stop it, then hold the file (restorable).
        if item.where == "systemd":
            subprocess.run(["systemctl", "--user", "disable", "--now", path.name],  # noqa: S603,S607
                           capture_output=True, timeout=20, check=False)
        from aegisx_api.protect.quarantine import Quarantine, sha256_file

        try:
            entry = Quarantine().add(str(path), sha256=sha256_file(path), score=item.score,
                                     severity="high", rules=[f.rule_id for f in item.findings])
        except (OSError, ValueError) as error:
            return f"could not hold {path}: {error}"
        return f"disabled; {path.name} held in quarantine ({entry.id})"
