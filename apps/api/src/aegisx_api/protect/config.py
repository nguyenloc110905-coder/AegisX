"""Protect configuration: a small TOML file with safe defaults.

Location: ``$XDG_CONFIG_HOME/aegisx/protect.toml`` (``~/.config/aegisx``).
Everything has a default, so the file is optional; ``aegisx protect-config``
writes a commented template. Unknown keys are ignored, bad values fall back to
the default (a typo must never disable protection).
"""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field, fields
from pathlib import Path

MODES = ("monitor", "freeze")
DOWNLOAD_ACTIONS = ("notify", "quarantine")


def config_home() -> Path:
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "aegisx"


def state_home() -> Path:
    return Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state") / "aegisx"


def data_home() -> Path:
    return Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share") / "aegisx"


def default_config_path() -> Path:
    return config_home() / "protect.toml"


def _xdg_download_dir() -> Path | None:
    """The localized download folder from user-dirs.dirs (e.g. ~/Tải xuống)."""
    dirs_file = config_home().parent / "user-dirs.dirs"
    try:
        text = dirs_file.read_text(encoding="utf-8")
    except OSError:
        return None
    for line in text.splitlines():
        if line.startswith("XDG_DOWNLOAD_DIR="):
            value = line.split("=", 1)[1].strip().strip('"')
            return Path(value.replace("$HOME", str(Path.home())))
    return None


def default_watch_dirs() -> list[str]:
    home = Path.home()
    candidates: list[Path] = []
    xdg = _xdg_download_dir()
    if xdg is not None:
        candidates.append(xdg)
    candidates += [home / "Downloads", home / "Tải xuống", home / "Desktop", home / "Màn hình nền"]
    out: list[str] = []
    for path in candidates:
        resolved = str(path.resolve())
        if path.is_dir() and resolved not in out:
            out.append(resolved)
    return out


def default_temp_dirs() -> list[str]:
    # Top-level only (not recursive): droppers land here, but temp trees are churny.
    return [d for d in ("/tmp", "/var/tmp", "/dev/shm") if os.path.isdir(d)]  # noqa: S108


@dataclass
class ProtectConfig:
    # "freeze" (default): critical runtime behavior is paused (SIGSTOP, reversible) at
    # once, then the user decides. "monitor": never pause on its own, only ask.
    mode: str = "freeze"
    freeze_threshold: int = 90
    notify_threshold: int = 60
    # Downloads: "quarantine" (default) HOLDS an unusual file (score >= notify_threshold in
    # a download folder, >= quarantine_threshold in a temp folder) and asks keep/delete;
    # "notify" leaves it in place and only asks.
    download_action: str = "quarantine"
    quarantine_threshold: int = 80
    watch_dirs: list[str] = field(default_factory=default_watch_dirs)
    temp_dirs: list[str] = field(default_factory=default_temp_dirs)
    watch_depth: int = 2
    max_file_bytes: int = 64 * 1024 * 1024
    # Running software.
    process_interval: float = 1.0
    full_sweep_minutes: float = 30.0
    scan_executables: bool = True
    # Scan files already in the download folders modified within this many hours at start.
    initial_scan_hours: float = 24.0
    desktop_notifications: bool = True
    # A small notice, without a question, for unusual steps too weak to ask about.
    quiet_notices: bool = True
    # Use the installed AegisX eBPF helper (if present) to see every program start,
    # including ones that finish within milliseconds. Falls back to /proc polling.
    use_ebpf: bool = True

    def validate(self) -> ProtectConfig:
        default = ProtectConfig(watch_dirs=[], temp_dirs=[])
        if self.mode not in MODES:
            self.mode = default.mode
        if self.download_action not in DOWNLOAD_ACTIONS:
            self.download_action = default.download_action
        for name in ("freeze_threshold", "notify_threshold", "quarantine_threshold"):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 100:
                setattr(self, name, getattr(default, name))
        # Freezing below "critical" is not allowed: a false freeze costs the user work.
        self.freeze_threshold = max(self.freeze_threshold, 80)
        self.process_interval = min(max(float(self.process_interval), 0.2), 60.0)
        self.full_sweep_minutes = min(max(float(self.full_sweep_minutes), 1.0), 24 * 60.0)
        self.watch_depth = min(max(int(self.watch_depth), 0), 5)
        self.watch_dirs = [str(Path(p).expanduser()) for p in self.watch_dirs]
        self.temp_dirs = [str(Path(p).expanduser()) for p in self.temp_dirs]
        return self


def load_config(path: Path | None = None) -> ProtectConfig:
    path = path or default_config_path()
    config = ProtectConfig()
    try:
        with open(path, "rb") as handle:
            raw = tomllib.load(handle)
    except FileNotFoundError:
        return config.validate()
    except (OSError, tomllib.TOMLDecodeError) as error:
        print(f"[aegisx] config {path} unreadable ({error}); using defaults")
        return config.validate()
    known = {f.name: f for f in fields(ProtectConfig)}
    for key, value in raw.items():
        if key not in known:
            continue
        current = getattr(config, key)
        if isinstance(current, list):
            if isinstance(value, list) and all(isinstance(v, str) for v in value):
                setattr(config, key, value)
        elif isinstance(current, bool):
            if isinstance(value, bool):
                setattr(config, key, value)
        elif isinstance(current, float):
            if isinstance(value, int | float) and not isinstance(value, bool):
                setattr(config, key, float(value))
        elif isinstance(current, type(value)):
            setattr(config, key, value)
    return config.validate()


TEMPLATE = """\
# AegisX Protect configuration. Every key is optional; delete a line to use the default.

# "freeze" = a program whose behavior scores >= freeze_threshold is PAUSED at once
# (SIGSTOP, reversible); you are asked: release or end it. Anything else unusual only asks.
# "monitor" = never pause on its own; always ask first.
mode = "{mode}"
freeze_threshold = {freeze_threshold}   # never below 80 (critical behaviors only)
notify_threshold = {notify_threshold}   # alert at/above this score

# Downloads: "quarantine" = an unusual file is HELD at once (not executable, not deleted)
# and you are asked: keep it or delete it (to the Trash). "notify" = only ask.
# A download folder acts at notify_threshold; a temp folder only at quarantine_threshold.
download_action = "{download_action}"
quarantine_threshold = {quarantine_threshold}

# Folders scanned the moment a file is written (recursively, watch_depth levels deep).
watch_dirs = {watch_dirs}
# Temp folders scanned top-level only (where droppers often land).
temp_dirs = {temp_dirs}
watch_depth = {watch_depth}

# Running software: new processes are checked every process_interval seconds and all
# processes are re-swept every full_sweep_minutes.
process_interval = {process_interval}
full_sweep_minutes = {full_sweep_minutes}
scan_executables = {scan_executables}
initial_scan_hours = {initial_scan_hours}
desktop_notifications = {desktop_notifications}
# A small notice, without a question, for unusual steps too weak to ask about.
quiet_notices = {quiet_notices}
use_ebpf = {use_ebpf}
"""


def render_template(config: ProtectConfig) -> str:
    def toml(value: object) -> str:
        if isinstance(value, bool):
            return "true" if value else "false"
        if isinstance(value, list):
            return "[" + ", ".join(f'"{v}"' for v in value) + "]"
        return str(value)

    return TEMPLATE.format(**{f.name: (
        getattr(config, f.name) if isinstance(getattr(config, f.name), str)
        else toml(getattr(config, f.name))
    ) for f in fields(ProtectConfig)})
