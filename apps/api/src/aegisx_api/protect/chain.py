"""Link the small steps of one attack that look harmless one at a time.

`head /etc/passwd`, `setsid -f …`, `bash <(…)`, `PATH=/tmp/x:$PATH …`: each is something
people do every day, so a popup for each would make AegisX unbearable. Together, from one
terminal or one script, they are how an intruder looks around and hides. This module

1. reads the facts a command line does not show (``event_findings``): a PATH that starts in
   a temp folder, a script read from a deleted file, a file deleted while still held open;
2. remembers who started whom from the kernel's *fork* events, so steps stay linked even
   after `setsid` or a double fork re-parents them to systemd;
3. raises one alert when enough *different kinds* of step share one origin.

The alert only asks. A chain is circumstantial, so it never pauses anything by itself.
"""

from __future__ import annotations

import re
import threading
from dataclasses import dataclass, field
from pathlib import Path

from aegisx_api.protect.execstream import ExecEvent
from aegisx_api.protect.facts import temp_path_dirs
from aegisx_api.protect.procscan import INTERPRETERS, Finding, is_bare_shell, read_proc

WINDOW = 600.0  # seconds a step stays part of the story
# Two kinds of step: on record. A third: ask the user. Never reaches the pause level.
NOTE_SCORE, CHAIN_SCORE = 50, 70

# Programs that merely pass control on: the origin of a chain lies above them.
_CARRIERS = INTERPRETERS | {"setsid", "nohup", "env", "timeout", "nice", "xargs", "stdbuf", "time"}

_STAGE = {
    "CONTEXT_SCRIPT_FROM_PIPE": "fileless", "CONTEXT_SHELL_FROM_PIPE": "fileless",
    "PIPE_DECODE_TO_SHELL": "fileless", "PIPE_DOWNLOAD_TO_SHELL": "fileless",
    "CRED_FILE_READ": "secrets", "CRED_SHADOW_READ": "secrets", "CRED_EXFIL": "secrets",
    "ENVIRON_HARVEST": "secrets", "CONTEXT_ENVIRON_READ": "secrets",
    "CRED_BROWSER_STORE": "secrets", "PROC_SCRIPT_HIDDEN_TEMP": "temp",
    "CONTEXT_FILE_HELD_DELETED": "fileless", "SCRIPT_FROM_DELETED_FILE": "fileless",
    "SCRIPT_FROM_MEMFD": "fileless", "PROC_FILELESS_MEMFD": "fileless",
    "PROC_EXEC_FROM_FD": "fileless", "PROC_EXE_DELETED": "fileless",
    "CONTEXT_PATH_TEMP": "path", "PATH_SHADOWS_COMMAND": "path",
    "PRELOAD_FROM_TEMP": "inject", "CONTEXT_PRELOAD_TEMP": "inject",
    "LIBRARY_SHADOWED_FROM_TEMP": "inject", "CONTEXT_SEARCH_PATH_TEMP": "inject",
    "STARTUP_CODE_FROM_TEMP": "inject", "CONTEXT_STARTUP_TEMP": "inject",
    "PROC_SCRIPT_TEMP_LINK": "temp", "CONTEXT_CRON_EDIT": "persist",
    "CONTEXT_DETACHED": "detach", "CONTEXT_RAW_CONNECT": "network",
    "CONTEXT_RECON_SWEEP": "recon", "CONTEXT_SUID_SEARCH": "recon",
    "CONTEXT_CAP_SEARCH": "recon", "CONTEXT_SECRET_SEARCH": "recon",
    "CONTEXT_BUILT_HERE": "temp", "PROC_RUN_VIA_TEMP_LINK": "disguise",
    "PROC_SCRIPT_FROM_TEMP": "temp", "PROC_EXEC_FROM_TEMP": "temp",
    "PROC_SCRIPT_FROM_SHM": "temp", "PROC_EXEC_FROM_SHM": "temp",
    "CONTEXT_TIMESTOMP": "disguise", "PROC_KTHREAD_MASQUERADE": "disguise",
}
STAGE_VI = {
    "fileless": "chạy lệnh không để lại file", "path": "chèn thư mục tạm vào PATH",
    "detach": "tách khỏi terminal", "recon": "dò thông tin máy",
    "inject": "chèn mã lạ vào chương trình", "persist": "sửa lịch chạy định kỳ",
    "secrets": "đọc khoá/mật khẩu", "network": "tự mở kết nối mạng",
    "temp": "chạy đồ trong thư mục tạm", "disguise": "nguỵ trang",
    "attack": "hành vi tấn công",
}

# ---------- facts about one program start ----------
# Build tools put their own throw-away environment first on PATH; that alone says nothing.
_BUILD_DIR = re.compile(r"/(?:pip-|yarn--|npm-|npx-|uv-|\.mount_|nix-|cargo-|bazel|tox-|pytest-)")
_INHERITED = frozenset({"CONTEXT_PATH_TEMP", "PATH_SHADOWS_COMMAND", "PRELOAD_FROM_TEMP",
                        "CONTEXT_PRELOAD_TEMP", "LIBRARY_SHADOWED_FROM_TEMP",
                        "CONTEXT_SEARCH_PATH_TEMP", "STARTUP_CODE_FROM_TEMP",
                        "CONTEXT_STARTUP_TEMP"})
_DETACH_CODE = re.compile(r"start_new_session\s*=\s*True|\bos\.setsid\b|\bPOSIX::setsid\b")


def _same_name(link: str, real: str) -> bool:
    """`venv/bin/python3` → python3.14, `sh` → bash: a link that does not hide its target."""
    a, b = (re.sub(r"[\d.\-]+$", "", Path(p).name) for p in (link, real))
    return bool(a) and not a.startswith(".") and (
        a.startswith(b) or b.startswith(a) or b.endswith(a))


def event_findings(event: ExecEvent) -> list[Finding]:
    """What the kernel event and the /proc facts captured with it say about one start."""
    if not event.argv:
        return []
    out: list[Finding] = []
    name = Path(event.argv[0]).name
    for folder in temp_path_dirs(event.path_env):
        fakes = [Path(f).name for f in event.path_fakes if f.rpartition("/")[0] == folder]
        if fakes:
            out.append(Finding("PATH_SHADOWS_COMMAND", 75, "trait",
                               f"{folder} đứng đầu PATH và chứa bản thay thế của: "
                               f"{', '.join(fakes[:5])}"))
        elif not _BUILD_DIR.search(folder + "/"):
            out.append(Finding("CONTEXT_PATH_TEMP", 45, "trait",
                               f"PATH tìm chương trình trong {folder} trước /usr/bin"))
    if event.run_link and not _same_name(event.run_link, event.exe_real):
        out.append(Finding("PROC_RUN_VIA_TEMP_LINK", 70, "trait",
                           f"{event.exe_real} chạy dưới tên khác qua liên kết {event.run_link}"))
    if event.preload and event.preload_exists:
        out.append(Finding("PRELOAD_FROM_TEMP", 75, "trait",
                           f"{name} bị ép nạp thư viện {event.preload[:120]}"))
    elif event.preload:
        out.append(Finding("CONTEXT_PRELOAD_TEMP", 45, "trait",
                           f"{name} bị yêu cầu nạp {event.preload[:120]} (file không tồn tại)"))
    if event.startup and event.startup_exists:
        out.append(Finding("STARTUP_CODE_FROM_TEMP", 75, "trait",
                           f"{name} tự chạy {event.startup} trước khi làm việc của nó"))
    elif event.startup:
        out.append(Finding("CONTEXT_STARTUP_TEMP", 45, "trait",
                           f"{name} được bảo tự chạy {event.startup} (file không tồn tại)"))
    if event.search_path:
        system = event.exe_real.startswith("/usr/")
        if event.search_fakes and system:
            out.append(Finding("LIBRARY_SHADOWED_FROM_TEMP", 70, "trait",
                               f"{name} sẽ nạp {', '.join(event.search_fakes)} từ "
                               f"{event.search_path}"))
        elif system and not _BUILD_DIR.search(event.search_path + "/"):
            out.append(Finding("CONTEXT_SEARCH_PATH_TEMP", 40, "trait",
                               f"{name} tìm thư viện trong thư mục tạm: {event.search_path}"))
    if event.script_fd.startswith("/memfd:"):
        out.append(Finding("SCRIPT_FROM_MEMFD", 80, "trait",
                           f"{name} chạy script nằm trong bộ nhớ ({event.script_fd[:80]})"))
    elif event.script_fd.endswith(" (deleted)"):
        out.append(Finding("SCRIPT_FROM_DELETED_FILE", 70, "trait",
                           f"{name} chạy script từ file đã bị xoá: {event.script_fd[:120]}"))
    elif event.stdin_pipe and is_bare_shell(event.argv):
        out.append(Finding("CONTEXT_SHELL_FROM_PIPE", 35, "behavior",
                           "shell reads its commands from a pipe instead of a terminal or file"))
    if event.held_deleted:
        out.append(Finding("CONTEXT_FILE_HELD_DELETED", 40, "trait",
                           f"xoá {event.held_deleted[:120]} trong khi vẫn giữ nó mở"))
    code = event.argv[event.argv.index("-c") + 1] if "-c" in event.argv[:-1] else ""
    if name in ("setsid", "nohup") and len(event.argv) > 1:
        out.append(Finding("CONTEXT_DETACHED", 30, "trait",
                           f"tách khỏi terminal: {' '.join(event.argv)[:120]}"))
    elif name.startswith(("python", "perl")) and _DETACH_CODE.search(code):
        out.append(Finding("CONTEXT_DETACHED", 30, "trait",
                           f"đoạn mã {name} khởi chạy lệnh trong phiên tách riêng"))
    return out


# ---------- reconnaissance: what about this machine is being looked up ----------
_RECON_COMMANDS = {
    "id": "user", "whoami": "user", "groups": "user", "logname": "user",
    "who": "user", "w": "user", "last": "user", "lastlog": "user",
    "uname": "system", "hostnamectl": "system", "hostname": "system", "lscpu": "system",
    "lsblk": "system", "dmidecode": "system", "lsmod": "system",
    "ifconfig": "network", "arp": "network", "ss": "network", "netstat": "network",
}
_RECON_FILES = {
    "/etc/passwd": "accounts", "/etc/group": "accounts", "/etc/sudoers": "accounts",
    "/etc/shadow": "accounts", "/etc/login.defs": "accounts",
    "/proc/version": "system", "/etc/os-release": "system", "/etc/issue": "system",
    "/proc/cpuinfo": "system", "/etc/hostname": "system", "/etc/fstab": "system",
    "/proc/self/environ": "system", "/proc/mounts": "system", "/proc/modules": "system",
    "/etc/hosts": "network", "/etc/resolv.conf": "network", "/proc/net/tcp": "network",
    "/proc/net/arp": "network", "/proc/net/route": "network",
}
_READERS = frozenset({"cat", "head", "tail", "less", "more", "grep", "egrep", "awk", "gawk",
                      "sed", "cut", "sort", "strings", "xxd", "od", "tac", "nl", "bat", "cp"})
RECON_ITEMS = 3  # this many different things…
RECON_TOPICS = 2  # …about at least this many topics. `uname -s; uname -m; hostname` is a build.


def recon_items(argv: tuple[str, ...]) -> list[tuple[str, str]]:
    """(item, topic) this command looks up, e.g. ("/etc/passwd", "accounts")."""
    if not argv:
        return []
    name = Path(argv[0]).name
    if name in _READERS:
        return [(a, _RECON_FILES[a]) for a in argv[1:] if a in _RECON_FILES]
    if name == "getent" and len(argv) > 1 and argv[1] in ("passwd", "group", "shadow"):
        return [(f"/etc/{argv[1]}", "accounts")]
    if name == "sudo" and "-l" in argv[1:]:
        return [("sudo -l", "accounts")]
    if name == "ip" and any(a in ("a", "addr", "r", "route", "n", "neigh") for a in argv[1:]):
        return [("ip", "network")]
    if name == "id" and len(argv) > 1:
        return []  # `id -u`: every installer checks whether it runs as root
    return [(name, _RECON_COMMANDS[name])] if name in _RECON_COMMANDS else []


# ---------- linking ----------
@dataclass
class _Story:
    stages: dict[str, tuple[float, str]] = field(default_factory=dict)  # kind → (when, what)
    recon: dict[str, tuple[float, str]] = field(default_factory=dict)  # item → (when, topic)
    told: int = 1  # kinds of step already reported
    recon_told: bool = False
    asked: bool = False  # one question per story; later steps only go on record
    paths: set[str] = field(default_factory=set)  # inherited-variable findings already reported
    last: float = 0.0

    def expire(self, now: float) -> None:
        self.stages = {k: v for k, v in self.stages.items() if now - v[0] <= WINDOW}
        self.recon = {k: v for k, v in self.recon.items() if now - v[0] <= WINDOW}
        self.told = max(1, min(self.told, len(self.stages)))
        if len(self.stages) < 3:
            self.asked = False
        if len(self.recon) < RECON_ITEMS:
            self.recon_told = False


def _program(exe: str, argv0: str) -> str:
    """What really runs: the file, not argv[0], which `exec -a` sets to anything."""
    name = Path(exe.removesuffix(" (deleted)") or argv0).name.lstrip("-")
    return re.sub(r"[\d.]+$", "", name) or name


class ChainTracker:
    def __init__(self, capacity: int = 20000) -> None:
        self.capacity = capacity
        self._lock = threading.Lock()  # forks arrive on the stream's reader thread
        self._parent: dict[int, int] = {}
        self._name: dict[int, str] = {}
        self._stories: dict[tuple[int, int], _Story] = {}
        self.barriers: set[int] = set()  # what these start is each its own origin
        self._ticks: dict[int, int] = {}  # origin pid → start time, kept after it exits

    def fork(self, child: int, parent: int) -> None:
        with self._lock:
            self._parent.pop(child, None)  # reused pid: newest facts, newest position
            self._parent[child] = parent
            self._name.pop(child, None)
            if parent in self._name:
                self._name[child] = self._name[parent]  # a fork runs its parent's program
            if len(self._parent) > self.capacity:
                for old in list(self._parent)[: self.capacity // 4]:
                    del self._parent[old]
                    self._name.pop(old, None)

    def _describe(self, pid: int) -> tuple[str, int]:
        with self._lock:
            name, parent = self._name.get(pid, ""), self._parent.get(pid, 0)
        if not name or not parent:
            info = read_proc(pid)
            if info is not None:
                name = name or _program(info.exe_raw, info.argv[0])
                parent = parent or info.ppid
        return name, parent

    def origin(self, pid: int) -> int:
        """The topmost shell or script this process descends from: one terminal, one script."""
        top = pid
        _, current = self._describe(pid)
        for _ in range(64):
            if current <= 1 or current in self.barriers:
                break
            name, parent = self._describe(current)
            if name and name not in _CARRIERS:
                break
            if name or not parent:  # a shell/script, or a parent that is gone: still shared
                top = current
            current = parent
        return top

    def observe(self, event: ExecEvent, findings: list[Finding]) -> list[Finding]:
        """Add this start to its story. Returns the findings to report for it: ``findings``
        plus a reconnaissance or chain finding when this step completes one."""
        with self._lock:
            self._name[event.pid] = _program(event.executable, event.argv[0])
            self._parent.setdefault(event.pid, event.ppid)
        looked_up = recon_items(event.argv)
        if not findings and not looked_up:
            return findings
        now = event.event_monotonic
        root = self.origin(event.pid)
        info = read_proc(root)
        if info is not None:
            self._ticks[root] = info.start_ticks
        story = self._stories.setdefault((root, self._ticks.get(root, 0)), _Story())
        story.expire(now)
        story.last = now
        out = []
        for finding in findings:
            if finding.rule_id in _INHERITED:
                # Every command under an exported variable carries it: one report is enough.
                what = finding.detail
                if finding.rule_id.endswith(("PRELOAD_FROM_TEMP", "PRELOAD_TEMP")):
                    what = f"{finding.rule_id} {event.preload}"
                if what in story.paths:
                    continue
                story.paths.add(what)
            out.append(finding)
        for item, topic in looked_up:
            story.recon[item] = (now, topic)
        if len(story.recon) >= RECON_ITEMS and not story.recon_told and \
                len({topic for _, topic in story.recon.values()}) >= RECON_TOPICS:
            story.recon_told = True
            out.append(Finding("CONTEXT_RECON_SWEEP", 45, "trait",
                               f"lần lượt xem: {', '.join(story.recon)}"[:200]))
        for finding in out:
            stage = _STAGE.get(finding.rule_id) or ("attack" if finding.score >= 60 else "")
            if stage:
                story.stages[stage] = (now, " ".join(event.argv)[:40])
        kinds = len(story.stages)
        if kinds > story.told:
            story.told = kinds
            steps = sorted(story.stages.items(), key=lambda kv: kv[1][0])
            ask = kinds >= 3 and not story.asked
            story.asked = story.asked or ask
            out.append(Finding(
                "BEHAVIOR_CHAIN" if ask else "CONTEXT_CHAIN",
                CHAIN_SCORE if ask else NOTE_SCORE, "trait",
                " → ".join(f"{STAGE_VI[k]} ({what})" for k, (_, what) in steps)))
        if len(self._stories) > 2000:
            self._stories = {k: s for k, s in self._stories.items() if now - s.last <= WINDOW}
            self._ticks = dict(self._stories.keys())  # only origins still remembered
        return out

    def reset(self) -> None:
        self._stories.clear()


__all__ = ["ChainTracker", "event_findings", "recon_items"]
