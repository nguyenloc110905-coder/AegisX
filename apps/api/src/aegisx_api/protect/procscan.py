"""Running-software inspection: is any process on this machine dangerous?

Three independent views of one process, scored on the shared severity bands:

1. **Behavior** — its command line through the real detection engine (reverse
   shells, download-and-run pipes, defense evasion, miners, …).
2. **Executable traits** — facts about *where its code came from* that benign
   software almost never shows: fileless (memfd) execution, running from a temp
   or shared-memory folder, a binary deleted from disk while running, a user
   process disguised with a kernel-thread name.
3. **Static scan of its code** — the executable (only when it lives outside
   package-managed system paths) or the script an interpreter is running, through
   the same file scanner used for downloads. Cached per (device, inode, mtime).

Reads /proc only; it never signals or changes a process. Acting on a verdict is
the daemon's job (``protect.daemon``).
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path

from aegisx_api.detection.engine import DetectionEngine
from aegisx_api.detection.severity import severity_for_score
from aegisx_api.operator.live import _boot_epoch, command_event
from aegisx_api.operator.scan import scan_file

_CLK_TCK = os.sysconf("SC_CLK_TCK")
# Code under these prefixes is installed by the package manager; scanning its
# strings would only produce noise (bash itself contains "/dev/tcp").
SYSTEM_PREFIXES = (
    "/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/", "/snap/", "/nix/store/",
    "/var/lib/flatpak/", "/app/", "/etc/",
)
TEMP_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/")  # noqa: S108
INTERPRETERS = frozenset({
    "bash", "sh", "dash", "zsh", "ksh", "fish", "python", "python3", "perl", "ruby",
    "php", "node", "lua",
})
# memfd users that are expected to exec from an anonymous file.
_MEMFD_OK = re.compile(r"runc|crun|containerd|systemd|snap|flatpak|bwrap|steam", re.I)
_FD_EXEC_OK = frozenset({"systemd-executor", "crun", "runc", "conmon", "podman", "youki"})
_KTHREAD_NAME = re.compile(r"^\[[\w/:.\-+ ]{2,40}\]$")
MAX_SCRIPT_BYTES = 4 * 1024 * 1024


@dataclass
class Finding:
    rule_id: str
    score: int
    source: str  # "behavior" | "trait" | "code"
    detail: str

    @property
    def severity(self) -> str:
        return severity_for_score(self.score)


@dataclass
class ProcessVerdict:
    pid: int
    ppid: int
    uid: int
    start_ticks: int
    exe: str
    argv: list[str]
    findings: list[Finding] = field(default_factory=list)

    @property
    def score(self) -> int:
        return max((f.score for f in self.findings), default=0)

    @property
    def severity(self) -> str:
        return severity_for_score(self.score) if self.findings else "informational"

    @property
    def runtime_score(self) -> int:
        """Score from what the process is observably doing (command line, where its code
        runs from) — the only evidence strong enough to freeze on automatically. Static
        findings in its file ("code") alert, but a script that merely *contains* a
        dangerous line (a test, a demo, a security tool) must not be stopped unasked."""
        return max((f.score for f in self.findings if f.source != "code"), default=0)

    @property
    def command(self) -> str:
        return " ".join(self.argv)

    @property
    def key(self) -> tuple[int, int]:
        return (self.pid, self.start_ticks)


@dataclass
class ProcInfo:
    pid: int
    ppid: int
    uid: int
    start_ticks: int
    exe_raw: str  # as /proc reports it (may end in " (deleted)" or be "/memfd:…")
    argv: list[str]
    cwd: str

    @property
    def key(self) -> tuple[int, int]:
        return (self.pid, self.start_ticks)


def read_proc(pid: int) -> ProcInfo | None:
    """Snapshot one process, or None for a kernel thread / vanished / unreadable one."""
    base = f"/proc/{pid}"
    try:
        with open(f"{base}/cmdline", "rb") as handle:
            argv = [p.decode("utf-8", "replace") for p in handle.read().split(b"\x00") if p]
        if not argv:
            return None
        with open(f"{base}/stat", encoding="ascii", errors="replace") as handle:
            fields_ = handle.read().rpartition(")")[2].split()
        ppid, start_ticks = int(fields_[1]), int(fields_[19])
        uid = os.stat(base).st_uid
    except (OSError, ValueError, IndexError):
        return None
    try:
        exe = os.readlink(f"{base}/exe")
    except OSError:
        exe = ""  # another user's process without root: argv is still visible
    try:
        cwd = os.readlink(f"{base}/cwd")
    except OSError:
        cwd = ""
    return ProcInfo(pid, ppid, uid, start_ticks, exe, short_argv(argv), cwd)


def short_argv(argv: list[str]) -> list[str]:
    """At most MAX_ARGS arguments; repeats go first (`nc -v -v -v … -e /bin/sh`)."""
    if len(argv) > MAX_ARGS:
        argv = [argv[0], *dict.fromkeys(argv[1:])]
    return argv[:MAX_ARGS]


def list_pids() -> list[int]:
    try:
        return [int(e) for e in os.listdir("/proc") if e.isdigit()]
    except OSError:
        return []


def trait_findings(info: ProcInfo) -> list[Finding]:
    out: list[Finding] = []
    exe = info.exe_raw
    if not exe:
        return out
    clean = exe.removesuffix(" (deleted)")
    name = clean.rsplit("/", 1)[-1]
    if exe.startswith("/memfd:") and not _MEMFD_OK.search(exe):
        out.append(Finding("PROC_FILELESS_MEMFD", 85, "trait",
                           f"code runs from an anonymous memory file ({exe[:80]}) — fileless"))
    arg0 = info.argv[0] if info.argv else ""
    if re.match(r"^/(?:proc/(?:self|\d+)|dev)/fd/\d+$", clean) and not (
        arg0.startswith(SYSTEM_PREFIXES) or Path(arg0).name in _FD_EXEC_OK
    ):
        # systemd-executor (systemd >= 255) and container runtimes (crun/runc) start
        # programs this way with a system path as argv[0]; fileless malware names
        # itself anything ("k", "[kworker]").
        out.append(Finding("PROC_EXEC_FROM_FD", 85, "trait",
                           f"program started straight from an open file descriptor ({clean}) "
                           "— fileless execution"))
    if clean.startswith("/dev/shm/"):  # noqa: S108 - matching a path, not creating one
        out.append(Finding("PROC_EXEC_FROM_SHM", 85, "trait",
                           f"executable lives in shared memory: {clean}"))
    elif clean.startswith(TEMP_PREFIXES):
        out.append(Finding("PROC_EXEC_FROM_TEMP", 70, "trait",
                           f"executable runs from a temp folder: {clean}"))
    if exe.endswith(" (deleted)") and not exe.startswith("/memfd:"):
        # After an upgrade, long-running system programs legitimately show this,
        # so it is context unless the binary also lived somewhere unusual.
        unusual = not clean.startswith(SYSTEM_PREFIXES)
        out.append(Finding("PROC_EXE_DELETED", 75 if unusual else 30, "trait",
                           f"its executable was deleted from disk while running: {clean}"))
    arg0 = info.argv[0] if info.argv else ""
    if _KTHREAD_NAME.match(arg0) and name not in ("kthreadd",):
        out.append(Finding("PROC_KTHREAD_MASQUERADE", 85, "trait",
                           f"user process disguised as kernel thread {arg0} (real exe {clean})"))
    return out


def context_findings(info: ProcInfo) -> list[Finding]:
    """Weak, context-only signals: recorded (``aegisx alerts``), never a popup alone.
    Admins do these too; on an attacker's timeline they are the tell-tale steps."""
    argv = info.argv
    if not argv:
        return []
    name = Path(argv[0]).name
    out: list[Finding] = []
    if name == "touch" and any(a in ("-t", "-d", "-r") or a.startswith(("--date", "--reference"))
                               for a in argv[1:]):
        out.append(Finding("CONTEXT_TIMESTOMP", 50, "behavior",
                           "file time set by hand (touch -t/-d/-r) — hides when a file appeared"))
    if name == "find" and "-perm" in argv:
        perm = " ".join(argv[argv.index("-perm") + 1 : argv.index("-perm") + 2])
        if re.search(r"[-/]?[246]000|u=s|g=s", perm):
            out.append(Finding("CONTEXT_SUID_SEARCH", 45, "behavior",
                               "searching for setuid/setgid programs — privilege-escalation recon"))
    if Path(argv[0]).name in _SHELLS and len(argv) >= 2 and re.match(
            r"^/(?:dev|proc/self)/fd/\d+$", argv[1]):
        out.append(Finding("CONTEXT_SCRIPT_FROM_PIPE", 40, "behavior",
                           "shell runs a script that exists only in a pipe (<(…)), never on disk"))
    elif is_bare_shell(argv) and _stdin_is_pipe(info.pid):
        out.append(Finding("CONTEXT_SHELL_FROM_PIPE", 35, "behavior",
                           "shell reads its commands from a pipe instead of a terminal or file"))
    script = _script_path(info)
    if script:
        if script.startswith("/dev/shm/"):  # noqa: S108 - matching a path, not creating one
            out.append(Finding("PROC_SCRIPT_FROM_SHM", 80, "trait",
                               f"script runs from shared memory: {script}"))
        elif script.startswith(TEMP_PREFIXES) and Path(script).name.startswith("."):
            out.append(Finding("PROC_SCRIPT_HIDDEN_TEMP", 65, "trait",
                               f"hidden script runs from a temp folder: {script}"))
        elif script.startswith(TEMP_PREFIXES):
            out.append(Finding("PROC_SCRIPT_FROM_TEMP", 55, "trait",
                               f"script runs from a temp folder: {script}"))
        elif os.path.islink(script) and (
                real := os.path.realpath(script)).startswith(TEMP_PREFIXES):
            out.append(Finding("PROC_SCRIPT_TEMP_LINK", 65, "trait",
                               f"{script} is only a link to a script in a temp folder: {real}"))
    return out


def _stdin_is_pipe(pid: int) -> bool:
    try:
        return os.readlink(f"/proc/{pid}/fd/0").startswith("pipe:")
    except OSError:
        return False


PIPE_FEEDERS = {  # program feeding a bare shell through a pipe → (rule, score)
    "base64": ("PIPE_DECODE_TO_SHELL", 70), "base32": ("PIPE_DECODE_TO_SHELL", 70),
    "xxd": ("PIPE_DECODE_TO_SHELL", 70), "openssl": ("PIPE_DECODE_TO_SHELL", 70),
    "curl": ("PIPE_DOWNLOAD_TO_SHELL", 75), "wget": ("PIPE_DOWNLOAD_TO_SHELL", 75),
    "rev": ("PIPE_DECODE_TO_SHELL", 70), "gunzip": ("PIPE_DECODE_TO_SHELL", 70),
    "zcat": ("PIPE_DECODE_TO_SHELL", 70),
    # A network client feeding a shell is a reverse shell (mkfifo/telnet/openssl variants).
    "nc": ("NETWORK_PIPE_SHELL", 90), "ncat": ("NETWORK_PIPE_SHELL", 90),
    "netcat": ("NETWORK_PIPE_SHELL", 90), "telnet": ("NETWORK_PIPE_SHELL", 90),
    "socat": ("NETWORK_PIPE_SHELL", 90),
}
_DECODE_FLAGS = ("-d", "--decode", "-D", "-r", "-revert", "-base64")


def is_bare_shell(argv: tuple[str, ...] | list[str]) -> bool:
    """A shell reading its commands from stdin: no script file, no -c payload."""
    if not argv or Path(argv[0]).name not in _SHELLS:
        return False
    rest = [a for a in argv[1:] if not re.match(r"^/(?:dev|proc/self)/fd/\d+$", a)]  # bash <(…)
    return all(a.startswith("-") and "c" not in a.lstrip("-") for a in rest)


def pipe_feeder(argv: tuple[str, ...] | list[str]) -> tuple[str, int] | None:
    """(rule, score) when this argv decodes or downloads into a pipe."""
    if not argv:
        return None
    name = Path(argv[0]).name
    if name == "openssl" and "s_client" in argv:
        return ("NETWORK_PIPE_SHELL", 90)
    if name not in PIPE_FEEDERS:
        return None
    if name in ("nc", "ncat", "netcat") and any(a in ("-l", "-lp", "-lvnp", "-lvp", "-nlvp")
                                               for a in argv[1:]):
        return None  # a listener feeding a shell is a bind shell: covered by its own check
    if name in ("base64", "base32", "xxd", "openssl") and not any(
        a in _DECODE_FLAGS or (a.startswith("-") and not a.startswith("--") and "d" in a)
        for a in argv[1:]
    ):
        return None  # encoding (not decoding) is harmless
    return PIPE_FEEDERS[name]


def behavior_findings(engine: DetectionEngine, info: ProcInfo, boot_epoch: float) -> list[Finding]:
    from aegisx_api.protect.rules_extra import extra_findings
    from aegisx_api.protect.shelltext import runnable

    # Score what the shell will run, not text it only writes, searches or prints.
    programs: list[tuple[str, str]] = []
    pieces: list[Finding] = []
    slot = _payload_index(info.argv)
    if slot is not None:
        commands, programs = runnable(info.argv[slot])
        commands = "\n".join(ln for ln in commands.split("\n") if not ln.lstrip().startswith("#"))
        if len(commands) > MAX_PAYLOAD:  # all of it, in overlapping pieces: padding hides nothing
            found: dict[str, Finding] = {}
            for at in range(0, len(commands) - PAYLOAD_OVERLAP, MAX_PAYLOAD - PAYLOAD_OVERLAP):
                piece = [*info.argv[:slot], commands[at:at + MAX_PAYLOAD], *info.argv[slot + 1:]]
                for finding in behavior_findings(engine, replace(info, argv=piece), boot_epoch):
                    found.setdefault(finding.rule_id, finding)
            commands = ":"
            pieces = list(found.values())
        info = replace(info, argv=[*info.argv[:slot], commands[:MAX_PAYLOAD] or ":",
                                   *info.argv[slot + 1:]])
    started = datetime.fromtimestamp(boot_epoch + info.start_ticks / _CLK_TCK, UTC)
    exe = info.exe_raw.removesuffix(" (deleted)") or (
        info.argv[0] if info.argv[0].startswith("/") else "/usr/bin/" + info.argv[0]
    )
    try:
        event = command_event(
            info.argv, exe[:4096] or "/unknown", pid=info.pid, ppid=info.ppid,
            uid=info.uid, started_at=started,
        )
    except (ValueError, IndexError):
        return []
    results = list(engine.evaluate(event))
    # Rules know a command by one name, but a program has two: what was typed (`nc`,
    # `./xmrig`, or anything after `exec -a`) and its file (`ncat`, `socat1`). Judge both;
    # otherwise a running `nc -e /bin/sh` scores 0 wherever nc is a link to ncat.
    typed, file_name = Path(info.argv[0]).name, Path(exe).name
    if typed != file_name or ("/" in info.argv[0] and not info.argv[0].startswith("/")):
        plain = file_name.rstrip("0123456789.-")
        aliases = {(typed, f"/usr/bin/{typed}"), (file_name, exe), (plain, f"/usr/bin/{plain}")}
        if "/" in info.argv[0]:
            aliases.add((typed, exe))
        for name, path in sorted(aliases - {(info.argv[0], exe)}):
            if not name:
                continue
            try:
                results += engine.evaluate(command_event(
                    [name, *info.argv[1:]], path[:4096], pid=info.pid, ppid=info.ppid,
                    uid=info.uid, started_at=started))
            except (ValueError, IndexError):
                continue
    # A shell's `-c` payload is a script: also score each statement in it, the same
    # way a script file is scanned. Without this, wrapping a reverse shell in a loop
    # (`bash -c 'while :; do bash -i >& /dev/tcp/…; done'`) scored 0.
    payload = _shell_payload(info.argv)
    sub_argvs: list[list[str]] = []
    if payload:
        from aegisx_api.operator.scan import _candidate_argvs, _executable_for

        for argv in _candidate_argvs(payload, 200):
            if argv[0].startswith("./") or ("/" in argv[0] and not argv[0].startswith("/")):
                argv = [Path(argv[0]).name, *argv[1:]]  # `./xmrig` → `xmrig`
            try:
                sub = command_event(argv, _executable_for(argv), pid=info.pid, ppid=info.ppid,
                                    uid=info.uid, started_at=started)
            except (ValueError, IndexError):
                continue
            results += engine.evaluate(sub)
            sub_argvs.append(argv)
    extra = extra_findings(info.argv, info.cwd)
    for argv in sub_argvs:
        if argv and argv[0] not in ("bash", "sh"):  # the -c wrapper itself is covered above
            extra += extra_findings(argv, info.cwd)
    # A heredoc program (`python3 - <<EOF`) is content, like a script file: it may alert,
    # but only what the process then does can pause it.
    for interpreter, body in programs:
        flag = {"perl": "-e", "ruby": "-e", "node": "-e", "php": "-r", "lua": "-e"}.get(
            interpreter, "-c")
        extra += [Finding(f"CODE:{f.rule_id}", f.score, "code", f.detail)
                  for f in extra_findings([interpreter, flag, body], info.cwd)]
    return [
        Finding(r.rule_id, r.score_contribution, "behavior", " ".join(info.argv)[:160])
        for r in results
    ] + extra + pieces


_SHELLS = frozenset({"bash", "sh", "dash", "zsh", "ksh", "ash", "fish"})


MAX_PAYLOAD = 8192
PAYLOAD_OVERLAP = 1500
MAX_ARGS = 64


def _payload_index(argv: list[str]) -> int | None:
    """Index of the script text in `sh -c <text>`, or None."""
    if len(argv) < 3 or Path(argv[0]).name not in _SHELLS:
        return None
    for i, arg in enumerate(argv[1:4], start=1):
        if arg == "-c" or (arg.startswith("-") and not arg.startswith("--") and "c" in arg):
            return i + 1 if i + 1 < len(argv) else None
    return None


def _shell_payload(argv: list[str]) -> str | None:
    slot = _payload_index(argv)
    return None if slot is None else argv[slot][:MAX_PAYLOAD]


def stdio_socket_findings(info: ProcInfo) -> list[Finding]:
    """A shell whose input AND output are network sockets is, by definition, being
    driven from the network: a reverse (or bind) shell, however it was launched.
    Terminal shells use a tty/pty, scripts use pipes/files; neither is a socket."""
    if not info.argv or Path(info.exe_raw.removesuffix(" (deleted)") or info.argv[0]).name \
            not in _SHELLS:
        return []
    try:
        fd0 = os.readlink(f"/proc/{info.pid}/fd/0")
        fd1 = os.readlink(f"/proc/{info.pid}/fd/1")
    except OSError:
        return []
    if not (fd0.startswith("socket:") and fd1.startswith("socket:")):
        return []
    # Unix sockets (socketpairs from IDEs, terminals, systemd) are local plumbing; only
    # an inet socket means the shell is being driven over the network.
    inet = _inet_socket_inodes(info.pid)
    ino0, ino1 = fd0[8:-1], fd1[8:-1]
    if ino0 in inet and ino1 in inet:
        peer = inet[ino0]
        return [Finding("PROC_SHELL_STDIO_SOCKET", 95, "trait",
                        f"shell stdin/stdout are a network connection to {peer}")]
    return []


NET_TOOLS = frozenset({"nc", "ncat", "netcat", "nc.openbsd", "nc.traditional", "socat"})


def listener_findings(info: ProcInfo) -> list[Finding]:
    """A raw network tool (netcat/socat) listening on a non-loopback address is a door
    other machines can walk in through — the staging step of a bind shell/backdoor.
    Real servers are not built from netcat; loopback-only listening is local plumbing."""
    name = Path(info.exe_raw.removesuffix(" (deleted)") or (info.argv[0] if info.argv else "")).name
    if name not in NET_TOOLS:
        return []
    own = set()
    try:
        for fd in os.listdir(f"/proc/{info.pid}/fd"):
            try:
                link = os.readlink(f"/proc/{info.pid}/fd/{fd}")
            except OSError:
                continue
            if link.startswith("socket:["):
                own.add(link[8:-1])
    except OSError:
        return []
    for inode, (local, state) in _socket_table(info.pid).items():
        if inode in own and state == "0A" and not _is_loopback(local):
            return [Finding("PROC_NETTOOL_LISTEN", 65, "trait",
                            f"{name} is listening on {local} — reachable from other machines")]
    return []


def _is_loopback(address: str) -> bool:
    host = address.rsplit(":", 1)[0]
    return host.startswith("127.") or host == "::1"


def _decode_address(raw_hex: str) -> str:
    import ipaddress

    addr, port = raw_hex.split(":")
    try:
        raw = bytes.fromhex(addr)
        if len(raw) == 4:
            ip = str(ipaddress.IPv4Address(raw[::-1]))
        else:
            words = [raw[i:i + 4][::-1] for i in range(0, 16, 4)]
            v6 = ipaddress.IPv6Address(b"".join(words))
            ip = str(v6.ipv4_mapped) if v6.ipv4_mapped else str(v6)
    except ValueError:
        ip = addr
    return f"{ip}:{int(port, 16)}"


def _socket_table(pid: int) -> dict[str, tuple[str, str]]:
    """inode -> (local "ip:port", tcp state hex) for TCP sockets in pid's namespace."""
    out: dict[str, tuple[str, str]] = {}
    for table in ("tcp", "tcp6"):
        try:
            with open(f"/proc/{pid}/net/{table}", encoding="ascii") as handle:
                next(handle, None)
                for line in handle:
                    cols = line.split()
                    if len(cols) >= 10:
                        out[cols[9]] = (_decode_address(cols[1]), cols[3])
        except OSError:
            continue
    return out


def _inet_socket_inodes(pid: int) -> dict[str, str]:
    """inode -> remote "ip:port" for the TCP/UDP sockets in pid's network namespace."""
    import ipaddress

    out: dict[str, str] = {}
    for table in ("tcp", "tcp6", "udp", "udp6"):
        try:
            with open(f"/proc/{pid}/net/{table}", encoding="ascii") as handle:
                next(handle, None)
                for line in handle:
                    cols = line.split()
                    if len(cols) < 10:
                        continue
                    addr, port = cols[2].split(":")
                    try:
                        raw = bytes.fromhex(addr)
                        if len(raw) == 4:
                            ip = str(ipaddress.IPv4Address(raw[::-1]))
                        else:
                            words = [raw[i:i + 4][::-1] for i in range(0, 16, 4)]
                            ip = str(ipaddress.IPv6Address(b"".join(words)))
                    except ValueError:
                        ip = addr
                    out[cols[9]] = f"{ip}:{int(port, 16)}"
        except OSError:
            continue
    return out


def _script_path(info: ProcInfo) -> str | None:
    """The script file an interpreter process is running, if any."""
    if not info.argv:
        return None
    interp = info.argv[0].rsplit("/", 1)[-1]
    interp = re.sub(r"[\d.]+$", "", interp) or interp
    if interp not in INTERPRETERS:
        return None
    words = info.argv[1:6]
    for before, arg in zip(["", *words], words, strict=False):
        if before in ("-W", "-X"):
            continue  # python's options that take a value
        if arg in ("-c", "-e", "-m", "-"):
            return None  # inline code: already covered by the behavior rules
        if arg.startswith("-"):
            continue
        opened = re.match(r"^/(?:dev|proc/self)/fd/(\d+)$", arg)
        if opened:  # *its* descriptor, not the one AegisX itself has under that number
            return f"/proc/{info.pid}/fd/{opened[1]}"
        path = arg if arg.startswith("/") else os.path.join(info.cwd or "/", arg)
        return path
    return None


# Container/active-content findings describe documents and images. For a program
# that is already running they are noise: Python, Electron and PyInstaller binaries
# legitimately embed ZIP archives. Only command-rule hits count for executables.
_CONTAINER_RULES = frozenset({
    "FILE_TYPE_MISMATCH", "EMBEDDED_EXECUTABLE", "IMAGE_TRAILING_DATA", "SVG_EMBEDDED_SCRIPT",
    "SVG_EVENT_HANDLER", "SVG_ACTIVE_CONTENT", "HTML_SCRIPT", "HTML_IFRAME",
    "HTML_EVENT_HANDLER", "HTML_OBFUSCATION", "RTF_EMBEDDED_OBJECT", "OFFICE_MACRO",
})


class CodeScanCache:
    """Static scan results keyed by (dev, inode, mtime, size) so a binary is read once."""

    def __init__(self, engine: DetectionEngine, capacity: int = 4096) -> None:
        self.engine = engine
        self.capacity = capacity
        self._cache: dict[tuple[int, int, int, int], list[tuple[str, int, str]]] = {}
        self.scanned = 0

    def findings(self, path: str, label: str, display: str | None = None) -> list[Finding]:
        """Scan ``path`` (cached); report it as ``display`` (defaults to ``path``)."""
        display = display or path
        try:
            st = os.stat(path)
        except OSError:
            return []
        if not os.path.isfile(path) or st.st_size == 0 or st.st_size > MAX_SCRIPT_BYTES * 16:
            return []
        key = (st.st_dev, st.st_ino, int(st.st_mtime), st.st_size)
        hits = self._cache.get(key)
        if hits is None:
            try:
                report = scan_file(path, engine=self.engine)
            except OSError:
                return []
            self.scanned += 1
            hits = [(h.rule_id, h.score, h.line) for h in report.hits
                    if not (report.file_type == "elf" and h.rule_id in _CONTAINER_RULES)]
            if len(self._cache) >= self.capacity:
                self._cache.pop(next(iter(self._cache)))
            self._cache[key] = hits
        return [Finding(f"CODE:{rule}", score, "code", f"{label} {display}: {line}"[:200])
                for rule, score, line in hits]


def code_findings(cache: CodeScanCache, info: ProcInfo) -> list[Finding]:
    out: list[Finding] = []
    exe = info.exe_raw.removesuffix(" (deleted)")
    unmanaged = not exe.startswith(SYSTEM_PREFIXES) and not exe.startswith("/memfd:")
    if exe.startswith("/") and unmanaged:
        # Read via /proc/<pid>/exe so a deleted-but-running binary is still scanned.
        out += cache.findings(f"/proc/{info.pid}/exe", "executable", exe)
    script = _script_path(info)
    if script and not script.startswith(SYSTEM_PREFIXES):
        out += cache.findings(script, "script")
    return out


class ProcessInspector:
    def __init__(self, engine: DetectionEngine, *, scan_code: bool = True) -> None:
        self.engine = engine
        self.scan_code = scan_code
        self.code_cache = CodeScanCache(engine)
        self.boot_epoch = _boot_epoch()

    def inspect(self, info: ProcInfo) -> ProcessVerdict:
        verdict = ProcessVerdict(
            info.pid, info.ppid, info.uid, info.start_ticks,
            info.exe_raw.removesuffix(" (deleted)"), info.argv,
        )
        verdict.findings += behavior_findings(self.engine, info, self.boot_epoch)
        verdict.findings += trait_findings(info)
        verdict.findings += stdio_socket_findings(info)
        verdict.findings += listener_findings(info)
        verdict.findings += context_findings(info)
        if self.scan_code:
            verdict.findings += code_findings(self.code_cache, info)
        # One finding per rule id (keep the strongest).
        best: dict[str, Finding] = {}
        for finding in verdict.findings:
            if finding.rule_id not in best or finding.score > best[finding.rule_id].score:
                best[finding.rule_id] = finding
        verdict.findings = sorted(best.values(), key=lambda f: (-f.score, f.rule_id))
        return verdict

    def sweep(self, *, self_pid: int | None = None) -> list[ProcessVerdict]:
        """Inspect every live process once; return only those with findings."""
        me = self_pid if self_pid is not None else os.getpid()
        out: list[ProcessVerdict] = []
        for pid in list_pids():
            if pid == me:
                continue
            info = read_proc(pid)
            if info is None:
                continue
            verdict = self.inspect(info)
            if verdict.findings:
                out.append(verdict)
        return sorted(out, key=lambda v: -v.score)
