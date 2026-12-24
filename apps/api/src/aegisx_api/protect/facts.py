"""Facts about a program that /proc only offers while it lives.

Called on the exec stream's reader thread the moment a start is reported: many attack steps
last about a millisecond, and by the time the main loop looks the process, its environment
and the files it used are gone.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

_TEMP = ("/tmp/", "/var/tmp/", "/dev/shm/")  # noqa: S108 - recognized, not used
# Commands worth impersonating: they see passwords, or people trust what they print.
WORTH_SHADOWING = (
    "sudo", "su", "ssh", "scp", "passwd", "login", "gpg", "pkexec", "doas", "ls", "cat", "ps",
    "id", "whoami", "ss", "netstat", "top", "find", "grep", "crontab", "systemctl", "curl",
    "wget", "aegisx",
)
def temp_path_dirs(path: str) -> list[str]:
    """Temp folders searched before the first system folder of this PATH."""
    out = []
    for folder in path.split(":"):
        if folder.rstrip("/") in ("/usr/bin", "/bin", "/usr/sbin", "/sbin"):
            break
        if (folder.rstrip("/") + "/").startswith(_TEMP):
            out.append(folder.rstrip("/"))
    return out


# AppImage and PyInstaller programs unpack their own libraries here at every start.
_BUNDLE = re.compile(r"^/tmp/(?:\.mount_|_MEI)")
_LIBRARY_DIRS = ("/usr/lib64", "/usr/lib/x86_64-linux-gnu", "/usr/lib")


def in_temp(path: str, cwd: str = "") -> str:
    """The plain form of `path` when it leads into a temp folder (./x, /usr/../tmp/x), or ""."""
    if not path.startswith("/") and not cwd:
        return ""
    plain = re.sub("^/+", "/", os.path.normpath(os.path.join(cwd or "/", path)))
    return plain if (plain + "/").startswith(_TEMP) else ""


# Variables naming code that a program runs by itself before its real work:
# variable -> (programs that obey it, where the file stands in the value; None: all of it).
STARTUP_VARIABLES: dict[str, tuple[re.Pattern[str], re.Pattern[str] | None]] = {
    "BASH_ENV": (re.compile(r"bash"), None),
    "ENV": (re.compile(r"sh|bash|dash|m?ksh\w*|ash|busybox"), None),
    "PYTHONSTARTUP": (re.compile(r"python[\d.]*"), None),
    "PERL5OPT": (re.compile(r"perl[\d.]*"), re.compile(r"(?:-I\s*|-Mlib=)(\S+)")),
    "RUBYOPT": (re.compile(r"ruby[\d.]*|irb"), re.compile(r"-[rI]\s*([./]\S+)")),
    "NODE_OPTIONS": (re.compile(r"node(?:js)?[\d.-]*"), re.compile(
        r"(?:--require|-r|--import|--(?:experimental-)?loader)[= ]\s*[\"']?(?:file://)?"
        r"([./][^\s\"']+)")),
    "JAVA_TOOL_OPTIONS": (re.compile(r"javac?"), re.compile(
        r"-(?:javaagent|agentpath):([^\s=]+)")),
}


def startup_facts(env: dict[str, str], program: str, argv0: str, cwd: str) -> dict[str, object]:
    """`BASH_ENV=/tmp/x bash -c true` runs /tmp/x: which such file will this program load?"""
    for variable, (programs, where) in STARTUP_VARIABLES.items():
        value = env.get(variable, "")
        if not value or not programs.fullmatch(program.rsplit("/", 1)[-1]):
            continue
        called_sh = argv0.rsplit("/", 1)[-1].lstrip("-") == "sh"
        if variable == "BASH_ENV":
            if called_sh:  # bash called as `sh` ignores it
                continue
            if "$(" in value or "`" in value:  # bash runs commands written in the value itself
                return {"startup": f"BASH_ENV={value[:120]}", "startup_exists": True}
        for name in (where.findall(value) if where else [value]):
            path = in_temp(name, cwd) or in_temp(os.path.realpath(os.path.join(cwd or "/", name)))
            exists = bool(path) and os.path.exists(path)
            if path and (exists or name.startswith("/")):
                return {"startup": f"{variable}={path}", "startup_exists": exists}
    return {}


def search_path_facts(variable: str, value: str, cwd: str = "") -> dict[str, object]:
    """LD_LIBRARY_PATH / PYTHONPATH leading into a temp folder, and what there would take the
    place of a system library (or run by itself in every Python program)."""
    for entry in value.split(":"):
        folder = in_temp(entry, cwd) if entry else ""
        if not folder or _BUNDLE.match(folder):
            continue
        try:
            names = os.listdir(folder)[:500]
        except OSError:
            names = []
        if variable == "PYTHONPATH":
            fakes = [n for n in names if n in ("sitecustomize.py", "usercustomize.py")
                     or n.removesuffix(".py") in sys.stdlib_module_names]
        else:
            fakes = [n for n in names if ".so" in n
                     and any(Path(d, n).exists() for d in _LIBRARY_DIRS)]
        return {"search_path": f"{variable}={folder}", "search_fakes": tuple(fakes[:5])}
    return {}


_FD_ARG = re.compile(r"^/(?:dev|proc/(?:self|\d+))/fd/(\d+)$")


# Programs that write executables (gcc, x86_64-linux-gnu-gcc-14, clang++, ld.bfd, go …).
BUILDER = re.compile(r"(?:^|-)(?:gcc|g\+\+|cc|c\+\+|clang(?:\+\+)?|ld(?:\.\w+)?|lld|mold|rustc|tcc|"
                     r"go|link)(?:-[\d.]+)?$")


def capture_facts(pid: int, ppid: int, argv: tuple[str, ...],
                  executable: str = "") -> dict[str, object]:
    """Read what would be gone by the time the main loop looks. Must stay cheap."""
    # Most fleeting first: a pipeline stage or `ls` is gone within a millisecond.
    facts: dict[str, object] = {}
    hooks: dict[str, str] = {}
    try:
        facts["stdin_pipe"] = os.readlink(f"/proc/{pid}/fd/0").startswith("pipe:")
    except OSError:
        pass
    try:
        with open(f"/proc/{pid}/environ", "rb") as handle:
            for entry in handle.read(256 * 1024).split(b"\0"):
                if entry.startswith(b"PATH="):
                    path = entry[5:].decode("utf-8", "replace")
                    facts["path_env"] = path
                    fakes = tuple(f"{folder}/{name}" for folder in temp_path_dirs(path)
                                  for name in WORTH_SHADOWING
                                  if os.path.lexists(f"{folder}/{name}"))
                    if fakes:
                        facts["path_fakes"] = fakes
                elif entry.startswith((b"LD_PRELOAD=", b"LD_AUDIT=")):
                    value = entry.partition(b"=")[2].decode("utf-8", "replace")
                    for library in re.split(r"[ :]+", value):
                        if library.startswith(_TEMP):
                            facts["preload"] = library
                            facts["preload_exists"] = os.path.exists(library)
                elif entry.startswith((b"LD_LIBRARY_PATH=", b"PYTHONPATH=")):
                    name, _, value = entry.decode("utf-8", "replace").partition("=")
                    facts.update(search_path_facts(name, value))
                elif entry.partition(b"=")[0].decode("utf-8", "replace") in STARTUP_VARIABLES:
                    name, _, value = entry.decode("utf-8", "replace").partition("=")
                    hooks[name] = value
    except OSError:
        pass
    cwd = ""
    if not executable.startswith("/") or (argv and BUILDER.search(argv[0].rsplit("/", 1)[-1])):
        try:
            cwd = facts["cwd"] = os.readlink(f"/proc/{pid}/cwd")
        except OSError:
            pass
    started = os.path.normpath(os.path.join(cwd, executable)) if cwd or executable[:1] == "/" \
        else ""
    try:
        real = os.readlink(f"/proc/{pid}/exe")
    except OSError:  # gone already: what the path leads to is the next best answer
        real = os.path.realpath(started) if started and os.path.exists(started) else started
    if real:
        facts["exe_real"] = real
    if hooks and argv:
        try:
            here = os.readlink(f"/proc/{pid}/cwd")
        except OSError:
            here = ""
        facts.update(startup_facts(hooks, real, argv[0], here))
    if started.startswith(_TEMP) and started != real and os.path.islink(started) \
            and os.path.realpath(started) == real:
        facts["run_link"] = started
    script = next((a for a in argv[1:] if not a.startswith("-")), "")
    named = _FD_ARG.match(script)
    if named and "-c" not in argv:
        try:
            facts["script_fd"] = os.readlink(f"/proc/{pid}/fd/{named[1]}")
        except OSError:
            pass
    if argv and BUILDER.search(argv[0].rsplit("/", 1)[-1]):
        # The kernel event carries only the first arguments, each cut short: `-o …` of a
        # real build is easily lost. A compiler lives long enough to ask for all of it.
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as handle:
                raw = handle.read(1 << 20)
            full = tuple(os.fsdecode(a) for a in raw.rstrip(b"\0").split(b"\0"))
            if full[0] == argv[0]:  # still the same program
                facts["build_argv"] = full
        except OSError:
            pass
    if argv and argv[0].rsplit("/", 1)[-1] in ("rm", "unlink", "shred"):
        targets = {a for a in argv[1:] if a.startswith("/")}
        try:
            for fd in os.listdir(f"/proc/{ppid}/fd") if targets else ():
                if int(fd) > 2:
                    link = os.readlink(f"/proc/{ppid}/fd/{fd}").removesuffix(" (deleted)")
                    if link in targets:
                        facts["held_deleted"] = link
                        break
        except OSError:
            pass
    return facts
