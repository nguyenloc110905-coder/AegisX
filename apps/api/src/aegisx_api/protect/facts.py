"""Facts about a program that /proc only offers while it lives.

Called on the exec stream's reader thread the moment a start is reported: many attack steps
last about a millisecond, and by the time the main loop looks the process, its environment
and the files it used are gone.
"""

from __future__ import annotations

import os
import re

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


_FD_ARG = re.compile(r"^/(?:dev|proc/(?:self|\d+))/fd/(\d+)$")


def capture_facts(pid: int, ppid: int, argv: tuple[str, ...]) -> dict[str, object]:
    """Read what would be gone by the time the main loop looks. Must stay cheap."""
    facts: dict[str, object] = {}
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
    except OSError:
        pass
    script = next((a for a in argv[1:] if not a.startswith("-")), "")
    named = _FD_ARG.match(script)
    if named and "-c" not in argv:
        try:
            facts["script_fd"] = os.readlink(f"/proc/{pid}/fd/{named[1]}")
        except OSError:
            pass
    try:
        facts["stdin_pipe"] = os.readlink(f"/proc/{pid}/fd/0").startswith("pipe:")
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
