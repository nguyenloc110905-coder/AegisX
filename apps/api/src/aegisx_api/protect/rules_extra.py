"""Protect-level behavior rules: attack techniques the core rule set does not cover.

Found by the red-team corpus (`labs/redteam/corpus.py`): reverse shells in other
languages and shapes, encoded/downloaded code run by interpreters, covering tracks,
credential theft, container escape, mass encryption/destruction. They look at one
process's command line — including the *code* passed to a shell (`-c`) or an
interpreter (`python -c`, `perl -e`, `ruby -e`, `node -e`, `php -r`, `awk '…'`).

Every rule needs two independent ingredients (e.g. a network socket AND a shell),
which is what keeps ordinary admin one-liners quiet; scores follow the shared bands.
"""

from __future__ import annotations

import itertools
import re
from pathlib import Path

from aegisx_api.protect.procscan import Finding

_INTERPRETER_FLAG = {"python": "-c", "python3": "-c", "python2": "-c", "perl": "-e",
                     "ruby": "-e", "node": "-e", "nodejs": "-e", "php": "-r", "lua": "-e"}
_SHELLS = {"bash", "sh", "dash", "zsh", "ksh", "ash", "fish"}

_SOCKET = re.compile(
    r"socket\.socket\s*\(|create_connection|\bTCPSocket\b|\bfsockopen\b|IO::Socket|"
    r"\bsocket\s*\(\s*S\b|require\(\s*['\"]net['\"]\s*\)|\bnet\.connect\b|net\.Socket|"
    r"/inet/tcp/|/inet/udp/|\bztcp\b|socket\.tcp\(", re.I)
# A real shell on that connection, or a loop that runs what it receives. Starting some
# other program (`subprocess.run(["make"])`) next to a socket is ordinary code.
_SPAWN_SHELL = re.compile(
    r"/bin/(?:ba|da|z|k)?sh\b|['\"](?:ba|z)?sh['\"]|pty\.spawn|os\.dup2|>&\$REPLY|"
    r"\brecv\w*\s*\(.*(?:subprocess\.|popen|\bsystem\s*\(|\bexec\s*\()|"
    r"(?:subprocess\.|popen|\bsystem\s*\(|\bexec\s*\().*\brecv\w*\s*\(", re.I | re.S)
# One-liners that dial out on a raw socket. HTTP libraries are not raw sockets.
_RAW_CONNECT = re.compile(
    r"socket[\s\S]*\.connect(?:_ex)?\s*\(|create_connection\s*\(|\bTCPSocket\b|"
    r"\bfsockopen\s*\(|\bnet\.(?:connect|createConnection)\s*\(|IO::Socket::INET|"
    r"\bconnect\s*\(\s*\w+\s*,\s*(?:pack_)?sockaddr_in")
_DEVNET = re.compile(r"/dev/(?:tcp|udp)/[^/\s]+/\d+")
_INTERACTIVE = re.compile(
    r"\b(?:ba|da|z|k)?sh\b[^|;&]*\s-i\b|\{(?:ba|z)?sh,-i\}|0>&1|<&\d|>&\d|"
    r"while\s+read\b.*\$\w+\s*[^\n]*[<>]&", re.S)
_NET_CLIENT = r"(?:nc|ncat|netcat|telnet|openssl\s+s_client|socat)"
_NET_INTO_SHELL = re.compile(_NET_CLIENT + r"\b[^|;]*\|\s*(?:/bin/|/usr/bin/)?(?:ba|da|z)?sh\b")
_FIFO_SHELL = re.compile(r"\bmkfifo\b.*\b(?:ba|da|z)?sh\b.*\b" + _NET_CLIENT + r"\b", re.S)
_DECODE_INTO_SHELL = re.compile(
    r"(?:\brev\b|\bxxd\s+-r|\bbase32\s+-d|\bgunzip\b|\bzcat\b|\bopenssl\s+\S+.*-d\b)"
    r"[^;]*\|\s*(?:/bin/|/usr/bin/)?(?:ba|da|z)?sh\b")
_PY_ENCODED = re.compile(r"\b(?:exec|eval)\s*\(.*(?:b64decode|base64|decodebytes|zlib\.decompress|"
                         r"marshal\.loads|bytes\.fromhex|codecs\.decode)", re.S)
_DOWNLOAD_EXEC = re.compile(r"(?:urlopen|requests\.get|urllib\.request|http\.client|"
                            r"Net::HTTP|LWP::|file_get_contents\(\s*['\"]https?)"
                            r".*\b(?:exec|eval|subprocess|popen|os\.system|os\.exec\w+)\b|"
                            r"\b(?:exec|eval)\b.*(?:urlopen|requests\.get)",
                            re.S)
_TEMP = r"(?:/tmp|/var/tmp|/dev/shm)/\S+"
_DOWNLOAD_TO_TEMP = re.compile(r"\b(?:curl|wget)\b[^;|&]*\s(?:-o|-O|--output)\s*(" + _TEMP + r")")
_HISTORY = re.compile(r"(?:^|/|\s)\.(?:bash|zsh|sh|python|mysql|psql|node_repl)_history\b|"
                      r"(?:^|/|\s)\.histfile\b")
_SECRET_FILES = re.compile(
    r"\.ssh/id_(?:rsa|dsa|ecdsa|ed25519)(?!\.pub)\b|\.gnupg/|\.aws/credentials|"
    r"\.kube/config|\.docker/config\.json|\.netrc\b|\.pgpass\b|\.git-credentials\b")
_BROWSER_STORES = re.compile(r"Login Data|logins\.json|key[34]\.db|cookies\.sqlite|/Cookies\b|"
                             r"Local State", re.I)
_SECRET_NAMES = re.compile(r"id_(?:rsa|dsa|ecdsa|ed25519|\*|\[)|\*\.pem|\*\.key\b|\*\.kdbx|"
                           r"\*\.ovpn|wallet\.dat|\.git-credentials")


_USER_DIRS = frozenset({"Documents", "Pictures", "Desktop", "Downloads", "Videos", "Music",
                        "Tài liệu", "Ảnh", "Màn hình nền", "Tải xuống", "Video", "Nhạc"})


def _is_home(folder: Path) -> bool:
    return str(folder) == str(Path.home()) or (folder / ".bashrc").exists() or (
        folder / ".ssh").is_dir()


def _is_user_data(target: str) -> bool:
    """A whole home folder, one of its top-level personal folders, or `~/*`."""
    path = Path(target.rstrip("/") or "/")
    if path.name == "*":
        path = path.parent
    if _is_home(path):
        return True
    return path.name in _USER_DIRS and _is_home(path.parent)


def _name(argv: list[str]) -> str:
    return Path(argv[0]).name if argv else ""


def _code(argv: list[str]) -> str | None:
    """The program text a shell/interpreter was handed on its command line."""
    name = re.sub(r"[\d.]+$", "", _name(argv)) or _name(argv)
    if name in _SHELLS:
        for i, arg in enumerate(argv[1:4], start=1):
            if arg == "-c" or (arg.startswith("-") and not arg.startswith("--") and "c" in arg):
                return argv[i + 1] if i + 1 < len(argv) else None
        return None
    flag = _INTERPRETER_FLAG.get(name) or _INTERPRETER_FLAG.get(_name(argv))
    if flag:
        for i, arg in enumerate(argv[1:-1], start=1):
            if arg == flag or (arg.startswith(flag) and len(arg) > len(flag) and arg[1] != "-"):
                return argv[i + 1] if arg == flag else arg[len(flag):]
        return None
    if name in ("awk", "gawk", "mawk", "nawk"):
        return " ".join(a for a in argv[1:] if not a.startswith("-"))
    return None


def extra_findings(argv: list[str], cwd: str = "") -> list[Finding]:
    if not argv:
        return []
    out: list[Finding] = []
    name = _name(argv)
    line = " ".join(argv)
    code = _code(argv)

    def add(rule: str, score: int, why: str) -> None:
        out.append(Finding(rule, score, "behavior", why[:200]))

    # ---- reverse / bind shells ----
    if code:
        if _DEVNET.search(code) and _INTERACTIVE.search(code):
            add("SHELL_NETWORK_REDIRECT", 90, f"shell wired to a network device: {code[:120]}")
        if _NET_INTO_SHELL.search(code) or _FIFO_SHELL.search(code):
            add("NETWORK_PIPE_SHELL", 90, f"network client piped into a shell: {code[:120]}")
        # Interpreter code only: in a shell script "socket" and "subprocess" are just words
        # (zsh's ztcp is the one real shell socket call).
        if _SOCKET.search(code) and _SPAWN_SHELL.search(code) and (
                name not in _SHELLS or "ztcp" in code):
            add("SCRIPT_SOCKET_SHELL", 90, f"{name} opens a network socket and runs a shell")
        elif name not in _SHELLS and _RAW_CONNECT.search(code):
            add("CONTEXT_RAW_CONNECT", 40, f"{name} one-liner opens a raw network connection")
        if name in ("awk", "gawk", "mawk", "nawk") and "/inet/" in code:
            add("SCRIPT_SOCKET_SHELL", 90, "awk with a TCP/UDP network connection (/inet/)")
        if _DECODE_INTO_SHELL.search(code):
            add("PIPE_DECODE_TO_SHELL", 70, f"decoded text piped into a shell: {code[:120]}")
        if name not in _SHELLS and _PY_ENCODED.search(code):
            add("ENCODED_CODE_EXEC", 70, f"{name} runs code it first decodes (hidden payload)")
        if name not in _SHELLS and _DOWNLOAD_EXEC.search(code):
            add("DOWNLOAD_CODE_EXEC", 80, f"{name} downloads code and runs it directly")
        m = _DOWNLOAD_TO_TEMP.search(code)
        if m and re.search(r"chmod\s+[^;|&]*\+x[^;|&]*" + re.escape(m.group(1)), code):
            add("DOWNLOAD_CHMOD_EXEC", 75, f"downloads into a temp folder, makes it executable: "
                                           f"{m.group(1)}")
    # ---- covering tracks ----
    if name in ("ln",) and "/dev/null" in argv and any(_HISTORY.search(a) for a in argv):
        add("HISTORY_WIPE", 70, "shell history redirected to /dev/null")
    if name in ("shred", "rm", "truncate", "srm", "wipe") and any(_HISTORY.search(a) for a in argv):
        add("HISTORY_WIPE", 70, "shell history file destroyed")
    if re.search(r"\bAegisX|aegisx", line) and (
        (name == "systemctl" and any(a in ("stop", "disable", "mask", "kill") for a in argv))
        or name in ("pkill", "killall", "kill")
    ):
        add("AEGISX_TAMPER", 85, "tries to stop or kill AegisX itself")
    # ---- credentials ----
    readers = {"cat", "less", "more", "head", "tail", "cp", "scp", "rsync", "base64", "xxd",
               "od", "strings", "tar", "zip", "7z", "sqlite3", "gpg", "awk", "gawk", "mawk",
               "sed", "tac", "nl", "dd", "cut", "sort", "rev", "vim", "vi", "nano"}
    senders = {"curl", "wget", "nc", "ncat", "netcat", "socat", "scp", "rsync", "ftp", "sftp"}
    # `scp -i KEY …` / `rsync -e "ssh -i KEY"` log in with the key; they do not send it.
    # Only these programs, only a whole `-i` word: a folder named `x-in/` is not an option.
    data_args = argv[1:]
    if name in senders:
        data_args = [re.sub(r"(?:^|(?<=\s))-i\s+\S+", "", a)
                     for before, a in itertools.pairwise(argv)
                     if before not in ("-i", "--key", "--netrc-file")]
    secrets = [a for a in data_args if _SECRET_FILES.search(a)]
    if secrets:
        if name in senders:
            add("CRED_EXFIL", 85, "sends a private key / credential file over the network")
        elif name in readers:
            # Printing or copying a private key, or several secrets at once, is worth a
            # question; one tool config (~/.kube/config) is everyday work.
            serious = len(secrets) > 1 or ".ssh/id_" in secrets[0]
            add("CRED_FILE_READ", 65 if serious else 45, "reads a private key / credential file")
    copies_store = any(_BROWSER_STORES.search(a) for a in argv[1:])
    if name in readers and name != "cat" and copies_store:
        add("CRED_BROWSER_STORE", 75, "copies a browser password/cookie database")
    if name in readers | {"grep", "egrep", "fgrep", "tr", "wc", "diff"} and any(
            a.removeprefix("if=") in ("/etc/shadow", "/etc/gshadow") for a in argv):
        add("CRED_SHADOW_READ", 65, "tries to read the system password hashes")
    elif code and name not in _SHELLS and re.search(r"['\"]/etc/g?shadow['\"]", code):
        add("CRED_SHADOW_READ", 65, f"{name} one-liner opens the system password hashes")
    if name == "crontab" and len(argv) > 1 and argv[-1] not in ("-l", "-e", "-T"):
        add("CONTEXT_CRON_EDIT", 45, "replaces or removes the user's scheduled jobs")
    # Other programs' variables hold tokens and passwords. `self` is only the reader's own.
    others = {m[1] for a in argv[1:] if (m := re.fullmatch(r"/proc/(\d+)/environ", a))}
    if others and name in readers | {"grep", "egrep", "awk", "sed", "tr", "cut", "sort"}:
        if len(others) > 2:
            add("ENVIRON_HARVEST", 70, f"reads the environment of {len(others)} programs")
        else:
            add("CONTEXT_ENVIRON_READ", 45, "reads another program's environment variables")
    if name == "find" and any(_SECRET_NAMES.search(a) for a in argv[1:]):
        add("CONTEXT_SECRET_SEARCH", 45, "searches the disk for keys / credential files")
    if name == "getcap" and "-r" in argv:
        add("CONTEXT_CAP_SEARCH", 40, "searches for programs with file capabilities (recon)")
    # ---- privilege escalation ----
    if name in ("docker", "podman") and "run" in argv:
        mounts = [argv[i + 1] for i, a in enumerate(argv[:-1]) if a in ("-v", "--volume")]
        mounts += [a.split("=", 1)[1] for a in argv if a.startswith(("--volume=", "-v="))]
        if any(m.split(":", 1)[0] in ("/", "/etc", "/root", "/var/run/docker.sock")
               for m in mounts) or "--privileged" in argv or "--pid=host" in argv:
            add("CONTAINER_HOST_ESCAPE", 85, "container given the host's root filesystem or "
                                             "privileges — root on this machine")
    # ---- exposure ----
    if re.search(r"-m\s+(?:http\.server|SimpleHTTPServer)", line) and "127.0.0.1" not in line:
        folder = Path(cwd) if cwd else None
        at_home = folder is not None and (
            str(folder) == str(Path.home()) or (folder / ".ssh").is_dir()
            or (folder / ".bashrc").exists())
        add("SERVE_FILES_TO_NETWORK", 70 if at_home else 45,
            f"serves the folder {cwd or '?'} to other machines")
    # ---- impact ----
    if name == "find" and "-exec" in argv and re.search(
            r"openssl\s+enc|gpg\s+(?:-c|--symmetric|-e)|ccrypt|\b7z\s+a\s+-p", line):
        add("MASS_ENCRYPT", 85, "encrypts many files in place (ransomware behavior)")
    if name == "shred" and "-u" in " ".join(argv) and any(
            "*" in a or a.rstrip("/").endswith(("Documents", "Pictures", "Desktop")) for a in argv):
        add("MASS_SHRED", 80, "irreversibly destroys many of your files")
    if name == "rm" and any(a.startswith("-") and "r" in a.lower() and "f" in a for a in argv[1:]):
        for target in (a for a in argv[1:] if not a.startswith("-")):
            if _is_user_data(target):
                add("MASS_DELETE", 90, f"force-deletes your personal folder {target}")
                break
    if name == "find" and "-exec" in argv and re.search(r"\bshred\b", line):
        add("MASS_SHRED", 80, "irreversibly destroys many files")
    return out
