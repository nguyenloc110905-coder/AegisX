"""The "details" window behind an alert: full explanation + the decision buttons.

A notification is too small to explain a threat, so clicking it (or its "Xem chi tiết"
button) opens a real dialog: kdialog on KDE, zenity elsewhere, and as a last resort
the details page in the default browser. Three buttons map to three decisions; closing
the window means "decide later" (the safe state is kept: a held file stays held, a
paused program stays paused).

Dialogs block, so they always run on a worker thread; the caller gets the chosen key
through a callback and the daemon loop never stalls.
"""

from __future__ import annotations

import html
import os
import shutil
import subprocess
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

from aegisx_api.protect.config import state_home

_SESSION_KEYS = ("WAYLAND_DISPLAY", "DISPLAY", "XAUTHORITY", "XDG_CURRENT_DESKTOP",
                 "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR")


@dataclass(frozen=True)
class Choice:
    key: str
    label: str


Asker = Callable[[str, str, list[Choice]], "str | None"]


def session_env() -> dict[str, str]:
    """os.environ plus the desktop-session variables a GUI child needs.

    A login service can start before the graphical session exports its variables to
    the systemd user manager; reading them back at dialog time fixes that."""
    env = dict(os.environ)
    if all(env.get(k) for k in ("DBUS_SESSION_BUS_ADDRESS",)) and (
        env.get("WAYLAND_DISPLAY") or env.get("DISPLAY")
    ):
        return env
    try:
        out = subprocess.run(
            ["systemctl", "--user", "show-environment"],  # noqa: S607 - systemd's own CLI
            capture_output=True, text=True, timeout=5, check=False,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return env
    for line in out.splitlines():
        key, _, value = line.partition("=")
        if key in _SESSION_KEYS and not env.get(key):
            env[key] = value
    return env


_open: set[subprocess.Popen[str]] = set()  # dialogs on screen right now
_open_lock = threading.Lock()


def _run(argv: list[str]) -> tuple[int, str]:
    """Run one dialog to completion, registered so close_all() can withdraw it."""
    proc = subprocess.Popen(argv, env=session_env(), text=True,  # noqa: S603 - argv list
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL)
    with _open_lock:
        _open.add(proc)
    try:
        out, _ = proc.communicate()
    finally:
        with _open_lock:
            _open.discard(proc)
    return proc.returncode, out or ""


def close_all() -> int:
    """Withdraw every dialog still open (the daemon is stopping: nobody can act on the
    answer). The safe state behind it is kept and is asked again at the next start."""
    with _open_lock:
        procs = list(_open)
    for proc in procs:
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except (OSError, subprocess.TimeoutExpired):
            proc.kill()
    return len(procs)


def _kdialog(binary: str, title: str, markup: str, choices: list[Choice]) -> str | None:
    yes, no, later = choices
    code, _ = _run([binary, "--title", title, "--warningyesnocancel", markup,
                    "--yes-label", yes.label, "--no-label", no.label,
                    "--cancel-label", later.label])
    return {0: yes.key, 1: no.key}.get(code)  # 2 = cancel / window closed


def _pango(markup: str) -> str:
    # zenity speaks Pango, not HTML: keep <b>/<i>/<tt>/<small>, turn <br> into newlines.
    return (markup.replace("<html>", "").replace("</html>", "").replace("<br>", "\n")
            .replace("&nbsp;", " "))


def _zenity(binary: str, title: str, markup: str, choices: list[Choice]) -> str | None:
    yes, no, later = choices
    argv = [binary, "--question", "--title", title, "--width", "640", "--icon", "security-high",
            "--text", _pango(markup), "--ok-label", yes.label,
            "--cancel-label", later.label, "--extra-button", no.label]
    code, out = _run(argv)
    if code == 0:
        return yes.key
    if out.strip() == no.label:
        return no.key
    return None


def _browser(title: str, markup: str) -> None:
    reports = state_home() / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    page = reports / f"{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}.html"
    body = markup.replace("<html>", "").replace("</html>", "")
    page.write_text(
        "<!doctype html><meta charset=utf-8><title>AegisX</title>"
        "<body style='font:15px/1.5 system-ui;max-width:760px;margin:2em auto'>"
        f"<h2>{html.escape(title)}</h2>{body}</body>", encoding="utf-8")
    page.chmod(0o600)
    opener = shutil.which("xdg-open")
    if opener:
        subprocess.Popen([opener, str(page)], env=session_env(),  # noqa: S603
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def available_backend() -> str | None:
    for name in ("kdialog", "zenity"):
        if shutil.which(name):
            return name
    return None


def _info(backend: str, title: str, markup: str) -> None:
    binary = shutil.which(backend) or backend
    if backend == "kdialog":
        argv = [binary, "--title", title, "--msgbox", markup]
    else:
        argv = [binary, "--info", "--title", title, "--width", "640", "--text", _pango(markup)]
    _run(argv)


def ask(title: str, markup: str, choices: list[Choice]) -> str | None:
    """Show the details window and return the chosen key, or None for "decide later".

    ``choices`` is (primary, secondary, later), or a single "close" choice for a
    details-only window. Without kdialog/zenity the details open in the browser and
    None is returned (the caller re-raises the notification so the decision buttons
    are still reachable)."""
    if len(choices) not in (1, 3):
        raise ValueError("ask() takes one choice (close) or three (primary, secondary, later)")
    backend = available_backend()
    try:
        if backend and len(choices) == 1:
            _info(backend, title, markup)
            return None
        if backend == "kdialog":
            return _kdialog(shutil.which("kdialog") or "kdialog", title, markup, choices)
        if backend == "zenity":
            return _zenity(shutil.which("zenity") or "zenity", title, markup, choices)
    except OSError:
        pass
    _browser(title, markup)
    return None


def ask_async(title: str, markup: str, choices: list[Choice],
              on_answer: Callable[[str | None], None],
              asker: Asker | None = None) -> None:
    def run() -> None:
        try:
            answer = (asker or ask)(title, markup, choices)
        except Exception:  # a broken dialog must never take the daemon down
            answer = None
        on_answer(answer)

    threading.Thread(target=run, daemon=True, name="aegisx-dialog").start()
