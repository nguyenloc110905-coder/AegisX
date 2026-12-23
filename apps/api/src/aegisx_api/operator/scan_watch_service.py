"""Consent-gated install of the on-access scanner as a boot service.

`scan-watch-enable` writes a systemd *system* unit that runs `aegisx scan-watch`
as root at boot, so on-access scanning is always on without the user starting it
each time — the privileged, install-once counterpart of the manual command. It is
the fanotify analogue of `realtime-enable`: root is granted once, at install, not
per download. `scan-watch-disable` removes it. Both shell out to sudo for the
systemd steps and nothing else.

Notify-only: the installed service never blocks a file; blocking on access is a
separate capability gated behind proven accuracy.
"""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

from aegisx_api.operator.scan_watch import _default_roots

UNIT_NAME = "aegisx-scan-watch.service"
UNIT_PATH = Path("/etc/systemd/system") / UNIT_NAME


def _repo_root() -> Path:
    # <repo>/apps/api/src/aegisx_api/operator/scan_watch_service.py -> parents[5] = <repo>.
    # Derive from the package, not sys.executable (a venv symlink resolves to the
    # uv base interpreter and gives the wrong root).
    return Path(__file__).resolve().parents[5]


def _exec_start(roots: list[str], threshold: int) -> str:
    repo = _repo_root()
    parts = [
        str(repo / "apps/api/.venv/bin/python"),
        "-I",
        "-B",
        "-m",
        "aegisx_api.operator.cli",
        "--env-file",
        str(repo / ".env"),
        "scan-watch",
        *roots,
        "--notify-threshold",
        str(threshold),
    ]
    return " ".join(parts)


def _selinux_line() -> str:
    # On SELinux-enforcing hosts, init_t may not exec a binary that lives in the
    # user's home (a dev checkout: user_home_t). Run the service unconfined so it
    # can exec the venv python. Ignored when SELinux is off. A packaged install to
    # a system path would not need this.
    try:
        enforcing = Path("/sys/fs/selinux/enforce").read_text().strip() == "1"
    except OSError:
        enforcing = False
    return "SELinuxContext=system_u:system_r:unconfined_service_t:s0\n" if enforcing else ""


def _unit_text(roots: list[str], threshold: int) -> str:
    return (
        "[Unit]\n"
        "Description=AegisX on-access file scanner (fanotify, notify-only)\n"
        "After=multi-user.target\n\n"
        "[Service]\n"
        "Type=simple\n"
        f"ExecStart={_exec_start(roots, threshold)}\n"
        f"{_selinux_line()}"
        "Restart=on-failure\n"
        "RestartSec=5\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )


def _sudo(args: list[str], *, input_bytes: bytes | None = None) -> int:
    return subprocess.run(  # noqa: S603 - fixed argv, no shell
        ["sudo", "-A", *args] if _askpass() else ["sudo", *args],
        input=input_bytes,
        check=False,
    ).returncode


def _askpass() -> bool:
    import os

    return bool(os.environ.get("SUDO_ASKPASS"))


def enable(roots: list[str], threshold: int) -> int:
    unit = _unit_text(roots, threshold).encode()
    # Write the unit via sudo (tee), then reload + enable --now.
    if _sudo(["tee", str(UNIT_PATH)], input_bytes=unit) != 0:
        print("[failed] could not write the unit file", file=sys.stderr)
        return 1
    if _sudo(["systemctl", "daemon-reload"]) != 0:
        return 1
    if _sudo(["systemctl", "enable", "--now", UNIT_NAME]) != 0:
        print("[failed] could not enable the service", file=sys.stderr)
        return 1
    print(
        f"[ok] On-access scanning enabled and started; it runs at every boot.\n"
        f"     watching: {', '.join(roots)}\n"
        f"     logs: sudo journalctl -u {UNIT_NAME} -f   ·   disable: aegisx scan-watch-disable"
    )
    return 0


def disable() -> int:
    _sudo(["systemctl", "disable", "--now", UNIT_NAME])
    _sudo(["rm", "-f", str(UNIT_PATH)])
    _sudo(["systemctl", "daemon-reload"])
    print("[ok] On-access scanning disabled and removed from boot.")
    return 0


def add_enable_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("paths", nargs="*", help="dirs to watch (default: user-writable areas)")
    parser.add_argument("--notify-threshold", type=int, default=60)


def run_enable(arguments: argparse.Namespace) -> int:
    roots = arguments.paths or _default_roots()
    return enable([str(Path(p).resolve()) for p in roots], arguments.notify_threshold)


def run_disable(_arguments: argparse.Namespace) -> int:
    return disable()
