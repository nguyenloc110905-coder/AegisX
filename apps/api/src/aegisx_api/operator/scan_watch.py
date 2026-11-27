"""On-access file watch: scan files the moment they finish being written, anywhere.

Uses Linux fanotify at MOUNT granularity (FAN_MARK_MOUNT + FAN_CLOSE_WRITE), so a
file downloaded to any path on a watched mount — Downloads, /tmp, Desktop, a USB
mount — is scanned when its writer closes it, not only in one folder. This needs
CAP_SYS_ADMIN (root): it is the privileged, consent-gated counterpart of the manual
`aegisx scan`.

v1 is NOTIFY-ONLY: it inspects and alerts, it never blocks access. Blocking on
access (fanotify permission events) is a separate capability gated behind proven
accuracy, exactly like automatic process blocking — root unlocks the ability, it
does not arm it.
"""
from __future__ import annotations

import argparse
import ctypes
import os
import struct
import sys
from collections import OrderedDict
from datetime import UTC, datetime
from uuid import uuid4

from aegisx_api.detection.types import DetectionResult
from aegisx_api.operator.notify import AlertNotifier
from aegisx_api.operator.scan import (
    _SEV_RANK,
    create_default_engine,
    render,
    scan_file,
)

# fanotify constants (linux/fanotify.h)
FAN_CLOEXEC = 0x00000001
FAN_NONBLOCK = 0x00000002
FAN_CLASS_NOTIF = 0x00000000
FAN_CLOSE_WRITE = 0x00000008
FAN_MARK_ADD = 0x00000001
FAN_MARK_MOUNT = 0x00000010
AT_FDCWD = -100
O_RDONLY = 0

# struct fanotify_event_metadata: event_len, vers, reserved, metadata_len, mask, fd, pid
_META = struct.Struct("IBBHQii")
FANOTIFY_METADATA_VERSION = 3

# Noise we never scan: churny or transient paths and partial downloads.
_SKIP_DIR_PARTS = frozenset(
    {".cache", ".config", ".local", ".git", "node_modules", "__pycache__", "target",
     ".venv", ".mozilla", ".thunderbird", ".steam"}
)
_SKIP_SUFFIXES = (".part", ".crdownload", ".tmp", ".swp", ".swx", ".lock", "~")
_DEFAULT_MAX_BYTES = 64 * 1024 * 1024


def _libc() -> ctypes.CDLL:
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    libc.fanotify_init.restype = ctypes.c_int
    libc.fanotify_init.argtypes = [ctypes.c_uint, ctypes.c_uint]
    libc.fanotify_mark.restype = ctypes.c_int
    libc.fanotify_mark.argtypes = [
        ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p
    ]
    return libc


class _Dedup:
    """Remember recently scanned (dev, inode) so a file written in bursts is scanned once."""

    def __init__(self, capacity: int = 4096) -> None:
        self._seen: OrderedDict[tuple[int, int], None] = OrderedDict()
        self._capacity = capacity

    def fresh(self, dev: int, ino: int) -> bool:
        key = (dev, ino)
        if key in self._seen:
            self._seen.move_to_end(key)
            return False
        self._seen[key] = None
        if len(self._seen) > self._capacity:
            self._seen.popitem(last=False)
        return True


def _should_scan(path: str, roots: list[str], max_bytes: int) -> bool:
    if not any(path == r or path.startswith(r + "/") for r in roots):
        return False
    parts = set(path.split("/"))
    if parts & _SKIP_DIR_PARTS:
        return False
    if path.endswith(_SKIP_SUFFIXES):
        return False
    try:
        st = os.stat(path)
    except OSError:
        return False
    if not os.path.isfile(path) or st.st_size == 0 or st.st_size > max_bytes:
        return False
    return True


def watch(roots: list[str], threshold: int, max_bytes: int, expire_ms: int = 0) -> int:
    """Run the fanotify loop until interrupted. Returns a process exit code."""
    if os.geteuid() != 0:
        print(
            "aegisx scan-watch needs root (CAP_SYS_ADMIN) for on-access scanning.\n"
            "Run it with sudo, or install it as a consented background service.",
            file=sys.stderr,
        )
        return 1
    libc = _libc()
    fan_fd = libc.fanotify_init(FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK, O_RDONLY)
    if fan_fd < 0:
        print(f"fanotify_init failed: {os.strerror(ctypes.get_errno())}", file=sys.stderr)
        return 1

    marked_mounts: set[int] = set()
    for root in roots:
        try:
            dev = os.stat(root).st_dev
        except OSError as error:
            print(f"skip {root}: {error}", file=sys.stderr)
            continue
        if dev in marked_mounts:
            continue
        rc = libc.fanotify_mark(
            fan_fd, FAN_MARK_ADD | FAN_MARK_MOUNT, FAN_CLOSE_WRITE, AT_FDCWD, root.encode()
        )
        if rc < 0:
            print(f"fanotify_mark({root}) failed: {os.strerror(ctypes.get_errno())}",
                  file=sys.stderr)
            continue
        marked_mounts.add(dev)
    if not marked_mounts:
        os.close(fan_fd)
        print("no mount could be watched", file=sys.stderr)
        return 1

    engine = create_default_engine()
    notifier = AlertNotifier(threshold=threshold, expire_ms=expire_ms)
    dedup = _Dedup()
    self_pid = os.getpid()
    print(f"[scan-watch] on-access scanning {len(roots)} path(s), notify-only, "
          f"threshold={threshold}. Ctrl+C to stop.", flush=True)

    import select

    try:
        while True:
            try:
                ready, _, _ = select.select([fan_fd], [], [], 1.0)
            except InterruptedError:
                continue
            if not ready:
                continue
            try:
                buffer = os.read(fan_fd, 4096)
            except BlockingIOError:
                continue
            offset = 0
            while offset + _META.size <= len(buffer):
                event_len, vers, _res, _mlen, mask, fd, pid = _META.unpack_from(buffer, offset)
                offset += event_len
                if vers != FANOTIFY_METADATA_VERSION or fd < 0:
                    if fd >= 0:
                        os.close(fd)
                    continue
                try:
                    path = os.readlink(f"/proc/self/fd/{fd}")
                finally:
                    os.close(fd)
                if pid == self_pid or not (mask & FAN_CLOSE_WRITE):
                    continue
                if not _should_scan(path, roots, max_bytes):
                    continue
                try:
                    st = os.stat(path)
                except OSError:
                    continue
                if not dedup.fresh(st.st_dev, st.st_ino):
                    continue
                _scan_and_alert(path, st.st_ino, engine, notifier, threshold)
    except KeyboardInterrupt:
        print("\n[scan-watch] stopped.", flush=True)
    finally:
        os.close(fan_fd)
    return 0


def _scan_and_alert(path: str, ino: int, engine, notifier: AlertNotifier, threshold: int) -> None:
    try:
        report = scan_file(path, engine=engine)
    except OSError:
        return
    if not report.hits:
        return
    rank = _SEV_RANK.get(report.severity, 0)
    stamp = datetime.now(UTC).strftime("%H:%M:%S")
    print(f"[{stamp}] {report.severity.upper():<9} {path}", flush=True)
    print(render(report), flush=True)
    if rank >= 2 or report.score >= threshold:
        results = [
            DetectionResult(
                device_id=uuid4(), source_event_id=uuid4(), rule_id=h.rule_id,
                timestamp=datetime.now(UTC), severity=h.severity,  # type: ignore[arg-type]
                score_contribution=h.score, reason="on-access file scan",
                evidence_event_ids=(),
            )
            for h in report.hits
        ]
        # Key the alert by inode so two different dangerous files still both pop
        # (the notifier de-dups by this id + rule set).
        notifier.notify(ino, f"downloaded file: {path}", results)


def _default_roots() -> list[str]:
    home = os.path.expanduser("~")
    # System dirs to WATCH for downloads (not temp files we create); S108 N/A.
    candidates = [home, "/tmp", "/var/tmp", "/run/media", "/media", "/mnt"]  # noqa: S108
    return [c for c in candidates if os.path.isdir(c)]


def add_scan_watch_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "paths", nargs="*",
        help="directories whose mounts to watch on-access (default: user-writable areas)",
    )
    parser.add_argument("--notify-threshold", type=int, default=60,
                        help="score at/above which to pop a desktop alert")
    parser.add_argument("--notify-expire", type=int, default=0,
                        help="auto-dismiss the popup after N seconds (default 0 = stay until "
                             "the user clicks Đóng, so an away user never misses an alert)")
    parser.add_argument("--max-bytes", type=int, default=_DEFAULT_MAX_BYTES,
                        help="skip files larger than this (bytes)")


def run_from_arguments(arguments: argparse.Namespace) -> int:
    roots = [os.path.realpath(p) for p in (arguments.paths or _default_roots())]
    return watch(
        roots, arguments.notify_threshold, arguments.max_bytes,
        expire_ms=max(0, arguments.notify_expire) * 1000,
    )
