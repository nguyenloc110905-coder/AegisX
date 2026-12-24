"""Minimal unprivileged inotify watcher (ctypes, no dependency, no root).

fanotify (``scan-watch``) sees a whole mount but needs root. Download protection
for one user only needs that user's folders, which inotify covers without any
privilege: a file is reported when its writer closes it (IN_CLOSE_WRITE) or when
it is renamed into place (IN_MOVED_TO — how browsers finish a ``.part`` file).
"""

from __future__ import annotations

import ctypes
import os
import struct
from collections.abc import Iterator

IN_CLOSE_WRITE = 0x00000008
IN_MOVED_TO = 0x00000080
IN_CREATE = 0x00000100
IN_DELETE_SELF = 0x00000400
IN_MOVE_SELF = 0x00000800
IN_IGNORED = 0x00008000
IN_ISDIR = 0x40000000
IN_Q_OVERFLOW = 0x00004000
IN_ONLYDIR = 0x01000000
IN_NONBLOCK = 0o4000
IN_CLOEXEC = 0o2000000

_EVENT = struct.Struct("iIII")  # wd, mask, cookie, len
FILE_MASK = IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE | IN_DELETE_SELF | IN_MOVE_SELF | IN_ONLYDIR
SKIP_DIR_NAMES = frozenset({
    ".git", "node_modules", "__pycache__", ".venv", "venv", ".cache", "target", ".tox",
    "systemd-private", ".X11-unix", ".ICE-unix",
})
MAX_WATCHES = 2048


class InotifyWatcher:
    def __init__(self) -> None:
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        self._add = libc.inotify_add_watch
        self._add.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
        self._add.restype = ctypes.c_int
        self._rm = libc.inotify_rm_watch
        self._rm.argtypes = [ctypes.c_int, ctypes.c_int]
        self.fd = libc.inotify_init1(IN_NONBLOCK | IN_CLOEXEC)
        if self.fd < 0:
            raise OSError(ctypes.get_errno(), "inotify_init1 failed")
        self._paths: dict[int, tuple[str, int]] = {}  # wd -> (dir, remaining depth)
        self.overflowed = 0

    @property
    def watch_count(self) -> int:
        return len(self._paths)

    def watched(self) -> list[str]:
        return sorted(p for p, _ in self._paths.values())

    def add_tree(self, root: str, depth: int) -> int:
        """Watch ``root`` and its subdirectories down to ``depth`` levels."""
        added = 0
        stack = [(root, depth)]
        while stack and len(self._paths) < MAX_WATCHES:
            path, remaining = stack.pop()
            if self._add_one(path, remaining):
                added += 1
            if remaining <= 0:
                continue
            try:
                with os.scandir(path) as entries:
                    for entry in entries:
                        if entry.is_dir(follow_symlinks=False) and entry.name not in SKIP_DIR_NAMES:
                            if not entry.name.startswith("."):
                                stack.append((entry.path, remaining - 1))
            except OSError:
                continue
        return added

    def _add_one(self, path: str, remaining: int) -> bool:
        wd = self._add(self.fd, os.fsencode(path), FILE_MASK)
        if wd < 0:
            return False
        self._paths[wd] = (path, remaining)
        return True

    def read(self) -> Iterator[str]:
        """Yield full paths of files that were just finished (written or moved in)."""
        try:
            buffer = os.read(self.fd, 64 * 1024)
        except BlockingIOError:
            return
        offset = 0
        while offset + _EVENT.size <= len(buffer):
            wd, mask, _cookie, length = _EVENT.unpack_from(buffer, offset)
            raw = buffer[offset + _EVENT.size : offset + _EVENT.size + length]
            offset += _EVENT.size + length
            if mask & IN_Q_OVERFLOW:
                self.overflowed += 1
                continue
            if mask & IN_IGNORED:
                self._paths.pop(wd, None)
                continue
            parent = self._paths.get(wd)
            if parent is None:
                continue
            name = os.fsdecode(raw.rstrip(b"\x00"))
            if not name:
                continue
            full = os.path.join(parent[0], name)
            if mask & IN_ISDIR:
                # A new folder inside a watched tree (e.g. an extracted archive).
                if mask & (IN_CREATE | IN_MOVED_TO) and parent[1] > 0:
                    if name not in SKIP_DIR_NAMES and not name.startswith("."):
                        self.add_tree(full, parent[1] - 1)
                continue
            if mask & (IN_CLOSE_WRITE | IN_MOVED_TO):
                yield full

    def close(self) -> None:
        try:
            os.close(self.fd)
        except OSError:
            pass
