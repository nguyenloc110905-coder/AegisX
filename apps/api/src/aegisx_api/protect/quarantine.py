"""Quarantine: move a dangerous file out of reach — reversibly — and a trust list.

A quarantined file is moved into ``$XDG_DATA_HOME/aegisx/quarantine/<id>/payload``
with its execute bits removed and the folder closed to other users, next to a
``meta.json`` that records where it came from and why. Nothing is deleted:
``restore`` puts it back exactly where it was (and trusts its hash so it is not
quarantined again), ``delete`` is a separate, explicit step.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import uuid
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

from aegisx_api.protect.config import config_home, data_home


def quarantine_root() -> Path:
    return data_home() / "quarantine"


@dataclass
class QuarantineEntry:
    id: str
    original_path: str
    sha256: str
    size: int
    mode: int
    score: int
    severity: str
    rules: list[str]
    quarantined_at: str


def sha256_file(path: str | Path, limit: int = 256 * 1024 * 1024) -> str:
    digest = hashlib.sha256()
    read = 0
    with open(path, "rb") as handle:
        while read < limit:
            chunk = handle.read(1 << 20)
            if not chunk:
                break
            digest.update(chunk)
            read += len(chunk)
    return digest.hexdigest()


class Quarantine:
    def __init__(self, root: Path | None = None) -> None:
        self.root = root or quarantine_root()

    def payload(self, entry: QuarantineEntry) -> Path:
        return self._dir(entry.id) / "payload"

    def _dir(self, entry_id: str) -> Path:
        if not entry_id or "/" in entry_id or entry_id.startswith("."):
            raise ValueError("bad quarantine id")
        return self.root / entry_id

    def add(
        self, path: str, *, sha256: str, score: int, severity: str, rules: list[str]
    ) -> QuarantineEntry:
        source = Path(path)
        st = source.lstat()
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("only regular files are quarantined")
        entry = QuarantineEntry(
            id=datetime.now(UTC).strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:6],
            original_path=str(source.absolute()),
            sha256=sha256,
            size=st.st_size,
            mode=stat.S_IMODE(st.st_mode),
            score=score,
            severity=severity,
            rules=sorted(set(rules)),
            quarantined_at=datetime.now(UTC).isoformat(),
        )
        target = self._dir(entry.id)
        self.root.mkdir(parents=True, exist_ok=True)
        os.chmod(self.root, 0o700)
        target.mkdir(mode=0o700)
        payload = target / "payload"
        shutil.move(str(source), payload)  # rename on the same fs, copy+unlink across
        os.chmod(payload, 0o400)  # never executable while quarantined
        (target / "meta.json").write_text(json.dumps(asdict(entry), indent=2), encoding="utf-8")
        return entry

    def entries(self) -> list[QuarantineEntry]:
        out: list[QuarantineEntry] = []
        if not self.root.is_dir():
            return out
        for child in sorted(self.root.iterdir()):
            try:
                raw = json.loads((child / "meta.json").read_text(encoding="utf-8"))
                out.append(QuarantineEntry(**raw))
            except (OSError, ValueError, TypeError):
                continue
        return out

    def get(self, entry_id: str) -> QuarantineEntry:
        meta = self._dir(entry_id) / "meta.json"
        try:
            return QuarantineEntry(**json.loads(meta.read_text(encoding="utf-8")))
        except FileNotFoundError:
            raise KeyError(entry_id) from None

    def restore(self, entry_id: str, *, to: str | None = None) -> Path:
        entry = self.get(entry_id)
        dest = Path(to) if to else Path(entry.original_path)
        if dest.exists():
            dest = dest.with_name(dest.name + ".restored")
        dest.parent.mkdir(parents=True, exist_ok=True)
        payload = self.payload(entry)
        os.chmod(payload, 0o600)
        shutil.move(str(payload), dest)
        os.chmod(dest, entry.mode)
        shutil.rmtree(self._dir(entry_id), ignore_errors=True)
        return dest

    def delete(self, entry_id: str) -> None:
        entry = self.get(entry_id)
        shutil.rmtree(self._dir(entry.id))

    def trash(self, entry_id: str, trash_root: Path | None = None) -> Path:
        """"Xoá" from a popup: move the file to the desktop Trash (freedesktop.org
        trash spec), so a mis-click is recoverable from Dolphin/Nautilus. It stays
        non-executable (0400). Returns its path inside the Trash."""
        from urllib.parse import quote

        entry = self.get(entry_id)
        root = trash_root or data_home().parent / "Trash"
        files, info = root / "files", root / "info"
        files.mkdir(parents=True, exist_ok=True)
        info.mkdir(parents=True, exist_ok=True)
        base = Path(entry.original_path).name or entry.id
        name, n = base, 1
        while (files / name).exists() or (info / f"{name}.trashinfo").exists():
            n += 1
            name = f"{base}.{n}"
        (info / f"{name}.trashinfo").write_text(
            "[Trash Info]\n"
            f"Path={quote(entry.original_path)}\n"
            f"DeletionDate={datetime.now().strftime('%Y-%m-%dT%H:%M:%S')}\n",
            encoding="utf-8",
        )
        target = files / name
        shutil.move(str(self.payload(entry)), target)
        shutil.rmtree(self._dir(entry.id), ignore_errors=True)
        return target


class TrustList:
    """SHA-256 hashes the user has said are safe (restored or explicitly trusted)."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path or config_home() / "trusted-hashes.txt"
        self._hashes: set[str] = set()
        self._mtime = -1.0
        self._reload()

    def _reload(self) -> None:
        try:
            mtime = self.path.stat().st_mtime
        except OSError:
            self._hashes, self._mtime = set(), -1.0
            return
        if mtime == self._mtime:
            return
        try:
            lines = self.path.read_text(encoding="utf-8").splitlines()
        except OSError:
            return
        self._hashes = {ln.split()[0].lower() for ln in lines if ln.strip() and ln[0] != "#"}
        self._mtime = mtime

    def __contains__(self, sha256: str) -> bool:
        self._reload()  # cheap stat; picks up `aegisx trust` from another terminal
        return sha256.lower() in self._hashes

    def add(self, sha256: str, note: str = "") -> None:
        if sha256.lower() in self:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "a", encoding="utf-8") as handle:
            handle.write(f"{sha256.lower()}  {note}".rstrip() + "\n")
        self._reload()
