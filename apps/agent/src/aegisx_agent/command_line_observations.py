"""Bounded snapshot evidence; fingerprint acknowledgement follows durable journaling."""

import hashlib
import json
import os
import tempfile
from collections import OrderedDict
from collections.abc import Iterable
from pathlib import Path

import structlog

from aegisx_agent.events import Observation
from aegisx_agent.realtime.reconciliation import ProcessSnapshot

logger = structlog.get_logger(__name__)


class CommandLineObservationTracker:
    def __init__(
        self, *, max_entries: int = 4096, max_events: int = 40, state_path: Path | None = None
    ) -> None:
        if not 1 <= max_entries <= 4096 or max_events < 1:
            raise ValueError("command observation bounds are invalid")
        self._max_entries = max_entries
        self._max_events = max_events
        self._state_path = state_path
        self._delivered: OrderedDict[tuple[int, str], str] = OrderedDict()
        self._load()

    @staticmethod
    def _fingerprint(observation: Observation) -> str:
        data = observation.data
        encoded = json.dumps(
            [data["command_line"], data["command_line_complete"]],
            ensure_ascii=True,
            separators=(",", ":"),
        ).encode()
        return hashlib.sha256(encoded).hexdigest()

    def observe(self, snapshot: ProcessSnapshot) -> tuple[Observation, ...]:
        observations: list[Observation] = []
        # Absence is never evidence here, especially during an incomplete scan.
        # A first-run backlog must not delay fresh commands behind older PIDs.
        for process in sorted(snapshot.processes, key=lambda item: (-item.create_time, item.pid)):
            if not process.command_line:
                continue
            observation = Observation(
                event_type="process.command_line_observed",
                source="process_snapshot",
                data={
                    "pid": process.pid,
                    "ppid": process.ppid,
                    "name": process.name,
                    "executable": process.executable,
                    "user": process.user,
                    "command_line": list(process.command_line),
                    "started_at": process.started_at,
                    "command_line_complete": process.command_line_complete,
                },
            )
            identity = (process.pid, process.started_at)
            if self._delivered.get(identity) == self._fingerprint(observation):
                continue
            observations.append(observation)
            if len(observations) >= self._max_events:
                break
        return tuple(observations)

    def acknowledge(self, observations: Iterable[Observation]) -> None:
        updated = self._delivered.copy()
        for observation in observations:
            identity = (int(observation.data["pid"]), str(observation.data["started_at"]))
            updated[identity] = self._fingerprint(observation)
            updated.move_to_end(identity)
        while len(updated) > self._max_entries:
            updated.popitem(last=False)
        if updated == self._delivered:
            return
        try:
            self._save(updated)
        except OSError as error:
            # The journal already owns the evidence. A cache failure may cause
            # replay, but must neither stop collection nor suppress that retry.
            logger.warning(
                "command_observation_cache_write_failed",
                failure_category=type(error).__name__,
                evidence_remained_local=True,
            )
            return
        self._delivered = updated

    def _load(self) -> None:
        if self._state_path is None:
            return
        try:
            raw = json.loads(self._state_path.read_text(encoding="utf-8"))
            if raw["version"] != 1 or len(raw["fingerprints"]) > self._max_entries:
                return
            loaded: OrderedDict[tuple[int, str], str] = OrderedDict()
            for pid, started_at, digest in raw["fingerprints"]:
                if type(pid) is not int or pid <= 0 or not isinstance(started_at, str):
                    return
                if not isinstance(digest, str) or len(digest) != 64:
                    return
                loaded[(pid, started_at)] = digest
            self._delivered = loaded
        except (OSError, ValueError, KeyError, TypeError):
            # A missing/corrupt acknowledgement cache permits re-observation.
            return

    def _save(self, delivered: OrderedDict[tuple[int, str], str]) -> None:
        path = self._state_path
        if path is None:
            return
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                json.dump(
                    {
                        "version": 1,
                        "fingerprints": [
                            [pid, started_at, digest]
                            for (pid, started_at), digest in delivered.items()
                        ],
                    },
                    stream,
                )
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
            directory = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass
