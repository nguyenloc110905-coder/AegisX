"""Ordinary-user domain validation, not an installed sandbox acceptance verdict."""

import hashlib
import json
import os
import struct
import sys
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import Field, field_validator, model_validator

from aegisx_agent.persistence.protocol import _unique_object, decode_response
from aegisx_agent.persistence.types import MAX_RESPONSE_BYTES, StrictModel

_SOURCES = {
    "etc/systemd/system": "systemd_system",
    "etc/crontab": "cron_system_file",
    "etc/cron.d": "cron_system_directory",
}
_MAX_EXPECTATION = 4096


class SnapshotExpectation(StrictModel):
    version: Literal[1]
    boot_id: UUID
    started_ns: Annotated[int, Field(ge=0, le=2**63 - 1)]
    observed_ns: Annotated[int, Field(ge=0, le=2**63 - 1)]
    received_ns: Annotated[int, Field(ge=0, le=2**63 - 1)]
    unavailable_sources: Annotated[
        tuple[Literal["etc/systemd/system", "etc/crontab", "etc/cron.d"], ...],
        Field(max_length=3),
    ]

    @field_validator("version", mode="before")
    @classmethod
    def integer_version(cls, value: object) -> object:
        if type(value) is not int:
            raise ValueError("invalid expectation version")
        return value

    @model_validator(mode="after")
    def coherent(self) -> Self:
        if not self.started_ns <= self.observed_ns <= self.received_ns:
            raise ValueError("invalid acquisition interval")
        if len(self.unavailable_sources) != len(set(self.unavailable_sources)):
            raise ValueError("duplicate unavailable source")
        return self


def validate_snapshot(payload: bytes, expectation: bytes) -> dict[str, object]:
    if not 0 < len(expectation) <= _MAX_EXPECTATION:
        raise ValueError("invalid acquisition expectation")
    json.loads(expectation, object_pairs_hook=_unique_object)
    expected = SnapshotExpectation.model_validate_json(expectation)
    response = decode_response(payload)  # Exactly the decoder used by PersistenceClient.
    unavailable = {_SOURCES[path] for path in expected.unavailable_sources}
    for scope in response.scopes:
        if (
            scope.boot_id != expected.boot_id
            or not expected.started_ns <= scope.started_monotonic_ns <= expected.observed_ns
            or not expected.observed_ns <= scope.ended_monotonic_ns <= expected.received_ns
            or (scope.scope_id in unavailable and scope.complete)
        ):
            raise ValueError("snapshot does not match acquired process evidence")
    return {
        "version": 1,
        "outcome": "SNAPSHOT_VALIDATED",
        "snapshot_sha256": hashlib.sha256(payload).hexdigest(),
        "boot_id": str(expected.boot_id),
        "session_id": str(response.session_id),
        "scan_id": str(response.scopes[0].scan_id),
        "started_ns": min(s.started_monotonic_ns for s in response.scopes),
        "ended_ns": max(s.ended_monotonic_ns for s in response.scopes),
        "complete_scopes": sorted(s.scope_id for s in response.scopes if s.complete),
        "incomplete_scopes": {
            s.scope_id: s.failure_category for s in response.scopes if not s.complete
        },
        "entry_count": sum(len(s.entries) for s in response.scopes),
    }


def main() -> int:
    try:
        if os.getuid() == 0 or os.getuid() != os.geteuid() or os.getgid() != os.getegid():
            raise ValueError("ordinary-user decoder required")
        if sys.argv[1:] == ["--check"]:
            print('{"version":1,"outcome":"DECODER_READY"}')
            return 0
        if len(sys.argv) != 1:
            raise ValueError("unsupported decoder arguments")
        header = sys.stdin.buffer.read(4)
        if len(header) != 4:
            raise ValueError("missing expectation")
        size = struct.unpack("!I", header)[0]
        if not 0 < size <= _MAX_EXPECTATION:
            raise ValueError("expectation exceeds bound")
        expected = sys.stdin.buffer.read(size)
        if len(expected) != size:
            raise ValueError("incomplete expectation")
        payload = sys.stdin.buffer.read(MAX_RESPONSE_BYTES + 1)
        result = validate_snapshot(payload, expected)
    except (OSError, ValueError, RecursionError):
        # Never print Pydantic errors, raw configuration paths or telemetry.
        print('{"version":1,"outcome":"REJECTED","category":"INVALID_SNAPSHOT"}')
        return 2
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
