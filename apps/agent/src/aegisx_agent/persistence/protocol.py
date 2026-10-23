import json

from pydantic import ValidationError

from aegisx_agent.persistence.types import MAX_RESPONSE_BYTES, ScopeSnapshot, SnapshotResponse


class PersistenceProtocolError(ValueError):
    """A response cannot establish the snapshot contract."""


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    value: dict[str, object] = {}
    for key, item in pairs:
        if key in value:
            raise PersistenceProtocolError("duplicate response key")
        value[key] = item
    return value


def decode_response(payload: bytes) -> SnapshotResponse:
    if len(payload) > MAX_RESPONSE_BYTES:
        raise PersistenceProtocolError("snapshot response exceeds limit")
    try:
        # Check duplicate keys before strict JSON-mode Pydantic parsing. Do not
        # expose validation details containing caller-provided raw telemetry.
        json.loads(payload.decode("utf-8"), object_pairs_hook=_unique_object)
        return SnapshotResponse.model_validate_json(payload)
    except (ValidationError, ValueError, UnicodeError, RecursionError):
        raise PersistenceProtocolError("invalid persistence snapshot response") from None


def decode_snapshot(payload: bytes) -> tuple[ScopeSnapshot, ...]:
    return decode_response(payload).scopes
