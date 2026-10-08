import copy
import json
import traceback
from typing import Any

import pytest

from aegisx_agent.persistence.protocol import PersistenceProtocolError, decode_snapshot


def response() -> dict[str, Any]:
    scopes = []
    for scope, family in (
        ("systemd_system", "systemd"),
        ("cron_system_file", "cron"),
        ("cron_system_directory", "cron"),
    ):
        scopes.append(
            {
                "scope_id": scope,
                "family": family,
                "root_id": scope,
                "scan_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                "boot_id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
                "started_at": "2026-10-09T01:00:00Z",
                "ended_at": "2026-10-09T01:00:01Z",
                "started_monotonic_ns": 1000000000,
                "ended_monotonic_ns": 2000000000,
                "collector_policy_version": 1,
                "complete": True,
                "failure_category": None,
                "entries": {},
            }
        )
    return {
        "protocol_version": 1,
        "helper_version": "0.1.0",
        "session_id": "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
        "scopes": scopes,
    }


def fingerprint() -> dict[str, Any]:
    return {
        "kind": "regular",
        "sha256": "a" * 64,
        "mode": 420,
        "uid": 0,
        "gid": 0,
        "size_bytes": 10,
    }


def encode(value: dict[str, Any]) -> bytes:
    return json.dumps(value).encode()


def test_valid_empty_scopes_are_complete() -> None:
    parsed = decode_snapshot(encode(response()))
    assert len(parsed) == 3
    assert all(scope.complete for scope in parsed)


def test_valid_regular_and_link_evidence() -> None:
    data = response()
    data["scopes"][0]["entries"] = {
        "demo.service": fingerprint(),
        "multi-user.target.wants/demo.service": {
            "kind": "symlink",
            "sha256": "b" * 64,
            "mode": None,
            "uid": None,
            "gid": None,
            "size_bytes": None,
        },
    }
    parsed = decode_snapshot(encode(data))
    assert parsed[0].entries["demo.service"].size_bytes == 10
    assert parsed[0].entries["multi-user.target.wants/demo.service"].kind == "symlink"


@pytest.mark.parametrize(
    "field,value",
    [
        ("protocol_version", 2),
        ("protocol_version", True),
        ("session_id", "bad"),
        ("helper_version", "\nunsafe"),
        ("extra", "secret"),
    ],
)
def test_bad_envelope_is_rejected(field: str, value: object) -> None:
    data = response()
    data[field] = value
    with pytest.raises(PersistenceProtocolError):
        decode_snapshot(encode(data))


@pytest.mark.parametrize(
    "field,value",
    [
        ("scope_id", "arbitrary"),
        ("family", "cron"),
        ("root_id", "cron_system_file"),
        ("scan_id", "bad"),
        ("boot_id", "bad"),
        ("complete", 1),
        ("collector_policy_version", 2),
        ("collector_policy_version", True),
        ("failure_category", "SCAN_RACE"),
        ("started_at", "2026-10-09T01:00:00"),
        ("ended_at", "2026-10-09T00:59:59Z"),
        ("ended_monotonic_ns", 999999999),
        ("started_monotonic_ns", -1),
        ("ended_monotonic_ns", 7000000000),
        ("entries", []),
        ("extra", "secret"),
    ],
)
def test_bad_scope_is_rejected(field: str, value: object) -> None:
    data = response()
    data["scopes"][0][field] = value
    with pytest.raises(PersistenceProtocolError):
        decode_snapshot(encode(data))


@pytest.mark.parametrize(
    "path",
    [
        "../demo.service",
        "/etc/demo.service",
        "a/../demo.service",
        "a//demo.service",
        "a/./demo.service",
        "demo.service\n",
        "",
        "x" * 4097,
    ],
)
def test_unsafe_paths_are_rejected(path: str) -> None:
    data = response()
    data["scopes"][0]["entries"] = {path: fingerprint()}
    with pytest.raises(PersistenceProtocolError):
        decode_snapshot(encode(data))


@pytest.mark.parametrize(
    "field,value",
    [
        ("sha256", "A" * 64),
        ("sha256", "bad"),
        ("kind", "fifo"),
        ("mode", 4096),
        ("uid", -1),
        ("uid", True),
        ("size_bytes", 262145),
        ("gid", None),
        ("raw_content", "secret"),
    ],
)
def test_bad_fingerprint_is_rejected(field: str, value: object) -> None:
    entry = fingerprint()
    entry[field] = value
    data = response()
    data["scopes"][0]["entries"] = {"demo.service": entry}
    with pytest.raises(PersistenceProtocolError):
        decode_snapshot(encode(data))


def test_incomplete_scope_cannot_carry_partial_entries() -> None:
    data = response()
    data["scopes"][0].update(complete=False, failure_category="SCAN_RACE")
    assert decode_snapshot(encode(data))[0].complete is False
    data["scopes"][0]["entries"] = {"demo.service": fingerprint()}
    with pytest.raises(PersistenceProtocolError):
        decode_snapshot(encode(data))


def test_missing_and_duplicate_scope_are_rejected() -> None:
    data = response()
    data["scopes"].pop()
    with pytest.raises(PersistenceProtocolError):
        decode_snapshot(encode(data))
    data["scopes"].append(copy.deepcopy(data["scopes"][0]))
    with pytest.raises(PersistenceProtocolError):
        decode_snapshot(encode(data))


def test_mixed_scan_or_boot_identity_is_rejected() -> None:
    for field in ("scan_id", "boot_id"):
        data = response()
        data["scopes"][1][field] = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
        with pytest.raises(PersistenceProtocolError):
            decode_snapshot(encode(data))


def test_oversized_response_is_rejected() -> None:
    with pytest.raises(PersistenceProtocolError):
        decode_snapshot(b" " * (4 * 1024 * 1024 + 1))


def test_duplicate_json_keys_are_rejected() -> None:
    raw = encode(response()).replace(
        b'"protocol_version": 1', b'"protocol_version": 1, "protocol_version": 1'
    )
    with pytest.raises(PersistenceProtocolError):
        decode_snapshot(raw)


def test_rejection_traceback_does_not_expose_raw_values() -> None:
    data = response()
    data["scopes"][0]["raw_content"] = "private-fixture-token-not-for-logs"
    try:
        decode_snapshot(encode(data))
    except PersistenceProtocolError as error:
        rendered = "".join(traceback.format_exception(error))
        assert "private-fixture-token-not-for-logs" not in rendered
    else:
        pytest.fail("raw content was accepted")


def test_scope_entries_are_immutable_but_serializable() -> None:
    data = response()
    data["scopes"][0]["entries"] = {"demo.service": fingerprint()}
    parsed = decode_snapshot(encode(data))[0]
    assert json.loads(parsed.model_dump_json())["entries"]["demo.service"]["size_bytes"] == 10
    with pytest.raises(TypeError):
        parsed.entries["other.service"] = parsed.entries["demo.service"]  # type: ignore[index]


def test_aggregate_entry_limit_is_not_only_per_scope() -> None:
    data = response()
    for index in (0, 2):
        data["scopes"][index]["entries"] = {f"{i}.service": fingerprint() for i in range(2100)}
    with pytest.raises(PersistenceProtocolError):
        decode_snapshot(encode(data))


def test_aggregate_file_bytes_are_bounded() -> None:
    data = response()
    large = fingerprint()
    large["size_bytes"] = 262144
    data["scopes"][0]["entries"] = {f"{i}.service": large for i in range(64)}
    assert len(decode_snapshot(encode(data))[0].entries) == 64
    data["scopes"][1]["entries"] = {"extra": fingerprint()}
    with pytest.raises(PersistenceProtocolError):
        decode_snapshot(encode(data))


@pytest.mark.parametrize("path", ["a/b/c/d/e.service", "é" * 2049])
def test_depth_and_utf8_byte_length_are_bounded(path: str) -> None:
    data = response()
    data["scopes"][0]["entries"] = {path: fingerprint()}
    with pytest.raises(PersistenceProtocolError):
        decode_snapshot(encode(data))


def test_link_cannot_smuggle_regular_metadata() -> None:
    data = response()
    item = fingerprint()
    item["kind"] = "symlink"
    data["scopes"][0]["entries"] = {"masked.service": item}
    with pytest.raises(PersistenceProtocolError):
        decode_snapshot(encode(data))


@pytest.mark.parametrize("raw", [b"not json", b"{", b"\xff", b"[" * 3000])
def test_bad_json_is_rejected_safely(raw: bytes) -> None:
    with pytest.raises(PersistenceProtocolError):
        decode_snapshot(raw)


@pytest.mark.parametrize(
    "index,path,kind",
    [
        (1, "shadow", "regular"),
        (2, "foo/bar", "regular"),
        (2, "foo", "symlink"),
        (0, "shadow", "regular"),
        (0, "demo.service.d/no-unit", "regular"),
    ],
)
def test_scope_coverage_cannot_be_broadened(index: int, path: str, kind: str) -> None:
    data = response()
    item = fingerprint()
    if kind == "symlink":
        item.update(kind=kind, mode=None, uid=None, gid=None, size_bytes=None)
    data["scopes"][index]["entries"] = {path: item}
    with pytest.raises(PersistenceProtocolError):
        decode_snapshot(encode(data))
