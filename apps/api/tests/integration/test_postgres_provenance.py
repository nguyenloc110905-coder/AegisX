"""Real HTTP/DB evidence round trips; PostgreSQL is never substituted with SQLite."""

import json
import os
from copy import deepcopy
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

import httpx
import pytest
from sqlalchemy import delete, func, select

from aegisx_api.config import Settings
from aegisx_api.db.base import Base
from aegisx_api.main import create_app
from aegisx_api.models.correlation import CorrelationCandidate
from aegisx_api.models.detection import Detection
from aegisx_api.models.device import Device
from aegisx_api.models.event import Event
from aegisx_api.models.incident import Incident


def metadata(state: str = "available") -> dict:
    common = {
        "version": 1,
        "state": state,
        "capture_method": "sched_process_exec_bprm_file",
        "scope": "final_bprm_file",
    }
    if state == "available":
        return {
            **common,
            "reason": "none",
            "dev_major": 8,
            "dev_minor": 1,
            "inode": 18446744073709551615,
            "file_type": 32768,
            "link_count": 0,
        }
    return {**common, "reason": "read_failure" if state == "unknown" else "feature_unavailable"}


def envelope() -> dict:
    timestamp = datetime.now(UTC).isoformat()
    return {
        "id": str(uuid4()),
        "schema_version": 1,
        "timestamp": timestamp,
        "event_type": "process.exec_observed",
        "source": "process_ebpf",
        "data": {
            "pid": 4242,
            "ppid": 1,
            "name": "true",
            "uid": 1000,
            "executable": "/proc/self/fd/3",
            "executed_at": timestamp,
            "boot_id": str(uuid4()),
            "process_start_time_ns": 1000,
            "kernel_event_time_ns": 2000,
        },
    }


@pytest.fixture(params=["sqlite", pytest.param("postgresql", marks=pytest.mark.integration)])
async def database_client(request, tmp_path):
    if request.param == "postgresql":
        database_url = os.getenv("AEGISX_TEST_POSTGRES_URL")
        if not database_url:
            pytest.skip("requires dedicated PostgreSQL")
        assert database_url.startswith("postgresql+asyncpg://")
    else:
        database_url = f"sqlite+aiosqlite:///{tmp_path / 'provenance.db'}"
    app = create_app(Settings(_env_file=None, environment="test", database_url=database_url))
    device_id = None
    async with app.router.lifespan_context(app):
        if request.param == "sqlite":
            async with app.state.engine.begin() as connection:
                await connection.run_sync(Base.metadata.create_all)
        try:
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://test",
            ) as client:
                response = await client.post(
                    "/api/v1/devices/register",
                    json={
                        "external_id": f"provenance-test-{uuid4()}",
                        "name": "Safe provenance fixture",
                        "os": "Linux",
                        "os_version": "test",
                        "kernel": "test",
                        "architecture": "x86_64",
                    },
                )
                assert response.status_code == 201, response.text
                device_id = UUID(response.json()["device"]["id"])
                headers = {"Authorization": f"Bearer {response.json()['token']}"}
                yield app, client, headers, device_id
        finally:
            if device_id is not None:
                async with app.state.session_factory() as session:
                    await session.execute(delete(Device).where(Device.id == device_id))
                    await session.commit()


async def test_persist_exact_metadata_and_keep_original_evidence_on_replay(database_client) -> None:
    app, client, headers, device_id = database_client
    events = []
    for state in ("available", "unknown", "unavailable", "legacy", "null"):
        event = envelope()
        if state not in {"legacy", "null"}:
            event["data"]["exec_file_provenance"] = metadata(state)
        elif state == "null":
            event["data"]["exec_file_provenance"] = None
        events.append(event)
    response = await client.post(
        "/api/v1/telemetry/events", headers=headers, json={"events": events}
    )
    assert response.status_code == 202, response.text
    assert response.json() == {"accepted": 5, "duplicates": 0}

    # A valid retry with different metadata must NOT enrich or overwrite first evidence.
    replay = deepcopy(events)
    replay[0]["data"]["exec_file_provenance"]["inode"] = 123
    replay[3]["data"]["exec_file_provenance"] = metadata()
    response = await client.post(
        "/api/v1/telemetry/events", headers=headers, json={"events": replay}
    )
    assert response.json() == {"accepted": 0, "duplicates": 5}

    async with app.state.session_factory() as session:
        for index, event in enumerate(events):
            stored = await session.get(Event, UUID(event["id"]))
            assert stored is not None
            assert stored.executable == "/proc/self/fd/3"
            if index < 3:
                assert stored.data["exec_file_provenance"] == event["data"]["exec_file_provenance"]
                if index == 0:
                    assert type(stored.data["exec_file_provenance"]["inode"]) is int
                    assert stored.data["exec_file_provenance"]["inode"] == 18446744073709551615
            else:
                assert "exec_file_provenance" not in stored.data
        detections = list(
            await session.scalars(select(Detection).where(Detection.device_id == device_id))
        )
        assert len(detections) == 5
        for detection in detections:
            assert (detection.rule_id, detection.severity, detection.score_contribution) == (
                "EXEC_FD_PATH",
                "low",
                10,
            )
            assert detection.evidence_event_ids == [str(detection.source_event_id)]
        for model in (CorrelationCandidate, Incident):
            assert (
                await session.scalar(
                    select(func.count()).select_from(model).where(model.device_id == device_id)
                )
                == 0
            )


async def test_zero_link_detection_persists_once_without_promoting_benign_fixture(database_client):
    app, client, headers, device_id = database_client
    unlinked = envelope()
    unlinked["data"]["executable"] = "/usr/bin/true"
    unlinked["data"]["exec_file_provenance"] = {
        **metadata(),
        "version": 2,
        "identity_scope": "kernel_inode_superblock",
        "filesystem_magic": 0xEF53,
    }
    linked = deepcopy(unlinked)
    linked["id"] = str(uuid4())
    linked["data"]["exec_file_provenance"]["link_count"] = 1
    response = await client.post(
        "/api/v1/telemetry/events", headers=headers, json={"events": [unlinked, linked]}
    )
    assert response.status_code == 202, response.text
    assert response.json() == {"accepted": 2, "duplicates": 0}
    changed = deepcopy(unlinked)
    changed["data"]["exec_file_provenance"]["link_count"] = 1
    replay = await client.post(
        "/api/v1/telemetry/events", headers=headers, json={"events": [changed, linked]}
    )
    assert replay.json() == {"accepted": 0, "duplicates": 2}
    async with app.state.session_factory() as session:
        rows = list(
            await session.scalars(select(Detection).where(Detection.device_id == device_id))
        )
        assert len(rows) == 1
        result = rows[0]
        assert (result.rule_id, result.severity, result.score_contribution) == (
            "EXEC_ZERO_LINK_FILE",
            "low",
            10,
        )
        assert result.source_event_id == UUID(unlinked["id"])
        assert result.evidence_event_ids == [unlinked["id"]]
        stored = await session.get(Event, result.source_event_id)
        assert stored.data["exec_file_provenance"]["link_count"] == 0
        for model in (CorrelationCandidate, Incident):
            assert (
                await session.scalar(
                    select(func.count()).select_from(model).where(model.device_id == device_id)
                )
                == 0
            )


@pytest.mark.parametrize(
    "field,value",
    [
        ("pid", True),
        ("pid", 4242.0),
        ("ppid", False),
        ("uid", "1000"),
        ("process_start_time_ns", False),
        ("kernel_event_time_ns", "2000"),
        ("executed_at", 1700000000),
    ],
)
async def test_v2_exec_rejects_http_coercion_before_it_can_create_evidence(
    database_client, field: str, value: object
) -> None:
    app, client, headers, device_id = database_client
    valid = envelope()
    valid["data"]["exec_file_provenance"] = {
        **metadata(),
        "version": 2,
        "identity_scope": "kernel_inode_superblock",
        "filesystem_magic": 0xEF53,
    }
    invalid = deepcopy(valid)
    invalid["id"] = str(uuid4())
    invalid["data"][field] = value
    response = await client.post(
        "/api/v1/telemetry/events", headers=headers, json={"events": [valid, invalid]}
    )
    assert response.status_code == 422
    async with app.state.session_factory() as session:
        for model in (Event, Detection):
            assert (
                await session.scalar(
                    select(func.count()).select_from(model).where(model.device_id == device_id)
                )
                == 0
            )


async def test_v2_context_roundtrip_and_replay_never_upgrade_v1(database_client) -> None:
    app, client, headers, _ = database_client
    legacy = envelope()
    legacy["data"]["exec_file_provenance"] = metadata()
    scoped = envelope()
    scoped["data"]["exec_file_provenance"] = {
        **metadata(),
        "version": 2,
        "identity_scope": "kernel_inode_superblock",
        "filesystem_magic": 18446744073709551615,
    }
    response = await client.post(
        "/api/v1/telemetry/events", headers=headers, json={"events": [legacy, scoped]}
    )
    assert response.status_code == 202, response.text
    assert response.json() == {"accepted": 2, "duplicates": 0}
    changed = deepcopy(legacy)
    changed["data"]["exec_file_provenance"] = deepcopy(scoped["data"]["exec_file_provenance"])
    replay = await client.post(
        "/api/v1/telemetry/events", headers=headers, json={"events": [changed]}
    )
    assert replay.json() == {"accepted": 0, "duplicates": 1}
    async with app.state.session_factory() as session:
        old = await session.get(Event, UUID(legacy["id"]))
        new = await session.get(Event, UUID(scoped["id"]))
        assert old is not None and new is not None
        assert old.data["exec_file_provenance"] == metadata()
        assert new.data["exec_file_provenance"] == scoped["data"]["exec_file_provenance"]


async def test_invalid_metadata_rejects_whole_batch_without_partial_writes(database_client) -> None:
    app, client, headers, device_id = database_client
    valid = envelope()
    valid["data"]["exec_file_provenance"] = metadata()
    invalid = envelope()
    invalid["data"]["exec_file_provenance"] = {**metadata(), "inode": True}
    response = await client.post(
        "/api/v1/telemetry/events", headers=headers, json={"events": [valid, invalid]}
    )
    assert response.status_code == 422
    async with app.state.session_factory() as session:
        for model in (Event, Detection):
            assert (
                await session.scalar(
                    select(func.count()).select_from(model).where(model.device_id == device_id)
                )
                == 0
            )


@pytest.mark.parametrize("state", ["available", "unknown", "unavailable", "legacy"])
async def test_agent_wire_normalization_survives_http_and_exact_database_json(
    database_client, monkeypatch, state
) -> None:
    # Cross-project integration only: production API never imports the agent.
    root = Path(__file__).parents[4]
    monkeypatch.syspath_prepend(str(root / "apps/agent/src"))
    from aegisx_agent.realtime.normalization import ClockAnchor, normalize_kernel_record
    from aegisx_agent.realtime.protocol import HelperMessageType, decode_packet, encode_message

    app, client, headers, device_id = database_client
    document = json.loads((root / "components/ebpf-helper/protocol/golden-v3.json").read_text())
    payload = deepcopy(next(v["payload"] for v in document["vectors"] if v["name"] == "exec"))
    if state == "legacy":
        del payload["exec_file_provenance"]
    elif state != "available":
        payload["exec_file_provenance"] = {
            "version": 2,
            "identity_scope": "kernel_inode_superblock",
            "capture_method": "sched_process_exec_bprm_file",
            "scope": "final_bprm_file",
            "state": state,
            "reason": "read_failure" if state == "unknown" else "feature_unavailable",
        }
    version = 1 if state == "legacy" else 3
    message = decode_packet(
        encode_message(HelperMessageType.PROCESS_EXEC, payload, version=version),
        expected_version=version,
    )
    event = normalize_kernel_record(
        str(device_id),
        message.record,
        ClockAnchor(message.record.event_boottime_ns, datetime.now(UTC)),
    )
    body = {"events": [event.model_dump(mode="json")]}
    response = await client.post("/api/v1/telemetry/events", headers=headers, json=body)
    assert response.status_code == 202, response.text
    assert response.json() == {"accepted": 1, "duplicates": 0}
    async with app.state.session_factory() as session:
        stored = await session.get(Event, UUID(event.id))
        assert stored is not None
        if state == "legacy":
            assert "exec_file_provenance" not in stored.data
        else:
            assert stored.data["exec_file_provenance"] == payload["exec_file_provenance"]
        count = await session.scalar(
            select(func.count()).select_from(Detection).where(Detection.device_id == device_id)
        )
    replay = await client.post("/api/v1/telemetry/events", headers=headers, json=body)
    assert replay.json() == {"accepted": 0, "duplicates": 1}
    async with app.state.session_factory() as session:
        assert (
            await session.scalar(
                select(func.count()).select_from(Detection).where(Detection.device_id == device_id)
            )
            == count
        )
