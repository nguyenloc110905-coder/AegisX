from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4

import httpx
import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload
from structlog.testing import capture_logs

from aegisx_api.config import Settings
from aegisx_api.db.base import Base
from aegisx_api.main import create_app
from aegisx_api.models.correlation import CorrelationCandidate
from aegisx_api.models.detection import Detection
from aegisx_api.models.event import Event
from aegisx_api.services.telemetry_ingestion import TelemetryIngestionService


@pytest.fixture
async def app_and_client(tmp_path: Path):
    settings = Settings(
        _env_file=None,
        environment="test",
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'telemetry.db'}",
    )
    app = create_app(settings)
    async with app.state.engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        yield app, client
    await app.state.engine.dispose()


async def register(client: httpx.AsyncClient) -> str:
    response = await client.post(
        "/api/v1/devices/register",
        json={
            "external_id": "telemetry-device-01",
            "name": "Telemetry Device",
            "os": "Linux",
            "os_version": "Fedora 42",
            "kernel": "6.15.9",
            "architecture": "x86_64",
        },
    )
    return response.json()["token"]


def process_started_event(
    event_id: str,
    *,
    timestamp: datetime | None = None,
    started_at: datetime | None = None,
) -> dict:
    observed_at = timestamp or datetime.now(UTC)
    return {
        "id": event_id,
        "schema_version": 1,
        "timestamp": observed_at.isoformat(),
        "event_type": "process.started",
        "source": "process_collector",
        "severity_hint": "normal",
        "data": {
            "pid": 4242,
            "ppid": 1,
            "name": "python",
            "executable": "/usr/bin/python3",
            "user": "student",
            "command_line": ["python3", "demo.py"],
            "started_at": (started_at or observed_at).isoformat(),
        },
        "metadata": {},
    }


def listener_opened_event(event_id: str, *, timestamp: datetime) -> dict:
    return {
        "id": event_id,
        "schema_version": 1,
        "timestamp": timestamp.isoformat(),
        "event_type": "network.listener_opened",
        "source": "network_collector",
        "severity_hint": "normal",
        "data": {
            "pid": 4242,
            "local_ip": "127.0.0.1",
            "local_port": 8080,
            "protocol": "tcp",
            "state": "LISTEN",
        },
        "metadata": {},
    }


def realtime_process_event(event_id: str, event_type: str = "process.started") -> dict:
    observed_at = datetime(2026, 9, 28, 8, 0, tzinfo=UTC)
    identity = {
        "boot_id": "11111111-2222-3333-4444-555555555555",
        "process_start_time_ns": 1_000_000_000,
        "kernel_event_time_ns": 1_000_000_100,
    }
    common = {
        "id": event_id,
        "schema_version": 1,
        "timestamp": observed_at.isoformat(),
        "event_type": event_type,
        "source": "process_ebpf",
        "severity_hint": "normal",
        "metadata": {},
    }
    if event_type == "process.started":
        common["data"] = {
            "pid": 4242,
            "ppid": 1,
            "name": "python",
            "executable": None,
            "user": None,
            "command_line": [],
            "started_at": observed_at.isoformat(),
            "uid": 1000,
            **identity,
        }
    elif event_type == "process.exec_observed":
        common["data"] = {
            "pid": 4242,
            "ppid": 1,
            "name": "python",
            "executable": "/usr/bin/python3",
            "executed_at": observed_at.isoformat(),
            "uid": 1000,
            **identity,
        }
    else:
        common["data"] = {
            "pid": 4242,
            "started_at": observed_at.isoformat(),
            "exit_code": None,
            "signal": 15,
            **identity,
        }
    return common


class RaisingCorrelationService:
    def strategy_ids_for(self, new_detections: Sequence[Detection]) -> tuple[str, ...]:
        return ("TEST_PARTIAL_FAILURE",)

    async def correlate(
        self,
        session: AsyncSession,
        device_id: UUID,
        new_detections: Sequence[Detection],
        window: timedelta,
    ) -> int:
        session.add(
            CorrelationCandidate(
                correlation_key="f" * 64,
                device_id=device_id,
                strategy_id="TEST_PARTIAL_FAILURE",
                start_timestamp=new_detections[0].timestamp,
                end_timestamp=new_detections[-1].timestamp,
                confidence="low",
                aggregate_score=5,
                reason="Temporary candidate created before a forced test failure.",
                detections=list(new_detections),
                events=[detection.source_event for detection in new_detections],
            )
        )
        await session.flush()
        raise RuntimeError("forced correlation failure")


@pytest.mark.asyncio
async def test_ingestion_requires_valid_device_token(app_and_client) -> None:
    _, client = app_and_client
    response = await client.post(
        "/api/v1/telemetry/events",
        headers={"Authorization": "Bearer invalid-token"},
        json={"events": [process_started_event(str(uuid4()))]},
    )

    assert response.status_code == 401
    assert response.json()["detail"]["code"] == "invalid_device_token"


@pytest.mark.asyncio
async def test_ingestion_is_typed_and_idempotent(app_and_client) -> None:
    app, client = app_and_client
    token = await register(client)
    event_id = str(uuid4())
    request = {"events": [process_started_event(event_id)]}
    headers = {"Authorization": f"Bearer {token}"}

    first = await client.post("/api/v1/telemetry/events", headers=headers, json=request)
    second = await client.post("/api/v1/telemetry/events", headers=headers, json=request)

    assert first.status_code == 202
    assert first.json() == {"accepted": 1, "duplicates": 0}
    assert second.status_code == 202
    assert second.json() == {"accepted": 0, "duplicates": 1}
    async with app.state.session_factory() as session:
        count = await session.scalar(select(func.count()).select_from(Event))
        detection_count = await session.scalar(select(func.count()).select_from(Detection))
    assert count == 1
    assert detection_count == 0


@pytest.mark.asyncio
async def test_irrelevant_event_persists_without_detection(app_and_client) -> None:
    app, client = app_and_client
    token = await register(client)
    response = await client.post(
        "/api/v1/telemetry/events",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "events": [
                {
                    "id": str(uuid4()),
                    "schema_version": 1,
                    "timestamp": datetime.now(UTC).isoformat(),
                    "event_type": "system.status",
                    "source": "system_collector",
                    "severity_hint": "normal",
                    "data": {
                        "hostname": "test",
                        "os": "Linux",
                        "kernel": "test",
                        "uptime_seconds": 1,
                        "cpu_count": 1,
                        "memory_total_bytes": 1024,
                    },
                    "metadata": {},
                }
            ]
        },
    )

    assert response.status_code == 202
    async with app.state.session_factory() as session:
        detection_count = await session.scalar(select(func.count()).select_from(Detection))
    assert detection_count == 0


@pytest.mark.asyncio
async def test_ingestion_rejects_payload_for_wrong_event_type(app_and_client) -> None:
    _, client = app_and_client
    token = await register(client)
    event = process_started_event(str(uuid4()))
    event["event_type"] = "system.status"

    response = await client.post(
        "/api/v1/telemetry/events",
        headers={"Authorization": f"Bearer {token}"},
        json={"events": [event]},
    )

    assert response.status_code == 422


@pytest.mark.asyncio
async def test_ingestion_accepts_typed_network_listener(app_and_client) -> None:
    app, client = app_and_client
    token = await register(client)
    event_id = str(uuid4())
    event = {
        "id": event_id,
        "schema_version": 1,
        "timestamp": datetime.now(UTC).isoformat(),
        "event_type": "network.listener_observed",
        "source": "network_collector",
        "severity_hint": "normal",
        "data": {
            "pid": 4242,
            "local_ip": "127.0.0.1",
            "local_port": 8080,
            "protocol": "tcp",
            "state": "LISTEN",
        },
        "metadata": {},
    }

    response = await client.post(
        "/api/v1/telemetry/events",
        headers={"Authorization": f"Bearer {token}"},
        json={"events": [event]},
    )

    assert response.status_code == 202
    async with app.state.session_factory() as session:
        stored = await session.scalar(select(Event).where(Event.id == UUID(event_id)))
        detection_count = await session.scalar(select(func.count()).select_from(Detection))
    assert stored is not None
    assert stored.local_port == 8080
    assert detection_count == 0


@pytest.mark.asyncio
async def test_ingestion_accepts_typed_process_exit_without_detection(app_and_client) -> None:
    app, client = app_and_client
    token = await register(client)
    event_id = uuid4()
    response = await client.post(
        "/api/v1/telemetry/events",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "events": [
                {
                    "id": str(event_id),
                    "schema_version": 1,
                    "timestamp": datetime.now(UTC).isoformat(),
                    "event_type": "process.exited",
                    "source": "process_collector",
                    "severity_hint": "normal",
                    "data": {
                        "pid": 4242,
                        "started_at": "2026-09-03T01:00:00+00:00",
                    },
                    "metadata": {},
                }
            ]
        },
    )

    assert response.status_code == 202
    async with app.state.session_factory() as session:
        stored = await session.get(Event, event_id)
        detection_count = await session.scalar(select(func.count()).select_from(Detection))
    assert stored is not None
    assert stored.event_type == "process.exited"
    assert stored.process_id == 4242
    assert detection_count == 0


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "event_type",
    ["process.started", "process.exec_observed", "process.exited"],
)
async def test_realtime_process_identity_is_validated_promoted_and_persisted(
    app_and_client,
    event_type: str,
) -> None:
    app, client = app_and_client
    token = await register(client)
    event_id = uuid4()

    response = await client.post(
        "/api/v1/telemetry/events",
        headers={"Authorization": f"Bearer {token}"},
        json={"events": [realtime_process_event(str(event_id), event_type)]},
    )

    assert response.status_code == 202
    async with app.state.session_factory() as session:
        stored = await session.get(Event, event_id)
        detection_count = await session.scalar(
            select(func.count()).select_from(Detection).where(Detection.source_event_id == event_id)
        )
    assert stored is not None
    assert stored.process_boot_id == UUID("11111111-2222-3333-4444-555555555555")
    assert stored.process_start_time_ns == 1_000_000_000
    assert stored.kernel_event_time_ns == 1_000_000_100
    if event_type != "process.started":
        assert detection_count == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("missing", ["boot_id", "process_start_time_ns", "kernel_event_time_ns"])
async def test_realtime_process_rejects_partial_identity(app_and_client, missing: str) -> None:
    _, client = app_and_client
    token = await register(client)
    event = realtime_process_event(str(uuid4()))
    event["data"].pop(missing)

    response = await client.post(
        "/api/v1/telemetry/events",
        headers={"Authorization": f"Bearer {token}"},
        json={"events": [event]},
    )

    assert response.status_code == 422


@pytest.mark.asyncio
async def test_process_ebpf_and_exec_require_complete_kernel_identity(app_and_client) -> None:
    _, client = app_and_client
    token = await register(client)
    ebpf_start = realtime_process_event(str(uuid4()))
    for field in ("boot_id", "process_start_time_ns", "kernel_event_time_ns"):
        ebpf_start["data"].pop(field)
    exec_event = realtime_process_event(str(uuid4()), "process.exec_observed")
    exec_event["source"] = "test"
    exec_event["data"].pop("boot_id")

    for event in (ebpf_start, exec_event):
        response = await client.post(
            "/api/v1/telemetry/events",
            headers={"Authorization": f"Bearer {token}"},
            json={"events": [event]},
        )
        assert response.status_code == 422


@pytest.mark.asyncio
async def test_coverage_gap_persists_without_detection_and_rejects_invented_categories(
    app_and_client,
) -> None:
    app, client = app_and_client
    token = await register(client)
    event_id = uuid4()
    event = {
        "id": str(event_id),
        "schema_version": 1,
        "timestamp": "2026-09-28T08:01:00+00:00",
        "event_type": "telemetry.coverage_gap",
        "source": "coverage_reporter",
        "severity_hint": "normal",
        "data": {
            "gap_id": str(uuid4()),
            "component": "realtime_process",
            "category": "RING_BUFFER_LOSS",
            "started_at": "2026-09-28T08:00:00+00:00",
            "ended_at": "2026-09-28T08:01:00+00:00",
            "dropped_event_count": 2,
            "recovery_mode": "realtime",
            "reason": "helper ring buffer reported lost records",
        },
        "metadata": {},
    }

    accepted = await client.post(
        "/api/v1/telemetry/events",
        headers={"Authorization": f"Bearer {token}"},
        json={"events": [event]},
    )
    event["id"] = str(uuid4())
    event["data"]["category"] = "MADE_UP_FAILURE"
    rejected = await client.post(
        "/api/v1/telemetry/events",
        headers={"Authorization": f"Bearer {token}"},
        json={"events": [event]},
    )

    assert accepted.status_code == 202
    assert rejected.status_code == 422
    async with app.state.session_factory() as session:
        assert await session.get(Event, event_id) is not None
        assert (
            await session.scalar(
                select(func.count())
                .select_from(Detection)
                .where(Detection.source_event_id == event_id)
            )
            == 0
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("mutate", "value"),
    [
        ("timestamp", "2026-09-28T08:00:00"),
        ("process_start_time_ns", -1),
        ("kernel_event_time_ns", 999_999_999),
    ],
)
async def test_realtime_process_rejects_naive_or_invalid_time_evidence(
    app_and_client,
    mutate: str,
    value: object,
) -> None:
    _, client = app_and_client
    token = await register(client)
    event = realtime_process_event(str(uuid4()))
    if mutate == "timestamp":
        event["timestamp"] = value
    else:
        event["data"][mutate] = value

    response = await client.post(
        "/api/v1/telemetry/events",
        headers={"Authorization": f"Bearer {token}"},
        json={"events": [event]},
    )

    assert response.status_code == 422


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("dropped_event_count", -1),
        ("recovery_mode", "magical"),
        ("ended_at", "2026-09-28T07:59:59+00:00"),
    ],
)
async def test_coverage_gap_rejects_invalid_counts_recovery_and_time_range(
    app_and_client,
    field: str,
    value: object,
) -> None:
    _, client = app_and_client
    token = await register(client)
    event = {
        "id": str(uuid4()),
        "schema_version": 1,
        "timestamp": "2026-09-28T08:01:00+00:00",
        "event_type": "telemetry.coverage_gap",
        "source": "coverage_reporter",
        "data": {
            "gap_id": str(uuid4()),
            "component": "realtime_process",
            "category": "HELPER_DISCONNECTED",
            "started_at": "2026-09-28T08:00:00+00:00",
            "ended_at": "2026-09-28T08:01:00+00:00",
            "dropped_event_count": None,
            "recovery_mode": "polling",
            "reason": "helper disconnected",
        },
    }
    event["data"][field] = value

    response = await client.post(
        "/api/v1/telemetry/events",
        headers={"Authorization": f"Bearer {token}"},
        json={"events": [event]},
    )

    assert response.status_code == 422


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("event_type", "data", "expected_detection_count"),
    [
        (
            "network.listener_opened",
            {
                "pid": 4242,
                "local_ip": "127.0.0.1",
                "local_port": 8080,
                "protocol": "tcp",
                "state": "LISTEN",
            },
            1,
        ),
        (
            "network.listener_closed",
            {
                "pid": None,
                "local_ip": "::",
                "local_port": 5353,
                "protocol": "udp",
                "state": "NONE",
            },
            0,
        ),
        (
            "network.connection_opened",
            {
                "pid": 4242,
                "local_ip": "192.0.2.10",
                "local_port": 50000,
                "remote_ip": "198.51.100.20",
                "remote_port": 443,
                "protocol": "tcp",
                "state": "ESTABLISHED",
            },
            0,
        ),
        (
            "network.connection_closed",
            {
                "pid": None,
                "local_ip": "192.0.2.10",
                "local_port": 50000,
                "remote_ip": "198.51.100.20",
                "remote_port": 443,
                "protocol": "tcp",
                "state": "ESTABLISHED",
            },
            0,
        ),
    ],
)
async def test_ingestion_accepts_typed_network_transition(
    app_and_client,
    event_type: str,
    data: dict,
    expected_detection_count: int,
) -> None:
    app, client = app_and_client
    token = await register(client)
    event_id = uuid4()

    response = await client.post(
        "/api/v1/telemetry/events",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "events": [
                {
                    "id": str(event_id),
                    "schema_version": 1,
                    "timestamp": datetime.now(UTC).isoformat(),
                    "event_type": event_type,
                    "source": "network_collector",
                    "severity_hint": "normal",
                    "data": data,
                    "metadata": {},
                }
            ]
        },
    )

    assert response.status_code == 202
    async with app.state.session_factory() as session:
        stored = await session.get(Event, event_id)
        detection_count = await session.scalar(select(func.count()).select_from(Detection))
    assert stored is not None
    assert stored.event_type == event_type
    assert detection_count == expected_detection_count


@pytest.mark.asyncio
async def test_ingestion_persists_one_immutable_candidate_for_repeated_evidence(
    app_and_client,
) -> None:
    app, client = app_and_client
    token = await register(client)
    headers = {"Authorization": f"Bearer {token}"}
    process_timestamp = datetime(2026, 9, 3, 1, 0, tzinfo=UTC)
    listener_timestamp = process_timestamp + timedelta(minutes=1)
    process_event_id = uuid4()
    listener_event_id = uuid4()
    repeated_listener_event_id = uuid4()
    process_request = {
        "events": [
            process_started_event(
                str(process_event_id),
                timestamp=process_timestamp,
                started_at=process_timestamp,
            )
        ]
    }
    listener_request = {
        "events": [listener_opened_event(str(listener_event_id), timestamp=listener_timestamp)]
    }

    process_response = await client.post(
        "/api/v1/telemetry/events", headers=headers, json=process_request
    )
    listener_response = await client.post(
        "/api/v1/telemetry/events", headers=headers, json=listener_request
    )

    assert process_response.status_code == 202
    assert listener_response.status_code == 202
    async with app.state.session_factory() as session:
        candidate = await session.scalar(
            select(CorrelationCandidate).options(
                selectinload(CorrelationCandidate.detections),
                selectinload(CorrelationCandidate.events),
            )
        )
        assert candidate is not None
        original = {
            "id": candidate.id,
            "correlation_key": candidate.correlation_key,
            "end_timestamp": candidate.end_timestamp,
            "aggregate_score": candidate.aggregate_score,
            "detection_ids": {detection.id for detection in candidate.detections},
            "event_ids": {event.id for event in candidate.events},
        }
        assert candidate.strategy_id == "PROCESS_LISTENER_ACTIVITY"
        assert candidate.confidence == "low"
        assert candidate.aggregate_score == 5
        assert candidate.reason == (
            "A listener-open transition was associated with the recently started process identity."
        )
        assert candidate.start_timestamp == process_timestamp.replace(tzinfo=None)
        assert candidate.end_timestamp == listener_timestamp.replace(tzinfo=None)
        assert len(candidate.detections) == 1
        assert {event.id for event in candidate.events} == {
            process_event_id,
            listener_event_id,
        }

    repeated_response = await client.post(
        "/api/v1/telemetry/events",
        headers=headers,
        json={
            "events": [
                listener_opened_event(
                    str(repeated_listener_event_id),
                    timestamp=listener_timestamp + timedelta(minutes=1),
                )
            ]
        },
    )
    duplicate_response = await client.post(
        "/api/v1/telemetry/events", headers=headers, json=listener_request
    )

    assert repeated_response.status_code == 202
    assert repeated_response.json() == {"accepted": 1, "duplicates": 0}
    assert duplicate_response.status_code == 202
    assert duplicate_response.json() == {"accepted": 0, "duplicates": 1}
    async with app.state.session_factory() as session:
        candidates = (
            await session.scalars(
                select(CorrelationCandidate).options(
                    selectinload(CorrelationCandidate.detections),
                    selectinload(CorrelationCandidate.events),
                )
            )
        ).all()
        assert len(candidates) == 1
        persisted = candidates[0]
        assert {
            "id": persisted.id,
            "correlation_key": persisted.correlation_key,
            "end_timestamp": persisted.end_timestamp,
            "aggregate_score": persisted.aggregate_score,
            "detection_ids": {detection.id for detection in persisted.detections},
            "event_ids": {event.id for event in persisted.events},
        } == original


@pytest.mark.asyncio
async def test_realtime_process_event_correlates_without_process_detection(app_and_client) -> None:
    app, client = app_and_client
    token = await register(client)
    headers = {"Authorization": f"Bearer {token}"}
    process_id = uuid4()
    listener_id = uuid4()
    process = realtime_process_event(str(process_id))
    listener_timestamp = datetime.fromisoformat(process["timestamp"]) + timedelta(seconds=1)

    assert (
        await client.post(
            "/api/v1/telemetry/events",
            headers=headers,
            json={"events": [process]},
        )
    ).status_code == 202
    assert (
        await client.post(
            "/api/v1/telemetry/events",
            headers=headers,
            json={
                "events": [listener_opened_event(str(listener_id), timestamp=listener_timestamp)]
            },
        )
    ).status_code == 202

    async with app.state.session_factory() as session:
        candidate = await session.scalar(
            select(CorrelationCandidate).options(
                selectinload(CorrelationCandidate.detections),
                selectinload(CorrelationCandidate.events),
            )
        )
        process_detection_count = await session.scalar(
            select(func.count())
            .select_from(Detection)
            .where(Detection.source_event_id == process_id)
        )

    assert candidate is not None
    assert process_detection_count == 0
    assert len(candidate.detections) == 1
    assert candidate.detections[0].rule_id == "LISTENER_OPENED"
    assert {item.id for item in candidate.events} == {process_id, listener_id}


@pytest.mark.asyncio
async def test_new_detection_cannot_persist_a_historical_only_correlation(
    app_and_client,
) -> None:
    app, client = app_and_client
    token = await register(client)
    headers = {"Authorization": f"Bearer {token}"}
    process_a_timestamp = datetime(2026, 9, 3, 0, 0, tzinfo=UTC)
    process_b_timestamp = process_a_timestamp + timedelta(minutes=4)
    listener_one_timestamp = process_a_timestamp + timedelta(minutes=5)
    listener_two_timestamp = process_a_timestamp + timedelta(minutes=6)
    process_a_event_id = uuid4()
    process_b_event_id = uuid4()
    listener_one_event_id = uuid4()
    listener_two_event_id = uuid4()
    events = (
        process_started_event(
            str(process_a_event_id),
            timestamp=process_a_timestamp,
            started_at=process_a_timestamp,
        ),
        process_started_event(
            str(process_b_event_id),
            timestamp=process_b_timestamp,
            started_at=process_b_timestamp,
        ),
        listener_opened_event(str(listener_one_event_id), timestamp=listener_one_timestamp),
        listener_opened_event(str(listener_two_event_id), timestamp=listener_two_timestamp),
    )

    for index, event in enumerate(events):
        response = await client.post(
            "/api/v1/telemetry/events",
            headers=headers,
            json={"events": [event]},
        )
        assert response.status_code == 202
        assert response.json() == {"accepted": 1, "duplicates": 0}
        if index == 2:
            async with app.state.session_factory() as session:
                candidate_count = await session.scalar(
                    select(func.count()).select_from(CorrelationCandidate)
                )
            assert candidate_count == 0

    async with app.state.session_factory() as session:
        event_count = await session.scalar(select(func.count()).select_from(Event))
        detection_count = await session.scalar(select(func.count()).select_from(Detection))
        candidate = await session.scalar(
            select(CorrelationCandidate).options(selectinload(CorrelationCandidate.events))
        )
    assert event_count == 4
    assert detection_count == 2
    assert candidate is not None
    assert candidate.start_timestamp == process_b_timestamp.replace(tzinfo=None)
    assert candidate.end_timestamp == listener_two_timestamp.replace(tzinfo=None)
    assert {event.id for event in candidate.events} == {
        process_b_event_id,
        listener_two_event_id,
    }


@pytest.mark.asyncio
async def test_correlation_failure_preserves_authoritative_event_and_detection_rows(
    app_and_client,
) -> None:
    app, client = app_and_client
    app.state.telemetry_ingestion_service = TelemetryIngestionService(
        app.state.detection_engine,
        RaisingCorrelationService(),
        app.state.incident_service,
        timedelta(seconds=app.state.settings.correlation_window_seconds),
    )
    token = await register(client)
    timestamp = datetime(2026, 9, 3, 2, 0, tzinfo=UTC)
    with capture_logs() as logs:
        response = await client.post(
            "/api/v1/telemetry/events",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "events": [
                    process_started_event(str(uuid4()), timestamp=timestamp, started_at=timestamp),
                    listener_opened_event(str(uuid4()), timestamp=timestamp + timedelta(minutes=1)),
                ]
            },
        )

    assert response.status_code == 202
    assert response.json() == {"accepted": 2, "duplicates": 0}
    async with app.state.session_factory() as session:
        event_count = await session.scalar(select(func.count()).select_from(Event))
        detection_count = await session.scalar(select(func.count()).select_from(Detection))
        candidate_count = await session.scalar(
            select(func.count()).select_from(CorrelationCandidate)
        )
    assert event_count == 2
    assert detection_count == 1
    assert candidate_count == 0
    failure_log = next(entry for entry in logs if entry["event"] == "correlation_outcome")
    assert failure_log == {
        "event": "correlation_outcome",
        "log_level": "error",
        "strategy_ids": ["TEST_PARTIAL_FAILURE"],
        "device_id": failure_log["device_id"],
        "outcome": "failed",
        "failure_category": "RuntimeError",
        "evidence_committed": True,
    }
    assert "triggering_event_ids" not in failure_log


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("include_listener", "expected_outcome", "expected_candidate_count"),
    [(False, None, 0), (True, "candidate_created", 1)],
)
async def test_correlation_success_logs_bounded_outcome_after_commit(
    app_and_client,
    include_listener: bool,
    expected_outcome: str | None,
    expected_candidate_count: int,
) -> None:
    _, client = app_and_client
    token = await register(client)
    timestamp = datetime(2026, 9, 3, 3, 0, tzinfo=UTC)
    events = [process_started_event(str(uuid4()), timestamp=timestamp, started_at=timestamp)]
    if include_listener:
        events.append(
            listener_opened_event(str(uuid4()), timestamp=timestamp + timedelta(minutes=1))
        )

    with capture_logs() as logs:
        response = await client.post(
            "/api/v1/telemetry/events",
            headers={"Authorization": f"Bearer {token}"},
            json={"events": events},
        )

    assert response.status_code == 202
    if expected_outcome is None:
        assert not any(entry["event"] == "correlation_outcome" for entry in logs)
        return
    outcome_log = next(entry for entry in logs if entry["event"] == "correlation_outcome")
    assert outcome_log["log_level"] == "info"
    assert outcome_log["strategy_ids"] == ["PROCESS_LISTENER_ACTIVITY"]
    assert outcome_log["outcome"] == expected_outcome
    assert outcome_log["candidate_count"] == expected_candidate_count
    assert outcome_log["evidence_committed"] is True
    assert "triggering_event_ids" not in outcome_log


@pytest.mark.asyncio
async def test_correlation_failure_does_not_claim_evidence_survived_failed_outer_commit(
    app_and_client,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app, client = app_and_client
    app.state.telemetry_ingestion_service = TelemetryIngestionService(
        app.state.detection_engine,
        RaisingCorrelationService(),
        app.state.incident_service,
        timedelta(seconds=app.state.settings.correlation_window_seconds),
    )
    token = await register(client)

    async def fail_commit(self: AsyncSession) -> None:
        raise RuntimeError("forced outer commit failure")

    monkeypatch.setattr(AsyncSession, "commit", fail_commit)
    with capture_logs() as logs:
        with pytest.raises(RuntimeError, match="forced outer commit failure"):
            await client.post(
                "/api/v1/telemetry/events",
                headers={"Authorization": f"Bearer {token}"},
                json={"events": [process_started_event(str(uuid4()))]},
            )

    assert not [entry for entry in logs if entry.get("event") == "correlation_outcome"]


@pytest.mark.asyncio
async def test_ingestion_enforces_configured_batch_limit(tmp_path: Path) -> None:
    settings = Settings(
        _env_file=None,
        environment="test",
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'batch-limit.db'}",
        telemetry_batch_limit=1,
    )
    app = create_app(settings)
    async with app.state.engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        token = await register(client)
        response = await client.post(
            "/api/v1/telemetry/events",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "events": [
                    process_started_event(str(uuid4())),
                    process_started_event(str(uuid4())),
                ]
            },
        )
    await app.state.engine.dispose()

    assert response.status_code == 422
    assert response.json()["detail"] == {"code": "telemetry_batch_too_large", "limit": 1}
