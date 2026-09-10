import os
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import httpx
import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import selectinload

from aegisx_api.config import Settings
from aegisx_api.main import create_app
from aegisx_api.models.correlation import CorrelationCandidate
from aegisx_api.models.detection import Detection
from aegisx_api.models.device import Device
from aegisx_api.models.event import Event
from aegisx_api.models.incident import Incident


@pytest.mark.integration
@pytest.mark.asyncio
async def test_device_registration_and_event_ingestion_on_postgresql() -> None:
    database_url = os.getenv("AEGISX_TEST_POSTGRES_URL")
    if database_url is None:
        pytest.skip("AEGISX_TEST_POSTGRES_URL is not configured")
    assert database_url.startswith("postgresql+asyncpg://")

    external_id = f"postgres-integration-{uuid4()}"
    process_event_id = uuid4()
    listener_event_id = uuid4()
    process_timestamp = datetime.now(UTC).replace(microsecond=0)
    listener_timestamp = process_timestamp + timedelta(seconds=1)
    app = create_app(Settings(_env_file=None, environment="test", database_url=database_url))
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            registration = await client.post(
                "/api/v1/devices/register",
                json={
                    "external_id": external_id,
                    "name": "PostgreSQL integration device",
                    "os": "Linux",
                    "os_version": "test",
                    "kernel": "test",
                    "architecture": "x86_64",
                },
            )
            assert registration.status_code == 201
            token = registration.json()["token"]

            ingestion = await client.post(
                "/api/v1/telemetry/events",
                headers={"Authorization": f"Bearer {token}"},
                json={
                    "events": [
                        {
                            "id": str(process_event_id),
                            "schema_version": 1,
                            "timestamp": process_timestamp.isoformat(),
                            "event_type": "process.started",
                            "source": "integration_test",
                            "severity_hint": "normal",
                            "data": {
                                "pid": 4242,
                                "ppid": 1,
                                "name": "kworker",
                                "executable": "/tmp/kworker",
                                "user": "student",
                                "command_line": ["/tmp/kworker"],
                                "started_at": process_timestamp.isoformat(),
                            },
                            "metadata": {},
                        },
                        {
                            "id": str(listener_event_id),
                            "schema_version": 1,
                            "timestamp": listener_timestamp.isoformat(),
                            "event_type": "network.listener_opened",
                            "source": "integration_test",
                            "severity_hint": "normal",
                            "data": {
                                "pid": 4242,
                                "local_ip": "127.0.0.1",
                                "local_port": 4444,
                                "protocol": "tcp",
                                "state": "LISTEN",
                            },
                            "metadata": {},
                        },
                    ]
                },
            )
            assert ingestion.status_code == 202
            assert ingestion.json() == {"accepted": 2, "duplicates": 0}

        async with app.state.session_factory() as session:
            device = await session.scalar(select(Device).where(Device.external_id == external_id))
            assert device is not None
            detections = list((await session.scalars(select(Detection))).all())
            assert {detection.rule_id for detection in detections} >= {
                "EXECUTION_FROM_TMP",
                "BACKDOOR_PORT_LISTENER",
            }
            candidate = await session.scalar(
                select(CorrelationCandidate)
                .where(CorrelationCandidate.device_id == device.id)
                .options(
                    selectinload(CorrelationCandidate.detections),
                    selectinload(CorrelationCandidate.events),
                )
            )
            assert candidate is not None
            assert candidate.strategy_id == "HOST_ATTACK_CHAIN"
            assert candidate.confidence == "high"
            incident = await session.scalar(select(Incident).where(Incident.device_id == device.id))
            assert incident is not None
            assert incident.status == "OPEN"
            assert incident.risk_score >= 30
            device_id = device.id
            initial_candidate_id = candidate.id

        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            observed = await client.post(
                "/api/v1/telemetry/events",
                headers={"Authorization": f"Bearer {token}"},
                json={
                    "events": [
                        {
                            "id": str(uuid4()),
                            "schema_version": 1,
                            "timestamp": (listener_timestamp + timedelta(seconds=1)).isoformat(),
                            "event_type": "network.listener_observed",
                            "source": "integration_test",
                            "severity_hint": "normal",
                            "data": {
                                "pid": 4242,
                                "local_ip": "127.0.0.1",
                                "local_port": 8081,
                                "protocol": "tcp",
                                "state": "LISTEN",
                            },
                            "metadata": {},
                        }
                    ]
                },
            )
            assert observed.status_code == 202

        async with app.state.session_factory() as session:
            assert (
                await session.scalar(
                    select(func.count())
                    .select_from(CorrelationCandidate)
                    .where(CorrelationCandidate.device_id == device_id)
                )
                == 1
            )
            candidate = await session.get(CorrelationCandidate, initial_candidate_id)
            assert candidate is not None
            device = await session.get(Device, device_id)
            assert device is not None
            await session.delete(device)
            await session.commit()
            assert await session.get(Event, process_event_id) is None
