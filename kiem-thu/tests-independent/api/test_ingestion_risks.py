"""Independent HTTP-contract experiments; only synthetic data and private SQLite."""

from datetime import UTC, datetime
from uuid import UUID, uuid4

import httpx
import pytest
from sqlalchemy import func, select

from aegisx_api.config import Settings
from aegisx_api.db.base import Base
from aegisx_api.main import create_app
from aegisx_api.models.event import Event


@pytest.fixture
async def api(tmp_path):
    app = create_app(Settings(_env_file=None, environment="test",
                             database_url=f"sqlite+aiosqlite:///{tmp_path / 'independent.db'}",
                             telemetry_batch_limit=3))
    async with app.state.engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                     base_url="http://independent-test") as client:
            response = await client.post("/api/v1/devices/register", json={
                "external_id": str(uuid4()), "name": "Independent QA fixture", "os": "Linux",
                "os_version": "test", "kernel": "test", "architecture": "x86_64"})
            assert response.status_code == 201, response.text
            yield app, client, {"Authorization": "Bearer " + response.json()["token"]}
    finally:
        await app.state.engine.dispose()


def event():
    now = datetime.now(UTC).isoformat()
    return {"id": str(uuid4()), "schema_version": 1, "timestamp": now,
            "event_type": "process.started", "source": "independent_qa",
            "severity_hint": "normal", "metadata": {},
            "data": {"pid": 4242, "ppid": 1, "name": "true", "executable": "/usr/bin/true",
                     "user": "student", "command_line": ["true"], "started_at": now}}


async def count_events(app):
    async with app.state.session_factory() as session:
        return await session.scalar(select(func.count()).select_from(Event))


@pytest.mark.parametrize("case_id,preseed,pattern,expected", [
    ("AX-API-001", False, (0, 0), {"accepted": 1, "duplicates": 1}),
    ("AX-API-002", True, (0, 0), {"accepted": 0, "duplicates": 2}),
    ("AX-API-003", True, (0, 0, 1), {"accepted": 1, "duplicates": 2}),
    ("AX-API-004", True, (0, 1), {"accepted": 1, "duplicates": 1}),
], ids=["AX-API-001", "AX-API-002", "AX-API-003", "AX-API-004"])
async def test_retry_accounting(api, record_property, case_id, preseed, pattern, expected):
    """Proposed per-occurrence accounting: accepted + duplicates == batch length."""
    record_property("case_id", case_id)
    app, client, headers = api
    items = [event(), event()]
    if preseed:
        seed = await client.post("/api/v1/telemetry/events", headers=headers,
                                 json={"events": [items[0]]})
        assert seed.status_code == 202 and seed.json() == {"accepted": 1, "duplicates": 0}
    response = await client.post("/api/v1/telemetry/events", headers=headers,
                                 json={"events": [items[i] for i in pattern]})
    assert response.status_code == 202, response.text
    actual = response.json()
    # Check persistence before the response assertion, including in a failing experiment.
    row_count = await count_events(app)
    record_property("persisted_events", row_count)
    record_property("actual_response", str(actual))
    record_property("expected_response", str(expected))
    assert row_count == len(set(pattern))
    assert actual == expected, f"input_count={len(pattern)}; persisted={row_count}; actual={actual}"
    assert actual["accepted"] + actual["duplicates"] == len(pattern)


@pytest.mark.parametrize("case_id,mode", [
    ("AX-API-005", "missing"), ("AX-API-006", "wrong"), ("AX-API-007", "modified"),
], ids=["AX-API-005", "AX-API-006", "AX-API-007"])
async def test_rejected_token_writes_nothing(api, record_property, case_id, mode):
    record_property("case_id", case_id)
    app, client, headers = api
    if mode == "missing":
        headers = {}
    elif mode == "wrong":
        headers = {"Authorization": "Bearer synthetic-invalid-token"}
    else:
        headers = {"Authorization": headers["Authorization"] + "-changed"}
    response = await client.post("/api/v1/telemetry/events", headers=headers,
                                 json={"events": [event()]})
    record_property("actual_status", response.status_code)
    assert response.status_code == 401, response.text
    assert await count_events(app) == 0


@pytest.mark.parametrize("case_id,size,status", [
    ("AX-API-008", 0, 422), ("AX-API-009", 3, 202), ("AX-API-010", 4, 422),
], ids=["AX-API-008", "AX-API-009", "AX-API-010"])
async def test_batch_boundaries(api, record_property, case_id, size, status):
    record_property("case_id", case_id)
    app, client, headers = api
    response = await client.post("/api/v1/telemetry/events", headers=headers,
                                 json={"events": [event() for _ in range(size)]})
    record_property("actual_status", response.status_code)
    assert response.status_code == status, response.text
    assert await count_events(app) == (size if status == 202 else 0)


@pytest.mark.parametrize("case_id", ["AX-API-011"])
async def test_invalid_member_rejects_whole_batch(api, record_property, case_id):
    record_property("case_id", case_id)
    app, client, headers = api
    good, invalid = event(), event()
    invalid["data"]["pid"] = -1
    response = await client.post("/api/v1/telemetry/events", headers=headers,
                                 json={"events": [good, invalid]})
    record_property("actual_status", response.status_code)
    assert response.status_code == 422, response.text
    assert await count_events(app) == 0
    retry = await client.post("/api/v1/telemetry/events", headers=headers,
                              json={"events": [good]})
    assert retry.status_code == 202 and retry.json() == {"accepted": 1, "duplicates": 0}
    async with app.state.session_factory() as session:
        assert await session.get(Event, UUID(good["id"])) is not None
