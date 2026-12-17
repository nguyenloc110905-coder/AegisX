"""Integration of ingestion with real private SQLite; correlation dependencies are injected."""
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

import pytest
from pydantic import TypeAdapter
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from aegisx_api.db.base import Base
from aegisx_api.detection.types import DetectionResult
from aegisx_api.models.device import Device
from aegisx_api.models.detection import Detection
from aegisx_api.models.event import Event
from aegisx_api.schemas.event import TelemetryEvent
from aegisx_api.services import telemetry_ingestion as module


def envelope():
    now = datetime.now(UTC).isoformat()
    return TypeAdapter(TelemetryEvent).validate_python({
        "id": str(uuid4()), "schema_version": 1, "timestamp": now,
        "event_type": "process.started", "source": "course-fixture", "severity_hint": "normal",
        "metadata": {}, "data": {"pid": 42, "ppid": 1, "name": "true", "executable": "/usr/bin/true",
        "user": "student", "command_line": ["true"], "started_at": now}})


@pytest.fixture
async def storage(tmp_path):
    engine = create_async_engine("sqlite+aiosqlite:///" + str(tmp_path / "ingestion.sqlite3"))
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with factory() as session:
            device = Device(external_id=str(uuid4()), name="course", os="Linux", os_version="test",
                            kernel="test", architecture="test", token_digest=uuid4().hex)
            session.add(device)
            await session.commit()
            yield session, device
    finally:
        await engine.dispose()


@pytest.mark.parametrize("outcome", ["no_detection", "no_candidate", "candidate", "correlation_error", "promotion_error"])
async def test_evidence_survives_optional_processing_failures(storage, monkeypatch, outcome):
    """Real Event/Detection commits survive optional correlation/promotion faults; failures are disclosed, not fabricated as candidates."""
    session, device = storage
    item = envelope()
    result = DetectionResult(device.id, item.id, "COURSE_RULE", item.timestamp, "low", 10, "synthetic evidence", (item.id,))
    detection = Mock(evaluate=Mock(return_value=[] if outcome == "no_detection" else [result]))
    candidate = SimpleNamespace(id=uuid4())
    correlation = Mock(strategy_ids_for=Mock(return_value=("course-strategy",)), correlate=AsyncMock(
        return_value=[candidate] if outcome in {"candidate", "promotion_error"} else []))
    if outcome == "correlation_error":
        correlation.correlate.side_effect = RuntimeError("injected correlation failure")
    incident = Mock(process_candidate=AsyncMock())
    if outcome == "promotion_error":
        incident.process_candidate.side_effect = RuntimeError("injected promotion failure")
    log = Mock()
    monkeypatch.setattr(module, "logger", log)
    service = module.TelemetryIngestionService(detection, correlation, incident, timedelta(minutes=5))
    response = await service.ingest(session, device, [item])
    assert response.accepted == 1 and response.duplicates == 0
    assert await session.scalar(select(func.count()).select_from(Event)) == 1
    assert await session.scalar(select(func.count()).select_from(Detection)) == (outcome != "no_detection")
    stored = await session.get(Event, item.id)
    assert stored.data["pid"] == 42 and stored.executable == "/usr/bin/true"
    assert device.last_seen_at is not None
    if outcome == "no_detection":
        correlation.correlate.assert_not_awaited()
        log.info.assert_not_called()
    elif outcome == "correlation_error":
        incident.process_candidate.assert_not_awaited()
        assert log.error.call_args.kwargs["outcome"] == "failed"
        assert log.error.call_args.kwargs["evidence_committed"] is True
    else:
        assert log.info.call_args.kwargs["candidate_count"] == (outcome in {"candidate", "promotion_error"})
    if outcome in {"candidate", "promotion_error"}:
        incident.process_candidate.assert_awaited_once_with(session, candidate)
    if outcome == "promotion_error":
        assert log.debug.call_args.args[0] == "incident_promotion_skipped"


@pytest.mark.parametrize("preseed,pattern,expected", [
    (False, (0, 0), (1, 1)), (True, (0, 0), (0, 2)),
    (True, (0, 0, 1), (1, 2)), (True, (0, 1), (1, 1)),
])
async def test_service_duplicate_counter_preserves_persisted_identity(storage, preseed, pattern, expected):
    """Candidate per-element duplicate contract applies to the service itself and preserves unique Event rows under replay."""
    session, device = storage
    detection = Mock(evaluate=Mock(return_value=[]))
    correlation = Mock(correlate=AsyncMock())
    incident = Mock(process_candidate=AsyncMock())
    service = module.TelemetryIngestionService(detection, correlation, incident, timedelta(minutes=5))
    items = [envelope(), envelope()]
    if preseed:
        await service.ingest(session, device, [items[0]])
    response = await service.ingest(session, device, [items[i] for i in pattern])
    assert (response.accepted, response.duplicates) == expected
    assert response.accepted + response.duplicates == len(pattern)
    assert await session.scalar(select(func.count()).select_from(Event)) == len(set(pattern))
    correlation.correlate.assert_not_awaited()
