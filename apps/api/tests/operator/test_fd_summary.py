import os
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from aegisx_api.db.base import Base
from aegisx_api.models.detection import Detection
from aegisx_api.models.device import Device
from aegisx_api.models.event import Event
from aegisx_api.operator.query import OperatorQueries

NOW = datetime(2026, 10, 28, 12, tzinfo=UTC)


@pytest.mark.asyncio
@pytest.mark.parametrize("backend", ["sqlite", "postgres"])
async def test_fd_summary_preserves_evidence_and_process_incarnations(backend: str) -> None:
    url = "sqlite+aiosqlite://"
    if backend == "postgres":
        url = os.getenv("AEGISX_TEST_POSTGRES_URL", "")
        if not url:
            pytest.skip("requires dedicated PostgreSQL")
        from conftest import assert_dedicated_test_database

        assert_dedicated_test_database(url)
    engine = create_async_engine(url)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    if backend == "sqlite":
        async with engine.begin() as c:
            await c.run_sync(Base.metadata.create_all)
    dev, other, boot, boot2 = (uuid4() for _ in range(4))
    q = OperatorQueries(factory, now=lambda: NOW)
    ids = []
    # Same PID/start but different boot must not collapse. Same boot/PID with
    # another start time is PID reuse. Two true repeats remain one incarnation.
    fixtures = [
        (dev, boot, 100, 1000, "/dev/fd/3"),
        (dev, boot, 100, 1000, "/dev/fd/7"),
        (dev, boot, 200, 1000, "/dev/fd/3"),
        (dev, boot2, 100, 1000, "/dev/fd/3"),
        (dev, boot, 100, 0, "/dev/fd/3"),
        (other, boot, 100, 1000, "/dev/fd/3"),
        (dev, None, None, True, "/proc/self/fd/4"),
        (dev, boot, 100, "0", "/proc/self/fd/4"),
        (dev, boot, 100, None, "/dev/fd/../private\x1b"),
    ]
    try:
        async with factory.begin() as s:
            for did in (dev, other):
                s.add(
                    Device(
                        id=did,
                        external_id=str(did),
                        name="SECRET_DEVICE",
                        os="Linux",
                        os_version="test",
                        kernel="test",
                        architecture="x86_64",
                        token_digest="SECRET_TOKEN" + did.hex,
                    )
                )
            await s.flush()
            for i, (did, bid, start, uid, path) in enumerate(fixtures):
                eid, det = uuid4(), uuid4()
                ids.append((det, eid))
                s.add(
                    Event(
                        id=eid,
                        device_id=did,
                        schema_version=1,
                        timestamp=NOW - timedelta(seconds=i + 1),
                        event_type="process.exec_observed",
                        source="process_ebpf",
                        severity_hint="low",
                        data={"uid": uid, "secret": "DO_NOT_EMIT"},
                        metadata_={"private": "DO_NOT_EMIT"},
                        process_id=42,
                        process_boot_id=bid,
                        process_start_time_ns=start,
                        kernel_event_time_ns=300,
                        executable=path,
                    )
                )
                await s.flush()
                s.add(
                    Detection(
                        id=det,
                        device_id=did,
                        source_event_id=eid,
                        timestamp=NOW - timedelta(seconds=i + 1),
                        rule_id="EXEC_FD_PATH",
                        severity="low",
                        score_contribution=10,
                        reason="legitimate software may do this",
                        evidence_event_ids=[str(eid)],
                    )
                )
        report = await q.fd_summary()
        assert report["examined_detections"] == 9
        assert report["scan_truncated"] is False
        rows = report["groups"]
        repeated = next(
            r
            for r in rows
            if r["device_id"] == str(dev)
            and r["uid_context"] == "real_uid_nonzero"
            and r["fd_path_kind"] == "dev_fd"
        )
        assert repeated["match_count"] == 4
        assert repeated["process_incarnations"] == 3
        assert repeated["unknown_process_identity_count"] == 0
        assert repeated["sample_detection_id"] == str(ids[0][0])
        assert repeated["sample_event_id"] == str(ids[0][1])
        assert repeated["severity"] == "low" and repeated["score_contribution"] == 10
        unknown = next(
            r for r in rows if r["uid_context"] == "unknown" and r["fd_path_kind"] == "proc_self_fd"
        )
        assert unknown["match_count"] == 2
        assert unknown["unknown_process_identity_count"] == 1
        assert "DO_NOT_EMIT" not in str(report) and "SECRET" not in str(report)
        capped = await q.fd_summary(device=dev, scan_limit=3, limit=1)
        assert capped["examined_detections"] == 3 and capped["scan_truncated"] is True
        assert capped["groups"][0]["match_count"] == 3
        assert capped["groups"][0]["process_incarnations"] == 2
        grouped = await q.fd_summary(limit=1)
        assert grouped["groups_truncated"] is True
        assert len(grouped["groups"]) == 1
        windowed = await q.fd_summary(
            since=NOW - timedelta(seconds=3), until=NOW - timedelta(seconds=1)
        )
        assert windowed["examined_detections"] == 2  # inclusive lower/exclusive upper
        assert await q.fd_summary() == report  # stable ordering/sample and fixed window
        assert (await q.fd_summary(scan_limit=9))["scan_truncated"] is False
        async with factory() as s:
            assert (
                await s.scalar(
                    select(func.count()).select_from(Event).where(Event.device_id.in_((dev, other)))
                )
                == 9
            )
            assert (
                await s.scalar(
                    select(func.count())
                    .select_from(Detection)
                    .where(Detection.device_id.in_((dev, other)))
                )
                == 9
            )
    finally:
        async with factory.begin() as s:
            await s.execute(delete(Device).where(Device.id.in_((dev, other))))
        await engine.dispose()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("path", "uid", "source", "pid", "kernel", "cross_device", "kind", "context", "identities"),
    [
        (
            "/proc/thread-self/fd/3",
            0,
            "process_ebpf",
            42,
            200,
            False,
            "proc_thread_self_fd",
            "real_uid_zero",
            1,
        ),
        (
            "/proc/42/fd/3",
            1000,
            "process_ebpf",
            42,
            200,
            False,
            "proc_pid_fd",
            "real_uid_nonzero",
            1,
        ),
        ("/dev/fd/3", False, "process_ebpf", 42, 200, False, "dev_fd", "unknown", 1),
        ("/dev/fd/3", -1, "process_ebpf", 42, 200, False, "dev_fd", "unknown", 1),
        ("/dev/fd/3", 2**32, "process_ebpf", 42, 200, False, "dev_fd", "unknown", 1),
        (
            "/dev/fd/3",
            {"private": "SECRET"},
            "process_ebpf",
            42,
            200,
            False,
            "dev_fd",
            "unknown",
            1,
        ),
        ("/dev/fd/3", 0, "test", 42, 200, False, "unclassified", "unknown", 0),
        ("/dev/fd/3", 0, "process_ebpf", 42, 200, True, "unclassified", "unknown", 0),
        ("/dev/fd/3", 0, "process_ebpf", 0, 200, False, "dev_fd", "real_uid_zero", 0),
        ("/dev/fd/3", 0, "process_ebpf", 42, 50, False, "dev_fd", "real_uid_zero", 0),
        ("/proc/00/fd/3", 0, "process_ebpf", 42, 200, False, "unclassified", "real_uid_zero", 1),
        ("/dev//fd/3", 0, "process_ebpf", 42, 200, False, "unclassified", "real_uid_zero", 1),
        ("/dev/fd/3/../x", 0, "process_ebpf", 42, 200, False, "unclassified", "real_uid_zero", 1),
    ],
)
async def test_fd_summary_keeps_unsafe_evidence_unknown(
    path, uid, source, pid, kernel, cross_device, kind, context, identities
) -> None:
    engine = create_async_engine("sqlite+aiosqlite://")
    factory = async_sessionmaker(engine)
    async with engine.begin() as c:
        await c.run_sync(Base.metadata.create_all)
    dev, other, eid, det = (uuid4() for _ in range(4))
    try:
        async with factory.begin() as s:
            for did in (dev, other):
                s.add(
                    Device(
                        id=did,
                        external_id=str(did),
                        name="test",
                        os="Linux",
                        os_version="test",
                        kernel="test",
                        architecture="x86_64",
                        token_digest=did.hex,
                    )
                )
            await s.flush()
            s.add(
                Event(
                    id=eid,
                    device_id=other if cross_device else dev,
                    schema_version=1,
                    timestamp=NOW - timedelta(seconds=1),
                    event_type="process.exec_observed",
                    source=source,
                    severity_hint="low",
                    data={"uid": uid},
                    metadata_={},
                    process_id=pid,
                    process_boot_id=uuid4(),
                    process_start_time_ns=100,
                    kernel_event_time_ns=kernel,
                    executable=path,
                )
            )
            await s.flush()
            s.add(
                Detection(
                    id=det,
                    device_id=dev,
                    source_event_id=eid,
                    rule_id="EXEC_FD_PATH",
                    timestamp=NOW - timedelta(seconds=1),
                    severity="low",
                    score_contribution=10,
                    reason="context only",
                    evidence_event_ids=[str(eid)],
                )
            )
        report = await OperatorQueries(factory, now=lambda: NOW).fd_summary()
        assert report["examined_detections"] == 1
        assert len(report["groups"]) == 1
        row = report["groups"][0]
        assert row["fd_path_kind"] == kind and row["uid_context"] == context
        assert row["process_incarnations"] == identities
        assert row["unknown_process_identity_count"] == 1 - identities
        assert row["sample_event_id"] == str(eid)
        assert "SECRET" not in str(report)
    finally:
        await engine.dispose()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "kwargs",
    [
        {"limit": 0},
        {"scan_limit": 20001},
        {"scan_limit": True},
        {"since": NOW},
        {"since": NOW.replace(tzinfo=None)},
        {"since": NOW - timedelta(days=8)},
    ],
)
async def test_fd_summary_rejects_invalid_bounds_before_database(kwargs) -> None:
    engine = create_async_engine("sqlite+aiosqlite://")
    try:
        q = OperatorQueries(async_sessionmaker(engine), now=lambda: NOW)
        with pytest.raises(ValueError):
            await q.fd_summary(**kwargs)
    finally:
        await engine.dispose()
