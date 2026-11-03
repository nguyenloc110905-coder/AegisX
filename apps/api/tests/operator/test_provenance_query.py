"""Read bounded typed context, never arbitrary Event JSON or repaired evidence."""

import json
import os
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from sqlalchemy import delete
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from aegisx_api.db.base import Base
from aegisx_api.models.device import Device
from aegisx_api.models.event import Event
from aegisx_api.operator.query import OperatorQueries


def metadata():
    return {
        "version": 2,
        "state": "available",
        "reason": "none",
        "capture_method": "sched_process_exec_bprm_file",
        "scope": "final_bprm_file",
        "identity_scope": "kernel_inode_superblock",
        "dev_major": 0,
        "dev_minor": 32,
        "inode": 2**64 - 1,
        "file_type": 32768,
        "link_count": 0,
        "filesystem_magic": 2**64 - 1,
    }


@pytest.fixture(params=["sqlite", "postgres"])
async def records(request):
    url = "sqlite+aiosqlite://"
    if request.param == "postgres":
        url = os.getenv("AEGISX_TEST_POSTGRES_URL")
        if not url:
            pytest.skip("requires dedicated PostgreSQL")
        from conftest import assert_dedicated_test_database

        assert_dedicated_test_database(url)
    engine = create_async_engine(url)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    if request.param == "sqlite":
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
    device = uuid4()
    async with factory.begin() as session:
        session.add(
            Device(
                id=device,
                external_id=str(device),
                name="test",
                os="Linux",
                os_version="test",
                kernel="test",
                architecture="x86_64",
                token_digest="PRIVATE_TOKEN",  # noqa: S106 -- inert leakage sentinel
            )
        )
    try:
        yield factory, device
    finally:
        async with factory.begin() as session:
            await session.execute(delete(Device).where(Device.id == device))
        await engine.dispose()


async def store(factory, device, context, *, source="process_ebpf", kind="process.exec_observed"):
    now = datetime.now(UTC)
    boot = uuid4()
    identifier = uuid4()
    data = {
        "pid": 42,
        "ppid": 1,
        "name": "true",
        "uid": 1000,
        "executable": "/usr/bin/true",
        "executed_at": now.isoformat(),
        "boot_id": str(boot),
        "process_start_time_ns": 100,
        "kernel_event_time_ns": 200,
        "argv": "PRIVATE_ARGV",
        "environment": {"secret": "PRIVATE_ENV"},
        "content": "PRIVATE_CONTENT",
        "file_path": "PRIVATE_PATH",
    }
    if context is not None:
        data["exec_file_provenance"] = context
    event = Event(
        id=identifier,
        device_id=device,
        schema_version=1,
        timestamp=now,
        event_type=kind,
        source=source,
        severity_hint="normal",
        data=data,
        metadata_={"token": "PRIVATE_TOKEN"},
        process_id=42,
        parent_process_id=1,
        executable="/usr/bin/true",
        process_boot_id=boot,
        process_start_time_ns=100,
        kernel_event_time_ns=200,
    )
    async with factory.begin() as session:
        session.add(event)
    return identifier


@pytest.mark.parametrize("state", ["available", "unknown", "unavailable", "legacy_v1"])
async def test_detail_preserves_exact_typed_metadata_and_unsigned_scalars(records, state):
    factory, device = records
    context = metadata()
    if state in {"unknown", "unavailable"}:
        context = {
            key: value
            for key, value in context.items()
            if key
            not in {
                "dev_major",
                "dev_minor",
                "inode",
                "file_type",
                "link_count",
                "filesystem_magic",
            }
        }
        context.update(
            state=state, reason="read_failure" if state == "unknown" else "feature_unavailable"
        )
    if state == "legacy_v1":
        context.pop("identity_scope")
        context.pop("filesystem_magic")
        context["version"] = 1
    identifier = await store(factory, device, context)
    query = OperatorQueries(factory)
    result = await query.show("event", identifier)
    assert result["exec_file_provenance"] == context
    if state == "legacy_v1":
        assert "unspecified" in result["exec_file_provenance_note"]
        assert "identity_scope" not in result["exec_file_provenance"]
    else:
        assert "not portable" in result["exec_file_provenance_note"]
    row = await query.load_event(identifier)
    assert row.exec_file_provenance == context
    serialized = json.dumps(result)
    assert all(
        secret not in serialized
        for secret in (
            "PRIVATE_ARGV",
            "PRIVATE_ENV",
            "PRIVATE_CONTENT",
            "PRIVATE_PATH",
            "PRIVATE_TOKEN",
        )
    )
    assert "data" not in result and "metadata" not in result
    if state == "available":
        assert str(2**64 - 1) in serialized


@pytest.mark.parametrize(
    "context",
    [
        None,
        True,
        "unknown",
        {},
        {**metadata(), "inode": True},
        {**metadata(), "filesystem_magic": 1.0},
        {**metadata(), "unexpected": "PRIVATE_TOKEN"},
        {**metadata(), "state": "unknown", "reason": "read_failure"},
    ],
)
async def test_legacy_absence_and_malformed_context_are_not_projected(records, context):
    factory, device = records
    identifier = await store(factory, device, context)
    query = OperatorQueries(factory)
    result = await query.show("event", identifier)
    assert "exec_file_provenance" not in result
    assert (await query.load_event(identifier)).exec_file_provenance is None
    assert "PRIVATE_TOKEN" not in json.dumps(result)


@pytest.mark.parametrize("source,kind", [("test", "process.exec_observed"), ("test", "test")])
async def test_metadata_on_wrong_source_or_event_is_not_exposed(records, source, kind):
    factory, device = records
    identifier = await store(factory, device, metadata(), source=source, kind=kind)
    query = OperatorQueries(factory)
    assert "exec_file_provenance" not in await query.show("event", identifier)
    assert (await query.load_event(identifier)).exec_file_provenance is None
