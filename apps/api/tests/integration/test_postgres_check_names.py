"""Metadata-only repair must preserve actual PostgreSQL evidence and checks."""

import asyncio
import os
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest
from conftest import assert_dedicated_test_database
from sqlalchemy import delete, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from aegisx_api.models.detection import Detection
from aegisx_api.models.device import Device
from aegisx_api.models.event import Event

API = Path(__file__).resolve().parents[2]
OLD = "ck_events_ck_events_non_negative_process_start_time_ns"
NEW = "ck_events_non_negative_process_start_time_ns"


def migrate(url: str, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 -- fixed interpreter/module, test-controlled args
        [sys.executable, "-m", "alembic", "-c", str(API / "alembic.ini"), *args],
        env={**os.environ, "DATABASE_URL": url},
        capture_output=True,
        text=True,
        check=False,
        timeout=40,
    )


@pytest.mark.integration
def test_check_name_upgrade_preserves_evidence_and_downgrade_is_reversible() -> None:
    url = os.getenv("AEGISX_TEST_POSTGRES_URL")
    if not url:
        pytest.skip("requires dedicated PostgreSQL")
    assert_dedicated_test_database(url)
    assert url.startswith("postgresql+asyncpg://")
    assert migrate(url, "upgrade", "head").returncode == 0
    assert migrate(url, "downgrade", "0007_realtime_process_identity").returncode == 0
    device_id, event_id, detection_id, boot_id = (uuid4() for _ in range(4))
    now = datetime.now(UTC)

    async def database(action: str):
        engine = create_async_engine(url)
        factory = async_sessionmaker(engine, expire_on_commit=False)
        try:
            async with factory.begin() as session:
                if action == "seed":
                    session.add(
                        Device(
                            id=device_id,
                            external_id=str(device_id),
                            name="Migration evidence",
                            os="Linux",
                            os_version="test",
                            kernel="test",
                            architecture="x86_64",
                            token_digest=uuid4().hex * 2,
                        )
                    )
                    await session.flush()
                    session.add(
                        Event(
                            id=event_id,
                            device_id=device_id,
                            schema_version=1,
                            timestamp=now,
                            event_type="process.exec_observed",
                            source="process_ebpf",
                            severity_hint="normal",
                            data={"evidence": "unchanged"},
                            metadata_={},
                            process_id=42,
                            process_boot_id=boot_id,
                            process_start_time_ns=1000,
                            kernel_event_time_ns=2000,
                        )
                    )
                    await session.flush()
                    session.add(
                        Detection(
                            id=detection_id,
                            device_id=device_id,
                            source_event_id=event_id,
                            timestamp=now,
                            rule_id="MIGRATION_FIXTURE",
                            severity="low",
                            score_contribution=10,
                            reason="Preserve authoritative evidence",
                            evidence_event_ids=[str(event_id)],
                        )
                    )
                elif action == "cleanup":
                    await session.execute(delete(Device).where(Device.id == device_id))
                else:
                    row = await session.get(Event, event_id)
                    linked = await session.get(Detection, detection_id)
                    assert row is not None and row.data == {"evidence": "unchanged"}
                    assert (
                        row.process_boot_id,
                        row.process_start_time_ns,
                        row.kernel_event_time_ns,
                    ) == (boot_id, 1000, 2000)
                    assert linked is not None and linked.source_event_id == event_id
                    assert linked.evidence_event_ids == [str(event_id)]
                    definitions = dict(
                        (
                            await session.execute(
                                text(
                                    "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint "
                                    "WHERE conrelid = 'events'::regclass AND contype = 'c'"
                                )
                            )
                        ).all()
                    )
                    # Check enforcement, not just a renamed catalog entry.
                    for statement in (
                        "UPDATE events SET process_start_time_ns = -1 WHERE id = :id",
                        "UPDATE events SET kernel_event_time_ns = -1 WHERE id = :id",
                    ):
                        with pytest.raises(IntegrityError):
                            async with session.begin_nested():
                                await session.execute(text(statement), {"id": event_id})
                    return definitions
        finally:
            await engine.dispose()

    asyncio.run(database("seed"))
    try:
        before = asyncio.run(database("snapshot"))
        assert OLD in before
        result = migrate(url, "upgrade", "head")
        assert result.returncode == 0, result.stderr
        after = asyncio.run(database("snapshot"))
        assert NEW in after and OLD not in after
        assert after[NEW] == before[OLD]
        assert migrate(url, "check").returncode == 0
        assert migrate(url, "downgrade", "0007_realtime_process_identity").returncode == 0
        assert asyncio.run(database("snapshot")) == before
        assert migrate(url, "upgrade", "head").returncode == 0
        assert asyncio.run(database("snapshot")) == after
    finally:
        asyncio.run(database("cleanup"))


@pytest.mark.integration
@pytest.mark.parametrize("state", ["canonical", "ambiguous", "missing"])
def test_alignment_handles_canonical_names_and_rejects_unsafe_partial_schema(state: str) -> None:
    url = os.getenv("AEGISX_TEST_POSTGRES_URL")
    if not url:
        pytest.skip("requires dedicated PostgreSQL")
    assert_dedicated_test_database(url)
    assert migrate(url, "upgrade", "head").returncode == 0
    assert migrate(url, "downgrade", "0007_realtime_process_identity").returncode == 0

    async def execute(*statements: str):
        engine = create_async_engine(url)
        try:
            async with engine.begin() as connection:
                for statement in statements:
                    await connection.execute(text(statement))
                return (
                    await connection.execute(
                        text(
                            "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint "
                            "WHERE conrelid = 'events'::regclass ORDER BY conname"
                        )
                    )
                ).all()
        finally:
            await engine.dispose()

    if state == "canonical":
        asyncio.run(
            execute(
                "ALTER TABLE events RENAME CONSTRAINT "
                '"ck_events_ck_events_non_negative_process_start_time_ns" '
                'TO "ck_events_non_negative_process_start_time_ns"',
                "ALTER TABLE events RENAME CONSTRAINT "
                '"ck_events_ck_events_non_negative_kernel_event_time_ns" '
                'TO "ck_events_non_negative_kernel_event_time_ns"',
            )
        )
    elif state == "ambiguous":
        asyncio.run(
            execute(
                "ALTER TABLE events ADD CONSTRAINT "
                '"ck_events_non_negative_kernel_event_time_ns" CHECK (kernel_event_time_ns >= 0)'
            )
        )
    else:
        asyncio.run(
            execute(
                "ALTER TABLE events DROP CONSTRAINT "
                '"ck_events_ck_events_non_negative_kernel_event_time_ns"'
            )
        )
    before = asyncio.run(execute())
    try:
        result = migrate(url, "upgrade", "head")
        if state == "canonical":
            assert result.returncode == 0, result.stderr
            assert migrate(url, "check").returncode == 0
        else:
            assert result.returncode != 0
            assert "migration aborted" in result.stderr
            assert "0007_realtime_process_identity" in migrate(url, "current").stdout
        # Even if the first check was renamed before the second failed, the
        # transaction must undo the first rename as well.
        assert asyncio.run(execute()) == before
    finally:
        if state == "ambiguous":
            asyncio.run(
                execute(
                    "ALTER TABLE events DROP CONSTRAINT "
                    '"ck_events_non_negative_kernel_event_time_ns"'
                )
            )
        elif state == "missing":
            asyncio.run(
                execute(
                    "ALTER TABLE events ADD CONSTRAINT "
                    '"ck_events_ck_events_non_negative_kernel_event_time_ns" '
                    "CHECK (kernel_event_time_ns IS NULL OR kernel_event_time_ns >= 0)"
                )
            )
        assert migrate(url, "upgrade", "head").returncode == 0


@pytest.mark.integration
@pytest.mark.parametrize("direction", ["upgrade", "downgrade"])
@pytest.mark.parametrize("canonical", [False, True])
@pytest.mark.parametrize("invalid", ["unique", "predicate", "unvalidated"])
def test_alignment_rejects_incompatible_named_constraints(
    direction: str, canonical: bool, invalid: str
) -> None:
    url = os.getenv("AEGISX_TEST_POSTGRES_URL")
    if not url:
        pytest.skip("requires dedicated PostgreSQL")
    assert_dedicated_test_database(url)
    assert migrate(url, "upgrade", "head").returncode == 0
    if direction == "upgrade":
        assert migrate(url, "downgrade", "0007_realtime_process_identity").returncode == 0
    prefix = "ck_events_" if canonical else "ck_events_ck_events_"
    bad_name = prefix + "non_negative_kernel_event_time_ns"
    existing = (
        "ck_events_ck_events_" if direction == "upgrade" else "ck_events_"
    ) + "non_negative_kernel_event_time_ns"

    async def execute(*statements: str):
        engine = create_async_engine(url)
        try:
            async with engine.begin() as connection:
                for statement in statements:
                    await connection.execute(text(statement))
                return (
                    await connection.execute(
                        text(
                            "SELECT conname, contype, convalidated, pg_get_constraintdef(oid) "
                            "FROM pg_constraint WHERE conrelid = 'events'::regclass "
                            "ORDER BY conname"
                        )
                    )
                ).all()
        finally:
            await engine.dispose()

    definition = {
        "unique": "UNIQUE (kernel_event_time_ns)",
        "predicate": "CHECK (kernel_event_time_ns < 0)",
        "unvalidated": (
            "CHECK (kernel_event_time_ns IS NULL OR kernel_event_time_ns >= 0) NOT VALID"
        ),
    }[invalid]
    asyncio.run(
        execute(
            f'ALTER TABLE events DROP CONSTRAINT "{existing}"',
            f'ALTER TABLE events ADD CONSTRAINT "{bad_name}" {definition}',
        )
    )
    before = asyncio.run(execute())
    try:
        target = "head" if direction == "upgrade" else "0007_realtime_process_identity"
        result = migrate(url, direction, target)
        assert result.returncode != 0
        assert "migration aborted" in result.stderr
        expected = (
            "0007_realtime_process_identity"
            if direction == "upgrade"
            else "0008_realtime_check_names"
        )
        assert expected in migrate(url, "current").stdout
        assert asyncio.run(execute()) == before
    finally:
        asyncio.run(
            execute(
                "ALTER TABLE events DROP CONSTRAINT IF EXISTS "
                '"ck_events_ck_events_non_negative_kernel_event_time_ns"',
                "ALTER TABLE events DROP CONSTRAINT IF EXISTS "
                '"ck_events_non_negative_kernel_event_time_ns"',
                f'ALTER TABLE events ADD CONSTRAINT "{existing}" '
                "CHECK (kernel_event_time_ns IS NULL OR kernel_event_time_ns >= 0)",
            )
        )
        assert migrate(url, "upgrade", "head").returncode == 0


@pytest.mark.integration
def test_alignment_lock_wait_is_bounded_and_rolls_back() -> None:
    url = os.getenv("AEGISX_TEST_POSTGRES_URL")
    if not url:
        pytest.skip("requires dedicated PostgreSQL")
    assert_dedicated_test_database(url)
    assert migrate(url, "upgrade", "head").returncode == 0
    assert migrate(url, "downgrade", "0007_realtime_process_identity").returncode == 0

    async def hold_table_lock():
        engine = create_async_engine(url)
        try:
            async with engine.begin() as connection:
                await connection.execute(text("LOCK TABLE events IN ACCESS EXCLUSIVE MODE"))
                process = await asyncio.create_subprocess_exec(
                    sys.executable,
                    "-m",
                    "alembic",
                    "-c",
                    str(API / "alembic.ini"),
                    "upgrade",
                    "head",
                    env={**os.environ, "DATABASE_URL": url},
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                started = time.monotonic()
                try:
                    _, error = await asyncio.wait_for(process.communicate(), 15)
                    assert process.returncode != 0
                    assert "lock timeout" in error.decode()
                    assert time.monotonic() - started < 15
                finally:
                    if process.returncode is None:
                        process.kill()
                        await process.wait()
        finally:
            await engine.dispose()

    try:
        asyncio.run(hold_table_lock())
        assert "0007_realtime_process_identity" in migrate(url, "current").stdout
    finally:
        assert migrate(url, "upgrade", "head").returncode == 0
