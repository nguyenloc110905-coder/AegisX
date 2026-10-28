import json
from uuid import uuid4

import pytest
from detection.test_credentials import credential_event
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from aegisx_api.db.base import Base
from aegisx_api.models.device import Device
from aegisx_api.operator.query import Filters, OperatorQueries


@pytest.mark.asyncio
async def test_credential_lists_and_details_are_bounded_safe_read_only_projections() -> None:
    engine = create_async_engine("sqlite+aiosqlite://")
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    event = credential_event()
    event.metadata_ = {"secret": "NEVER_OUTPUT"}
    try:
        async with factory.begin() as session:
            session.add(
                Device(
                    id=event.device_id,
                    external_id=str(uuid4()),
                    name="test",
                    os="Linux",
                    os_version="test",
                    kernel="test",
                    architecture="x86_64",
                    token_digest="NEVER_OUTPUT",  # noqa: S106 -- inert leakage sentinel
                    is_active=True,
                )
            )
            await session.flush()
            session.add(event)
        query = OperatorQueries(factory)
        detail = await query.show("event", event.id)
        page = await query.list_rows(
            "events",
            Filters(device=event.device_id, event_type="process.credentials_changed", limit=1),
        )
        assert detail is not None
        assert detail["credential_change"] == event.data
        assert page["rows"][0]["credential_change"] == event.data
        assert "NEVER_OUTPUT" not in json.dumps((detail, page))
        assert "data" not in detail and "metadata" not in detail
    finally:
        await engine.dispose()
