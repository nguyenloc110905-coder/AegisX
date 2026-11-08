"""Service boundary validation must fail before touching the database."""

from importlib import import_module
from uuid import uuid4

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from aegisx_api.decision import PolicyRef, create_default_decision_engine


@pytest.mark.asyncio
@pytest.mark.parametrize("actor", ["", " ", "a" * 257, "user\nadmin", "user\x7f", None])
async def test_invalid_diagnostic_actor_cannot_create_an_evaluation(actor):
    module = import_module("aegisx_api.services.decision")
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    try:
        service = module.DecisionService(engine, create_default_decision_engine())
        with pytest.raises(ValueError, match="actor context"):
            await service.evaluate(uuid4(), PolicyRef("HUMAN_REVIEW_ONLY", 1), actor)
    finally:
        await engine.dispose()


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["evaluate", "get"])
async def test_untyped_incident_or_evaluation_ids_fail_before_database_access(operation):
    module = import_module("aegisx_api.services.decision")
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    try:
        service = module.DecisionService(engine, create_default_decision_engine())
        with pytest.raises(ValueError):
            if operation == "evaluate":
                await service.evaluate(str(uuid4()), PolicyRef("HUMAN_REVIEW_ONLY", 1), "local")
            else:
                await service.get(str(uuid4()))
    finally:
        await engine.dispose()
