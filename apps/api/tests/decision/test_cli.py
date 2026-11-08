"""Real argparse/service/PostgreSQL boundaries for the local decision CLI."""

import asyncio
import json
from importlib import import_module
from uuid import UUID, uuid4

import pytest
from sqlalchemy import event, text, update

from aegisx_api.models.decision import DecisionEvaluation
from tests.integration.test_postgres_decision import (
    authoritative,
    count_evaluations,
)

pytest_plugins = ["tests.integration.test_postgres_decision"]


def cli():
    return import_module("aegisx_api.decision.cli")


@pytest.fixture(autouse=True)
def ordinary_account(monkeypatch):
    monkeypatch.setattr("os.getuid", lambda: 1000)
    monkeypatch.setattr("os.geteuid", lambda: 1000)


def invoke(arguments):
    return cli().main(arguments)


def evaluate_args(incident_id, policy="HUMAN_REVIEW_ONLY"):
    return ["evaluate", str(incident_id), "--policy", policy, "--policy-version", "1"]


@pytest.mark.parametrize(
    "arguments",
    [
        ["show", "bad\x1b[2J"],
        ["evaluate", str(uuid4()), "--policy", "bad\x1b[2J", "--policy-version", "1"],
        ["evaluate", str(uuid4()), "--policy", "HUMAN_REVIEW_ONLY"],
        ["evaluate", str(uuid4()), "--policy", "HUMAN_REVIEW_ONLY", "--policy-version", "0"],
        ["approve", str(uuid4())],
        ["execute", str(uuid4())],
        ["show", str(uuid4()), "--action", "kill\x1b[2J"],
        ["show", str(uuid4()), "--yes"],
    ],
)
def test_invalid_or_action_arguments_fail_without_echo_or_database(arguments, monkeypatch, capsys):
    module = cli()

    def forbidden(*args, **kwargs):
        pytest.fail("invalid input must not open the database")

    monkeypatch.setattr(module, "create_async_engine", forbidden)
    assert invoke([*arguments, "--json"]) == 2
    captured = capsys.readouterr()
    document = json.loads(captured.out)
    assert document["error"] == "INVALID_ARGUMENTS"
    assert document["execution_supported"] is False
    assert "\x1b" not in captured.out + captured.err
    assert "bad" not in captured.out + captured.err


@pytest.mark.parametrize("real,effective", [(0, 0), (1000, 0), (1000, 1001)])
def test_privileged_or_mismatched_account_is_refused(real, effective, monkeypatch, capsys):
    module = cli()
    monkeypatch.setattr("os.getuid", lambda: real)
    monkeypatch.setattr("os.geteuid", lambda: effective)

    def forbidden(*args, **kwargs):
        pytest.fail("refused account must not open the database")

    monkeypatch.setattr(module, "create_async_engine", forbidden)
    assert invoke(["show", str(uuid4()), "--json"]) == 2
    assert json.loads(capsys.readouterr().out)["error"] == "ACCOUNT_REFUSED"


@pytest.mark.parametrize("command", ["show", "evaluate"])
def test_unavailable_database_is_sanitized(command, monkeypatch, capsys):
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://secret:password@127.0.0.1:1/missing")
    arguments = ["show", str(uuid4())] if command == "show" else evaluate_args(uuid4())
    assert invoke([*arguments, "--json"]) == 1
    output = capsys.readouterr().out
    assert json.loads(output)["error"] == "DATABASE_UNAVAILABLE"
    assert "secret" not in output and "password" not in output and "127.0.0.1" not in output


@pytest.mark.integration
async def test_evaluate_writes_reuses_audit_and_show_is_real_read_only(
    audit_graph, monkeypatch, capsys
):
    engine, factory, ids = audit_graph
    monkeypatch.setenv("DATABASE_URL", str(engine.url.render_as_string(hide_password=False)))
    before = await authoritative(factory, ids)
    assert await asyncio.to_thread(invoke, [*evaluate_args(ids[0]), "--json"]) == 0
    first = json.loads(capsys.readouterr().out)
    assert first["version"] == 1 and first["reused"] is False
    assert first["outcome"] == "HUMAN_REVIEW"
    assert first["recommended_action"] == "MANUAL_REVIEW"
    assert first["execution_supported"] is False
    assert first["requested_policy"] == {"policy_id": "HUMAN_REVIEW_ONLY", "policy_version": 1}
    assert first["resolved_policy"] == first["requested_policy"]
    assert first["reason_codes"] and first["reasons"]
    assert len(first["input_digest"]) == 64 and len(first["evaluation_key"]) == 64
    assert first["evaluator_version"] == 1 and first["input_format_version"] == 1
    assert {ref["id"] for ref in first["evidence_refs"]} == {str(value) for value in ids[2:]}
    assert await asyncio.to_thread(invoke, [*evaluate_args(ids[0]), "--json"]) == 0
    again = json.loads(capsys.readouterr().out)
    assert again["reused"] is True and again["evaluation_id"] == first["evaluation_id"]
    assert await count_evaluations(factory, ids[0]) == 1

    module = cli()
    original_engine = module.create_async_engine
    readonly = []
    statements = []

    def observed_engine(*args, **kwargs):
        read_engine = original_engine(*args, **kwargs)

        def observe(conn, cursor, statement, parameters, context, many):
            statements.append(statement.lower().lstrip())
            if statement.lower().lstrip().startswith("select"):
                readonly.append(conn.exec_driver_sql("SHOW transaction_read_only").scalar())

        event.listen(read_engine.sync_engine, "before_cursor_execute", observe)
        return read_engine

    monkeypatch.setattr(module, "create_async_engine", observed_engine)
    show = ["show", first["evaluation_id"], "--json"]
    assert await asyncio.to_thread(invoke, show) == 0
    stored = json.loads(capsys.readouterr().out)
    assert stored["evaluation_id"] == first["evaluation_id"]
    assert stored["evidence_refs"] == first["evidence_refs"]
    assert "reused" not in stored
    assert readonly and set(readonly) == {"on"}
    assert not any(sql.startswith(("insert", "update", "delete")) for sql in statements)

    # A real write attempted inside the get transaction must be refused by PostgreSQL.
    original_get = module.DecisionService.get

    async def attempted_write(self, evaluation_id):
        async with self._sessions() as session:
            await session.execute(
                text("UPDATE decision_evaluations SET actor_context = 'forbidden' WHERE id = :id"),
                {"id": evaluation_id},
            )
        return await original_get(self, evaluation_id)

    monkeypatch.setattr(module.DecisionService, "get", attempted_write)
    assert await asyncio.to_thread(invoke, show) == 1
    assert json.loads(capsys.readouterr().out)["error"] == "DATABASE_UNAVAILABLE"
    assert await authoritative(factory, ids) == before
    assert await count_evaluations(factory, ids[0]) == 1
    async with factory() as session:
        actor = await session.scalar(
            text("SELECT actor_context FROM decision_evaluations WHERE id = :id"),
            {"id": UUID(first["evaluation_id"])},
        )
        assert actor != "forbidden"


@pytest.mark.integration
async def test_unknown_policy_is_audited_blocked_failure_but_show_succeeds(
    audit_graph, monkeypatch, capsys
):
    engine, factory, ids = audit_graph
    monkeypatch.setenv("DATABASE_URL", engine.url.render_as_string(hide_password=False))
    assert await asyncio.to_thread(invoke, [*evaluate_args(ids[0], "UNAVAILABLE"), "--json"]) == 3
    blocked = json.loads(capsys.readouterr().out)
    assert blocked["outcome"] == "BLOCKED" and blocked["resolved_policy"] is None
    assert blocked["reason_codes"] == ["UNKNOWN_POLICY"]
    assert blocked["execution_supported"] is False
    assert await count_evaluations(factory, ids[0]) == 1
    assert await asyncio.to_thread(invoke, ["show", blocked["evaluation_id"], "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["outcome"] == "BLOCKED"


@pytest.mark.integration
@pytest.mark.parametrize("command", ["show", "evaluate"])
async def test_unknown_record_is_non_success_and_creates_no_audit(
    audit_graph, monkeypatch, capsys, command
):
    engine, factory, ids = audit_graph
    monkeypatch.setenv("DATABASE_URL", engine.url.render_as_string(hide_password=False))
    arguments = ["show", str(uuid4())] if command == "show" else evaluate_args(uuid4())
    assert await asyncio.to_thread(invoke, [*arguments, "--json"]) == 4
    document = json.loads(capsys.readouterr().out)
    assert document["error"] == "NOT_FOUND"
    assert "incidents" in document["message"]
    assert await count_evaluations(factory, ids[0]) == 0


@pytest.mark.integration
async def test_stored_text_controls_are_escaped_and_assessment_is_separate(
    audit_graph, monkeypatch, capsys
):
    engine, factory, ids = audit_graph
    monkeypatch.setenv("DATABASE_URL", engine.url.render_as_string(hide_password=False))
    assert await asyncio.to_thread(invoke, [*evaluate_args(ids[0]), "--json"]) == 0
    identity = json.loads(capsys.readouterr().out)["evaluation_id"]
    async with factory.begin() as session:
        row = await session.get(DecisionEvaluation, identity)
        snapshot = dict(row.assessment_snapshot)
        snapshot["promotion_policy_id"] = "hostile\x1b[2J\u202e\x07"
        await session.execute(
            update(DecisionEvaluation)
            .where(DecisionEvaluation.id == UUID(identity))
            .values(assessment_snapshot=snapshot)
        )
    assert await asyncio.to_thread(invoke, ["show", identity]) == 0
    output = capsys.readouterr().out
    assert "\x1b" not in output and "\u202e" not in output and "\x07" not in output
    for label in ("Observed facts", "Assessment", "Heuristic risk", "Confidence", "Human review"):
        assert label in output
    assert "execution_supported=false" in output


@pytest.mark.integration
async def test_engine_value_error_is_bounded_without_raw_exception(
    audit_graph, monkeypatch, capsys
):
    engine, factory, ids = audit_graph
    monkeypatch.setenv("DATABASE_URL", engine.url.render_as_string(hide_password=False))

    def fail(*args):
        raise ValueError("secret engine text\x1b[2J")

    monkeypatch.setattr("aegisx_api.decision.engine.DecisionEngine.evaluate", fail)
    assert await asyncio.to_thread(invoke, [*evaluate_args(ids[0]), "--json"]) == 3
    output = capsys.readouterr().out
    assert json.loads(output)["error"] == "EVALUATION_INVALID"
    assert "secret" not in output and "\x1b" not in output
    assert await count_evaluations(factory, ids[0]) == 0


@pytest.mark.integration
async def test_unavailable_postgres_role_is_sanitized(audit_graph, monkeypatch, capsys):
    engine, _, _ = audit_graph
    denied = engine.url.set(
        username="aegisx_nonexistent_cli_role",
        password="private-password",  # noqa: S106
    )
    monkeypatch.setenv("DATABASE_URL", denied.render_as_string(hide_password=False))
    assert await asyncio.to_thread(invoke, ["show", str(uuid4()), "--json"]) == 1
    output = capsys.readouterr().out
    assert json.loads(output)["error"] == "DATABASE_UNAVAILABLE"
    assert "aegisx_nonexistent_cli_role" not in output and "private-password" not in output


def test_text_argparse_error_does_not_echo_terminal_controls(capsys):
    assert invoke(["show", "hostile\x1b[2J\x07\u202e"]) == 2
    output = capsys.readouterr()
    assert "hostile" not in output.out + output.err
    assert "\x1b" not in output.err and "\x07" not in output.err and "\u202e" not in output.err
