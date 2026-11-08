"""Explicit audited evaluation and read-only inspection; execution is unsupported."""

import argparse
import asyncio
import json
import os
import sys
import unicodedata
from collections.abc import Sequence
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, NoReturn
from uuid import UUID

from asyncpg import InterfaceError, PostgresError
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import create_async_engine

from aegisx_api.config import Settings
from aegisx_api.decision import PolicyRef, create_default_decision_engine
from aegisx_api.decision.snapshot import IncidentNotFoundError
from aegisx_api.models.decision import DecisionEvaluation
from aegisx_api.services.decision import (
    DecisionPersistenceError,
    DecisionRetryExhaustedError,
    DecisionService,
)


class _InvalidArgumentsError(ValueError):
    pass


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        # argparse normally echoes user input (including hostile terminal controls).
        raise _InvalidArgumentsError from None


def _parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="aegisx decision", description=__doc__, allow_abbrev=False)
    parser.add_argument("--env-file", type=Path, default=Path(".env"), help=argparse.SUPPRESS)
    commands = parser.add_subparsers(dest="command", required=True)
    evaluate = commands.add_parser(
        "evaluate", help="explicitly write or reuse one decision audit record", allow_abbrev=False
    )
    evaluate.add_argument("id", type=UUID, metavar="INCIDENT_UUID")
    evaluate.add_argument("--policy", required=True)
    evaluate.add_argument("--policy-version", required=True, type=int)
    evaluate.add_argument("--json", action="store_true")
    show = commands.add_parser(
        "show", help="inspect an existing decision in a read-only transaction", allow_abbrev=False
    )
    show.add_argument("id", type=UUID, metavar="DECISION_UUID")
    show.add_argument("--json", action="store_true")
    return parser


def _safe(value: object) -> str:
    return "".join(
        f"\\u{ord(char):04x}" if unicodedata.category(char).startswith("C") else char
        for char in str(value)
    )


def _json_default(value: object) -> str:
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, datetime):
        return value.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")
    raise ValueError("Unsupported decision display value")


def _document(row: DecisionEvaluation, command: str) -> dict[str, Any]:
    result = row.result
    return {
        "version": 1,
        "kind": "decision",
        "command": command,
        "evaluation_id": row.id,
        "incident_id": row.incident_id,
        "device_id": row.device_id,
        "incident_version": row.incident_version,
        "created_at": row.created_at,
        "requested_policy": asdict(result.requested_policy),
        "resolved_policy": asdict(result.resolved_policy) if result.resolved_policy else None,
        "policy_snapshot": row.policy_snapshot,
        "policy_digest": row.policy_digest,
        "unresolved_reason": row.unresolved_reason,
        "registry_digest": row.registry_digest,
        "evaluator_version": row.evaluator_version,
        "input_format_version": row.input_format_version,
        "input_digest": row.input_digest,
        "evaluation_key": row.evaluation_key,
        "outcome": result.outcome,
        "recommended_action": result.recommended_action,
        "reason_codes": result.reason_codes,
        "reasons": result.reasons,
        "supporting_facts": result.supporting_facts,
        "benign_alternatives": result.benign_alternatives,
        "missing_evidence": result.missing_evidence,
        "assessment": row.assessment_snapshot,
        "evidence_refs": [asdict(ref) for ref in row.evidence_refs],
        "actor_context": row.actor_context,
        "execution_supported": False,
    }


def _emit(document: dict[str, Any], *, as_json: bool) -> None:
    if as_json:
        print(json.dumps(document, default=_json_default, ensure_ascii=True, allow_nan=False))
        return
    if "error" in document:
        print(_safe(document["message"]), file=sys.stderr)
        return
    print(f"Decision {_safe(document['evaluation_id'])}: {_safe(document['outcome'])}")
    if "reused" in document:
        print("Audit record reused." if document["reused"] else "Audit record committed.")
    print("Observed facts (stored evidence links):")
    for ref in document["evidence_refs"]:
        print(f"  {_safe(ref['kind'])} {_safe(ref['id'])} digest={_safe(ref['fact_digest'])}")
    assessment = document["assessment"]
    print("Assessment (stored Incident snapshot):")
    print("  " + json.dumps(assessment, ensure_ascii=True, default=_json_default, allow_nan=False))
    print(f"Heuristic risk: {_safe(assessment['risk_score'])}/100; not a malware probability.")
    print(f"Confidence: {_safe(assessment['confidence'])}")
    print(f"Recommendation: {_safe(document['recommended_action'])}")
    for code, reason in zip(document["reason_codes"], document["reasons"], strict=True):
        print(f"  {_safe(code)}: {_safe(reason)}")
    for field, label in (
        ("supporting_facts", "Supporting facts"),
        ("benign_alternatives", "Benign alternatives"),
        ("missing_evidence", "Missing evidence"),
    ):
        print(f"{label}:")
        for value in document[field]:
            print(f"  {_safe(value)}")
    print("Human review is manual. execution_supported=false; approval and execution unavailable.")


def _failure(code: str, message: str, *, as_json: bool, status: int) -> int:
    _emit(
        {
            "version": 1,
            "kind": "decision",
            "error": code,
            "message": message,
            "execution_supported": False,
        },
        as_json=as_json,
    )
    return status


async def _run(arguments: argparse.Namespace) -> int:
    settings = Settings(_env_file=arguments.env_file)  # type: ignore[call-arg]
    engine = create_async_engine(
        settings.database_url,
        pool_pre_ping=True,
        isolation_level="REPEATABLE READ",
        execution_options={"postgresql_readonly": arguments.command == "show"},
    )
    try:
        async with asyncio.timeout(15):
            service = DecisionService(engine, create_default_decision_engine())
            receipt = None
            if arguments.command == "evaluate":
                receipt = await service.evaluate(
                    arguments.id,
                    PolicyRef(arguments.policy, arguments.policy_version),
                    f"local uid={os.getuid()} (diagnostic only; not approval authentication)",
                )
                identity = receipt.evaluation_id
            else:
                identity = arguments.id
            row = await service.get(identity)
            if row is None:
                return _failure(
                    "NOT_FOUND",
                    "No stored decision found. Inspect existing cases with aegisx incidents; "
                    "zero Incidents can be expected without a production promotion policy.",
                    as_json=arguments.json,
                    status=4,
                )
            document = _document(row, arguments.command)
            if receipt is not None:
                document["reused"] = receipt.reused
            _emit(document, as_json=arguments.json)
            return 3 if receipt is not None and receipt.result.outcome == "BLOCKED" else 0
    finally:
        await engine.dispose()


def main(argv: Sequence[str] | None = None) -> int:
    selected = list(sys.argv[1:] if argv is None else argv)
    as_json = "--json" in selected
    try:
        arguments = _parser().parse_args(selected)
        if arguments.command == "evaluate":
            PolicyRef(arguments.policy, arguments.policy_version)
    except SystemExit as error:
        return int(error.code or 0)
    except ValueError:
        return _failure(
            "INVALID_ARGUMENTS",
            "Invalid decision arguments. Use aegisx decision --help; "
            "only evaluate/show are available.",
            as_json=as_json,
            status=2,
        )
    if os.geteuid() == 0 or os.getuid() != os.geteuid():
        return _failure(
            "ACCOUNT_REFUSED",
            "Run decision commands as an ordinary account with matching real/effective UID.",
            as_json=as_json,
            status=2,
        )
    try:
        return asyncio.run(_run(arguments))
    except KeyboardInterrupt:
        return 130
    except IncidentNotFoundError:
        return _failure(
            "NOT_FOUND",
            "No stored Incident found. Inspect aegisx incidents; zero Incidents can be expected "
            "without a production promotion policy. "
            "Evaluation requires existing committed evidence.",
            as_json=as_json,
            status=4,
        )
    except DecisionRetryExhaustedError:
        return _failure(
            "CONFLICT_RETRY_EXHAUSTED",
            "Decision conflict retry limit reached; retry explicitly.",
            as_json=as_json,
            status=1,
        )
    except (
        DecisionPersistenceError,
        SQLAlchemyError,
        PostgresError,
        InterfaceError,
        OSError,
        TimeoutError,
    ):
        return _failure(
            "DATABASE_UNAVAILABLE",
            "Prepared decision database unavailable. Check aegisx doctor. "
            "No services were started. A failed evaluation may have committed; "
            "an explicit retry safely reuses its audit key.",
            as_json=as_json,
            status=1,
        )
    except ValueError:
        return _failure(
            "EVALUATION_INVALID",
            "Decision configuration, input or stored result is invalid; "
            "inspect evidence/configuration.",
            as_json=as_json,
            status=3,
        )


if __name__ == "__main__":
    raise SystemExit(main())
