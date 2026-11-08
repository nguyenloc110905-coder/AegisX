"""Transactional append-only audit, isolated from already committed ingestion."""

import json
from dataclasses import asdict
from datetime import UTC, datetime
from typing import Any, cast
from uuid import UUID

from sqlalchemy import insert, literal, select, union_all
from sqlalchemy.exc import DBAPIError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from aegisx_api.decision import (
    EVALUATOR_VERSION,
    INPUT_FORMAT_VERSION,
    MAX_EVIDENCE_REFERENCES,
    DecisionEngine,
    EvaluationReceipt,
    EvidenceRef,
    PolicyRef,
)
from aegisx_api.decision.snapshot import (
    EvidenceLimitExceededError,
    evaluation_key,
    input_digest,
    load_snapshot,
)
from aegisx_api.decision.types import EvidenceKind
from aegisx_api.models.decision import (
    DecisionEvaluation,
    decision_candidates,
    decision_detections,
    decision_events,
)


class DecisionPersistenceError(RuntimeError):
    """Bounded database failure suitable for CLI display, without database details."""

    def __init__(self) -> None:
        super().__init__("Decision evaluation persistence failed.")


class DecisionRetryExhaustedError(DecisionPersistenceError):
    """The initial transaction and both eligible conflict retries failed."""

    def __init__(self) -> None:
        RuntimeError.__init__(self, "Decision evaluation conflict retry limit reached.")


_LINKS = (
    ("EVENT", decision_events, "event_id"),
    ("DETECTION", decision_detections, "detection_id"),
    ("CANDIDATE", decision_candidates, "candidate_id"),
)


def _json_default(value: object) -> str:
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, datetime):
        return value.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")
    raise TypeError("Unsupported assessment value")


def _assessment_json(value: object) -> dict[str, Any]:
    # Separate bounded audit representation; identity comes only from Task2 public functions.
    return cast(
        dict[str, Any], json.loads(json.dumps(value, default=_json_default, allow_nan=False))
    )


def _retryable(error: DBAPIError) -> bool:
    original = error.orig
    state = getattr(original, "sqlstate", None)
    if state == "40001":
        return True
    cause = getattr(original, "__cause__", None)
    constraint = getattr(cause, "constraint_name", None)
    return state == "23505" and constraint == "uq_decision_evaluations_evaluation_key"


class DecisionService:
    def __init__(self, engine: AsyncEngine, policy_engine: DecisionEngine) -> None:
        self._sessions = async_sessionmaker(
            engine.execution_options(isolation_level="REPEATABLE READ"),
            expire_on_commit=False,
        )
        self._policy_engine = policy_engine

    async def evaluate(
        self,
        incident_id: UUID,
        requested: PolicyRef,
        actor_context: str,
    ) -> EvaluationReceipt:
        if not isinstance(incident_id, UUID):
            raise ValueError("invalid incident id")
        if not isinstance(requested, PolicyRef):
            raise ValueError("invalid requested policy")
        if (
            not isinstance(actor_context, str)
            or not actor_context.strip()
            or len(actor_context) > 256
            or any(ord(char) < 32 or ord(char) == 127 for char in actor_context)
        ):
            raise ValueError("invalid actor context")
        for attempt in range(3):
            try:
                return await self._evaluate_once(incident_id, requested, actor_context)
            except DBAPIError as error:
                if not _retryable(error):
                    raise DecisionPersistenceError() from None
                if attempt == 2:
                    raise DecisionRetryExhaustedError() from None
            except SQLAlchemyError:
                raise DecisionPersistenceError() from None
        raise AssertionError("unreachable retry state")

    async def _evaluate_once(
        self,
        incident_id: UUID,
        requested: PolicyRef,
        actor_context: str,
    ) -> EvaluationReceipt:
        # Every attempt opens a fresh whole transaction and independent RR snapshot.
        # No caller session can accidentally include the ingestion transaction.
        async with self._sessions() as session:
            snapshot = await load_snapshot(session, incident_id)
            resolution = self._policy_engine.registry.resolve(requested)
            digest = input_digest(snapshot, resolution, self._policy_engine.registry.digest)
            key = evaluation_key(digest)
            existing = await session.scalar(
                select(DecisionEvaluation).where(
                    DecisionEvaluation.evaluation_key == key,
                )
            )
            if existing is not None:
                result, identity, reused = existing.result, existing.id, True
            else:
                result = self._policy_engine.evaluate(snapshot, resolution)
                policy = resolution.policy
                row = DecisionEvaluation(
                    incident_id=incident_id,
                    device_id=snapshot.assessment.device_id,
                    incident_version=snapshot.assessment.observed_version,
                    requested_policy_id=requested.policy_id,
                    requested_policy_version=requested.policy_version,
                    policy_id=policy.policy_id if policy else None,
                    policy_version=policy.policy_version if policy else None,
                    policy_snapshot=asdict(policy) if policy else None,
                    policy_digest=policy.digest if policy else None,
                    unresolved_reason=resolution.unresolved_reason,
                    registry_digest=resolution.registry_digest,
                    evaluator_version=EVALUATOR_VERSION,
                    input_format_version=INPUT_FORMAT_VERSION,
                    input_digest=digest,
                    evaluation_key=key,
                    outcome=result.outcome,
                    recommended_action=result.recommended_action,
                    reason_codes=list(result.reason_codes),
                    reasons=list(result.reasons),
                    supporting_facts=list(result.supporting_facts),
                    benign_alternatives=list(result.benign_alternatives),
                    missing_evidence=list(result.missing_evidence),
                    execution_supported=False,
                    assessment_snapshot=_assessment_json(asdict(snapshot.assessment)),
                    actor_context=actor_context,
                )
                session.add(row)
                await session.flush()
                for kind, table, field in _LINKS:
                    links = [
                        dict(evaluation_id=row.id, **{field: ref.id}, fact_digest=ref.fact_digest)
                        for ref in snapshot.evidence
                        if ref.kind == kind
                    ]
                    if links:
                        await session.execute(insert(table), links)
                identity, reused = row.id, False
            # The receipt is returned only after explicit COMMIT succeeds, including reuse.
            await session.commit()
            return EvaluationReceipt(identity, reused, result)

    async def get(self, evaluation_id: UUID) -> DecisionEvaluation | None:
        if not isinstance(evaluation_id, UUID):
            raise ValueError("invalid evaluation id")
        try:
            async with self._sessions() as session:
                row = await session.get(DecisionEvaluation, evaluation_id)
                if row is not None:
                    row._evidence_refs = await self._evidence(session, row)
                return row
        except SQLAlchemyError:
            raise DecisionPersistenceError() from None

    @staticmethod
    async def _evidence(session: AsyncSession, row: DecisionEvaluation) -> tuple[EvidenceRef, ...]:
        query = union_all(
            *(
                select(
                    literal(kind).label("kind"), table.c[field].label("id"), table.c.fact_digest
                ).where(table.c.evaluation_id == row.id)
                for kind, table, field in _LINKS
            )
        ).limit(MAX_EVIDENCE_REFERENCES + 1)
        refs = (await session.execute(query)).all()
        if len(refs) > MAX_EVIDENCE_REFERENCES:
            raise EvidenceLimitExceededError("Decision evidence exceeds reference limit.")
        return tuple(
            EvidenceRef(cast(EvidenceKind, kind), identity, row.device_id, digest)
            for kind, identity, digest in sorted(refs, key=lambda ref: (ref[0], str(ref[1])))
        )
