from uuid import UUID

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from aegisx_api.decision.policies import registry
from aegisx_api.models.incident import ActionDecision, Incident

logger = structlog.get_logger(__name__)


class ActionDecisionService:
    def __init__(self) -> None:
        self._registry = registry

    async def evaluate_incident(self, session: AsyncSession, incident_id: UUID) -> None:
        """
        Evaluate an incident against all registered action decision policies.
        Persist a single resulting decision. Ambiguous (multiple) decisions fail closed.
        """
        async with session.begin_nested():
            # Load the incident
            incident = await session.get(Incident, incident_id)
            if not incident:
                logger.warning("incident_not_found_for_decision", incident_id=str(incident_id))
                return

            # Idempotency check: has this version already been evaluated?
            # A single incident version should have at most one deterministic ActionDecision.
            # We can check if any decision exists for this incident_version_at_evaluation.
            existing = await session.scalar(
                select(ActionDecision).where(
                    ActionDecision.incident_id == incident.id,
                    ActionDecision.incident_version_at_evaluation == incident.version,
                ).limit(1)
            )
            if existing:
                logger.debug(
                    "incident_decision_already_evaluated",
                    incident_id=str(incident.id),
                    incident_version=incident.version,
                )
                return

            outcomes = []
            for policy in self._registry.get_all_policies():
                try:
                    outcome = policy.evaluate(incident)
                    if outcome:
                        outcomes.append(outcome)
                except Exception as e:
                    logger.error(
                        "policy_evaluation_error",
                        policy_id=policy.policy_id,
                        incident_id=str(incident.id),
                        error=str(e),
                    )

            if not outcomes:
                return

            if len(outcomes) > 1:
                # Fail closed on ambiguity
                logger.warning(
                    "ambiguous_decisions_found",
                    incident_id=str(incident.id),
                    outcome_count=len(outcomes),
                )
                decision = ActionDecision(
                    incident_id=incident.id,
                    policy_id="SYSTEM_AMBIGUITY_GUARD",
                    policy_version=1,
                    recommended_action="NO_ACTION",
                    approval_semantics="REQUIRES_OPERATOR",
                    reason=f"Ambiguous policy outcomes: {', '.join(o.policy_id for o in outcomes)}",
                    incident_version_at_evaluation=incident.version,
                    risk_score_at_evaluation=incident.risk_score,
                    severity_at_evaluation=incident.severity,
                    confidence_at_evaluation=incident.confidence,
                )
            else:
                outcome = outcomes[0]
                decision = ActionDecision(
                    incident_id=incident.id,
                    policy_id=outcome.policy_id,
                    policy_version=outcome.policy_version,
                    recommended_action=outcome.recommended_action,
                    approval_semantics=outcome.approval_semantics,
                    reason=outcome.reason,
                    incident_version_at_evaluation=incident.version,
                    risk_score_at_evaluation=incident.risk_score,
                    severity_at_evaluation=incident.severity,
                    confidence_at_evaluation=incident.confidence,
                )

            session.add(decision)
            logger.info(
                "action_decision_created",
                incident_id=str(incident.id),
                policy_id=decision.policy_id,
                recommended_action=decision.recommended_action,
                approval_semantics=decision.approval_semantics,
            )
