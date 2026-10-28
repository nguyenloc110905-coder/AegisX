"""Credential facts are context signals, not authorization or exploitation verdicts."""

from pydantic import ValidationError

from aegisx_api.detection.types import DetectionSeverity, RuleMatch
from aegisx_api.models.event import Event
from aegisx_api.schemas.event import ProcessCredentialsChangedData


class EffectiveUidZeroTransitionRule:
    rule_id = "EFFECTIVE_UID_ZERO_TRANSITION"
    name = "Effective UID changed to zero"
    description = (
        "A task's effective UID changed from nonzero to zero in one initial user namespace."
    )
    category = "credential_change"
    severity: DetectionSeverity = "low"
    score_contribution = 10
    event_types = frozenset({"process.credentials_changed"})

    def evaluate(self, event: Event) -> RuleMatch | None:
        if event.event_type not in self.event_types or event.source != "process_ebpf_credentials":
            return None
        try:
            data = ProcessCredentialsChangedData.model_validate(event.data)
        except (ValidationError, TypeError):
            return None
        if (
            data.before.euid == 0
            or data.after.euid != 0
            or data.before.user_namespace_level != 0
            or data.after.user_namespace_level != 0
            or data.before.user_namespace_inum != data.after.user_namespace_inum
        ):
            return None
        return RuleMatch(
            reason=(
                f"Task EUID {data.before.euid}→0 (TGID {data.pid}, TID {data.tid}) "
                "observed in the same initial user namespace; authorization unknown; "
                "legitimate privileged tools may do this; not proof of exploitation."
            ),
            evidence_event_ids=(event.id,),
        )
