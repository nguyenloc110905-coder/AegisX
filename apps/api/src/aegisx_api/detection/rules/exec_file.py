"""A kernel file-state observation, not a deletion or malware verdict."""

import json

from pydantic import ValidationError

from aegisx_api.detection.types import DetectionSeverity, RuleMatch
from aegisx_api.models.event import Event
from aegisx_api.schemas.event import ProcessExecObservedData


class ZeroLinkFileExecutionRule:
    rule_id = "EXEC_ZERO_LINK_FILE"
    name = "Execution with zero-link final file"
    description = "The regular final exec file had zero hard links in available v2 kernel context."
    category = "execution"
    severity: DetectionSeverity = "low"
    score_contribution = 10
    event_types = frozenset({"process.exec_observed"})

    def evaluate(self, event: Event) -> RuleMatch | None:
        if (
            event.event_type not in self.event_types
            or event.source != "process_ebpf"
            or event.schema_version != 1
        ):
            return None
        try:
            # Stored Event data is JSON-shaped. Strict JSON validation accepts the
            # wire UUID/datetime strings but never coerces bool/string/float scalars.
            data = ProcessExecObservedData.model_validate_json(json.dumps(event.data), strict=True)
        except (ValidationError, TypeError, ValueError):
            return None
        context = data.exec_file_provenance
        if (
            not data.has_kernel_identity
            or data.pid > 2**31 - 1
            or context is None
            or context.version != 2
            or context.state != "available"
            or context.file_type != 32768
            or context.link_count != 0
        ):
            return None
        return RuleMatch(
            reason=(
                "Regular final exec file had zero hard links at kernel observation "
                f"(PID {data.pid}); "
                "it may be anonymous or legitimately unlinked, including normal software behavior. "
                "This does not establish original script identity, deletion intent "
                "or file contents; "
                "not proof of malware."
            ),
            evidence_event_ids=(event.id,),
        )
