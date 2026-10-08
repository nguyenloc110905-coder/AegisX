"""Context signals about reported exec paths, not malware or file ownership verdicts."""

import re
import unicodedata
from dataclasses import dataclass
from uuid import UUID

from aegisx_api.detection.types import DetectionSeverity, RuleMatch
from aegisx_api.models.event import Event

_FD_PATH = re.compile(r"/(?:dev/fd|proc/(?:self|thread-self|[1-9][0-9]*)/fd)/[0-9]+(?:/[^/]+)*")
_TEMP_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/")  # noqa: S108 -- path matching, no file IO


@dataclass(frozen=True)
class _ExecutionEvidence:
    path: str
    pid: int
    uid: int


def _evidence(event: Event) -> _ExecutionEvidence | None:
    if event.event_type != "process.exec_observed" or event.source != "process_ebpf":
        return None
    path, pid, uid = (event.data.get(key) for key in ("executable", "pid", "uid"))
    if not isinstance(path, str) or not 1 <= len(path) <= 4096:
        return None
    # Do not resolve paths on the server or invent the endpoint's cwd. Even
    # normpath's '..' handling is unsafe when preceding components are symlinks.
    if not path.startswith("/") or any(part in {"", ".", ".."} for part in path[1:].split("/")):
        return None
    if any(unicodedata.category(char).startswith("C") for char in path):
        return None
    if isinstance(pid, bool) or not isinstance(pid, int) or not 0 < pid <= 2**31 - 1:
        return None
    if isinstance(uid, bool) or not isinstance(uid, int) or not 0 <= uid <= 2**32 - 1:
        return None
    boot_id = event.data.get("boot_id")
    if not isinstance(boot_id, str):
        return None
    try:
        UUID(boot_id)
    except ValueError:
        return None
    started_ns = event.data.get("process_start_time_ns")
    event_ns = event.data.get("kernel_event_time_ns")
    if any(
        isinstance(value, bool) or not isinstance(value, int) for value in (started_ns, event_ns)
    ):
        return None
    if not isinstance(started_ns, int) or not isinstance(event_ns, int):
        return None
    if not 0 <= started_ns <= event_ns <= 2**63 - 1:
        return None
    return _ExecutionEvidence(path, pid, uid)


def _match(event: Event, evidence: _ExecutionEvidence, context: str) -> RuleMatch:
    path_excerpt = repr(evidence.path)
    if len(path_excerpt) > 1024:
        path_excerpt = path_excerpt[:1024] + "... [truncated; full path in source Event]"
    return RuleMatch(
        reason=(
            f"{context} observed (PID {evidence.pid}, UID {evidence.uid}) via reported exec path "
            f"{path_excerpt}; legitimate software may do this; not proof of malware."
        ),
        evidence_event_ids=(event.id,),
    )


class TempPathExecutionRule:
    rule_id = "EXEC_TEMP_PATH"
    name = "Execution via temporary path"
    description = "An exec invocation uses a temporary-area path with a nonzero observed UID."
    category = "execution"
    severity: DetectionSeverity = "low"
    score_contribution = 10
    event_types = frozenset({"process.exec_observed"})

    def evaluate(self, event: Event) -> RuleMatch | None:
        evidence = _evidence(event)
        if evidence is None or evidence.uid == 0 or not evidence.path.startswith(_TEMP_PREFIXES):
            return None
        return _match(event, evidence, "Temporary-area path execution")


class UidZeroTempPathExecutionRule:
    rule_id = "EXEC_TEMP_PATH_UID0"
    name = "UID 0 execution via temporary path"
    description = "An exec invocation uses a temporary-area path with observed UID 0."
    category = "execution"
    severity: DetectionSeverity = "medium"
    score_contribution = 20
    event_types = frozenset({"process.exec_observed"})

    def evaluate(self, event: Event) -> RuleMatch | None:
        evidence = _evidence(event)
        if evidence is None or evidence.uid != 0 or not evidence.path.startswith(_TEMP_PREFIXES):
            return None
        return _match(event, evidence, "UID 0 temporary-area path execution")


class FileDescriptorPathExecutionRule:
    rule_id = "EXEC_FD_PATH"
    name = "Execution via file-descriptor path"
    description = "An exec invocation uses an observed /proc or /dev file-descriptor path."
    category = "execution"
    severity: DetectionSeverity = "low"
    score_contribution = 10
    event_types = frozenset({"process.exec_observed"})

    def evaluate(self, event: Event) -> RuleMatch | None:
        evidence = _evidence(event)
        if evidence is None or _FD_PATH.fullmatch(evidence.path) is None:
            return None
        return _match(event, evidence, "File-descriptor path execution")
