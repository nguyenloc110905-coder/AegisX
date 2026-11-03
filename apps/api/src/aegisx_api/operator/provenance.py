"""Validate stored context without repairing, enriching or exposing raw evidence."""

from pydantic import ValidationError

from aegisx_api.schemas.event import ProcessExecObservedData


def project_provenance(raw: object) -> dict[str, object] | None:
    if not isinstance(raw, dict):
        return None
    try:
        evidence = ProcessExecObservedData.model_validate(raw).exec_file_provenance
    except (ValidationError, TypeError):
        return None
    if evidence is None:
        return None
    return evidence.model_dump(mode="json")


def provenance_note(context: dict[str, object]) -> str:
    if context["version"] == 1:
        return "Legacy v1: identity scope unspecified; not a trusted file identity."
    return "Kernel inode/superblock context only; not portable file identity or a malware verdict."
