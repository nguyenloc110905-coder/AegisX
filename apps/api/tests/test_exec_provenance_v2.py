"""Kernel context is explicit and never silently projected onto legacy evidence."""

from copy import deepcopy

import pytest
from pydantic import ValidationError
from test_exec_provenance import available_provenance, exec_event

from aegisx_api.schemas.event import EventBatchRequest


def v2_metadata(state: str = "available") -> dict:
    data = {
        **available_provenance(),
        "version": 2,
        "identity_scope": "kernel_inode_superblock",
        "filesystem_magic": 0x9123683E,
    }
    if state != "available":
        for key in (
            "dev_major",
            "dev_minor",
            "inode",
            "file_type",
            "link_count",
            "filesystem_magic",
        ):
            del data[key]
        data.update(
            state=state, reason="read_failure" if state == "unknown" else "feature_unavailable"
        )
    return data


def roundtrip(metadata: dict) -> dict:
    event = exec_event()
    event["data"]["exec_file_provenance"] = deepcopy(metadata)
    batch = EventBatchRequest.model_validate({"events": [event]})
    result = batch.model_dump(mode="json")
    EventBatchRequest.model_validate(result)
    return result["events"][0]["data"]["exec_file_provenance"]


@pytest.mark.parametrize("state", ["available", "unknown", "unavailable"])
def test_v2_roundtrip_retains_explicit_kernel_scope_and_only_observed_scalars(state: str) -> None:
    data = v2_metadata(state)
    assert roundtrip(data) == data


@pytest.mark.parametrize("magic", [0, 0xEF53, 0x9123683E, 2**64 - 1])
def test_v2_preserves_unsigned_magic_without_a_trust_verdict(magic: int) -> None:
    assert roundtrip({**v2_metadata(), "filesystem_magic": magic})["filesystem_magic"] == magic


@pytest.mark.parametrize(
    "field,value",
    [
        ("identity_scope", None),
        ("identity_scope", "userspace_stat"),
        ("identity_scope", "trusted_file"),
        ("filesystem_magic", None),
        ("filesystem_magic", True),
        ("filesystem_magic", "2435016766"),
        ("filesystem_magic", 1.0),
        ("filesystem_magic", -1),
        ("filesystem_magic", 2**64),
    ],
)
def test_v2_rejects_invalid_scope_and_magic(field: str, value: object) -> None:
    with pytest.raises(ValidationError):
        roundtrip({**v2_metadata(), field: value})


@pytest.mark.parametrize("field", ["identity_scope", "filesystem_magic"])
def test_v2_available_requires_both_new_fields(field: str) -> None:
    data = v2_metadata()
    del data[field]
    with pytest.raises(ValidationError):
        roundtrip(data)


@pytest.mark.parametrize("state", ["unknown", "unavailable"])
@pytest.mark.parametrize("value", [None, 0, 0x9123683E])
def test_v2_unknown_forbids_even_null_magic(state: str, value: object) -> None:
    with pytest.raises(ValidationError):
        roundtrip({**v2_metadata(state), "filesystem_magic": value})


@pytest.mark.parametrize("state", ["unknown", "unavailable"])
def test_v2_unknown_still_requires_identity_scope(state: str) -> None:
    data = v2_metadata(state)
    del data["identity_scope"]
    with pytest.raises(ValidationError):
        roundtrip(data)


def test_legacy_v1_is_not_upgraded_or_assigned_a_filesystem() -> None:
    assert roundtrip(available_provenance()) == available_provenance()


@pytest.mark.parametrize(
    "field,value",
    [
        ("identity_scope", None),
        ("identity_scope", "kernel_inode_superblock"),
        ("filesystem_magic", None),
        ("filesystem_magic", 0x9123683E),
    ],
)
def test_v1_cannot_silently_acquire_v2_semantics(field: str, value: object) -> None:
    with pytest.raises(ValidationError):
        roundtrip({**available_provenance(), field: value})
