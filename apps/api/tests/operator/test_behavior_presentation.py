from copy import deepcopy
from typing import Any

import pytest

from aegisx_api.operator.presentation import render_operator_document


@pytest.mark.parametrize(
    ("rule_id", "score", "priority", "phrase"),
    [
        ("BASH_SOCKET_SHELL_V1", 90, "KHẨN CẤP", "socket"),
        ("PYTHON_SOCKET_SHELL_V1", 95, "KHẨN CẤP", "Python"),
        ("SHELL_HISTORY_DISABLE_V1", 35, "NGỮ CẢNH", "lịch sử"),
        ("STRATUM_MINER_V1", 60, "CẦN XEM", "đào"),
        ("DOWNLOAD_PIPE_SHELL_V1", 75, "ƯU TIÊN CAO", "tải"),
    ],
)
def test_new_behavior_explains_priority_without_raw_command_leak(
    rule_id: str, score: int, priority: str, phrase: str
) -> None:
    document: dict[str, Any] = {
        "kind": "detections",
        "rows": [{"rule_id": rule_id, "score_contribution": score, "reason": "SECRET_ARG"}],
        "offset": 0,
        "has_more": False,
    }
    original = deepcopy(document)
    rendered = render_operator_document(document)
    assert rendered is not None
    assert priority in rendered
    assert phrase in rendered
    assert "SECRET_ARG" not in rendered
    assert "snapshot" in rendered
    assert document == original


def test_incident_is_readable_and_keeps_workflow_separate_from_threat_verdict() -> None:
    document = {
        "kind": "incidents",
        "rows": [
            {
                "id": "10000000-0000-0000-0000-000000000001",
                "title": "Socket-shell command pattern",
                "summary": "Complete observed command pattern merits triage.",
                "status": "OPEN",
                "disposition": "UNDETERMINED",
                "risk_score": 100,
                "confidence": "high",
                "severity": "critical",
                "policy_id": "STRONG_COMMAND_POLICY",
                "policy_version": 1,
            }
        ],
        "offset": 0,
        "has_more": False,
    }
    rendered = render_operator_document(document)
    assert rendered is not None
    assert "100/100" in rendered and "KHẨN CẤP" in rendered
    assert "Mẫu lệnh rủi ro cao" in rendered
    assert "command line đầy đủ" in rendered
    assert "Complete observed command pattern merits triage." not in rendered
    assert "OPEN" in rendered and "UNDETERMINED" in rendered
    assert "không phải xác suất" in rendered
    assert "aegisx show incident 10000000-0000-0000-0000-000000000001" in rendered


def test_show_incident_exposes_bounded_reference_commands_not_raw_events() -> None:
    rendered = render_operator_document(
        {
            "kind": "show",
            "object_kind": "incident",
            "item": {
                "id": "incident",
                "risk_score": 95,
                "evidence": {
                    "events": {"ids": ["event-1"], "has_more": False},
                    "detections": {"ids": ["detection-1"], "has_more": False},
                },
            },
        }
    )
    assert rendered is not None
    assert "aegisx show event event-1" in rendered
    assert "aegisx show detection detection-1" in rendered
