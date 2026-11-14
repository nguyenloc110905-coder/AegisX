from dataclasses import dataclass

import pytest

from aegisx_api.detection.behavior_risk import calculate_behavior_risk


@dataclass
class Contribution:
    rule_id: str
    score_contribution: int


@pytest.mark.parametrize(
    ("items", "expected"),
    [
        ([], 0),
        ([("SHELL_HISTORY_DISABLE_V1", 35)] * 30, 35),
        ([("BASH_SOCKET_SHELL_V1", 90)] * 30, 90),
        ([("BASH_SOCKET_SHELL_V1", 90), ("PYTHON_SOCKET_SHELL_V1", 95)], 95),
        ([("DOWNLOAD_PIPE_SHELL_V1", 75), ("DECODE_PIPE_SHELL_V1", 70)], 75),
        ([("SETUID_SHELL_V1", 80), ("SHELL_HISTORY_DISABLE_V1", 35)], 90),
        ([("PYTHON_SOCKET_SHELL_V1", 95), ("AUDIT_DISABLE_V1", 85)], 100),
        ([("RAW_DEVICE_OVERWRITE_V1", 100)], 100),
        ([("UNKNOWN", 100)], 0),
        ([("BASH_SOCKET_SHELL_V1", 90), ("AUDIT_DISABLE_V1", 0)], 90),
    ],
)
def test_risk_resists_repetition_and_counts_independent_dimensions(items, expected) -> None:
    contributions = [Contribution(*item) for item in items]
    assert calculate_behavior_risk(contributions) == expected
    assert calculate_behavior_risk(reversed(contributions)) == expected
