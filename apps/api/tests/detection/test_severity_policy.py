"""Lock the score-to-severity policy end to end.

Severity is investigation urgency, not malware probability. These tests keep
every default rule's declared severity equal to the band its score falls into,
keep the incident aggregate on the same bands, and pin the full demo spectrum so
any future score or label change is a deliberate, reviewed edit.
"""

import pytest

from aegisx_api.detection.behavior_risk import BEHAVIOR_SCORES
from aegisx_api.detection.defaults import create_default_engine
from aegisx_api.detection.severity import severity_for_score
from aegisx_api.services.incident import IncidentService

# Product contract: (score_contribution, severity) for every default rule.
# Weak context signals stay informational/low with sub-promotion scores; strongly
# dangerous observed behaviors rise to high/critical. Edit intentionally.
EXPECTED_SPECTRUM: dict[str, tuple[int, str]] = {
    "LISTENER_OPENED": (5, "informational"),
    "EFFECTIVE_UID_ZERO_TRANSITION": (10, "low"),
    "EXEC_TEMP_PATH": (10, "low"),
    "EXEC_TEMP_PATH_UID0": (20, "low"),
    "EXEC_FD_PATH": (10, "low"),
    "EXEC_ZERO_LINK_FILE": (10, "low"),
    "SHELL_HISTORY_DISABLE_V1": (35, "medium"),
    "STRATUM_MINER_V1": (60, "high"),
    "DECODE_PIPE_SHELL_V1": (70, "high"),
    "DOWNLOAD_PIPE_SHELL_V1": (75, "high"),
    "SETUID_SHELL_V1": (80, "critical"),
    "SECURITY_TOOL_TAMPER_V1": (80, "critical"),
    "AUDIT_DISABLE_V1": (85, "critical"),
    "BASH_SOCKET_SHELL_V1": (90, "critical"),
    "BASH_FD_SOCKET_SHELL_V1": (90, "critical"),
    "NETCAT_EXEC_SHELL_V1": (90, "critical"),
    "SOCAT_SHELL_V1": (90, "critical"),
    "PERL_SOCKET_SHELL_V1": (90, "critical"),
    "PHP_SOCKET_SHELL_V1": (90, "critical"),
    "RUBY_SOCKET_SHELL_V1": (90, "critical"),
    "PYTHON_SOCKET_SHELL_V1": (95, "critical"),
    "RAW_DEVICE_OVERWRITE_V1": (100, "critical"),
    "RECURSIVE_ROOT_DELETE_V1": (100, "critical"),
    "FILE_IMMUTABLE_SET_V1": (50, "medium"),
    "FIREWALL_DISABLE_V1": (60, "high"),
    "SELINUX_ENFORCE_DISABLE_V1": (85, "critical"),
    "SSH_AUTHORIZED_KEYS_WRITE_V1": (85, "critical"),
    "ROOT_USER_ADD_V1": (85, "critical"),
}

# Context signals that must never alone reach the incident promotion floor (30).
WEAK_CONTEXT_RULES = frozenset(
    {
        "LISTENER_OPENED",
        "EFFECTIVE_UID_ZERO_TRANSITION",
        "EXEC_TEMP_PATH",
        "EXEC_TEMP_PATH_UID0",
        "EXEC_FD_PATH",
        "EXEC_ZERO_LINK_FILE",
    }
)


def _default_rules() -> dict[str, object]:
    return {rule.rule_id: rule for rule in create_default_engine().rules()}


def test_every_default_rule_severity_matches_its_score_band() -> None:
    for rule_id, rule in _default_rules().items():
        assert rule.severity == severity_for_score(rule.score_contribution), rule_id


def test_default_spectrum_is_exactly_the_product_contract() -> None:
    actual = {
        rule_id: (rule.score_contribution, rule.severity)
        for rule_id, rule in _default_rules().items()
    }
    assert actual == EXPECTED_SPECTRUM


def test_weak_context_rules_stay_below_promotion_floor() -> None:
    rules = _default_rules()
    for rule_id in WEAK_CONTEXT_RULES:
        rule = rules[rule_id]
        assert rule.score_contribution < 30, rule_id
        assert rule.severity in {"informational", "low"}, rule_id


def test_command_behavior_rules_declare_their_behavior_score() -> None:
    rules = _default_rules()
    for rule_id, score in BEHAVIOR_SCORES.items():
        assert rules[rule_id].score_contribution == score, rule_id
        assert rules[rule_id].severity == severity_for_score(score), rule_id


def test_dangerous_behaviors_outrank_context_signals() -> None:
    rules = _default_rules()
    strongest_context = max(rules[r].score_contribution for r in WEAK_CONTEXT_RULES)
    weakest_destructive = min(
        rules[r].score_contribution
        for r in ("RAW_DEVICE_OVERWRITE_V1", "RECURSIVE_ROOT_DELETE_V1")
    )
    assert strongest_context < weakest_destructive
    assert severity_for_score(strongest_context) in {"informational", "low"}
    assert severity_for_score(weakest_destructive) == "critical"


@pytest.mark.parametrize("risk", list(range(0, 101)))
def test_incident_aggregate_uses_the_same_bands(risk: int) -> None:
    service = IncidentService()
    assert service._compute_severity(risk) == severity_for_score(risk)
