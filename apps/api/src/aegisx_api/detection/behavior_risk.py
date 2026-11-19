"""Urgency for covered command behaviors; scores are not malware probabilities."""

from collections.abc import Iterable
from typing import Protocol

BEHAVIOR_DIMENSIONS: dict[str, str] = {
    "BASH_SOCKET_SHELL_V1": "network_shell",
    "BASH_FD_SOCKET_SHELL_V1": "network_shell",
    "SECURITY_TOOL_TAMPER_V1": "defense_evasion",
    "NETCAT_EXEC_SHELL_V1": "network_shell",
    "SOCAT_SHELL_V1": "network_shell",
    "PYTHON_SOCKET_SHELL_V1": "network_shell",
    "PERL_SOCKET_SHELL_V1": "network_shell",
    "PHP_SOCKET_SHELL_V1": "network_shell",
    "RUBY_SOCKET_SHELL_V1": "network_shell",
    "DOWNLOAD_PIPE_SHELL_V1": "staged_execution",
    "DECODE_PIPE_SHELL_V1": "encoded_execution",
    "SHELL_HISTORY_DISABLE_V1": "defense_evasion",
    "AUDIT_DISABLE_V1": "defense_evasion",
    "SETUID_SHELL_V1": "privilege_configuration",
    "RAW_DEVICE_OVERWRITE_V1": "destructive_command",
    "RECURSIVE_ROOT_DELETE_V1": "destructive_command",
    "STRATUM_MINER_V1": "resource_abuse",
    "SELINUX_ENFORCE_DISABLE_V1": "defense_evasion",
    "FIREWALL_DISABLE_V1": "defense_evasion",
    "FILE_IMMUTABLE_SET_V1": "persistence",
    "SSH_AUTHORIZED_KEYS_WRITE_V1": "persistence",
    "ROOT_USER_ADD_V1": "privilege_configuration",
}

BEHAVIOR_SCORES: dict[str, int] = {
    "BASH_SOCKET_SHELL_V1": 90,
    "BASH_FD_SOCKET_SHELL_V1": 90,
    "SECURITY_TOOL_TAMPER_V1": 80,
    "NETCAT_EXEC_SHELL_V1": 90,
    "SOCAT_SHELL_V1": 90,
    "PYTHON_SOCKET_SHELL_V1": 95,
    "PERL_SOCKET_SHELL_V1": 90,
    "PHP_SOCKET_SHELL_V1": 90,
    "RUBY_SOCKET_SHELL_V1": 90,
    "DOWNLOAD_PIPE_SHELL_V1": 75,
    "DECODE_PIPE_SHELL_V1": 70,
    "SHELL_HISTORY_DISABLE_V1": 35,
    "AUDIT_DISABLE_V1": 85,
    "SETUID_SHELL_V1": 80,
    "RAW_DEVICE_OVERWRITE_V1": 100,
    "RECURSIVE_ROOT_DELETE_V1": 100,
    "STRATUM_MINER_V1": 60,
    "SELINUX_ENFORCE_DISABLE_V1": 85,
    "FIREWALL_DISABLE_V1": 60,
    "FILE_IMMUTABLE_SET_V1": 50,
    "SSH_AUTHORIZED_KEYS_WRITE_V1": 85,
    "ROOT_USER_ADD_V1": 85,
}


class BehaviorContribution(Protocol):
    @property
    def rule_id(self) -> str: ...

    @property
    def score_contribution(self) -> int: ...


def calculate_behavior_risk(detections: Iterable[BehaviorContribution]) -> int:
    dimensions: dict[str, int] = {}
    for detection in detections:
        dimension = BEHAVIOR_DIMENSIONS.get(detection.rule_id)
        score = detection.score_contribution
        if dimension is None or type(score) is not int or score <= 0:
            continue
        dimensions[dimension] = max(dimensions.get(dimension, 0), min(100, score))
    strongest = max(dimensions.values(), default=0)
    if strongest >= 80 and len(dimensions) >= 2:
        return min(100, strongest + 10)
    return strongest
