from aegisx_api.detection.engine import DetectionEngine
from aegisx_api.detection.registry import RuleRegistry
from aegisx_api.detection.rules.base import DetectionRule
from aegisx_api.detection.rules.cryptojacking import StratumProtocolTrafficRule
from aegisx_api.detection.rules.execution import (
    BackdoorPortListenerRule,
    ExecutionFromTmpRule,
    InterpreterListenerRule,
    ObfuscatedCommandLineRule,
)
from aegisx_api.detection.rules.network_attacks import (
    NetworkScanIndicatorRule,
    OutboundToPublicIPRule,
    OutboundToSensitivePortRule,
    PrivilegedPortListenerRule,
)
from aegisx_api.detection.rules.persistence_evasion import (
    CronPersistenceRule,
    KnownMalwareNameRule,
    LogClearingRule,
    SecurityToolKilledRule,
    SuspiciousMasqueradingRule,
)
from aegisx_api.detection.rules.privilege_escalation import (
    GTFOBinSUIDRule,
    PrivilegeEscalationBinaryRule,
    SuspiciousParentChildRule,
)
from aegisx_api.detection.types import TELEMETRY_ONLY_EVENT_TYPES

__all__ = ["BEHAVIORAL_RULE_IDS", "TELEMETRY_ONLY_EVENT_TYPES", "create_default_engine"]


def default_rules() -> list[DetectionRule]:
    return [
        ExecutionFromTmpRule(),
        ObfuscatedCommandLineRule(),
        BackdoorPortListenerRule(),
        InterpreterListenerRule(),
        PrivilegeEscalationBinaryRule(),
        GTFOBinSUIDRule(),
        SuspiciousParentChildRule(),
        OutboundToSensitivePortRule(),
        OutboundToPublicIPRule(),
        PrivilegedPortListenerRule(),
        NetworkScanIndicatorRule(),
        KnownMalwareNameRule(),
        SecurityToolKilledRule(),
        LogClearingRule(),
        CronPersistenceRule(),
        SuspiciousMasqueradingRule(),
        StratumProtocolTrafficRule(),
    ]


BEHAVIORAL_RULE_IDS: frozenset[str] = frozenset(rule.rule_id for rule in default_rules())


def create_default_engine() -> DetectionEngine:
    return DetectionEngine(RuleRegistry(default_rules()))
