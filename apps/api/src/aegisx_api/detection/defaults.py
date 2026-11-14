from aegisx_api.detection.engine import DetectionEngine
from aegisx_api.detection.registry import RuleRegistry
from aegisx_api.detection.rules.command_line import command_line_rules
from aegisx_api.detection.rules.credentials import EffectiveUidZeroTransitionRule
from aegisx_api.detection.rules.exec_file import ZeroLinkFileExecutionRule
from aegisx_api.detection.rules.execution import (
    FileDescriptorPathExecutionRule,
    TempPathExecutionRule,
    UidZeroTempPathExecutionRule,
)
from aegisx_api.detection.rules.listener_opened import ListenerOpenedRule


def create_default_engine() -> DetectionEngine:
    return DetectionEngine(
        RuleRegistry(
            [
                ListenerOpenedRule(),
                EffectiveUidZeroTransitionRule(),
                TempPathExecutionRule(),
                UidZeroTempPathExecutionRule(),
                FileDescriptorPathExecutionRule(),
                ZeroLinkFileExecutionRule(),
                *command_line_rules(),
            ]
        )
    )
