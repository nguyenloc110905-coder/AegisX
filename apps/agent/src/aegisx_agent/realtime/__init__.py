"""Truthful Linux realtime process telemetry domain."""

from aegisx_agent.realtime.normalization import (
    AEGISX_KERNEL_EVENT_NAMESPACE,
    ClockAnchor,
    ClockAssessment,
    assess_clock,
    kernel_event_uuid,
    normalize_kernel_record,
)
from aegisx_agent.realtime.types import (
    KernelEventKind,
    KernelLifecycleRecord,
    ProcessIdentity,
)

__all__ = [
    "AEGISX_KERNEL_EVENT_NAMESPACE",
    "ClockAnchor",
    "ClockAssessment",
    "KernelEventKind",
    "KernelLifecycleRecord",
    "ProcessIdentity",
    "assess_clock",
    "kernel_event_uuid",
    "normalize_kernel_record",
]
