from datetime import UTC, datetime, timedelta

import pytest

from aegisx_api.maintenance.retention_policy import (
    RETENTION_POLICY_VERSION,
    RETENTION_RULES,
    RetentionRule,
    cutoff_for,
)


def test_policy_v4_has_source_aware_realtime_and_command_ttls() -> None:
    assert RETENTION_POLICY_VERSION == 4
    assert {(rule.event_type, rule.source): rule.retention for rule in RETENTION_RULES} == {
        ("process.resource_usage", None): timedelta(hours=24),
        ("process.credentials_changed", "process_ebpf_credentials"): timedelta(days=30),
        ("network.listener_observed", None): timedelta(hours=24),
        ("network.connection_observed", None): timedelta(hours=24),
        ("system.status", None): timedelta(days=7),
        ("process.started", "process_ebpf"): timedelta(hours=24),
        ("process.exec_observed", "process_ebpf"): timedelta(hours=24),
        ("process.command_line_observed", "process_snapshot"): timedelta(hours=24),
        ("process.exited", "process_ebpf"): timedelta(hours=24),
        ("process.started", "process_collector"): timedelta(days=30),
        ("process.exited", "process_collector"): timedelta(days=30),
        ("network.listener_opened", None): timedelta(days=30),
        ("network.listener_closed", None): timedelta(days=30),
        ("network.connection_opened", None): timedelta(days=30),
        ("network.connection_closed", None): timedelta(days=30),
        ("telemetry.coverage_gap", "coverage_reporter"): timedelta(days=30),
    }


def test_cutoff_uses_timezone_aware_evaluation_time() -> None:
    now = datetime(2026, 9, 11, 12, tzinfo=UTC)
    rule = RetentionRule("system.status", timedelta(days=7))

    assert cutoff_for(rule, now) == datetime(2026, 9, 4, 12, tzinfo=UTC)


def test_cutoff_rejects_naive_time() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        cutoff_for(RETENTION_RULES[0], datetime(2026, 9, 11, 12))


@pytest.mark.parametrize("retention", [timedelta(0), timedelta(seconds=-1)])
def test_rule_rejects_non_positive_retention(retention: timedelta) -> None:
    with pytest.raises(ValueError, match="positive"):
        RetentionRule("system.status", retention)


def test_rule_rejects_empty_source_filter() -> None:
    with pytest.raises(ValueError, match="source"):
        RetentionRule("process.started", timedelta(days=1), "")
