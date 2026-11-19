from __future__ import annotations

from aegisx_api.operator.correlate import DetectionRecord, SequenceCorrelator


def rec(pid, ppid, rule, dimension, score, ts, severity="critical", command="x"):
    return DetectionRecord(pid, ppid, rule, dimension, score, severity, command, ts)


def test_lineage_chain_forms_one_attack_sequence():
    c = SequenceCorrelator()
    # reverse shell (pid 100) spawns evasion and persistence children
    assert c.add(rec(100, 1, "BASH_SOCKET_SHELL_V1", "network_shell", 90, 0.0)) is None
    seq = c.add(rec(101, 100, "SELINUX_ENFORCE_DISABLE_V1", "defense_evasion", 85, 1.0))
    assert seq is not None  # two independent stages in one lineage
    seq = c.add(rec(102, 100, "SSH_AUTHORIZED_KEYS_WRITE_V1", "persistence", 85, 2.0))
    assert seq.pids == {100, 101, 102}
    assert set(seq.stages) == {"command & control", "defense evasion", "persistence"}


def test_combined_score_adds_cross_dimension_bonus():
    c = SequenceCorrelator()
    c.add(rec(100, 1, "BASH_SOCKET_SHELL_V1", "network_shell", 90, 0.0))
    seq = c.add(rec(101, 100, "SHELL_HISTORY_DISABLE_V1", "defense_evasion", 35, 1.0))
    # top dimension 90 + 10 cross-dimension bonus = 100
    assert seq.score == 100


def test_unrelated_processes_are_not_correlated():
    c = SequenceCorrelator()
    # both parented by init (pid 1), neither parent is itself flagged
    assert c.add(rec(200, 1, "BASH_SOCKET_SHELL_V1", "network_shell", 90, 0.0)) is None
    assert c.add(rec(300, 1, "STRATUM_MINER_V1", "resource_abuse", 60, 1.0)) is None


def test_single_dimension_is_not_an_attack_sequence():
    c = SequenceCorrelator()
    c.add(rec(100, 1, "BASH_SOCKET_SHELL_V1", "network_shell", 90, 0.0))
    # child in the SAME dimension -> not yet a multi-stage attack
    assert c.add(rec(101, 100, "NETCAT_EXEC_SHELL_V1", "network_shell", 90, 1.0)) is None


def test_old_detections_fall_out_of_window():
    c = SequenceCorrelator(window_seconds=10.0)
    c.add(rec(100, 1, "BASH_SOCKET_SHELL_V1", "network_shell", 90, 0.0))
    # 20s later a child appears; the parent detection has expired from the window
    assert c.add(rec(101, 100, "SELINUX_ENFORCE_DISABLE_V1", "defense_evasion", 85, 20.0)) is None


def test_child_seen_before_parent_still_links():
    c = SequenceCorrelator()
    # evasion child (pid 101) observed first, reverse-shell parent (100) after
    assert c.add(rec(101, 100, "SELINUX_ENFORCE_DISABLE_V1", "defense_evasion", 85, 0.0)) is None
    seq = c.add(rec(100, 1, "BASH_SOCKET_SHELL_V1", "network_shell", 90, 1.0))
    assert seq is not None
    assert seq.pids == {100, 101}
