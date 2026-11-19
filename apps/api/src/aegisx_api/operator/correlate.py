"""Correlate independent detections into one attack sequence (kill chain).

Each rule fires on its own, but a real intrusion is one chain of steps that share
a process lineage: a reverse shell spawns the evasion, persistence and privilege
commands that follow. This groups detections that are linked by parent/child
process identity within a time window, so the operator sees ONE incident spanning
several ATT&CK stages instead of N unrelated alerts.

Lineage is followed only between processes that were themselves flagged (a child
whose parent also raised a detection, or vice versa); it never groups through a
shared innocent ancestor such as init, so unrelated activity stays separate.
"""

from __future__ import annotations

from dataclasses import dataclass, field

# Detection dimension -> human attack-stage label (narrative only).
STAGE = {
    "staged_execution": "payload delivery",
    "encoded_execution": "payload delivery",
    "network_shell": "command & control",
    "defense_evasion": "defense evasion",
    "persistence": "persistence",
    "privilege_configuration": "privilege escalation",
    "resource_abuse": "impact (resource abuse)",
    "destructive_command": "impact (destruction)",
}


@dataclass(frozen=True)
class DetectionRecord:
    pid: int
    ppid: int
    rule_id: str
    dimension: str
    score: int
    severity: str
    command: str
    ts: float


@dataclass
class AttackSequence:
    records: list[DetectionRecord] = field(default_factory=list)

    @property
    def pids(self) -> set[int]:
        return {r.pid for r in self.records}

    @property
    def dimensions(self) -> set[str]:
        return {r.dimension for r in self.records}

    @property
    def stages(self) -> list[str]:
        seen: list[str] = []
        for record in sorted(self.records, key=lambda r: r.ts):
            stage = STAGE.get(record.dimension, record.dimension)
            if stage not in seen:
                seen.append(stage)
        return seen

    @property
    def score(self) -> int:
        """Combined urgency under the documented policy: max dimension score, +10
        if a second independent dimension is present, capped at 100."""
        by_dim: dict[str, int] = {}
        for record in self.records:
            by_dim[record.dimension] = max(by_dim.get(record.dimension, 0), record.score)
        if not by_dim:
            return 0
        top = max(by_dim.values())
        if len(by_dim) >= 2 and top >= 80:
            return min(100, top + 10)
        return top

    @property
    def is_attack(self) -> bool:
        """A correlated attack = two or more independent stages in one lineage."""
        return len(self.dimensions) >= 2


class SequenceCorrelator:
    """Groups detections by flagged-process lineage within a sliding time window."""

    def __init__(self, window_seconds: float = 300.0) -> None:
        self.window = window_seconds
        self._parent: dict[int, int] = {}  # union-find over flagged pids
        self._records: list[DetectionRecord] = []

    def _find(self, pid: int) -> int:
        self._parent.setdefault(pid, pid)
        root = pid
        while self._parent[root] != root:
            root = self._parent[root]
        while self._parent[pid] != root:
            self._parent[pid], pid = root, self._parent[pid]
        return root

    def _union(self, a: int, b: int) -> None:
        ra, rb = self._find(a), self._find(b)
        if ra != rb:
            self._parent[rb] = ra

    def add(self, record: DetectionRecord) -> AttackSequence | None:
        """Register a detection; return the attack sequence if its lineage now
        spans two or more independent stages, else None."""
        self._prune(record.ts)
        flagged = {r.pid for r in self._records}
        self._find(record.pid)
        # Link to the parent only if the parent itself was flagged, and adopt any
        # already-flagged child whose parent is this process.
        if record.ppid in flagged:
            self._union(record.ppid, record.pid)
        for other in self._records:
            if other.ppid == record.pid:
                self._union(record.pid, other.pid)
        self._records.append(record)

        root = self._find(record.pid)
        group = [r for r in self._records if self._find(r.pid) == root]
        sequence = AttackSequence(records=group)
        return sequence if sequence.is_attack else None

    def _prune(self, now: float) -> None:
        cutoff = now - self.window
        self._records = [r for r in self._records if r.ts >= cutoff]


def render_sequence(sequence: AttackSequence) -> str:
    """One-line-per-step summary of a correlated attack sequence."""
    reset, bold, red, dim = "\033[0m", "\033[1m", "\033[1;31m", "\033[2m"
    stages = " → ".join(sequence.stages)
    head = (
        f"{bold}{red}⚑ ATTACK SEQUENCE{reset} {bold}score={sequence.score}{reset} "
        f"{dim}({len(sequence.records)} steps, pids {sorted(sequence.pids)}){reset}\n"
        f"      {bold}chain:{reset} {stages}"
    )
    steps = []
    for record in sorted(sequence.records, key=lambda r: r.ts):
        stage = STAGE.get(record.dimension, record.dimension)
        steps.append(
            f"      • pid {record.pid:<6} {record.rule_id} "
            f"{dim}[{stage}]{reset} {record.command[:50]}"
        )
    return head + "\n" + "\n".join(steps)
