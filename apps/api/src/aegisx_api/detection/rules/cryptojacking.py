"""
Cryptojacking rules — T1496 (Resource Hijacking).
Covers: Miner network traffic (Stratum protocol), known miner processes.
"""
from __future__ import annotations

from aegisx_api.detection.types import DetectionSeverity, RuleMatch
from aegisx_api.models.event import Event

# Ports commonly used by mining pools (Stratum protocol)
_MINING_POOL_PORTS = {
    3333, 4444, 5555, 7777, 14444, 44444,
    9000, 3334, 3335, 8080, 8443
}

# Known mining pool domains or IPs (heuristic)
_MINING_POOL_DOMAINS = {
    "minexmr", "nanopool", "hashvault", "supportxmr",
    "moneroocean", "minergate", "nicehash", "pool", "coinmine"
}

class StratumProtocolTrafficRule:
    """
    T1496 — Resource Hijacking.
    Process making outbound connections to known mining pool ports.
    """
    rule_id = "MINER_STRATUM_TRAFFIC"
    name = "Cryptominer network traffic detected"
    description = "Process connected to ports commonly used by cryptomining pools (Stratum protocol)."
    category = "impact"
    severity: DetectionSeverity = "high"
    score_contribution = 65
    event_types = frozenset({"network.connection_opened"})

    def evaluate(self, event: Event) -> RuleMatch | None:
        if event.event_type not in self.event_types:
            return None
        
        remote_port = event.remote_port
        if remote_port not in _MINING_POOL_PORTS:
            return None
            
        exe = (event.executable or "").lower()
        proc_name = exe.rsplit("/", 1)[-1]
        
        # Skip browsers which might legitimately connect to 8080/8443
        if proc_name in {"chrome", "firefox", "chromium", "brave", "edge"}:
            return None

        pid = event.process_id or "?"
        remote_ip = event.remote_ip or "unknown"
        
        return RuleMatch(
            reason=(
                f"Process '{proc_name}' (PID {pid}) connected to {remote_ip}:{remote_port}. "
                f"This port is heavily associated with Cryptomining (Stratum protocol)."
            ),
            evidence_event_ids=(event.id,),
        )
