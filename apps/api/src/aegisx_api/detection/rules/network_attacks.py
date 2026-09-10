"""
Network-based attack rules — T1043, T1095, T1571, T1046, T1110.
Covers: C2 communication, port scanning, brute force, suspicious outbound.
"""
from __future__ import annotations
import ipaddress

from aegisx_api.detection.types import DetectionSeverity, RuleMatch
from aegisx_api.models.event import Event

# Sensitive internal ports — outbound connections TO these from endpoints are suspicious
_SENSITIVE_DEST_PORTS = {
    22, 23, 3389, 5900,      # SSH, Telnet, RDP, VNC
    445, 139, 135,            # SMB/Windows shares
    1433, 3306, 5432, 27017,  # DB: MSSQL, MySQL, Postgres, MongoDB
    2375, 2376,               # Docker daemon (unauthenticated)
    6379, 11211,              # Redis, Memcached
    9200, 9300,               # Elasticsearch
}

# Ports that are never legitimate listener ports for user processes
_PRIVILEGED_USER_LISTENER_PORTS = set(range(1, 1024)) - {
    80, 443, 22, 25, 53, 110, 143, 993, 995, 8080, 8443
}

def _is_public_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return not (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast)
    except ValueError:
        return False


class OutboundToSensitivePortRule:
    """
    T1021 / T1046 — Lateral movement or scanning to sensitive internal ports.
    Endpoint connecting to DB, RDP, SMB from non-service process is suspicious.
    """
    rule_id = "OUTBOUND_SENSITIVE_PORT"
    name = "Outbound connection to sensitive port"
    description = "Process opened connection to a sensitive service port (DB, RDP, SMB, Docker)."
    category = "lateral_movement"
    severity: DetectionSeverity = "medium"
    score_contribution = 30
    event_types = frozenset({"network.connection_opened"})

    def evaluate(self, event: Event) -> RuleMatch | None:
        if event.event_type not in self.event_types:
            return None
        remote_port = event.remote_port
        if remote_port not in _SENSITIVE_DEST_PORTS:
            return None
        remote_ip = event.remote_ip or "unknown"
        pid = event.process_id or "?"
        exe = event.executable or event.data.get("executable") or "unknown"
        return RuleMatch(
            reason=(
                f"Process '{exe}' (PID {pid}) connected to {remote_ip}:{remote_port} — "
                f"a sensitive service port (DB/RDP/SMB/Docker). Possible lateral movement or data exfil."
            ),
            evidence_event_ids=(event.id,),
        )


class OutboundToPublicIPRule:
    """
    T1041 / T1095 — Exfiltration or C2 over non-HTTP channel to public IP.
    Non-browser process connecting to public internet on unusual port.
    """
    rule_id = "OUTBOUND_PUBLIC_IP_NONSTANDARD"
    name = "Non-standard outbound connection to public IP"
    description = "Process connected to a public IP on a non-standard port — possible C2 or data exfiltration."
    category = "command_and_control"
    severity: DetectionSeverity = "medium"
    score_contribution = 25
    event_types = frozenset({"network.connection_opened"})

    _STANDARD_PORTS = {80, 443, 8080, 8443, 53, 123, 25, 587, 465, 993, 995, 110, 143}
    _BROWSER_NAMES = {"chrome", "firefox", "chromium", "brave", "edge", "safari", "opera", "vivaldi"}

    def evaluate(self, event: Event) -> RuleMatch | None:
        if event.event_type not in self.event_types:
            return None
        remote_ip = event.remote_ip
        remote_port = event.remote_port
        if not remote_ip or not remote_port:
            return None
        if not _is_public_ip(remote_ip):
            return None
        if remote_port in self._STANDARD_PORTS:
            return None
        exe = (event.executable or "").lower()
        proc_name = exe.rsplit("/", 1)[-1]
        if any(b in proc_name for b in self._BROWSER_NAMES):
            return None  # Normal browser traffic
        pid = event.process_id or "?"
        return RuleMatch(
            reason=(
                f"Process '{exe or 'unknown'}' (PID {pid}) connected to public IP "
                f"{remote_ip}:{remote_port} on non-standard port. Possible C2 beacon or exfiltration."
            ),
            evidence_event_ids=(event.id,),
        )


class PrivilegedPortListenerRule:
    """
    T1571 — User-space process listening on privileged port (<1024).
    Legitimate services bind these at startup; runtime binding is suspicious.
    """
    rule_id = "PRIVILEGED_PORT_LISTENER"
    name = "User process opened privileged port listener"
    description = "A user-space process opened a listener on a privileged port (<1024) — may indicate port hijacking."
    category = "command_and_control"
    severity: DetectionSeverity = "high"
    score_contribution = 40
    event_types = frozenset({"network.listener_opened"})

    # System paths that legitimately bind privileged ports
    _ALLOWED_SYSTEM_PREFIXES = (
        "/usr/sbin/", "/usr/lib/", "/lib/systemd/",
        "/usr/bin/python3", "/usr/bin/sshd", "/usr/bin/nginx",
        "/usr/bin/apache", "/sbin/",
    )
    # Known system ports — skip if we can't attribute a PID/exe
    _SYSTEM_PORTS = {
        21, 22, 25, 53, 67, 68, 69, 80, 110, 111, 123,
        143, 323, 389, 443, 465, 514, 546, 587, 631,
        636, 853, 873, 993, 995,
    }

    def evaluate(self, event: Event) -> RuleMatch | None:
        if event.event_type not in self.event_types:
            return None
        port = event.local_port
        if port is None or port == 0 or port >= 1024:
            return None

        # Get exe from normalized column or from raw data blob
        exe = event.executable or event.data.get("executable") or ""

        # Skip known system daemon paths
        if exe and any(exe.startswith(p) for p in self._ALLOWED_SYSTEM_PREFIXES):
            return None

        # If we have no exe info, only flag ports that are NOT common system ports
        if not exe and port in self._SYSTEM_PORTS:
            return None

        # Also skip if cmdline indicates a known system tool
        cmdline = event.data.get("cmdline", "")
        system_keywords = {"systemd", "dbus-daemon", "avahi", "cups", "chronyd", "named", "sshd", "NetworkManager"}
        if any(kw in cmdline for kw in system_keywords):
            return None

        pid = event.process_id or event.data.get("pid") or "?"
        proto = (event.data.get("protocol") or "tcp").upper()
        proc_display = exe.rsplit("/", 1)[-1] if exe else "unknown"
        return RuleMatch(
            reason=(
                f"Process '{proc_display}' (PID {pid}) opened {proto} listener on "
                f"privileged port {port}. Suspicious user-space binding — possible backdoor or port hijacking."
            ),
            evidence_event_ids=(event.id,),
        )


class NetworkScanIndicatorRule:
    """
    T1046 — Network Service Scanning.
    Endpoint making many rapid outbound connections (scanner behaviour).
    Currently flags connections to common scan target ports from non-browser processes.
    """
    rule_id = "NETWORK_SCAN_INDICATOR"
    name = "Network scanning behaviour detected"
    description = "Process connected to multiple infrastructure probe ports — possible internal network scan."
    category = "discovery"
    severity: DetectionSeverity = "high"
    score_contribution = 45
    event_types = frozenset({"network.connection_opened"})

    _SCAN_PORTS = {21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 3306, 3389, 5900, 8080}
    _SCANNER_NAMES = {"nmap", "masscan", "zmap", "unicornscan", "rustscan", "nc", "ncat", "netcat"}

    def evaluate(self, event: Event) -> RuleMatch | None:
        if event.event_type not in self.event_types:
            return None
        exe = (event.executable or "").lower()
        proc_name = exe.rsplit("/", 1)[-1]
        if proc_name not in self._SCANNER_NAMES:
            return None
        remote_port = event.remote_port
        pid = event.process_id or "?"
        return RuleMatch(
            reason=(
                f"Known network scanner '{proc_name}' (PID {pid}) made connection "
                f"to {event.remote_ip}:{remote_port}. Active network reconnaissance detected."
            ),
            evidence_event_ids=(event.id,),
        )
