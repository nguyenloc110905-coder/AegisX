"""
Persistence & defense evasion rules — T1053, T1543, T1070, T1562, T1036.
Covers: cron/systemd abuse, security tool killing, masquerading, log clearing.
"""
from __future__ import annotations

from aegisx_api.detection.types import DetectionSeverity, RuleMatch
from aegisx_api.models.event import Event

# Security tools that attackers commonly try to disable
_SECURITY_TOOL_NAMES = {
    # AV / EDR
    "clamd", "clamav", "clamscan", "freshclam",
    "ossec", "wazuh", "falco", "sysdig",
    "auditd", "aide",
    # Firewalls
    "iptables", "ip6tables", "nftables", "ufw", "firewalld",
    # Logging
    "rsyslog", "syslog", "journald", "systemd-journald",
    "logrotate",
}

# Miners / known malware process names
_KNOWN_MALWARE_NAMES = {
    # Crypto miners
    "xmrig", "xmr-stak", "cpuminer", "minerd", "cgminer", "bfgminer",
    "ethminer", "t-rex", "nbminer", "phoenixminer",
    # Common RAT/botnet names
    "kinsing", "kworkerds", "sysupdate", "networkservice",
    "pastebin", "crond64", "ld-linux86",
    # Rootkit installers
    "hideproc", "diamorphine",
}

# Log/evidence clearing commands
_LOG_CLEARING_TARGETS = {
    "/var/log", "/var/log/auth.log", "/var/log/syslog",
    "/var/log/messages", "/var/log/secure",
    ".bash_history", ".zsh_history", ".sh_history",
    "wtmp", "btmp", "lastlog", "utmp",
}


class KnownMalwareNameRule:
    """
    T1036 — Masquerading / known malware process name.
    Flags processes with names matching known miners and RATs.
    """
    rule_id = "KNOWN_MALWARE_PROCESS"
    name = "Known malware or miner process name detected"
    description = "A process name matched a known malicious tool (miner, RAT, rootkit installer)."
    category = "impact"
    severity: DetectionSeverity = "critical"
    score_contribution = 90
    event_types = frozenset({"process.started"})

    def evaluate(self, event: Event) -> RuleMatch | None:
        if event.event_type not in self.event_types:
            return None
        name = (event.data.get("name") or "").lower()
        exe = (event.data.get("executable") or "").lower()
        binary = exe.rsplit("/", 1)[-1] if exe else name
        if binary not in _KNOWN_MALWARE_NAMES and name not in _KNOWN_MALWARE_NAMES:
            return None
        pid = event.data.get("pid", "?")
        matched = binary if binary in _KNOWN_MALWARE_NAMES else name
        return RuleMatch(
            reason=(
                f"Process '{matched}' (PID {pid}) matches known malware/miner signature. "
                f"Immediate investigation required."
            ),
            evidence_event_ids=(event.id,),
        )


class SecurityToolKilledRule:
    """
    T1562.001 — Impair Defenses: Disable or Modify Tools.
    Flags when an attacker kills or stops security software.
    """
    rule_id = "SECURITY_TOOL_STOPPED"
    name = "Security tool process stopped"
    description = "A security tool (AV, EDR, firewall, audit daemon) process was terminated."
    category = "defense_evasion"
    severity: DetectionSeverity = "critical"
    score_contribution = 85
    event_types = frozenset({"process.exited"})

    def evaluate(self, event: Event) -> RuleMatch | None:
        if event.event_type not in self.event_types:
            return None
        # process.exited only has pid + started_at from our agent
        # We use event metadata to check if the exited process name is available
        pid = event.data.get("pid", "?")
        name = (event.data.get("name") or "").lower()
        if name not in _SECURITY_TOOL_NAMES:
            return None
        return RuleMatch(
            reason=(
                f"Security tool '{name}' (PID {pid}) was terminated. "
                f"Possible defense evasion — attacker may be disabling security monitoring."
            ),
            evidence_event_ids=(event.id,),
        )


class LogClearingRule:
    """
    T1070.002 — Indicator Removal: Clear Linux or Mac System Logs.
    """
    rule_id = "LOG_CLEARING_ATTEMPT"
    name = "Log clearing or history deletion detected"
    description = "Process command line targets system logs or shell history files — possible evidence destruction."
    category = "defense_evasion"
    severity: DetectionSeverity = "high"
    score_contribution = 60
    event_types = frozenset({"process.started"})

    _CLEARING_CMDS = {"rm", "shred", "truncate", "dd", "echo"}

    def evaluate(self, event: Event) -> RuleMatch | None:
        if event.event_type not in self.event_types:
            return None
        name = (event.data.get("name") or "").lower()
        if name not in self._CLEARING_CMDS:
            return None
        cmdline = event.data.get("command_line") or []
        cmdline_str = " ".join(str(a) for a in cmdline).lower()
        for target in _LOG_CLEARING_TARGETS:
            if target.lower() in cmdline_str:
                pid = event.data.get("pid", "?")
                return RuleMatch(
                    reason=(
                        f"Command '{name}' (PID {pid}) targets log/history file '{target}'. "
                        f"Possible evidence destruction. Cmdline: {cmdline_str[:120]}"
                    ),
                    evidence_event_ids=(event.id,),
                )
        return None


class CronPersistenceRule:
    """
    T1053.003 — Scheduled Task/Job: Cron.
    Flags cron/at/systemd-timer modifications outside normal admin context.
    """
    rule_id = "CRON_PERSISTENCE"
    name = "Cron/scheduled task modification"
    description = "Process modified cron jobs or systemd timers — common persistence mechanism."
    category = "persistence"
    severity: DetectionSeverity = "medium"
    score_contribution = 35
    event_types = frozenset({"process.started"})

    _CRON_TOOLS = {"crontab", "at", "batch", "systemctl"}
    _CRON_INSTALL_FLAGS = {"install", "enable", "start", "add", "create", "-e"}

    def evaluate(self, event: Event) -> RuleMatch | None:
        if event.event_type not in self.event_types:
            return None
        name = (event.data.get("name") or "").lower()
        if name not in self._CRON_TOOLS:
            return None
        cmdline = event.data.get("command_line") or []
        cmdline_str = " ".join(str(a) for a in cmdline).lower()
        if name == "crontab" and ("-e" in cmdline_str or "-l" in cmdline_str or "-r" in cmdline_str):
            pid = event.data.get("pid", "?")
            user = event.data.get("user", "unknown")
            return RuleMatch(
                reason=(
                    f"User '{user}' executed 'crontab' (PID {pid}) to modify scheduled tasks. "
                    f"Monitor for unauthorized persistence. Cmdline: {cmdline_str[:100]}"
                ),
                evidence_event_ids=(event.id,),
            )
        if name == "systemctl":
            for flag in self._CRON_INSTALL_FLAGS:
                if flag in cmdline_str:
                    pid = event.data.get("pid", "?")
                    return RuleMatch(
                        reason=(
                            f"'systemctl' (PID {pid}) used to modify service/timer: {cmdline_str[:100]}. "
                            f"Possible persistence installation."
                        ),
                        evidence_event_ids=(event.id,),
                    )
        return None


class SuspiciousMasqueradingRule:
    """
    T1036.005 — Masquerading: Match Legitimate Name or Location.
    Process name looks like a system process but runs from non-system path.
    """
    rule_id = "PROCESS_MASQUERADING"
    name = "Process masquerading as system binary"
    description = "A process has a system-sounding name but runs from an unexpected location."
    category = "defense_evasion"
    severity: DetectionSeverity = "high"
    score_contribution = 55
    event_types = frozenset({"process.started"})

    # Legitimate names → expected path prefixes
    _LEGIT_PATHS: dict[str, tuple[str, ...]] = {
        "sshd":       ("/usr/sbin/", "/usr/lib/"),
        "apache2":    ("/usr/sbin/", "/usr/lib/"),
        "nginx":      ("/usr/sbin/", "/usr/lib/"),
        "mysqld":     ("/usr/sbin/", "/usr/lib/", "/usr/bin/"),
        "postgres":   ("/usr/lib/", "/usr/bin/"),
        "systemd":    ("/usr/lib/systemd/", "/lib/systemd/"),
        "cron":       ("/usr/sbin/", "/usr/lib/"),
        "init":       ("/sbin/", "/usr/sbin/"),
        "journald":   ("/usr/lib/systemd/"),
        "auditd":     ("/usr/sbin/",),
        "syslogd":    ("/usr/sbin/",),
        "kworker":    ("/",),   # kworker must come from kernel (no exe)
        "kthreadd":   ("/",),
    }

    def evaluate(self, event: Event) -> RuleMatch | None:
        if event.event_type not in self.event_types:
            return None
        name = (event.data.get("name") or "").lower()
        exe = (event.data.get("executable") or "").lower()
        if not exe or name not in self._LEGIT_PATHS:
            return None
        expected = self._LEGIT_PATHS[name]
        if not any(exe.startswith(p) for p in expected):
            pid = event.data.get("pid", "?")
            return RuleMatch(
                reason=(
                    f"Process '{name}' (PID {pid}) runs from unexpected path '{exe}'. "
                    f"Expected path prefix(es): {expected}. Possible masquerading attack."
                ),
                evidence_event_ids=(event.id,),
            )
        return None
