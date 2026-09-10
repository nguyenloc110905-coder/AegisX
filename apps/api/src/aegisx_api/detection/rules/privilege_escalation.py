"""
Privilege escalation rules — T1548, T1055, T1078, T1134.
Covers: sudo abuse, SUID exploitation, setuid programs, UID=0 processes.
"""
from __future__ import annotations

from aegisx_api.detection.types import DetectionSeverity, RuleMatch
from aegisx_api.models.event import Event

_PRIV_ESC_BINARIES = {
    "sudo", "su", "pkexec", "doas",
    "newgrp", "sg", "gpasswd",
    "chsh", "chfn",
}

# SUID binaries commonly abused for privesc (GTFOBins)
_GTFO_BINARIES = {
    "find", "vim", "vi", "nano", "less", "more", "man",
    "awk", "nmap", "perl", "python", "python3", "ruby",
    "lua", "tee", "cp", "mv", "cat", "dd", "tar",
    "zip", "unzip", "curl", "wget", "nc", "ncat", "netcat",
    "socat", "openssl", "rsync", "scp", "ssh", "bash", "sh",
    "env", "strace", "ltrace", "gdb",
}

# Known process injection tools
_INJECTION_TOOLS = {
    "ptrace", "gdb", "strace", "ltrace", "inject",
    "hollowing", "reflective",
}


class PrivilegeEscalationBinaryRule:
    """
    T1548.003 — Sudo and Su abuse for privilege escalation.
    Flags when privilege escalation tools spawn with interpreter or unusual arguments.
    """
    rule_id = "PRIVILEGE_ESCALATION_BINARY"
    name = "Privilege escalation binary executed"
    description = "sudo/su/pkexec executed — monitored for abuse of privilege escalation."
    category = "privilege_escalation"
    severity: DetectionSeverity = "medium"
    score_contribution = 25
    event_types = frozenset({"process.started"})

    def evaluate(self, event: Event) -> RuleMatch | None:
        if event.event_type not in self.event_types:
            return None
        name = (event.data.get("name") or "").lower()
        exe = (event.data.get("executable") or "").lower()
        binary = name or exe.rsplit("/", 1)[-1]
        if binary not in _PRIV_ESC_BINARIES:
            return None
        pid = event.data.get("pid", "?")
        cmdline = event.data.get("command_line") or []
        cmdline_str = " ".join(str(a) for a in cmdline)[:120]
        return RuleMatch(
            reason=f"Privilege escalation binary '{binary}' (PID {pid}) executed: {cmdline_str}",
            evidence_event_ids=(event.id,),
        )


class GTFOBinSUIDRule:
    """
    T1548.001 — GTFOBins: common binaries abused for SUID/privilege escalation.
    When these run under a privileged parent, it's suspicious.
    """
    rule_id = "GTFOBINS_EXECUTION"
    name = "GTFOBins binary execution"
    description = "A binary known for SUID/sudo privilege escalation (GTFOBins) was executed."
    category = "privilege_escalation"
    severity: DetectionSeverity = "medium"
    score_contribution = 20
    event_types = frozenset({"process.started"})

    def evaluate(self, event: Event) -> RuleMatch | None:
        if event.event_type not in self.event_types:
            return None
        name = (event.data.get("name") or "").lower()
        exe = (event.data.get("executable") or "").lower()
        binary = exe.rsplit("/", 1)[-1] if exe else name
        if binary not in _GTFO_BINARIES:
            return None
        cmdline = event.data.get("command_line") or []
        # Heuristic: flag if spawned with -e, --exec, exec flags (shell escape)
        cmdline_str = " ".join(str(a) for a in cmdline).lower()
        shell_escape_flags = {"-e", "--exec", "exec", "!/bin/sh", "!/bin/bash", "-exec"}
        if not any(flag in cmdline_str for flag in shell_escape_flags):
            return None
        pid = event.data.get("pid", "?")
        return RuleMatch(
            reason=(
                f"GTFOBins binary '{binary}' (PID {pid}) executed with shell-escape flags. "
                f"Possible SUID/sudo privilege escalation. Cmdline: {cmdline_str[:100]}"
            ),
            evidence_event_ids=(event.id,),
        )


class SuspiciousParentChildRule:
    """
    T1059 + T1134 — Web server or service spawning interactive shell.
    (apache/nginx/www-data spawning bash is a classic webshell indicator.)
    """
    rule_id = "WEBSHELL_SPAWN"
    name = "Service process spawned shell"
    description = "A web server or service process spawned an interactive shell — classic webshell indicator."
    category = "privilege_escalation"
    severity: DetectionSeverity = "critical"
    score_contribution = 80
    event_types = frozenset({"process.started"})

    _SERVICE_USERS = {"www-data", "apache", "nginx", "httpd", "tomcat", "node", "nobody"}
    _SHELL_NAMES = {"bash", "sh", "zsh", "dash", "ksh", "fish", "csh", "tcsh"}

    def evaluate(self, event: Event) -> RuleMatch | None:
        if event.event_type not in self.event_types:
            return None
        name = (event.data.get("name") or "").lower()
        user = (event.data.get("user") or "").lower()
        pid = event.data.get("pid", "?")
        if name not in self._SHELL_NAMES:
            return None
        if user not in self._SERVICE_USERS:
            return None
        return RuleMatch(
            reason=(
                f"Shell '{name}' (PID {pid}) spawned as service user '{user}'. "
                f"This is a strong webshell/code execution indicator."
            ),
            evidence_event_ids=(event.id,),
        )
