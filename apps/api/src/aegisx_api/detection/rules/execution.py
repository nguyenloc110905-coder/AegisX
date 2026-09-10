"""
Execution rules — T1059 (Command & Scripting Interpreter)
Covers: interpreter-based attacks, suspicious execution patterns.
"""
from __future__ import annotations

from aegisx_api.detection.types import DetectionSeverity, RuleMatch
from aegisx_api.models.event import Event

# Interpreters commonly abused for living-off-the-land
_INTERPRETER_NAMES = {
    "python", "python3", "python2",
    "perl", "ruby", "lua",
    "bash", "sh", "zsh", "dash", "ksh", "tcsh", "fish",
    "node", "nodejs", "php",
    "powershell", "pwsh",
}

# Paths that should never spawn persistent processes
_SUSPICIOUS_EXEC_PATHS = (
    "/tmp/", "/dev/shm/", "/var/tmp/", "/run/shm/",
    "/proc/", "/.cache/", "/var/cache/",
)

# Classic reverse-shell / C2 backdoor ports
_KNOWN_BACKDOOR_PORTS = {
    4444, 4445, 5555, 6666, 7777, 8888, 9001, 9002,
    1337, 31337, 13337, 65535, 65534,
    2222, 3333, 4242, 6969, 7474,
}

# Obfuscation indicators in command lines
_OBFUSCATION_MARKERS = (
    "base64", "base32", "eval(", "exec(",
    "fromCharCode", "chr(", "\\x", "\\u00",
    "/dev/tcp/", "/dev/udp/",
    "IEX ", "Invoke-Expression",
)


class InterpreterListenerRule:
    """
    T1059 + T1571 — Interpreter (python/bash/perl/...) opened a network listener.
    This is a classic reverse-shell / bind-shell pattern.
    """
    rule_id = "INTERPRETER_OPENS_LISTENER"
    name = "Interpreter opened network listener"
    description = "An interpreter (python, bash, perl, etc.) opened a TCP/UDP listener — classic reverse-shell indicator."
    category = "execution"
    severity: DetectionSeverity = "high"
    score_contribution = 55
    event_types = frozenset({"network.listener_opened"})

    def evaluate(self, event: Event) -> RuleMatch | None:
        if event.event_type not in self.event_types:
            return None
        exe = (event.executable or "").lower()
        proc_name = exe.rsplit("/", 1)[-1].split(".")[0]
        if proc_name not in _INTERPRETER_NAMES:
            return None
        port = event.local_port
        proto = (event.data.get("protocol") or "tcp").upper()
        return RuleMatch(
            reason=(
                f"Interpreter '{proc_name}' (PID {event.process_id}) opened "
                f"{proto} listener on port {port}. Highly suspicious — possible bind/reverse shell."
            ),
            evidence_event_ids=(event.id,),
        )


class ExecutionFromTmpRule:
    """
    T1059 + T1036.005 — Process launched from world-writable temp directory.
    Malware/droppers commonly write to /tmp, /dev/shm before executing.
    """
    rule_id = "EXECUTION_FROM_TMP"
    name = "Process executed from suspicious path"
    description = "Process started from /tmp, /dev/shm or similar writable path — common malware dropper pattern."
    category = "execution"
    severity: DetectionSeverity = "high"
    score_contribution = 50
    event_types = frozenset({"process.started"})

    def evaluate(self, event: Event) -> RuleMatch | None:
        if event.event_type not in self.event_types:
            return None
        exe = event.data.get("executable") or event.executable or ""
        if not exe:
            return None
        for path in _SUSPICIOUS_EXEC_PATHS:
            if exe.startswith(path):
                pid = event.data.get("pid", "?")
                name = event.data.get("name", "unknown")
                return RuleMatch(
                    reason=(
                        f"Process '{name}' (PID {pid}) executed from suspicious path: {exe}. "
                        f"Malware commonly drops payloads to world-writable directories."
                    ),
                    evidence_event_ids=(event.id,),
                )
        return None


class ObfuscatedCommandLineRule:
    """
    T1027 — Obfuscated command-line arguments (base64, eval, /dev/tcp, etc.).
    """
    rule_id = "OBFUSCATED_CMDLINE"
    name = "Obfuscated command line detected"
    description = "Process command line contains obfuscation indicators (base64, eval, /dev/tcp, etc.)."
    category = "defense_evasion"
    severity: DetectionSeverity = "high"
    score_contribution = 45
    event_types = frozenset({"process.started"})

    def evaluate(self, event: Event) -> RuleMatch | None:
        if event.event_type not in self.event_types:
            return None
        cmdline = event.data.get("command_line")
        if not cmdline or not isinstance(cmdline, list):
            return None
        cmdline_str = " ".join(str(a) for a in cmdline).lower()
        for marker in _OBFUSCATION_MARKERS:
            if marker.lower() in cmdline_str:
                pid = event.data.get("pid", "?")
                name = event.data.get("name", "unknown")
                return RuleMatch(
                    reason=(
                        f"Process '{name}' (PID {pid}) has obfuscated command line "
                        f"containing '{marker}': {cmdline_str[:120]}"
                    ),
                    evidence_event_ids=(event.id,),
                )
        return None


class BackdoorPortListenerRule:
    """
    T1571 — Non-Standard Port. Process listening on classic backdoor port.
    """
    rule_id = "BACKDOOR_PORT_LISTENER"
    name = "Listener on known backdoor port"
    description = "A process opened a listener on a port historically associated with backdoors and C2 frameworks."
    category = "command_and_control"
    severity: DetectionSeverity = "critical"
    score_contribution = 70
    event_types = frozenset({"network.listener_opened"})

    def evaluate(self, event: Event) -> RuleMatch | None:
        if event.event_type not in self.event_types:
            return None
        port = event.local_port
        if port is None or port not in _KNOWN_BACKDOOR_PORTS:
            return None
        proto = (event.data.get("protocol") or "tcp").upper()
        pid = event.process_id or event.data.get("pid", "?")
        exe = (event.executable or event.data.get("executable") or "unknown")
        return RuleMatch(
            reason=(
                f"Process '{exe}' (PID {pid}) is listening on {proto}:{port} — "
                f"a known backdoor/C2 port (e.g. Metasploit, netcat, meterpreter)."
            ),
            evidence_event_ids=(event.id,),
        )
