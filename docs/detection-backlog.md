# Detection Backlog

Status: family inventory; later packs require trustworthy collectors and their own
design/verification. This is not a list of implemented detections.

Current bounded delivery: listener transitions and the first
[Execution Behavior Pack](execution-behavior.md) are implemented. Temporary/UID-0/FD
exec-path context is not full script analysis or any of the later families below.

2026-10-09 research priority: finish the approved systemd/cron Persistence slice
end-to-end before adding more packs. Scanner/transport primitives on the feature
branch do not yet provide deployed coverage. See the evidence/telemetry gaps and
safe-demo criteria in [detection coverage research](detection-coverage-research.md).

## Design rules

- Detect reusable behavior, not malware families or guessed tools.
- Correlate weak signals before escalating severity.
- Preserve evidence IDs, facts, hypotheses, uncertainty, and conclusions separately.
- Keep rules modular by category with centralized registry and scoring.
- Add one malicious-like safe scenario and at least one benign comparison per high-value family.
- Use ATT&CK mappings only when technically justified.

## Family inventory and dependencies (not current execution order)

| Order | Family | Required telemetry | Example hypothesis | Benign comparison |
|---:|---|---|---|---|
| 1 | Resource abuse | process lifecycle/resource, executable baseline, later network/persistence | Possible resource abuse or miner-like activity | compilation or video encoding |
| 2 | Listener/network | sockets, process association, destinations, inbound activity | New listening service or unusual connection | local development server/browser |
| 3 | Persistence | systemd, user services, autostart, cron, shell startup files | New or modified persistence mechanism | labeled reversible lab unit |
| 4 | File activity | create/modify/rename/delete rates and responsible process | Possible mass file modification | generated temporary-file workload |
| 5 | Authentication | failed/success events, source, user, service, time window | Possible brute-force attempt | synthetic normal login failures |
| 6 | Reconnaissance | source/destination ports and short-lived attempts | Possible port scanning or service discovery | normal client connection pattern |
| 7 | Script execution | process tree, script file, path, network and privilege context | Suspicious script/interpreter execution | ordinary Python/Bash development |
| 8 | DNS | query rate, domains, failures and process association when available | Suspicious DNS activity | browser-driven DNS burst |
| 9 | Wi-Fi | SSID/BSSID/security/channel/signal history | Possible rogue or Evil Twin AP | legitimate mesh/multi-AP network |
| 10 | Local LAN | observed MAC/IP history, inbound activity, services | New LAN device observed | ordinary newly joined owned device |

## Current correlation versus future hypotheses

The only implemented strategy is `PROCESS_LISTENER_ACTIVITY`: one listener-open
Detection plus an eligible process-start Event, same device/PID, inclusive window
and exactly one process identity. Polling uses `(device_id, pid, started_at)`;
realtime uses `(device_id, boot_id, pid, process_start_time_ns)`. It produces a
low-confidence Candidate, not an automatic Incident. See [correlation-engine.md](correlation-engine.md).

Future, unimplemented hypotheses may use executable/file paths, username,
destinations and process-tree relationships: sustained CPU + outbound + persistence,
or script + interpreter + credential transition. Those are not existing keys,
strategies, Incident policies or proof that the proposed telemetry is available.

## MVP target

Aim for 8-10 demonstrable scenarios only when their telemetry is reliable. Depth wins: five evidence-rich detections with correlation, safe validation, and false-positive resistance are better than fifty shallow rules.
