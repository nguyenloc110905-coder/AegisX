#!/usr/bin/env python3
"""Watch local exec and network Events through a read-only journal connection."""

import argparse
import json
import os
import sqlite3
import sys
import time
import unicodedata
from datetime import datetime, timezone
from pathlib import Path

NETWORK_TYPES = {
    "network.listener_opened": "LISTEN OPEN",
    "network.listener_closed": "LISTEN CLOSE",
    "network.connection_opened": "CONNECT OPEN",
    "network.connection_closed": "CONNECT CLOSE",
}
WIDTHS = (12, 7, 7, 13, 7, 10, 20, 24, 34)
HEADERS = ("TIME (LOCAL)", "PID", "PPID", "EVENT", "SOURCE", "VIEW ms",
           "EXECUTABLE", "IP", "DESCRIPTION")


def safe(value):
    return "".join(c if not unicodedata.category(c).startswith("C") else repr(c)[1:-1]
                   for c in str(value))


def cell(value, width, right=False):
    value = safe(value)
    size_of = lambda c: 0 if unicodedata.combining(c) else 2 if unicodedata.east_asian_width(c) in "WF" else 1
    truncated = sum(size_of(c) for c in value) > width
    budget = width - 1 if truncated else width
    result, used = "", 0
    for char in value:
        size = size_of(char)
        if used + size > budget:
            break
        result += char
        used += size
    if truncated:
        result += "…"
        used += 1
    padding = " " * (width - used)
    return padding + result if right else result + padding


def table_row(values):
    return " | ".join(cell(v, w, i in (1, 2, 5))
                      for i, (v, w) in enumerate(zip(values, WIDTHS)))


def render_event(event, history=False):
    data = event["data"]
    timestamp = datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
    clock = timestamp.astimezone().strftime("%H:%M:%S.%f")[:-3]
    delay = "history" if history else f"{(datetime.now(timezone.utc) - timestamp).total_seconds() * 1000:.1f}"
    kind = event["event_type"]
    if kind == "process.exec_observed":
        return table_row((clock, data.get("pid", "?"), data.get("ppid", "-"),
                          "EXEC", "eBPF", delay, data.get("executable") or "?", "-",
                          "Successful exec observed"))
    ip = str(data.get("local_ip") or "?")
    if data.get("remote_ip"):
        ip += " → " + str(data["remote_ip"])
    protocol = str(data.get("protocol", "?")).upper()
    port = data.get("local_port", "?")
    if kind.startswith("network.listener"):
        state = "seen" if kind.endswith("opened") else "gone"
        description = f"{protocol} listener {state}: {port}"
    else:
        state = "seen" if kind.endswith("opened") else "gone"
        description = f"{protocol} socket {state}: {port} → {data.get('remote_port', '?')}"
    return table_row((clock, data.get("pid") or "?", "-", NETWORK_TYPES[kind],
                      "polling", delay, "-", ip, description))


def matches(event, args):
    kind, data = event.get("event_type"), event.get("data", {})
    if kind == "process.exec_observed" and event.get("source") == "process_ebpf":
        executable = data.get("executable") or "?"
        return not args.network and (not args.exe or args.exe in (executable, Path(executable).name))
    if kind in NETWORK_TYPES and event.get("source") == "network_collector":
        return not args.process_only and (args.port is None or args.port in (data.get("local_port"), data.get("remote_port")))
    return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    state = Path(os.environ.get("AEGISX_AGENT_STATE_DIR", Path.home() / ".local/state/aegisx"))
    parser.add_argument("--database", type=Path, default=state / "outbox.sqlite3")
    parser.add_argument("--exe", help="Filter exec rows only; network rows stay independent")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--network", action="store_true", help="Only network Events")
    mode.add_argument("--process-only", action="store_true", help="Only exec Events")
    parser.add_argument("--port", type=int, help="Filter network rows by local/remote port")
    parser.add_argument("--recent", type=int, default=0, help="Show N stored Events first (0..100)")
    parser.add_argument("--duration", type=float)
    args = parser.parse_args()
    if args.duration is not None and args.duration <= 0:
        parser.error("--duration must be positive")
    if not 0 <= args.recent <= 100:
        parser.error("--recent must be 0..100")
    if args.network and args.exe:
        parser.error("Network Events have no executable identity; omit --exe")
    if args.port is not None and (args.process_only or not 1 <= args.port <= 65535):
        parser.error("--port requires network rows and a port in 1..65535")
    connection = None
    try:
        connection = sqlite3.connect(args.database.resolve().as_uri() + "?mode=ro", uri=True, timeout=0.5)
        connection.execute("PRAGMA query_only = ON")
        cursor = connection.execute("SELECT COALESCE(MAX(sequence), 0) FROM local_events").fetchone()[0]
        print("AegisX | LOCAL CAPTURE | eBPF exec + network polling | read-only", flush=True)
        print("Observed Events, not malware verdicts. Network uses periodic snapshots (~30s).", flush=True)
        print(f"Filter exec={safe(args.exe or 'all')} | port={args.port or 'all'} | Ctrl+C to stop", flush=True)
        print("READY | '-' = unavailable in this Event. VIEW ms = Event timestamp to reader.", flush=True)
        print(table_row(HEADERS), flush=True)
        print("-+-".join("-" * w for w in WIDTHS), flush=True)
        if args.recent:
            types = tuple(NETWORK_TYPES) if args.network else ("process.exec_observed",) if args.process_only else ("process.exec_observed", *NETWORK_TYPES)
            placeholders = ",".join("?" for _ in types)
            clauses, params = "", [cursor, *types]
            if args.port is not None:
                clauses += " AND (event_type = 'process.exec_observed' OR json_extract(payload, '$.data.local_port') = ? OR json_extract(payload, '$.data.remote_port') = ?)"
                params.extend((args.port, args.port))
            if args.exe:
                clauses += " AND (event_type != 'process.exec_observed' OR json_extract(payload, '$.data.executable') = ? OR json_extract(payload, '$.data.executable') LIKE ? ESCAPE '!')"
                escaped = args.exe.replace("!", "!!").replace("%", "!%").replace("_", "!_")
                params.extend((args.exe, "%/" + escaped))
            history = connection.execute(
                f"SELECT payload FROM local_events NOT INDEXED WHERE sequence <= ? AND event_type IN ({placeholders}){clauses} ORDER BY sequence DESC LIMIT ?",
                (*params, args.recent),
            ).fetchall()
            print("HISTORY — stored Events, not current socket state:", flush=True)
            for (payload,) in reversed(history):
                event = json.loads(payload)
                if matches(event, args):
                    print(render_event(event, history=True), flush=True)
        print("LIVE — waiting for new Events...", flush=True)
        deadline = time.monotonic() + args.duration if args.duration else None
        while deadline is None or time.monotonic() < deadline:
            rows = connection.execute(
                "SELECT sequence, payload FROM local_events WHERE sequence > ? ORDER BY sequence LIMIT 500", (cursor,),
            ).fetchall()
            for sequence, payload in rows:
                cursor = sequence
                event = json.loads(payload)
                if matches(event, args):
                    print(render_event(event), flush=True)
            if len(rows) < 500:
                time.sleep(0.1)
        return 0
    except KeyboardInterrupt:
        print("\nMonitor stopped.")
        return 0
    except (sqlite3.Error, OSError, ValueError, KeyError, TypeError) as error:
        print(f"Cannot read journal: {safe(error)}", file=sys.stderr)
        return 1
    finally:
        if connection is not None:
            connection.close()


if __name__ == "__main__":
    sys.exit(main())
