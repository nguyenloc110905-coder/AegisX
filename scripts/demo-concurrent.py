#!/usr/bin/env python3
"""Run harmless concurrent fixtures and compare their PIDs with the real journal."""

import json
import os
import sqlite3
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    state = Path(os.environ.get("AEGISX_AGENT_STATE_DIR", Path.home() / ".local/state/aegisx"))
    connection = sqlite3.connect((state / "outbox.sqlite3").resolve().as_uri() + "?mode=ro", uri=True)
    children, targets, observed = [], {}, {}
    cursor = connection.execute("SELECT COALESCE(MAX(sequence), 0) FROM local_events").fetchone()[0]
    started = datetime.now(timezone.utc)
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    print(f"DEMO START UTC: {started.isoformat()} | boot={boot}", flush=True)
    print("7 processes; 2 loopback TCP listeners; harmless /usr/bin/true for temp/FD exec.", flush=True)
    try:
        for label, argv in (
            ("sleep", ["/usr/bin/sleep", "20"]),
            ("python timer", [sys.executable, "-I", "-c", "import time; time.sleep(20)"]),
        ):
            process = subprocess.Popen(argv)
            children.append(process)
            targets[process.pid] = {"label": label, "kind": label}
        fixtures = []
        for label, case in (("normal true", "normal"), ("temp true", "temp"),
                            ("FD true", "fd-linked"), ("listener A", "listener"),
                            ("listener B", "listener")):
            process = subprocess.Popen(
                [sys.executable, str(ROOT / "labs/safe-behaviors/run.py"), case, "--seconds", "70"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            children.append(process)
            fixtures.append((label, case, process))
        for label, case, process in fixtures:
            first = json.loads(process.stdout.readline())
            target = {"label": label, "kind": case}
            if case == "listener":
                listening = json.loads(process.stdout.readline())
                target["port"] = listening["port"]
            targets[first["target_pid"]] = target
        for pid, target in targets.items():
            print(f"LAUNCH | PID={pid} | {target['label']}"
                  + (f" | 127.0.0.1:{target['port']}" if "port" in target else ""), flush=True)
        print("Matching real journal Events; network waits for polling; timeout 80s.", flush=True)
        deadline = time.monotonic() + 80
        while time.monotonic() < deadline and len(observed) < len(targets) + 2:
            rows = connection.execute(
                "SELECT sequence, payload, recorded_at FROM local_events "
                "WHERE sequence > ? ORDER BY sequence LIMIT 1000", (cursor,),
            ).fetchall()
            for sequence, payload, recorded_at in rows:
                cursor = sequence
                event = json.loads(payload)
                data = event.get("data", {})
                pid = data.get("pid")
                if pid not in targets:
                    continue
                target, kind = targets[pid], event["event_type"]
                if kind == "process.exec_observed" and event.get("source") == "process_ebpf":
                    if data.get("boot_id") != boot:
                        continue
                    executable = data.get("executable") or ""
                    if target["kind"] == "normal" and executable != "/usr/bin/true":
                        continue
                    if target["kind"] == "temp" and not executable.endswith("/harmless-true"):
                        continue
                    if target["kind"] == "fd-linked" and not executable.startswith(("/proc/", "/dev/fd/")):
                        continue
                    detail = executable
                elif (kind == "network.listener_opened" and event.get("source") == "network_collector"
                      and data.get("local_port") == target.get("port") and data.get("local_ip") == "127.0.0.1"):
                    detail = f"127.0.0.1:{data['local_port']}"
                else:
                    continue
                key = (pid, kind)
                if key in observed:
                    continue
                event_time = datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
                recorded = datetime.fromisoformat(recorded_at)
                seen = datetime.now(timezone.utc)
                journal_ms = (recorded - event_time).total_seconds() * 1000
                display_ms = (seen - event_time).total_seconds() * 1000
                elapsed = (seen - started).total_seconds()
                observed[key] = {"event_id": event["id"], "journal_ms": journal_ms,
                                 "display_ms": display_ms, "label": target["label"]}
                print(f"MATCH | PID={pid} | {target['label']:<12} | {kind:<25} | {detail}"
                      f" | Event→journal={journal_ms:.1f}ms | Event→reader={display_ms:.1f}ms"
                      f" | since launch={elapsed:.2f}s | Event={event['id']}", flush=True)
            if len(rows) < 1000:
                time.sleep(0.05)
        execs = [v for (_, kind), v in observed.items() if kind == "process.exec_observed"]
        networks = [v for (_, kind), v in observed.items() if kind == "network.listener_opened"]
        print(f"RESULT: exec={len(execs)}/{len(targets)}; listener={len(networks)}/2", flush=True)
        if execs:
            print(f"Exec Event→journal: {min(v['journal_ms'] for v in execs):.1f}–"
                  f"{max(v['journal_ms'] for v in execs):.1f}ms. Single-run sample, not an SLA.", flush=True)
        print("Waiting for fixtures to exit and clean up...", flush=True)
        for process in children:
            if process.stdout is not None:
                output, error = process.communicate(timeout=85)
                if error:
                    print(error, file=sys.stderr)
            else:
                process.wait(timeout=85)
            if process.returncode != 0:
                raise RuntimeError(f"Fixture PID={process.pid} exit={process.returncode}")
        print("Fixtures exited. Journal Events verified; Detection/server not checked by this script.", flush=True)
        return 0 if len(execs) == len(targets) and len(networks) == 2 else 1
    finally:
        for process in children:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            if process.stdout is not None:
                process.stdout.close()
                process.stderr.close()
        connection.close()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nDemo stopped.")
        sys.exit(130)
