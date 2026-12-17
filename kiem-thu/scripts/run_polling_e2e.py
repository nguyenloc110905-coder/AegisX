"""Bounded real polling -> journal -> HTTP -> PostgreSQL test, including API outage."""

import argparse
import asyncio
from datetime import datetime, timezone
import json
import hashlib
import os
from pathlib import Path
import runpy
import signal
import socket
import sqlite3
import subprocess
import sys
import time
from urllib.error import URLError
from urllib.parse import urlsplit, urlunsplit
from urllib.request import urlopen
from uuid import UUID

import asyncpg

LAB = Path(__file__).resolve().parents[1]


async def create_database(url, name):
    connection = await asyncpg.connect(url.replace("postgresql+asyncpg://", "postgresql://"))
    try:
        assert await connection.fetchval("SELECT current_database()") == "aegisx_test"
        await connection.execute('CREATE DATABASE "' + name + '"')
    finally:
        await connection.close()


async def remote_proof(url, device_id):
    connection = await asyncpg.connect(url.replace("postgresql+asyncpg://", "postgresql://"))
    try:
        database = await connection.fetchval("SELECT current_database()")
        events = await connection.fetch("SELECT id::text AS id, event_type FROM events WHERE device_id=$1::uuid", UUID(device_id))
        return {"database": database, "device_count": await connection.fetchval("SELECT count(*) FROM devices"),
                "event_ids": [row["id"] for row in events],
                "event_types": sorted({row["event_type"] for row in events})}
    finally:
        await connection.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--destination", type=Path, required=True)
    parser.add_argument("--postgres-url-file", type=Path, required=True)
    parser.add_argument("--candidate-manifest", type=Path)
    args = parser.parse_args()
    if args.candidate_manifest:
        from course_coverage_gate import require_coverage_gate, require_postman_desktop_gate
        coverage_gate=require_coverage_gate()
        if hashlib.sha256(args.candidate_manifest.read_bytes()).hexdigest() != coverage_gate["candidate_manifest_sha256"]:
            parser.error("E2E candidate differs from the coverage gate")
        api_gate=require_postman_desktop_gate(coverage_gate=coverage_gate)
    if os.getuid() == 0:
        parser.error("Use the ordinary test user")
    source = args.destination / "source"
    manifest = json.loads((LAB / "baseline/source-manifest.json").read_text(encoding="utf-8"))
    verifier = runpy.run_path(str(LAB / "scripts/workspace.py"))["verify"]
    verifier(LAB.parent, manifest)
    if args.candidate_manifest:
        candidate = json.loads(args.candidate_manifest.read_text(encoding="utf-8"))
        if Path(candidate["source"]).resolve() != source.resolve():
            parser.error("Candidate manifest belongs to another source directory")
        for item in candidate["files"]:
            if hashlib.sha256((source/item["path"]).read_bytes()).hexdigest() != item["sha256"]:
                parser.error("Candidate hash mismatch: " + item["path"])
    else:
        verifier(source, manifest, canonical=True)
    original_url = args.postgres_url_file.read_text().strip()
    parsed = urlsplit(original_url)
    if parsed.path != "/aegisx_test":
        parser.error("Expected the dedicated test database URL")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
    run_id = "RUN-E2E-" + stamp + "Z"
    output = LAB / "results" / run_id
    output.mkdir(parents=True, exist_ok=False)
    state = args.destination / "e2e" / run_id / "state"
    state.mkdir(parents=True, mode=0o700)
    name = "aegisx_test_e2e_" + stamp.lower()
    asyncio.run(create_database(original_url, name))
    url = urlunsplit(parsed._replace(path="/" + name))
    environment = {key: value for key, value in os.environ.items()
                   if not key.startswith("AEGISX_") and key not in ("DATABASE_URL", "VIRTUAL_ENV")}
    environment["PYTHONPATH"] = os.pathsep.join(str(source/project/"src") for project in
                                               ("apps/api", "apps/agent", "tools/launcher"))
    api_env = {**environment, "DATABASE_URL": url, "AEGISX_ENV": "test", "PYTHONDONTWRITEBYTECODE": "1"}
    agent_cli = source / "apps/agent/.venv/bin/aegisx-agent"
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    endpoint = f"http://127.0.0.1:{port}"
    agent_env = {**environment, "AEGISX_API_URL": endpoint, "AEGISX_AGENT_STATE_DIR": str(state),
                 "AEGISX_REALTIME_MODE": "off", "AEGISX_CREDENTIAL_TELEMETRY": "false",
                 "AEGISX_EXEC_PROVENANCE": "false", "PYTHONDONTWRITEBYTECODE": "1"}
    record = {"run_id": run_id, "commit": manifest["commit"], "uid": os.getuid(),
              "database": name, "api_endpoint": endpoint, "agent_state": str(state),
              "scope": "Actual Linux polling, SQLite journal, loopback HTTP, PostgreSQL; no eBPF or detection efficacy claim",
              "cycles": {}, "checks": {}, "status": "started"}
    if args.candidate_manifest:
        record["unit_integration_coverage_gate"] = coverage_gate["run_id"]
        record["postman_desktop_api_run"] = api_gate["run_id"]
        record["candidate_manifest_sha256"] = hashlib.sha256(args.candidate_manifest.read_bytes()).hexdigest()
    server = None
    api_log = (output / "api-server.log").open("w", encoding="utf-8")

    def save():
        (output / "run.json").write_text(json.dumps(record, indent=2), encoding="utf-8")

    def start_api():
        process = subprocess.Popen([sys.executable, "-B", "-m", "uvicorn", "aegisx_api.main:app",
                                    "--host", "127.0.0.1", "--port", str(port)], cwd=source,
                                   env=api_env, stdout=api_log, stderr=subprocess.STDOUT)
        for _ in range(100):
            if process.poll() is not None:
                raise RuntimeError("API exited before readiness")
            try:
                with urlopen(endpoint + "/health/ready", timeout=1) as response:
                    if response.status == 200:
                        return process
            except (URLError, TimeoutError):
                time.sleep(0.2)
        process.terminate()
        process.wait(timeout=15)
        raise RuntimeError("API readiness timeout")

    def stop_api(process):
        process.send_signal(signal.SIGTERM)
        try:
            process.wait(timeout=20)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=10)

    def cycle(label):
        result = subprocess.run([str(agent_cli), "collect-once"],
                                cwd=source, env=agent_env, capture_output=True, text=True, timeout=90)
        (output / (label + ".log")).write_text(result.stdout + result.stderr, encoding="utf-8")
        if result.returncode:
            raise RuntimeError(label + " collector failed; see log")
        objects = []
        for line in result.stdout.splitlines():
            try:
                data = json.loads(line)
                if "queued" in data and "delivery_status" in data:
                    objects.append(data)
            except (ValueError, TypeError):
                pass
        if not objects:
            raise RuntimeError("Missing collector result")
        record["cycles"][label] = objects[-1]
        save()

    def local_rows():
        with sqlite3.connect(state / "outbox.sqlite3") as connection:
            return connection.execute("SELECT event_id, delivery_state FROM local_events").fetchall()

    save()
    try:
        migration = [sys.executable, "-B", "-m", "alembic", "-c",
                     str(source / "apps/api/alembic.ini"), "upgrade", "head"]
        with (output / "migration.log").open("w") as log:
            subprocess.run(migration, cwd=source, env=api_env, stdout=log, stderr=subprocess.STDOUT, check=True)
        server = start_api()
        record["checks"]["http_readiness"] = True
        cycle("online")
        device_id = json.loads((state / "credentials.json").read_text())["device_id"]
        stop_api(server)
        server = None
        cycle("offline")
        pending = {event_id for event_id, status in local_rows() if status == "PENDING"}
        assert pending, "Outage must retain pending events"
        record["offline_pending_ids"] = sorted(pending)
        record["checks"]["outage_retained_pending"] = True
        server = start_api()
        cycle("recovered")
        rows = local_rows()
        acked = {event_id for event_id, status in rows if status == "ACKED"}
        proof = asyncio.run(remote_proof(url, device_id))
        remote_ids = set(proof["event_ids"])
        assert pending <= acked, "Pending outage evidence must become ACKED"
        assert acked and acked <= remote_ids, "Every local ACKED event must exist remotely"
        assert proof["device_count"] == 1, "Recovery must not register another device"
        assert "system.status" in proof["event_types"]
        verify = subprocess.run([str(agent_cli), "local-verify"],
                                cwd=source, env=agent_env, capture_output=True, text=True, timeout=30)
        (output / "local-verify.log").write_text(verify.stdout + verify.stderr, encoding="utf-8")
        assert verify.returncode == 0 and "valid=true" in verify.stdout
        record["checks"].update(recovered_ids_acked=True, acked_events_present_in_postgres=True,
                                 one_device_after_recovery=True, local_checksums_valid=True,
                                 system_status_received=True)
        record.update(status="PASS", device_id=device_id, acknowledged=len(acked),
                      local_event_count=len(rows), remote=proof)
    except Exception as error:
        record.update(status="FAIL", error_type=type(error).__name__, error=str(error))
        raise
    finally:
        if server is not None and server.poll() is None:
            stop_api(server)
        api_log.close()
        record["api_stopped"] = server is None or server.poll() is not None
        verifier(LAB.parent, manifest)
        save()
        print("Evidence:", output, "status:", record["status"], flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
