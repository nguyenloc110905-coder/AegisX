"""Replay the frozen course candidate without rewriting acceptance artifacts.

This is a demo replay, not a new coverage measurement or Desktop attestation.
All new results and mutable demo pointers are ignored by Git under work/demo.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
from urllib.parse import urlsplit, urlunsplit
from urllib.request import urlopen

from course_coverage_gate import LAB, require_coverage_gate, require_postman_desktop_gate
from run_course_tests import PROJECTS, UNIT

WORK = LAB / "work/demo"
CANDIDATE = Path.home() / "aegisx-course-20261215"
SOURCE = CANDIDATE / "source"
BASELINE = Path.home() / "aegisx-baseline/source"


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def write(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def verify_candidate():
    if sys.platform != "linux" or os.getuid() == 0:
        raise SystemExit("Use WSL as aegisx-test, not root")
    for item in read(LAB / "mon-hoc/candidate/manifest.json")["files"]:
        assert hashlib.sha256((SOURCE / item["path"]).read_bytes()).hexdigest() == item["sha256"], item["path"]


def environment():
    result = {k: v for k, v in os.environ.items() if not k.startswith(("AEGISX_", "COVERAGE_"))
              and k not in {"DATABASE_URL", "VIRTUAL_ENV", "PYTHONPATH"}}
    result.update(PYTHONDONTWRITEBYTECODE="1", AEGISX_ENV="test",
                  PYTHONPATH=os.pathsep.join(str(SOURCE / p / "src") for p in PROJECTS.values()))
    return result


def execute(command, folder, name, cwd=None, env=None):
    print("Running:", name, flush=True)
    with (folder / (name + ".log")).open("w", encoding="utf-8") as log:
        with subprocess.Popen([str(v) for v in command], cwd=cwd, env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                              encoding="utf-8", errors="replace") as process:
            for line in process.stdout:
                log.write(line)
                log.flush()
                print(line, end="", flush=True)
            code = process.wait()
    if code:
        raise RuntimeError(name + " failed (exit " + str(code) + "); see log")


def new_database(folder, env):
    admin = (LAB / "work/postgres/url.txt").read_text().strip()
    assert urlsplit(admin).path == "/aegisx_test", "Dedicated test DB required"
    parsed = urlsplit(admin)
    with socket.create_connection((parsed.hostname, parsed.port or 5432), timeout=3):
        pass
    name = "aegisx_demo_" + datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f") + "_test"
    code = """import asyncio,asyncpg,os
async def main():
 c=await asyncpg.connect(os.environ['COURSE_ADMIN_URL'].replace('postgresql+asyncpg://','postgresql://'),timeout=5)
 assert await c.fetchval('SELECT current_database()')=='aegisx_test'
 await c.execute('CREATE DATABASE "'+os.environ['COURSE_DB_NAME']+'"')
 await c.close()
asyncio.run(main())
"""
    python = BASELINE / "apps/api/.venv/bin/python"
    execute([python, "-B", "-c", code], folder, "create-database", SOURCE,
            {**env, "COURSE_ADMIN_URL": admin, "COURSE_DB_NAME": name})
    url = urlunsplit(urlsplit(admin)._replace(path="/" + name))
    execute([python, "-B", "-m", "alembic", "-c", SOURCE / "apps/api/alembic.ini", "upgrade", "head"],
            folder, "migration", SOURCE / "apps/api", {**env, "DATABASE_URL": url})
    return name, url


def main():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=["check", "unit", "integration", "integration-quick", "extra", "coverage", "server", "api", "e2e", "smoke", "load"])
    args = parser.parse_args()
    if sys.platform == "win32" and args.phase not in {"api", "smoke", "load"}:
        return subprocess.call(["wsl.exe", "-d", "Ubuntu-24.04", "-u", "aegisx-test", "--cd", str(LAB.parent),
                                "--", "python3.12", "-B", "kiem-thu/scripts/demo_course.py", args.phase])
    gate = require_coverage_gate()
    desktop = require_postman_desktop_gate(coverage_gate=gate)
    if sys.platform == "linux":
        verify_candidate()
    print("Frozen candidate:", gate["candidate_manifest_sha256"])
    print("Existing pre-API coverage evidence:", gate["run_id"])
    print("Existing Desktop evidence:", desktop["run_id"], "(not a new Desktop run)")
    for name, c in gate["components"].items():
        print(f"{name}: statement={c['line_percent']:.2f}%, branch={c['branch_percent']:.2f}%, combined={c['totals']['percent_covered']:.2f}%")
    if args.phase in {"check", "coverage"}:
        if args.phase == "check":
            pg = urlsplit((LAB / "work/postgres/url.txt").read_text().strip())
            try:
                with socket.create_connection((pg.hostname, pg.port or 5432), timeout=3):
                    pass
            except OSError:
                raise SystemExit("PostgreSQL test is unavailable. Open Docker Desktop, then run: docker start aegisx-qa-pg17-20261214")
        print("PASS: frozen candidate/gates verified. No new coverage measurement was performed.")
        return 0
    if args.phase in {"unit", "integration", "integration-quick", "extra", "server", "e2e"}:
        verify_candidate()
    WORK.mkdir(parents=True, exist_ok=True)
    run_id = "RUN-DEMO-" + args.phase.upper() + "-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    output = WORK / run_id
    output.mkdir()
    record = {"run_id": run_id, "phase": args.phase, "status": "RUNNING",
              "scope": "Demo replay of frozen candidate; no acceptance pointers or sealed artifacts overwritten",
              "candidate_manifest_sha256": gate["candidate_manifest_sha256"], "coverage_run": gate["run_id"],
              "existing_desktop_run": desktop["run_id"], "utc_start": datetime.now(timezone.utc).isoformat()}
    write(output / "run.json", record)
    try:
        if args.phase in {"unit", "integration", "integration-quick", "extra"}:
            env = environment()
            if args.phase.startswith("integration"):
                record["database"], pg = new_database(output, env)
            projects = {"api": PROJECTS["api"]} if args.phase == "integration-quick" else PROJECTS
            for suite, project in projects.items():
                targets = UNIT[suite] if args.phase == "unit" else [project + "/tests"]
                if args.phase == "integration-quick":
                    targets = ["apps/api/tests/integration/test_postgres_ingestion.py::test_device_registration_and_event_ingestion_on_postgresql",
                               "apps/api/tests/integration/test_postgres_execution.py::test_execution_pack_persists_idempotently_with_console_evidence_on_postgresql"]
                if args.phase == "extra":
                    targets = [str(LAB / "tests-course" / suite)]
                    if suite in {"api", "agent"}:
                        targets.append(str(LAB / "tests-independent" / suite))
                suite_env = dict(env)
                if suite == "api" and args.phase.startswith("integration"):
                    suite_env["AEGISX_TEST_POSTGRES_URL"] = pg
                command = [BASELINE / project / ".venv/bin/python", "-B", "-m", "pytest", *targets,
                           "-q", "-ra", "-p", "no:cacheprovider", "--maxfail=1", "--durations=5",
                           "--junitxml=" + str(output / (suite + "-junit.xml"))]
                if args.phase == "extra" and suite in {"api", "agent"}:
                    command += ["-o", "asyncio_mode=auto", "-o", "asyncio_default_fixture_loop_scope=function"]
                execute(command, output, suite, SOURCE, suite_env)
            verify_candidate()
        elif args.phase == "server":
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 8765))  # Refuse to interfere with an existing server.
            env = environment()
            record["database"], url = new_database(output, env)
            process = None
            try:
                with (output / "server.log").open("w", encoding="utf-8") as log:
                    process = subprocess.Popen([str(BASELINE / "apps/api/.venv/bin/python"), "-B", "-m", "uvicorn",
                                                "aegisx_api.main:app", "--host", "127.0.0.1", "--port", "8765"],
                                               cwd=SOURCE, env={**env, "DATABASE_URL": url}, stdout=log, stderr=subprocess.STDOUT)
                    for _ in range(120):
                        if process.poll() is not None:
                            raise RuntimeError("Demo server stopped; see server.log")
                        try:
                            with urlopen("http://127.0.0.1:8765/health/ready", timeout=1) as response:
                                assert response.status == 200
                            break
                        except OSError:
                            time.sleep(0.5)
                    else:
                        raise RuntimeError("Server readiness timeout")
                    record.update(status="READY", base_url="http://127.0.0.1:8765")
                    write(WORK / "http-server.json", record)
                    print("READY: http://127.0.0.1:8765; database:", record["database"], flush=True)
                    print("Keep this terminal open. Use Ctrl+C to stop only this demo server.", flush=True)
                    process.wait()
            except KeyboardInterrupt:
                print("Stopping demo server...", flush=True)
            finally:
                if process is not None and process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
                record["status"] = "STOPPED"
                write(WORK / "http-server.json", record)
        elif args.phase == "e2e":
            execute([BASELINE / "apps/api/.venv/bin/python", "-B", LAB / "scripts/run_polling_e2e.py",
                     "--destination", CANDIDATE, "--postgres-url-file", LAB / "work/postgres/url.txt",
                     "--candidate-manifest", LAB / "mon-hoc/candidate/manifest.json"], output, "e2e", LAB.parent)
            print("E2E raw evidence also lives in kiem-thu/results/RUN-E2E-*. No latest-e2e.json overwritten.")
        else:
            server = read(WORK / "http-server.json")
            assert server["status"] == "READY" and server["candidate_manifest_sha256"] == gate["candidate_manifest_sha256"]
            assert server["coverage_run"] == gate["run_id"]
            record["demo_server_run"] = server["run_id"]
            if args.phase == "api":
                assert sys.platform == "win32", "Run Newman from PowerShell on this setup"
                command = ["node", LAB / "work/course-tools/node_modules/newman/bin/newman.js", "run",
                           LAB / "mon-hoc/api/AegisX.postman_collection.json", "-e", LAB / "mon-hoc/api/local.postman_environment.json",
                           "--bail", "-r", "cli,junit", "--reporter-junit-export", output / "newman-junit.xml"]
            else:
                assert sys.platform == "win32", "Run k6 from PowerShell on this setup"
                e2e = read(LAB / "mon-hoc/latest-e2e.json")
                assert e2e["status"] == "PASS" and e2e["unit_integration_coverage_gate"] == gate["run_id"]
                demo_e2e = read(WORK / "latest-e2e.json")
                assert demo_e2e["status"] == "PASS" and demo_e2e["candidate_manifest_sha256"] == gate["candidate_manifest_sha256"]
                assert demo_e2e["coverage_run"] == gate["run_id"]
                record["demo_e2e_run"] = demo_e2e["run_id"]
                if args.phase == "load":
                    smoke = read(WORK / "latest-smoke.json")
                    assert smoke["status"] == "PASS" and smoke["demo_server_run"] == server["run_id"]
                command = [LAB / "work/course-tools/k6-2.4.0/k6-v2.4.0-windows-amd64/k6.exe", "run",
                           "-e", "VUS=" + ("1" if args.phase == "smoke" else "5"),
                           "-e", "DURATION=" + ("10s" if args.phase == "smoke" else "30s"),
                           "-e", "REPORT_DIR=" + str(output), "--out", "json=" + str(output / "metrics.json"),
                           LAB / "mon-hoc/performance/ingestion.js"]
            execute(command, output, args.phase, LAB.parent)
        record.update(status="STOPPED" if args.phase == "server" else "PASS", exit_code=0)
    except Exception as error:
        record.update(status="FAIL", exit_code=1, error_type=type(error).__name__)
        print("FAIL:", type(error).__name__, str(error), flush=True)
    record["utc_end"] = datetime.now(timezone.utc).isoformat()
    write(output / "run.json", record)
    write(WORK / ("latest-" + args.phase + ".json"), record)
    print("Evidence:", output, record["status"], flush=True)
    return record["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
