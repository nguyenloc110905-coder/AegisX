"""Run frozen Python suites as an ordinary Linux user, with separate coverage tooling."""

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import runpy
import subprocess
import sys
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET

LAB = Path(__file__).resolve().parents[1]
PROJECTS = {"api": "apps/api", "agent": "apps/agent", "launcher": "tools/launcher"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--destination", type=Path, required=True)
    parser.add_argument("--uv", type=Path, required=True)
    parser.add_argument("--suites", nargs="+", choices=PROJECTS, default=list(PROJECTS))
    parser.add_argument("--postgres-url-file", type=Path)
    args = parser.parse_args()
    if platform.system() != "Linux" or os.getuid() == 0:
        parser.error("Use an ordinary Linux user, not root")
    destination = args.destination.expanduser().resolve()
    source = destination / "source"
    if not (destination / "source-manifest.json").is_file():
        parser.error("Prepare the snapshot first")
    manifest = json.loads((LAB / "baseline/source-manifest.json").read_text(encoding="utf-8"))
    workspace = runpy.run_path(str(LAB / "scripts/workspace.py"))
    workspace["verify"](LAB.parent, manifest)
    workspace["verify"](source, manifest, canonical=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    run_id = ("RUN-PG-" if args.postgres_url_file else "RUN-BASELINE-") + stamp
    output = LAB / "results" / run_id
    output.mkdir(parents=True, exist_ok=False)
    environment = {k: v for k, v in os.environ.items()
                   if not k.startswith("AEGISX_") and k not in ("DATABASE_URL", "VIRTUAL_ENV")}
    environment.update(UV_CACHE_DIR=str(destination / "cache/uv"),
                       UV_PYTHON="/usr/bin/python3.12", UV_PYTHON_DOWNLOADS="never",
                       UV_NO_PROGRESS="1", PYTHONDONTWRITEBYTECODE="1")
    if args.postgres_url_file:
        url = args.postgres_url_file.read_text().strip()
        parsed = urlsplit(url)
        if parsed.scheme != "postgresql+asyncpg" or parsed.path != "/aegisx_test" or not parsed.hostname:
            parser.error("Expected a dedicated aegisx_test database")
        environment["AEGISX_TEST_POSTGRES_URL"] = url
    metadata = {"run_id": run_id, "utc_start": stamp, "commit": manifest["commit"],
                "uid": os.getuid(), "user": os.environ.get("USER"),
                "platform": platform.platform(), "python": sys.version,
                "source": str(source), "postgres_enabled": bool(args.postgres_url_file),
                "native_opt_in": False, "coverage": "line and branch; Python process only",
                "suites": {}}
    report = output / "run.json"

    def save():
        report.write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    def logged(command, log_path, env):
        with log_path.open("w", encoding="utf-8") as log:
            return subprocess.run(command, cwd=source, env=env, stdout=log,
                                  stderr=subprocess.STDOUT, check=False).returncode

    overall = 0
    for suite in args.suites:
        project = PROJECTS[suite]
        env = environment.copy()
        env["UV_PROJECT_ENVIRONMENT"] = str(source / project / ".venv")
        interpreter = source / project / ".venv/bin/python"
        info = {"status": "preparing"}
        metadata["suites"][suite] = info
        sync = [str(args.uv), "sync", "--frozen", "--all-groups", "--project", project]
        info["sync_command"] = sync
        save()
        print("Preparing", suite, flush=True)
        code = logged(sync, output / f"{suite}-sync.log", env)
        info["sync_exit_code"] = code
        if code:
            info["status"] = "setup_failed"
            overall = overall or code
            save()
            continue
        install = [str(args.uv), "pip", "install", "--python", str(interpreter),
                   "-r", str(LAB / "requirements-measurement.txt")]
        info["measurement_tool_command"] = install
        code = logged(install, output / f"{suite}-coverage-install.log", env)
        if code:
            info.update(status="coverage_setup_failed", tool_exit_code=code)
            overall = overall or code
            save()
            continue
        info["coverage_version"] = subprocess.check_output(
            [str(interpreter), "-m", "coverage", "--version"], text=True, env=env).strip()
        if args.postgres_url_file and suite == "api":
            migration_env = env.copy()
            migration_env["DATABASE_URL"] = environment["AEGISX_TEST_POSTGRES_URL"]
            migration = [str(interpreter), "-B", "-m", "alembic", "-c",
                         str(source / project / "alembic.ini"), "upgrade", "head"]
            info["migration_command"] = migration
            migration_code = logged(migration, output / "postgres-migration.log", migration_env)
            info["migration_exit_code"] = migration_code
            if migration_code:
                info["status"] = "migration_setup_failed"
                overall = overall or migration_code
                save()
                continue
        xml = output / f"{suite}-junit.xml"
        data = output / f".coverage-{suite}"
        command = [str(interpreter), "-B", "-m", "coverage", "run", "--branch",
                   "--data-file=" + str(data), "--source=" + str(source / project / "src"),
                   "-m", "pytest", project + "/tests", "-q", "-ra",
                   "--junitxml=" + str(xml)]
        info.update(command=command, cwd=str(source), status="running")
        save()
        print("Running", suite, "->", output, flush=True)
        code = logged(command, output / f"{suite}-console.log", env)
        info.update(status="completed", exit_code=code)
        if code == 2 and "KeyboardInterrupt" in (output / f"{suite}-console.log").read_text(encoding="utf-8"):
            info["status"] = "interrupted"
        overall = overall or code
        if xml.is_file():
            suites = list(ET.parse(xml).getroot().iter("testsuite"))
            info["junit"] = {k: sum(int(s.get(k, 0)) for s in suites)
                             for k in ("tests", "failures", "errors", "skipped")}
            j = info["junit"]
            j["passed"] = j["tests"] - j["failures"] - j["errors"] - j["skipped"]
        for fmt in ("json", "xml", "html"):
            target = output / (f"{suite}-coverage" + ("" if fmt == "html" else "." + fmt))
            report_command = [str(interpreter), "-m", "coverage", fmt,
                              "--data-file=" + str(data), "-d" if fmt == "html" else "-o",
                              str(target)]
            info["coverage_" + fmt + "_exit"] = logged(
                report_command, output / f"{suite}-coverage-{fmt}.log", env)
        print(suite, info.get("junit"), "exit", code, flush=True)
        save()
    workspace["verify"](LAB.parent, manifest)
    workspace["verify"](source, manifest, canonical=True)
    metadata["utc_end"] = datetime.now(timezone.utc).isoformat()
    save()
    print("Evidence:", output, flush=True)
    return overall


if __name__ == "__main__":
    sys.exit(main())
