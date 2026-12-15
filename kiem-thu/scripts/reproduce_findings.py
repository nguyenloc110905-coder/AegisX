"""Reproduce the three observed API failures without coverage instrumentation."""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import xml.etree.ElementTree as ET

LAB = Path(__file__).resolve().parents[1]
SOURCE = Path("/home/aegisx-test/aegisx-baseline/source")
SELECTORS = [
    "apps/api/tests/integration/test_postgres_execution.py::test_execution_pack_persists_idempotently_with_console_evidence_on_postgresql",
    "apps/api/tests/integration/test_postgres_ingestion.py::test_device_registration_and_event_ingestion_on_postgresql",
    "apps/api/tests/operator/test_fd_summary_cli.py::test_fd_summary_real_cli_empty_text_json_bounds_and_sanitized_failure",
]


def main():
    if sys.platform != "linux" or os.getuid() == 0:
        raise SystemExit("Use the ordinary Linux test user")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    output = LAB / "results" / ("RUN-REPRO-" + stamp)
    output.mkdir(parents=True, exist_ok=False)
    url = (LAB / "work/postgres/url.txt").read_text().strip()
    environment = {k: v for k, v in os.environ.items()
                   if not k.startswith("AEGISX_") and k not in ("DATABASE_URL", "VIRTUAL_ENV")}
    environment.update(AEGISX_TEST_POSTGRES_URL=url, PYTHONDONTWRITEBYTECODE="1")
    interpreter = SOURCE / "apps/api/.venv/bin/python"
    xml = output / "api-junit.xml"
    command = [str(interpreter), "-B", "-m", "pytest", *SELECTORS, "-vv", "-ra",
               "--junitxml=" + str(xml)]
    metadata = {"run_id": output.name, "uid": os.getuid(), "coverage_enabled": False,
                "scope": "Three failed selectors only; original timeout and original tests unchanged",
                "command": command, "cwd": str(SOURCE), "status": "running"}
    report = output / "run.json"
    report.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    with (output / "api-console.log").open("w", encoding="utf-8") as log:
        result = subprocess.run(command, cwd=SOURCE, env=environment, stdout=log,
                                stderr=subprocess.STDOUT, check=False)
    suites = list(ET.parse(xml).getroot().iter("testsuite"))
    counts = {k: sum(int(s.get(k, 0)) for s in suites)
              for k in ("tests", "failures", "errors", "skipped")}
    counts["passed"] = counts["tests"] - counts["failures"] - counts["errors"] - counts["skipped"]
    metadata.update(status="completed", exit_code=result.returncode, junit=counts,
                    utc_end=datetime.now(timezone.utc).isoformat())
    report.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    print(output, counts)
    return result.returncode


if __name__ == "__main__":
    sys.exit(main())
