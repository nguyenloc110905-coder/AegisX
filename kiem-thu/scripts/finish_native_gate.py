"""Apply the unchanged strict coverage gate and audit all eight former SKIPs."""
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
from xml.etree import ElementTree as ET

LAB = Path(__file__).resolve().parents[1]
EXPECTED = {
    "test_native_mixed_stream_is_durable_and_reopens_exactly",
    "test_native_partial_read_and_load_failure_preserve_lifecycle",
    "test_native_exec_context_is_durable_and_delivered_exactly",
    "test_native_reused_pid_keeps_distinct_process_and_event_identity",
    "test_native_loss_is_visible_and_overhead_is_measured",
    "test_native_vm_report_matches_authoritative_postgres_evidence_read_only",
    "test_native_cli_consent_matrix_rollback_lock_and_agent_guard",
    "test_reviewed_systemd_vendor_timeout_dropin_is_compatible",
}


def main():
    assert os.getuid() != 0
    session = json.loads((LAB / "work/native-session.json").read_text())
    stages = session["stages"]
    assert len(stages) == 6
    assert {(stage["suite"], stage["phase"]) for stage in stages} == {
        (suite, phase) for suite in ("api", "agent", "launcher") for phase in ("full", "supplemental")}
    runs = [Path(stage["run"]) for stage in stages]
    before = set((LAB / "results").glob("STRICT-GATE-*"))
    gate = subprocess.run([sys.executable, str(LAB / "scripts/strict_acceptance.py"), *map(str, runs)])
    created = set((LAB / "results").glob("STRICT-GATE-*")) - before
    assert len(created) == 1
    directory = created.pop()
    subprocess.run([sys.executable, str(LAB / "scripts/export_strict_report.py"), str(directory / "gate.json")], check=True)
    native = []
    for run in runs:
        for case in ET.parse(run / "junit.xml").getroot().iter("testcase"):
            if case.get("name") in EXPECTED:
                status = next((tag.upper() for tag in ("failure", "error", "skipped") if case.find(tag) is not None), "PASS")
                native.append({"test": case.get("name"), "status": status, "seconds": case.get("time"), "run": run.name})
    accepted = len(native) == 8 and {item["test"] for item in native} == EXPECTED and all(item["status"] == "PASS" for item in native)
    report = {"utc": datetime.now(timezone.utc).isoformat(), "accepted": accepted and gate.returncode == 0,
              "machine_id": session["machine_id"], "platform": platform.platform(), "uid": os.getuid(),
              "pid_max_after": Path("/proc/sys/kernel/pid_max").read_text().strip(),
              "tests": native, "proof_reports": session["reports"], "gate": str(directory / "gate.json")}
    report["proof_report_hashes"] = {path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                                     for path in Path(session["reports"]).glob("*.json")}
    (directory / "NATIVE-CLOSURE.json").write_text(json.dumps(report, indent=2))
    (LAB / "work/native-final-gate.json").write_text(json.dumps({"directory": str(directory), "accepted": report["accepted"]}, indent=2))
    print("Former SKIPs:", len(native), "all PASS:", accepted, "combined gate:", report["accepted"])
    return 0 if report["accepted"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
