"""Fail closed before downstream layers unless Unit/Integration coverage is proven."""
import hashlib
import json
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
SUITES = {"api", "agent", "launcher"}


def require_coverage_gate(lab=LAB):
    lab = Path(lab)
    path = lab / "mon-hoc/latest-unit-integration-coverage.json"
    try:
        info = json.loads(path.read_text(encoding="utf-8"))
        current = hashlib.sha256((lab / "mon-hoc/candidate/manifest.json").read_bytes()).hexdigest()
        assert info["candidate_manifest_sha256"] == current, "candidate revision changed"
        assert info["stage"] == "UNIT_INTEGRATION_ONLY", "wrong coverage scope"
        assert set(info["components"]) == SUITES, "missing package"
        assert info["gate_evidence"], "missing coverage/run evidence"
        for name, digest in info.get("test_source_files", {}).items():
            assert hashlib.sha256((lab / name).read_bytes()).hexdigest() == digest, "supplemental test source changed"
        for item in info["gate_evidence"]:
            evidence = (lab / item["path"]).resolve()
            assert evidence.is_relative_to(lab.resolve()), "evidence outside test directory"
            assert hashlib.sha256(evidence.read_bytes()).hexdigest() == item["sha256"], "evidence changed"
        for suite, item in info["components"].items():
            totals = item["totals"]
            report = lab / "results" / info["run_id"] / (suite + "-coverage.json")
            report_key = report.relative_to(lab).as_posix()
            assert report_key in {entry["path"] for entry in info["gate_evidence"]}, "coverage report is not sealed"
            raw = json.loads(report.read_text(encoding="utf-8"))
            assert raw["totals"] == totals and raw["meta"]["branch_coverage"], "report totals/scope mismatch"
            line = 100 * totals["covered_lines"] / totals["num_statements"]
            mixed = 100 * (totals["covered_lines"] + totals["covered_branches"]) / (totals["num_statements"] + totals["num_branches"])
            assert line > 90 and mixed > 90, f"{suite}: statement={line:.4f}%, combined={mixed:.4f}% must both be >90%"
        return info
    except (OSError, ValueError, KeyError, AssertionError, ZeroDivisionError) as error:
        raise SystemExit("BLOCKED: Unit/Integration coverage gate: " + str(error)
                         + ". Run the same-revision Unit + complete Integration measurement and "
                         "combine_course_coverage.py --unit-integration-only before API/E2E/performance.") from error


def require_postman_desktop_gate(lab=LAB, coverage_gate=None):
    lab=Path(lab)
    coverage_gate=coverage_gate or require_coverage_gate(lab)
    try:
        info=json.loads((lab/"mon-hoc/latest-postman-desktop.json").read_text(encoding="utf-8"))
        assert info["execution_surface"] == "Postman Desktop Collection Runner", "Desktop execution required"
        assert info["status"] == "completed" and info["exit_code"] == 0 and info["result"] == "PASS"
        assert info["observed_requests"] == 10 and info["observed_assertions"] == 19
        assert info["unit_integration_coverage_gate"] == coverage_gate["run_id"], "Desktop run predates current coverage gate"
        assert info["candidate_manifest_sha256"] == coverage_gate["candidate_manifest_sha256"]
        for name,key in [("AegisX.postman_collection.json","collection_sha256"),("local.postman_environment.json","environment_sha256")]:
            assert hashlib.sha256((lab/"mon-hoc/api"/name).read_bytes()).hexdigest() == info[key], "Postman input changed"
        return info
    except (OSError,ValueError,KeyError,AssertionError) as error:
        raise SystemExit("BLOCKED: Postman Desktop API gate: "+str(error)+". Run Collection Runner in Desktop after the current coverage gate; Newman alone does not satisfy this requirement.") from error


if __name__ == "__main__":
    gate = require_coverage_gate()
    print("PASS: Unit/Integration statement and combined coverage >90% for all packages; " + gate["run_id"])
