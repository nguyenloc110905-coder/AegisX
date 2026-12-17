"""Tooling checks; not included in product test case/coverage counts."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from course_coverage_gate import require_coverage_gate, require_postman_desktop_gate


class CoverageGateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.lab = Path(self.temp.name)
        (self.lab / "mon-hoc/candidate").mkdir(parents=True)
        (self.lab / "mon-hoc/candidate/manifest.json").write_text("{}")
        self.path = self.lab / "mon-hoc/latest-unit-integration-coverage.json"

    def write_gate(self, covered=95, branch=5):
        fingerprint = hashlib.sha256(b"{}").hexdigest()
        info = {"run_id": "fixture", "stage": "UNIT_INTEGRATION_ONLY",
                "candidate_manifest_sha256": fingerprint, "components": {}, "gate_evidence": []}
        for suite in ["api", "agent", "launcher"]:
            totals = {"covered_lines": covered, "num_statements": 100, "covered_branches": branch, "num_branches": 10}
            info["components"][suite] = {"totals": totals}
            p = self.lab / "results/fixture" / (suite + "-coverage.json")
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps({"totals": totals, "meta": {"branch_coverage": True}}))
            info["gate_evidence"].append({"path": p.relative_to(self.lab).as_posix(), "sha256": hashlib.sha256(p.read_bytes()).hexdigest()})
        self.path.write_text(json.dumps(info))
        return info

    def test_missing_evidence_blocks(self):
        with self.assertRaises(SystemExit): require_coverage_gate(self.lab)

    def test_exactly_90_is_not_above_90(self):
        self.write_gate(covered=90, branch=9)
        with self.assertRaises(SystemExit): require_coverage_gate(self.lab)

    def test_one_package_below_target_blocks(self):
        info = self.write_gate()
        info["components"]["launcher"]["totals"]["covered_lines"] = 89
        self.path.write_text(json.dumps(info))
        with self.assertRaises(SystemExit): require_coverage_gate(self.lab)

    def test_complete_above_target_allows_and_does_not_claim_branch_90(self):
        self.write_gate()  # 95% statements; 90.909% combined; branch only 50%.
        self.assertEqual(require_coverage_gate(self.lab)["run_id"], "fixture")

    def test_high_statement_but_low_combined_still_blocks(self):
        self.write_gate(covered=95, branch=0)
        with self.assertRaises(SystemExit): require_coverage_gate(self.lab)

    def test_stale_candidate_blocks(self):
        self.write_gate()
        (self.lab / "mon-hoc/candidate/manifest.json").write_text('{"changed":true}')
        with self.assertRaises(SystemExit): require_coverage_gate(self.lab)

    def test_changed_evidence_blocks(self):
        self.write_gate()
        (self.lab / "results/fixture/api-coverage.json").write_text("{}")
        with self.assertRaises(SystemExit): require_coverage_gate(self.lab)

    def test_general_coverage_cannot_substitute_for_unit_integration(self):
        info = self.write_gate();info["stage"] = "ALL_LAYERS"
        self.path.write_text(json.dumps(info))
        with self.assertRaises(SystemExit): require_coverage_gate(self.lab)


class PostmanDesktopGateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.lab = Path(self.temp.name)
        api=self.lab/"mon-hoc/api";api.mkdir(parents=True)
        for name in ["AegisX.postman_collection.json","local.postman_environment.json"]:
            (api/name).write_text("{}")
        self.gate={"run_id":"coverage-current","candidate_manifest_sha256":"current"}
        self.info={"execution_surface":"Postman Desktop Collection Runner","status":"completed","exit_code":0,"result":"PASS",
                   "observed_requests":10,"observed_assertions":19,"unit_integration_coverage_gate":"coverage-current",
                   "candidate_manifest_sha256":"current","collection_sha256":hashlib.sha256(b"{}").hexdigest(),
                   "environment_sha256":hashlib.sha256(b"{}").hexdigest()}

    def save(self):
        (self.lab/"mon-hoc/latest-postman-desktop.json").write_text(json.dumps(self.info))

    def test_desktop_success_accepted(self):
        self.save()
        self.assertEqual(require_postman_desktop_gate(self.lab,self.gate)["observed_assertions"],19)

    def test_newman_cannot_substitute_for_desktop(self):
        self.info["execution_surface"]="Newman";self.save()
        with self.assertRaises(SystemExit):require_postman_desktop_gate(self.lab,self.gate)

    def test_changed_collection_requires_new_desktop_run(self):
        self.save()
        (self.lab/"mon-hoc/api/AegisX.postman_collection.json").write_text('{"changed":true}')
        with self.assertRaises(SystemExit):require_postman_desktop_gate(self.lab,self.gate)

    def test_desktop_run_before_current_coverage_gate_is_rejected(self):
        self.info["unit_integration_coverage_gate"]="old";self.save()
        with self.assertRaises(SystemExit):require_postman_desktop_gate(self.lab,self.gate)


if __name__ == "__main__": unittest.main()
