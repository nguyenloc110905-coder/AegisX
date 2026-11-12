import json
import subprocess
import sys
import unittest
from pathlib import Path

from oracle import run_oracle


class OracleTests(unittest.TestCase):
    def test_exact_operation_results_and_no_payload_disclosure(self) -> None:
        report = run_oracle()
        cases = {case["operation"]: case for case in report["cases"]}
        self.assertEqual(len(cases), 7)
        for operation, count, size in (
            ("write", 8, 8),
            ("pwrite", 4, 12),
            ("writev", 6, 18),
        ):
            self.assertEqual(cases[operation]["returned_bytes"], count)
            self.assertEqual(cases[operation]["size_after"], size)
            self.assertTrue(cases[operation]["verified"])
        self.assertEqual(cases["rejected_write"]["errno"], 9)
        self.assertNotIn("returned_bytes", cases["rejected_write"])
        self.assertEqual(cases["rejected_write"]["size_after"], 18)
        self.assertEqual(cases["rename"]["old_path_exists"], False)
        self.assertEqual(cases["rename"]["new_path_exists"], True)
        self.assertEqual(cases["truncate"]["size_after"], 4)
        self.assertEqual(cases["mmap"]["size_after"], 4)
        self.assertTrue(cases["mmap"]["verified"])
        self.assertNotIn("returned_bytes", cases["mmap"])
        self.assertNotIn("ABCDEFGH", json.dumps(report))
        for case in report["cases"]:
            self.assertTrue(case["verified"])
            self.assertLessEqual(case["begin_monotonic_ns"], case["end_monotonic_ns"])

    def test_cleanup_and_repeated_runs_do_not_reuse_target(self) -> None:
        first = run_oracle()
        second = run_oracle()
        self.assertNotEqual(first["scratch_directory"], second["scratch_directory"])
        for report in (first, second):
            self.assertTrue(report["scratch_removed"])
            self.assertFalse(Path(report["scratch_directory"]).exists())
            self.assertEqual(report["kind"], "userspace_file_operation_oracle")
            self.assertFalse(report["collector_verified"])

    def test_command_outputs_json_and_rejects_target_arguments(self) -> None:
        script = str(Path(__file__).with_name("oracle.py"))
        good = subprocess.run(
            [sys.executable, script], capture_output=True, text=True, check=False
        )
        self.assertEqual(good.returncode, 0, good.stderr)
        self.assertEqual(len(json.loads(good.stdout)["cases"]), 7)
        bad = subprocess.run(
            [sys.executable, script, "--target", "/tmp"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(bad.returncode, 0)
        self.assertEqual(bad.stdout, "")


if __name__ == "__main__":
    unittest.main()
