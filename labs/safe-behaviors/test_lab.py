"""Real harmless subprocess tests; these do not certify AegisX detection."""

import json
import os
import signal
import subprocess
import sys
import unittest
from pathlib import Path

RUNNER = Path(__file__).with_name("run.py")


class SafeLabTests(unittest.TestCase):
    def run_case(self, case, *args):
        return subprocess.run(
            [sys.executable, str(RUNNER), case, *args],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )

    def test_runner_exists(self):
        self.assertTrue(RUNNER.is_file(), "safe behavior runner not implemented")

    @unittest.skipIf(os.geteuid() == 0, "fixtures deliberately refuse root")
    def test_exec_cases_finish_and_identify_target(self):
        for case, expected in (
            ("normal", []),
            ("temp", ["EXEC_TEMP_PATH"]),
            ("fd-linked", ["EXEC_FD_PATH"]),
            ("fd-unlinked", ["EXEC_FD_PATH", "EXEC_ZERO_LINK_FILE"]),
        ):
            with self.subTest(case=case):
                result = self.run_case(case)
                self.assertEqual(result.returncode, 0, result.stderr)
                rows = [json.loads(line) for line in result.stdout.splitlines()]
                self.assertEqual(rows[0]["phase"], "started")
                self.assertGreater(rows[0]["target_pid"], 0)
                self.assertEqual(rows[0]["expected_rules"], expected)
                self.assertEqual(rows[-1]["phase"], "finished")
                self.assertEqual(rows[-1]["returncode"], 0)
                self.assertFalse(rows[-1]["detection_verified"])
                self.assertFalse(Path(rows[0]["scratch_directory"]).exists())

    @unittest.skipIf(os.geteuid() == 0, "fixtures deliberately refuse root")
    def test_listener_binds_only_loopback_and_closes(self):
        result = self.run_case("listener", "--seconds", "1")
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual(rows[1]["address"], "127.0.0.1")
        self.assertGreater(rows[1]["port"], 0)
        self.assertEqual(rows[-1]["returncode"], 0)

    def test_invalid_duration_and_case_refused(self):
        for args in (
            ("listener", "--seconds", "0"),
            ("listener", "--seconds", "121"),
            ("unknown",),
        ):
            self.assertNotEqual(self.run_case(*args).returncode, 0)

    def test_root_is_refused_without_starting_fixture(self):
        code = (
            "import os,runpy,sys; os.geteuid=lambda:0; "
            "sys.argv=[sys.argv[1],'temp']; runpy.run_path(sys.argv[0],run_name='__main__')"
        )
        result = subprocess.run(
            [sys.executable, "-c", code, str(RUNNER)],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("without sudo", result.stderr)
        self.assertEqual(result.stdout, "")

    @unittest.skipIf(os.geteuid() == 0, "fixtures deliberately refuse root")
    def test_interrupt_reaps_listener_and_removes_scratch(self):
        process = subprocess.Popen(
            [sys.executable, str(RUNNER), "listener"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            started = json.loads(process.stdout.readline())
            self.assertEqual(
                json.loads(process.stdout.readline())["phase"], "listening"
            )
            process.send_signal(signal.SIGINT)
            _, stderr = process.communicate(timeout=5)
            self.assertEqual(process.returncode, 130, stderr)
            self.assertFalse(Path(started["scratch_directory"]).exists())
            with self.assertRaises(ProcessLookupError):
                os.kill(started["target_pid"], 0)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
            process.stdout.close()
            process.stderr.close()


if __name__ == "__main__":
    unittest.main()
