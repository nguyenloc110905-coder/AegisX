"""Real loopback-only fixtures; no commands are sent to the connected shell."""

import json
import os
import signal
import socket
import subprocess
import sys
import unittest
from pathlib import Path

RUNNER = Path(__file__).with_name("high_priority.py")


class HighPriorityLabTests(unittest.TestCase):
    @unittest.skipIf(os.geteuid() == 0, "fixture deliberately refuses root")
    def test_both_shell_forms_connect_only_loopback_and_clean_up(self):
        for case in ("bash", "python"):
            with self.subTest(case=case):
                result = subprocess.run(
                    [sys.executable, str(RUNNER), case, "--seconds", "1"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                rows = [json.loads(line) for line in result.stdout.splitlines()]
                self.assertEqual(rows[0]["address"], "127.0.0.1")
                self.assertEqual(rows[1]["phase"], "connected")
                self.assertEqual(rows[-1]["phase"], "cleaned_up")
                self.assertEqual(rows[-1]["bytes_sent_to_shell"], 0)
                self.assertFalse(rows[-1]["detection_verified"])
                self.assertFalse(Path(rows[0]["scratch_directory"]).exists())
                with socket.socket() as probe:
                    probe.settimeout(0.5)
                    self.assertNotEqual(
                        probe.connect_ex(("127.0.0.1", rows[0]["port"])), 0
                    )
                with self.assertRaises(ProcessLookupError):
                    os.kill(rows[0]["target_pid"], 0)

    def test_external_target_arbitrary_case_and_invalid_duration_refused(self):
        for args in (
            ("bash", "--host", "example.com"),
            ("other",),
            ("bash", "--seconds", "0"),
        ):
            result = subprocess.run(
                [sys.executable, str(RUNNER), *args],
                capture_output=True,
                timeout=5,
                check=False,
            )
            self.assertEqual(result.returncode, 2)

    @unittest.skipIf(os.geteuid() == 0, "fixture deliberately refuses root")
    def test_interrupt_reaps_child_and_closes_listener(self):
        child = subprocess.Popen(
            [sys.executable, str(RUNNER), "python", "--seconds", "30"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            started = json.loads(child.stdout.readline())
            self.assertEqual(json.loads(child.stdout.readline())["phase"], "connected")
            child.send_signal(signal.SIGINT)
            output, error = child.communicate(timeout=7)
            self.assertEqual(child.returncode, 130, error)
            self.assertIn('"phase": "cleaned_up"', output)
            with self.assertRaises(ProcessLookupError):
                os.kill(started["target_pid"], 0)
            self.assertFalse(Path(started["scratch_directory"]).exists())
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()
            child.stdout.close()
            child.stderr.close()


if __name__ == "__main__":
    unittest.main()
