"""Exercise the monitor against a temporary journal, never the host journal."""

import json
import runpy
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path


SCRIPT = Path(__file__).with_name("watch-processes.py")


class WatchProcessesTest(unittest.TestCase):
    def test_unified_rows_include_ip_description_and_aligned_unicode(self):
        module = runpy.run_path(str(SCRIPT))
        render = module["render_event"]
        formatter = module["table_row"]
        stamp = datetime.now(timezone.utc).isoformat()
        process = {"timestamp": stamp, "event_type": "process.exec_observed",
                   "source": "process_ebpf", "data": {"pid": 99, "ppid": 1,
                   "executable": "/usr/bin/python3"}}
        network = {"timestamp": stamp, "event_type": "network.listener_opened",
                   "source": "network_collector", "data": {"pid": 99,
                   "local_ip": "0.0.0.0", "local_port": 8080, "protocol": "tcp"}}
        first = render(process)
        second = render(network)
        self.assertIn("/usr/bin/python3", first)
        self.assertIn("0.0.0.0", second)
        self.assertIn("8080", second)
        self.assertIn("polling", second)
        self.assertIn("TCP listener seen: 8080", second)
        self.assertNotIn("python3", second)  # No executable guessed from reused PID.
        positions = lambda line: [i for i, c in enumerate(line) if c == "|"]
        self.assertEqual(positions(first), positions(second))
        escaped = formatter(["x\n\x1b[31m"] * 9)
        self.assertNotIn("\x1b", escaped)
        self.assertNotIn("\n", escaped)

    def test_network_history_renders_port_pid_and_capture_source(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "journal.sqlite3"
            with sqlite3.connect(path) as database:
                database.execute("CREATE TABLE local_events "
                                 "(sequence INTEGER PRIMARY KEY, payload TEXT, event_type TEXT)")
                event = {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "source": "network_collector", "event_type": "network.listener_opened",
                    "data": {"pid": 43595, "protocol": "tcp", "local_ip": "0.0.0.0",
                             "local_port": 8080},
                }
                database.execute("INSERT INTO local_events VALUES (1, ?, ?)",
                                 (json.dumps(event), event["event_type"]))
            result = subprocess.run(
                [sys.executable, str(SCRIPT), "--database", str(path),
                 "--network", "--port", "8080", "--recent", "10", "--duration", "0.2"],
                capture_output=True, text=True, timeout=5,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("43595", result.stdout)
            self.assertIn("0.0.0.0", result.stdout)
            self.assertIn("8080", result.stdout)
            self.assertIn("LISTEN OPEN", result.stdout)
            self.assertIn("polling", result.stdout)
            self.assertIn("HISTORY", result.stdout)

    def test_headers_and_values_share_column_boundaries(self):
        format_row = lambda *values: runpy.run_path(str(SCRIPT))["table_row"]((*values, "", "", "", ""))
        lines = [
            format_row("TIME (LOCAL)", "PID", "PPID", "DELAY (ms)", "EXECUTABLE"),
            format_row("18:56:53.253", 39715, 39714, "124.7", "/usr/bin/sleep"),
            format_row("18:56:54.001", 1, 12345678, "10001.2", "/usr/bin/true"),
        ]
        positions = [[i for i, char in enumerate(line) if char == "|"] for line in lines]
        self.assertEqual(positions[0], positions[1])
        self.assertEqual(positions[0], positions[2])

    def test_live_cursor_filter_and_read_only(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "journal.sqlite3"
            with sqlite3.connect(path) as database:
                database.execute(
                    "CREATE TABLE local_events (sequence INTEGER PRIMARY KEY, payload TEXT)"
                )
                self.insert(database, 1, 111, "/usr/bin/sleep")
            process = subprocess.Popen(
                [sys.executable, str(SCRIPT), "--database", str(path),
                 "--exe", "sleep", "--duration", "1"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                ready = ""
                for _ in range(5):
                    ready = process.stdout.readline()
                    if "READY" in ready or not ready:
                        break
                self.assertIn("READY", ready)
                with sqlite3.connect(path) as database:
                    self.insert(database, 2, 222, "/usr/bin/other")
                    self.insert(database, 3, 333, "/usr/bin/sleep")
                    database.execute("INSERT INTO local_events VALUES (?, ?)", (4, json.dumps({
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "event_type": "network.listener_opened", "source": "network_collector",
                        "data": {"pid": 333, "local_ip": "127.0.0.1",
                                 "local_port": 8080, "protocol": "tcp"},
                    })))
                output, error = process.communicate(timeout=5)
                self.assertEqual(process.returncode, 0, error)
                self.assertIn("333", output)
                self.assertNotIn("111", output)
                self.assertNotIn("222", output)
                self.assertEqual(output.count("/usr/bin/sleep"), 1)
                self.assertIn("LISTEN OPEN", output)
                self.assertIn("127.0.0.1", output)
                self.assertIn("TCP listener seen: 8080", output)
                with sqlite3.connect(path) as database:
                    self.assertEqual(database.execute(
                        "SELECT COUNT(*) FROM local_events"
                    ).fetchone()[0], 4)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate()

    def test_missing_database_is_not_created(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "missing.sqlite3"
            result = subprocess.run(
                [sys.executable, str(SCRIPT), "--database", str(path)],
                capture_output=True, text=True, timeout=5,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(path.exists())

    @staticmethod
    def insert(database, sequence, pid, executable):
        payload = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source": "process_ebpf", "event_type": "process.exec_observed",
            "data": {"pid": pid, "ppid": 10, "executable": executable},
        }
        database.execute("INSERT INTO local_events VALUES (?, ?)",
                         (sequence, json.dumps(payload)))


if __name__ == "__main__":
    unittest.main()
