"""Delegate read commands without stack startup, dependency sync or log capture."""

import os
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

COMMANDS = (
    "status",
    "devices",
    "events",
    "detections",
    "candidates",
    "incidents",
    "show",
    "watch",
    "live",
    "scan",
    "scan-watch",
    "scan-watch-enable",
    "scan-watch-disable",
    "fd-summary",
    # AegisX Protect product commands (apps/api/src/aegisx_api/protect).
    "on",
    "off",
    "toggle",
    "try",
    "protect",
    "protect-enable",
    "protect-disable",
    "protect-status",
    "protect-config",
    "scan-procs",
    "scan-downloads",
    "alerts",
    "quarantine",
    "frozen",
    "thaw",
    "trust",
)


def run_operator(root: Path, env_file: Path, argv: Sequence[str]) -> int:
    interpreter = root / "apps/api/.venv/bin/python"
    if not interpreter.is_file() or not os.access(interpreter, os.X_OK):
        print("[failed] Prepare the API environment: uv sync --project apps/api", file=sys.stderr)
        return 1
    try:
        # Preserve lexical venv path and inherit streams: watch must never be captured.
        return subprocess.call(  # noqa: S603 - fixed module, argument vector, no shell
            (
                str(interpreter),
                "-I",
                "-B",
                "-m",
                "aegisx_api.operator.cli",
                "--env-file",
                str(env_file),
                *argv,
            ),
            cwd=root,
        )
    except KeyboardInterrupt:
        return 130
    except OSError:
        print(
            "[failed] Prepared operator environment is unavailable; run uv sync --project apps/api",
            file=sys.stderr,
        )
        return 1
