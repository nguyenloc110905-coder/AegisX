"""Dedicated decision dispatcher: evaluate writes audit; show only inspects."""

import os
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path


def run_decision(root: Path, env_file: Path, argv: Sequence[str]) -> int:
    interpreter = root / "apps/api/.venv/bin/python"
    if not interpreter.is_file() or not os.access(interpreter, os.X_OK):
        print("[failed] Prepare the API environment: uv sync --project apps/api", file=sys.stderr)
        return 1
    try:
        return subprocess.call(  # noqa: S603 - fixed module, inherited streams, no shell
            (
                str(interpreter),
                "-I",
                "-B",
                "-m",
                "aegisx_api.decision.cli",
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
            "[failed] Prepared decision environment unavailable; run uv sync --project apps/api",
            file=sys.stderr,
        )
        return 1
