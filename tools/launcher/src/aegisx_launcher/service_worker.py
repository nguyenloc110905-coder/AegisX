"""Fixed user-service worker. No dependency installation or privilege escalation."""

import argparse
import os
import signal
import sys
from collections.abc import Sequence
from pathlib import Path
from types import FrameType

from aegisx_launcher.project import ProjectDiscoveryError, select_env_file
from aegisx_launcher.runtime import AegisXRuntime
from aegisx_launcher.state import LauncherState, LauncherStateError


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    arguments = parser.parse_args(argv)
    if os.getuid() == 0 or os.getuid() != os.geteuid() or not arguments.root.is_absolute():
        print(
            "[failed] background worker requires an ordinary user and absolute checkout",
            file=sys.stderr,
        )
        return 1
    stopping = False

    def stop(_signal: int, _frame: FrameType | None) -> None:
        nonlocal stopping
        stopping = True
        raise KeyboardInterrupt

    old_term, old_int = signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGINT)
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        root = arguments.root
        with LauncherState.default():
            AegisXRuntime(root, select_env_file(root)).run(prepared=True)
        return 0 if stopping else 1
    except KeyboardInterrupt:
        return 0 if stopping else 1
    except (OSError, ProjectDiscoveryError, LauncherStateError):
        print("[failed] background worker configuration/state unavailable", file=sys.stderr)
        return 1
    finally:
        signal.signal(signal.SIGTERM, old_term)
        signal.signal(signal.SIGINT, old_int)


if __name__ == "__main__":
    raise SystemExit(main())
