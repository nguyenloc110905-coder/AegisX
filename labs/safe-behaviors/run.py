"""Harmless Linux fixtures, not attacks or an AegisX detection verifier."""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import UTC, datetime

EXPECTED = {
    "normal": [],
    "temp": ["EXEC_TEMP_PATH"],
    "fd-linked": ["EXEC_FD_PATH"],
    "fd-unlinked": ["EXEC_FD_PATH", "EXEC_ZERO_LINK_FILE"],
    "listener": ["LISTENER_OPENED"],
}

# Only a fixed harmless binary is executed. No shell, network payload or user command.
EXEC_CHILD = """
import os, sys
case, path = sys.argv[1:]
if case.startswith('fd-'):
    fd = os.open(path, os.O_RDONLY)
    os.set_inheritable(fd, True)
    if case == 'fd-unlinked':
        os.unlink(path)
    path = '/proc/self/fd/' + str(fd)
os.execve(path, [path], os.environ)
"""

LISTENER_CHILD = """
import json, socket, sys, time
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
    sock.bind(('127.0.0.1', 0))
    sock.listen(1)
    print(json.dumps({'phase': 'listening', 'address': '127.0.0.1',
                      'port': sock.getsockname()[1]}), flush=True)
    time.sleep(int(sys.argv[1]))
"""


def emit(**fields):
    print(
        json.dumps({"timestamp_utc": datetime.now(UTC).isoformat(), **fields}),
        flush=True,
    )


def duration(value):
    number = int(value)
    if not 1 <= number <= 120:
        raise argparse.ArgumentTypeError("seconds must be between 1 and 120")
    return number


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=EXPECTED)
    parser.add_argument(
        "--seconds",
        type=duration,
        default=70,
        help="listener lifetime, 1..120 seconds (default 70)",
    )
    args = parser.parse_args()
    if sys.platform != "linux" or os.geteuid() == 0:
        parser.exit(2, "Run on Linux as your ordinary user, without sudo.\n")
    if not os.path.isfile("/usr/bin/true"):
        parser.exit(2, "Required harmless binary /usr/bin/true is unavailable.\n")

    # A unique private directory; cleanup touches only this fixture's files.
    with tempfile.TemporaryDirectory(prefix="aegisx-safe-", dir="/tmp") as scratch:
        target = "/usr/bin/true"
        if args.case in {"temp", "fd-unlinked"}:
            target = scratch + "/harmless-true"
            shutil.copyfile("/usr/bin/true", target)
            os.chmod(target, 0o700)
        argv = [sys.executable, "-I", "-B", "-c", EXEC_CHILD, args.case, target]
        if args.case == "listener":
            argv = [sys.executable, "-I", "-B", "-c", LISTENER_CHILD, str(args.seconds)]
        started = datetime.now(UTC).isoformat()
        child = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            emit(
                phase="started",
                case=args.case,
                started_at=started,
                target_pid=child.pid,
                uid=os.getuid(),
                boot_id=open_boot_id(),
                scratch_directory=scratch,
                expected_rules=EXPECTED[args.case],
                detection_verified=False,
            )
            # Listener child flushes exactly one small line before sleeping.
            if args.case == "listener":
                line = child.stdout.readline()
                if line:
                    emit(target_pid=child.pid, **json.loads(line))
            _, stderr = child.communicate(
                timeout=args.seconds + 5 if args.case == "listener" else 5
            )
            emit(
                phase="finished",
                case=args.case,
                target_pid=child.pid,
                returncode=child.returncode,
                detection_verified=False,
            )
            if stderr:
                print(stderr, file=sys.stderr, end="")
            return child.returncode
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()
            child.stdout.close()
            child.stderr.close()


def open_boot_id():
    with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as stream:
        return stream.read().strip()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
