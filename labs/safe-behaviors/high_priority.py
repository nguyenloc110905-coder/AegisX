"""Bounded local socket-shell fixtures. The sink NEVER sends a shell command."""

import argparse
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path


def emit(**fields):
    print(
        json.dumps({"timestamp_utc": datetime.now(UTC).isoformat(), **fields}),
        flush=True,
    )


def seconds(value):
    number = int(value)
    if not 1 <= number <= 120:
        raise argparse.ArgumentTypeError("seconds must be in 1..120")
    return number


def argv(case, port):
    if case == "bash":
        # No startup files, no remote bytes, and an outer shell retained for the
        # existing snapshot observer. The sink is fixed loopback, never user input.
        script = (
            "HISTFILE=/dev/null; /bin/bash --noprofile --norc -i "
            f"> /dev/tcp/127.0.0.1/{port} 0<&1 2>&1; wait"
        )
        return ["/bin/bash", "--noprofile", "--norc", "-c", script]
    script = (
        "import socket,subprocess; s=socket.socket(); "
        f"s.connect(('127.0.0.1',{port})); "
        "subprocess.call(['/bin/sh'],stdin=s.fileno(),stdout=s.fileno(),stderr=s.fileno()); "
        "s.close()"
    )
    return [sys.executable, "-I", "-B", "-c", script]


def reap_group(child):
    if child.poll() is None:
        # start_new_session makes this group exclusively owned by our fixture.
        os.killpg(child.pid, signal.SIGTERM)
        try:
            child.wait(timeout=2)
        except subprocess.TimeoutExpired:
            os.killpg(child.pid, signal.SIGKILL)
            child.wait(timeout=2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=("bash", "python"))
    parser.add_argument("--seconds", type=seconds, default=75)
    args = parser.parse_args()
    if sys.platform != "linux" or os.geteuid() == 0:
        parser.exit(2, "Use a normal Linux user, never sudo.\n")
    if not Path("/bin/bash").is_file() or not Path("/bin/sh").is_file():
        parser.exit(2, "Required local shell unavailable.\n")
    child = None
    interrupted = False
    with (
        tempfile.TemporaryDirectory(
            prefix="aegisx-local-shell-", dir="/tmp"
        ) as scratch,
        socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener,
    ):
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(5)
        port = listener.getsockname()[1]
        try:
            child = subprocess.Popen(
                argv(args.case, port),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
                cwd=scratch,
                env={"PATH": "/usr/bin:/bin", "HOME": scratch, "HISTFILE": "/dev/null"},
            )
            emit(
                phase="started",
                case=args.case,
                target_pid=child.pid,
                address="127.0.0.1",
                port=port,
                scratch_directory=scratch,
                duration_seconds=args.seconds,
                detection_verified=False,
                note="Loopback sink sends zero bytes; no command is executed through the socket.",
            )
            connection, peer = listener.accept()
            with connection:
                if peer[0] != "127.0.0.1":
                    raise RuntimeError("non-loopback peer refused")
                emit(phase="connected", target_pid=child.pid, bytes_sent_to_shell=0)
                deadline = time.monotonic() + args.seconds
                while time.monotonic() < deadline:
                    if child.poll() is not None:
                        raise RuntimeError("fixture exited before observation window")
                    time.sleep(0.1)
                # Intentionally no send/sendall/write anywhere in the sink.
        except KeyboardInterrupt:
            interrupted = True
        finally:
            if child is not None:
                reap_group(child)
    emit(
        phase="cleaned_up",
        case=args.case,
        target_pid=child.pid if child is not None else None,
        bytes_sent_to_shell=0,
        detection_verified=False,
    )
    return 130 if interrupted else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, RuntimeError) as error:
        print(f"Safe fixture failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
