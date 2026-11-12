"""Bounded userspace oracle; not an AegisX collector or malware detector."""

import argparse
import errno
import json
import mmap
import os
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any


def run_oracle() -> dict[str, Any]:
    cases: list[dict[str, Any]] = []

    def capture(operation: str, action: Callable[[], dict[str, Any]]) -> None:
        begin = time.monotonic_ns()
        result = action()
        cases.append(
            {
                "operation": operation,
                "begin_monotonic_ns": begin,
                "end_monotonic_ns": time.monotonic_ns(),
                **result,
            }
        )

    # No caller-selected targets, recursive traversal or external payloads.
    with tempfile.TemporaryDirectory(prefix="aegisx-file-oracle-") as scratch:
        path = Path(scratch) / "dummy.bin"
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)

        def write_result(count: int, expected: bytes) -> dict[str, Any]:
            stat = os.fstat(fd)
            return {
                "returned_bytes": count,
                "size_after": stat.st_size,
                "userspace_device": stat.st_dev,
                "userspace_inode": stat.st_ino,
                "verified": path.read_bytes() == expected,
            }

        try:
            capture(
                "write", lambda: write_result(os.write(fd, b"ABCDEFGH"), b"ABCDEFGH")
            )
            capture(
                "pwrite",
                lambda: write_result(
                    os.pwrite(fd, b"IJKL", 8),
                    b"ABCDEFGHIJKL",
                ),
            )
            # pwrite did not advance the shared file offset.
            os.lseek(fd, 0, os.SEEK_END)
            capture(
                "writev",
                lambda: write_result(
                    os.writev(fd, [b"MN", b"OPQR"]),
                    b"ABCDEFGHIJKLMNOPQR",
                ),
            )

            def rejected_write() -> dict[str, Any]:
                readonly = os.open(path, os.O_RDONLY)
                try:
                    try:
                        os.write(readonly, b"NEVER-WRITTEN")
                    except OSError as error:
                        return {
                            "errno": error.errno,
                            "size_after": path.stat().st_size,
                            "verified": error.errno == errno.EBADF
                            and path.read_bytes() == b"ABCDEFGHIJKLMNOPQR",
                        }
                    raise RuntimeError(
                        "read-only descriptor unexpectedly accepted a write"
                    )
                finally:
                    os.close(readonly)

            capture("rejected_write", rejected_write)

            def rename() -> dict[str, Any]:
                nonlocal path
                old = path
                path = old.with_name("renamed.bin")
                os.rename(old, path)
                return {
                    "old_path_exists": old.exists(),
                    "new_path_exists": path.exists(),
                    "verified": not old.exists()
                    and path.read_bytes() == b"ABCDEFGHIJKLMNOPQR",
                }

            capture("rename", rename)

            def truncate() -> dict[str, Any]:
                os.ftruncate(fd, 4)
                return {
                    "size_after": os.fstat(fd).st_size,
                    "verified": path.read_bytes() == b"ABCD",
                }

            capture("truncate", truncate)

            def mapped_write() -> dict[str, Any]:
                with mmap.mmap(fd, 4, access=mmap.ACCESS_WRITE) as mapped:
                    mapped[:] = b"WXYZ"
                    mapped.flush()
                return {
                    "size_after": os.fstat(fd).st_size,
                    "verified": path.read_bytes() == b"WXYZ",
                }

            capture("mmap", mapped_write)
        finally:
            os.close(fd)

    return {
        "schema_version": 1,
        "kind": "userspace_file_operation_oracle",
        "collector_verified": False,
        "actor_pid": os.getpid(),
        "scratch_directory": scratch,
        "scratch_removed": not Path(scratch).exists(),
        "cases": cases,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()  # Reject all target/custom workload options before any I/O.
    report = run_oracle()
    print(json.dumps(report, sort_keys=True))
    return (
        0
        if report["scratch_removed"] and all(c["verified"] for c in report["cases"])
        else 1
    )


if __name__ == "__main__":
    raise SystemExit(main())
