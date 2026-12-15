"""Record or verify SHA-256 of report evidence; never execute application tests."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys


LAB = Path(__file__).resolve().parents[1]
DOSSIER = LAB / "ho-so"


def digest(path):
    checksum = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            checksum.update(chunk)
    return checksum.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("create", help="Create a new dated manifest outside ho-so")
    verify = sub.add_parser("verify", help="Verify files listed in an existing manifest")
    verify.add_argument("manifest", type=Path)
    args = parser.parse_args()
    if args.action == "create":
        now = datetime.now(timezone.utc)
        entries = []
        for path in sorted(DOSSIER.rglob("*")):
            if path.is_symlink():
                raise SystemExit(f"Refusing symbolic link: {path}")
            if path.is_file():
                entries.append({"path": path.relative_to(LAB).as_posix(),
                                "bytes": path.stat().st_size, "sha256": digest(path)})
        if not entries:
            raise SystemExit("No dossier files found")
        target = LAB / "baseline" / ("evidence-manifest-" + now.strftime("%Y%m%dT%H%M%S.%fZ") + ".json")
        payload = {"created_utc": now.isoformat(), "algorithm": "sha256",
                   "scope": "Files in kiem-thu/ho-so at creation time; no test execution",
                   "files": entries}
        with target.open("x", encoding="utf-8") as stream:
            json.dump(payload, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
        print(f"Recorded {len(entries)} files: {target}")
        return 0

    payload = json.loads(args.manifest.read_text(encoding="utf-8"))
    failures = []
    lab_root = LAB.resolve()
    for entry in payload["files"]:
        path = (LAB / entry["path"]).resolve()
        if not path.is_relative_to(lab_root):
            failures.append(f"OUTSIDE_LAB {entry['path']}")
        elif not path.is_file():
            failures.append(f"MISSING {entry['path']}")
        elif path.stat().st_size != entry["bytes"] or digest(path) != entry["sha256"]:
            failures.append(f"CHANGED {entry['path']}")
    for failure in failures:
        print(failure)
    print(f"Checked {len(payload['files'])} recorded files; discrepancies={len(failures)}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
