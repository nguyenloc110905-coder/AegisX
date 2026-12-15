"""Read-only baseline verification; isolated copy and existing-test runner."""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import zipfile
from datetime import datetime, timezone


LAB = Path(__file__).resolve().parents[1]
ROOT = LAB.parent
MANIFEST = LAB / "baseline/source-manifest.json"
SUITES = {"launcher": "tools/launcher", "api": "apps/api", "agent": "apps/agent"}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def linux_bytes(content):
    if b"\0" not in content:
        try:
            content.decode("utf-8")
        except UnicodeDecodeError:
            pass
        else:
            return content.replace(b"\r\n", b"\n")
    return content


def verify(root, manifest, canonical=False):
    failures = []
    for item in manifest["files"]:
        path = root / item["path"]
        expected = item["linux_sha256"] if canonical else item["sha256"]
        if not path.is_file() or digest(path) != expected:
            failures.append(item["path"])
    if failures:
        raise SystemExit("Baseline mismatch:\n" + "\n".join(failures))
    print(f"Verified {len(manifest['files'])} files; SHA-256 matches baseline.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["verify", "prepare", "run"])
    parser.add_argument("--destination", type=Path, default=LAB / "work")
    parser.add_argument("--suite", choices=SUITES, default="launcher")
    parser.add_argument("--collect-only", action="store_true")
    args = parser.parse_args()
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    if args.action == "verify":
        verify(ROOT, manifest)
        return 0
    destination = args.destination.expanduser().resolve()
    if destination == ROOT or destination in ROOT.parents:
        raise SystemExit("Destination cannot be the original project or its ancestor.")
    if destination.is_relative_to(ROOT) and not destination.is_relative_to(LAB / "work"):
        raise SystemExit("Inside the original project, only kiem-thu/work is allowed.")
    source = destination / "source"
    if args.action == "prepare":
        verify(ROOT, manifest)
        archive = subprocess.check_output(
            ["git", "archive", "--format=zip", manifest["commit"]], cwd=ROOT
        )
        destination.mkdir(parents=True, exist_ok=False)
        with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
            for item in manifest["files"]:
                target = source / item["path"]
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(linux_bytes(bundle.read(item["path"])))
                target.chmod(0o755 if item["executable"] else 0o644)
        verify(source, manifest, canonical=True)
        shutil.copyfile(MANIFEST, destination / "source-manifest.json")
        print(f"Prepared: {source}")
        return 0
    if platform.system() != "Linux":
        raise SystemExit("Run existing Linux tests inside Ubuntu/WSL2.")
    if not (destination / "source-manifest.json").is_file():
        raise SystemExit("Run prepare first, using a new destination.")
    verify(source, manifest, canonical=True)
    uv = shutil.which("uv")
    if not uv:
        raise SystemExit("uv not found. Follow WSL2.md first.")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    result = destination / "results" / f"{stamp}-{args.suite}"
    result.mkdir(parents=True)
    project = SUITES[args.suite]
    command = [uv, "run", "--frozen", "--all-groups", "--project", project,
               "pytest", project + "/tests", "--junitxml=" + str(result / "junit.xml")]
    if args.collect_only:
        command.append("--collect-only")
    metadata = {"commit": manifest["commit"], "utc": stamp,
                "platform": platform.platform(), "kernel": platform.release(),
                "python_runner": sys.version, "command": command, "cwd": str(source),
                "collect_only": args.collect_only, "status": "started"}
    metadata["uv_version"] = subprocess.check_output([uv, "--version"], text=True).strip()
    report = result / "run.json"
    report.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    print("Running:", " ".join(command), flush=True)
    print(f"Log: {result / 'console.log'}", flush=True)
    environment = os.environ.copy()
    environment.pop("VIRTUAL_ENV", None)
    environment["UV_PROJECT_ENVIRONMENT"] = str(source / project / ".venv")
    environment["UV_CACHE_DIR"] = str(destination / "cache" / "uv")
    with (result / "console.log").open("w", encoding="utf-8") as log:
        completed = subprocess.run(command, cwd=source, stdout=log,
                                   stderr=subprocess.STDOUT, env=environment, check=False)
    metadata.update(exit_code=completed.returncode, status="completed")
    report.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    print(f"Exit code: {completed.returncode}. Evidence: {result}")
    verify(ROOT, manifest)
    return completed.returncode


if __name__ == "__main__":
    sys.exit(main())
