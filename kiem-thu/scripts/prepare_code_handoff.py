"""Export and verify the exact tested candidate; never modify original source."""
import ast
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import zipfile
from workspace import linux_bytes

LAB = Path(__file__).resolve().parents[1]
ROOT = LAB.parent
COURSE = LAB / "mon-hoc"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    baseline = json.loads((LAB / "baseline/source-manifest.json").read_text(encoding="utf-8"))
    manifest_path = COURSE / "candidate/manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    patch = COURSE / "candidate/course-fixes.patch"
    output = COURSE / "candidate/AEGISX-CANDIDATE-RC1.zip"
    if output.exists():
        raise SystemExit("Release exists; choose a new revision instead of overwriting")
    if manifest["base_commit"] != baseline["commit"]:
        raise SystemExit("Base commit mismatch")
    for item in baseline["files"]:
        if sha((ROOT / item["path"]).read_bytes()) != item["sha256"]:
            raise SystemExit("Original baseline changed: " + item["path"])
    raw = subprocess.check_output(["git", "archive", "--format=zip", baseline["commit"]], cwd=ROOT)
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        contents = {item["path"]: linux_bytes(archive.read(item["path"]))
                    for item in baseline["files"]}
    for item in baseline["files"]:
        if sha(contents[item["path"]]) != item["linux_sha256"]:
            raise SystemExit("Archive baseline mismatch: " + item["path"])
    # Apply the delivered patch itself, rather than only replaying replacement anchors.
    with tempfile.TemporaryDirectory(prefix="aegisx-candidate-") as temp:
        directory = Path(temp)
        for name, content in contents.items():
            target = directory / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
        patch_bytes = linux_bytes(patch.read_bytes())
        subprocess.run(["git", "-c", "core.autocrlf=false", "apply", "--check", "-"],
                       input=patch_bytes, cwd=directory, check=True, capture_output=True)
        subprocess.run(["git", "-c", "core.autocrlf=false", "apply", "-"],
                       input=patch_bytes, cwd=directory, check=True, capture_output=True)
        expected = {item["path"]: item["sha256"] for item in manifest["files"]}
        if set(contents) != set(expected):
            raise SystemExit("Candidate file inventory mismatch")
        contents = {name: (directory / name).read_bytes() for name in expected}
        for name, data in contents.items():
            if sha(data) != expected[name]:
                raise SystemExit("Patched candidate mismatch: " + name)
            if name.endswith(".py"):
                ast.parse(data, filename=name)
    executable = {item["path"]: item["executable"] for item in baseline["files"]}
    with zipfile.ZipFile(output, "x", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in sorted(contents.items()):
            info = zipfile.ZipInfo("source/" + name, date_time=(2026, 12, 17, 0, 0, 0))
            info.create_system = 3
            info.external_attr = (0o100755 if executable[name] else 0o100644) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, data)
        archive.writestr("candidate-manifest.json", manifest_path.read_bytes())
        archive.writestr("course-fixes.patch", patch_bytes)
    with zipfile.ZipFile(output) as archive:
        assert archive.testzip() is None
        for name, digest in expected.items():
            assert sha(archive.read("source/" + name)) == digest, name
    result = {
        "prepared_utc": datetime.now(timezone.utc).isoformat(),
        "status": "PREPARED_RC1_NOT_CLEAN_MACHINE_VALIDATED",
        "base_commit": baseline["commit"],
        "candidate_manifest_sha256": sha(manifest_path.read_bytes()),
        "patch_sha256": sha(patch.read_bytes()),
        "archive_patch_sha256": sha(patch_bytes),
        "patch_line_endings": "Archive patch is LF, matching Linux source; original patch retained as-is",
        "archive": output.name, "archive_sha256": sha(output.read_bytes()),
        "verified_candidate_files": len(expected), "original_baseline_unchanged": True,
        "delivered_patch_applies_to_clean_base": True, "python_ast": "PASS",
        "verification_note": "Static reconstruction and hash checks; not a new test execution or clean-machine run",
        "supplemental_tests": ["kiem-thu/tests-course", "kiem-thu/tests-independent"],
        "runbook": "../CHAY-LAI-DOT-HOAN-THIEN.md",
        "remaining": ["Fresh environment dependency installation and Unit/Integration execution",
                      "Re-run five layers on the final submission environment",
                      "Branch coverage remains below 90%; native SKIPs remain separate"],
    }
    (COURSE / "candidate/release-readiness.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, ensure_ascii=True, indent=2))


if __name__ == "__main__":
    main()
