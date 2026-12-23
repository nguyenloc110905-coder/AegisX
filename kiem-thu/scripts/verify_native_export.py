"""Safely unpack native evidence and compare executed Python files with this workspace."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path, PurePosixPath
import tarfile
from xml.etree import ElementTree as ET

LAB = Path(__file__).resolve().parents[1]
ROOT = LAB.parent


def digest(path, normalize=False):
    data = path.read_bytes()
    return hashlib.sha256(data.replace(b"\r\n", b"\n") if normalize else data).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--sha256", required=True)
    args = parser.parse_args()
    assert digest(args.archive) == args.sha256
    with tarfile.open(args.archive) as archive:
        members = archive.getmembers()
        names = [PurePosixPath(member.name) for member in members]
        assert members and len({member.name for member in members}) == len(members)
        assert all(member.isfile() for member in members)
        assert all(not name.is_absolute() and ".." not in name.parts and len(name.parts) > 1 for name in names)
        prefixes = {name.parts[0] for name in names}
        assert len(prefixes) == 1
        name = prefixes.pop()
        assert name.startswith("NATIVE-VM-EVIDENCE-")
        destination = LAB / "results" / name
        assert not destination.exists(), "Keep existing evidence immutable"
        archive.extractall(LAB / "results", filter="data")
    manifest = json.loads((destination / "FILE-SHA256.json").read_text())
    for relative, expected in manifest.items():
        assert digest(destination / relative) == expected, relative
    baseline = json.loads((destination / "snapshot/kiem-thu/baseline/source-manifest.json").read_text())
    for entry in baseline["files"]:
        relative = entry["path"]
        assert digest(ROOT / relative, True) == digest(destination / "snapshot" / relative, True), relative
    pointer = json.loads((destination / "work/native-final-gate.json").read_text())
    gate_dir = destination / "results" / PurePosixPath(pointer["directory"]).name
    gate = json.loads((gate_dir / "gate.json").read_text())
    closure = json.loads((gate_dir / "NATIVE-CLOSURE.json").read_text())
    assert pointer["accepted"] and gate["accepted"] and closure["accepted"]
    assert len(gate["runs"]) == 6 and len(set(gate["runs"])) == 6
    cases = []
    compared = set()
    for folder in gate["runs"]:
        run_dir = destination / "results" / PurePosixPath(folder).name
        run = json.loads((run_dir / "run.json").read_text())
        assert run["status"] == "COMPLETED" and run["pytest_exit_code"] == 0
        assert run["source_unchanged"] and run["test_source_unchanged"]
        source = PurePosixPath(run["source"])
        for relative, expected in run["source_files"].items():
            assert digest(ROOT / relative, True) == expected, relative
            assert digest(destination / "snapshot" / relative, True) == expected, relative
            compared.add(relative)
        expected_tests = set()
        for filename, expected in run["test_source_files"].items():
            relative = PurePosixPath(filename).relative_to(source).as_posix()
            assert digest(ROOT / relative, True) == expected, relative
            assert digest(destination / "snapshot" / relative, True) == expected, relative
            expected_tests.add(relative)
            compared.add(relative)
        arguments = run["command"][run["command"].index("pytest") + 1:]
        actual_tests = set()
        for target in arguments:
            if target.startswith("-"):
                break
            path = PurePosixPath(target)
            relative = path.relative_to(source) if path.is_absolute() else path
            local = ROOT / relative.as_posix()
            actual_tests.update(file.relative_to(ROOT).as_posix() for file in
                                (local.rglob("*.py") if local.is_dir() else [local]))
        assert actual_tests == expected_tests
        for case in ET.parse(run_dir / "junit.xml").getroot().iter("testcase"):
            assert all(case.find(tag) is None for tag in ("failure", "error", "skipped"))
            cases.append((run["suite"], case.get("classname"), case.get("name")))
    for suite, project in {"api": "apps/api", "agent": "apps/agent", "launcher": "tools/launcher"}.items():
        reference = next(json.loads((destination / "results" / PurePosixPath(folder).name / "run.json").read_text())
                         for folder in gate["runs"] if f"-{suite.upper()}-" in folder)
        assert {file.relative_to(ROOT).as_posix() for file in (ROOT / project / "src").rglob("*.py")} == set(reference["source_files"])
        assert not gate["suites"][suite]["issues"]
        assert gate["suites"][suite]["branch_percent"] > 90
    assert len(cases) == len(set(cases)) == sum(suite["tests"] for suite in gate["suites"].values())
    assert len(closure["tests"]) == 8 and all(case["status"] == "PASS" for case in closure["tests"])
    for filename, expected in closure["proof_report_hashes"].items():
        assert digest(destination / "native-reports" / PurePosixPath(closure["proof_reports"]).name / filename) == expected
    rust_dir = sorted((destination / "results").glob("RUST-NATIVE-*/results.json"))[-1].parent
    rust = json.loads((rust_dir / "results.json").read_text())
    assert rust["accepted"] and rust["native_included"]
    assert all(item["exit"] == 0 and item["counts"] and
               not any(item["counts"][key] for key in ("failed", "ignored", "filtered"))
               for item in rust["targets"])
    artifacts = [json.loads(line) for line in (destination / "native-build-logs/rust-test-artifacts.jsonl").read_text().splitlines()]
    assert {item["target"] for item in rust["targets"]} == {
        item["target"]["name"] for item in artifacts if item.get("reason") == "compiler-artifact"
        and item.get("executable") and item["profile"].get("test")}
    report = {"accepted": True, "utc": datetime.now(timezone.utc).isoformat(),
              "archive_sha256": args.sha256, "manifest_files_verified": len(manifest),
              "workspace_python_files_verified": len(compared), "unique_python_cases": len(cases),
              "baseline_workspace_files_verified": len(baseline["files"]),
              "rust_cases_passed": sum(item["counts"]["passed"] for item in rust["targets"]),
              "former_skips_passed": 8, "gate": str(gate_dir.relative_to(LAB)),
              "normalization": "CRLF to LF only"}
    (destination / "HOST-VERIFICATION.json").write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
