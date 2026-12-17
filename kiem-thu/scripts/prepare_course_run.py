"""Prepare a transparent candidate snapshot, preserving original frozen evidence."""
from datetime import datetime, timezone
import difflib
import hashlib
import json
from pathlib import Path
import platform
import shutil

LAB = Path(__file__).resolve().parents[1]


def main():
    if platform.system() != "Linux":
        raise SystemExit("Run in Linux as the ordinary test user")
    baseline = Path.home() / "aegisx-baseline"
    candidate = Path.home() / "aegisx-course-20261215"
    source = candidate / "source"
    if candidate.exists():
        raise SystemExit("Candidate exists; refusing to overwrite")
    manifest = json.loads((LAB / "baseline/source-manifest.json").read_text(encoding="utf-8"))
    for item in manifest["files"]:
        original = baseline / "source" / item["path"]
        if hashlib.sha256(original.read_bytes()).hexdigest() != item["linux_sha256"]:
            raise SystemExit("Baseline mismatch: " + item["path"])
    for item in manifest["files"]:
        original = baseline / "source" / item["path"]
        target = source / item["path"]
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(original, target)
        target.chmod(0o755 if item["executable"] else 0o644)
    changes = [
        ("apps/api/tests/services/test_behavior.py", '    assert len(incident.candidates) == 1\n',
         '    await session.refresh(incident, attribute_names=["candidates"])\n    assert len(incident.candidates) == 1\n',
         "TEST-011: explicitly await ORM relationship loading; keep frozen-incident oracle unchanged"),
        ("apps/api/tests/integration/test_postgres_execution.py", '("medium", 20)', '("low", 20)',
         "QA-004: align integration oracle with severity policy 10..29=low"),
        ("apps/api/tests/integration/test_postgres_ingestion.py", 'listener_detection.severity == "low"',
         'listener_detection.severity == "informational"', "QA-005: align listener score 5 with policy 0..9=informational"),
        ("apps/api/src/aegisx_api/services/telemetry_ingestion.py", 'duplicates = len(existing_ids)', 'duplicates = 0',
         "QA-007: count each duplicate request item, including repeated pre-existing UUIDs"),
        ("apps/api/src/aegisx_api/services/telemetry_ingestion.py", '                if envelope.id not in existing_ids:\n                    duplicates += 1',
         '                duplicates += 1', "QA-007: per-item duplicate accounting"),
    ]
    records, originals = [], {}
    for name, old, new, reason in changes:
        path = source / name
        before = path.read_text(encoding="utf-8")
        originals.setdefault(name, before)
        if before.count(old) != 1:
            raise SystemExit(f"Expected unique patch anchor in {name}: {old}")
        path.write_text(before.replace(old, new), encoding="utf-8")
        records.append({"path": name, "reason": reason, "old": old, "new": new})
    patch = ""
    for name, before in originals.items():
        after = (source / name).read_text(encoding="utf-8")
        patch += "".join(difflib.unified_diff(before.splitlines(True), after.splitlines(True),
                                           fromfile="a/"+name, tofile="b/"+name))
    out = LAB / "mon-hoc" / "candidate"
    out.mkdir(parents=True, exist_ok=True)
    (out / "course-fixes.patch").write_text(patch, encoding="utf-8")
    info = {"base_commit": manifest["commit"], "created_utc": datetime.now(timezone.utc).isoformat(),
            "source": str(source), "changes": records,
            "contract": "severity follows existing central policy; duplicate count per request element; accepted+duplicates=N for valid batch",
            "files": [{"path": item["path"], "sha256": hashlib.sha256((source / item["path"]).read_bytes()).hexdigest()}
                      for item in manifest["files"]]}
    (out / "manifest.json").write_text(json.dumps(info, indent=2), encoding="utf-8")
    (candidate / "manifest.json").write_text(json.dumps(info, indent=2), encoding="utf-8")
    for project in ["apps/api", "apps/agent", "tools/launcher"]:
        (source/project/".venv").symlink_to(baseline/"source"/project/".venv", target_is_directory=True)
    print(source)


if __name__ == "__main__":
    main()
