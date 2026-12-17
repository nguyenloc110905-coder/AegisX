"""Record a test-only fixture correction; product files remain byte-identical."""
import difflib
import hashlib
import json
from pathlib import Path

LAB=Path(__file__).resolve().parents[1]


def main():
    folder=LAB/"mon-hoc/candidate"
    manifest=folder/"manifest.json"
    previous=json.loads(manifest.read_text())
    archive=folder/"manifest-v1.json"
    if archive.exists(): raise SystemExit("Fixture upgrade already recorded")
    archive.write_bytes(manifest.read_bytes())
    (folder/"course-fixes-v1.patch").write_bytes((folder/"course-fixes.patch").read_bytes())
    source=Path(previous["source"])
    name="apps/api/tests/services/test_behavior.py"
    path=source/name
    old='    assert len(incident.candidates) == 1\n'
    new='    await session.refresh(incident, attribute_names=["candidates"])\n'+old
    before=path.read_text()
    assert before.count(old) == 1
    path.write_text(before.replace(old,new))
    previous["test_revision"]="v2: explicit await refresh before reading async ORM relationship"
    previous["previous_manifest_sha256"]=hashlib.sha256(archive.read_bytes()).hexdigest()
    previous["changes"].append({"path":name,"reason":"TEST-011: async assertion must eagerly refresh candidates; preserve len==1 oracle", "old":old,"new":new})
    for item in previous["files"]:
        actual=hashlib.sha256((source/item["path"]).read_bytes()).hexdigest()
        if item["path"] != name: assert actual == item["sha256"],item["path"]
        item["sha256"]=actual
    manifest.write_text(json.dumps(previous,indent=2),encoding="utf-8")
    (source.parent/"manifest.json").write_bytes(manifest.read_bytes())
    patch=(folder/"course-fixes.patch").read_text()
    patch += "".join(difflib.unified_diff(before.splitlines(True),path.read_text().splitlines(True),fromfile="a/"+name,tofile="b/"+name))
    (folder/"course-fixes.patch").write_text(patch)
    print("Fixture-only revision recorded; product files unchanged")


if __name__ == "__main__":main()
