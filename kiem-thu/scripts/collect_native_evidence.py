"""Export whitelisted proof/results/source files, excluding connection secrets."""
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import subprocess
import tarfile
from urllib.parse import unquote, urlsplit

LAB = Path(__file__).resolve().parents[1]
ROOT = LAB.parent


def main():
    assert os.getuid() != 0
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    name = "NATIVE-VM-EVIDENCE-" + stamp
    target = Path.home() / (name + ".tar.gz")
    url = (LAB / "work/postgres/url.txt").read_text().strip()
    password = unquote(urlsplit(url).password or "").encode()
    assert len(password) >= 20
    files = {}
    for path in (LAB / "results").rglob("*"):
        if path.is_file():
            files["results/" + str(path.relative_to(LAB / "results"))] = path
    for directory, label in [(Path.home() / "native-reports", "native-reports"),
                             (Path.home() / "native-build-logs", "native-build-logs")]:
        for path in directory.rglob("*"):
            if path.is_file():
                files[label + "/" + str(path.relative_to(directory))] = path
    for path in (LAB / "work").glob("native-*.json"):
        files["work/" + path.name] = path
    for path in (LAB / "work/native-session-history").glob("*.json"):
        files["work/native-session-history/" + path.name] = path
    manifest = json.loads((LAB / "baseline/source-manifest.json").read_text())
    for entry in manifest["files"]:
        files["snapshot/" + entry["path"]] = ROOT / entry["path"]
    for directory in ("scripts", "tests-course", "tests-closure", "tests-independent", "baseline"):
        for path in (LAB / directory).rglob("*"):
            if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc":
                files["snapshot/kiem-thu/" + str(path.relative_to(LAB))] = path
    metadata = {"platform": platform.platform(), "uid": os.getuid(), "utc": stamp,
                "machine_id": Path("/etc/machine-id").read_text().strip(),
                "pid_max": Path("/proc/sys/kernel/pid_max").read_text().strip()}
    vendor = Path("/usr/lib/systemd/user/service.d/10-timeout-abort.conf")
    metadata["vendor_sha256"] = hashlib.sha256(vendor.read_bytes()).hexdigest()
    metadata["helpers"] = {}
    helpers = [Path("/usr/libexec/aegisx/aegisx-ebpf-helper"), *Path("/opt/aegisx-provenance-lab").glob("*helper"),
               Path("/opt/aegisx-provenance-lab/provenance-native-test")]
    for helper in helpers:
        if helper.is_file():
            info = helper.stat()
            metadata["helpers"][str(helper)] = {"uid": info.st_uid, "mode": oct(info.st_mode & 0o7777),
                "sha256": hashlib.sha256(helper.read_bytes()).hexdigest(),
                "capability_hex": os.getxattr(helper, "security.capability").hex()}
    for command in [["systemd-detect-virt", "--vm"], ["findmnt", "-n", "-o", "FSTYPE", "/"],
                    ["rpm", "-q", "postgresql-server", "rust", "cargo", "clang", "bpftool"]]:
        result = subprocess.run(command, capture_output=True, text=True, check=True)
        metadata[" ".join(command)] = result.stdout.strip()
    records = {}
    with tarfile.open(target, "w:gz") as archive:
        def add(relative, data):
            assert password not in data, "Refuse to export a file containing the private database password: " + relative
            records[relative] = hashlib.sha256(data).hexdigest()
            entry = tarfile.TarInfo(name + "/" + relative)
            entry.size, entry.mode = len(data), 0o644
            archive.addfile(entry, io.BytesIO(data))

        for relative, path in sorted(files.items()):
            add(relative, path.read_bytes())
        add("VM-METADATA.json", json.dumps(metadata, indent=2).encode())
        add("FILE-SHA256.json", json.dumps(records, indent=2).encode())
    target.chmod(0o600)
    print(json.dumps({"archive": str(target), "directory": name, "files": len(records),
                      "bytes": target.stat().st_size, "sha256": hashlib.sha256(target.read_bytes()).hexdigest()}, indent=2))


if __name__ == "__main__":
    main()
