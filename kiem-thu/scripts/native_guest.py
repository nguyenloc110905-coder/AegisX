"""Pinned-key SSH/SCP and minimal source transfer for the disposable native VM."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import secrets
import pty
import select
import termios
import time

LAB = Path(__file__).resolve().parents[1]
PRIVATE = Path.home() / "aegisx-native-lab"


def options(scp=False):
    return ["-P" if scp else "-p", "22281", "-i", str(PRIVATE / "admin-key"),
            "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + str(PRIVATE / "known_hosts"),
            "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10"]


def ssh(user, command, **kwargs):
    return subprocess.run(["ssh", *options(), user + "@127.0.0.1", command], **kwargs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["ssh", "upload", "download", "pack", "bootstrap", "database", "test", "stage", "stage-rust", "cleanup"])
    parser.add_argument("values", nargs="*")
    parser.add_argument("--admin", action="store_true")
    args = parser.parse_args()
    assert os.getuid() != 0
    user = "root" if args.admin else "aegisxlab"
    if args.action == "test":
        assert len(args.values) == 1 and args.values[0] in {"agent", "launcher"}
        suite = args.values[0]
        password = (PRIVATE / "tester-password").read_bytes()
        command = ("sudo -p AEGISX_PAM: -v && cd /home/aegisxlab/source && exec python3 -B "
                   "kiem-thu/scripts/run_native_strict_guest.py " + suite + (" --new" if suite == "agent" else ""))
        master, slave = pty.openpty()
        attrs = termios.tcgetattr(slave)
        attrs[3] &= ~termios.ECHO
        termios.tcsetattr(slave, termios.TCSANOW, attrs)
        child = subprocess.Popen(["ssh", "-tt", *options(), "aegisxlab@127.0.0.1", command],
                                 stdin=slave, stdout=slave, stderr=slave)
        os.close(slave)
        prompt = b""
        submitted = False
        started = time.monotonic()
        with (LAB / f"work/native-vm/test-{suite}.log").open("ab") as log:
            while True:
                readable, _, _ = select.select([master], [], [], 1)
                if readable:
                    try:
                        data = os.read(master, 65536)
                    except OSError:
                        break
                    if not data:
                        break
                    prompt = (prompt + data)[-4096:]
                    if b"AEGISX_PAM:" in prompt and not submitted:
                        # External harness authenticates the disposable account;
                        # pytest itself never handles a password or sudo policy.
                        os.write(master, password + b"\n")
                        submitted = True
                    safe = data.replace(password, b"[REDACTED]")
                    log.write(safe)
                    log.flush()
                    print(safe.decode(errors="replace"), end="", flush=True)
                if child.poll() is not None and not readable:
                    break
                if not submitted and time.monotonic() - started > 45:
                    child.terminate()
                    raise RuntimeError("PAM prompt deadline exceeded")
        os.close(master)
        raise SystemExit(child.wait(timeout=15))
    if args.action in {"bootstrap", "stage", "stage-rust", "cleanup"}:
        script_name = {"bootstrap": "bootstrap_native_guest.sh", "stage": "stage_native_helpers.sh",
                       "stage-rust": "stage_native_rust_test.sh", "cleanup": "cleanup_native_guest.sh"}[args.action]
        command = (LAB / "scripts" / script_name).read_text().replace("\r\n", "\n")
        raise SystemExit(ssh("root", "bash -s", input=command, text=True).returncode)
    if args.action == "database":
        secret_file = PRIVATE / "database-password"
        assert not secret_file.exists(), "Database provisioning is one-time; inspect existing state"
        password = secrets.token_urlsafe(32)
        secret_file.write_text(password)
        secret_file.chmod(0o600)
        sql = (f"CREATE ROLE aegisx_native LOGIN CREATEDB PASSWORD '{password}';\n"
               "CREATE DATABASE aegisx_test OWNER aegisx_native;\n"
               "CREATE DATABASE aegisx_native_test OWNER aegisx_native;\n")
        result = ssh("root", "runuser -u postgres -- psql -v ON_ERROR_STOP=1", input=sql,
                     capture_output=True, text=True)
        if result.returncode:
            raise SystemExit(result.stderr.replace(password, "[REDACTED]"))
        url = f"postgresql+asyncpg://aegisx_native:{password}@127.0.0.1:5432/aegisx_test"
        command = "umask 077; mkdir -p /home/aegisxlab/source/kiem-thu/work/postgres; cat > /home/aegisxlab/source/kiem-thu/work/postgres/url.txt"
        result = ssh("aegisxlab", command, input=url, text=True)
        assert result.returncode == 0
        print("Dedicated guest test databases created; connection secret remains private")
        return
    if args.action == "ssh":
        raise SystemExit(ssh(user, " ".join(args.values)).returncode)
    if args.action == "pack":
        entries = json.loads((LAB / "baseline/source-manifest.json").read_text())["files"]
        files = {entry["path"]: 0o755 if entry["executable"] else 0o644 for entry in entries}
        for directory in ["scripts", "tests-course", "tests-closure", "tests-independent", "baseline"]:
            for path in (LAB / directory).rglob("*"):
                if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc":
                    files[str(path.relative_to(LAB.parent))] = 0o644
        dest = PRIVATE / "source.tar.gz"
        manifest = {}
        with tarfile.open(dest, "w:gz") as archive:
            for name, mode in sorted(files.items()):
                data = (LAB.parent / name).read_bytes()
                if b"\0" not in data:
                    try:
                        data.decode("utf-8")
                        data = data.replace(b"\r\n", b"\n")
                    except UnicodeDecodeError:
                        pass
                entry = tarfile.TarInfo(name)
                entry.size, entry.mode = len(data), mode
                archive.addfile(entry, io.BytesIO(data))
                manifest[name] = hashlib.sha256(data).hexdigest()
        (LAB / "work/native-vm/transfer-manifest.json").write_text(json.dumps(manifest, indent=2))
        print("Packed", len(files), "files", dest.stat().st_size, "bytes; no database or SSH secrets included")
        return
    assert len(args.values) == 2
    source, destination = args.values
    if args.action == "upload":
        destination = user + "@127.0.0.1:" + destination
    else:
        source = user + "@127.0.0.1:" + source
    raise SystemExit(subprocess.run(["scp", *options(True), source, destination]).returncode)


if __name__ == "__main__":
    main()
