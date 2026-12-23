"""Run complete unchanged test collections inside the authorized guest.

Administrator prerequisites are separate. Invoke agent/launcher after PAM sudo
authentication in the same TTY. No root Python and no native guard bypass.
"""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import threading

LAB = Path(__file__).resolve().parents[1]
ROOT = LAB.parent
PROJECTS = {"api": "apps/api", "agent": "apps/agent", "launcher": "tools/launcher"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("suite", choices=PROJECTS)
    parser.add_argument("--new", action="store_true")
    parser.add_argument("--replace-suite", action="store_true")
    args = parser.parse_args()
    assert os.getuid() == os.geteuid() != 0
    assert subprocess.run(["systemd-detect-virt", "--vm"], capture_output=True).returncode == 0
    machine_id = Path("/etc/machine-id").read_text().strip()
    assert "disposable=true" in Path("/etc/aegisx-disposable-lab").read_text()
    state_file = LAB / "work/native-session.json"
    if args.new:
        assert args.suite == "agent"
        if state_file.exists():
            previous = json.loads(state_file.read_text())
            history = LAB / "work/native-session-history"
            history.mkdir(exist_ok=True)
            archive = history / (Path(previous["reports"]).name + ".json")
            with archive.open("x") as stream:
                json.dump(previous, stream, indent=2)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
        directory = Path.home() / "native-reports" / stamp
        directory.mkdir(mode=0o700)
        state = {"machine_id": machine_id, "reports": str(directory), "stages": []}
        state_file.write_text(json.dumps(state, indent=2))
    else:
        state = json.loads(state_file.read_text())
        directory = Path(state["reports"])
        assert state["machine_id"] == machine_id
    if args.replace_suite:
        assert not args.new
        history = LAB / "work/native-session-history"
        history.mkdir(exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
        archive = history / f"{directory.name}-before-{args.suite}-{stamp}.json"
        with archive.open("x") as stream:
            json.dump(state, stream, indent=2)
        # Replace only the selection pointer. Every prior run remains evidence.
        state["stages"] = [stage for stage in state["stages"] if stage["suite"] != args.suite]
        state_file.write_text(json.dumps(state, indent=2))
    url = (LAB / "work/postgres/url.txt").read_text().strip()
    native_url = url.removesuffix("/aegisx_test") + "/aegisx_native_test"
    # Fedora /tmp is tmpfs; the independent inode oracle explicitly supports
    # ext4/Btrfs. Keep its strict check and place fixtures on the real guest disk.
    temporary = Path.home() / "native-tmp"
    temporary.mkdir(mode=0o700, exist_ok=True)
    env = {**os.environ, "TMPDIR": str(temporary),
        "AEGISX_NATIVE_CREDENTIAL_VM_ID": machine_id,
        "AEGISX_NATIVE_CREDENTIAL_TEST_API_URL": "http://127.0.0.1:58038",
        "AEGISX_NATIVE_CREDENTIAL_REPORT": str(directory / "credentials.json"),
        "AEGISX_NATIVE_CREDENTIAL_POSTGRES_URL": native_url,
        "AEGISX_NATIVE_PROVENANCE_VM_ID": machine_id,
        "AEGISX_NATIVE_PROVENANCE_BUDGET": "16",
        "AEGISX_NATIVE_PROVENANCE_RUN_ID": directory.name,
        "AEGISX_NATIVE_PROVENANCE_HELPER": "/opt/aegisx-provenance-lab/aegisx-ebpf-helper",
        "AEGISX_NATIVE_PROVENANCE_CREDENTIALS": "1",
        "AEGISX_NATIVE_PROVENANCE_API_URL": "http://127.0.0.1:58039",
        "AEGISX_NATIVE_PROVENANCE_REPORT": str(directory / "provenance.json"),
        "AEGISX_NATIVE_PROVENANCE_FAULTS": "1",
        "AEGISX_NATIVE_PROVENANCE_FAULT_REPORT": str(directory / "faults.json"),
        "AEGISX_NATIVE_PROVENANCE_PID_REUSE": "1",
        "AEGISX_NATIVE_PROVENANCE_PID_REPORT": str(directory / "pid-reuse.json"),
        "AEGISX_NATIVE_PROVENANCE_PRESSURE": "1",
        "AEGISX_NATIVE_PROVENANCE_PRESSURE_REPORT": str(directory / "pressure.json"),
        "AEGISX_NATIVE_PROVENANCE_INSTALL_VM_ID": machine_id,
        "AEGISX_NATIVE_PROVENANCE_INSTALL_REPORT": str(directory / "installer.json"),
    }
    stop = threading.Event()
    keepalive = None
    if args.suite in {"agent", "launcher"}:
        subprocess.run(["sudo", "-n", "-v"], check=True)

        def renew():
            while not stop.wait(30):
                subprocess.run(["sudo", "-n", "-v"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        keepalive = threading.Thread(target=renew, daemon=True)
        keepalive.start()
    original_pid_max = Path("/proc/sys/kernel/pid_max").read_text().strip()
    fixture = None
    exits = []
    try:
        if args.suite == "agent":
            subprocess.run(["sudo", "-n", "sysctl", "-w", "kernel.pid_max=1024"], check=True)
            trigger = Path.home() / "credential-lab/trigger"
            trigger.unlink(missing_ok=True)
            fixture = subprocess.Popen(["sudo", "-n", "--", "/opt/aegisx-provenance-lab/credential-fixture"],
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            ready = json.loads(fixture.stdout.readline())
            assert ready["fixture"] == "ready"
            env["AEGISX_NATIVE_CREDENTIAL_FIXTURE_PID"] = str(ready["tgid"])
            state["fixture_pid"] = ready["tgid"]
        for phase in ("full", "supplemental"):
            pattern = f"RUN-STRICT-{phase.upper()}-{args.suite.upper()}-*"
            before = set((LAB / "results").glob(pattern))
            command = [sys.executable, "-B", str(LAB / "scripts/run_strict_tests.py"), phase,
                       "--suite", args.suite, "--source", str(ROOT), "--python",
                       str(ROOT / PROJECTS[args.suite] / ".venv/bin/python"), "--native-environment",
                       "--no-instrument-subprocesses"]
            result = subprocess.run(command, cwd=ROOT, env=env)
            exits.append(result.returncode)
            created = set((LAB / "results").glob(pattern)) - before
            assert len(created) == 1
            state["stages"].append({"suite": args.suite, "phase": phase, "run": str(created.pop()), "exit": result.returncode})
            state_file.write_text(json.dumps(state, indent=2))
    finally:
        if args.suite == "agent":
            subprocess.run(["sudo", "-n", "sysctl", "-w", "kernel.pid_max=" + original_pid_max], check=True)
            if fixture is not None:
                output, error = fixture.communicate(timeout=35)
                (directory / "credential-fixture.log").write_text(output + error)
                state["fixture_exit"] = fixture.returncode
                state_file.write_text(json.dumps(state, indent=2))
        stop.set()
        if keepalive is not None:
            keepalive.join(timeout=5)
    return max(exits, default=1)


if __name__ == "__main__":
    raise SystemExit(main())
