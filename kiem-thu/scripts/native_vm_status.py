"""Check the dedicated QEMU process without touching any other VM or container."""
from datetime import datetime, timezone
import json
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
private = Path.home() / "aegisx-native-lab"
pidfile = private / "qemu.pid"
pid = pidfile.read_text().strip() if pidfile.exists() else None
command = Path("/proc", pid, "cmdline") if pid else None
running = False
if command is not None and command.exists():
    arguments = command.read_bytes().split(b"\0")
    running = b"aegisx-native-lab" in arguments and b"qemu-system-x86_64" in Path(arguments[0].decode()).name.encode()
result = {"utc": datetime.now(timezone.utc).isoformat(), "dedicated_guest_running": running,
          "pidfile_present": pidfile.exists(), "disk_retained": (private / "native-fedora44.qcow2").is_file()}
(LAB / "work/native-vm/shutdown.json").write_text(json.dumps(result, indent=2))
print(json.dumps(result, indent=2))
assert not running, "Guest still shutting down"
