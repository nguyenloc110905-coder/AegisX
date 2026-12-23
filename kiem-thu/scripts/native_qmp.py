"""Control only the dedicated AegisX guest through its private QMP socket."""
import argparse
import json
from pathlib import Path
import socket

private = Path.home() / "aegisx-native-lab"
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("action", choices=["status", "console", "powerdown", "quit"])
args = parser.parse_args()
with socket.socket(socket.AF_UNIX) as connection:
    connection.settimeout(15)
    connection.connect(str(private / "qmp.sock"))
    stream = connection.makefile("rwb", buffering=0)
    print(json.loads(stream.readline()))

    def execute(command, arguments=None):
        data = {"execute": command}
        if arguments is not None:
            data["arguments"] = arguments
        stream.write(json.dumps(data).encode() + b"\n")
        while True:
            result = json.loads(stream.readline())
            if "event" not in result:
                print(result)
                return result

    execute("qmp_capabilities")
    if args.action == "status":
        execute("query-status")
        execute("query-chardev")
    elif args.action == "console":
        execute("chardev-change", {"id": "serial0", "backend": {"type": "file", "data": {
            "out": str(private / "serial.log"), "append": True}}})
    else:
        execute("system_powerdown" if args.action == "powerdown" else "quit")
