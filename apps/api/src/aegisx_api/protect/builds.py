"""Programs this machine just compiled: running them from /tmp is a developer at work.

`gcc -o /tmp/t/hello … && /tmp/t/hello`, `go run`, a cargo project in /tmp: the file did not
come from anywhere, the user's own compiler wrote it a moment ago. Such a run is recorded
but not asked about. Everything else about the program (what it does, a static scan of its
code) is still judged as usual.
"""

from __future__ import annotations

import os
import threading
import time
from pathlib import Path

from aegisx_api.protect.execstream import ExecEvent
from aegisx_api.protect.facts import BUILDER
from aegisx_api.protect.procscan import TEMP_PREFIXES, Finding

REMEMBER = 12 * 3600.0  # seconds a build is remembered
# The compiler finishes writing within this time; a later change is not its work.
WRITE_WINDOW = 300.0


class BuildLog:
    def __init__(self) -> None:
        self._lock = threading.Lock()  # told by the main loop and by the gate's workers
        self._outputs: dict[str, float] = {}  # file (or "folder/") → wall-clock build time

    def observe(self, event: ExecEvent) -> None:
        name = Path(event.argv[0]).name
        tool = event.exe_real or event.executable
        if not BUILDER.search(name) or tool.startswith(TEMP_PREFIXES):
            return  # not a compiler, or a "gcc" that itself lies in a temp folder
        argv = event.build_argv or event.argv
        outputs = [argv[i + 1] for i, a in enumerate(argv[:-1]) if a == "-o"]
        outputs += [a[2:] for a in argv[1:] if a.startswith("-o") and len(a) > 2]
        if not outputs:
            if name == "go" and "build" in argv[1:3]:
                outputs = ["./"]  # named after the module: anything in this folder
            elif "-c" not in argv:
                outputs = ["a.out"]
        now = time.time()
        with self._lock:
            for output in outputs:
                path = os.path.normpath(os.path.join(event.cwd or "/", output))
                path += "/" if output.endswith("/") else ""
                if path.startswith(TEMP_PREFIXES):
                    self._outputs.pop(path, None)
                    self._outputs[path] = now
            while len(self._outputs) > 500:
                del self._outputs[next(iter(self._outputs))]

    def built(self, path: str) -> bool:
        """Did a compiler on this machine write ``path``, and nobody since?"""
        now = time.time()
        with self._lock:
            known = dict(self._outputs)
        when = known.get(path) or known.get(os.path.dirname(path) + "/")
        if when is None:
            for output, built_at in reversed(known.items()):
                try:  # cargo hard-links target/debug/deps/app-1a2b to target/debug/app
                    if os.path.samefile(output, path):
                        when = built_at
                        break
                except OSError:
                    continue
        if when is None or now - when > REMEMBER:
            return False
        try:
            return os.stat(path).st_mtime <= when + WRITE_WINDOW
        except OSError:
            return True  # already removed, as test builds do

    def soften(self, exe: str, findings: list[Finding]) -> list[Finding]:
        """"Runs from a temp folder" is no news for a program just compiled there."""
        if not any(f.rule_id == "PROC_EXEC_FROM_TEMP" for f in findings):
            return findings
        path = exe.removesuffix(" (deleted)")
        if not self.built(path):
            return findings
        kept = [f for f in findings
                if f.rule_id not in ("PROC_EXEC_FROM_TEMP", "PROC_EXE_DELETED")]
        return [*kept, Finding("CONTEXT_BUILT_HERE", 35, "trait",
                               f"compiled on this machine, then run from a temp folder: {path}")]
