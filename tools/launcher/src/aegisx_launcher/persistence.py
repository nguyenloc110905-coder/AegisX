"""Read-only preparation diagnostics; privileged lifecycle is not enabled yet."""

import os
import platform
from pathlib import Path

from aegisx_launcher.persistence_installer import (
    PersistenceInstallError,
    inspect_artifact,
    inspect_runtime,
    render_units,
)


class PersistenceManager:
    def __init__(self, root: Path) -> None:
        self._root = root

    def check(self) -> int:
        try:
            if platform.system() != "Linux" or platform.machine() != "x86_64":
                raise PersistenceInstallError("persistence currently supports Linux x86_64 only")
            # Rendering validates the invoking identity before inspecting files.
            render_units(os.getuid())
            source = (
                self._root
                / "components/persistence-helper/target/release/aegisx-persistence-helper"
            )
            artifact = inspect_artifact(source)
            dependencies = inspect_runtime(artifact)
        except PersistenceInstallError as error:
            print(f"[failed] {error}")
            return 1
        print(f"[ok] native ELF artifact inspected without execution sha256={artifact.sha256}")
        print(f"[ok] {len(dependencies)} root-controlled runtime dependencies inspected")
        print("[info] preparation only: not installation or sandbox acceptance")
        print("[info] persistence capture is not integrated; no host changes were made")
        return 0
