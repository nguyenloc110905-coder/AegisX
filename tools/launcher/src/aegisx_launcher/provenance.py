"""Independent exec-context consent, never a malware or response authorization."""

import os
from collections.abc import Callable
from pathlib import Path

from aegisx_launcher.credentials import CredentialManager
from aegisx_launcher.installer import InstallError, RealtimeInstaller
from aegisx_launcher.realtime import RealtimeManager


class ProvenanceManager:
    def __init__(
        self,
        root: Path,
        *,
        installer: RealtimeInstaller | None = None,
        input_fn: Callable[[str], str] = input,
    ) -> None:
        self._root = root.resolve()
        self._installer = installer or RealtimeInstaller(self._root)
        self._input = input_fn
        self._configuration = RealtimeManager(self._root, installer=self._installer)
        # Reuse only the existing safe .env snapshot/restore transaction. No
        # credential enable/disable or consent action is delegated to this object.
        self._environment = CredentialManager(self._root, installer=self._installer)

    def check(self) -> int:
        supported, messages = self._installer.check_provenance()
        for message in messages:
            print(message)
        return 0 if supported else 1

    def status(self) -> int:
        enabled, messages = self._installer.provenance_status()
        for message in messages:
            print(message)
        print(
            "Consent is not live coverage or verified backend persistence; "
            "inspect fresh runtime/evidence separately."
        )
        return 0 if enabled else 1

    def _confirm(self, action: str, confirmed: bool, interactive: bool) -> bool:
        if confirmed:
            return True
        if not interactive:
            print(f"[refused] non-interactive provenance-{action} requires --yes")
            return False
        print(
            "Exec context records bounded final interpreter/file inode/superblock metadata at exec."
        )
        print("No file contents, argv or environment are collected; this is not a malware verdict.")
        print(
            "Only CAP_BPF,CAP_PERFMON remain on the root-owned helper; Python stays unprivileged."
        )
        print(
            "Install proof executes one harmless local ELF as this user. "
            "Backend compatibility is a separate gate."
        )
        return self._input(f"Type '{action}' to confirm (no default): ").strip() == action

    def enable(self, *, confirmed: bool, interactive: bool) -> int:
        if not self._confirm("enable", confirmed, interactive):
            return 2
        previous: bytes | None = None
        mode = 0o600
        changed = False
        try:
            if os.environ.get("AEGISX_EXEC_PROVENANCE", "true").strip().lower() not in {
                "true",
                "1",
            }:
                raise InstallError("environment override prevents provenance activation")
            if os.environ.get("AEGISX_REALTIME_MODE", "auto").strip().lower() not in {
                "auto",
                "required",
            }:
                raise InstallError("environment override prevents realtime activation")
            supported, messages = self._installer.check_provenance()
            for message in messages:
                print(message)
            if not supported:
                return 1
            previous, mode = self._environment._environment_snapshot()
            changed = True
            self._configuration._set_configuration("AEGISX_EXEC_PROVENANCE", "true")
            self._configuration._set_mode("auto")
            self._installer.install(provenance_consent=True)
        except (InstallError, OSError) as error:
            if changed:
                try:
                    self._environment._restore_environment(previous, mode)
                except (InstallError, OSError) as restore_error:
                    print(
                        "[failed] provenance configuration rollback requires manual recovery: "
                        f"{type(restore_error).__name__}"
                    )
                    return 1
            print(f"[failed] {error}")
            return 1
        print(
            "[ok] Provenance consent installed; start AegisX and verify "
            "live metadata/backend read-back."
        )
        print(
            "Unrelated credential consent was not renewed; "
            "a different helper hash can make it stale."
        )
        return 0

    def disable(self, *, confirmed: bool, interactive: bool) -> int:
        if not self._confirm("disable", confirmed, interactive):
            return 2
        changed = False
        previous: bytes | None = None
        mode = 0o600
        try:
            previous, mode = self._environment._environment_snapshot()
            changed = True
            self._configuration._set_configuration("AEGISX_EXEC_PROVENANCE", "false")
            self._installer.disable_provenance()
        except (InstallError, OSError) as error:
            if changed:
                try:
                    self._environment._restore_environment(previous, mode)
                except (InstallError, OSError) as restore_error:
                    print(
                        "[failed] provenance configuration rollback requires manual recovery: "
                        f"{type(restore_error).__name__}"
                    )
                    return 1
            print(f"[failed] {error}")
            return 1
        print(
            "[ok] Provenance disabled; lifecycle/credential settings, "
            "helper and evidence preserved."
        )
        return 0
