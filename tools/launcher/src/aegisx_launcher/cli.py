import argparse
import sys
from collections.abc import Sequence

from aegisx_launcher.credentials import CredentialManager
from aegisx_launcher.decision import run_decision
from aegisx_launcher.operator import COMMANDS, run_operator
from aegisx_launcher.project import ProjectDiscoveryError, find_project_root, select_env_file
from aegisx_launcher.provenance import ProvenanceManager
from aegisx_launcher.realtime import RealtimeManager
from aegisx_launcher.runtime import AegisXRuntime
from aegisx_launcher.service import ServiceError, ServiceManager
from aegisx_launcher.state import LauncherState, LauncherStateError


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aegisx",
        description="Run the local AegisX development stack.",
    )
    parser.add_argument(
        "command",
        nargs="?",
        choices=(
            "run",
            "start",
            "restart",
            "logs",
            "service-install",
            "service-status",
            "service-disable",
            "service-uninstall",
            "doctor",
            "stop",
            "dev-reset",
            "data-status",
            "prune",
            "local-data-status",
            "local-verify",
            "local-prune",
            "realtime-check",
            "realtime-status",
            "realtime-enable",
            "realtime-disable",
            "credentials-check",
            "credentials-status",
            "credentials-enable",
            "credentials-disable",
            "provenance-check",
            "provenance-status",
            "provenance-enable",
            "provenance-disable",
            "decision",
            *COMMANDS,
        ),
        default="run",
    )
    parser.add_argument(
        "--foreground", action="store_true", help="run in this terminal instead of the user service"
    )
    parser.add_argument("--follow", action="store_true", help="follow service journal (logs only)")
    parser.add_argument(
        "--no-ui",
        action="store_true",
        help="deprecated compatibility flag; AegisX now always runs without a UI",
    )
    parser.add_argument(
        "--yes",
        action="store_true",
        help="confirm destructive development-only operations",
    )
    prune_mode = parser.add_mutually_exclusive_group()
    prune_mode.add_argument(
        "--dry-run",
        action="store_true",
        help="show eligible retention data without deleting it",
    )
    prune_mode.add_argument(
        "--apply",
        action="store_true",
        help="apply retention deletion (also requires --yes)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    selected = list(sys.argv[1:] if argv is None else argv)
    if selected and selected[0] == "decision":
        try:
            root = find_project_root()
            return run_decision(root, select_env_file(root), selected[1:])
        except ProjectDiscoveryError:
            print("[failed] Cannot locate prepared AegisX project/environment.", file=sys.stderr)
            return 2
    if selected and selected[0] in COMMANDS:
        try:
            root = find_project_root()
            return run_operator(root, select_env_file(root), selected)
        except ProjectDiscoveryError as error:
            print(f"[failed] {error}", file=sys.stderr)
            return 2
    parser = _parser()
    if "decision" in selected:
        # Refuse misplaced Decision syntax before argparse can echo hostile trailing tokens.
        parser.error("put decision first; lifecycle flags do not apply to decision commands")
    arguments = parser.parse_args(selected)
    if arguments.command in COMMANDS:
        parser.error("put the read command first; lifecycle flags do not apply to operator queries")
    if arguments.foreground and arguments.command != "run":
        parser.error("--foreground applies only to run")
    if arguments.follow and arguments.command != "logs":
        parser.error("--follow applies only to logs")
    if arguments.command.startswith(("credentials-", "provenance-")) and (
        arguments.apply
        or arguments.dry_run
        or (arguments.yes and arguments.command.endswith(("-check", "-status")))
    ):
        parser.error("feature consent commands accept only --yes for explicit enable/disable")
    service_commands = {
        "start",
        "restart",
        "logs",
        "service-install",
        "service-status",
        "service-disable",
        "service-uninstall",
    }
    if arguments.command in service_commands or (
        arguments.command == "run" and not arguments.foreground
    ):
        if (
            arguments.apply
            or arguments.dry_run
            or (
                arguments.yes
                and arguments.command
                not in {"service-install", "service-disable", "service-uninstall"}
            )
        ):
            parser.error("unsupported flags for service command")
    try:
        root = find_project_root()
    except ProjectDiscoveryError as error:
        print(f"[failed] {error}", file=sys.stderr)
        return 2

    try:
        if arguments.command in service_commands or (
            arguments.command == "run" and not arguments.foreground
        ):
            manager = ServiceManager(root)
            if arguments.command in {"run", "start"}:
                return manager.start()
            if arguments.command == "restart":
                return manager.restart()
            if arguments.command == "logs":
                return manager.logs(follow=arguments.follow)
            if arguments.command == "service-status":
                return manager.status()
            if arguments.command == "service-install":
                return manager.install(confirmed=arguments.yes)
            if arguments.command == "service-disable":
                return manager.disable(confirmed=arguments.yes)
            return manager.uninstall(confirmed=arguments.yes)
        if arguments.command == "stop":
            manager = ServiceManager(root)
            if manager.installed():
                return manager.stop()
    except ServiceError as error:
        print(f"[failed] {error}", file=sys.stderr)
        return 1

    if arguments.command.startswith(("realtime-", "credentials-", "provenance-")):
        realtime = (
            CredentialManager(root)
            if arguments.command.startswith("credentials-")
            else ProvenanceManager(root)
            if arguments.command.startswith("provenance-")
            else RealtimeManager(root)
        )
        if arguments.command.endswith("-check"):
            return realtime.check()
        if arguments.command.endswith("-status"):
            return realtime.status()
        try:
            with LauncherState.default():
                if arguments.command.endswith("-enable"):
                    return realtime.enable(
                        confirmed=arguments.yes,
                        interactive=sys.stdin.isatty(),
                    )
                return realtime.disable(
                    confirmed=arguments.yes,
                    interactive=sys.stdin.isatty(),
                )
        except LauncherStateError as error:
            print(f"[failed] {error}", file=sys.stderr)
            return 3

    try:
        env_file = select_env_file(root)
    except ProjectDiscoveryError as error:
        print(f"[failed] {error}", file=sys.stderr)
        return 2

    runtime = AegisXRuntime(root, env_file)
    if arguments.command == "doctor":
        return runtime.doctor()
    if arguments.command == "stop":
        return runtime.stop()
    if arguments.command == "data-status":
        return runtime.data_status()
    if arguments.command == "local-data-status":
        return runtime.local_data_status()
    if arguments.command == "local-verify":
        return runtime.local_verify()
    if arguments.command == "prune" and not arguments.apply:
        if not arguments.dry_run:
            print("[refused] choose exactly one mode: --dry-run or --apply", file=sys.stderr)
            return 2
        return runtime.prune(apply=False, confirmed=False)
    if arguments.command == "local-prune" and not arguments.apply:
        if not arguments.dry_run:
            print("[refused] choose exactly one mode: --dry-run or --apply", file=sys.stderr)
            return 2
        return runtime.local_prune(apply=False, confirmed=False)
    if arguments.command == "local-prune" and not arguments.yes:
        print("[refused] local-prune --apply requires --yes", file=sys.stderr)
        return 2
    try:
        with LauncherState.default():
            if arguments.command == "dev-reset":
                return runtime.dev_reset(confirmed=arguments.yes)
            if arguments.command == "prune":
                return runtime.prune(apply=True, confirmed=arguments.yes)
            if arguments.command == "local-prune":
                return runtime.local_prune(apply=True, confirmed=arguments.yes)
            return runtime.run(show_ui=False)
    except LauncherStateError as error:
        print(f"[failed] {error}", file=sys.stderr)
        return 3
