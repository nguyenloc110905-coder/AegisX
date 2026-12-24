"""Bounded, read-only evidence CLI; never starts the stack or changes workflow."""

import argparse
import asyncio
import json
import sys
import unicodedata
from collections.abc import Sequence
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID

from asyncpg.exceptions import InterfaceError, PostgresError
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from aegisx_api.config import Settings
from aegisx_api.operator.fd_summary import summary_window
from aegisx_api.operator.live import add_live_arguments, run_from_arguments
from aegisx_api.operator.presentation import render_operator_document
from aegisx_api.operator.query import KINDS, Filters, OperatorQueries, json_value
from aegisx_api.operator.runtime import runtime_summary
from aegisx_api.operator.scan import add_scan_arguments
from aegisx_api.operator.scan import run_from_arguments as run_scan_from_arguments
from aegisx_api.operator.scan_watch import add_scan_watch_arguments
from aegisx_api.operator.scan_watch import run_from_arguments as run_scan_watch_from_arguments
from aegisx_api.operator.scan_watch_service import (
    add_enable_arguments as add_scan_watch_enable_arguments,
)
from aegisx_api.operator.scan_watch_service import run_disable as run_scan_watch_disable
from aegisx_api.operator.scan_watch_service import run_enable as run_scan_watch_enable
from aegisx_api.operator.settings import LocalAgentSettings

_WARNING = (
    "Rule matches are not automatic malware verdicts. Empty results do not prove coverage. "
    "Process realtime depends on runtime health; network telemetry remains snapshot-based. "
    "AegisX does not block attacks."
)
_LISTS = tuple(KINDS.values())
COMMANDS = ("status", *_LISTS, "show", "watch", "fd-summary")


def _integer(value: str, low: int, high: int) -> int:
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("expected an integer") from None
    if not low <= number <= high:
        raise argparse.ArgumentTypeError(f"expected {low}..{high}")
    return number


def _timestamp(value: str) -> datetime:
    try:
        result = datetime.fromisoformat(value)
        if result.tzinfo is None:
            raise ValueError
        return result.astimezone(UTC)
    except ValueError:
        raise argparse.ArgumentTypeError(
            "expected ISO8601 with timezone, e.g. 2026-10-23T00:00:00Z"
        ) from None


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="aegisx", description=__doc__)
    parser.add_argument("--env-file", type=Path, default=Path(".env"), help=argparse.SUPPRESS)
    subparsers = parser.add_subparsers(dest="command", required=True)
    for command in COMMANDS:
        sub = subparsers.add_parser(command)
        sub.add_argument("--json", action="store_true", help="versioned JSON (NDJSON for watch)")
        if command == "fd-summary":
            sub.add_argument("--device", type=UUID)
            sub.add_argument("--since", type=_timestamp)
            sub.add_argument("--until", type=_timestamp)
            sub.add_argument("--limit", type=lambda v: _integer(v, 1, 200), default=50)
            sub.add_argument("--scan-limit", type=lambda v: _integer(v, 1, 20000), default=20000)
        if command in _LISTS:
            sub.add_argument("--limit", type=lambda v: _integer(v, 1, 200), default=50)
            sub.add_argument("--offset", type=lambda v: _integer(v, 0, 100000), default=0)
            sub.add_argument("--device", type=UUID, help="device UUID (not display name)")
            sub.add_argument("--since", type=_timestamp)
            sub.add_argument("--until", type=_timestamp)
            if command in ("events", "detections", "incidents"):
                choices = (
                    ("normal", "low", "medium", "high")
                    if command == "events"
                    else ("informational", "low", "medium", "high", "critical")
                )
                sub.add_argument("--severity", choices=choices)
            if command == "events":
                sub.add_argument("--event-type")
            if command == "detections":
                sub.add_argument("--rule")
            if command == "incidents":
                sub.add_argument("--status", choices=("OPEN", "INVESTIGATING", "RESOLVED"))
        if command == "show":
            sub.add_argument("kind", choices=KINDS)
            sub.add_argument("id", type=UUID)
        if command == "watch":
            sub.add_argument("--interval", type=lambda v: _integer(v, 2, 3600), default=5)
            sub.add_argument("--count", type=lambda v: _integer(v, 1, 100000))
    add_live_arguments(subparsers.add_parser("live"))
    add_scan_arguments(subparsers.add_parser("scan"))
    add_scan_watch_arguments(subparsers.add_parser("scan-watch"))
    add_scan_watch_enable_arguments(subparsers.add_parser("scan-watch-enable"))
    subparsers.add_parser("scan-watch-disable")
    return parser


def _safe(value: object) -> str:
    text = str(value) if value is not None else "-"
    return "".join(
        f"\\u{ord(c):04x}" if unicodedata.category(c).startswith("C") else c for c in text
    )


def _emit(document: dict[str, Any], *, as_json: bool) -> None:
    if as_json:
        print(json.dumps(document, ensure_ascii=True, separators=(",", ":")), flush=True)
        return
    rendered = render_operator_document(document)
    if rendered is not None:
        print(rendered, flush=True)
        return
    if document.get("kind") == "fd-summary":
        print(f"FD context [{document['since']}, {document['until']})")
        print(
            f"examined={document['examined_detections']} scan_limit={document['scan_limit']} "
            f"scan_truncated={str(document['scan_truncated']).lower()} "
            f"groups={len(document['groups'])}/{document['distinct_group_count']} "
            f"groups_truncated={str(document['groups_truncated']).lower()}"
        )
        for group in document["groups"]:
            print(
                " ".join(
                    f"{key}={_safe(group[key])}"
                    for key in (
                        "device_id",
                        "severity",
                        "score_contribution",
                        "uid_context",
                        "fd_path_kind",
                        "match_count",
                        "process_incarnations",
                        "unknown_process_identity_count",
                    )
                )
            )
            print(f"  first={group['first_match_at']} last={group['last_match_at']}")
            print(f"  sample: aegisx show detection {group['sample_detection_id']}")
            print(f"  event:  aegisx show event {group['sample_event_id']}")
        if not document["groups"]:
            print("No matching stored FD detections in this window.")
        print(document["warning"], flush=True)
        return
    if "rows" in document:
        rows = document["rows"]
        print(
            f"{document['kind']}: {len(rows)} shown; offset={document['offset']}; "
            f"has_more={document['has_more']}"
        )
        if rows:
            columns = tuple(rows[0])
            print("\t".join(columns))
            for row in rows:
                print("\t".join(_safe(row.get(column))[:160] for column in columns))
        else:
            print("No matching stored evidence.")
        print(_WARNING, flush=True)
    else:
        print(json.dumps(document, ensure_ascii=True, indent=2), flush=True)


async def _status(queries: OperatorQueries, runtime_path: Path) -> dict[str, Any]:
    snapshot = await queries.load(limit=20)
    return {
        "database": "reachable",
        "local_agent": runtime_summary(runtime_path),
        "generated_at": json_value(snapshot.overview.generated_at),
        "stored_evidence": asdict(snapshot.counts),
        "overview": asdict(snapshot.overview.counts),
        "attention": json_value([asdict(row) for row in snapshot.overview.attention]),
        "detection_groups": json_value([asdict(row) for row in snapshot.overview.detection_groups]),
        "summary_limit": 20,
        "warning": _WARNING,
    }


async def _run(arguments: argparse.Namespace) -> int:
    # BaseSettings supports _env_file; model field synthesis hides it from mypy.
    settings = Settings(_env_file=arguments.env_file)  # type: ignore[call-arg]
    local = LocalAgentSettings(_env_file=arguments.env_file)  # type: ignore[call-arg]
    engine = create_async_engine(settings.database_url, pool_pre_ping=True)
    queries = OperatorQueries(
        async_sessionmaker(engine, expire_on_commit=False),
        stale_after=timedelta(seconds=settings.device_stale_after_seconds),
    )
    try:
        count = 0
        while True:
            async with asyncio.timeout(15):
                document: dict[str, Any] = {"version": 1, "kind": arguments.command}
                code = 0
                if arguments.command in _LISTS:
                    document.update(await queries.list_rows(arguments.command, arguments.filters))
                    document["warning"] = _WARNING
                elif arguments.command == "fd-summary":
                    document.update(
                        await queries.fd_summary(
                            since=arguments.since,
                            until=arguments.until,
                            device=arguments.device,
                            limit=arguments.limit,
                            scan_limit=arguments.scan_limit,
                        )
                    )
                elif arguments.command == "show":
                    item = await queries.show(arguments.kind, arguments.id)
                    document.update({"object_kind": arguments.kind, "item": item})
                    if item is None:
                        document["error"] = "NOT_FOUND"
                        code = 4
                else:
                    document.update(
                        await _status(
                            queries, local.state_directory.expanduser() / "agent-runtime.json"
                        )
                    )
                    if arguments.command == "watch":
                        document["sampled"] = True
                        document["interval_seconds"] = arguments.interval
                _emit(document, as_json=arguments.json)
            count += 1
            if arguments.command != "watch" or (
                arguments.count is not None and count >= arguments.count
            ):
                return code
            await asyncio.sleep(arguments.interval)
    finally:
        await engine.dispose()


def _protect_argv(argv: Sequence[str]) -> list[str] | None:
    """argv for the Protect product commands (``--env-file X`` prefix tolerated)."""
    from aegisx_api.protect.cli import COMMANDS as PROTECT_COMMANDS

    rest = list(argv)
    if rest[:1] == ["--env-file"]:
        rest = rest[2:]
    elif rest and rest[0].startswith("--env-file="):
        rest = rest[1:]
    return rest if rest and rest[0] in PROTECT_COMMANDS else None


def main(argv: Sequence[str] | None = None) -> int:
    protect = _protect_argv(sys.argv[1:] if argv is None else argv)
    if protect is not None:
        from aegisx_api.protect.cli import main as protect_main

        return protect_main(protect)
    parser = _parser()
    arguments = parser.parse_args(argv)
    if arguments.command == "live":
        # Realtime /proc feed: no database, no stack. Handles its own Ctrl+C.
        return run_from_arguments(arguments)
    if arguments.command == "scan":
        # Static file inspection: reads bytes only, no database, executes nothing.
        return run_scan_from_arguments(arguments)
    if arguments.command == "scan-watch":
        # On-access fanotify watch: scans files as they finish writing. Needs root;
        # notify-only (never blocks). Handles its own Ctrl+C.
        return run_scan_watch_from_arguments(arguments)
    if arguments.command == "scan-watch-enable":
        # Install on-access scanning as a boot service (sudo once, like realtime-enable).
        return run_scan_watch_enable(arguments)
    if arguments.command == "scan-watch-disable":
        return run_scan_watch_disable(arguments)
    if arguments.command == "fd-summary":
        try:
            arguments.since, arguments.until = summary_window(
                arguments.since, arguments.until, datetime.now(UTC)
            )
        except ValueError as error:
            parser.error(str(error))
    if arguments.command in _LISTS:
        try:
            arguments.filters = Filters(
                limit=arguments.limit,
                offset=arguments.offset,
                device=arguments.device,
                since=arguments.since,
                until=arguments.until,
                severity=getattr(arguments, "severity", None),
                rule=getattr(arguments, "rule", None),
                event_type=getattr(arguments, "event_type", None),
                status=getattr(arguments, "status", None),
            )
        except ValueError as error:
            parser.error(str(error))
    try:
        return asyncio.run(_run(arguments))
    except KeyboardInterrupt:
        return 130
    except (SQLAlchemyError, PostgresError, InterfaceError, OSError, ValueError, TimeoutError):
        # Driver and settings exceptions can contain credentials, SQL or input data.
        document = {
            "version": 1,
            "error": "QUERY_UNAVAILABLE",
            "message": (
                "Cannot query prepared database; check configuration/services with aegisx doctor. "
                "No services were started."
            ),
        }
        if arguments.json:
            _emit(document, as_json=True)
        else:
            print(document["message"], file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
