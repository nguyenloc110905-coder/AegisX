"""Bounded evidence navigation, never resolved-executable or malware attribution."""

import re
import unicodedata
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from sqlalchemy import and_, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from aegisx_api.models.detection import Detection
from aegisx_api.models.event import Event

WARNING = (
    "Counts cover examined matches only, not malware or authorization. FD syntax does not "
    "identify the resolved executable, memfd or fileless malware. Groups are navigation only; "
    "scores are not summed. Unknown evidence remains visible. No evidence or rule was changed."
)
_FD = re.compile(r"/(?:dev/fd|proc/(?:self|thread-self|[1-9][0-9]*)/fd)/[0-9]+(?:/[^/]+)*")


def summary_window(
    since: datetime | None, until: datetime | None, now: datetime
) -> tuple[datetime, datetime]:
    end = until if until is not None else now
    start = since if since is not None else end - timedelta(days=1)
    if any(t.tzinfo is None or t.utcoffset() is None for t in (start, end)):
        raise ValueError("timezone is required")
    start, end = start.astimezone(UTC), end.astimezone(UTC)
    if not timedelta(0) < end - start <= timedelta(days=7):
        raise ValueError("FD summary window must be positive and at most 7 days")
    return start, end


def _path_kind(path: object) -> str:
    if (
        not isinstance(path, str)
        or not 1 <= len(path) <= 4096
        or any(unicodedata.category(c).startswith("C") for c in path)
        or any(p in {"", ".", ".."} for p in path[1:].split("/"))
        or _FD.fullmatch(path) is None
    ):
        return "unclassified"
    for prefix, kind in (
        ("/dev/fd/", "dev_fd"),
        ("/proc/self/fd/", "proc_self_fd"),
        ("/proc/thread-self/fd/", "proc_thread_self_fd"),
    ):
        if path.startswith(prefix):
            return kind
    return "proc_pid_fd"


async def summarize_fd(
    factory: async_sessionmaker[AsyncSession],
    *,
    now: Callable[[], datetime],
    since: datetime | None = None,
    until: datetime | None = None,
    device: UUID | None = None,
    limit: int = 50,
    scan_limit: int = 20000,
) -> dict[str, Any]:
    if type(limit) is not int or not 1 <= limit <= 200:
        raise ValueError("group limit must be 1..200")
    if type(scan_limit) is not int or not 1 <= scan_limit <= 20000:
        raise ValueError("scan limit must be 1..20000")
    start, end = summary_window(since, until, now())
    statement = (
        select(
            Detection.id.label("detection_id"),
            Detection.device_id,
            Detection.source_event_id,
            Detection.timestamp,
            Detection.severity,
            Detection.score_contribution,
            Event.id.label("joined_event_id"),
            Event.source,
            Event.event_type,
            Event.data.label("event_data"),
            Event.executable,
            Event.process_boot_id,
            Event.process_id,
            Event.process_start_time_ns,
            Event.kernel_event_time_ns,
        )
        .outerjoin(
            Event,
            and_(Event.id == Detection.source_event_id, Event.device_id == Detection.device_id),
        )
        .where(
            Detection.rule_id == "EXEC_FD_PATH",
            Detection.timestamp >= start,
            Detection.timestamp < end,
        )
        .order_by(Detection.timestamp.desc(), Detection.id.asc())
        .limit(scan_limit + 1)
        .execution_options(yield_per=500)
    )
    if device is not None:
        statement = statement.where(Detection.device_id == device)
    groups: dict[tuple[str, str, int, str, str], dict[str, Any]] = {}
    identities: dict[tuple[str, str, int, str, str], set[tuple[object, ...]]] = {}
    examined, truncated = 0, False
    async with factory() as session:
        result = await session.stream(statement)
        try:
            async for row in result.mappings():
                if examined == scan_limit:
                    truncated = True
                    break
                examined += 1
                valid_source = (
                    row["joined_event_id"] is not None
                    and row["source"] == "process_ebpf"
                    and row["event_type"] == "process.exec_observed"
                )
                # SQLite scalar JSON extraction turns booleans into integers.
                # Decode the bounded source JSON intact, and emit no raw payload.
                data = row["event_data"]
                uid = data.get("uid") if valid_source and isinstance(data, dict) else None
                uid_kind = "unknown"
                if type(uid) is int and 0 <= uid <= 2**32 - 1:
                    uid_kind = "real_uid_zero" if uid == 0 else "real_uid_nonzero"
                path_kind = _path_kind(row["executable"]) if valid_source else "unclassified"
                key = (
                    str(row["device_id"]),
                    row["severity"],
                    row["score_contribution"],
                    uid_kind,
                    path_kind,
                )
                timestamp = row["timestamp"]
                if timestamp.tzinfo is None:
                    timestamp = timestamp.replace(tzinfo=UTC)
                timestamp = timestamp.astimezone(UTC).isoformat()
                if key not in groups:
                    groups[key] = {
                        "device_id": key[0],
                        "severity": key[1],
                        "score_contribution": key[2],
                        "uid_context": uid_kind,
                        "fd_path_kind": path_kind,
                        "match_count": 0,
                        "process_incarnations": 0,
                        "unknown_process_identity_count": 0,
                        "first_match_at": timestamp,
                        "last_match_at": timestamp,
                        "sample_detection_id": str(row["detection_id"]),
                        "sample_event_id": str(row["source_event_id"]),
                    }
                    identities[key] = set()
                group = groups[key]
                group["match_count"] += 1
                group["first_match_at"] = min(group["first_match_at"], timestamp)
                pid, began, kernel = (
                    row[k] for k in ("process_id", "process_start_time_ns", "kernel_event_time_ns")
                )
                if (
                    valid_source
                    and isinstance(row["process_boot_id"], UUID)
                    and type(pid) is int
                    and 0 < pid <= 2**31 - 1
                    and type(began) is int
                    and type(kernel) is int
                    and 0 <= began <= kernel <= 2**63 - 1
                ):
                    identities[key].add((row["device_id"], row["process_boot_id"], pid, began))
                else:
                    group["unknown_process_identity_count"] += 1
        finally:
            await result.close()
    for key, group in groups.items():
        group["process_incarnations"] = len(identities[key])
    ordered = sorted(groups, key=lambda k: (-groups[k]["match_count"], *k))
    return {
        "since": start.isoformat(),
        "until": end.isoformat(),
        "window_semantics": "[since,until)",
        "examined_detections": examined,
        "scan_limit": scan_limit,
        "scan_truncated": truncated,
        "group_limit": limit,
        "distinct_group_count": len(groups),
        "groups_truncated": len(groups) > limit,
        "groups": [groups[k] for k in ordered[:limit]],
        "warning": WARNING,
    }
