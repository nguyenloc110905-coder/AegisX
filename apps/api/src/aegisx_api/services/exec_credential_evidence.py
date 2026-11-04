"""Bounded canonical-identity lookup; never wall-clock-only sequence matching."""

from collections.abc import Sequence
from datetime import timedelta
from uuid import UUID

from sqlalchemy import BigInteger, and_, cast, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from aegisx_api.correlation.strategies.exec_credentials import SEQUENCE_RULE_IDS
from aegisx_api.models.detection import Detection
from aegisx_api.models.event import Event

MAX_SEQUENCE_IDENTITIES = 32
MAX_SEQUENCE_DETECTIONS = 128


class CorrelationEvidenceLimitExceededError(RuntimeError):
    """Correlation refused; caller's authoritative evidence must still commit."""


async def load_exec_credential_detections(
    session: AsyncSession,
    device_id: UUID,
    new_detections: Sequence[Detection],
    window: timedelta,
) -> tuple[Detection, ...]:
    if window < timedelta():
        return ()
    window_ns = ((window.days * 86400 + window.seconds) * 1_000_000 + window.microseconds) * 1000
    anchors: dict[tuple[UUID, int, int], list[int]] = {}
    for detection in new_detections:
        event = detection.source_event
        if detection.rule_id not in SEQUENCE_RULE_IDS or event.device_id != device_id:
            continue
        if (
            event.process_boot_id is None
            or event.process_id is None
            or event.process_start_time_ns is None
        ):
            continue
        point = (
            event.data.get("kernel_entry_time_ns")
            if event.event_type == "process.credentials_changed"
            else event.kernel_event_time_ns
        )
        if type(point) is not int:
            continue
        key = (event.process_boot_id, event.process_id, event.process_start_time_ns)
        anchors.setdefault(key, []).append(point)
    if len(anchors) > MAX_SEQUENCE_IDENTITIES:
        raise CorrelationEvidenceLimitExceededError("sequence identity budget exceeded")
    result: dict[UUID, Detection] = {}
    entry_time = cast(Event.data["kernel_entry_time_ns"].as_string(), BigInteger)
    for (boot_id, pid, started), points in sorted(anchors.items()):
        lower = max(0, min(points) - window_ns)
        upper = min(2**63 - 1, max(points) + window_ns)
        rows = tuple(
            (
                await session.scalars(
                    select(Detection)
                    .join(Detection.source_event)
                    .where(
                        Detection.device_id == device_id,
                        Detection.rule_id.in_(SEQUENCE_RULE_IDS),
                        Event.device_id == device_id,
                        Event.process_boot_id == boot_id,
                        Event.process_id == pid,
                        Event.process_start_time_ns == started,
                        or_(
                            and_(
                                Event.event_type == "process.exec_observed",
                                Event.kernel_event_time_ns.between(lower, upper),
                            ),
                            and_(
                                Event.event_type == "process.credentials_changed",
                                entry_time.between(lower, upper),
                            ),
                        ),
                    )
                    .order_by(Detection.id)
                    .limit(MAX_SEQUENCE_DETECTIONS + 1)
                    .options(selectinload(Detection.source_event))
                )
            ).all()
        )
        if len(rows) > MAX_SEQUENCE_DETECTIONS:
            raise CorrelationEvidenceLimitExceededError("sequence detection budget exceeded")
        result.update((row.id, row) for row in rows)
    return tuple(result[key] for key in sorted(result))
