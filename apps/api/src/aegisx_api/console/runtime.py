"""Read bounded, local agent status; configuration never proves runtime health."""

import json
import os
import stat
from datetime import UTC, datetime
from pathlib import Path

_STATES = {
    "DISABLED": "Standard process polling",
    "STARTING": "Enhanced realtime starting",
    "REALTIME_HEALTHY": "Enhanced realtime healthy",
    "REALTIME_DEGRADED": "Enhanced realtime degraded",
    "POLLING_BASELINE": "Polling fallback establishing baseline",
    "POLLING_FALLBACK": "Polling fallback; realtime coverage interrupted",
    "STOPPING": "Agent stopping",
    "STOPPED": "Agent stopped",
}


def runtime_summary(path: Path | None, *, now: datetime | None = None) -> str:
    unavailable = "Local agent status unavailable or stale"
    if path is None:
        return unavailable
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                return unavailable
            raw = stream.read(4097)
        if len(raw) > 4096:
            return unavailable
        payload = json.loads(raw)
        if (
            not isinstance(payload, dict)
            or type(payload.get("schema_version")) is not int
            or payload.get("schema_version") != 1
        ):
            return unavailable
        pid = payload["pid"]
        lost = payload["lost"]
        state = payload["state"]
        if (
            type(pid) is not int
            or pid <= 0
            or type(lost) is not int
            or lost < 0
            or not isinstance(state, str)
            or state not in _STATES
        ):
            return unavailable
        updated_at = datetime.fromisoformat(payload["updated_at"])
        if updated_at.tzinfo is None:
            return unavailable
        age = ((now or datetime.now(UTC)) - updated_at).total_seconds()
        if not 0 <= age <= 15:
            return unavailable
        os.kill(pid, 0)
        delivery = payload.get("delivery")
        delivery_label = (
            {
                "unknown": "awaiting delivery",
                "delivered": "last delivery succeeded",
                "deferred": "delivery deferred; retry pending",
            }.get(delivery)
            if isinstance(delivery, str)
            else None
        )
        if delivery_label is None:
            return unavailable
        return f"{_STATES[state]} · reported lost={lost} · {delivery_label}"
    except (OSError, ValueError, TypeError, KeyError):
        return unavailable
