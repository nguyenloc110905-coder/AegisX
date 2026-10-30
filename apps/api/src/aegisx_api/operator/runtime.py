"""Read bounded local agent status; configuration never proves runtime health."""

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


def _provenance_summary(raw: object) -> str | None:
    if not isinstance(raw, dict) or set(raw) != {
        "requested",
        "state",
        "capture_mode",
        "reason",
        "attempted",
        "available",
        "unknown",
    }:
        return None
    if (
        raw["requested"] is not True
        or any(
            type(raw[key]) is not int or not 0 <= raw[key] <= 2**64 - 1
            for key in ("attempted", "available", "unknown")
        )
        or raw["attempted"] != raw["available"] + raw["unknown"]
    ):
        return None
    if (raw["state"], raw["capture_mode"], raw["reason"]) == ("active", "enriched", None):
        return f"exec context active: available={raw['available']} unknown={raw['unknown']}"
    if (
        raw["state"] == "unavailable"
        and raw["capture_mode"] == "legacy"
        and raw["reason"] in {"unsupported", "permission_denied", "start_failure"}
        and raw["attempted"] == 0
    ):
        return f"exec context unavailable: {raw['reason']}"
    return None


def _credential_summary(raw: object) -> str | None:
    if not isinstance(raw, dict) or set(raw) != {
        "state",
        "reason",
        "produced",
        "consumed",
        "lost",
        "capture_errors",
        "last_credential_sequence",
        "ring_size",
    }:
        return None
    for key in (
        "produced",
        "consumed",
        "lost",
        "capture_errors",
        "last_credential_sequence",
        "ring_size",
    ):
        if type(raw[key]) is not int or not 0 <= raw[key] <= 2**64 - 1:
            return None
    if raw["ring_size"] != 1024 * 1024 or raw["consumed"] > raw["produced"]:
        return None
    state, reason = raw["state"], raw["reason"]
    if state == "active":
        if reason is not None or raw["lost"] or raw["capture_errors"]:
            return None
        return "credentials active"
    if state == "unavailable":
        if reason not in {"unsupported", "permission_denied", "start_failure"} or any(
            raw[key]
            for key in (
                "produced",
                "consumed",
                "lost",
                "capture_errors",
                "last_credential_sequence",
            )
        ):
            return None
    elif state != "failed" or reason not in {"capture_failure", "record_loss"}:
        return None
    return (
        f"credentials {state}: {reason} · reported lost={raw['lost']} "
        f"errors={raw['capture_errors']}"
    )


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
            or payload.get("schema_version") not in {1, 2, 3}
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
        credentials = "credentials unknown (legacy runtime)"
        if payload["schema_version"] == 2 or (
            payload["schema_version"] == 3 and "credentials" in payload
        ):
            credential_status = _credential_summary(payload.get("credentials"))
            if credential_status is None:
                return unavailable
            credentials = credential_status
        if payload["schema_version"] == 3:
            provenance = _provenance_summary(payload.get("provenance"))
            if provenance is None:
                return unavailable
            if "credentials" not in payload:
                credentials = "credentials not requested"
            return (
                f"{_STATES[state]} · reported lost={lost} · {delivery_label} · "
                f"{credentials} · {provenance}"
            )
        return f"{_STATES[state]} · reported lost={lost} · {delivery_label} · {credentials}"
    except (OSError, ValueError, TypeError, KeyError):
        return unavailable
