"""Non-authoritative local runtime heartbeat for the operator console."""

import json
import os
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from aegisx_agent.realtime.coordinator import CoordinatorStatus


def publish_runtime_status(
    path: Path,
    status: CoordinatorStatus | None,
    *,
    stopped: bool = False,
    delivery: str = "unknown",
) -> None:
    payload = {
        "schema_version": 1,
        "pid": os.getpid(),
        "updated_at": datetime.now(UTC).isoformat(),
        "state": "STOPPED" if stopped else status.state.value if status else "DISABLED",
        "lost": status.lost if status else 0,
        "delivery": delivery,
    }
    if status is not None and status.credentials is not None:
        payload["schema_version"] = 2
        payload["credentials"] = status.credentials.model_dump(mode="json")
    if status is not None and status.provenance is not None:
        payload["schema_version"] = 3
        payload["provenance"] = status.provenance.model_dump(mode="json")
    # This is advisory operational state, never authoritative telemetry evidence.
    # A failed write must not interrupt collection or delivery.
    temporary: str | None = None
    try:
        fd, temporary = tempfile.mkstemp(prefix=".runtime-", dir=path.parent)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(payload, stream)
        os.replace(temporary, path)
    except OSError:
        pass
    finally:
        if temporary is not None:
            try:
                Path(temporary).unlink(missing_ok=True)
            except OSError:
                pass
