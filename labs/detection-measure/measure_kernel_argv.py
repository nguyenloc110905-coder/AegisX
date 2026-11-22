"""Measure in-kernel argv CAPTURE RATE on the real eBPF path.

For each probe type we inject N benign processes, each carrying a unique marker in
its argv, then query process.exec_observed in PostgreSQL and count how many markers
came back WITH a non-empty command_line. This is the end-to-end argv-delivery rate:
"if a process execs, does AegisX end up holding its argv?" — including any pipeline
loss. Probes span microsecond lifetimes (echo, bash -c ':') up to 200ms, to show the
capture does not depend on process lifetime (unlike the /proc-snapshot path).

Benign only: markers are random tokens; nothing malicious runs.
"""
import asyncio
import json
import math
import subprocess
import sys
import time
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from aegisx_api.config import get_settings
from aegisx_api.db.session import create_engine, create_session_factory
from aegisx_api.models.event import Event

RUN = uuid.uuid4().hex[:8]  # unique to this whole measurement run

# probe type -> argv builder given a marker token
PROBE_TYPES = {
    "echo_us": lambda m: ["/bin/echo", m],
    "bash_noop_us": lambda m: ["bash", "-c", f": {m}"],
    "bash_sleep20ms": lambda m: ["bash", "-c", f": {m}; sleep 0.02"],
    "bash_sleep200ms": lambda m: ["bash", "-c", f": {m}; sleep 0.2"],
}


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def _marker(ptype: str, batch: int, i: int) -> str:
    # Trailing "-x" makes markers collision-safe under substring matching
    # (so "...-i1-x" is not a substring of "...-i15-x").
    return f"ARGVM-{RUN}-{ptype}-b{batch}-i{i}-x"


def inject(ptype: str, batch: int, n: int) -> list[str]:
    """Run n probes of a type; return the markers injected."""
    markers = []
    build = PROBE_TYPES[ptype]
    for i in range(n):
        marker = _marker(ptype, batch, i)
        markers.append(marker)
        subprocess.run(  # noqa: S603 - benign fixed argv, no shell
            build(marker), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
    return markers


async def captured_text(factory, since: datetime, run_tag: str) -> str:
    """Return a joined blob of every captured argv that mentions this run."""
    async with factory() as session:
        rows = (
            await session.execute(
                select(Event.data)
                .where(Event.event_type == "process.exec_observed")
                .where(Event.source == "process_ebpf")
                .where(Event.ingested_at >= since)
                .order_by(Event.ingested_at.desc())
                .limit(20000)
            )
        ).scalars().all()
    parts = []
    tag = f"ARGVM-{run_tag}"
    for data in rows:
        cl = data.get("command_line") or []
        if not cl:
            continue
        text = " ".join(cl)
        if tag in text:
            parts.append(text)
    return "\n".join(parts)


async def wait_for_delivery(factory, since, expected: list[str], timeout_s=120) -> str:
    """Poll until all expected markers appear (substring) or progress stalls."""
    deadline = time.monotonic() + timeout_s
    last = -1
    stable = 0
    blob = ""
    while time.monotonic() < deadline:
        blob = await captured_text(factory, since, RUN)
        hit = sum(1 for m in expected if m in blob)
        if hit >= len(expected):
            return blob
        if hit == last:
            stable += 1
            if stable >= 15:  # ~45s no progress -> accept current
                return blob
        else:
            stable = 0
            last = hit
        await asyncio.sleep(3)
    return blob


async def main() -> None:
    batches = int(sys.argv[1]) if len(sys.argv) > 1 else 4
    n_per = int(sys.argv[2]) if len(sys.argv) > 2 else 50
    engine = create_engine(get_settings())
    factory = create_session_factory(engine)
    started = datetime.now(UTC) - timedelta(seconds=5)

    results: dict[str, dict] = {t: {"injected": 0, "captured": 0} for t in PROBE_TYPES}
    markers_by_type: dict[str, list[str]] = {t: [] for t in PROBE_TYPES}

    # Inject everything first; argv is captured in-kernel AT exec, so injection
    # order/timing does not affect capture — only delivery lag, which we absorb
    # with one generous settle below (per-batch cutoffs undercount late batches).
    for b in range(batches):
        for ptype in PROBE_TYPES:
            markers_by_type[ptype].extend(inject(ptype, b, n_per))
        print(f"injected batch {b}", flush=True)

    expected = [m for ms in markers_by_type.values() for m in ms]
    print(f"injected {len(expected)} probes; settling for delivery...", flush=True)
    blob = await wait_for_delivery(factory, started, expected, timeout_s=240)

    for ptype, ms in markers_by_type.items():
        cap = sum(1 for m in ms if m in blob)
        results[ptype]["injected"] = len(ms)
        results[ptype]["captured"] = cap

    summary = {
        "run": RUN,
        "started": started.isoformat(),
        "host_kernel": subprocess.run(["uname", "-r"], capture_output=True, text=True).stdout.strip(),
        "batches": batches,
        "n_per_type_per_batch": n_per,
        "types": {},
    }
    print("\n=== CAPTURE RATE (in-kernel argv, real eBPF path) ===")
    print(f"{'type':<18}{'cap/inj':>10}{'rate':>9}   Wilson95")
    pooled_k = pooled_n = 0
    for ptype, r in results.items():
        k, n = r["captured"], r["injected"]
        lo, hi = wilson(k, n)
        summary["types"][ptype] = {"captured": k, "injected": n, "rate": (k / n if n else 0),
                                   "wilson95": [lo, hi]}
        print(f"{ptype:<18}{f'{k}/{n}':>10}{(k/n if n else 0):>9.3f}   [{lo:.3f},{hi:.3f}]")
        pooled_k += k
        pooled_n += n
    plo, phi = wilson(pooled_k, pooled_n)
    summary["pooled"] = {"captured": pooled_k, "injected": pooled_n,
                         "rate": (pooled_k / pooled_n if pooled_n else 0), "wilson95": [plo, phi]}
    print(f"{'POOLED':<18}{f'{pooled_k}/{pooled_n}':>10}{(pooled_k/pooled_n):>9.3f}   [{plo:.3f},{phi:.3f}]")

    out = sys.argv[3] if len(sys.argv) > 3 else "/tmp/kernel_argv_measure.json"
    with open(out, "w") as f:
        json.dump(summary, f, indent=2)
    print(f"\nwrote {out}")
    await engine.dispose()


asyncio.run(main())
