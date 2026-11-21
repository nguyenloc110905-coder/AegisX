#!/usr/bin/env python3
"""Measure detection recall and false-positive rate over REAL safe processes.

For each scenario this launches a real, harmless, self-terminating process and
captures it through the real snapshot path (/proc + create_default_engine), then
classifies the run against an independent oracle:

  positive scenario  -> the fixture really performed the behavior (its own report
                        is the ground truth, not the detector); detected => TP,
                        not detected => FN (a capture/recall miss).
  benign scenario    -> a look-alike that must NOT match; detected => FP, else TN.

It reports recall and false-positive rate with a Wilson 95% confidence interval.
Nothing dangerous is executed: positives are the vetted loopback socket-shell
fixtures (zero bytes sent); benign twins only echo/compute/open an unwired socket.

This measures the SNAPSHOT/argv path at a chosen poll interval (not eBPF, which
carries no argv). A process shorter than the poll gap can be missed by design;
that miss is reported as FN, which is the honest recall limit of this path.

Run with the API virtualenv from the repo root:
    apps/api/.venv/bin/python labs/detection-measure/measure.py --runs 20
"""

from __future__ import annotations

import argparse
import json
import math
import os
import signal
import subprocess
import sys
import time
from datetime import UTC, datetime

REPO_ROOT = __file__.rsplit("/labs/", 1)[0]
sys.path.insert(0, f"{REPO_ROOT}/apps/api/src")

from aegisx_api.detection.defaults import create_default_engine
from aegisx_api.operator import live

FIXTURE = f"{REPO_ROOT}/labs/safe-behaviors/high_priority.py"
PY = sys.executable


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float, float]:
    """Wilson score interval (low, high, center) for k successes in n trials."""
    if n == 0:
        return (0.0, 0.0, 0.0)
    p = k / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = z / denom * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (max(0.0, center - half), min(1.0, center + half), center)


def _snapshot_pids() -> set[int]:
    return {int(entry) for entry in os.listdir("/proc") if entry.isdigit()}


def _watch_new(
    engine, boot: float, baseline_pids: set[int], window: float, poll: float
) -> set[str]:
    """Watch for NEW pids for `window` seconds; return rule IDs they trigger.

    Only brand-new pids are inspected, so each scan is cheap and the loop can run
    near-continuously — this is the capture-miss reduction: short-lived processes
    have a far better chance of being seen than a full re-scan every tick.
    """
    seen_pids = set(baseline_pids)
    found: set[str] = set()
    deadline = time.monotonic() + window
    while time.monotonic() < deadline:
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            pid = int(entry)
            if pid in seen_pids:
                continue
            seen_pids.add(pid)
            try:
                proc = live._ProcInfo(pid, boot)
                results = engine.evaluate(proc.event())
            except (OSError, ValueError, IndexError):
                continue
            if results:
                found |= {r.rule_id for r in results}
        time.sleep(poll)
    return found


def _run_positive(engine, boot: float, case: str, expect: str, poll: float) -> str:
    baseline = _snapshot_pids()
    proc = subprocess.Popen(
        [PY, FIXTURE, case, "--seconds", "1"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        start_new_session=True,
    )
    seen = _watch_new(engine, boot, baseline, window=1.4, poll=poll)
    try:
        os.killpg(proc.pid, signal.SIGINT)
    except ProcessLookupError:
        pass
    try:
        out, _ = proc.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, _ = proc.communicate()
    connected = '"phase": "connected"' in (out or "")
    if not connected:
        return "invalid"  # fixture never performed the behavior; not a detector miss
    return "TP" if expect in seen else "FN"


def _run_short_positive(
    engine, boot: float, argv: list[str], expect: str, lifetime: float, poll: float
) -> str:
    """A real, short-lived process that genuinely runs the pattern (always valid).

    Measures recall as a function of how long the process stays observable, which
    is the honest limit of the snapshot path: too short -> missed -> FN.
    """
    baseline = _snapshot_pids()
    proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    seen = _watch_new(engine, boot, baseline, window=lifetime + 0.6, poll=poll)
    proc.wait()
    return "TP" if expect in seen else "FN"


def _run_benign(engine, boot: float, argv: list[str], poll: float) -> str:
    baseline = _snapshot_pids()
    proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    seen = _watch_new(engine, boot, baseline, window=0.7, poll=poll)
    proc.wait()
    return "FP" if seen else "TN"


POSITIVES = (
    ("revshell_bash", "bash", "BASH_SOCKET_SHELL_V1"),
    ("revshell_python", "python", "PYTHON_SOCKET_SHELL_V1"),
)
def _hist(lifetime: float) -> list[str]:
    # Trailing ':' (a builtin) stops bash exec-optimizing into sleep, keeping argv.
    return ["bash", "-c", f"unset HISTFILE; sleep {lifetime}; :"]


SHORT_POSITIVES = (
    ("hist_disable_500ms", _hist(0.5), "SHELL_HISTORY_DISABLE_V1", 0.5),
    ("hist_disable_100ms", _hist(0.1), "SHELL_HISTORY_DISABLE_V1", 0.1),
    ("hist_disable_20ms", _hist(0.02), "SHELL_HISTORY_DISABLE_V1", 0.02),
)
BENIGN = (
    ("benign_bash_echo", ["bash", "-c", "echo hello; sleep 0.4; :"]),
    ("benign_python_compute", [PY, "-c", "import time;sum(range(200000));time.sleep(0.4)"]),
    (
        "benign_python_socket_noshell",
        [PY, "-c", "import socket,subprocess,time;socket.socket();subprocess.run(['true']);time.sleep(0.4)"],
    ),
    # Harder negatives: each sits ONE token away from a real rule, so FP=0 on
    # these means the engine decides on structure, not keywords. The inner
    # command may fail or not exist — only the bash argv is scored, and nothing
    # dangerous runs (the trailing ':' keeps the argv and exits clean).
    (
        "benign_download_to_file",  # download tool present but NOT piped to a shell
        ["bash", "-c", "curl -fsSL https://example.invalid/a -o /tmp/aegisx_x; sleep 0.4; :"],
    ),
    (
        "benign_decode_no_shell",  # base64 -d but NOT piped into bash
        ["bash", "-c", "printf c2FmZQ== | base64 -d; sleep 0.4; :"],
    ),
    (
        "benign_pipe_to_cat",  # a pipe, but into cat — not a shell
        ["bash", "-c", "tar cf - /etc/hostname | cat >/dev/null; sleep 0.4; :"],
    ),
    (
        "benign_hist_quoted",  # the history-disable string, quoted as data
        ["bash", "-c", "echo 'unset HISTFILE'; sleep 0.4; :"],
    ),
)


LIFETIMES = (0.001, 0.002, 0.005, 0.01, 0.02, 0.05, 0.1, 0.2, 0.5)


def _recall_vs_lifetime(engine, boot: float, args) -> int:
    """Measure SHELL_HISTORY_DISABLE recall as a function of how long the process
    stays observable — quantifies the snapshot path's blind window honestly."""
    print(f"RECALL vs LIFETIME  (poll={args.poll}s, runs/point={args.runs}, "
          f"fixture='unset HISTFILE; sleep L; :')")
    print(f"{'lifetime':>10}  {'TP/N':>8}  {'recall':>7}  {'Wilson 95%':>18}")
    points = []
    for life in LIFETIMES:
        argv = _hist(life)
        outcomes = [
            _run_short_positive(engine, boot, argv, "SHELL_HISTORY_DISABLE_V1", life, args.poll)
            for _ in range(args.runs)
        ]
        tp = outcomes.count("TP")
        n = len(outcomes)
        lo, hi, _c = wilson(tp, n)
        raw = tp / n if n else 0.0
        label = f"{int(life*1000)} ms" if life < 1 else f"{life:g} s"
        print(f"{label:>10}  {f'{tp}/{n}':>8}  {raw:>7.3f}  {f'[{lo:.3f},{hi:.3f}]':>18}")
        points.append({"lifetime_s": life, "tp": tp, "n": n, "recall": raw,
                       "recall_ci95": [lo, hi]})
    print("-" * 78)
    print("Đọc: recall tăng theo thời gian sống; bỏ lỡ dồn vào tiến trình cực ngắn")
    print("(cửa sổ mù của đường snapshot). Đây là nguồn chính của dao động recall.")
    if args.out:
        payload = {"profile": {"kernel": os.uname().release, "poll_seconds": args.poll,
                               "runs": args.runs, "generated_at": datetime.now(UTC).isoformat()},
                   "recall_vs_lifetime": points}
        with open(args.out, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)
        print(f"wrote {args.out}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=20, help="runs per scenario")
    parser.add_argument("--poll", type=float, default=0.005, help="seconds between /proc scans")
    parser.add_argument("--out", help="write JSON results to this path")
    parser.add_argument("--curve", action="store_true",
                        help="measure recall as a function of process lifetime, then exit")
    args = parser.parse_args()

    engine = create_default_engine()
    boot = live._boot_epoch()
    kernel = os.uname().release
    print(f"profile: kernel={kernel} poll={args.poll}s runs/scenario={args.runs} "
          f"path=snapshot(/proc)+engine  started={datetime.now(UTC).isoformat()}")
    print("-" * 78)

    if args.curve:
        return _recall_vs_lifetime(engine, boot, args)

    results: dict[str, dict] = {}

    for name, case, expect in POSITIVES:
        outcomes = [_run_positive(engine, boot, case, expect, args.poll) for _ in range(args.runs)]
        tp = outcomes.count("TP")
        fn = outcomes.count("FN")
        invalid = outcomes.count("invalid")
        valid = tp + fn
        lo, hi, _center = wilson(tp, valid)
        raw = tp / valid if valid else 0.0
        results[name] = {
            "kind": "positive", "expect": expect, "TP": tp, "FN": fn, "invalid": invalid,
            "valid": valid, "recall": raw, "recall_ci95": [lo, hi],
        }
        recall_txt = f"{raw:.3f} CI95[{lo:.3f},{hi:.3f}]" if valid else "n/a (no valid runs)"
        print(f"{name:28} POSITIVE  TP={tp:<3} FN={fn:<3} invalid={invalid:<3} "
              f"recall={recall_txt}")

    for name, argv, expect, lifetime in SHORT_POSITIVES:
        outcomes = [
            _run_short_positive(engine, boot, argv, expect, lifetime, args.poll)
            for _ in range(args.runs)
        ]
        tp = outcomes.count("TP")
        fn = outcomes.count("FN")
        lo, hi, _center = wilson(tp, tp + fn)
        raw = tp / (tp + fn) if (tp + fn) else 0.0
        results[name] = {
            "kind": "short_positive", "expect": expect, "lifetime_s": lifetime,
            "TP": tp, "FN": fn, "recall": raw, "recall_ci95": [lo, hi],
        }
        print(f"{name:28} SHORTPOS  TP={tp:<3} FN={fn:<3} life={lifetime:<5} "
              f"recall={raw:.3f} CI95[{lo:.3f},{hi:.3f}]")

    for name, argv in BENIGN:
        outcomes = [_run_benign(engine, boot, argv, args.poll) for _ in range(args.runs)]
        fp = outcomes.count("FP")
        tn = outcomes.count("TN")
        lo, hi, _center = wilson(fp, fp + tn)
        raw = fp / (fp + tn) if (fp + tn) else 0.0
        results[name] = {
            "kind": "benign", "FP": fp, "TN": tn, "n": fp + tn,
            "fp_rate": raw, "fp_rate_ci95": [lo, hi],
        }
        print(f"{name:28} BENIGN    FP={fp:<3} TN={tn:<3} "
              f"fp_rate={raw:.3f} CI95[{lo:.3f},{hi:.3f}]")

    print("-" * 78)
    pos_valid = sum(r["valid"] for r in results.values() if r["kind"] == "positive")
    pos_tp = sum(r["TP"] for r in results.values() if r["kind"] == "positive")
    ben_n = sum(r["n"] for r in results.values() if r["kind"] == "benign")
    ben_fp = sum(r["FP"] for r in results.values() if r["kind"] == "benign")
    rlo, rhi, _rc = wilson(pos_tp, pos_valid)
    flo, fhi, _fc = wilson(ben_fp, ben_n)
    rc = pos_tp / pos_valid if pos_valid else 0.0
    fc = ben_fp / ben_n if ben_n else 0.0
    print(f"OVERALL recall={rc:.3f} CI95[{rlo:.3f},{rhi:.3f}] (TP={pos_tp}/{pos_valid})   "
          f"fp_rate={fc:.3f} CI95[{flo:.3f},{fhi:.3f}] (FP={ben_fp}/{ben_n})")
    print("Note: preliminary; snapshot path only; not malware in the wild. "
          "0 observations does not mean 0% — read the CI upper bound.")

    if args.out:
        payload = {
            "profile": {"kernel": kernel, "poll_seconds": args.poll, "runs": args.runs,
                        "path": "snapshot(/proc)+engine", "generated_at": datetime.now(UTC).isoformat()},
            "scenarios": results,
            "overall": {"recall": rc, "recall_ci95": [rlo, rhi], "tp": pos_tp, "valid": pos_valid,
                        "fp_rate": fc, "fp_rate_ci95": [flo, fhi], "fp": ben_fp, "benign_n": ben_n},
        }
        with open(args.out, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)
        print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
