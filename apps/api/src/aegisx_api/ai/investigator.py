"""
AegisX AI Investigator — server-side Gemini integration.
API key stays on the server, never exposed to agents/clients.
"""
from __future__ import annotations

import os
from typing import Any

from google import genai
from google.genai import types

GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "")
# Best quota available: 15 RPM, 500 RPD
GEMINI_MODEL = os.environ.get("GEMINI_MODEL", "gemini-3.5-flash-lite")

_CLIENT: genai.Client | None = None


def _client() -> genai.Client:
    global _CLIENT
    if _CLIENT is None:
        if not GEMINI_API_KEY:
            raise RuntimeError(
                "GEMINI_API_KEY environment variable not set. "
                "Set it on the API server — agents/clients do NOT need this key."
            )
        _CLIENT = genai.Client(api_key=GEMINI_API_KEY)
    return _CLIENT


SYSTEM_PROMPT = """You are AegisX, an expert Linux endpoint security analyst.
You receive raw telemetry (events, detections, correlation candidates) from a monitored Linux host.
Your job is to:
1. Explain in plain language what is happening on the machine
2. Assess the risk level and why
3. Identify which process/user/connection is most suspicious
4. Recommend a concrete response action (kill process, block IP, isolate machine, or monitor only)
5. Give your confidence level (low/medium/high)

Be concise and actionable. Respond in the same language the user writes in.
Do NOT make up information — only use what is in the provided context.
"""


def _format_context(
    device: dict[str, Any],
    events: list[dict[str, Any]],
    detections: list[dict[str, Any]],
    candidates: list[dict[str, Any]],
    incident: dict[str, Any] | None = None,
) -> str:
    lines: list[str] = ["=== DEVICE ==="]
    lines.append(f"Name: {device.get('name')} | OS: {device.get('os')} {device.get('os_version')}")
    lines.append(f"Kernel: {device.get('kernel')} | Arch: {device.get('architecture')}")

    if incident:
        lines += [
            "",
            "=== INCIDENT ===",
            f"Title: {incident.get('title')}",
            f"Severity: {incident.get('severity')} | Risk: {incident.get('risk_score')}/100",
            f"Status: {incident.get('status')} | Confidence: {incident.get('confidence')}",
            f"Summary: {incident.get('summary', '—')}",
        ]

    if detections:
        lines += ["", "=== DETECTIONS ==="]
        for d in detections[:10]:
            lines.append(
                f"- Rule: {d.get('rule_id')} | Severity: {d.get('severity')} "
                f"| Score: {d.get('score_contribution')} | Reason: {d.get('reason')}"
            )

    if candidates:
        lines += ["", "=== CORRELATION CANDIDATES ==="]
        for c in candidates[:5]:
            lines.append(
                f"- Strategy: {c.get('strategy_id')} | Confidence: {c.get('confidence')} "
                f"| Score: {c.get('aggregate_score')} | PID: {c.get('pid')}"
            )

    if events:
        lines += ["", f"=== RECENT EVENTS (last {len(events)}) ==="]
        for e in events[:30]:
            event_type = e.get("event_type", "")
            data = e.get("data", {})
            ts = str(e.get("timestamp", ""))[:19]
            if "process" in event_type:
                detail = f"pid={data.get('pid')} name={data.get('name')} exe={data.get('executable', '')[:40]}"
            elif "network" in event_type:
                detail = (
                    f"pid={e.get('process_id')} "
                    f"{e.get('local_ip')}:{e.get('local_port')} → "
                    f"{e.get('remote_ip')}:{e.get('remote_port')}"
                )
            else:
                detail = str(data)[:80]
            lines.append(f"  [{ts}] {event_type}: {detail}")

    return "\n".join(lines)


async def investigate(
    device: dict[str, Any],
    events: list[dict[str, Any]],
    detections: list[dict[str, Any]],
    candidates: list[dict[str, Any]],
    incident: dict[str, Any] | None = None,
    user_question: str = "Phân tích tình trạng bảo mật của máy này.",
) -> str:
    """
    Call Gemini to analyse telemetry context and return a security assessment.
    This runs on the API server. The Gemini API key never leaves the server.
    """
    context = _format_context(device, events, detections, candidates, incident)
    prompt = f"{context}\n\n=== CÂU HỎI ===\n{user_question}"

    client = _client()
    response = await asyncio.get_event_loop().run_in_executor(
        None,
        lambda: client.models.generate_content(
            model=GEMINI_MODEL,
            contents=prompt,
            config=types.GenerateContentConfig(
                system_instruction=SYSTEM_PROMPT,
                temperature=0.2,
                max_output_tokens=1024,
            ),
        ),
    )
    return response.text or "Gemini không trả về kết quả."


import asyncio  # noqa: E402 (keep at bottom to avoid circular at module load)
