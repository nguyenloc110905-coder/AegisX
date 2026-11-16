"""The single source of truth mapping a numeric score to a severity band.

Severity is investigation urgency, not a probability that an event is malicious.
A weak context signal keeps a low score and therefore a low band; a strongly
dangerous observed behavior keeps a high score and therefore a high band. The
same thresholds apply to a single detection's ``score_contribution`` and to an
incident's aggregate ``risk_score`` so both read consistently.
"""

from aegisx_api.detection.types import DetectionSeverity

# Half-open upper bounds: a score below the threshold takes that band. A score at
# or above the final threshold is ``critical``. Scores are the 0..100 range the
# Detection and Incident models constrain.
SEVERITY_BANDS: tuple[tuple[int, DetectionSeverity], ...] = (
    (10, "informational"),
    (30, "low"),
    (60, "medium"),
    (80, "high"),
)
_CRITICAL: DetectionSeverity = "critical"


def severity_for_score(score: int) -> DetectionSeverity:
    """Return the severity band for ``score`` (0..100).

    Raises ``ValueError`` outside the supported range so a miscomputed score
    surfaces instead of silently collapsing into a band.
    """
    if type(score) is not int or isinstance(score, bool):
        raise ValueError("score must be a plain int")
    if not 0 <= score <= 100:
        raise ValueError("score must be within 0..100")
    for upper, band in SEVERITY_BANDS:
        if score < upper:
            return band
    return _CRITICAL
