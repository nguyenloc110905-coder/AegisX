import pytest

from aegisx_api.detection.severity import SEVERITY_BANDS, severity_for_score


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (0, "informational"),
        (5, "informational"),
        (9, "informational"),
        (10, "low"),
        (20, "low"),
        (29, "low"),
        (30, "medium"),
        (35, "medium"),
        (59, "medium"),
        (60, "high"),
        (75, "high"),
        (79, "high"),
        (80, "critical"),
        (95, "critical"),
        (100, "critical"),
    ],
)
def test_severity_for_score_bands(score: int, expected: str) -> None:
    assert severity_for_score(score) == expected


@pytest.mark.parametrize("score", [-1, 101, 1000])
def test_severity_for_score_rejects_out_of_range(score: int) -> None:
    with pytest.raises(ValueError, match=r"within 0\.\.100"):
        severity_for_score(score)


@pytest.mark.parametrize("value", [True, False, 10.0, "10"])
def test_severity_for_score_rejects_non_int(value: object) -> None:
    with pytest.raises(ValueError, match="plain int"):
        severity_for_score(value)  # type: ignore[arg-type]


def test_bands_are_strictly_increasing_and_distinct() -> None:
    thresholds = [upper for upper, _ in SEVERITY_BANDS]
    assert thresholds == sorted(thresholds)
    assert len(set(thresholds)) == len(thresholds)
    labels = [band for _, band in SEVERITY_BANDS]
    assert len(set(labels)) == len(labels)
