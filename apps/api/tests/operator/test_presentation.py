from copy import deepcopy
from typing import Any

import pytest

from aegisx_api.operator.cli import _emit

DETECTION = "10000000-0000-0000-0000-000000000001"
EVENT = "20000000-0000-0000-0000-000000000002"
DEVICE = "30000000-0000-0000-0000-000000000003"


def detection(rule: str = "EXEC_FD_PATH") -> dict[str, Any]:
    return {
        "id": DETECTION,
        "source_event_id": EVENT,
        "device_id": DEVICE,
        "timestamp": "2026-11-09T01:02:03+00:00",
        "rule_id": rule,
        "severity": "low",
        "score_contribution": 10,
        "reason": "RAW_REASON_UNTRANSLATED",
    }


def document(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "version": 1,
        "kind": "detections",
        "rows": [row],
        "limit": 1,
        "offset": 7,
        "has_more": True,
    }


@pytest.mark.parametrize(
    ("rule", "fact", "limit"),
    [
        ("LISTENER_OPENED", "lắng nghe", "snapshot"),
        ("EFFECTIVE_UID_ZERO_TRANSITION", "EUID", "sudo"),
        ("EXEC_TEMP_PATH", "UID khác 0", "file thực sự"),
        ("EXEC_TEMP_PATH_UID0", "real UID 0", "effective UID"),
        ("EXEC_FD_PATH", "file descriptor", "RAM"),
        ("EXEC_ZERO_LINK_FILE", "hard link", "ý định xóa"),
    ],
)
def test_known_rule_explains_observation_and_its_limit(
    rule: str, fact: str, limit: str, capsys: pytest.CaptureFixture[str]
) -> None:
    row = detection(rule)
    value = document(row)
    original = deepcopy(value)
    _emit(value, as_json=False)
    out = capsys.readouterr().out
    assert fact in out and limit in out
    assert "Điểm đóng góp: 10" in out
    assert rule in out and "low" in out and row["timestamp"] in out and DEVICE in out
    assert f"aegisx show detection {DETECTION}" in out
    assert f"aegisx show event {EVENT}" in out
    assert "họ mã độc" in out and "xác nhận" in out
    assert "xác suất" not in out and "Điểm rủi ro" not in out
    assert value == original


def test_unknown_rule_does_not_borrow_semantics(capsys: pytest.CaptureFixture[str]) -> None:
    _emit(document(detection("FUTURE_RULE")), as_json=False)
    out = capsys.readouterr().out
    assert "FUTURE_RULE" in out and "chưa có diễn giải" in out
    assert "file descriptor" not in out and "sudo" not in out
    assert f"aegisx show detection {DETECTION} --json" in out
    assert "RAW_REASON_UNTRANSLATED" not in out


def test_detection_pagination_and_empty_query_are_explicit(
    capsys: pytest.CaptureFixture[str],
) -> None:
    value = document(detection())
    _emit(value, as_json=False)
    out = capsys.readouterr().out
    assert "1. " in out and "offset=7" in out and "has_more=true" in out
    assert "--offset 8" in out
    value.update(rows=[], has_more=False)
    _emit(value, as_json=False)
    out = capsys.readouterr().out
    assert "Không có Detection khớp truy vấn" in out
    assert "has_more=false" in out and "--offset" not in out
    assert "không chứng minh máy an toàn" in out


def test_show_detection_includes_bounded_evidence_and_missing_result(
    capsys: pytest.CaptureFixture[str],
) -> None:
    row = detection("EXEC_ZERO_LINK_FILE")
    extra_event = "40000000-0000-0000-0000-000000000004"
    row.update(evidence_event_ids=[EVENT, extra_event], evidence_has_more=True)
    _emit({"kind": "show", "object_kind": "detection", "item": row}, as_json=False)
    out = capsys.readouterr().out
    assert "hard link" in out and f"aegisx show event {extra_event}" in out
    assert "evidence_has_more=true" in out
    _emit(
        {"kind": "show", "object_kind": "detection", "item": None, "error": "NOT_FOUND"},
        as_json=False,
    )
    assert "Không tìm thấy Detection (NOT_FOUND)" in capsys.readouterr().out


@pytest.mark.parametrize("kind", ["status", "watch"])
@pytest.mark.parametrize(
    "runtime",
    [
        "Enhanced realtime healthy · reported lost=0 · credentials not requested",
        "Enhanced realtime degraded · reported lost=7",
        "Polling fallback; realtime coverage interrupted",
        "Local agent status unavailable or stale",
        "Unknown future runtime state",
    ],
)
def test_status_preserves_exact_runtime_and_distinguishes_counts(
    kind: str, runtime: str, capsys: pytest.CaptureFixture[str]
) -> None:
    value = {
        "kind": kind,
        "database": "reachable",
        "local_agent": runtime,
        "generated_at": "2026-11-09T01:02:03+00:00",
        "overview": {
            "enrolled_devices": 3,
            "recent_devices": 1,
            "stale_devices": 2,
            "evidence_backed_incidents": 21,
            "invalid_active_incidents": 4,
            "security_signal_groups_24h": 5,
            "security_signal_matches_24h": 6,
            "informational_matches_24h": 7,
        },
        "stored_evidence": {"events": 100, "detections": 10, "candidates": 2},
        "attention": [],  # Count must come from overview, not the truncated detail array.
        "summary_limit": 20,
        "sampled": kind == "watch",
        "interval_seconds": 2,
    }
    _emit(value, as_json=False)
    out = capsys.readouterr().out
    assert runtime in out and "Cơ sở dữ liệu: reachable" in out
    assert "đăng ký=3" in out and "gần đây=1" in out and "cũ/chưa có=2" in out
    assert "có bằng chứng=21" in out and "thiếu bằng chứng=4" in out
    assert "nhóm=5" in out and "match=6" in out and "thông tin=7" in out
    assert "tối đa 20" in out and "không chứng minh máy an toàn" in out
    if kind == "watch":
        assert "lấy mẫu" in out and "2 giây" in out


def test_missing_fields_do_not_turn_into_healthy_or_zero_counts(
    capsys: pytest.CaptureFixture[str],
) -> None:
    _emit({"kind": "status"}, as_json=False)
    out = capsys.readouterr().out
    assert "chưa rõ" in out and "đăng ký=0" not in out and "healthy" not in out
    _emit(document({"rule_id": "UNKNOWN"}), as_json=False)
    out = capsys.readouterr().out
    assert "Điểm đóng góp: chưa rõ" in out
    assert "aegisx show event None" not in out


def test_all_projected_text_is_terminal_safe_and_bounded(
    capsys: pytest.CaptureFixture[str],
) -> None:
    hostile = "BAD\n\x1b[2J\r\t\u202e\u2066" + "x" * 10000
    row = dict.fromkeys(detection(), hostile)
    row.update(evidence_event_ids=[hostile], evidence_has_more=True)
    _emit({"kind": "show", "object_kind": "detection", "item": row}, as_json=False)
    _emit(
        {
            "kind": "watch",
            "database": hostile,
            "local_agent": hostile,
            "generated_at": hostile,
            "overview": dict.fromkeys(["enrolled_devices"], hostile),
            "summary_limit": hostile,
            "interval_seconds": hostile,
        },
        as_json=False,
    )
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\r" not in out and "\t" not in out
    assert "\u202e" not in out and "\u2066" not in out and "BAD\n" not in out
    assert "\\u001b" in out and "\\u202e" in out
    assert len(out) < 20000


@pytest.mark.parametrize(
    "value",
    [
        {"kind": "devices", "rows": []},
        {"kind": "events", "rows": []},
        {"kind": "candidates", "rows": []},
        {"kind": "incidents", "rows": []},
        {"kind": "fd-summary"},
        {"kind": "show", "object_kind": "event", "item": {}},
        {"kind": "show", "object_kind": "incident", "item": {}},
        {"error": "QUERY_UNAVAILABLE"},
    ],
)
def test_renderer_defers_other_documents_without_modifying_them(value: dict[str, Any]) -> None:
    from aegisx_api.operator.presentation import render_operator_document

    original = deepcopy(value)
    assert render_operator_document(value) is None
    assert value == original


def test_zero_status_reports_only_counts_without_a_safety_verdict(
    capsys: pytest.CaptureFixture[str],
) -> None:
    _emit(
        {
            "kind": "status",
            "overview": {
                "enrolled_devices": 0,
                "recent_devices": 0,
                "stale_devices": 0,
                "evidence_backed_incidents": 0,
                "invalid_active_incidents": 0,
                "security_signal_groups_24h": 0,
                "security_signal_matches_24h": 0,
                "informational_matches_24h": 0,
            },
        },
        as_json=False,
    )
    out = capsys.readouterr().out
    assert "đăng ký=0" in out and "match=0" in out and "có bằng chứng=0" in out
    assert "không chứng minh máy an toàn hay đủ độ phủ" in out
    assert "Máy an toàn" not in out and "healthy" not in out


@pytest.mark.parametrize(
    ("rule", "plain_observation"),
    [
        ("LISTENER_OPENED", "Một địa chỉ/cổng lắng nghe mới xuất hiện"),
        ("EFFECTIVE_UID_ZERO_TRANSITION", "Mã người dùng hiệu lực của một tác vụ đổi"),
        ("EXEC_TEMP_PATH", "Chương trình được chạy qua đường dẫn trong thư mục tạm"),
        ("EXEC_TEMP_PATH_UID0", "Chương trình được chạy qua đường dẫn trong thư mục tạm"),
        ("EXEC_FD_PATH", "Chương trình được chạy qua đường dẫn tham chiếu"),
        ("EXEC_ZERO_LINK_FILE", "File cuối cùng dùng để chạy chương trình"),
    ],
)
def test_operator_gets_plain_observation_then_a_read_only_next_step(
    rule: str, plain_observation: str, capsys: pytest.CaptureFixture[str]
) -> None:
    _emit(document(detection(rule)), as_json=False)
    out = capsys.readouterr().out
    assert out.splitlines()[3].strip().startswith(plain_observation)
    assert "Bước tiếp: mở Event nguồn" in out
    assert "đối chiếu với hoạt động bạn dự kiến" in out


def test_status_points_to_detection_list_and_expected_activity(
    capsys: pytest.CaptureFixture[str],
) -> None:
    _emit({"kind": "status"}, as_json=False)
    out = capsys.readouterr().out
    assert "Bước tiếp: aegisx detections --limit 10" in out
    assert "đối chiếu với hoạt động bạn dự kiến" in out
