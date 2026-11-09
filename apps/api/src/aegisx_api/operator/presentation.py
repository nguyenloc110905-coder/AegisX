"""Vietnamese operator text from existing projections; no queries or verdicts."""

import unicodedata
from typing import Any

_LIMITATION = (
    "Match là bằng chứng theo rule, chưa xác nhận họ mã độc. "
    "Không có match/Incident không chứng minh máy an toàn hay đủ độ phủ. "
    "Realtime phụ thuộc sức khỏe runtime; mạng vẫn dựa trên snapshot. AegisX không chặn tấn công."
)
_RULES = {
    "LISTENER_OPENED": (
        "Một địa chỉ/cổng lắng nghe mới xuất hiện giữa hai lần lấy mẫu đầy đủ (snapshot).",
        "Dịch vụ hợp lệ cũng mở cổng; không chứng minh kết nối từ xa hay tấn công.",
    ),
    "EFFECTIVE_UID_ZERO_TRANSITION": (
        "Mã người dùng hiệu lực của một tác vụ đổi từ khác 0 sang 0 (root).",
        "Cụ thể: EUID đổi trong cùng initial user namespace.",
        "sudo và công cụ hợp lệ cũng tạo tín hiệu này; chưa biết có được cấp phép "
        "hay có khai thác lỗ hổng.",
    ),
    "EXEC_TEMP_PATH": (
        "Chương trình được chạy qua đường dẫn trong thư mục tạm, với mã người dùng khác 0.",
        "Cụ thể: real UID khác 0; đường dẫn thuộc /tmp, /var/tmp hoặc /dev/shm.",
        "Đường dẫn được báo cáo không xác định file thực sự hay nội dung; "
        "phần mềm hợp lệ cũng có thể chạy như vậy.",
    ),
    "EXEC_TEMP_PATH_UID0": (
        "Chương trình được chạy qua đường dẫn trong thư mục tạm, với mã người dùng 0 (root).",
        "Cụ thể: real UID 0; đường dẫn thuộc /tmp, /var/tmp hoặc /dev/shm.",
        "real UID 0 tại lần exec không chứng minh tăng quyền, effective UID hay mã độc; "
        "đường dẫn không xác định file thực sự.",
    ),
    "EXEC_FD_PATH": (
        "Chương trình được chạy qua đường dẫn tham chiếu một file hoặc thư mục đang mở.",
        "Cụ thể: đường dẫn file descriptor (FD) thuộc /proc/.../fd hoặc /dev/fd.",
        "Không xác định file phía sau FD, không chứng minh mã độc chạy trong RAM; "
        "phần mềm hợp lệ cũng dùng FD.",
    ),
    "EXEC_ZERO_LINK_FILE": (
        "File cuối cùng dùng để chạy chương trình không có tên liên kết trong hệ thống file "
        "tại thời điểm quan sát.",
        "Cụ thể: file regular cuối exec có 0 hard link, theo ngữ cảnh kernel v2 khả dụng.",
        "File có thể ẩn danh hoặc được unlink hợp lệ; chưa biết script gốc, "
        "ý định xóa hay nội dung file.",
    ),
}


def _text(value: object) -> str:
    if value is None:
        return "chưa rõ"
    # Bound before and after escaping; never leave active terminal/format controls.
    raw = str(value)
    escaped = "".join(
        f"\\u{ord(char):04x}" if unicodedata.category(char).startswith("C") else char
        for char in raw[:512]
    )
    return escaped[:512] + (
        "… [rút gọn; xem --json]" if len(raw) > 512 or len(escaped) > 512 else ""
    )


def _mapping(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _flag(value: object) -> str:
    return str(value).lower() if isinstance(value, bool) else _text(value)


def _detection(row: dict[str, Any], number: int) -> list[str]:
    rule = row.get("rule_id")
    explanation = _RULES.get(rule) if isinstance(rule, str) else None
    lines = [
        f"{number}. {_text(rule)} · Mức: {_text(row.get('severity'))} · "
        f"Điểm đóng góp: {_text(row.get('score_contribution'))}",
        f"   Thời điểm: {_text(row.get('timestamp'))} · Thiết bị: {_text(row.get('device_id'))}",
    ]
    if explanation is None:
        lines.append("   Rule chưa có diễn giải; chỉ biết bản ghi đã khớp rule được lưu.")
    else:
        lines.extend(f"   {sentence}" for sentence in explanation)
    identifier = row.get("id")
    if identifier is not None:
        lines.extend(
            [
                f"   Chi tiết: aegisx show detection {_text(identifier)}",
                f"   Dữ liệu gốc đã chiếu: aegisx show detection {_text(identifier)} --json",
            ]
        )
    event = row.get("source_event_id")
    if event is not None:
        lines.append(f"   Event nguồn: aegisx show event {_text(event)}")
        lines.append(
            "   Bước tiếp: mở Event nguồn bằng lệnh trên, đối chiếu với hoạt động bạn dự kiến."
        )
    return lines


def _status(document: dict[str, Any]) -> str:
    overview = _mapping(document.get("overview"))
    stored = _mapping(document.get("stored_evidence"))
    lines = [
        f"Trạng thái AegisX · {_text(document.get('generated_at'))}",
        f"Cơ sở dữ liệu: {_text(document.get('database'))}",
        f"Agent cục bộ: {_text(document.get('local_agent'))}",
        "Thiết bị: "
        f"đăng ký={_text(overview.get('enrolled_devices'))} · "
        f"gần đây={_text(overview.get('recent_devices'))} · "
        f"cũ/chưa có={_text(overview.get('stale_devices'))}",
        "Incident đang mở/cần xem: "
        f"có bằng chứng={_text(overview.get('evidence_backed_incidents'))} · "
        f"thiếu bằng chứng={_text(overview.get('invalid_active_incidents'))}",
        "Tín hiệu trong 24 giờ: "
        f"nhóm={_text(overview.get('security_signal_groups_24h'))} · "
        f"match={_text(overview.get('security_signal_matches_24h'))} · "
        f"thông tin={_text(overview.get('informational_matches_24h'))}",
        "Bằng chứng đã lưu: "
        f"Event={_text(stored.get('events'))} · Detection={_text(stored.get('detections'))} · "
        f"Candidate={_text(stored.get('candidates'))}",
        f"Chi tiết tóm tắt trong --json: tối đa {_text(document.get('summary_limit'))} "
        "Incident/nhóm; số đếm trên không lấy từ danh sách đã giới hạn.",
    ]
    if document.get("kind") == "watch":
        lines.append(
            f"Theo dõi lấy mẫu mỗi {_text(document.get('interval_seconds'))} giây; "
            "không phải luồng sự kiện liên tục."
        )
    lines.append(
        "Bước tiếp: aegisx detections --limit 10; nếu có match, mở Event nguồn và "
        "đối chiếu với hoạt động bạn dự kiến. Nếu runtime thiếu/cũ/suy giảm, "
        "kiểm tra agent trước khi đánh giá độ phủ."
    )
    lines.append(_LIMITATION)
    return "\n".join(lines)


def render_operator_document(document: dict[str, Any]) -> str | None:
    """Render supported projections only, without changing their JSON representation."""
    kind = document.get("kind")
    if kind in ("status", "watch"):
        return _status(document)
    if kind == "show" and document.get("object_kind") == "detection":
        item = document.get("item")
        if item is None:
            return "Không tìm thấy Detection (NOT_FOUND)."
        row = _mapping(item)
        lines = ["Chi tiết Detection", *_detection(row, 1)]
        evidence = row.get("evidence_event_ids")
        if isinstance(evidence, list):
            lines.append(
                f"Event bằng chứng: {len(evidence[:200])} hiển thị; "
                f"evidence_has_more={_flag(row.get('evidence_has_more'))}"
            )
            lines.extend(f"   aegisx show event {_text(event)}" for event in evidence[:200])
        lines.append(_LIMITATION)
        return "\n".join(lines)
    if kind == "detections":
        raw_rows = document.get("rows")
        rows = raw_rows[:200] if isinstance(raw_rows, list) else []
        lines = [
            f"Detection: {len(rows)} hiển thị; offset={_text(document.get('offset'))}; "
            f"has_more={_flag(document.get('has_more'))}"
        ]
        for number, row in enumerate(rows, 1):
            lines.extend(_detection(_mapping(row), number))
        if not rows:
            lines.append("Không có Detection khớp truy vấn đã chọn.")
        offset = document.get("offset")
        if document.get("has_more") is True and type(offset) is int:
            lines.append(
                f"Còn kết quả: giữ nguyên bộ lọc và --limit, dùng --offset {offset + len(rows)}."
            )
        lines.append(_LIMITATION)
        return "\n".join(lines)
    return None
