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

_BEHAVIOR_RULES = {
    "BASH_SOCKET_SHELL_V1": "Lệnh shell có mẫu nối đầu vào/đầu ra của shell với socket TCP.",
    "NETCAT_EXEC_SHELL_V1": "Lệnh netcat yêu cầu chạy shell qua kết nối mạng.",
    "PYTHON_SOCKET_SHELL_V1": (
        "Mã Python trong command line nối socket với đầu vào/đầu ra của shell."
    ),
    "PERL_SOCKET_SHELL_V1": "Mã Perl trong command line có mẫu shell qua socket.",
    "PHP_SOCKET_SHELL_V1": "Mã PHP trong command line có mẫu shell qua socket.",
    "RUBY_SOCKET_SHELL_V1": "Mã Ruby trong command line có mẫu shell qua socket.",
    "DOWNLOAD_PIPE_SHELL_V1": "Lệnh tải nội dung bằng curl/wget rồi đưa trực tiếp vào shell.",
    "DECODE_PIPE_SHELL_V1": "Lệnh giải mã base64 rồi đưa nội dung trực tiếp vào shell.",
    "SHELL_HISTORY_DISABLE_V1": "Lệnh shell yêu cầu tắt hoặc xóa lịch sử lệnh.",
    "AUDIT_DISABLE_V1": "Command line yêu cầu tắt ghi nhận audit của Linux.",
    "SETUID_SHELL_V1": "Lệnh chmod yêu cầu bật setuid cho đường dẫn shell.",
    "RAW_DEVICE_OVERWRITE_V1": (
        "Lệnh dd yêu cầu ghi dữ liệu zero/random trực tiếp lên thiết bị đĩa."
    ),
    "RECURSIVE_ROOT_DELETE_V1": "Lệnh rm yêu cầu xóa đệ quy root và bỏ bảo vệ root.",
    "STRATUM_MINER_V1": (
        "Command line của chương trình đào tiền có pool Stratum và tham số tài khoản."
    ),
}


def _priority(value: object) -> str:
    if type(value) is not int or not 0 <= value <= 100:
        return "CHƯA RÕ"
    if value >= 90:
        return "KHẨN CẤP"
    if value >= 70:
        return "ƯU TIÊN CAO"
    if value >= 40:
        return "CẦN XEM"
    return "NGỮ CẢNH" if value else "KHÔNG CÓ MATCH ĐƯỢC CHẤM"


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
    behavior = _BEHAVIOR_RULES.get(rule) if isinstance(rule, str) else None
    if behavior is not None:
        lines.extend(
            [
                f"   Ưu tiên xử lý: {_priority(row.get('score_contribution'))}",
                f"   {behavior}",
                "   Bằng chứng: command line đầy đủ được quan sát qua snapshot; "
                "chưa chứng minh mọi câu lệnh đã thực thi hay kết nối thành công.",
            ]
        )
    elif explanation is None:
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


def _incident(row: dict[str, Any], number: int) -> list[str]:
    strong_command = (
        row.get("policy_id") == "STRONG_COMMAND_POLICY" and row.get("policy_version") == 1
    )
    title = "Mẫu lệnh rủi ro cao" if strong_command else _text(row.get("title"))
    summary = (
        "Đã quan sát command line đầy đủ khớp hành vi mạnh; "
        "mở Detection/Event để xem rule và tiến trình nguồn."
        if strong_command
        else _text(row.get("summary"))
    )
    lines = [
        f"{number}. {title}",
        f"   Rủi ro: {_text(row.get('risk_score'))}/100 · "
        f"{_priority(row.get('risk_score'))} · Mức: {_text(row.get('severity'))}",
        f"   Trạng thái: {_text(row.get('status'))} · Kết luận: {_text(row.get('disposition'))}",
        f"   Lý do: {summary}",
        f"   Policy: {_text(row.get('policy_id'))} v{_text(row.get('policy_version'))} · "
        f"Độ chắc của bằng chứng: {_text(row.get('confidence'))}",
        "   Điểm là mức ưu tiên xử lý, không phải xác suất mã độc; "
        "Incident mở không đồng nghĩa đã xác nhận tấn công.",
    ]
    if row.get("id") is not None:
        lines.append(f"   Chi tiết: aegisx show incident {_text(row['id'])}")
    evidence = _mapping(row.get("evidence"))
    for key, kind in (
        ("events", "event"),
        ("detections", "detection"),
        ("candidates", "candidate"),
    ):
        references = _mapping(evidence.get(key))
        ids = references.get("ids")
        if isinstance(ids, list):
            lines.extend(f"   aegisx show {kind} {_text(identifier)}" for identifier in ids[:200])
            if references.get("has_more"):
                lines.append(f"   Còn bằng chứng {key}; xem --json và phân trang.")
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
    if kind == "incidents":
        raw = document.get("rows")
        rows = raw[:200] if isinstance(raw, list) else []
        lines = [
            f"Incident: {len(rows)} hiển thị; offset={_text(document.get('offset'))}; "
            f"has_more={_flag(document.get('has_more'))}"
        ]
        for number, row in enumerate(rows, 1):
            lines.extend(_incident(_mapping(row), number))
        if not rows:
            lines.append("Không có Incident trong truy vấn; không chứng minh máy an toàn.")
        return "\n".join(lines)
    if kind == "show" and document.get("object_kind") == "incident":
        item = document.get("item")
        if item is None:
            return "Không tìm thấy Incident (NOT_FOUND)."
        return "\n".join(["Chi tiết Incident", *_incident(_mapping(item), 1)])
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
