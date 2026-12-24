"""Plain-language (Vietnamese) explanations of what AegisX saw, for people who are
not security engineers: one sentence per finding saying *what the program/file does*
and *why that is worrying*, plus the full "details" page behind each alert.

Everything taken from the process or file (command line, file name, embedded text)
is attacker-controlled, so it is HTML-escaped and wrapped before it reaches a dialog.
"""

from __future__ import annotations

import html
import pwd
from collections.abc import Iterable
from pathlib import Path

from aegisx_api.operator.scan import ScanReport
from aegisx_api.protect.procscan import ProcessVerdict

_SHELL = ("Mở một shell nối thẳng vào kết nối mạng — kiểu \"reverse shell\": người ở máy khác "
          "có thể gõ lệnh điều khiển máy bạn.")


def _lang_shell(lang: str) -> str:
    return (f"Đoạn mã {lang} mở kết nối mạng rồi gắn shell vào đó — reverse shell viết bằng "
            f"{lang}, cho phép điều khiển máy bạn từ xa.")


RULE_TEXT: dict[str, str] = {
    # Behavior (command line) rules.
    "BASH_SOCKET_SHELL_V1": _SHELL,
    "BASH_FD_SOCKET_SHELL_V1": _SHELL,
    "NETCAT_EXEC_SHELL_V1": "netcat được dùng để chạy shell (-e/-c) — mở cửa cho người khác "
                            "điều khiển máy từ xa.",
    "SOCAT_SHELL_V1": "socat nối một shell vào địa chỉ mạng — cho phép điều khiển máy từ xa.",
    "PYTHON_SOCKET_SHELL_V1": _lang_shell("Python"),
    "PERL_SOCKET_SHELL_V1": _lang_shell("Perl"),
    "PHP_SOCKET_SHELL_V1": _lang_shell("PHP"),
    "RUBY_SOCKET_SHELL_V1": _lang_shell("Ruby"),
    "DOWNLOAD_PIPE_SHELL_V1": "Tải nội dung từ Internet (curl/wget) rồi chạy thẳng bằng shell, "
                              "không kiểm tra — cách rất phổ biến để cài mã độc.",
    "DECODE_PIPE_SHELL_V1": "Giải mã dữ liệu base64 rồi chạy ngay bằng shell — thường dùng để "
                            "giấu lệnh độc.",
    "SHELL_HISTORY_DISABLE_V1": "Tắt lịch sử lệnh của shell — thường dùng để xoá dấu vết.",
    "AUDIT_DISABLE_V1": "Tắt hệ thống ghi nhật ký kiểm toán (audit) — né giám sát, xoá dấu vết.",
    "SECURITY_TOOL_TAMPER_V1": "Dừng hoặc xoá công cụ giám sát bảo mật / nhật ký hệ thống.",
    "SETUID_SHELL_V1": "Gắn quyền setuid cho shell — ai chạy shell đó cũng có quyền root "
                       "(cửa hậu leo thang quyền).",
    "RAW_DEVICE_OVERWRITE_V1": "Ghi đè trực tiếp lên ổ đĩa — có thể xoá sạch toàn bộ dữ liệu.",
    "RECURSIVE_ROOT_DELETE_V1": "Xoá toàn bộ hệ thống (rm -rf / --no-preserve-root).",
    "STRATUM_MINER_V1": "Chương trình đào tiền ảo kết nối tới pool — chiếm CPU và điện của máy.",
    "SELINUX_ENFORCE_DISABLE_V1": "Tắt chế độ bảo vệ SELinux của hệ thống.",
    "FIREWALL_DISABLE_V1": "Tắt tường lửa hoặc cho phép mọi kết nối vào máy.",
    "FILE_IMMUTABLE_SET_V1": "Khoá file không cho xoá/sửa (chattr +i) — mã độc hay dùng "
                             "để bám trụ.",
    "SSH_AUTHORIZED_KEYS_WRITE_V1": "Thêm khoá vào authorized_keys — cho phép người khác đăng "
                                    "nhập SSH vào máy không cần mật khẩu (cửa hậu).",
    "ROOT_USER_ADD_V1": "Tạo hoặc sửa tài khoản có UID 0 — một tài khoản root ẩn.",
    # Where the program's code comes from.
    "PROC_FILELESS_MEMFD": "Chương trình chạy từ bộ nhớ, không có file trên ổ đĩa (\"fileless\") "
                           "— kỹ thuật né phần mềm diệt virus.",
    "PROC_EXEC_FROM_SHM": "Chương trình chạy từ /dev/shm (bộ nhớ dùng chung) — chỗ mã độc "
                          "hay ẩn.",
    "PROC_EXEC_FROM_TEMP": "Chương trình chạy từ thư mục tạm (/tmp) — phần mềm bình thường "
                           "hiếm khi làm vậy.",
    "PROC_EXE_DELETED": "File của chương trình đã bị xoá khỏi ổ đĩa trong khi nó vẫn chạy — mã "
                        "độc hay tự xoá để giấu mình.",
    "PROC_SHELL_STDIO_SOCKET": "Shell này nhận lệnh từ mạng: đầu vào và đầu ra của nó đều "
                               "nối vào một kết nối mạng — đúng định nghĩa reverse shell, "
                               "người ở đầu kia đang điều khiển máy bạn.",
    "PROC_NETTOOL_LISTEN": "Công cụ mạng thô (netcat/socat) đang mở cổng cho máy khác kết nối "
                           "vào — bước chuẩn bị của bind shell / cửa hậu.",
    "PERSIST_RUNS_FROM_TEMP": "Được cài để tự chạy lại (định kỳ hoặc khi đăng nhập) một "
                              "chương trình nằm trong thư mục tạm — cách mã độc bám trụ.",
    "SSH_KEY_ADDED": "Có khoá SSH mới được thêm vào danh sách được phép đăng nhập — ai giữ khoá "
                     "này có thể vào máy bạn mà không cần mật khẩu (cửa hậu phổ biến).",
    "SHELL_NETWORK_REDIRECT": _SHELL,
    "NETWORK_PIPE_SHELL": "Kết nối mạng được nối thẳng vào một shell (qua nc/telnet/openssl/"
                          "mkfifo) — reverse shell: người ở xa gõ lệnh trên máy bạn.",
    "SCRIPT_SOCKET_SHELL": "Đoạn mã (Python/Perl/Ruby/Node/awk…) mở kết nối mạng rồi chạy shell — "
                           "reverse shell viết bằng ngôn ngữ script.",
    "ENCODED_CODE_EXEC": "Chạy đoạn mã đã được mã hoá/nén (base64, zlib…) — giấu mục đích thật.",
    "DOWNLOAD_CODE_EXEC": "Tải mã từ mạng rồi chạy luôn, không kiểm tra.",
    "DOWNLOAD_CHMOD_EXEC": "Tải file vào thư mục tạm, gán quyền chạy rồi chạy — kiểu cài mã độc.",
    "PROC_EXEC_FROM_FD": "Chạy chương trình thẳng từ một file đang mở trong bộ nhớ (fileless) — "
                         "không để lại file trên ổ đĩa.",
    "HISTORY_WIPE": "Xoá hoặc vô hiệu lịch sử lệnh — xoá dấu vết.",
    "AEGISX_TAMPER": "Cố tắt hoặc giết chính AegisX — mã độc hay làm vậy trước khi hành động.",
    "CRED_EXFIL": "Gửi khoá riêng / file chứa thông tin đăng nhập ra mạng.",
    "CRED_FILE_READ": "Đọc khoá riêng / file chứa thông tin đăng nhập.",
    "CRED_BROWSER_STORE": "Sao chép kho mật khẩu/cookie của trình duyệt.",
    "CRED_SHADOW_READ": "Cố đọc file chứa mật khẩu (đã băm) của hệ thống.",
    "CONTEXT_SECRET_SEARCH": "Lục tìm khoá/thông tin đăng nhập trên ổ đĩa.",
    "CONTEXT_CAP_SEARCH": "Tìm chương trình có quyền đặc biệt (capabilities) — dò đường leo quyền.",
    "CONTAINER_HOST_ESCAPE": "Chạy container được gắn toàn bộ ổ đĩa/quyền của máy thật — tương "
                             "đương có quyền root trên máy bạn.",
    "SERVE_FILES_TO_NETWORK": "Mở thư mục của bạn cho máy khác tải về qua mạng.",
    "MASS_ENCRYPT": "Mã hoá hàng loạt file — hành vi của ransomware (mã độc tống tiền).",
    "MASS_SHRED": "Huỷ không thể khôi phục rất nhiều file của bạn.",
    "GUARD_SHELL_SOCKET": "Một shell định chạy với đầu vào và đầu ra nối thẳng vào kết nối mạng — "
                          "reverse shell. Kernel đã từ chối nó trước khi kịp chạy.",
    "GUARD_MEMFD": "Một chương trình định chạy thẳng từ bộ nhớ (fileless). Kernel đã từ chối.",
    "GUARD_SHM": "Một chương trình định chạy từ /dev/shm. Kernel đã từ chối.",
    "CONTEXT_SCRIPT_FROM_PIPE": "Shell chạy một script chỉ tồn tại trong pipe (<(…)), không "
                                "có file trên đĩa — né việc bị quét file.",
    "CONTEXT_SHELL_FROM_PIPE": "Shell đọc lệnh từ một pipe thay vì từ bàn phím hay file.",
    "BEHAVIOR_CHAIN": "Nhiều bước đáng ngờ khác loại nối tiếp nhau từ cùng một nơi. Từng bước "
                      "thì vô hại; đi cùng nhau thì giống kẻ xâm nhập đang dò máy và lẩn trốn.",
    "CONTEXT_CHAIN": "Thêm một loại bước đáng ngờ từ cùng một nơi (ghi vào nhật ký, không hỏi).",
    "PATH_SHADOWS_COMMAND": "Thư mục tạm đứng đầu PATH và chứa chương trình trùng tên lệnh hệ "
                            "thống — gõ lệnh quen thuộc sẽ chạy bản giả.",
    "CONTEXT_PATH_TEMP": "PATH bị đổi để tìm chương trình trong thư mục tạm trước — bước chuẩn "
                         "bị để thay lệnh hệ thống bằng bản giả.",
    "SCRIPT_FROM_DELETED_FILE": "Chạy script từ một file đã bị xoá khỏi ổ đĩa — không còn gì để "
                                "kiểm tra lại.",
    "SCRIPT_FROM_MEMFD": "Chạy script nằm hoàn toàn trong bộ nhớ, không có file trên đĩa.",
    "CONTEXT_FILE_HELD_DELETED": "Xoá file nhưng vẫn giữ nó mở để đọc/ghi — dữ liệu còn đó mà "
                                 "không ai nhìn thấy file.",
    "STARTUP_CODE_FROM_TEMP": "Một biến môi trường (như BASH_ENV) bắt chương trình tự chạy một "
                              "file trong thư mục tạm trước khi làm việc của nó — cách chèn mã.",
    "CONTEXT_STARTUP_TEMP": "Một biến môi trường bảo chương trình tự chạy một file trong thư mục "
                            "tạm, nhưng file đó không tồn tại.",
    "LIBRARY_SHADOWED_FROM_TEMP": "Chương trình hệ thống bị trỏ sang thư mục tạm có thư viện trùng "
                                  "tên thư viện thật — cách chèn mã vào chương trình khác.",
    "CONTEXT_SEARCH_PATH_TEMP": "Chương trình được bảo tìm thư viện trong thư mục tạm "
                                "(LD_LIBRARY_PATH/PYTHONPATH); chưa thấy file nào giả mạo ở đó.",
    "PROC_SCRIPT_TEMP_LINK": "Lệnh này chỉ là liên kết tới một script nằm trong thư mục tạm — cách "
                             "giấu nơi thật sự chứa script.",
    "CONTEXT_CRON_EDIT": "Lịch chạy định kỳ (crontab) vừa bị thay hoặc xoá bằng lệnh.",
    "PRELOAD_FROM_TEMP": "Chương trình bị ép nạp một thư viện nằm trong thư mục tạm (LD_PRELOAD) — "
                         "mã trong đó chạy bên trong chương trình, có thể đọc trộm mật khẩu "
                         "hoặc giấu tiến trình.",
    "CONTEXT_PRELOAD_TEMP": "LD_PRELOAD trỏ vào một thư viện trong thư mục tạm, nhưng file đó "
                            "không tồn tại nên chưa có gì được nạp.",
    "ENVIRON_HARVEST": "Đọc biến môi trường của nhiều chương trình đang chạy — cách gom token và "
                       "mật khẩu mà chúng giữ trong đó.",
    "CONTEXT_ENVIRON_READ": "Đọc biến môi trường của một chương trình khác — có thể chứa token, "
                            "mật khẩu.",
    "CONTEXT_BUILT_HERE": "Chương trình vừa được biên dịch ngay trên máy này rồi chạy từ thư mục "
                          "tạm — việc bình thường khi lập trình.",
    "PROC_RUN_VIA_TEMP_LINK": "Chạy một chương trình hệ thống qua liên kết mang tên khác trong thư "
                              "mục tạm — cách giấu tên lệnh thật.",
    "CONTEXT_RAW_CONNECT": "Đoạn mã một dòng (python -c, perl -e…) tự mở kết nối mạng thô — chưa "
                           "hại, nhưng là bước đầu của reverse shell.",
    "CONTEXT_DETACHED": "Tách lệnh khỏi terminal để nó sống tiếp và khó lần ra ai đã chạy.",
    "CONTEXT_RECON_SWEEP": "Lần lượt xem tài khoản, hệ thống, mạng của máy — bước dò thông tin.",
    "PERSIST_WINDOWS_NAME": "Dùng tên chương trình hệ thống của Windows (như svchost) trên "
                            "Linux — kiểu nguỵ trang để trông vô hại.",
    "PIPE_DECODE_TO_SHELL": "Giải mã dữ liệu (base64…) rồi đưa thẳng vào shell để chạy — "
                            "cách giấu lệnh thật khỏi mắt người xem.",
    "PIPE_DOWNLOAD_TO_SHELL": "Tải nội dung từ mạng (curl/wget) rồi đưa thẳng vào shell để chạy, "
                              "không kiểm tra — cách rất phổ biến để cài mã độc.",
    "PROC_SCRIPT_FROM_SHM": "Script chạy từ /dev/shm (bộ nhớ dùng chung, không ghi ra đĩa) — chỗ "
                            "mã độc hay dùng để chạy rồi biến mất.",
    "PROC_SCRIPT_HIDDEN_TEMP": "Script ẩn (tên bắt đầu bằng dấu chấm) chạy từ thư mục tạm — chỗ và "
                               "cách đặt tên mã độc hay dùng để không bị để ý.",
    "PROC_SCRIPT_FROM_TEMP": "Script chạy từ thư mục tạm.",
    "CONTEXT_TIMESTOMP": "Sửa tay thời gian của file (touch -t/-d/-r) — hay dùng để che việc "
                         "file vừa xuất hiện.",
    "CONTEXT_SUID_SEARCH": "Tìm các chương trình setuid — bước dò đường leo thang quyền root.",
    "PROC_KTHREAD_MASQUERADE": "Chương trình giả tên một tiến trình của nhân Linux (như "
                               "[kworker]) để trà trộn.",
    # File content.
    "FILE_TYPE_MISMATCH": "Đuôi file nói một đằng (ví dụ .png) nhưng nội dung thật là chương "
                          "trình/script — kiểu nguỵ trang.",
    "EMBEDDED_EXECUTABLE": "Bên trong file có giấu một chương trình hoặc script khác.",
    "IMAGE_TRAILING_DATA": "Có dữ liệu bị nối thêm sau phần cuối của ảnh — chỗ hay dùng để "
                           "giấu mã.",
    "SVG_EMBEDDED_SCRIPT": "Ảnh SVG chứa mã script — sẽ chạy khi mở ảnh trong trình duyệt.",
    "SVG_EVENT_HANDLER": "Ảnh SVG có mã tự chạy khi hiển thị (on…=).",
    "SVG_ACTIVE_CONTENT": "Ảnh SVG chứa liên kết javascript: hoặc nội dung chủ động.",
    "PDF/Launch": "PDF có lệnh chạy chương trình khi mở.",
    "PDF/JavaScript": "PDF chứa JavaScript.",
    "PDF/JS": "PDF chứa JavaScript.",
    "PDF/OpenAction": "PDF tự thực hiện hành động ngay khi mở.",
    "PDF/AA": "PDF có hành động tự động.",
    "PDF/EmbeddedFile": "PDF có file khác đính kèm bên trong.",
    "PDF/URI": "PDF có liên kết web.",
    "HTML_SCRIPT": "Trang HTML có mã script.",
    "HTML_IFRAME": "Trang HTML nhúng trang khác (iframe).",
    "HTML_EVENT_HANDLER": "Trang HTML có mã tự chạy (on…=).",
    "HTML_OBFUSCATION": "Mã JavaScript bị làm rối (eval/atob…) — thường để giấu mục đích thật.",
    "RTF_EMBEDDED_OBJECT": "Tài liệu RTF nhúng đối tượng OLE — cách phát tán mã độc cổ điển.",
    "OFFICE_MACRO": "Tài liệu Office có macro (VBA) — macro có thể chạy lệnh trên máy bạn.",
}

SEVERITY_VI = {"critical": "Nghiêm trọng", "high": "Cao", "medium": "Trung bình",
               "low": "Thấp", "informational": "Thông tin"}


def explain(rule_id: str) -> str:
    if rule_id.startswith("CODE:"):
        inner = explain(rule_id.removeprefix("CODE:"))
        lead = "Trong file chương trình/script đang chạy có đoạn mã: "
        return lead + inner[0].lower() + inner[1:]
    return RULE_TEXT.get(rule_id, f"Khớp luật phát hiện {rule_id}.")


def short_reason(rule_ids: Iterable[str]) -> str:
    """The first explanation, shortened for a notification body."""
    for rule_id in rule_ids:
        text = explain(rule_id)
        return text if len(text) <= 140 else text[:137] + "…"
    return ""


def program_name(verdict: ProcessVerdict) -> str:
    if verdict.exe:
        return Path(verdict.exe).name
    return Path(verdict.argv[0]).name if verdict.argv else f"pid {verdict.pid}"


def _user(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def parent_chain(pid: int, depth: int = 4) -> list[str]:
    out: list[str] = []
    cur = pid
    for _ in range(depth):
        try:
            with open(f"/proc/{cur}/stat", encoding="utf-8", errors="replace") as handle:
                raw = handle.read()
        except OSError:
            break
        ppid = int(raw.rpartition(")")[2].split()[1])
        if ppid <= 0:
            break
        try:
            with open(f"/proc/{ppid}/comm", encoding="utf-8", errors="replace") as handle:
                name = handle.read().strip()
        except OSError:
            name = "?"
        out.append(f"{name} (pid {ppid})")
        if ppid == 1:
            break
        cur = ppid
    return out


def _e(text: object) -> str:
    return html.escape(str(text), quote=False)


def _wrapped(text: str, width: int = 90, limit: int = 900) -> str:
    """Escape and hard-wrap (long unbroken command lines would widen the dialog)."""
    text = text if len(text) <= limit else text[: limit - 1] + "…"
    return "<br>".join(_e(text[i : i + width]) for i in range(0, len(text), width))


def _findings_html(findings: Iterable[tuple[str, int, str]]) -> str:
    rows = []
    for rule_id, score, evidence in findings:
        row = f"• {_e(explain(rule_id))} <i>({_e(rule_id)}, điểm {score})</i>"
        if evidence:
            proof = _wrapped(evidence, 80, 240)
            row += f"<br>&nbsp;&nbsp;<small>bằng chứng: <tt>{proof}</tt></small>"
        rows.append(row)
    return "<br>".join(rows)


def process_details(verdict: ProcessVerdict, *, frozen: bool, cwd: str = "",
                    done: bool = False, waiting: bool = False,
                    chain: list[str] | None = None) -> str:
    sev = SEVERITY_VI.get(verdict.severity, verdict.severity)
    chain = chain or parent_chain(verdict.pid)
    findings = [(f.rule_id, f.score, f.detail if f.source != "behavior" else "")
                for f in verdict.findings]
    if waiting:
        action = ("<b>Lệnh này CHƯA CHẠY.</b> AegisX đang giữ nó ở cửa và chờ bạn: chưa có "
                  "dòng nào của nó được thực hiện.")
    elif frozen:
        action = ("<b>AegisX đã TẠM DỪNG chương trình này</b> (chưa tắt). Nó đứng yên cho tới khi "
                  "bạn chọn. \"Thả ra\" nếu bạn tin nó; \"Kết thúc\" nếu không.")
    elif done:
        action = ("Lệnh này <b>đã chạy xong</b> trong tích tắc, trước khi kịp chặn. Hãy xem lại "
                  "dòng lệnh ở trên để biết nó đã làm gì.")
    else:
        action = "AegisX <b>chưa can thiệp</b> — chương trình vẫn đang chạy."
    advice = ("Nếu bạn <b>không chủ động</b> chạy chương trình này, hãy chọn \"Kết thúc\". "
              "Nếu đây là việc bạn đang làm (ví dụ công cụ quản trị, bài lab), có thể bỏ qua.")
    if waiting:
        advice = ("Không phải bạn chạy, hoặc không chắc: chọn \"Chặn\". Terminal sẽ báo "
                  "\"Operation not permitted\" và bạn có thể chạy lại sau. Chỉ chọn \"Cho chạy\" "
                  "khi đây đúng là việc bạn đang làm.")
    return (
        "<html>"
        f"<b>Chương trình:</b> {_e(program_name(verdict))} (pid {verdict.pid}, người dùng "
        f"{_e(_user(verdict.uid))})<br>"
        f"<b>File chương trình:</b> {_e(verdict.exe or '?')}<br>"
        f"<b>Dòng lệnh:</b><br><tt>{_wrapped(verdict.command)}</tt><br>"
        + (f"<b>Được mở bởi:</b> {_e(' ← '.join(chain))}<br>" if chain else "")
        + (f"<b>Thư mục làm việc:</b> {_e(cwd)}<br>" if cwd else "")
        + f"<br><b>Vì sao AegisX cảnh báo</b> — mức độ <b>{_e(sev)}</b>, điểm "
        f"{verdict.score}/100:<br>{_findings_html(findings)}<br>"
        f"<br>{action}<br><br><b>Nên làm gì?</b> {advice}"
        "</html>"
    )


def _kind_of(report: ScanReport) -> str:
    return {"elf": "chương trình Linux (ELF)", "script": "script", "text": "văn bản/mã",
            "binary": "dữ liệu nhị phân"}.get(report.file_type, report.file_type)


def file_details(report: ScanReport, original_path: str, *, held: bool) -> str:
    sev = SEVERITY_VI.get(report.severity, report.severity)
    path = Path(original_path)
    findings = [(h.rule_id, h.score, h.line) for h in report.hits]
    revealed = "".join(
        f"<br>• [{_e(source)}] <tt>{_wrapped(text, 80, 240)}</tt>"
        for source, text in report.revealed[:3]
    )
    if held:
        action = ("<b>AegisX đã TẠM GIỮ file</b> trong khu cách ly — file không mở/chạy được "
                  "và <b>chưa bị xoá</b>.")
    else:
        action = "AegisX <b>chưa động vào file</b>."
    return (
        "<html>"
        f"<b>File:</b> {_e(path.name)}<br>"
        f"<b>Thư mục:</b> {_e(path.parent)}<br>"
        f"<b>Kích thước:</b> {report.size:,} byte · "
        f"<b>Nội dung thật:</b> {_e(_kind_of(report))}<br>"
        f"<b>SHA-256:</b> <tt>{_e(report.sha256)}</tt><br>"
        f"<br><b>Vì sao file này lạ</b> — mức độ <b>{_e(sev)}</b>, điểm {report.score}/100:<br>"
        f"{_findings_html(findings)}"
        + (f"<br><br><b>Nội dung ẩn tìm thấy trong file:</b>{revealed}" if revealed else "")
        + f"<br><br>{action}<br><br><b>Nên làm gì?</b> Nếu bạn không chắc chắn về nguồn tải, "
        "chọn \"Xoá\" (file vào Thùng rác, vẫn lấy lại được). Chỉ chọn \"Giữ lại\" khi bạn tin "
        "file này — AegisX sẽ không hỏi lại về nó nữa."
        "</html>"
    )


def persist_details(item: object) -> str:
    """Details for a persistence entry (crontab line, autostart, unit, shell rc)."""
    where = {"crontab": "Lịch chạy định kỳ của bạn (crontab)",
             "autostart": "Tự chạy khi đăng nhập (~/.config/autostart)",
             "systemd": "Dịch vụ systemd của người dùng (~/.config/systemd/user)",
             "shellrc": "File khởi động shell (chạy mỗi lần mở terminal)",
             "ssh_keys": "Danh sách khoá được phép đăng nhập SSH (~/.ssh/authorized_keys)"}
    findings = [(f.rule_id, f.score, f.detail) for f in item.findings]  # type: ignore[attr-defined]
    kind = item.where  # type: ignore[attr-defined]
    undo = {"crontab": "xoá đúng dòng này khỏi crontab (bản sao lưu được giữ lại)",
            "shellrc": "xoá đúng dòng này khỏi file (bản sao lưu được giữ lại)",
            "ssh_keys": "xoá khoá này khỏi authorized_keys (bản sao lưu được giữ lại)",
            "autostart": "tắt mục tự chạy và tạm giữ file (khôi phục được)",
            "systemd": "dừng + tắt dịch vụ và tạm giữ file unit (khôi phục được)"}[kind]
    return (
        "<html>"
        f"<b>Ở đâu:</b> {_e(where[kind])}<br>"
        f"<b>File:</b> {_e(item.path)}<br>"  # type: ignore[attr-defined]
        f"<b>Sẽ chạy:</b><br><tt>{_wrapped(item.entry)}</tt><br>"  # type: ignore[attr-defined]
        f"<br><b>Vì sao đáng ngờ</b> — điểm {item.score}/100:<br>"  # type: ignore[attr-defined]
        f"{_findings_html(findings)}<br>"
        "<br>Mã độc thường tự cài vào những chỗ này để <b>chạy lại</b> sau khi khởi động lại "
        "máy hoặc theo lịch, kể cả khi bạn đã tắt nó.<br>"
        f"<br><b>\"Gỡ bỏ\"</b> sẽ {_e(undo)}. <b>\"Giữ lại\"</b> nếu chính bạn đã tạo mục "
        "này — AegisX sẽ không hỏi lại."
        "</html>"
    )


def blocked_details(event: dict[str, object]) -> str:
    rule = {"SHELL_SOCKET": "GUARD_SHELL_SOCKET", "MEMFD": "GUARD_MEMFD",
            "SHM": "GUARD_SHM"}.get(str(event.get("reason")), str(event.get("reason")))
    return (
        "<html>"
        f"<b>Chương trình định chạy:</b> <tt>{_wrapped(str(event.get('filename', '?')))}</tt><br>"
        f"<b>Được khởi chạy bởi:</b> {_e(event.get('comm', '?'))} (pid {_e(event.get('pid'))})<br>"
        f"<br><b>Vì sao bị chặn:</b><br>• {_e(explain(rule))}<br>"
        "<br><b>AegisX đã làm:</b> kernel <b>từ chối khởi chạy</b> "
        "(lỗi \"Operation not permitted\"). "
        "Chương trình <b>không hề chạy</b>, nên không có gì cần dọn.<br>"
        "<br>Nếu đây là việc bạn chủ động làm (ví dụ bài lab), đây là AegisX đang bảo vệ đúng."
        "</html>"
    )


def frozen_details(pid: int, entry: dict[str, object]) -> str:
    """Details for a process frozen by an earlier run (only what was recorded)."""
    rules = [str(r) for r in entry.get("rules") or []]  # type: ignore[attr-defined]
    findings = _findings_html((r, 0, "") for r in rules).replace(", điểm 0", "")
    return (
        "<html>"
        f"<b>Chương trình:</b> pid {pid}<br>"
        f"<b>Dòng lệnh:</b><br><tt>{_wrapped(str(entry.get('command', '')))}</tt><br>"
        f"<b>Tạm dừng từ:</b> {_e(str(entry.get('frozen_at', ''))[:19])}<br>"
        f"<br><b>Vì sao</b> (điểm {entry.get('score')}/100):<br>{findings}<br>"
        "<br><b>Chương trình vẫn đang tạm dừng.</b> Chọn \"Thả ra\" nếu bạn tin nó, "
        "\"Kết thúc\" nếu không."
        "</html>"
    )


def html_to_text(markup: str) -> str:
    """Fallback rendering (log/terminal) of a details page."""
    import re

    text = markup.replace("<br>", "\n").replace("&nbsp;", " ")
    return html.unescape(re.sub(r"<[^>]+>", "", text))


__all__ = [
    "explain", "file_details", "frozen_details", "html_to_text", "process_details",
    "program_name", "short_reason",
]
