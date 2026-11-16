ủa# Rà soát kỹ thuật tấn công và ưu tiên Detection — Linux

Ngày rà soát: 2026-10-09. Đây là đối chiếu nguồn MITRE ATT&CK với source hiện tại,
không phải kết quả chạy malware, tỷ lệ phát hiện hay bản thiết kế đã duyệt cho pack mới.
Ưu tiên dưới đây là nhận định kỹ thuật cho đồ án, không phải bảng xếp hạng tần suất tấn công.

## Kết luận thực hiện

Hoàn thiện luồng Persistence đã duyệt trước khi mở pack mới. Một pack chạy thật,
lưu bằng chứng an toàn, có đối chứng vô hại và lý do kiểm tra được có giá trị hơn
thêm nhiều rule chỉ khớp tên chương trình. Bản main hiện có bốn rule mặc định:
`LISTENER_OPENED`, `EXEC_TEMP_PATH`, `EXEC_TEMP_PATH_UID0`, `EXEC_FD_PATH`.
`PROCESS_STARTED` có class/test nhưng không nằm trong registry mặc định.

Nhánh `feature/persistence-evidence` mới có scanner/protocol/transport primitives.
Helper production vẫn từ chối chạy; chưa có installer/sandbox, baseline nguyên tử,
Event ingestion hay Detection Persistence. Không tính phần đó là coverage đã triển khai.

## Kỹ thuật, bằng chứng và khoảng trống

Các mã ATT&CK là chủ đề nghiên cứu, **không phải tuyên bố AegisX đã phát hiện toàn bộ
kỹ thuật đó**. Một họ malware có thể dùng nhiều kỹ thuật; phần mềm hợp lệ cũng có
thể dùng cùng cơ chế.

| Chủ đề / nguồn | AegisX chứng minh được hiện nay | Thiếu gì để có Detection mạnh hơn | Quyết định |
|---|---|---|---|
| Thực thi shell/script — [T1059.004](https://attack.mitre.org/techniques/T1059/004/) | Realtime ghi nhận exec và đường dẫn invocation; polling có command line giới hạn | Realtime chưa có argv/nội dung script; polling có thể bỏ lỡ tiến trình ngắn | Không coi Bash/Python tự thân là mã độc |
| Nạp mã trong bộ nhớ — [T1620](https://attack.mitre.org/techniques/T1620/) | `EXEC_FD_PATH` thấy invocation qua FD-path khi path được ghi nhận | Chưa quan sát memory loading, nguồn FD/memfd, bộ nhớ hay mọi kiểu execveat | Giữ tín hiệu ngữ cảnh; không gọi đó là xác nhận fileless malware |
| Tự chạy lại qua systemd — [T1543.002](https://attack.mitre.org/techniques/T1543/002/) | Main chưa thu cấu hình; scanner trên nhánh riêng chỉ fingerprint phạm vi cố định | Cài sandbox, admission baseline/Event nguyên tử, rule và demo end-to-end | Hoàn thiện pack đang dở trước |
| Lập lịch qua cron — [T1053.003](https://attack.mitre.org/techniques/T1053/003/) | Cùng tình trạng Persistence; phạm vi dự kiến `/etc/crontab`, `/etc/cron.d` | Không bao phủ user spool và các lịch ngoài phạm vi; không chứng minh job đã chạy | Chung pack systemd/cron, không mở rộng root đã duyệt |
| Tải công cụ/payload — [T1105](https://attack.mitre.org/techniques/T1105/) | Có exec và snapshot connection | Không có URL/body, file được tải hay quan hệ download → exec đáng tin cậy | Chưa viết rule kết luận từ tên curl/wget |
| Chiếm tài nguyên/đào coin — [T1496](https://attack.mitre.org/techniques/T1496/) | Resource Event opt-in; có socket snapshot | Cần kiểm chứng khoảng đo CPU, first-sample, core normalization, danh tính và sustained window; chưa có pool/protocol evidence | Nghiên cứu sau Persistence; CPU cao chỉ là resource signal |
| Đoán mật khẩu — [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Socket không chứng minh đăng nhập sai | Cần auth failure/success, user/service/source, cursor/replay/loss và bounded window | Pack Authentication riêng sau thiết kế collector |
| Mã hóa phá hoại/ransomware — [T1486](https://attack.mitre.org/techniques/T1486/) | Không có telemetry thao tác file | Cần write/rename/delete, full process identity, phạm vi file, rate và coverage loss; entropy không tự chứng minh mã hóa ác ý | Không dựng ransomware rule từ CPU hoặc tên process |
| Đọc kho mật khẩu — [T1003.008](https://attack.mitre.org/techniques/T1003/008/) | Không có file-open/read attribution | Cần quan sát access có actor, không thu nội dung `/etc/shadow` | Collector độc lập; không dùng helper Persistence để đọc credential |
| Leo thang quyền bằng exploit — [T1068](https://attack.mitre.org/techniques/T1068/) | Realtime ghi real UID ở lifecycle/exec | Không có credential-transition, effective UID/capability hoặc bằng chứng exploit | UID 0 là ngữ cảnh, không phải bằng chứng leo thang |
| Lạm dụng setuid/setgid — [T1548.001](https://attack.mitre.org/techniques/T1548/001/) | Chưa có file-mode/credential attribution tương ứng | Cần file mode đáng tin, effective/real credential before/after và actor identity | Không coi mọi sudo/su là tấn công |
| Injection vào process — [T1055](https://attack.mitre.org/techniques/T1055/) | Lifecycle/exec không cho thấy injection | Cần thao tác ptrace/process memory hoặc memory mapping phù hợp và đối chứng debugger | Chưa triển khai; không suy ra từ FD-path |
| Quét dịch vụ — [T1046](https://attack.mitre.org/techniques/T1046/) | Snapshot chỉ thấy socket còn tồn tại | Thiếu nhiều attempt ngắn/thất bại, hướng inbound/outbound và actor đủ chính xác | Network fidelity trước scan rule |
| Điều khiển qua DNS — [T1071.004](https://attack.mitre.org/techniques/T1071/004/) | Không thu query/response DNS | Cần domain, query/result, lượng/thời gian và process association khi có | Chưa triển khai; không suy ra C2 từ port 53 |

## Vì sao Persistence là bước thiết yếu ngay lúc này

MITRE mô tả systemd và cron là các cơ chế có thể bị lạm dụng để thực thi lặp lại.
Điều đó không làm mỗi service hay cron entry trở thành tấn công.
[Systemd](https://attack.mitre.org/techniques/T1543/002/),
[Cron](https://attack.mitre.org/techniques/T1053/003/).

Giá trị đồ án là bổ sung **một loại bằng chứng mới**: cấu hình trong phạm vi được
thêm/đổi/gỡ giữa hai snapshot hợp lệ. Hai rule đã duyệt chỉ khớp thêm/đổi, low/5;
không suy ra người tạo, nội dung độc hại, service enabled/running hay job đã thực thi.
Gỡ cấu hình chỉ là Event ở pack đầu, không tự thêm Detection.

Giới hạn vẫn rõ: cadence mặc định 30 giây có thể bỏ lỡ thay đổi nhanh hoặc thay đổi
rồi phục hồi; first scan, reboot và recovery là baseline, không phải thêm mới.
Đây không phải capture filesystem realtime hay bảo vệ chống root attacker.

## Thứ tự đề xuất sau checkpoint hiện tại

1. Hoàn tất Task 2 của [plan Persistence](superpowers/plans/2026-10-09-persistence-evidence-foundation.md):
   policy/rate gate, socket activation, sandbox và installer có consent riêng.
   Phải chứng minh sandbox thật; không dùng quyền rộng hay fallback không sandbox.
2. Baseline + Event nguyên tử trong journal, rồi typed API Events + hai rule.
3. Nối coordinator/CLI, demo thêm/đổi/gỡ bằng fixture riêng, không enable/start service
   hoặc lập lịch cron; so sánh với thay đổi quản trị vô hại. Chạy full verification.
4. Sau khi người dùng test được pack này: chọn một pack mới — Authentication hoặc
   Resource abuse sau kiểm chứng semantic. Đây là hướng đề xuất, chưa phê duyệt kiến trúc.
5. File activity/credential-transition/network-attempt collectors cho các pack khó hơn
   chỉ làm sau khi có thiết kế tải, quyền, privacy và coverage riêng.

Không nâng severity, ghép Incident, sửa correlation hay chạy response để demo trông
“nguy hiểm hơn”. Các subsystem đó cần điều kiện/policy riêng, ngoài pack hiện tại.

## Điều kiện chấp nhận rule mới

- Tên rule nêu đúng điều quan sát được; ghi rõ điều không thể kết luận.
- Match/nonmatch/malformed/boundary, score/severity và Event evidence references có test.
- Có đối chứng quản trị/development bình thường; không dùng tên tool làm verdict.
- Replay không tạo Detection trùng hay tăng điểm giả; thiếu coverage không thành bằng chứng âm tính.
- Tài nguyên có giới hạn; không lưu raw secret/script/credential để tiện viết rule.
- Typed ingestion, PostgreSQL, journal checksum/ACK và drill-down được kiểm chứng end-to-end.
- Demo trên máy thật chỉ dùng fixture vô hại có giới hạn và cleanup chính xác;
  không chạy malware, exploit leo thang quyền hay brute-force tài khoản thực.

## Bằng chứng rà repository của lần nghiên cứu này

Đọc registry/rules, schemas, process collector, realtime normalization và BPF lifecycle,
spec/plan/ledger Persistence, implementation map và progress. Đã xác nhận UID hiện tại
đọc từ `real_cred.uid`, không phải effective UID. Command line của polling không được
coi là argv realtime của cùng exec. Nguồn bên ngoài là các trang kỹ thuật MITRE liên kết
trong bảng, không phải danh sách rule thương mại hoặc kết quả malware benchmark.

Không thay source, quyền máy, event semantics, migration, Incident hay default registry
trong lần nghiên cứu này. Không chạy lại test suite hoặc demo máy thật; số test ở
progress là các checkpoint trước, không phải verification mới của nghiên cứu này.
