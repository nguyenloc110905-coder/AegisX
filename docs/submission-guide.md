# AegisX — bản hướng dẫn báo cáo và nghiệm thu

**Bản khung ngày2026-11-09, chưa phải biên bản nghiệm thu mới.** Thiết kế chi tiết:
[submission acceptance](superpowers/specs/2026-11-09-submission-detection-acceptance-design.md).
Các run transcript/IDs/kết quả phải bổ sung từ lần chạy thật, không điền mẫu giả làm kết quả.
Nếu mục tiêu là nhận diện file mã độc đã biết ngoài giám sát hành vi, scanner chữ ký/YARA
là lựa chọn mở rộng đang đề xuất, **chưa có trong source hoặc nghiệm thu này**. Chốt phạm
vi trước khi code; không dùng mô hình ML chưa kiểm chứng để thay thế bảo đảm còn thiếu.

## 1. Giới thiệu đề tài cho dễ hiểu

AegisX là hệ thống giám sát/phát hiện **hành vi đáng chú ý trên Linux**, giữ bằng chứng
và giải thích cho người vận hành. Nó không đọc ý đồ của chương trình, không cam kết bắt
mọi mã độc và hiện chưa có hành động tự chặn. Phần mềm hợp lệ có thể làm cùng hành vi.

Mục tiêu báo cáo: làm một hành vi vô hại có chủ ý, cho thấy hệ thống quan sát được gì,
rule nào match, tình huống tương tự nào không match, giới hạn và cách người dùng xử lý.
Phải phân biệt “phát hiện được hành vi này” với “nhận diện được họ mã độc này”.

## 2. Mã độc làm gì, AegisX đang biết gì?

Đây là các nhóm kiến thức, **không phải bảng xếp hạng độ phổ biến** hoặc coverage đã đạt.

| Nhóm để giải thích | Hoạt động dễ hiểu | Bằng chứng AegisX hiện có / khoảng trống |
| --- | --- | --- |
| Payload/ngụy trang chương trình hợp lệ | Chạy một chương trình do kẻ tấn công đưa vào | Có ngữ cảnh exec từ temp; không biết file được tải từ đâu hoặc là trojan |
| Backdoor/điều khiển từ xa | Duy trì một đường để truy cập hoặc ra lệnh | Có listener snapshot transitions; một server hợp lệ cũng listen; chưa có C2 verdict |
| Thực thi khó thấy file theo đường dẫn thường | Có thể dùng file descriptor/anonymous hoặc unlinked file | Có FD/zero-link context khi collector phù hợp active; không bao phủ mọi fileless/injection |
| Lạm dụng đặc quyền | Tìm cách có quyền cao hơn | Có một số EUID transitions; sudo/drop-regain hợp lệ cũng tạo chúng; không chứng minh exploit |
| Ransomware | Làm dữ liệu không sử dụng được, thường bằng mã hóa | Chưa có file-behavior detector; không giả vờ bắt được bằng rule temp exec |
| Stealer | Tìm và lấy thông tin bí mật/đăng nhập | Chưa có coverage đọc kho mật khẩu/exfiltration tương ứng |
| Cryptominer | Lạm dụng tài nguyên tính toán | CPU cao đơn lẻ không đủ kết luận; chưa có miner detector chuyên biệt |
| Rootkit | Che giấu thành phần ở user/kernel/boot layer | Không có cơ chế chứng nhận phát hiện rootkit; quan sát kernel không đồng nghĩa thắng được kernel bị sửa |

Nguồn kiến thức, không phải bằng chứng sản phẩm:
[CISA ransomware](https://www.cisa.gov/sites/default/files/publications/CISA_MS-ISAC_Ransomware%20Guide_S508C_.pdf),
[MITRE credential stores](https://attack.mitre.org/techniques/T1555/),
[MITRE compute hijacking](https://attack.mitre.org/techniques/T1496/001/),
[MITRE rootkit](https://attack.mitre.org/techniques/T1014/).
Đối với scanner tương lai, [YARA](https://virustotal.github.io/yara/) mô tả/match mẫu bằng
rule; độ đúng phụ thuộc rulepack và kiểm chứng. [EICAR](https://www.eicar.org/download-anti-malware-testfile/)
là testfile để kiểm tra đường phát hiện, không phải một họ mã độc thật đã được nhận diện.

## 3. Rule là gì? Vì sao có thể báo nhầm?

Rule là một điều kiện kiểm tra trên những gì sensor thực sự quan sát được. Ví dụ:
“một successful exec có đường dẫn temp và observed UID0”. Điều đó không tương đương
“chương trình này là mã độc”. Tên file, UID0, CPU cao hoặc một listener không tự nói lên ý đồ.

Ca vô hại vẫn match đúng predicate không được tính thành “đã bắt mã độc”. Cần ghi riêng:
expected behavioral matches, unexpected matches, missing behavior và coverage gaps. Bộ fixture
toàn vô hại không cho phép công bố malware accuracy100% hoặc không-báo-oan trên mọi máy.

## 4. Buổi trình bày sẽ đi theo thứ tự nào?

1. Xem service/runtime health; giải thích process realtime khác network polling.
2. Chạy công cụ vô hại ở vị trí thường, đối chiếu với temp exec.
3. So sánh FD linked với zero-link; chỉ ra provenance OFF thì không có coverage này.
4. Mở listener loopback hợp lệ; cho thấy match không thành malware verdict.
5. Chạy credential control và chuỗi mới sau khi nó được duyệt/triển khai/nghiệm thu.
6. Truy từ Incident về từng Detection/Event; gọi Decision để xem lời khuyên và giới hạn.
7. Ngắt kết nối lab/restart/replay có kiểm soát; kiểm tra lưu cục bộ và không nhân đôi.
8. Trình bày cài VM sạch/chạy nền, điểm yếu và hướng nâng cấp.

Không dùng mã độc thật, exploit thật, ransomware hoặc sample lạ trên máy phát triển.
Không thêm lệnh sản phẩm `demo`; acceptance script chỉ là công cụ kiểm thử có scope rõ.

## 5. Phản hồi với người dùng

Các lệnh dưới đây là giao diện hiện có của matching source; chưa chứng minh bản này đã
được cài trên máy bạn. UUID phải lấy từ kết quả thật, không copy placeholder.

```text
aegisx service-status
aegisx status
aegisx realtime-status
aegisx credentials-status
aegisx provenance-status
aegisx detections --json
aegisx candidates --json
aegisx incidents --json
aegisx show event EVENT_UUID --json
aegisx decision evaluate INCIDENT_UUID --policy HUMAN_REVIEW_ONLY --policy-version 1
aegisx decision show DECISION_UUID --json
```

Incident thể hiện ca cần xem xét, không tự là CONFIRMED_THREAT. Decision hiện đưa khuyến nghị,
không thực thi. `BLOCKED` là từ chối đánh giá theo điều kiện/policy, **không phải đã block attack**.
Không có Incident là kết quả hợp lệ nếu chưa đủ predicate/policy; không tạo dữ liệu giả để
có cảnh báo cho sân khấu. Phần CLI của chuỗi mới chưa được nghiệm thu thì phải ghi pending.

## 6. Nó chạy liên tục bằng gì?

- Rust + libbpf/eBPF CO-RE helper nhận một số sự kiện kernel. Quyền helper nhỏ, consent
  riêng; Python agent không cần chạy root. Host/kernel không hỗ trợ thì không giả báo healthy.
- Python async agent ghi Event vào SQLite journal trước gửi; mạng lỗi có buffer/quota.
- FastAPI + SQLAlchemy + PostgreSQL tiếp nhận, kiểm tra trùng và lưu kết quả phân tích.
- systemd user service quản lý chạy nền, restart khi lỗi và log vào journal. Sau logout/reboot
  cần linger/service đúng cấu hình và test thật, không suy từ “enabled” là chắc chắn hoạt động.
- CLI chỉ đọc/yêu cầu đánh giá; tốc độ màn hình/`watch` không phải tốc độ capture.

Không có hệ thống nào giữ coverage vô hạn: ring, CPU, RAM, disk, quota và quyền OS đều có
giới hạn. Cần cho người dùng thấy degraded/lost/offline thay vì che việc thiếu dữ liệu.

## 7. Nếu cài sang máy khác và nếu nâng cấp?

Phải kiểm tra exact OS/kernel/arch, BTF/capabilities, dependency và Compose provider,
helper artifact/consent, service, health rồi chạy native controls. Không copy token/identity/
database daily sang máy mới. SQLite journal ở endpoint; PostgreSQL phân tích là nơi operator
cấu hình, có thể cùng máy trong lab. Không gọi bản developer này là standalone mọi nền tảng.

Quy trình maintainer cần đóng rõ trước bàn giao: release commit cố định, prerequisites,
backup/quiesce, migration, cài source/artifact đúng phiên bản, giữ dữ liệu/consent hoặc xin
lại consent khi cần, health/controls và rollback có kiểm chứng. Không tự pull main chưa test.

Hướng nâng cấp phải dựa trên evidence mới: persistence, authentication logs, file/network
behavior; response có xác thực và target identity; ML chạy đánh giá offline/shadow trước.
Không tăng điểm hoặc đổi semantics chỉ để sinh Incident. Ưu tiên một bản nghiệm thu được
hơn nhiều tính năng trên slide nhưng chưa chứng minh được.

## 8. Checklist kết quả cần điền từ lần nghiệm thu tới

- [ ] Exact commit/guest OS/kernel/arch và runtime/consent đã kiểm tra.
- [ ] Mỗi ca: expected behavior, actual IDs/readback, match/miss và benign controls.
- [ ] Luồng mới: Candidate/Incident/Decision thực, không synthetic substitute.
- [ ] Offline/restart/replay/loss và resource samples, lỗi đã gặp được công bố.
- [ ] Clean install, service reboot/logout, operator/maintainer update/rollback.
- [ ] Coverage matrix khớp source/runtime; phần unsupported ghi rõ.
- [ ] Full tests/static/migrations/review của bản cố định, command transcript đã rehearsal.
