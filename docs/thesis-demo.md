# Demo đồ án AegisX — phần hiện chạy được

Hướng dẫn này chỉ dùng các chức năng đã có trên nhánh chính. Collector Persistence
đang phát triển ở nhánh riêng, **chưa cài được và chưa có rule Persistence để demo**.
AegisX hiện là công cụ quan sát và phát hiện hành vi có dấu hiệu đáng kiểm tra,
không phải antivirus hoàn chỉnh và không tự chặn hay diệt tiến trình.

## 1. Khởi động

Máy cần Linux, Git, `uv` và Docker + Compose hoặc Podman + `podman-compose`.
Đây vẫn là bản chạy từ source checkout, chưa phải bộ cài tự chứa mọi phụ thuộc.

Ở thư mục dự án:

```bash
./scripts/install-aegisx
aegisx doctor
aegisx realtime-status
aegisx run
```

Nếu realtime chưa được cài, polling vẫn dùng được, nhưng không đủ bằng chứng để
chạy demo exec bên dưới. Muốn bật realtime: làm theo phần chọn chế độ trong
[CLI manual](aegisx-cli-manual.md#choose-process-collection-mode), đọc thông báo
quyền và tự xác nhận `aegisx realtime-enable`. Khởi động lại sau khi đổi chế độ.
Không dùng quyền sudo để chạy cả Python agent/API hoặc để bỏ qua lỗi kiểm tra.

Chỉ tiếp tục demo realtime khi console báo **Enhanced realtime healthy**. Receipt
cài đặt hợp lệ không đồng nghĩa collector đang chạy khỏe. Nếu báo fallback, stale
hoặc coverage gap, kiểm tra lỗi trước; không trình bày đó là realtime hoạt động tốt.

## 2. Đọc dữ liệu đúng thứ tự

```text
Máy Linux → Agent → journal SQLite trên máy → API/PostgreSQL
                                          → Detection → Correlation → Incident
```

- **Event:** bằng chứng đã quan sát, ví dụ một lần exec. Có Event không có nghĩa bị tấn công.
- **Detection:** một rule khớp bằng chứng. Lý do, severity và điểm giúp giải thích tín hiệu;
  điểm không phải phần trăm xác suất nhiễm mã độc.
- **CorrelationCandidate:** nhóm bằng chứng theo một điều kiện cụ thể, không tự kết luận tấn công.
- **Incident:** hồ sơ theo dõi có chính sách đưa bằng chứng vào. Hiện không có chính sách
  production tự nâng các tín hiệu exec này thành Incident.

Trong console: `1` về Overview, `3` Events, `4` Detections; `Enter` chuyển sang tab
bằng chứng đã lọc, `c` xóa bộ lọc, `r` tải lại và bỏ bộ lọc. Không có màn hình chi
tiết riêng hay phím Escape để quay lại. Overview tự làm mới;
chi tiết giữ ổn định để đọc, không chạy nhảy liên tục. Đừng đọc lần lượt hàng chục
nghìn Event: bắt đầu từ nhóm tín hiệu trên Overview rồi lần về Event nguồn.

## 3. Demo an toàn: chương trình bình thường và ngữ cảnh đáng chú ý

Giữ `aegisx run` ở terminal thứ nhất. Mở terminal thứ hai tại thư mục dự án:

```bash
uv run --project apps/api python scripts/validate-execution-safely.py
```

Script chỉ chạy `/usr/bin/true`, một bản sao trong thư mục tạm do script sở hữu
và `/usr/bin/true` qua file descriptor. Nó không tải mã độc, khai thác leo thang
quyền, chạy root, enable service hay sửa tài liệu người dùng. Thư mục tạm được
dọn; bằng chứng trong journal/PostgreSQL và báo cáo riêng được giữ lại.

| Trường hợp | Kết quả mong đợi của các rule exec hiện tại |
|---|---|
| `/usr/bin/true` chạy bình thường | Không khớp rule exec này |
| Bản sao vô hại chạy từ đường dẫn tạm | `EXEC_TEMP_PATH`, low, điểm 10 |
| `/usr/bin/true` chạy qua `/proc/self/fd/...` | `EXEC_FD_PATH`, low, điểm 10 |

Ví dụ UID-0 chỉ được kiểm tra bằng Event tổng hợp trong integration test, không
thử leo thang quyền trên máy thật. `EXEC_TEMP_PATH_UID0` là medium/20 khi bằng chứng
đúng điều kiện; nó vẫn không chứng minh tiến trình đã leo thang quyền.

Script chờ dữ liệu được ghi và chuyển lên backend, có thể mất khoảng 100 giây.
Kết quả in đường dẫn JSON `execution-proof-*.json` trong thư mục state của agent
(mặc định `~/.local/state/aegisx/`). Đọc `checks` và `failures`; nếu script báo lỗi
thì demo chưa đạt, không chỉ nhìn thấy vài dòng trong console rồi coi là pass.

Vào Overview, chọn nhóm rule đúng máy → `Enter` → Detection → `Enter` → Event nguồn.
Kiểm tra PID **cùng đầy đủ identity**, thời gian, source và đường dẫn, không ghép
bằng chứng bằng PID đơn lẻ vì hệ điều hành có thể tái sử dụng PID.

Hai chương trình vô hại cũng khớp low/10 là chủ ý: rule nhận diện **ngữ cảnh thực
thi**, chưa nhận diện mã độc. Khi trình bày, nói “cần kiểm tra thêm”, không nói
“đã bắt virus” hoặc “đã chặn fileless malware”.

## 4. Kiểm tra bằng chứng cục bộ

```bash
aegisx local-data-status
aegisx local-verify
aegisx local-prune --dry-run
```

`pending` là đang chờ gửi; `acknowledged` là backend đã nhận, không phải người dùng
đã xem. `local-verify` kiểm tra chuỗi checksum cục bộ, không chứng minh dữ liệu không
thể bị kẻ có toàn quyền sửa. Dry-run chỉ cho biết dữ liệu nào đủ điều kiện hết hạn.
Không chạy reset/prune apply để làm đẹp số liệu khi demo.

## 5. Những gì chưa nên tuyên bố

- Network hiện so sánh snapshot, không có capture mạng realtime.
- Có thể bỏ lỡ hoạt động khi polling, mất coverage hoặc tải vượt khả năng xử lý.
- Chưa phát hiện đầy đủ ransomware, đánh cắp thông tin, leo thang quyền hay các họ mã độc.
- Persistence mới có scanner/protocol phát triển riêng; chưa có luồng Event → Detection chạy thật.
- Chưa có chặn tấn công, Decision/Policy thực thi, AI, web/app UI, thông báo hoặc bộ cài độc lập.

Chi tiết kiểm thử trước đó: [Execution Behavior Pack](validation/2026-10-09-execution-behavior.md).
Sơ đồ toàn hệ thống: [system map](aegisx-system-map.md). Các giới hạn vận hành và
tiến độ: [progress](progress.md). Demo này chưa được chạy lại trên máy thật chỉ
bởi việc thêm tài liệu; phải chạy script và giữ báo cáo của lần demo thực tế.
