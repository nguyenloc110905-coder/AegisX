# AegisX — lab hành vi an toàn, tự kiểm thử bằng tay

Đây **không phải mã độc**, không exploit, không reverse shell, không mã hóa dữ liệu,
không persistence. Bộ lab chỉ tái hiện một số hành vi mà mã độc **và phần mềm hợp lệ**
đều có thể dùng. Không dùng để kết luận phát hiện toàn bộ một họ mã độc.

Chạy từng bài trên Linux bằng user thường, **không sudo**. Khuyến nghị dùng VM có
AegisX agent đang hoạt động. Các bài exec chỉ chạy `/usr/bin/true` (thoát ngay, không
làm gì); bản sao được tạo trong thư mục `/tmp/aegisx-safe-*` riêng rồi tự dọn. Listener
chỉ bind loopback, không nhận lệnh, không kết nối máy ngoài, tự đóng sau 70 giây.
Không thay rule, không gửi Event giả và không tự cài/bật quyền helper.

## 1. Chuẩn bị trước khi chạy

Từ thư mục gốc dự án:

```bash
aegisx service-status
aegisx status
aegisx realtime-status
aegisx provenance-status
```

Phải kiểm tra **runtime healthy**, không chỉ dòng “đã cài/đã đồng ý”. Nếu service
chưa chạy, dùng quy trình khởi động đang có của bạn (`aegisx run` hoặc service).
Realtime process cần hoạt động để thấy các exec thoát nhanh. Bài zero-link còn cần
provenance đang bật/healthy và metadata kernel khả dụng; lab không tự bật nó.

Network vẫn snapshot: chờ agent có baseline đầy đủ trước bài listener. Thời gian
70 giây phù hợp mặc định polling 30 giây, nhưng không bảo đảm nếu cấu hình interval
lớn hơn hoặc collector lỗi. `--seconds 120` là mức tối đa của lab.

## 2. Chạy từng bài

```bash
bash labs/safe-behaviors/01-normal.sh
bash labs/safe-behaviors/02-temp-exec.sh
bash labs/safe-behaviors/03-fd-linked.sh
bash labs/safe-behaviors/04-fd-unlinked.sh
bash labs/safe-behaviors/05-loopback-listener.sh
```

Mỗi bài in JSON chứa `target_pid`, `boot_id`, `started_at` theo UTC và rule dự kiến.
Lưu các dòng này để đối chiếu. `finished`/exit code 0 **chỉ chứng minh fixture chạy
xong**, không chứng minh AegisX bắt được. `detection_verified=false` luôn được in để
tránh hiểu nhầm. Có thể nhấn Ctrl+C để dừng; tiến trình con được thu hồi.

| File | Hành vi thực tế | Kỳ vọng khi đủ telemetry |
|---|---|---|
| 01-normal | Exec `/usr/bin/true` | Có exec Event, không khớp các execution rule hiện tại |
| 02-temp-exec | Exec bản sao true từ `/tmp` | `EXEC_TEMP_PATH`, low/10 |
| 03-fd-linked | Exec true qua `/proc/self/fd/N`, file còn tên | `EXEC_FD_PATH`, low/10; không zero-link |
| 04-fd-unlinked | Mở bản sao true, unlink tên file, exec FD đã mở | `EXEC_FD_PATH` low/10 và `EXEC_ZERO_LINK_FILE` low/10 nếu có provenance v2 |
| 05-loopback-listener | TCP listener hợp lệ trên `127.0.0.1`, port ngẫu nhiên | `LISTENER_OPENED`, low/5 nếu hai snapshot đầy đủ chứng minh xuất hiện |

FD/unlinked là bài học về thực thi qua file đang mở, **không phải toàn bộ kỹ thuật
fileless**. Listener là đối chứng server hợp lệ, **không phải backdoor**. Các bài này
không được tự trở thành verdict malware hay tự block. Không có bài leo thang quyền
trong bộ này; sẽ không giả vờ chứng minh exploit bằng một lệnh sudo.

## 3. Tìm Event và Detection thật

Sau mỗi bài, đợi một vài chu kỳ gửi dữ liệu, rồi dùng thời gian `started_at` vừa in
(thay chuỗi mẫu bên dưới bằng giá trị thật):

```bash
aegisx events --event-type process.exec_observed --since '2026-11-09T00:00:00+00:00' --limit 200 --json
aegisx detections --rule EXEC_TEMP_PATH --since '2026-11-09T00:00:00+00:00' --limit 200 --json
aegisx detections --rule EXEC_FD_PATH --since '2026-11-09T00:00:00+00:00' --limit 200 --json
aegisx detections --rule EXEC_ZERO_LINK_FILE --since '2026-11-09T00:00:00+00:00' --limit 200 --json
aegisx detections --rule LISTENER_OPENED --since '2026-11-09T00:00:00+00:00' --limit 200 --json
```

Chọn đúng device; nếu nhiều máy, thêm `--device DEVICE_UUID` lấy từ `aegisx devices`.
Nếu `has_more=true`, phân trang bằng `--offset 200`, `--offset 400`, … thay vì kết luận
không có bằng chứng sau 200 dòng đầu.

```bash
aegisx show detection DETECTION_UUID --json
aegisx show event EVENT_UUID --json
```

Mở Event qua `source_event_id` của Detection. Đối chiếu device, PID, boot ID,
`process_start_time_ns`, timestamp và đường dẫn/port. **PID riêng lẻ không đủ** vì
hệ điều hành tái sử dụng PID. Bài listener có thêm dòng `listening` ghi port thật;
đọc `network.listener_opened`/`network.listener_closed` thay vì exec Event để kiểm tra
socket. Listener close không có Detection rule riêng trong registry hiện tại.

## 4. Phân biệt kết quả đúng, thiếu dữ liệu và báo không phù hợp

- Có Event chính xác + Detection đúng rule/evidence: **MATCH** cho hành vi này.
- Có Event đủ dữ liệu nhưng thiếu rule dự kiến: **MISS**, cần debug rule/schema.
- Không có Event hoặc provenance unavailable: **INCONCLUSIVE/COVERAGE GAP**, chưa
  thể kết luận rule đúng/sai hay máy an toàn.
- Bài normal hoặc FD còn link bị zero-link match: **UNEXPECTED MATCH**, lưu UUID.
- Listener hợp lệ khớp low/5 là **đúng điều kiện rule**, không tự gọi là báo nhầm
  malware. Nếu hệ thống kết luận malware/block từ nó thì đó là đánh giá không hợp lý.

Ghi một hàng cho mỗi lần chạy:

| Bài | UTC/PID/boot | Event UUID | Detection UUID/rule | Kết quả | Runtime/loss/ghi chú |
|---|---|---|---|---|---|
| ... | ... | ... | ... | MATCH/MISS/INCONCLUSIVE/UNEXPECTED | ... |

Không thấy Incident từ các tín hiệu thấp này **không phải lỗi**. Không đổi score,
không chèn Event giả để tạo kết quả đẹp. Bộ này chưa kiểm chứng ransomware, stealer,
rootkit, khai thác leo thang quyền, brute-force, C2 hay chặn tấn công.

## 5. Kiểm tra chính bộ lab (không kiểm chứng detection)

```bash
python3 -m unittest discover -s labs/safe-behaviors -p 'test_*.py'
```

Test chạy fixture thật nhưng listener chỉ giữ 1 giây, nên không dùng kết quả đó làm
bằng chứng network detection. Không cần pip, compiler, Docker hay thư viện ngoài
để chạy fixture; AegisX vẫn cần các thành phần vận hành riêng của nó.
