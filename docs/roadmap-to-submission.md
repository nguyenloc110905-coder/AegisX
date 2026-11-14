# AegisX — đường đi tới bản dùng được và nộp đồ án

Chốt ưu tiên: 2026-10-13. Đây là lộ trình sản phẩm, không phải báo cáo đã hoàn tất
hay thiết kế chi tiết cho mọi subsystem tương lai.

## Mục tiêu và điểm kết thúc

Bản đồ án đầu tiên là công cụ giám sát/phát hiện hành vi đáng ngờ trên Linux:
người dùng chạy `aegisx run`, thấy tình trạng thu thập thực tế, xem tín hiệu và
truy ngược bằng chứng. Không quảng bá là antivirus, không tuyên bố phát hiện
hầu hết mã độc, không tự động chặn chỉ vì có rule match.

Hoàn tất bản này khi cả bốn chặng dưới đây đã nghiệm thu. Decision/Response là
chặng sau, không kéo dài vô hạn tiêu chí hoàn tất bản Detection.

## Điểm xuất phát đã kiểm tra

- `main` tại `c1aed3d`: realtime tiến trình, journal/offline buffering, listener
  transitions, Execution Behavior Pack, correlation/Incident foundation và console.
- Default rules: `LISTENER_OPENED`, `EXEC_TEMP_PATH`, `EXEC_TEMP_PATH_UID0`,
  `EXEC_FD_PATH`. Đây là tín hiệu ngữ cảnh, không phải kết luận mã độc/leo thang quyền.
- Incident foundation chưa có production promotion policy cho
  `PROCESS_LISTENER_ACTIVITY`; có model không đồng nghĩa đã phát hiện tấn công.
- Persistence tại nhánh `feature/persistence-evidence`, `de2c1a1`: helper,
  protocol/client và sandbox predicates đã có; chưa là tính năng tích hợp sử dụng
  được trên bản chính. Còn quyết định an toàn ở ranh giới sandbox/đường dẫn.
- Nhánh `feature/detection-demo`: lệnh `demo` và test đang dở, chưa tích hợp.
  Dừng hướng thêm lệnh này. Kiểm thử an toàn vẫn cần, nhưng là công cụ phát triển,
  không thay thế tính năng của sản phẩm.
- Số test và host proof trước đây là kết quả lịch sử; mỗi chặng phải chạy kiểm
  chứng mới, không dùng chúng để tuyên bố code mới đã đạt.

## Thứ tự cố định

| Chặng | Kết quả người dùng nhận được | Điều kiện xong |
| --- | --- | --- |
| 1. Hoàn thiện Persistence | Biết cơ chế tự khởi động được thêm/sửa ở đâu, lúc nào, với bằng chứng | Luồng collector → journal → Event → Detection → console chạy thật; thay đổi hợp lệ không bị gọi là mã độc; restart/retry/permission failure được kiểm tra |
| 2. Authentication detection | Nhận diện chuỗi đăng nhập thất bại từ nguồn log Linux hỗ trợ, phân biệt với lỗi đăng nhập thông thường | Parser giữ đúng timestamp/source; cửa sổ và ngưỡng rõ ràng; duplicate/rotation/missing log/benign cases có test; không dựa trên đếm connection để đoán brute force |
| 3. Kết luận có bằng chứng | Người dùng thấy vì sao một nhóm tín hiệu đáng điều tra, thay vì phải đọc hàng nghìn Event | Chỉ thêm correlation/promotion policy cho tổ hợp có đủ bằng chứng; giữ nguyên workflow/disposition 6A; rule yếu đơn lẻ không tự tạo Incident nguy hiểm |
| 4. Đóng bản Detection v1 | Bản có thể cài, chạy và trình bày theo hướng dẫn, không cần thao tác nội bộ repo để xem kết quả | Nghiệm thu trên Linux mục tiêu được ghi rõ; full tests/PostgreSQL/lint/type/migrations; thử tải cao, offline/reconnect/restart; tài liệu và ma trận coverage khớp khả năng thật |

Chặng 1 là việc tiếp theo: hoàn tất phần đang dở, không mở thêm collector khác.
Thiết kế Persistence đã duyệt là cơ sở; nếu sandbox hiện tại không bảo đảm được
ranh giới đã duyệt, phải báo đúng điểm cần đổi trước khi cài quyền. Không bỏ
kiểm tra an toàn để ép tiến độ, cũng không nhân đó tự thiết kế lại toàn dự án.

Authentication và policy trong chặng 2–3 cần thiết kế cụ thể theo nguồn evidence
thực tế trước khi code. Lộ trình này không tự cấp quyền sửa semantics 6A hay
coi những policy chưa được định nghĩa là đã được duyệt.

## Sau khi đã chốt Detection v1

1. Decision/Policy: quyết định khuyến nghị từ Incident, policy version, lý do,
   approval và audit; không thực thi hành động.
2. Response có người xác nhận: chỉ hành động trên đối tượng xác minh được,
   có guardrails, ghi audit và kiểm tra lỗi/quyền. Không kill theo PID đơn lẻ.
3. Mở rộng coverage từng pack theo telemetry có thật; tự động hóa chỉ sau khi
   khả năng phát hiện và kiểm soát false positive đã được chứng minh.

## Quy tắc ngăn công việc vòng lại

- Một chặng đang làm tại một thời điểm; chưa nghiệm thu không mở chặng khác.
- Một chặng chỉ được gọi là xong khi nằm trong bản dùng được, không chỉ ở nhánh
  riêng, có kết quả chạy thật và hướng dẫn trong `docs/aegisx-cli-manual.md`.
- Kiểm thử an toàn là điều kiện nghiệm thu, không phải tính năng chính để bàn giao.
- Chỉ sửa hạ tầng khi có lỗi/bottleneck chặn chặng hiện tại; không thêm abstraction
  dự phòng hay đổi tên CLI để thay cho tăng năng lực phát hiện.
- Không hứa ngày hoàn tất, tỷ lệ tiến độ hay coverage mã độc khi chưa có cơ sở đo.
- Không triển khai AI, web UI, DNS/Wi-Fi/LAN packs, hay tự động blocking trong
  bản Detection v1. Console terminal hiện có là giao diện sử dụng.
