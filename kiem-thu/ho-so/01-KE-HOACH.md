# Kế hoạch kiểm thử AegisX — bản nháp 1

Ngày lập: 14/12/2026. Commit: `fc2c43f98ed027cc354e995fa9657bedc85e0652`. Chưa có rubric và hạn nộp của giảng viên; kế hoạch sẽ được điều chỉnh khi có thông tin đó.

Định hướng người thực hiện đã xác nhận: dựa vào AegisX, ưu tiên test hiệu quả và chọn ví dụ đặc trưng để trình bày. Vì vậy, đợt minh họa chạy nhóm logic/mô phỏng có kiểm soát trước; baseline toàn bộ, database thật và native là các đợt riêng với điều kiện tương ứng, không gộp kết quả minh họa thành kết quả toàn dự án.

**Tiến độ 15/12/2026:** R1 baseline đã chạy; R3 API/PostgreSQL đã chạy và còn 3 FAIL; đã có system polling thuộc R4 nhưng native chưa chạy; R5 đã đo coverage, chưa đo tải/soak. [Báo cáo hiện tại](15-BAO-CAO-TONG-HOP.md) và sổ run là nguồn trạng thái thực tế; kế hoạch ban đầu bên dưới không phải kết quả nghiệm thu.

## Mục tiêu và nguyên tắc

Kiểm chứng các hành vi đã được AegisX triển khai; cung cấp bằng chứng tái lập và giải thích được cho báo cáo học phần. Giữ nguyên source, test gốc, dependency và cấu hình gốc. Chỉ thêm hồ sơ/công cụ/test bổ sung trong `kiem-thu/`; chạy trên bản sao. Lỗi sản phẩm được ghi nhận, không tự sửa để làm test đạt.

RTM hiện liên kết test kế thừa với yêu cầu suy ra từ tài liệu và hợp đồng trong code. Đây chưa phải đặc tả đã được giảng viên hoặc chủ sản phẩm phê duyệt; kết quả đúng với code cũng chưa tự chứng minh đúng với một yêu cầu bên ngoài.

## Phạm vi

1. Đăng ký thiết bị, token và schema ingestion.
2. Journal: lưu trước khi gửi, ACK/quarantine, mất mạng, retry, chống trùng, giữ bằng chứng.
3. Detection, phân mức severity, correlation và incident.
4. Truy vấn CLI, phân trang, lệnh chỉ đọc và consent cho realtime.
5. PostgreSQL thật, transaction, migration và khả năng phục hồi.
6. Native helper/eBPF và hiệu năng khi đủ điều kiện riêng.

Không đánh giá web UI chưa được triển khai, Windows endpoint parity, toàn bộ họ mã độc hoặc khả năng chặn tấn công tổng quát. Không dùng mô phỏng lành tính làm chứng minh phát hiện mã độc ngoài thực tế.

## Các đợt thực hiện

| Đợt | Công việc | Bằng chứng / điều kiện hoàn thành |
|---|---|---|
| R0 — kiểm kê | Collect test, chốt commit và hash | Đã collect 1.856 case pytest; chưa có kết quả thực thi |
| R1 — baseline | Chạy lại ba bộ pytest kế thừa, không bật biến native/database ngoài ý muốn | Log, JUnit, exit code, PASS/FAIL/SKIP/ERROR và lý do |
| R2 — thiết kế học phần | EP, BVA, bảng quyết định, state transition; CFG hàm tiêu biểu | RTM, bộ dữ liệu và kỳ vọng có nguồn; không nhân số case bằng cách đếm trùng |
| R3 — tích hợp thật | Database riêng, migration và API/CLI với runtime test | Bằng chứng dịch vụ thật, dữ liệu khởi tạo và dọn dẹp |
| R4 — native/E2E | Fixture Linux → journal → API/database → query; kiểm tra helper theo gate gốc | Preflight hợp lệ, nhận diện device/process/time/evidence; giữ gap nếu thiếu điều kiện |
| R5 — đo và tổng hợp | Coverage dòng/nhánh, workload hiệu năng có giới hạn, báo cáo | Công cụ đo riêng, mô tả workload/ngưỡng trước chạy, số liệu thô và lỗi mở |

Thực hiện baseline trước rồi mới quyết định bổ sung test theo lỗ hổng. Không phải mỗi case kế thừa đều là unit test; phân loại sẽ dựa vào dependency thực tế.

## Môi trường và điều kiện bắt đầu

- Source gốc và bản thực hành khớp baseline tương ứng. Bản Linux chỉ chuẩn hóa CRLF → LF cho tệp UTF-8.
- Ubuntu-24.04 WSL2, Python 3.12, dependency theo uv.lock. Ghi phiên bản thật theo từng run.
- Cần tài khoản Linux thường cho baseline đại diện. Đã tạo user kiểm thử khóa mật khẩu, UID 1000; baseline và integration mới chạy bằng user này. Root chỉ được dùng cho collection/minh họa trước đó và chuẩn bị môi trường.
- PostgreSQL phải là database test riêng; kiểm tra endpoint/name trước khi chạy test có tạo/xóa bảng.
- Không bật service theo dõi hoặc helper trong đợt baseline. Native chỉ chạy khi đạt đúng gate đã có.
- Công cụ coverage được cài riêng ở môi trường kiểm thử; không sửa pyproject/lockfile gốc. Không áp ngưỡng 90% của báo cáo mẫu khi chưa đo và phân tích.

## Tạm dừng và xử lý

Tạm dừng run khi sai commit, hash gốc thay đổi, database không đúng vùng test, môi trường mất dịch vụ làm kết quả hàng loạt không còn ý nghĩa, hoặc fixture không dọn được. Ghi run hiện tại là interrupted/blocked, giữ log, khắc phục môi trường và tạo Run ID mới. Không gọi lỗi thiết lập là lỗi sản phẩm trước khi phân tích.

## Tiêu chí hoàn thành hồ sơ

- Mỗi yêu cầu trong phạm vi có case và kết quả/bằng chứng, hoặc lý do NOT RUN/BLOCKED rõ ràng.
- Có số tổng riêng cho collected, executed, passed, failed, skipped và error; số case duy nhất tách khỏi số lần thực thi.
- Có đối chiếu R1/R3/R4 theo môi trường, không gộp mock với native thật.
- Lỗi mức cao đều được đánh giá ảnh hưởng. Lỗi còn mở thì kết luận chưa đạt cho yêu cầu liên quan; hoàn thành báo cáo không đồng nghĩa sản phẩm được nghiệm thu.
- Nếu chưa được phép sửa source, không yêu cầu đóng hết lỗi mới viết báo cáo; trình bày lỗi mở và hướng sửa đề xuất.
- Coverage và hiệu năng có phạm vi rõ ràng. Không dùng một tỷ lệ tổng để thay thế đánh giá hành vi và khả năng mất dữ liệu.

## Công thức báo cáo

Cập nhật đợt độc lập 15/12/2026: đã thiết kế trước và thực thi 19 case mới về ingestion/journal, hai lượt đều 17 PASS, 2 FAIL; hai FAIL thuộc một candidate về duplicate accounting cần chốt contract. Đã lưu catalog, source test, JUnit/log, kết quả từng case và cập nhật RTM/sổ lần chạy/finding. RQ-14/RQ-15 bổ sung yêu cầu batch validation và journal integrity/capacity; [kết quả và giới hạn](23-KET-QUA-TEST-DOC-LAP.md). Không thay đổi kết quả 1.856 case kế thừa hoặc source gốc.

Pass rate trên case có verdict = PASS / (PASS + FAIL), đồng thời công bố ERROR/SKIP/NOT RUN/BLOCKED bên cạnh. Không tính SKIP là PASS. Tỷ lệ thực thi, tỷ lệ yêu cầu có test và tỷ lệ yêu cầu có bằng chứng đạt là ba số khác nhau. Nếu mẫu số bằng 0, ghi N/A. Tách case quản lý, pytest node ID, assertion và lần chạy để không cộng sai đơn vị.
