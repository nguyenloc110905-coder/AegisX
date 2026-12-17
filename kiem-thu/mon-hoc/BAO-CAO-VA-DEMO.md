# Khung báo cáo, demo và checklist nộp

## Báo cáo PDF: đúng 6 phần trong ảnh

1. Giới thiệu AegisX, kiến trúc agent/API/CLI, commit, phạm vi Python và giới hạn native/web; bảng tên thành viên, công việc và đóng góp.
2. Test Plan & RTM: mục tiêu, rủi ro, môi trường, chiến lược, cổng chuyển tầng, tiêu chí dừng; trỏ Excel theo sheet và Case ID. Excel là phương án quản lý đã chọn, không bắt buộc lập thêm Jira/Confluence.
3. Thiết kế: EP/BVA/bảng quyết định và CFG/nhánh. Mỗi case ghi ID, requirement, input, tiền điều kiện, bước chạy, expected và căn cứ. Minh họa `severity_for_score` từ hồ sơ 05; bảng quyết định token hợp lệ/sai × payload hợp lệ/sai cần giải thích thứ tự auth/validation bằng thực nghiệm, không đoán response. BVA default batch=100 dùng 99/100/101; case độc lập limit=3 không được mô tả như limit=100.
4. Cài đặt 5 loại: Unit, Integration, API, Automation CLI/E2E và Performance; ghi công cụ, đường dẫn, lệnh, môi trường. CLI/E2E đã được thầy duyệt thay UI theo người dùng xác nhận ngày 15/12/2026, xem `approval.json`.
5. Kết quả: bảng PASS/FAIL/SKIP/ERROR theo Run ID, code coverage dòng/nhánh >90% nếu thực sự đạt, p95/throughput/Error %, defect log, retest. Nêu scope và mẫu số; không dùng số lịch sử làm kết quả run mới.
6. Kết luận: chất lượng trong phạm vi đã kiểm, rủi ro còn lại, bài học oracle/môi trường, hướng mở rộng UI/native/performance.

Tài liệu 15/24 trong `ho-so/` là nguồn soạn thảo lịch sử. Bản này ghi yêu cầu mới, không tự sửa số liệu cũ thành đạt. Chưa tạo PDF cuối khi coverage/5 tầng còn thiếu.

## Slide: tối đa 12 trang, 15 phút

| Trang | Nội dung | Phút | Người phụ trách |
|---|---|---:|---|
| 1 | Đề tài và nhóm | 0,5 | Điền tên thật |
| 2 | Kiến trúc và phạm vi | 1 | Điền tên thật |
| 3 | Test Plan, rủi ro, cổng chuyển tầng | 1 | Điền tên thật |
| 4 | Excel: case, RTM, defect | 1 | Điền tên thật |
| 5 | EP/BVA/bảng quyết định | 1,5 | Điền tên thật |
| 6 | CFG và nhánh chưa phủ | 1,5 | Điền tên thật |
| 7 | Unit + Integration: demo ngắn | 2 | Điền tên thật |
| 8 | API Newman: ingest/replay/101 | 1,5 | Điền tên thật |
| 9 | UI hoặc CLI/E2E được duyệt | 1,5 | Điền tên thật |
| 10 | k6: workload, p95, RPS, lỗi | 1 | Điền tên thật |
| 11 | Coverage, bug, retest | 1 | Điền tên thật |
| 12 | Kết luận + demo plan + link artifact | 0,5 | Điền tên thật |

Tổng 15 phút; mọi thành viên phải có phần nói và trả lời phần mình. Trang 12 ghi cụ thể ai bấm máy, ai giải thích, lệnh mở sẵn và đường dẫn dự phòng. Tên chưa có phải bổ sung trước diễn tập.

## Demo tại chỗ

Chuẩn bị dependency và DB trước giờ; không cài mới trong 15 phút. Theo thứ tự Unit logic → Integration đại diện → Newman → CLI/E2E đã duyệt → k6 smoke rồi mở report tải đầy đủ. Dùng chọn lọc demo, nhưng nộp bằng chứng suite đầy đủ; smoke không thay acceptance run. Nếu FAIL, trình bày actual/expected/defect và giữ log. Nếu máy lỗi, mở bằng chứng lần chạy trước và ghi rõ đó là replay tài liệu, không phải test đang PASS trực tiếp.

## Câu hỏi cần tự giải thích

- “size=101 test nào bắt?” → `COURSE-API-09`, server default limit=100, 101 UUID hợp lệ, token hợp lệ, HTTP 422 + code `telemetry_batch_too_large`. Vì sao test với token sai không chứng minh giới hạn batch?
- “Nhánh còn thiếu là gì?” → mở coverage HTML/JSON đúng run, chỉ dòng/nhánh thật; giải thích dependency/subprocess/native, bổ sung test rủi ro cao. Không trả lời bằng số case.
- Vì sao Unit PASS mà Integration FAIL? → oracle severity/transaction/backend khác; trích QA-004/005, không sửa expected cho đẹp.
- Vì sao replay là thành công nhưng có duplicate? → phân biệt HTTP thành công và tính idempotent; duplicate counter chưa chốt đơn vị vẫn là candidate.
- Vì sao k6 check rate khác HTTP Error %? → status 202 có thể trả accepted sai; cần kiểm cả nghiệp vụ lẫn status. RPS đo HTTP requests, không phải events/s nếu batch khác 1.

## Checklist giao bài

- [ ] Clone/máy sạch: chuẩn bị theo RUNBOOK, Unit/Integration bắt buộc PASS; README đủ lệnh.
- [ ] Phân công đủ tên, mọi thành viên hiểu phần mình.
- [ ] Excel mở được, filter được, ID/input/expected/technique đầy đủ, RTM/defect liên kết đúng.
- [ ] Coverage >90% đúng scope, có JSON/XML/HTML và missing branches; không làm tròn thành đạt.
- [ ] API collection + environment không mật khẩu/token thật; Newman chạy được, có JUnit.
- [x] Phạm vi Automation CLI/E2E thay UI đã được duyệt; thực thi vẫn cần có kết quả và Run ID.
- [ ] k6 script + raw metrics + summary + report, có workload/p95/throughput/Error %.
- [ ] Defect có bước tái hiện, expected/actual, severity/priority, evidence, status, retest.
- [ ] PDF đủ 6 phần, repo code test, Excel, kịch bản và artifact đều truy cập được.
- [ ] Slide ≤12 trang, có demo plan/ai bấm máy; diễn tập 15 phút và 10 phút hỏi đáp.
