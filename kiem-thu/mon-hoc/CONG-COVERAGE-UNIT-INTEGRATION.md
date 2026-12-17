# Cổng coverage trước tầng API

Yêu cầu người dùng ngày 17/12/2026: chỉ chuyển tầng sau khi Unit và Integration đạt coverage >90%.

## Kết quả đã xác minh

Run `RUN-COURSE-COVERAGE-20261216T185259.739106Z` đã PASS, cùng candidate v2, không dùng lượt CLI-measure riêng hoặc kết quả các tầng sau:

| Package | Statement | Branch (báo riêng) | Tổng hợp | Cổng |
|---|---:|---:|---:|---|
| API | 92,45% | 84,62% | 90,46% | PASS |
| Agent | 92,43% | 81,72% | 90,18% | PASS |
| Launcher | 91,21% | 86,73% | 90,07% | PASS |

Unit 657 PASS; full measurement 1.848 PASS/8 SKIP; bổ sung/độc lập 336 PASS. Các số này có overlap, không cộng Unit lần nữa. API bổ sung 21 case mới về ingestion resilience và response safety; tổng pytest duy nhất 2.192 case, 2.184 PASS/8 SKIP. Một lỗi fixture dùng `model_validate` trên union Pydantic đã sửa bằng TypeAdapter và retest, giữ nguyên assertion và lưu run FAIL. Lượt đo ban đầu tổng hợp API 88,66% cũng được lưu, không đổi thành PASS.

Newman/E2E/k6 chưa được chạy lại theo cổng mới trong đợt này; kết quả ở mục Postman bên dưới là lịch sử. Sau khi thay mã/test hoặc chạy lượt đầu vào mới, kiểm lại cổng; hash/pointer evidence thay đổi sẽ chặn dùng lại chứng nhận cũ.

## Quy tắc áp dụng

1. Unit PASS trước Integration. Integration/regression đầy đủ phải không FAIL/ERROR; SKIP ghi riêng và giải thích phạm vi, không đổi thành PASS.
2. Hợp nhất coverage từ Unit, full regression measurement và test bổ sung Unit/component có dependency cô lập hoặc SQLite. Đo toàn bộ Python `src` của API, agent, launcher, kiểm **từng package**, không lấy trung bình để che package dưới ngưỡng.
3. Statement **>90%** và tỷ lệ tổng hợp của coverage.py **>90%**; đúng 90% chưa đạt. Đây là coverage hợp nhất hai tầng, không yêu cầu Unit riêng phải chạy được toàn bộ code chỉ dành cho integration. Branch được báo riêng; chưa đặt branch >90% thành điều kiện nếu chưa có yêu cầu rõ.
4. Tất cả dataset phải thành công, đầy đủ và cùng manifest candidate; không dùng run partial/remainder, Newman, Automation E2E, k6 hoặc lượt CLI-measure riêng để bù tỷ lệ. Các test CLI nội bộ đã có trong regression pytest vẫn được giữ ở phạm vi hồi quy package.
5. Chạy `combine_course_coverage.py --unit-integration-only`, sau đó `course_coverage_gate.py`. Bằng chứng riêng là `latest-unit-integration-coverage.json`, có hash metadata/dataset/report để kiểm lại.
6. Chưa có bằng chứng hoặc chưa đạt: server API học phần, Newman, E2E candidate và k6 dừng trước khi tạo tài nguyên/chạy workload. Bổ sung test vào nhánh thiếu rồi đo lại; không loại module hay tăng số phần trăm bằng sửa tay.

CLI kiểm cổng:

```powershell
python -B kiem-thu/scripts/course_coverage_gate.py
```

Lệnh đo và thứ tự đầy đủ ở [CHAY-LAI-DOT-HOAN-THIEN.md](CHAY-LAI-DOT-HOAN-THIEN.md). Báo cáo coverage gộp lịch sử `latest-coverage.json` không thay thế cổng này. Kết quả API/E2E/k6 cũ vẫn là lịch sử hợp lệ theo quy trình cũ, không tự trở thành kết quả chạy sau cổng mới.

## Postman đã dùng thế nào?

- [Collection Postman](api/AegisX.postman_collection.json) và [environment local](api/local.postman_environment.json) đã được export; không có mật khẩu/token thật trong environment.
- Đã thực thi collection bằng Newman: 10 request, 19 assertion PASS trong `RUN-COURSE-API-20261215T174728.686954Z`, giữ riêng làm lịch sử.
- Đã thực thi trong **Postman Desktop 12.40.3 Collection Runner**: 10 request, 19 assertion PASS, sau đúng cổng coverage mới; xem [ảnh/kết quả Desktop](POSTMAN-DESKTOP.md). Thao tác UI được tự động hóa, không gán thành lượt người dùng tự bấm tay.
- Native run JSON export của phiên hiện tại bị yêu cầu nâng gói. Hồ sơ dùng ảnh/văn bản UI gốc và dữ liệu ghi nhận từ UI, ghi rõ định dạng; không khai là native export. E2E/k6 yêu cầu Desktop PASS, Newman riêng lẻ không thay yêu cầu này.
- Có thể import hai file vào Postman để xem request/assertion. Chỉ thực thi lại API HTTP khi cổng Unit/Integration mới PASS và server QA được mở.

## Kiểm tra cơ chế chặn

`tests-tooling/test_course_coverage_gate.py` kiểm ngưỡng đúng 90%, package không đạt, coverage tổng hợp không đạt, thiếu/sai phạm vi evidence, đổi candidate và sửa report. Đây là test công cụ kiểm thử, không cộng vào số case/coverage sản phẩm. Đã xác minh runner API từ chối chạy khi thiếu artifact cổng; không có request API mới được gửi trong bước kiểm chặn.
