# API đã chạy bằng Postman Desktop

**PASS: 10 request, 19/19 assertion, 0 FAIL, 0 ERROR.** Đã chạy trong **Postman Desktop 12.40.3 → Collection Runner → Functional → Local**, một iteration, environment `AegisX local synthetic test`.

- Thời điểm Runner hiển thị: **17/12/2026, 02:12:44 UTC+7**.
- Run hồ sơ: `RUN-POSTMAN-DESKTOP-20261216T191241.454476Z`.
- Đã qua cổng Unit/Integration: `RUN-COURSE-COVERAGE-20261216T185259.739106Z`; đúng candidate v2. Server QA chạy không bật coverage.
- Thao tác được tự động hóa trên nút/DOM của giao diện Postman Desktop đang cài; không gọi Newman, Postman CLI hay API nội bộ của ứng dụng để thực thi bài test này.
- Collection và environment đã được import vào phiên Postman đang đăng nhập. Tên collection giữ nguyên theo file nguồn: `AegisX course API - NOT RUN until recorded`. Dòng tên là nhãn cũ; trạng thái thực thi mới được chứng minh bằng Run results bên dưới.

## Bằng chứng mở được

| Bằng chứng | File |
|---|---|
| Cấu hình 10 request, Functional/Local, environment | [Ảnh cấu hình](../ho-so/bang-chung/RUN-POSTMAN-DESKTOP-20261216T191241.454476Z/01-runner-configuration.png) |
| Tổng kết Runner: Passed 19, Failed 0, Errors 0 | [Ảnh kết quả](../ho-so/bang-chung/RUN-POSTMAN-DESKTOP-20261216T191241.454476Z/02-desktop-run-results.png) |
| Chi tiết batch 99/100/101 và batch rỗng | [Ảnh cuối danh sách](../ho-so/bang-chung/RUN-POSTMAN-DESKTOP-20261216T191241.454476Z/04-desktop-boundary-results.png) |
| Từng request/status/assertion quan sát từ UI | [CSV](../ho-so/bang-chung/RUN-POSTMAN-DESKTOP-20261216T191241.454476Z/request-results.csv), [JSON ghi nhận UI](../ho-so/bang-chung/RUN-POSTMAN-DESKTOP-20261216T191241.454476Z/ui-observations.json) |
| Nguồn văn bản UI và thông tin môi trường/run | [Văn bản UI](../ho-so/bang-chung/RUN-POSTMAN-DESKTOP-20261216T191241.454476Z/ui-visible-text-bottom.txt), [metadata](latest-postman-desktop.json) |
| Kiểm DB chỉ đọc: 1 device, 200 Event duy nhất | [database-check.json](../ho-so/bang-chung/RUN-POSTMAN-DESKTOP-20261216T191241.454476Z/database-check.json) |

Excel có sheet `PostmanDesktop`, `CourseRuns`, `CourseExecutions`; `TestCases` và `CourseRTM` trỏ Run ID mới. Newman cũ vẫn được lưu riêng, không ghi lại thành Desktop. Tổng case pytest không đổi vì đây là tầng API HTTP riêng, không phải 10/19 case pytest mới.

## Kết quả theo Case ID

| Case ID | Nội dung | HTTP actual | Assertion PASS |
|---|---|---:|---:|
| COURSE-API-01 | Liveness | 200 | 2 |
| COURSE-API-02 | Readiness | 200 | 2 |
| COURSE-API-03 | Register | 201 | 2 |
| COURSE-API-04 | Invalid token | 401 | 2 |
| COURSE-API-05 | Ingest UUID mới | 202 | 2 |
| COURSE-API-06 | Replay UUID | 202 | 2 |
| COURSE-API-07 | Batch 99 | 202 | 2 |
| COURSE-API-08 | Batch 100 | 202 | 2 |
| COURSE-API-09 | Batch 101 | 422 | 2 |
| COURSE-API-10 | Batch rỗng | 422 | 1 |

HTTP 401/422 ở các case âm là expected, không phải test FAIL. Run kéo dài 4s 174ms, UI báo response trung bình 217ms; đây là quan sát của run chức năng, không thay báo cáo performance k6.

## Giới hạn export của phiên hiện tại

Khi chọn **View more actions → Export run results**, ứng dụng hiện hộp thoại yêu cầu nâng gói. [Ảnh thông báo](../ho-so/bang-chung/RUN-POSTMAN-DESKTOP-20261216T191241.454476Z/03-export-plan-restriction.png) được giữ làm bằng chứng.

Vì vậy, CSV/JSON/JUnit trong hồ sơ là dữ liệu **do script ghi nhận từ UI đang hiển thị**, có đối chiếu 10 tên request và đủ 19 tên assertion với collection; **không phải JSON export nguyên bản của Postman**. Ảnh/văn bản UI gốc và metadata được giữ kèm. Collection/environment đầu vào vẫn là các file Postman đã export/import được. Không có thao tác nâng gói hoặc đăng ký trial trong đợt này.

## Chạy lại ngay trong ứng dụng

1. Kiểm cổng bằng `python -B kiem-thu/scripts/course_coverage_gate.py`. Chuẩn bị/mở server QA theo [runbook](CHAY-LAI-DOT-HOAN-THIEN.md), không chạy vào DB sản phẩm. Server của lượt này dùng `http://127.0.0.1:8765`.
2. Mở Postman Desktop. Nếu chưa có collection, Import [collection](api/AegisX.postman_collection.json) và [environment](api/local.postman_environment.json). Chế độ chưa đăng nhập của phiên cài hiện tại chỉ mở Lightweight API Client; dùng phiên đã đăng nhập để có Collection Runner.
3. Chọn collection AegisX → **Run**. Chọn environment **AegisX local synthetic test**; **Functional → Local**; 1 iteration; giữ đúng thứ tự 01 → 10, không chọn các collection khác.
4. Bật **Stop run if an error occurs**, **Turn off logs during run**, **Run collection without using stored cookies**. Tắt **Keep variable values**, **Save cookies after collection run**, **Persist responses for a session**. Token do register cấp chỉ phục vụ run, không đưa vào environment export.
5. Chọn **Start run**, kiểm **Passed 19 / Failed 0 / Errors 0**, mở các case 99/100/101 và chụp màn hình. Mỗi run mới cần bằng chứng và Run ID riêng; không dùng lại ảnh cũ để khai run mới PASS. Cần DB QA mới nếu muốn đối chiếu đúng mẫu số 1 device/200 Event như lượt đã ghi nhận.

Tham khảo [hướng dẫn Collection Runner chính thức](https://learning.postman.com/docs/tests-and-scripts/running-collections/intro-to-collection-runs/configure-collection-run/) và [hướng dẫn export run](https://learning.postman.com/docs/tests-and-scripts/running-collections/intro-to-collection-runs/export-collection-runs/). Quyền export thực tế của tài khoản được ghi theo hộp thoại ứng dụng đã quan sát.

## Cổng các tầng sau

E2E candidate và k6 kiểm `latest-postman-desktop.json`: Desktop phải PASS sau đúng cổng coverage hiện hành; hash collection/environment phải khớp. Newman bổ sung được ghi vào `latest-newman.json`, không thay bằng chứng Desktop. Đã chạy tiếp E2E `RUN-E2E-20261217T195757Z` → k6 smoke `RUN-COURSE-SMOKE-20261217T195922.533012Z` → load `RUN-COURSE-LOAD-20261217T200038.002515Z`, đều PASS trên cùng candidate/cổng. PDF, slide và demo plan giữ nguyên theo yêu cầu trước.
