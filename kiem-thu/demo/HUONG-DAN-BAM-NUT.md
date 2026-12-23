# Mở ứng dụng nào và bấm đâu để xem/chạy test

**Demo đúng quy trình tạo PR → CI đỏ → sửa trên cùng PR → CI xanh:** làm theo [hướng dẫn demo PR](CI-DO-XANH-ON-DINH.md). Dùng workflow CI chính gồm 9 job.

Hướng dẫn cho máy đã chuẩn bị của nhóm, ngày 23/12/2026. Các mục `AX ...` đã thêm vào VS Code của thư mục AegisX hiện tại. Không cần gõ lại lệnh test. Cấu hình cục bộ `.vscode/tasks.json` có bản mẫu tại [vscode-tasks.json](vscode-tasks.json).

| Mở ứng dụng | Dùng để làm gì |
|---|---|
| Trình duyệt → GitHub | Xem CI trên main, đọc log và bấm chạy CI mới |
| Docker Desktop | Bấm bật database PostgreSQL test trên máy |
| VS Code | Chọn từng tầng Unit/Integration/E2E/k6 trong menu Run Task |
| Postman Desktop | Import collection/environment, bấm chạy API và xem assertion |
| Trình duyệt mở HTML | Xem dòng/nhánh coverage, mở báo cáo k6 |
| Excel | Xem case, input/expected, kỹ thuật, RTM và lịch sử kết quả |

## 1. Xem CI trên GitHub bằng chuột

1. Mở [trang Actions của AegisX](https://github.com/nguyenloc110905-coder/AegisX/actions/workflows/ci.yml), đăng nhập tài khoản GitHub của bạn.
2. Bên trái chọn workflow **CI**. Nếu chưa mở đúng trang, vào repository → tab **Actions** → **CI**.
3. Chọn lượt chạy có nhánh **main**. Lượt sau merge đã kiểm chứng là [run 51156635359](https://github.com/nguyenloc110905-coder/AegisX/actions/runs/51156635359), commit `213693f`, event **push**, **Success**, 9 job thành công. Một lượt trên main mới hơn có thể xuất hiện khi có thay đổi tiếp.
4. Trong trang tổng kết, xem danh sách job. Bấm **API tests with dedicated PostgreSQL** → mở bước **Run API unit and integration tests** → cuộn xuống cuối log để xem số `passed`, `skipped`, thời gian và lỗi nếu có.
5. Bấm **Python tests (agent)** hoặc **Python tests (launcher)** → bước **Pytest** để xem kết quả tương ứng. Job Ruff/Mypy là kiểm tra tĩnh; job Rust gồm format/clippy/test/build.
6. Màu xanh/Success là thành công; Failure là thất bại; trạng thái đang chạy cần chờ xong. Job bị skipped/cancelled không phải PASS.

Có thể chụp trang tổng kết CI cùng log pytest để trình bày với thầy. Trong phần **Artifacts** của run, các gói `pytest-api`, `pytest-agent`, `pytest-launcher`, `pytest-automation` chứa JUnit khi còn thời hạn lưu. Số liệu coverage >90%, Postman Desktop và k6 học phần ở hồ sơ riêng; CI main hiện không chạy các phần đó.

Nguồn thao tác: [xem lịch sử workflow](https://docs.github.com/en/actions/how-tos/monitor-workflows/view-workflow-run-history), [đọc log job/step](https://docs.github.com/en/actions/how-tos/monitor-workflows/use-workflow-run-logs).

## 2. Tự bấm chạy một lượt CI mới

1. Ở GitHub → **Actions** → **CI**.
2. Bấm **Run workflow** phía trên danh sách run.
3. Chọn branch **main** → bấm nút **Run workflow** trong hộp chọn.
4. Đợi run mới xuất hiện, refresh nếu cần rồi bấm vào run. Lượt này có event **workflow_dispatch**; theo dõi đến khi hoàn tất.

Nếu không thấy nút, kiểm tra đã chọn đúng workflow **CI**, đã đăng nhập tài khoản có quyền ghi và branch main có workflow. Với run cũ, menu **Re-run jobs** cho phép chạy lại; chạy lại sẽ tạo attempt mới. Không chọn workflow **Release** để chạy kiểm thử thông thường.

Nguồn: [GitHub: chạy workflow thủ công](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow).

## 3. Bật database bằng Docker Desktop

1. Start Menu Windows → mở **Docker Desktop**, đợi engine sẵn sàng.
2. Chọn **Containers** bên trái.
3. Tìm đúng **aegisx-qa-pg17-20261214**. Có thể dùng ô tìm kiếm.
4. Nếu đang dừng, bấm biểu tượng tam giác **Start ▶** ở hàng container đó.
5. Đợi trạng thái **Running**; nếu có hiển thị health thì đợi **healthy**.

Đây là container test của AegisX. Không cần bật hoặc thay đổi các container dự án khác. Có thể bấm tên container → **Logs** để xem PostgreSQL đã sẵn sàng nhận kết nối. [Tài liệu Docker Desktop](https://docs.docker.com/desktop/use-desktop/).

## 4. Chạy Unit/Integration bằng menu VS Code

Mở đúng thư mục `D:\IT\ITCLASS\KTPM\BTL\AegisX` trong VS Code. Nếu đang mở checkout `work/main-ci-213693f`, quay về thư mục gốc này để dùng môi trường demo đã chốt.

Mỗi lần chạy một bước:

1. Trên thanh menu chọn **Terminal → Run Task…**.
2. Chọn tên `AX ...` trong danh sách. Có thể lọc bằng vài chữ nếu danh sách dài.
3. VS Code tự mở terminal và chạy. Đợi dòng **PASS** hoặc thông báo hoàn tất, đọc số `passed`/`failed`/`skipped`.
4. Chạy xong mới chọn bước tiếp theo. Nếu có FAIL thì đọc log, giữ kết quả và xử lý trước khi tiếp tục.

| Thứ tự chọn task | Bạn sẽ thấy gì |
|---|---|
| **AX 00 - Kiem tra moi truong** | Kiểm candidate/hash, cổng coverage và kết nối PostgreSQL |
| **AX 01 - Unit (657 case)** | 599 + 51 + 7 = **657 PASS** |
| **AX 02 - Integration nhanh (2 case)** | Hai case PostgreSQL thật, **2 PASS**, phù hợp demo trực tiếp |
| **AX 03 - Xem so lieu coverage** | Statement/tổng hợp mỗi package >90%, branch báo riêng |
| **AX 04 - Mo HTML coverage** | Trình duyệt mở HTML; bấm tên file để xem dòng/nhánh thiếu |

`AX 03` đọc và kiểm hash phép đo đã chốt; nó không tạo phép đo coverage mới. Trong HTML, dòng chưa chạy/nhánh thiếu là chỗ dùng để giải thích giới hạn với thầy.

Trước buổi báo cáo, có thể chọn **AX 02B - Regression day du (lau)** để chạy đầy đủ, dự kiến khoảng 10 phút hoặc lâu hơn. Kỳ vọng 1.848 PASS/8 SKIP. **AX 02C - Bo sung (336 case)** chạy các case bổ sung/độc lập. Hai case nhanh không thay thế suite đầy đủ khi nghiệm thu.

Nếu VS Code hỏi quyền tin cậy workspace do chính bạn mở, kiểm tra đúng folder của nhóm rồi xác nhận. Nếu không thấy task, mở `.vscode/tasks.json` kiểm tra file đã được nạp; bản mẫu nằm trong `kiem-thu/demo/vscode-tasks.json`. VS Code đang đọc bản cấu hình trong thư mục gốc, không phải checkout main mới.

Nguồn thao tác menu: [VS Code Tasks](https://code.visualstudio.com/docs/debugtest/tasks).

## 5. Bật API và chạy Postman bằng chuột

Trong VS Code, **Terminal → Run Task… → AX 05 - Bat API cho Postman**. Đợi:

```text
READY: http://127.0.0.1:8765
```

Giữ task/terminal này chạy. Mỗi lần khởi động thành công tạo DB demo mới. Nếu cổng đang được dùng, quay về terminal của server cũ để dừng đúng phiên đó trước khi bật lại.

Sau đó mở **Postman Desktop**:

1. Bấm **Import → Files**, chọn `kiem-thu/mon-hoc/api/AegisX.postman_collection.json`. Import thêm `local.postman_environment.json` trong cùng folder.
2. Bên trái mở **Collections**, chọn **AegisX course API - NOT RUN until recorded**. Tên trong file được giữ nguyên; kết quả thực tế xem ở từng lượt run.
3. Góc phải trên chọn environment **AegisX local synthetic test**; kiểm tra `baseUrl` là `http://127.0.0.1:8765`.
4. Bấm **Run** ở collection. Nếu không thấy, dùng menu `…` của collection → **Run collection**, hoặc mở **Runner** rồi chọn collection.
5. Chọn **Functional → Local**, **1 iteration**, giữ đủ 10 request theo thứ tự 01–10. Tắt **Keep variable values**, lưu cookies và **Persist responses for a session**.
6. Bấm nút **Run / Start run** của collection. Chờ hoàn tất.
7. Xem **19 assertion PASS, 0 Failed, 0 Errors**. Bấm từng request để xem kết quả assertion và HTTP status. Request token sai mong đợi **401**; batch 101 và batch rỗng mong đợi **422**: các assertion đúng expected vẫn PASS.
8. Chụp ảnh kết quả của run mới. Có thể lưu ảnh vào `kiem-thu/work/demo/`; không dùng ảnh run cũ để khai kết quả mới.

Khi muốn bấm **Send** từng request riêng: chọn environment trước, mở request trong collection rồi Send theo thứ tự. Đặc biệt chạy **Register** trước các request cần token, chạy **Ingest new UUID** trước **Replay UUID**. Với cả bộ, Collection Runner giữ đúng trình tự thuận tiện hơn. Xem thêm [chạy API thủ công](https://learning.postman.com/docs/tests-and-scripts/run-tests/run-tests-manually) và [cấu hình Collection Runner](https://learning.postman.com/docs/tests-and-scripts/running-collections/intro-to-collection-runs/configure-collection-run/).

Task **AX 06 - API bang Newman (bo sung)** chạy collection bằng CLI và in kết quả trong VS Code khi cần đối chiếu. Task này không tự tạo một lượt chạy Postman Desktop.

## 6. Bấm chạy E2E và hiệu năng

Giữ task server API chạy, quay lại **Terminal → Run Task…** và chọn lần lượt:

1. **AX 07 - CLI E2E**: kiểm online → offline → phục hồi. Đợi `PASS` và đọc các check về event/journal/PostgreSQL. Số event phụ thuộc hoạt động máy.
2. **AX 08 - k6 smoke**: 1 VU/10s. Đợi `thresholds=PASS` và kết quả cuối PASS.
3. **AX 09 - k6 load**: 5 VU/30s. Đọc p95, request/s, HTTP error% và thresholds cuối run. Load chỉ chạy sau smoke PASS trên cùng phiên server.

Không chạy pytest/coverage đồng thời bài tải. Trong lúc server chạy, có thể chọn task khác; server có terminal riêng và không cần đợi nó kết thúc để mở task kế tiếp.

Chọn **AX 10 - Mo thu muc ket qua** để mở File Explorer. Vào folder `RUN-DEMO-...` của lượt vừa chạy:

- `*.log`: diễn biến và lỗi nếu có.
- `*-junit.xml`: kết quả từng case, có thể mở bằng VS Code.
- `run.json`: trạng thái và nhận diện phiên bản/run.
- Với smoke/load: bấm đúp **report.html** để mở biểu đồ/báo cáo trong trình duyệt; **summary.json** có số liệu, **metrics.json** là dữ liệu thô.

Các file này là kết quả demo mới, được lưu riêng ngoài bộ acceptance đã chốt.

## 7. Mở Excel và kết thúc

Chọn **AX 11 - Mo Excel test case** hoặc mở File Explorer rồi bấm đúp `kiem-thu/mon-hoc/AEGISX-TEST-MANAGEMENT.xlsx`.

- `CurrentDesign`/`TestCases`: ID, input, expected, kỹ thuật.
- `CaseRationale`: vì sao chọn case.
- `CourseRTM`: yêu cầu liên kết đến test/bằng chứng.
- `UnitIntegrationGate`/`CurrentCoverage`: số liệu coverage hiện hành.
- `CourseRuns`/`CourseExecutions`: lịch sử thực thi đã nhập sổ.
- `CurrentDefects`: disposition hiện tại; `Defects` giữ phát hiện gốc.

Excel chứa hồ sơ đã chốt; các run demo mới không tự ghi vào Excel. Khi chỉ trình bày, mở để xem; giữ nguyên bản gốc hoặc Save As bản sao nếu cần ghi chú.

Kết thúc: trong VS Code chọn tab terminal của **AX 05**, bấm vào terminal rồi **Ctrl+C**. Đợi thông báo dừng server. Có thể bấm **AX CI - Mo GitHub Actions** bất cứ lúc nào để quay lại trang CI.
