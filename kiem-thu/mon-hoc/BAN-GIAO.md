# Bàn giao kiểm thử học phần — 16/12/2026

**Đã chạy Postman Desktop ngày 17/12/2026:** Collection Runner Functional/Local, **10 request, 19/19 assertion PASS, 0 lỗi**, sau cổng coverage >90%. Xem [hồ sơ Desktop và ảnh thật](POSTMAN-DESKTOP.md), sheet `PostmanDesktop` trong Excel hiện **24 sheet**. Native run JSON export bị ứng dụng yêu cầu nâng gói; hồ sơ giữ ảnh/văn bản UI gốc cùng CSV/JSON/JUnit ghi nhận từ UI, ghi rõ không phải native export. E2E/performance chưa chạy lại trong đợt này.

**Cổng mới từ 17/12/2026:** Unit → Integration → coverage hai tầng **>90%** ở từng package rồi mới API → CLI/E2E → Performance. Xem [quy tắc và thông tin Postman](CONG-COVERAGE-UNIT-INTEGRATION.md). Kết quả coverage tổng hợp lịch sử bên dưới không tự thay được bằng chứng cổng mới; kiểm bằng `course_coverage_gate.py`.

**Đã PASS cổng mới:** `RUN-COURSE-COVERAGE-20261216T185259.739106Z`, cùng candidate v2. API statement **92,45%** / tổng hợp **90,46%**; agent **92,43% / 90,18%**; launcher **91,21% / 90,07%**. Unit 657 PASS; full measurement 1.848 PASS/8 SKIP; bổ sung hiện **336 PASS** (19 độc lập + 317 bổ sung). Pytest không cộng lặp Unit: **2.192 case = 2.184 PASS + 8 SKIP**. Xem sheet `UnitIntegrationGate` và `CurrentDesign` trong Excel hiện có **24 sheet**. Newman/E2E/k6 bên dưới là kết quả lịch sử; chưa chạy lại sau cổng mới.

Cập nhật hồ sơ chuẩn bị chốt mã ngày **17/12/2026**: Nguyễn Lộc — MSSV **6451071043**, nhóm trưởng; Nguyễn Vương Khang — MSSV **6451071032**, thành viên. Xem [căn cứ chọn case](GIAI-THICH-CHON-CASE.md), sheet `CaseRationale` và [chuẩn bị chốt bản mã](CHUAN-BI-CHOT-MA.md). PDF, slide và demo plan giữ nguyên theo yêu cầu người dùng; các placeholder trong ba tài liệu đó chưa được cập nhật ở đợt này.

Thầy đã duyệt **Automation CLI/E2E thay UI** theo xác nhận người dùng; đã thực thi đủ Unit, Integration, API, CLI/E2E và Performance. Toàn bộ kết quả sau sửa thuộc **candidate có patch**, không phải main nguyên trạng.

## Mở các file này trước

| Mục đích | File |
|---|---|
| Báo cáo đủ 6 phần, có bảng case/CFG/kết quả | [PDF 3 trang](BAO-CAO-KIEM-THU.pdf), [bản Markdown](BAO-CAO-KIEM-THU.md) |
| Quản lý test case và bằng chứng | [Excel 21 sheet](AEGISX-TEST-MANAGEMENT.xlsx) |
| Trình bày | [PowerPoint 12 trang](SLIDE-BAO-CAO-12-TRANG.pptx), [demo plan 15 phút](BAO-CAO-VA-DEMO.md) |
| Chạy lại theo đúng tầng | [Hướng dẫn đợt hoàn thiện](CHAY-LAI-DOT-HOAN-THIEN.md) |
| Phạm vi sửa và nhận diện phiên bản | [Patch candidate](candidate/course-fixes.patch), [manifest v2](candidate/manifest.json), [manifest v1](candidate/manifest-v1.json) |
| Số liệu máy đọc được | [Tổng hợp](course-summary.json), [coverage](latest-coverage.json), [k6](latest-load.json) |

## Kết quả chốt

| Nhóm | Kết quả |
|---|---|
| Unit đã phân loại | 657 PASS; là tập con của regression, không cộng lặp |
| Regression kế thừa | 1.856 case: **1.848 PASS, 8 SKIP, 0 FAIL/ERROR** |
| Bổ sung/độc lập hiện tại | **336 PASS**: 19 case độc lập + 317 case biên/hộp trắng mới |
| Pytest không đếm lặp hai nhóm trên | 2.192 case: **2.184 PASS, 8 SKIP** |
| Newman | **10 request, 19 assertion PASS** |
| Postman Desktop (sau cổng mới) | **10 request, 19 assertion PASS**, 0 lỗi; Functional/Local, 1 iteration |
| CLI/E2E outage/recovery | **PASS**; 8 Event offline giữ lại, 45 ACKED đều có UUID trên PostgreSQL |
| k6 load | **PASS**; 5 VU/30s, p95 **158,71 ms**, **17,44 request/s**, HTTP Error **0%** |

| Package Python | Dòng/statement | Nhánh | Coverage.py tổng hợp |
|---|---:|---:|---:|
| API (cổng Unit/Integration mới) | 92,45% | 84,62% | **90,46%** |
| Agent | 92,43% | 81,72% | **90,18%** |
| Launcher | 91,21% | 86,73% | **90,07%** |

Phạm vi giữ đủ ba thư mục Python `src`, không loại module khó để nâng số. **Coverage nhánh riêng chưa >90%**; không dùng tỷ lệ tổng hợp để khai thành nhánh >90%. Kết quả không đại diện Rust/eBPF hoặc VM native; SKIP được giữ riêng.

## Dùng Excel thế nào?

- `CurrentDesign`: 336 case mới/độc lập với ID, input, expected, kỹ thuật, source và kết quả.
- `Inherited`/`Results_1856`: inventory và kết quả baseline lịch sử; `CourseExecutions`/`CourseRuns`: thực thi đợt mới, bao gồm cả run FAIL trước retest.
- `TestCases`: các thiết kế/đại diện/API/E2E/performance; có overlap với hai nhóm trên, không cộng tổng số dòng các sheet.
- `CourseRTM`, `RTM`, `CurrentCoverage`, `CurrentDefects`: truy vết học phần/sản phẩm, coverage và trạng thái sai lệch.
- `Assignments`: đã điền hai tên/MSSV/vai trò được xác nhận; phân công kỹ thuật theo người chưa được cung cấp, không gán tác giả các run lịch sử.
- `CaseRationale`: 384 dòng giải thích cho 48 thiết kế/đại diện và 336 case bổ sung/độc lập; không cộng số dòng này vào số case thực thi. Excel hiện có 24 sheet.
- `UnitIntegrationGate`: coverage riêng của hai tầng trước API, PASS >90% statement và tổng hợp ở từng package. Bảng `CurrentCoverage` phía trước giữ số liệu lịch sử; không nhầm hai đợt.

Các FAIL do oracle/fixture mới được lưu và retest, không đổi nhãn run cũ. V2 chỉ thêm await nạp quan hệ trong một test; file sản phẩm v1/v2 byte-identical. Coverage API lịch sử từng gồm run partial, 187 case remainder/retest và 20 case CLI đo subprocess; cổng mới dùng full measurement v2 cùng Unit/component và không dùng các dataset partial/CLI-measure riêng đó. Không cộng số lượt chạy vào số case duy nhất.

## Trước khi nộp

Đã xác nhận thông tin hai thành viên. Phần PDF/slide/demo plan tạm ngoài phạm vi cập nhật theo yêu cầu mới. Candidate RC1 đã đóng gói và đối chiếu đủ 495 file với manifest, patch áp dụng được lên base sạch; đây là xác minh mã và hash, chưa phải chạy test từ máy sạch. Chưa có bằng chứng clone/máy sạch mới hoặc buổi demo trực tiếp, nên hồ sơ không tự ghi hai việc đó đã PASS. Mã/test gốc vẫn được bảo toàn; trạng thái chuẩn bị chốt và các bước còn lại ở [CHUAN-BI-CHOT-MA.md](CHUAN-BI-CHOT-MA.md).
