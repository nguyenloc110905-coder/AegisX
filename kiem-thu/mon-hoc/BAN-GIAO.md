# Bàn giao kiểm thử học phần

Cập nhật sau đợt chốt kỹ thuật ngày 18/12/2026. Đã hoàn tất **chạy lại CLI/E2E → k6 smoke → k6 load sau coverage/Postman Desktop**, **xác minh checkout sạch với venv/cache/DB mới**, và **đồng bộ Excel/RTM/checklist/phân công phụ trách từ đợt chốt**. PDF, slide và demo plan giữ nguyên theo yêu cầu; chưa coi là bản nộp cuối.

## Kết quả hiện tại

| Hạng mục | Kết quả | Bằng chứng |
|---|---|---|
| Unit | 657 PASS; tập con của full regression, không cộng lặp | `RUN-CLEAN-CHECKOUT-20261217T200208.763492Z` |
| Full regression có Integration PostgreSQL | 1.848 PASS / 8 SKIP / 0 FAIL hoặc ERROR | Cùng run clean checkout |
| Test bổ sung/độc lập | 336 PASS, gồm 19 độc lập + 317 bổ sung | Cùng run clean checkout |
| Tổng pytest duy nhất | **2.192 = 2.184 PASS + 8 SKIP** | JUnit lưu riêng từng phase/package |
| API | **Postman Desktop 12.40.3: 10 request, 19/19 assertion PASS** | `RUN-POSTMAN-DESKTOP-20261216T191241.454476Z` |
| CLI/E2E đã duyệt thay UI | PASS; 8 event giữ lúc offline; 44 ACK đều có UUID trong PostgreSQL; checksum hợp lệ | `RUN-E2E-20261217T195757Z` |
| k6 smoke | PASS, 1 VU/10s | `RUN-COURSE-SMOKE-20261217T195922.533012Z` |
| k6 load | PASS, 5 VU/30s; p95 **199.53 ms**, **15.04 request/s**, HTTP Error **0%** | `RUN-COURSE-LOAD-20261217T200038.002515Z` |

Newman lịch sử cũng có 10 request/19 assertion PASS; giữ riêng, không dùng thay Postman Desktop. Kết quả HTTP 401/422 ở case âm là expected PASS. Native run-results JSON của Desktop bị giới hạn gói; collection/environment đã export, ảnh/văn bản UI gốc và CSV/JSON/JUnit chuyển đổi được ghi rõ định dạng tại [POSTMAN-DESKTOP.md](POSTMAN-DESKTOP.md).

## Coverage trước API

Cổng `RUN-COURSE-COVERAGE-20261216T185259.739106Z` chỉ dùng Unit/full regression/component trên cùng candidate v2; không dùng Newman, E2E hoặc k6 để bù độ phủ. Statement và coverage.py tổng hợp phải **>90% ở từng package**; đúng 90% chưa đạt.

| Package Python | Statement | Nhánh riêng | Tổng hợp | Cổng |
|---|---:|---:|---:|---|
| api | 92.45% | 84.62% | 90.46% | PASS |
| agent | 92.43% | 81.72% | 90.18% | PASS |
| launcher | 91.21% | 86.73% | 90.07% | PASS |

Phạm vi đủ ba Python `src`; không thêm exclusions để nâng số. **Nhánh riêng chưa >90%**. 8 SKIP/native không được tính PASS; không tuyên bố Rust/eBPF/native đã được đo kiểm. Lượt checkout sạch kiểm lại chức năng, không phải phép đo coverage mới và không thay cổng đã dùng trước API.

## Phiên bản và khả năng tái tạo

Kết quả thuộc **candidate có patch**, không phải main sản phẩm nguyên trạng. Base `fc2c43f98ed027cc354e995fa9657bedc85e0652`, manifest v2 `de330282dbd795957ba78eae5bc307369673ea791324a3cc43fbdab166a62759`; 495 file được đối chiếu trước/sau thực thi. [ZIP RC1](candidate/AEGISX-CANDIDATE-RC1.zip) chỉ có source candidate/manifest/patch; phải bàn giao cả repo chứa `kiem-thu` để có test bổ sung và runner.

Checkout mới từ commit `74b1052f9fa14561e23c41d724424cec83a5e963`; ba venv không symlink, cache rỗng, dependency frozen, DB rỗng riêng. Đã chạy Unit → full regression → extra thành công. Đây là **checkout/môi trường Python sạch trên WSL hiện có**, chưa phải cài hệ điều hành mới hoặc kiểm chứng trên máy vật lý thứ hai. Hai lỗi bootstrap Git ownership ban đầu được giữ log, không coi là lỗi sản phẩm.

## Thành viên và phụ trách từ đợt chốt

- **Nguyễn Lộc — 6451071043 — Nhóm trưởng:** Test Plan/RTM, Unit/Integration API, coverage, rà defect và tích hợp hồ sơ.
- **Nguyễn Vương Khang — 6451071032 — Thành viên:** Postman/API, CLI/E2E, k6, xác minh checkout sạch và bằng chứng.

Đây là phân công rà soát/bàn giao từ đợt này, không xác nhận người đã thao tác các run lịch sử. Chi tiết ở [THANH-VIEN.json](THANH-VIEN.json) và sheet `Assignments`.

## Mở file và lưu trữ

| Mục đích | Nơi lưu |
|---|---|
| Quản lý test, truy vết, kết quả | [Excel 25 sheet](AEGISX-TEST-MANAGEMENT.xlsx) |
| Giải thích EP/BVA/decision/CFG và oracle | [GIAI-THICH-CHON-CASE.md](GIAI-THICH-CHON-CASE.md), `CaseRationale`, `CurrentDesign` |
| Thực thi lại theo tầng / checkout mới | [CHAY-LAI-DOT-HOAN-THIEN.md](CHAY-LAI-DOT-HOAN-THIEN.md) |
| Tổng kết chất lượng/giới hạn/bài học | [KET-QUA-CHOT-KY-THUAT.md](KET-QUA-CHOT-KY-THUAT.md) |
| Số liệu máy đọc | [Tổng hợp](course-summary.json), [cổng coverage](latest-unit-integration-coverage.json), [chốt kỹ thuật](latest-closeout.json) |
| Log, JUnit, raw metrics, report, ảnh | `ho-so/bang-chung/<RunID>/` |

Excel: `CurrentCoverage` và `UnitIntegrationGate` dùng cổng mới; `CoverageHistory` giữ bảng tổng hợp cũ. `CourseRuns`/`CourseExecutions` giữ cả lịch sử và lần xác minh mới; `CurrentDefects` là disposition hiện tại, `Defects` giữ phát hiện gốc. 384 dòng `CaseRationale` có overlap, không phải 384 case thêm. Số event E2E không phải số case.

Chỉ đưa artifact đã rà soát vào hồ sơ; URL DB, token runtime, venv/cache nằm ở vùng ignored. Seal SHA-256 tạo sau mọi chỉnh sửa. Phần kỹ thuật trong phạm vi trên đã có bằng chứng; PDF/slide/demo và diễn tập vẫn hoãn riêng.
