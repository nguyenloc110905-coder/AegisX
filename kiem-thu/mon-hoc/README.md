# Kiểm thử AegisX theo yêu cầu học phần

**Đã chốt 24/12/2026:** 2,463/2,463 Python PASS, 0 FAIL/ERROR/SKIP; Rust 44/44 PASS, 0 ignored. Cả 8 ca native đã chạy thật. Nhánh API/agent/launcher đều >90%. Xem [kết quả chốt và bằng chứng](KET-QUA-KHONG-SKIP.md). Các số liệu cũ bên dưới là lịch sử; Word/slide chưa cập nhật.

## Nhật ký trước khi chốt (giữ nguyên lịch sử)

**Đợt 23–24/12/2026 – chưa nghiệm thu theo tiêu chí mới:** yêu cầu hiện tại là **0 SKIP và coverage nhánh >90%**. Xem [tiến độ, lỗi thật và retest](HOAN-THIEN-KHONG-SKIP-NHANH.md). Các số liệu/cổng PASS bên dưới là lịch sử theo tiêu chí cũ; không thay cho kết quả mới. Word và slide chưa cập nhật trong bước sửa kiểm thử này.

**Cổng bắt buộc mới:** [Unit/Integration coverage >90% trước API](CONG-COVERAGE-UNIT-INTEGRATION.md). Dùng `combine_course_coverage.py --unit-integration-only` và `course_coverage_gate.py`; thiếu bằng chứng thì chặn HTTP/API, CLI/E2E candidate và Performance. Coverage lịch sử có CLI-measure riêng không thay được cổng này. [Postman Desktop đã thực thi](POSTMAN-DESKTOP.md): 10 request, 19 assertion PASS sau cổng mới; Excel có thêm sheet `PostmanDesktop` (24 sheet). Newman là bằng chứng tự động hóa riêng.

**Cổng mới đã PASS:** API statement/tổng hợp **92,45%/90,46%**, agent **92,43%/90,18%**, launcher **91,21%/90,07%**. Bổ sung hiện 336 PASS; tổng duy nhất 2.184 PASS/8 SKIP. Excel có 24 sheet, thêm `UnitIntegrationGate`. Các số 315 case/22 sheet và coverage ở các ghi chú nền cũ bên dưới là lịch sử trước khi thêm 21 case; PDF/slide/demo plan giữ nguyên theo yêu cầu.

**Cập nhật 17/12/2026:** đã xác nhận Nguyễn Lộc (6451071043, nhóm trưởng) và Nguyễn Vương Khang (6451071032, thành viên). Excel có 22 sheet, thêm `CaseRationale`; xem [lý do chọn case](GIAI-THICH-CHON-CASE.md) và [candidate RC1 chuẩn bị chốt](CHUAN-BI-CHOT-MA.md). PDF/slide/demo plan giữ nguyên theo yêu cầu mới. Phân công kỹ thuật cá nhân chưa được xác nhận.

**Cập nhật thực thi 16/12/2026:** xem [hướng dẫn đợt hoàn thiện](CHAY-LAI-DOT-HOAN-THIEN.md), [PDF](BAO-CAO-KIEM-THU.pdf), [slide 12 trang](SLIDE-BAO-CAO-12-TRANG.pptx) và [báo cáo kết quả mới](BAO-CAO-KIEM-THU.md). Regression candidate: **1.848 PASS/8 SKIP**; bổ sung/độc lập: **315 PASS**; Newman: **19 assertion PASS**; E2E và k6 PASS. Coverage.py tổng hợp: API **90,06%**, agent **90,18%**, launcher **90,07%**. Nhánh riêng chưa đạt >90%, được công bố đúng trong báo cáo. Bảng baseline bên dưới là đối chiếu lịch sử, không phải kết quả mới. Excel hiện có 21 sheet, gồm `CurrentDesign` cho 315 case mới/độc lập và `CurrentCoverage`.

Ngày đối chiếu: **15/12/2026**. Căn cứ: ba ảnh giảng viên cung cấp trong hội thoại (cấu trúc báo cáo, rubric, checklist). **Người dùng xác nhận thầy đã duyệt thay Automation UI bằng CLI/E2E**; quyết định được ghi ở [approval.json](approval.json). Đây là thay đổi phạm vi đã duyệt, không phải miễn các yêu cầu coverage/API/performance. Hồ sơ cũ giữ nguyên làm lịch sử.

## 1. Dự án dùng gì, test ở đâu?

| Tầng | Công cụ | Mã thực thi | Bằng chứng cần giữ |
|---|---|---|---|
| Unit | Python 3.12, pytest, coverage.py có đo nhánh | Ví dụ thuần logic: `apps/api/tests/detection/test_severity.py`, `test_scoring.py`; các test agent/launcher phải đọc dependency trước khi phân loại | JUnit, log, coverage JSON/XML/HTML |
| Integration | pytest, HTTPX/ASGI, SQLAlchemy; PostgreSQL 17 thật | `apps/api/tests/integration/`; `apps/agent/tests/integration/test_realtime_pipeline.py` dùng helper giả, không chứng minh eBPF thật | JUnit, log, migration, cấu hình DB test |
| API qua HTTP thật | Postman collection + Newman | `api/AegisX.postman_collection.json`, `api/local.postman_environment.json` trong thư mục này | Đã PASS 10 request/19 assertion; log, JUnit; environment không token thật |
| Automation CLI/E2E **thay UI đã duyệt** | subprocess, agent polling, journal SQLite, HTTP, PostgreSQL | `../scripts/run_polling_e2e.py`; CLI tests ở `tools/launcher/tests/`, `apps/api/tests/operator/` | Run ID, log, UUID local ↔ DB, bằng chứng mất mạng/phục hồi; không yêu cầu tạo web |
| Performance | k6 | `performance/ingestion.js` | Raw metrics JSON, summary JSON, report HTML: p95, throughput, Error % |
| Test độc lập đã có | pytest + HTTPX/SQLite | `../tests-independent/` | 19 case riêng, 17 PASS/2 FAIL lịch sử; không cộng lặp vào 1.856 |
| Quản lý | Excel | `AEGISX-TEST-MANAGEMENT.xlsx` | Test case, RTM, execution, defect, coverage, rubric |

`apps/api/tests/test_telemetry_api.py` gửi HTTP trong tiến trình ASGI/SQLite: rất hữu ích, nhưng không phải collection Newman gọi server triển khai. Tên thư mục không đủ để khẳng định một test là Unit. Một test tích hợp có thể không mang marker `integration`; cần kiểm fixture và tài nguyên thật.

## 2. Đối chiếu rubric: chưa thể gọi là hoàn thiện

| Yêu cầu thầy | Hiện trạng có bằng chứng | Việc phải hoàn tất |
|---|---|---|
| Giới thiệu, phạm vi, phân công | Hai tên/MSSV/vai trò đã xác nhận trong THANH-VIEN.json và Assignments | Còn xác nhận phần phụ trách kỹ thuật; không gán lại người thực thi lịch sử |
| Test Plan + RTM + tiêu chí dừng | Hồ sơ 01/02/03 | Áp dụng cổng chuyển tầng bên dưới; rà mapping assertion với requirement |
| EP/BVA/bảng quyết định + CFG | Hồ sơ 05/21, GIAI-THICH-CHON-CASE.md và CaseRationale | Đã bổ sung căn cứ chọn dữ liệu, rủi ro, oracle và giới hạn theo Case ID |
| Đủ 5 loại test trong phạm vi đã duyệt | Unit, Integration, API, Automation CLI/E2E, Performance đã thực thi | Xem report và các latest-*.json; CLI/E2E đã được duyệt thay UI |
| Coverage **>90%** | Baseline lịch sử: API 89,26%; agent 88,45%; launcher 76,26% dòng | Đợt mới đã bổ sung test và đo lại; tỷ lệ dòng/nhánh chính xác ở báo cáo mới. Không loại module khó để nâng số |
| PASS/FAIL và defect | Baseline: 1.845 PASS/3 FAIL/8 SKIP; độc lập 17/2. Candidate mới: 1.848 PASS/8 SKIP; 315 bổ sung/độc lập PASS | Severity oracle và duplicate đã xử lý trong candidate; timeout theo dõi; main chưa áp dụng patch |
| Excel/Sheets **hoặc** Jira + Confluence | Trước đây CSV | Chọn Excel; Jira/Confluence không bắt buộc theo nhánh lựa chọn này |
| PDF, repo, kịch bản, slide ≤12 trang | Report/PDF, slide 12 trang, code và artifact theo đợt mới | Điền thông tin nhóm thật và diễn tập; không tự khai đã demo/máy sạch nếu chưa thực hiện |

Nguồn số liệu: [báo cáo gốc](../ho-so/15-BAO-CAO-TONG-HOP.md). Đây là snapshot lịch sử, không phải kết quả chạy mới ngày bổ sung tài liệu. Coverage hiện chỉ đo Python `src` của API/agent/launcher; không đại diện Rust/eBPF hoặc subprocess chưa instrument.

## 3. Chạy theo trình tự và cổng chuyển tầng

Trước thực thi phải có requirement → case → expected, người thực hiện, môi trường và Run ID. Luồng dưới đây là **quy trình áp dụng từ đợt tới**, không khẳng định các run lịch sử đã chạy đúng thứ tự này.

1. **Chuẩn bị:** xác minh baseline, snapshot Linux, dependency frozen; DB riêng `aegisx_test`; hoàn thiện Test Plan và case Excel. Xem [lệnh chạy](RUNBOOK.md). Không chạy suite integration khi API/E2E/k6 đang dùng cùng DB vì test có migration và thay đổi dữ liệu.
2. **Unit:** chạy nhóm logic đã xác định và ghi JUnit. Chỉ sang Integration khi mọi case Unit được chọn PASS, không ERROR; SKIP bắt buộc phải xử lý. Coverage thiếu được ghi backlog cụ thể, hoàn tất trước nghiệm thu cuối.
3. **Integration:** chạy PostgreSQL thật và kiểm migration, transaction, persistence. Chỉ sang API khi case bắt buộc PASS, không có blocker chưa giải quyết và coverage hợp nhất Unit/Integration vượt 90% ở từng package theo cổng mới. Ba FAIL lịch sử chưa bị xóa bởi lộ trình mới. Nếu nghiên cứu tầng sau để chuẩn bị, ghi NON-ACCEPTANCE và không tuyên bố qua cổng.
4. **API:** chạy collection theo thứ tự liveness → readiness → register → token sai → ingest → replay → BVA 99/100/101. Đối chiếu HTTP status **và** response nghiệp vụ. Qua cổng khi toàn bộ assertion đạt, DB test và default limit=100 đã xác minh.
5. **CLI/E2E:** đã được duyệt thay UI theo xác nhận người dùng ngày 15/12/2026. Thực nghiệm online → API dừng → journal PENDING → phục hồi → ACKED và UUID tồn tại trên DB. Qua cổng khi invariant không mất Event và không tạo trùng được chứng minh. Native eBPF vẫn là phạm vi khác.
6. **Performance:** chạy sau khi chức năng ổn; dùng dữ liệu tổng hợp, không chạy coverage, không suite khác đồng thời. Khởi đầu 1 VU/10s rồi workload đề xuất 5 VU/30s; thu p95/throughput/Error %, cấu hình máy và DB size. Các ngưỡng p95<500ms, lỗi<1% là **đề xuất của nhóm**, chưa phải SLO của sản phẩm hay chỉ tiêu của thầy.
7. **Nghiệm thu:** regression sau sửa, mọi case bắt buộc PASS, không blocker/critical mở, các ngoại lệ được ghi rõ; coverage dòng **và nhánh >90%** trong phạm vi Python đã tuyên bố (mục tiêu nhóm để đáp ứng chắc rubric, cần hỏi thầy chỉ tiêu cụ thể); đủ artifact API/k6/Excel/PDF/slide. 90,00% không phải trên 90%.

Không ép marker/thư mục để biến toàn bộ 1.856 case thành Unit. Không cộng coverage phần trăm hoặc cộng PASS giữa các lần chạy. Nếu scope chỉ một module, phải ghi phạm vi và được thầy chấp nhận; không dùng 100% của `severity.py` đại diện toàn hệ thống.

## 4. Quản lý bằng Excel

Mở `AEGISX-TEST-MANAGEMENT.xlsx`. `TestCases` có case thiết kế độc lập, đại diện và case API/performance mới; `Inherited` là danh mục kỹ thuật 1.856 node ID; `Results_1856`, `IndependentRuns`, `Runs`, `Defects` giữ lịch sử; `RTM`/`CourseRTM` liên kết yêu cầu sản phẩm/học phần; `Assignments` cần điền người thật. Dòng `NOT_RUN` chưa được thực thi. Case đại diện có thể tham chiếu cùng test kế thừa: không cộng tổng hai sheet.

Từ đợt này, dùng Excel làm sổ quản lý chính; CSV cũ là snapshot nguồn và bằng chứng lịch sử. Mỗi execution mới thêm vào `NewExecutions` với Case ID, Run ID, actual, status và evidence path; không ghi đè FAIL cũ. Chỉ đóng defect sau retest + regression liên quan. Đừng suy trạng thái cả suite từ một case PASS riêng.

Script tạo workbook: `python kiem-thu/scripts/build_course_workbook.py`. Script mặc định **từ chối ghi đè** file đã có để bảo vệ chỉnh sửa Excel. Muốn dựng snapshot khác, truyền `--output kiem-thu/results/TEN-KHAC.xlsx`. Thêm case mới trực tiếp trong workbook và cập nhật RTM. Đây là file Excel thật, không phải đổi đuôi CSV.

## 5. Quyết định thay UI đã được duyệt

Người dùng xác nhận **“thầy duyệt rồi, thay thế luôn và thực hiện hoàn thiện kiểm thử”** trong hội thoại ngày 15/12/2026. Áp dụng Automation CLI/E2E thay Automation UI; không tiếp tục để mục này ở trạng thái chờ duyệt. Đây là xác nhận được người dùng chuyển lại, không phải thư do công cụ gửi hay xác minh độc lập với thầy.

`CourseRTM` phải ghi quyết định đã duyệt và kết quả thực thi CLI/E2E riêng. Phê duyệt phạm vi không có nghĩa test tự động PASS. Mục tiêu coverage dòng và nhánh >90% vẫn được giữ cho đợt thực hiện.

## 6. Thứ tự việc cần làm tiếp

Ưu tiên 1: điền phân công, chốt phương án CLI/E2E với thầy, xử lý FAIL/oracle và tăng coverage theo [phân tích nhánh thiếu từ JSON](COVERAGE-VA-CONG-VIEC-CON-LAI.md). Ưu tiên 2: chạy lại theo cổng, thu bằng chứng Newman/k6 và nhập Excel. Ưu tiên 3: xuất PDF, slide và diễn tập 15 phút + 10 phút hỏi đáp. Xem [khung báo cáo và demo](BAO-CAO-VA-DEMO.md).
