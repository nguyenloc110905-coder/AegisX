# Báo cáo kiểm thử AegisX — candidate học phần

Cập nhật: 16/12/2026 01:26 UTC+7

## 1. Giới thiệu

AegisX là hệ thống agent Linux, API FastAPI và CLI. Phạm vi học phần gồm đủ ba package Python src; không công bố độ phủ Rust/eBPF. CLI/E2E đã được duyệt thay Automation UI theo xác nhận người dùng ngày 15/12/2026.

Phiên bản sản phẩm: commit fc2c43f98ed027cc354e995fa9657bedc85e0652 cộng patch candidate. Regression đầy đủ dùng manifest v1 3c3d229cdba1d174816ce25390906e6dafbdc4358dbfca99487aae81ebe72484. Phép đo cuối dùng revision test v2 de330282dbd795957ba78eae5bc307369673ea791324a3cc43fbdab166a62759, chỉ bổ sung await refresh quan hệ trong một test; các file sản phẩm được đối chiếu byte-identical. Patch chưa áp dụng lên mã gốc.

Thành viên/MSSV/phân công: cần người dùng điền thông tin thật trong sheet Assignments. Không có dữ liệu để xác nhận mọi thành viên đã diễn tập.

## 2. Test Plan và RTM

Trình tự: Unit → Integration/regression → API HTTP thật → Automation CLI/E2E → k6 smoke rồi load. Chỉ chuyển khi cổng chức năng đạt; coverage đo riêng sau bài tải. Database rỗng mới cho mỗi run tích hợp, không dùng DB sản phẩm.

Quản lý bằng AEGISX-TEST-MANAGEMENT.xlsx: TestCases, Requirements, RTM, CourseRTM, CourseDesign, CourseExecutions, CourseRuns, CurrentCoverage, CurrentDefects. Từng execution liên kết Case ID, Run ID, actual và evidence; không cộng số lượt thực thi thành số case duy nhất.

Tiêu chí kiểm: assertion bắt buộc PASS, không ERROR; SKIP native ghi riêng. Code coverage được công bố theo statement/dòng và branch riêng. Mục tiêu >90% dòng phải đo đúng toàn bộ Python src; mục tiêu >90% nhánh được kiểm và ghi trung thực nếu chưa đạt.

## 3. Thiết kế test case

Hộp đen: EP token hợp lệ/sai, schema hợp lệ/sai; BVA batch 99/100/101 với active limit=100; BVA đường dẫn 4096/4097; replay UUID và chuyển trạng thái journal PENDING/ACKED/QUARANTINED. Các case độc lập limit=3 được ghi riêng, không nhầm thành limit=100.

Hộp trắng: CFG severity, tokenizer, điều kiện PID/UID/path; fault injection rollback installer/consent và journal/legacy outbox. Các lệnh đặc quyền trong Unit được giả lập, mọi file ở thư mục tạm; không dùng mock làm bằng chứng native.

Ví dụ bảng quyết định journal: lưu thất bại → không gửi; lưu thành công + mạng lỗi → PENDING; gửi thành công → ACKED; lỗi HTTP vĩnh viễn → QUARANTINED. Expected và dữ liệu cụ thể nằm trong case Excel, hồ sơ 05/21 và source tests-course.

## 4. Cài đặt và môi trường

Python 3.12, pytest, HTTPX/ASGI/SQLite ở các test nội bộ; PostgreSQL 17.12 thật cho integration. Dependency sản phẩm frozen theo uv.lock. Coverage.py 7.18.0; agent/launcher có đo subprocess, API đo tiến trình cha trong lượt coverage cuối; scope này phải giữ khi diễn giải.

API: collection Postman 2.1 + Newman 6.2.3 gọi server thật qua loopback Windows–WSL. E2E: agent polling → journal SQLite → HTTP → PostgreSQL, outage và recovery thật. Performance: k6 2.4.0, archive được đối chiếu SHA-256 chính thức.

Môi trường host: xem environment-proof.json; Windows 11, Ubuntu WSL2; container test riêng 512 MiB. Không chạy coverage/pytest đồng thời bài tải. Workload tổng hợp có giới hạn, không phải malware efficacy, soak hoặc công bố năng lực tải cực đại.

## 5. Kết quả và defect

Unit: 657 PASS (tập con của regression). Regression đầy đủ: 1856 case, 1848 PASS, 0 FAIL, 8 SKIP, 0 ERROR. Bộ bổ sung/độc lập: 315 PASS, gồm 19 độc lập và 296 case hộp trắng/biên mới; không cộng lặp Unit.

Newman: 10 request, 19 assertion PASS, gồm batch 99/100/101 và replay. E2E PASS: online nhận 28 Event, offline giữ 8, recovery nhận 17; 45 Event ACKED đều có UUID trên PostgreSQL, một device, checksum local hợp lệ. Đây là một kịch bản, không phải 45 test case.

Coverage: api: dòng 91.81%, nhánh 84.91%, tổng hợp 90.06%; agent: dòng 92.43%, nhánh 81.72%, tổng hợp 90.18%; launcher: dòng 91.21%, nhánh 86.73%, tổng hợp 90.07%. Statement và branch là hai mẫu số khác nhau; tỷ lệ hỗn hợp coverage.py không được ghi thành line coverage. Mọi package đạt >90% dòng. Chưa đạt mục tiêu >90% nhánh ở mọi package; không tuyên bố đã đạt chỉ tiêu này.

5 VU/30s, batch=1, think time 0,2s: p95 158.71 ms; throughput 17.44 request/s; HTTP Error 0.00%. Ngưỡng đề xuất p95<500ms, HTTP/business lỗi<1% đều PASS; đây không phải SLO sản phẩm được thầy ban hành.

QA-004/005: sửa oracle integration theo policy severity trung tâm. QA-007: sửa đếm duplicate theo từng phần tử request, 19 case độc lập PASS. OBS-006: không tái hiện trong lượt đầy đủ mới, vẫn theo dõi. Lượt lỗi fixture DB cũ và timeout migration đều được lưu, không xóa hoặc ghi thành PASS.

## 6. Kết luận và bàn giao

Đã thực thi đủ năm loại trong phạm vi đã duyệt và có bằng chứng từng tầng. Báo cáo này đánh giá candidate có patch, không khẳng định main gốc hoặc native/eBPF đã đạt toàn bộ. Các tỷ lệ coverage và giới hạn nêu ở phần kết quả là căn cứ nghiệm thu.

Bàn giao: repo code test và runner; Excel quản lý; PDF báo cáo; slide 12 trang có demo plan; Postman collection/environment không token thật; k6 script/raw JSON/summary/HTML; JUnit/log và manifest SHA-256. Chạy lại theo CHAY-LAI-DOT-HOAN-THIEN.md.

Trước nộp: điền thành viên/phân công, rà từng câu hỏi của phần mình, diễn tập 15 phút + 10 phút hỏi đáp. Nhánh chưa phủ và SKIP phải được giải thích bằng đường dẫn/CFG thực tế, không bằng tổng số case.

## Run ID và bằng chứng

- full: `ho-so/bang-chung/RUN-COURSE-FULL-20261215T173415.893051Z/`
- api: `ho-so/bang-chung/RUN-COURSE-API-20261215T174728.686954Z/`
- e2e: `ho-so/bang-chung/RUN-E2E-20261215T174756Z/`
- performance: `ho-so/bang-chung/RUN-COURSE-LOAD-20261215T174911.592363Z/`
- coverage: `ho-so/bang-chung/RUN-COURSE-COVERAGE-20261215T182027.617947Z/`
