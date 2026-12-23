# AegisX Software Testing Report Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Dựng báo cáo môn Kiểm thử phần mềm AegisX dài 70 đến 90 trang, đúng mẫu PROJECT_1, toàn bộ Times New Roman và chỉ dùng số liệu kiểm thử có bằng chứng.

**Architecture:** Tái sử dụng bộ dựng DOCX đã kiểm chứng của báo cáo PROJECT_1 để giữ nguyên bìa, section, lề, font và đánh số trang. Nội dung kiểm thử được quản lý bằng nguồn Markdown có cấu trúc, còn số liệu và hình minh họa được sinh hoặc đối chiếu từ dữ liệu trong `docs/testing` và `docs/validation`.

**Tech Stack:** Python 3.12, python-docx, LibreOffice headless, Poppler, Markdown nguồn có giới hạn, pytest, Postman/Newman, JSON, XLSX.

**Spec:** `docs/superpowers/designs/2026-12-03-aegisx-software-testing-report.md`

## Global Constraints

- Toàn bộ chữ, kể cả Heading 1 đến Heading 4, phải là Times New Roman.
- A4; lề trái 30 mm, phải 20 mm, trên 20 mm, dưới 20 mm.
- Giữ hai bìa, khung bìa ngoài, logo và hệ bố cục của báo cáo PROJECT_1.
- Giảng viên hướng dẫn là ThS. Nguyễn Vũ Thái.
- Không dùng Selenium; dùng pytest, CLI, Postman/Newman và cargo test đúng kiến trúc AegisX.
- Không thay số liệu bị skip thành PASS và không thổi phồng fixture thành kiểm thử mã độc thật.
- Chỉ giao bản cuối sau khi render và kiểm tra toàn bộ trang.

## Review Focus

- Heading style dùng theme font thay vì Times New Roman: kiểm bằng OOXML trên toàn bộ style và run.
- Bảng test case rộng bị tràn lề: render từng trang bảng và kiểm tra biên A4.
- Số liệu báo cáo lệch JSON hoặc coverage: kiểm tra tự động các tổng 36, 8, 12, 1.124, 79 và 84%.
- Mục lục sai trang sau khi nội dung đổi: dựng hai lượt và so page map ở lượt cuối.
- Phạm vi bị mô tả quá mức: rà soát từ khóa mã độc thật, production, tự động chặn và 100%.

---

### Task 1: Khóa sổ bằng chứng kiểm thử

**Files:**
- Create: `docs/testing/report-v2/evidence-catalog.md`
- Modify: `docs/testing/data/engine-testcases.json`
- Test: `docs/testing/report-v2/check_evidence.py`

**Interfaces:**
- Consumes: JSON engine, Newman run, coverage, Excel và transcript hiện có.
- Produces: danh mục claim, nguồn, ngày chạy, phạm vi và giới hạn cho phần nội dung.

- [ ] Chạy lại `docs/testing/gen_engine_testcases.py` trên source hiện tại và lưu JSON mới.
- [ ] Đối chiếu Newman run với collection: 8 request, 12 assertion, 0 failure.
- [ ] Đối chiếu coverage: 1.124 pass, 79 skip, tổng 84%; ghi rõ phạm vi `apps/api`.
- [ ] Tạo checker thất bại khi các tổng trong catalog không khớp dữ liệu thô.
- [ ] Chạy checker và yêu cầu kết quả PASS.

### Task 2: Xây nguồn nội dung bảy chương và phụ lục

**Files:**
- Create: `docs/testing/report-v2/content/00-front-matter.md`
- Create: `docs/testing/report-v2/content/01-chapter-1.md`
- Create: `docs/testing/report-v2/content/02-chapter-2.md`
- Create: `docs/testing/report-v2/content/03-chapter-3.md`
- Create: `docs/testing/report-v2/content/04-chapter-4-to-7.md`
- Create: `docs/testing/report-v2/content/05-conclusion-references-appendices.md`

**Interfaces:**
- Consumes: evidence catalog và báo cáo PROJECT_1.
- Produces: nguồn văn bản có target ID duy nhất cho mục lục, hình và bảng.

- [ ] Viết phần đầu, mở đầu và phạm vi trung thực.
- [ ] Viết Chương 1 đến 3 về lý thuyết kiểm thử, Postman/Newman và tự động hóa phù hợp AegisX.
- [ ] Viết Chương 4 và 5 về hệ thống và kế hoạch kiểm thử.
- [ ] Viết Chương 6 với viewpoint và test case chi tiết theo BVA, EP, bảng quyết định, API, CLI và response.
- [ ] Viết Chương 7 với kết quả thực thi, coverage, lỗi, demo và giới hạn.
- [ ] Viết kết luận, tài liệu tham khảo và phụ lục bằng chứng.
- [ ] Quét nội dung để không còn placeholder, số liệu sai và tuyên bố vượt bằng chứng.

### Task 3: Dựng tài liệu đúng mẫu và khóa font

**Files:**
- Create: `docs/testing/report-v2/build_report.py`
- Create: `docs/testing/report-v2/report_model.py`
- Create: `docs/testing/report-v2/check_report.py`
- Create: `docs/testing/report-v2/assets/*`
- Modify: `docs/testing/report-build/report.js`

**Interfaces:**
- Consumes: nguồn Markdown, logo và hình kiểm thử.
- Produces: DOCX A4 với bìa, mục lục, danh mục, bookmark và page map.

- [ ] Tái sử dụng hình thức từ bộ dựng PROJECT_1 và đổi metadata môn, đề tài, giảng viên.
- [ ] Thiết lập font Times New Roman cho Normal, Title, Heading 1 đến 4, Caption, List, table, header và footer.
- [ ] Tạo hình kiến trúc kiểm thử, luồng CI, dashboard kết quả và transcript từ dữ liệu thật.
- [ ] Thêm danh mục bảng hình động dựa trên target ID.
- [ ] Viết checker OOXML cho A4, lề, font, page numbering, bìa, logo và target duy nhất.
- [ ] Dựng DOCX lượt đầu và yêu cầu checker PASS.

### Task 4: Render, cân trang và sửa lỗi bố cục

**Files:**
- Create: `tmp/testing-report/render-1/*`
- Create: `docs/testing/report-v2/page-map.json`
- Modify: `docs/testing/report-v2/content/*.md`
- Modify: `docs/testing/report-v2/build_report.py`

**Interfaces:**
- Consumes: DOCX lượt đầu.
- Produces: DOCX và PDF 70 đến 90 trang có mục lục đúng.

- [ ] Render DOCX bằng LibreOffice và ảnh PNG bằng Poppler.
- [ ] Lập page map cho heading, bảng và hình; dựng lại DOCX với số trang thật.
- [ ] Kiểm tra contact sheet toàn bộ trang và ảnh 100% cho các trang bảng dày.
- [ ] Sửa trang trắng, bảng tràn, hình mờ, heading đơn độc và khoảng trắng bất thường.
- [ ] Lặp render đến khi không còn lỗi nhìn thấy và số trang nằm trong khoảng 70 đến 90.

### Task 5: Kiểm chứng cuối và giao bản nộp

**Files:**
- Create: `docs/testing/BaoCao_KiemThuPhanMem_AegisX_NguyenLoc_6451071043.docx`
- Create: `docs/testing/BaoCao_KiemThuPhanMem_AegisX_NguyenLoc_6451071043.pdf`

**Interfaces:**
- Consumes: bản render cuối và dữ liệu thô.
- Produces: hai tệp nộp chính thức có cùng nội dung.

- [ ] Chạy checker cấu trúc, font và bằng chứng trên bản cuối.
- [ ] Xác nhận DOCX mở được, PDF A4, số trang đúng và mọi hình bảng có chú thích.
- [ ] So sánh lượt render cuối với lượt đã kiểm tra để bảo đảm pixel không đổi ngoài metadata.
- [ ] Tính SHA-256 cho DOCX và PDF.
- [ ] Báo đường dẫn bản nộp, số trang, kết quả QA và các giới hạn còn lại.
