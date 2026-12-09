# Thiết kế báo cáo Kiểm thử phần mềm AegisX

## Mục tiêu

Tạo báo cáo môn Kiểm thử phần mềm cho AegisX dưới dạng DOCX và PDF, có thể nộp trực tiếp. Báo cáo phải dùng bằng chứng chạy thật từ code hiện tại, bám cấu trúc bảy chương của mẫu giảng viên và giữ hình thức của báo cáo PROJECT_1 đã được duyệt.

## Thông tin cố định

- Sinh viên: Nguyễn Lộc
- MSSV: 6451071043
- Lớp: CQ.64.CNTT
- Giảng viên hướng dẫn: ThS. Nguyễn Vũ Thái
- Môn học: Kiểm thử phần mềm
- Đề tài: KIỂM THỬ HỆ THỐNG PHÁT HIỆN HÀNH VI TRÊN LINUX AEGISX
- Địa điểm và năm: Tp. Hồ Chí Minh, năm 2026
- Độ dài mục tiêu: 70 đến 90 trang A4, chỉ mở rộng bằng nội dung có giá trị kiểm thử.

## Hình thức

- Hai trang bìa theo báo cáo PROJECT_1; bìa ngoài có khung, bìa trong không có khung.
- Logo UTC, vị trí tiêu đề, thông tin sinh viên, giảng viên và dòng địa điểm năm giữ cùng hệ bố cục.
- Toàn bộ tài liệu, bao gồm Normal, Title, Heading 1 đến Heading 4, chú thích, bảng, đầu trang và chân trang, dùng Times New Roman.
- Thân bài 13 pt, giãn dòng 1,5; Heading 1 là 16 pt đậm; Heading 2 đến Heading 4 là 13 pt đậm.
- Khổ A4; lề trái 30 mm, phải 20 mm, trên 20 mm, dưới 20 mm.
- Phần đầu đánh số La Mã; nội dung chính bắt đầu lại từ trang 1 bằng số Ả Rập.
- Có mục lục, danh mục hình, danh mục bảng, danh mục viết tắt, phân công công việc, tài liệu tham khảo và phụ lục.

## Cấu trúc nội dung

1. Tổng quan về kiểm thử phần mềm: khái niệm, sai sót khiếm khuyết thất bại, mức kiểm thử, loại kiểm thử, hộp đen, hộp trắng, hộp xám.
2. Kiểm thử API với Postman và Newman: REST, request response, mã trạng thái, xác thực, collection và runner.
3. Kiểm thử tự động phù hợp với AegisX: pytest, kiểm thử CLI, cargo test và coverage; giải thích rõ vì sao Selenium không phù hợp khi hệ thống không có giao diện web hoàn chỉnh.
4. Giới thiệu AegisX: kiến trúc, thành phần, luồng dữ liệu, chức năng trong phạm vi và ranh giới chưa chứng minh.
5. Lập kế hoạch kiểm thử: phạm vi, mục tiêu, chiến lược, ưu tiên, tiêu chuẩn vào ra, tài nguyên, rủi ro và kết quả mong đợi.
6. Phân tích và thiết kế ca kiểm thử: control hoặc hợp đồng đầu vào, test viewpoint, BVA, EP, bảng quyết định, API, CLI, on-access blocking và auto-freeze.
7. Thực thi và báo cáo: 36 ca engine, 8 request API với 12 assertion, hồi quy, coverage, demo thủ công, lỗi đã phát hiện, giới hạn và báo cáo tổng hợp.
8. Kết luận và kiến nghị.
9. Tài liệu tham khảo.
10. Phụ lục: danh sách chức năng endpoint, bảng test viewpoint, test case chi tiết, transcript và danh mục bằng chứng.

## Nguồn bằng chứng

- `docs/testing/data/engine-testcases.json`: 14 ca BVA, 11 ca bảng quyết định và 11 ca phân vùng tương đương.
- `docs/testing/data/newman-run.json`: 8 request, 12 assertion và thông tin thời gian phản hồi.
- `docs/testing/data/coverage.txt`: số lượng hồi quy và coverage theo module.
- `docs/testing/excel/*.xlsx`: test viewpoint và test case chi tiết.
- `docs/validation/data/2026-11-30-*.txt`: transcript auto-freeze và on-access block.
- Code và test hiện tại trong `apps/api`, `apps/agent`, `components/ebpf-helper`, `tools/launcher`.
- Báo cáo PROJECT_1 chỉ là nguồn nội dung hệ thống và hình thức; không dùng nó để thay thế bằng chứng kiểm thử.

## Quy tắc trung thực

- Không gọi 1.124 ca là 1.124 ca API; đây là bộ hồi quy trong `apps/api`.
- Không đổi 79 ca bị skip thành PASS và phải giải thích điều kiện tích hợp thiếu.
- Không suy diễn 44 ca thiết kế thành độ bao phủ toàn bộ sản phẩm.
- Fixture metadata không phải mã độc thật; demo benign không phải bằng chứng production.
- On-access block và auto-freeze là chế độ opt-in, có điều kiện và có đường đảo ngược; không mô tả là mặc định.
- Kết quả kiểm thử phải ghi ngày chạy, commit hoặc trạng thái source và lệnh tái lập khi có thể.

## Đầu ra và tiêu chí hoàn thành

- `docs/testing/BaoCao_KiemThuPhanMem_AegisX_NguyenLoc_6451071043.docx`
- `docs/testing/BaoCao_KiemThuPhanMem_AegisX_NguyenLoc_6451071043.pdf`
- 70 đến 90 trang; mọi trang A4.
- Kiểm tra OOXML xác nhận toàn bộ style và run dùng Times New Roman.
- Mục lục và danh mục có số trang đúng sau lượt dựng cuối.
- Không có chữ bị cắt, bảng tràn lề, hình mờ, trang trắng vô lý hoặc tiêu đề đơn độc cuối trang.
- Số liệu trong báo cáo khớp dữ liệu thô và kết quả chạy lại.
