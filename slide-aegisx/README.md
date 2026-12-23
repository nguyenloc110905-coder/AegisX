# Slide AegisX đã chốt

- [PowerPoint](BaoCao-KiemThu-AegisX.pptx): 16 trang, khoảng 20 phút gồm demo.
- [PDF](BaoCao-KiemThu-AegisX.pdf): bản xem nhanh đã xuất.
- [Lời thuyết trình](GHI-CHU-THUYET-TRINH.md): nội dung nói, minh họa và câu chuyển; dùng cho một người trình bày.
- [Minh chứng](MINH-CHUNG.html): mở gate, coverage, JUnit/CSV và chu kỳ lỗi. Nút trên slide 16 mở cùng trang này.
- [Tổng quan slide](TongQuan-Slide.png).

Giữ nền mẫu và tỷ lệ 4:3. Hình và bảng có chú thích đánh số, in nghiêng ngay bên dưới. Ảnh trong `tai-nguyen/` là các ảnh gốc đang được dùng; PowerPoint giữ byte gốc và chỉ điều chỉnh vùng nhìn. Bấm ảnh khi trình chiếu để xem nguyên bản.

Kết quả chốt: Python 2.463/2.463 PASS; Rust 44/44 PASS; nhánh API/agent/launcher lần lượt 90,63%/90,64%/90,29%. Postman/E2E/k6 giữ đúng phiên bản và ngày chạy đã nêu trong slide. Mạch trình bày tập trung vào kế hoạch, kết quả thực thi, lỗi ghi nhận, cách sửa và retest.

File trong `kiem-tra/` giữ kiểm tra cuối và danh mục ảnh/chú thích. Các script dựng slide một lần, thư viện tải về, bản nháp và preview cũ đã chuyển vào kho cục bộ `kiem-thu/work/luu-tru-don-dep-20261224/slide-aegisx/`. Chúng không cần khi trình chiếu và không được đưa lên repo. Lần dọn này không dựng lại hoặc sửa nội dung PowerPoint, PDF hay lời thuyết trình.

Xem [bộ tài liệu báo cáo](../BAO-CAO-NGAY-MAI.md) để mở Word và chuẩn bị demo. Giữ nguyên cấu trúc repo khi dùng các liên kết cục bộ.
