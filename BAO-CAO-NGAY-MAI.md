# Bộ tài liệu báo cáo AegisX đã chốt

Mở file từ thư mục gốc của repo. Source sản phẩm, test, Word, PowerPoint và kết quả thực thi được giữ nguyên nội dung khi dọn repo. Không chạy lại suite, đo lại coverage hoặc dựng lại tài liệu trong lần dọn này.

| Cần dùng | Mở file |
|---|---|
| Báo cáo Word | [BaoCao-KiemThu-AegisX-TheoMau.docx](bao-cao-theo-mau/BaoCao-KiemThu-AegisX-TheoMau.docx) |
| Báo cáo PDF | [BaoCao-KiemThu-AegisX-TheoMau.pdf](bao-cao-theo-mau/BaoCao-KiemThu-AegisX-TheoMau.pdf) |
| Slide thuyết trình | [BaoCao-KiemThu-AegisX.pptx](slide-aegisx/BaoCao-KiemThu-AegisX.pptx) |
| Slide PDF | [BaoCao-KiemThu-AegisX.pdf](slide-aegisx/BaoCao-KiemThu-AegisX.pdf) |
| Lời thuyết trình 16 trang | [GHI-CHU-THUYET-TRINH.md](slide-aegisx/GHI-CHU-THUYET-TRINH.md) |
| Trang mở minh chứng | [MINH-CHUNG.html](slide-aegisx/MINH-CHUNG.html) — tải repo về máy rồi mở trong trình duyệt |
| Hướng dẫn thao tác demo | [HUONG-DAN-BAM-NUT.md](kiem-thu/demo/HUONG-DAN-BAM-NUT.md) |
| Quản lý test / RTM | [AEGISX-TEST-MANAGEMENT.xlsx](kiem-thu/mon-hoc/AEGISX-TEST-MANAGEMENT.xlsx) — giữ nguyên lịch sử trong workbook |
| Nguồn kết quả mới | [Strict gate](kiem-thu/results/NATIVE-VM-EVIDENCE-20261223T200216.126615Z/results/STRICT-GATE-20261223T195307.630695Z/REPORT.md) |

## Chuẩn bị trình bày

1. Mở slide, lời thuyết trình và `MINH-CHUNG.html` trước giờ báo cáo. Nút ở slide 16 cũng mở trang minh chứng.
2. Khi demo API: bật PostgreSQL test trong Docker Desktop; chọn **Terminal → Run Task → AX 00**, sau đó **AX 05** và chờ server READY. Import collection/environment trong `kiem-thu/mon-hoc/api/`; Send **03 → 05 → 06 → 09** trên Postman.
3. Các task AX hiện dùng candidate v2 đã đóng băng. Coverage mới mở từ trang minh chứng; AX 03/04 vẫn mở phép đo cũ. Lượt demo mới không thay kết quả đã chốt.
4. VM native đã dừng. Dùng bằng chứng đã lưu trong phần trình bày ngắn; chỉ khởi động VM và chạy lại nếu thực sự cần một lượt thực thi mới.

## Nội dung giữ trong repo

- Source và test của API, agent, launcher, helper; các ca bổ sung và script cần tái lập kiểm thử/demo.
- Word/PDF, PowerPoint/PDF, lời thuyết trình, ảnh gốc đang sử dụng và kiểm tra cuối của tài liệu.
- Gate, coverage HTML/JSON, JUnit, log và CSV lỗi của các lượt được trích dẫn. [Bằng chứng đã chốt](kiem-thu/ban-chot/README.md) giải thích phần mở sẵn và gói lưu đầy đủ.
- Hồ sơ học phần đã có trong Git được giữ nguyên để bảo toàn tham chiếu và lịch sử.

Script dựng tài liệu một lần, bản nháp, bản sao, preview cũ và thư viện dựng slide được chuyển vào `kiem-thu/work/luu-tru-don-dep-20261224/` trên máy hiện tại. Thư mục này được Git bỏ qua, không nằm trong bản nộp. Môi trường demo, database, VM và các thư mục `work/` đang dùng được giữ tại chỗ.

## Phiên bản source

Nhánh `bao-cao-2026-12-24` giữ bản source đã tạo ra kết quả trong báo cáo. `main` trên GitHub có các commit CI riêng mới hơn base của bản chốt; lần lưu này không trộn thay đổi vào source đã kiểm thử và không thay lịch sử `main`.

Danh mục SHA-256 ở [manifest bản chốt](kiem-thu/ban-chot/frozen-files.json) cho phép kiểm tra source, test và các tệp bàn giao. Kết quả tổng hợp: Python **2.463/2.463 PASS**, Rust **44/44 PASS**; nhánh Python API **90,63%**, agent **90,64%**, launcher **90,29%**. Postman/E2E/k6 giữ đúng phiên bản và ngày chạy đã ghi trong báo cáo.
