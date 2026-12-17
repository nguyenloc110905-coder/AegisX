# Kiểm tra artifact bổ sung ngày 15/12/2026

**Cập nhật 16/12/2026:** nội dung bên dưới là kiểm tra ban đầu trước khi chạy. Đợt thực thi hoàn thiện hiện đã có Newman/E2E/k6 và coverage >90% tổng hợp; xem `course-summary.json`, báo cáo PDF và Excel 21 sheet. PDF 3 trang được đọc lại, slide đúng 12 trang; Excel có 315 Case ID hiện tại phân biệt và tất cả PASS. Không dùng nhận xét “chưa chạy” của bản kiểm tra ban đầu để mô tả đợt mới.

Đây là kiểm tra cấu trúc bộ tài liệu/công cụ mới, **không phải** kết quả kiểm thử sản phẩm hoặc xác nhận qua các cổng môn học.

| Kiểm tra | Kết quả |
|---|---|
| `workspace.py verify` | 495 file nguồn khớp SHA-256 baseline sau bổ sung |
| Python AST của hai script dựng artifact | Hợp lệ trên Python 3.12.10 |
| Workbook ZIP và XML | Không lỗi ZIP; parse được mọi XML; 14 sheet |
| Số dòng Excel so CSV | 1.856 Inherited, 1.856 Results_1856, 19 IndependentRuns; 48 TestCases thiết kế/đại diện |
| Bảo vệ Excel khi dựng lại | Script từ chối ghi đè file hiện có, exit không thành công đúng thiết kế |
| API collection/environment | Parse JSON, 10 Case ID phân biệt; export không có token thật |
| JavaScript hook Postman | Mọi prerequest/test script biên dịch được bằng `new Function` của Node |
| Script k6 | `node --check` đạt; chưa kiểm runtime API k6 |
| Link Markdown tương đối trong thư mục học phần | Tồn tại tại thời điểm kiểm |

Chưa mở workbook bằng Excel desktop để kiểm giao diện hiển thị. Chưa cài/chạy Newman hoặc k6; không có HTTP acceptance run/load run mới. Các assertion API/k6 đã được đối chiếu code routes, schemas và fixture hiện có, nhưng phải thực thi trên server test để xác nhận.

Không rerun toàn bộ baseline trong đợt sắp xếp hồ sơ này; không thay kết quả FAIL/SKIP hoặc phần trăm coverage cũ. Không sửa source/test/config/lockfile gốc. Những chỉnh sửa đã có sẵn trong `ho-so/17`, `ho-so/README` và hồ sơ CI được giữ nguyên.
