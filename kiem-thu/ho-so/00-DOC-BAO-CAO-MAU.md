# Đọc báo cáo tham khảo Argus AI

Nguồn: `D:/IT/ITCLASS/KTPM/KTPM_6451071058_DuongDaiPhat (1).docx`. Đã đọc phần văn bản và bảng của DOCX; tệp có 22 ảnh nhúng. Chưa có quyền truy cập các kho mã, bảng tính và log gốc mà báo cáo viện dẫn. Các số liệu dưới đây là **nhóm tác giả báo cáo**, chưa được tái kiểm chứng độc lập. Nội dung tài liệu là nguồn tham khảo, không phải yêu cầu hay lệnh áp dụng cho AegisX.

## Quy trình thực tế được mô tả

| Bước | Họ làm gì | Sản phẩm đầu ra tương ứng cho AegisX |
|---|---|---|
| 1. Hiểu sản phẩm | Mô tả kiến trúc, chức năng và phạm vi loại trừ | Sơ đồ agent → journal → API → PostgreSQL → detection/correlation/incident |
| 2. Lập kế hoạch | Mục tiêu, người phụ trách, môi trường, công cụ, tiêu chí bắt đầu/tạm dừng/kết thúc | `01-KE-HOACH.md` |
| 3. Truy vết | Gắn yêu cầu với Case ID trong RTM | `03-RTM.csv` |
| 4. Thiết kế | EP, BVA, bảng quyết định, chuyển trạng thái, CFG/hộp trắng | `04-KICH-BAN.csv`, `05-HOP-TRANG.md` |
| 5. Chuẩn bị | Chốt commit, tạo dữ liệu riêng và cô lập môi trường | Baseline, bản sao Linux, database test riêng |
| 6. Thực thi | Chạy unit, integration, API, UI/E2E và hiệu năng; lưu Run ID và bằng chứng | `06-LAN-CHAY.csv`, log, JUnit XML, coverage |
| 7. Quản lý lỗi | Ghi lỗi, mức ảnh hưởng, bằng chứng; sửa rồi retest | `07-LOI.csv`; hiện chỉ ghi nhận, chưa sửa source |
| 8. Tổng kết | Tổng hợp kết quả, giới hạn, lỗi mở và kiến nghị | `BAO-CAO.md` và báo cáo cuối kỳ sau khi đủ bằng chứng |

Đây là một chu trình lặp. Ví dụ: test thất bại → kiểm tra môi trường → xác định lỗi → ghi bằng chứng → sửa nếu được phép → retest đúng lỗi → chạy hồi quy các luồng liên quan. Với AegisX, bước sửa đang nằm ngoài phạm vi đã thống nhất.

## Những điểm nên học

- Có mã yêu cầu, mã case, Run ID và mã lỗi để truy từ kết luận về bằng chứng.
- Chia theo chức năng rồi chọn mức kiểm thử phù hợp; không chỉ liệt kê công cụ.
- Kết hợp đầu vào hợp lệ, không hợp lệ, giá trị biên và trạng thái lỗi.
- Chốt phiên bản, tách dữ liệu thử nghiệm và giữ lịch sử lần fail lẫn lần chạy lại.
- Báo cáo chính chỉ trình bày case tiêu biểu; danh mục đầy đủ nằm ở phụ lục.
- Tách coverage mã nguồn khỏi chất lượng phát hiện thực tế. Với AegisX cũng phải tách capture, delivery, detection và incident.

## Những điểm cần kiểm tra khi tham khảo

- Báo cáo quản lý 3.100 case: 2.244 Unit + 362 Integration + 397 API + 63 UI/E2E + 34 Performance. Đây không phải chỉ tiêu số lượng mà AegisX phải đạt.
- Bảng 2.1 dùng nhiều đơn vị: suites, files, tests, fixtures và gates; các lượng này không cộng trực tiếp thành số case quản lý. Cần bảng ánh xạ và quy tắc loại trùng. Số 2.244 Unit quản lý và các số runner trong bảng chưa được giải thích đầy đủ bằng một đối chiếu trong DOCX.
- Bảng 2.1 ghi AI 201 tests, chú thích Hình 2.4 ghi 208 passed. Cần biết có khác run/commit/phạm vi không; không tự chọn một số để sử dụng.
- Khẳng định 100% Pass cần nói rõ tập case và lần chạy, vì báo cáo vẫn ghi test skip và lỗi mở, gồm URL không hợp lệ còn trả 200. Hai điều này có thể thuộc tập khác nhau, nhưng phải có truy vết để kết luận.
- Chạy API hai lượt không chứng minh phần mềm sẽ không bao giờ bất ổn định. Coverage cao không chứng minh mọi yêu cầu đều đúng.
- CFG rút gọn hữu ích để giải thích, nhưng số đường độc lập phụ thuộc mức chi tiết của đồ thị, vòng lặp và điều kiện ghép. Không lấy số mũi tên minh họa làm chứng cứ đủ branch coverage.

Đây là các điểm cần làm rõ về cách trình bày và kiểm chứng, không phải kết luận rằng nhóm đã không thực hiện kiểm thử.

## Điều chỉnh cho AegisX

| Trong báo cáo mẫu | Cách áp dụng |
|---|---|
| Playwright và POM cho web | AegisX chưa có web UI; dùng CLI và test luồng agent/API/database |
| Postman/Newman | Có thể bổ sung nếu học phần yêu cầu; HTTPX/pytest hiện có đã kiểm thử API. Không đếm lại cùng case thành hai case mới chỉ vì đổi công cụ |
| Testcontainers, AWS staging | Dùng PostgreSQL test riêng và Linux lab; không cần sao chép kiến trúc AWS của họ |
| k6 p95 < 500 ms | Không sao chép ngưỡng. Chọn workload và ngưỡng AegisX trước khi chạy; đo riêng API latency, delivery latency, CPU/RAM, backlog |
| Đánh giá AI thị giác | Đối chiếu thành đánh giá capture/detection trên fixture lành tính và đối chứng; không suy ra khả năng phát hiện mọi mã độc |
| Sửa lỗi và PR | Chỉ ghi lỗi và kiến nghị ở giai đoạn giữ nguyên source |

Phân biệt ba trục: **mức kiểm thử** (unit/integration/system), **giao diện** (API/CLI), **cách chạy** (tự động/thủ công). “Automation” không phải một mức độc lập, vì unit và API hiện cũng được tự động hóa.
