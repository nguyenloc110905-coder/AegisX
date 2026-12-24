# Thiết kế báo cáo đồ án AegisX

## Ý định

Tạo mới hoàn toàn báo cáo đồ án môn học `PROJECT_1` cho hệ thống AegisX. Báo cáo dành cho giảng viên hướng dẫn và hội đồng chấm đồ án, phải giải thích được bài toán, cơ sở lý thuyết, kiến trúc, từng cơ chế đã triển khai, kết quả thực nghiệm, giới hạn và hướng phát triển.

Tác giả là Nguyễn Lộc, MSSV 6451071043, lớp CQ.64.CNTT. Giảng viên hướng dẫn là ThS. Phạm Quốc Khánh. Tên đề tài trên bìa là `XÂY DỰNG HỆ THỐNG PHÁT HIỆN HÀNH VI TRÊN LINUX - AEGISX`.

## Mục tiêu

- Dựng báo cáo mới với mục tiêu 50-60 trang tính trên toàn bộ tài liệu; có thể tăng đến 70-80 trang khi nội dung kỹ thuật, bảng và sơ đồ cần thiết, nhưng không kéo dài bằng nội dung lặp.
- Giữ bố cục hình thức của mẫu Surf: hai trang bìa, logo, cách căn chỉnh, font, cỡ chữ, lề, khoảng cách, đánh số trang, phần đầu, mục lục, danh mục hình, danh mục bảng, danh mục viết tắt, bảng phân công, bốn chương và tài liệu tham khảo.
- Giữ khung bốn chương của mẫu nhưng thay các chỉ mục sâu bằng nội dung phù hợp với AegisX.
- Trình bày đầy đủ các cơ chế đã có trong mã nguồn và bằng chứng hiện tại, ưu tiên các cơ chế có giá trị kỹ thuật hoặc thực nghiệm.
- Dùng sơ đồ, bảng và ảnh chụp có chú thích để giải thích hệ thống thay vì kéo dài báo cáo bằng văn bản rỗng.
- Mọi tuyên bố về năng lực, chất lượng và kết quả phải truy được về code, test hoặc tài liệu validation hiện có.

## Không phải mục tiêu

- Không sao chép nội dung học thuật của báo cáo Surf.
- Không ép AegisX vào các mục dành riêng cho ứng dụng di động như giao diện màn hình, Firestore hay use case mạng xã hội.
- Không mô tả AegisX là antivirus, SIEM hoặc EDR thương mại hoàn chỉnh.
- Không tuyên bố phát hiện mọi mã độc, ransomware, tự động chặn toàn hệ thống hoặc bảo đảm không bỏ sót.
- Không biến unit test, fixture an toàn hay một phép đo trên một host thành bằng chứng triển khai sản xuất rộng rãi.
- Không dùng nội dung bản báo cáo AegisX 34 trang cũ làm nguồn sự thật; chỉ có thể tái sử dụng tài sản hình ảnh nếu đối chiếu lại với code hiện tại.

## Ràng buộc

- Chuẩn hình thức là PDF mẫu Surf do người dùng cung cấp.
- Font chữ, từng cỡ chữ, lề trang, giãn dòng, khoảng cách đoạn, căn chỉnh và vị trí từng khối ở phần bìa/phần đầu phải được đo và tái tạo đúng theo mẫu, không dùng giá trị gần đúng theo cảm tính.
- Logo trường phải là đúng logo xuất hiện trong mẫu, giữ nguyên màu sắc và tỷ lệ; không tạo lại logo bằng AI hoặc vẽ phỏng theo.
- Báo cáo viết bằng tiếng Việt, giọng văn học thuật, ngôi thứ nhất số ít khi cần vì đồ án do một sinh viên thực hiện.
- Bìa ghi đúng `PROJECT_1`, Nguyễn Lộc, 6451071043, CQ.64.CNTT và ThS. Phạm Quốc Khánh.
- Tên đề tài không thêm các từ `giám sát`, `đáng ngờ` hoặc `mã độc`.
- Tổng số trang mục tiêu là 50-60 trang, kể cả phần đầu và tài liệu tham khảo; trần mềm là 80 trang nếu nội dung thực chất cần thêm không gian.
- Không ghi số liệu kiểm thử hoặc phép đo nếu chưa xác định được ngày, môi trường, cỡ mẫu và giới hạn của kết quả.
- Không sửa code sản phẩm để phục vụ việc viết báo cáo.
- Giữ nguyên mọi thay đổi người dùng đang có trong worktree; không ghi đè bản báo cáo cũ đang mở.

## Các phương án đã cân nhắc

### Phương án 1 được chọn

Giữ nguyên khung bốn chương và hệ thống hình thức của mẫu, nhưng thiết kế lại các mục con theo AegisX. Phương án này cân bằng tốt nhất giữa yêu cầu giống mẫu và tính đúng đắn chuyên môn.

### Phương án 2 bị loại

Sao chép cả các mục sâu của báo cáo Surf rồi thay nội dung. Phương án này làm AegisX bị ép vào các mục không phù hợp như giao diện di động, Firestore và chuỗi use case dài, khiến báo cáo gượng và yếu.

### Phương án 3 bị loại

Tách báo cáo thành năm hoặc sáu chương kỹ thuật độc lập. Cách này dễ đọc về mặt kỹ thuật nhưng đi ngược yêu cầu giữ cấu trúc mục lục giống mẫu.

## Cấu trúc dự kiến và ngân sách trang

### Phần đầu khoảng 9-11 trang

1. Bìa ngoài.
2. Bìa trong có giảng viên hướng dẫn.
3. Lời cảm ơn.
4. Nhận xét của giảng viên hướng dẫn.
5. Mục lục từ hai đến ba trang.
6. Danh mục sơ đồ và hình ảnh.
7. Danh mục bảng biểu.
8. Danh mục viết tắt.
9. Bảng phân công công việc với một sinh viên và toàn bộ phạm vi phụ trách.

### Chương 1 Mở đầu khoảng 5-6 trang

- Giới thiệu đề tài.
- Mục tiêu đề tài.
- Mục đích nghiên cứu.
- Đối tượng nghiên cứu.
- Phạm vi nghiên cứu.
- Phương pháp nghiên cứu.
- Ý nghĩa thực tiễn.
- Cấu trúc báo cáo.
- Kết luận chương.

### Chương 2 Cơ sở lý thuyết và công nghệ khoảng 9-11 trang

- 2.1. Tóm tắt chung.
- 2.2. Khái niệm và nguyên lý hoạt động.
  - 2.2.1. Phát hiện hành vi và phát hiện dựa trên chữ ký.
  - 2.2.2. Telemetry tiến trình trên Linux.
  - 2.2.3. Ảnh chụp `/proc` và giới hạn cửa sổ quan sát.
  - 2.2.4. eBPF và sự kiện vòng đời tiến trình.
  - 2.2.5. Thu đối số dòng lệnh tại `sched_process_exec`.
  - 2.2.6. Mô hình bằng chứng tất định, điểm rủi ro và severity.
  - 2.2.7. Tương quan bằng chứng và vòng đời Incident.
  - 2.2.8. Quét tệp tĩnh và theo dõi tệp sau khi ghi.
- 2.3. Các giải pháp liên quan và đóng góp của đề tài.
  - 2.3.1. So sánh định tính với auditd và Falco.
  - 2.3.2. Vị trí và đóng góp của AegisX.
- 2.4. Công nghệ, nền tảng và ngôn ngữ lập trình áp dụng.
  - 2.4.1. Python và FastAPI.
  - 2.4.2. PostgreSQL và SQLAlchemy.
  - 2.4.3. Rust, libbpf và eBPF.
  - 2.4.4. systemd và môi trường chạy cục bộ.
- 2.5. Cơ sở thống kê dùng trong đo lường.
- 2.6. Đánh giá và kết luận vấn đề.
- 2.7. Kết luận chương.

### Chương 3 Phân tích thiết kế và kết quả thực nghiệm khoảng 25-30 trang

- 3.1. Tóm tắt chương.
- 3.2. Mô tả bài toán.
  - 3.2.1. Bối cảnh thực tế.
  - 3.2.2. Nhu cầu xây dựng hệ thống.
  - 3.2.3. Mục tiêu, đối tượng sử dụng và phạm vi hệ thống.
- 3.3. Phân tích yêu cầu hệ thống.
  - 3.3.1. Yêu cầu chức năng.
  - 3.3.2. Yêu cầu phi chức năng.
  - 3.3.3. Ranh giới an toàn và các chức năng không tự động hóa.
- 3.4. Phân tích và thiết kế kiến trúc hệ thống.
  - 3.4.1. Kiến trúc tổng thể endpoint-agent-backend-storage-operator.
  - 3.4.2. Vai trò của agent, API, PostgreSQL, helper eBPF và CLI.
  - 3.4.3. Hai đường telemetry: polling và enhanced realtime eBPF.
  - 3.4.4. Journal cục bộ và nguyên tắc lưu trước gửi sau.
  - 3.4.5. Chuẩn hóa Event và hợp đồng ingestion.
  - 3.4.6. Consent, capability tối thiểu và ranh giới đặc quyền.
- 3.5. Thiết kế engine phát hiện hành vi.
  - 3.5.1. Mô hình Event và bằng chứng nguồn.
  - 3.5.2. Hợp đồng luật, RuleRegistry và DetectionEngine.
  - 3.5.3. Luật vòng đời, listener và thay đổi credential.
  - 3.5.4. Luật ngữ cảnh thực thi: đường dẫn tạm, FD và tệp zero-link.
  - 3.5.5. Bộ 22 luật hành vi dòng lệnh.
  - 3.5.6. Chấm điểm, severity và ý nghĩa của điểm rủi ro.
  - 3.5.7. Nguyên tắc giảm báo nhầm và không suy diễn ý định.
- 3.6. Tương quan bằng chứng và quản lý Incident.
  - 3.6.1. Tương quan theo định danh tiến trình và lineage.
  - 3.6.2. CorrelationCandidate, confidence và grouping key.
  - 3.6.3. Chính sách thăng cấp Incident.
  - 3.6.4. Trạng thái, disposition và lịch sử chuyển trạng thái.
  - 3.6.5. Khóa đồng thời và bảo toàn bằng chứng khi thăng cấp lỗi.
- 3.7. Thu argv trong kernel và đối soát `/proc`.
  - 3.7.1. Cửa sổ đua khi đọc `/proc` sau sự kiện exec.
  - 3.7.2. Thiết kế `capture_cmdline` tại `sched_process_exec`.
  - 3.7.3. Luồng dữ liệu từ eBPF C qua Rust helper đến agent và API.
  - 3.7.4. Giới hạn 256 byte tại helper và hợp đồng 64 argv/4096 ký tự ở tầng ứng dụng.
  - 3.7.5. Kết quả đo tiến trình ngắn và giới hạn ngoại suy.
- 3.8. Quét tệp và theo dõi tệp sau khi ghi.
  - 3.8.1. Luồng `aegisx scan`.
  - 3.8.2. Các lớp kiểm tra và cách diễn giải kết quả.
  - 3.8.3. `scan-watch` dựa trên fanotify.
  - 3.8.4. Chế độ `notify-only` và giới hạn bảo vệ thời gian thực.
- 3.9. Phản hồi có kiểm soát.
  - 3.9.1. Mục tiêu và nguyên tắc không tự động arm.
  - 3.9.2. Dry-run, xác nhận thủ công và đóng băng tiến trình.
  - 3.9.3. Danh sách bảo vệ, audit log và thao tác thaw.
  - 3.9.4. Ranh giới giữa Detection, Decision và Response.
- 3.10. Thiết kế cơ sở dữ liệu.
  - 3.10.1. Device và Event.
  - 3.10.2. Detection và evidence linkage.
  - 3.10.3. CorrelationCandidate và Incident.
  - 3.10.4. Trạng thái, response và dữ liệu audit.
  - 3.10.5. Sơ đồ quan hệ thực thể.
  - 3.10.6. Retention và bảo vệ bằng chứng cấp cao.
- 3.11. Giao diện dòng lệnh và vận hành.
  - 3.11.1. Cài đặt và khởi chạy.
  - 3.11.2. Theo dõi sức khỏe collector.
  - 3.11.3. Truy vấn Event, Detection, Candidate và Incident bằng UUID.
  - 3.11.4. Kiểm tra dữ liệu cục bộ và bảo trì có dry-run.
- 3.12. Kết quả kiểm thử và thực nghiệm.
  - 3.12.1. Chiến lược kiểm thử tự động.
  - 3.12.2. Độ bền journal, ingestion và reconciliation.
  - 3.12.3. Tỉ lệ bắt argv trong kernel.
  - 3.12.4. Recall phát hiện reverse shell tiến trình ngắn.
  - 3.12.5. False positive quan sát được và các nhiễu từ luật khác.
  - 3.12.6. Phạm vi đã kiểm chứng và các kết luận chưa được phép rút ra.
- 3.13. Kết luận chương.

### Chương 4 Kết luận khoảng 3-4 trang

- Kết quả lý thuyết.
- Kết quả thực nghiệm.
- Hạn chế còn tồn tại.
- Hướng phát triển.

### Tài liệu tham khảo khoảng 2-3 trang

Ưu tiên nguồn chính thức và nguồn gốc: tài liệu Linux kernel/eBPF/libbpf, MITRE ATT&CK, FastAPI, PostgreSQL, systemd/fanotify và tài liệu thống kê gốc hoặc chuẩn.

## Nguồn sự thật

Thứ tự ưu tiên khi có mâu thuẫn:

1. Mã nguồn và schema hiện tại trên nhánh đang làm việc.
2. Kiểm thử hiện tại.
3. Tài liệu validation có số liệu thô và môi trường đo.
4. README, progress và tài liệu kiến trúc đã cập nhật.
5. Bản báo cáo cũ chỉ dùng để phát hiện nội dung cần sửa, không dùng làm bằng chứng.

## Nguyên tắc trình bày cơ chế

Mỗi cơ chế quan trọng phải trả lời được năm câu hỏi:

1. Vấn đề nào cần giải quyết.
2. Dữ liệu đầu vào và nguồn bằng chứng là gì.
3. Luồng xử lý trong code diễn ra thế nào.
4. Kết quả đã được kiểm chứng bằng gì.
5. Giới hạn và điều chưa thể kết luận là gì.

## Tài sản hình ảnh dự kiến

- Logo trường và bố cục bìa theo mẫu.
- Sơ đồ kiến trúc tổng thể.
- Sơ đồ hai đường telemetry.
- Sơ đồ Event đến Detection đến CorrelationCandidate đến Incident.
- Sơ đồ tuần tự thu argv trong kernel và ingest.
- Sơ đồ journal-before-send và reconciliation.
- Sơ đồ engine luật và scoring.
- Sơ đồ quét tệp tĩnh và fanotify.
- ERD của dữ liệu chính.
- Ảnh chụp CLI từ bằng chứng có thể tái lập hoặc tài sản đã được đối chiếu lại.

## Đầu ra

- Một tệp DOCX chỉnh sửa được.
- Một tệp PDF xuất từ đúng DOCX cuối cùng.
- Tên tệp ổn định, không ghi đè bản cũ cho đến khi bản mới vượt qua kiểm tra hình thức và nội dung.

## Kiểm tra hoàn thành

- Đối chiếu từng trang phần đầu với mẫu Surf.
- Cập nhật và kiểm tra mục lục, danh mục hình, danh mục bảng, đánh số trang và tham chiếu chéo.
- Render toàn bộ DOCX thành ảnh và kiểm tra từng trang ở mức 100 phần trăm.
- Không có chữ bị cắt, hình mờ, bảng tràn lề, trang trắng bất thường hoặc tiêu đề mồ côi.
- PDF và DOCX có cùng số trang và nội dung.
- Kiểm tra mọi số liệu kỹ thuật và giới hạn với code/test/validation tương ứng.
- Ưu tiên 50-60 trang và cho phép tối đa 80 trang; nếu vượt 80, giảm nội dung lặp trước khi giảm cỡ chữ hoặc phá định dạng mẫu.

## Các quyết định do người xây dựng tự chốt

- Xuất cả DOCX và PDF vì báo cáo cần vừa chỉnh sửa được vừa nộp được.
- Giữ trang bảng phân công như mẫu nhưng dùng một hàng cho Nguyễn Lộc.
- Dùng các hình hiện có chỉ sau khi kiểm tra chúng còn đúng với code hiện tại; hình sai hoặc cũ phải tạo lại.
- Các sơ đồ kỹ thuật được phép vẽ lại để phản ánh đúng kiến trúc và cơ chế hiện tại, nhưng phải theo cùng cách căn, kích thước trình bày và kiểu chú thích của mẫu.
- Không dùng ảnh chụp chứa bí mật, token, đường dẫn nhạy cảm hoặc dữ liệu nhận dạng không cần thiết.
- Hai trang bìa ghi `Tp. Hồ Chí Minh, năm 2026` như mẫu.
- Không tự chạy lại thao tác native có đặc quyền trên máy đang sử dụng. Báo cáo dùng bằng chứng native và số liệu thô đã lưu, đồng thời ghi rõ ngày và môi trường của từng phép đo.
