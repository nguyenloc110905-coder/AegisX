# Nội dung chọn lọc để viết và bảo vệ báo cáo

Bản thảo dựa trên bằng chứng đã có, cập nhật 15/12/2026. Người thực hiện bổ sung thông tin cá nhân, lớp, giảng viên và hình chụp trước khi nộp. Đây là phần thuyết minh để chuyển sang Word, không thay thế [báo cáo số liệu](15-BAO-CAO-TONG-HOP.md) và các log/JUnit gốc.

## 1. Giới thiệu đối tượng kiểm thử

AegisX thu thập telemetry trên Linux, lưu Event vào journal SQLite tại agent và gửi đến API để lưu trữ, phân tích Detection/Incident. Launcher cung cấp các lệnh vận hành. Trong phạm vi học phần, nhóm kiểm tra những chức năng đã triển khai, chú trọng xác thực ingestion, chống trùng, bảo toàn dữ liệu cục bộ, ánh xạ severity và phục hồi delivery.

Mã sản phẩm được cố định tại commit `fc2c43f98ed027cc354e995fa9657bedc85e0652`. Toàn bộ bổ sung kiểm thử nằm trong `kiem-thu/`; không sửa mã nguồn, test, cấu hình hay dependency gốc. Runner dùng snapshot riêng và kiểm tra SHA-256 trước/sau. Môi trường thực thi chính là Ubuntu-24.04 WSL2, Python 3.12.3, user kiểm thử UID 1000; PostgreSQL 17.12 được dùng trong các lượt có ghi rõ database thật.

## 2. Quy trình và cách quản lý bằng chứng

Quy trình thực hiện gồm kiểm kê test kế thừa, xác định yêu cầu từ tài liệu/code, thiết kế dữ liệu và expected, chuẩn bị môi trường riêng, thực thi, lưu kết quả, phân tích finding và chạy lại. Các kỹ thuật được chọn theo rủi ro: phân vùng tương đương (EP), giá trị biên (BVA), chuyển trạng thái, kiểm tra transaction, fault injection và CFG cho hàm ánh xạ severity.

Mỗi case có ID và được nối với yêu cầu qua RTM. Mỗi lượt chạy có Run ID, log, JUnit và metadata. Test độc lập còn lưu bản source test và catalog tại thời điểm thực thi. Kết quả retest được ghi riêng; không ghi đè FAIL cũ bằng PASS của lượt khác. Chi tiết lưu trữ ở [tài liệu 17](17-LUU-TRU-VA-SU-DUNG-HO-SO.md).

Yêu cầu hiện được suy ra từ dự án và thiết kế kiểm thử, chưa phải bộ đặc tả nghiệm thu độc lập được khách hàng/giảng viên phê duyệt. Đây là giới hạn khi đánh giá độ đầy đủ và phân loại lỗi.

## 3. Kết quả tổng thể

| Phạm vi | Số case/scenario | PASS | FAIL | SKIP | Diễn giải |
|---|---:|---:|---:|---:|---|
| Test kế thừa | 1.856 case pytest | 1.845 | 3 | 8 | Tổng hợp lượt đầy đủ gần nhất của từng thành phần, không phải một run chung |
| Test độc lập | 19 case pytest | 17 | 2 | 0 | Hai lượt cho cùng kết quả; vẫn chỉ 19 case khác nhau |
| Polling E2E | 1 system scenario | 1 | 0 | 0 | HTTP TCP và PostgreSQL thật; không nằm trong bộ pytest trên |

Các lượt trong bảng không có ERROR. Ba FAIL kế thừa gồm hai mâu thuẫn severity và một timeout CLI; hai FAIL độc lập là hai biến thể của một candidate về duplicate accounting. Không đồng nhất năm case FAIL với năm lỗi sản phẩm đã xác nhận. Tám SKIP được giải thích theo gate/fixture native và điều kiện host trong báo cáo tổng hợp.

## 4. Tám ví dụ nên trình bày

Các mục sau là **tám câu chuyện kiểm thử**, có thể gom nhiều case hoặc assertion, không phải tám case mới để cộng thêm vào tổng số.

### 4.1. Phân vùng và giá trị biên severity

Mục tiêu: kiểm tra điểm nguyên 0..100 được ánh xạ thành mức ưu tiên điều tra đúng miền. Các vùng là 0..9 informational, 10..29 low, 30..59 medium, 60..79 high, 80..100 critical. Chọn những cặp sát ranh giới như 9/10 và 29/30; kiểm tra thêm sai kiểu và ngoài miền. Expected lấy từ bảng hợp đồng được ghi trong [phân tích hộp trắng](05-HOP-TRANG.md).

Bộ test severity gốc gồm 23 case, đã PASS trong lượt minh họa `RUN-REP-20261214T150859.149413Z`. [API JUnit của lượt đó](bang-chung/RUN-REP-20261214T150859.149413Z/api-junit.xml) gồm cả các test API khác; không mô tả toàn bộ 45 case trong JUnit là 45 case severity. Trong lượt API PostgreSQL đầy đủ, module severity đạt 100% dòng/nhánh.

Điểm cần giải thích: CFG và coverage giúp biết đường điều khiển đã chạy, nhưng không chứng minh expected đúng; hai integration case vẫn mâu thuẫn policy dù module được phủ hết.

### 4.2. Token không hợp lệ không được ghi Event

Các case AX-API-005/006/007 lần lượt bỏ token, dùng token sai và sửa token đã cấp. Gửi một Event hợp lệ rồi kiểm tra cả status và database. Expected: HTTP 401 và không có Event được lưu. Cả ba PASS ở hai lượt độc lập, theo [bảng kết quả](22-KET-QUA-19-CASE.csv).

Đây là negative test PASS: đầu vào sai bị xử lý đúng. Chỉ khẳng định kiểm soát bearer token trong phạm vi request được thử; không suy ra đã kiểm thử TLS, vòng đời credential hoặc toàn bộ phân quyền.

### 4.3. Cặp đối chứng PASS/FAIL khi gửi Event trùng

AX-API-001 gửi `[A,A]` vào DB rỗng, nhận accepted=1, duplicates=1 và chỉ lưu một Event: PASS. AX-API-002 seed A rồi gửi cùng mẫu `[A,A]`, nhận accepted=0, duplicates=1, trong khi thiết kế kỳ vọng duplicates=2: FAIL. AX-API-003 trộn thêm B mới cũng FAIL ở số đếm; số row vẫn đúng.

Cả hai FAIL tái hiện qua hai run, cùng source và catalog. Xem [QA-007 và log](23-KET-QUA-TEST-DOC-LAP.md). Quy ước thử nghiệm là đếm theo từng phần tử, nhưng tài liệu chưa nói rõ đơn vị duplicates. Kết luận đúng là candidate về cách đếm response cần chốt hợp đồng, chưa phải mất dữ liệu đã xác nhận.

Đây là ví dụ FAIL chính để trình bày: nêu giả thuyết trước, đối chiếu expected/actual, kiểm tra persistence và giải thích giới hạn kết luận.

### 4.4. Rollback khi một batch có UUID xung đột

AX-AG-004 tạo Event A, sau đó enqueue `[B mới, A với payload khác]`. Expected: phát sinh LocalStoreIntegrityError, B không được lưu và A không bị thay đổi. Test đọc lại delivery view, đếm row qua SQLite và verify integrity. Kết quả PASS ở hai lượt độc lập.

Case minh họa tính nguyên khối: phần đầu batch đã được xử lý nhưng phải rollback khi phần sau thất bại. Không mô tả đây là mô phỏng mất điện hoặc crash tiến trình; lỗi được tạo bằng dữ liệu xung đột trong fixture riêng.

### 4.5. Backlog đầy không xóa evidence được bảo vệ

AX-AG-005 đặt max_events=2, giữ A ở PENDING và B ở QUARANTINED rồi thêm C. Expected: từ chối bằng LocalStoreCapacityError, giữ nguyên A/B và không lưu C. Kết quả PASS, verify journal hợp lệ.

Đây là BVA tại giới hạn hàng chờ kết hợp chuyển trạng thái. Nó kiểm tra dung lượng logic theo số Event, không phải thử nghiệm ổ đĩa vật lý hết chỗ hoặc hiệu năng tải lớn.

### 4.6. Journal phát hiện dữ liệu bị sửa

AX-AG-006/007/008 dùng connection SQLite riêng để sửa lần lượt hash, payload size hoặc Event ID của một row tạm. Verify trước sửa hợp lệ; sau sửa phải trả valid=False, chỉ đúng sequence và category. Cả ba PASS ở hai lượt độc lập.

Fault injection được phát hiện đúng là PASS của chức năng kiểm tra integrity. SHA-256 không phải chữ ký số; người có quyền sửa DB có thể tính lại hash, nên không tuyên bố đã chứng minh chống mọi hành vi sửa evidence.

### 4.7. Polling phục hồi sau khi API dừng

SYS-POLLING-01 dùng collector polling thật, journal thật, API qua loopback TCP và PostgreSQL riêng. Lượt `RUN-E2E-20261214T152913Z` ghi nhận: online accepted=30/queued=0; API dừng accepted=0/queued=11; API phục hồi accepted=22/queued=0. Cuối lượt có 52 Event ACKED local với UUID hiện diện ở database server, một device và checksum local hợp lệ.

Expected về giữ hàng chờ, gửi lại và bảo toàn identity được đáp ứng: PASS. Xem [bài thực nghiệm](13-E2E-POLLING.md). 52 là số Event, không phải số test case. Đây là API outage, không phải rút cáp mạng, native/eBPF hoặc chứng minh collector không bỏ lỡ tiến trình ngắn.

### 4.8. Phân biệt FAIL của test với lỗi sản phẩm

QA-004: integration mong medium/20 cho EXEC_TEMP_PATH_UID0, actual low/20; policy trung tâm và policy test cũng quy định low/20. QA-005: integration mong low cho listener điểm 5, actual informational; policy quy định 0..9 informational. Cả hai FAIL ở lượt đầy đủ lẫn chạy riêng.

Đối chiếu [phiếu FAIL kế thừa](18-PHIEU-CASE-FAIL.md) cho thấy cần thống nhất oracle trước khi kết luận sản phẩm sai. Với OBS-006, suite đầy đủ timeout 15 giây nhưng chạy riêng PASS; finding vẫn mở vì chưa biết nguyên nhân. Không xóa FAIL lịch sử và không tự tăng timeout để làm xanh.

## 5. Coverage và giới hạn

API đạt 89,26% statement/line và 80,50% branch; agent 88,45%/76,44%; launcher 76,26%/69,26%. Đây là phép đo từ các run đã ghi trong [báo cáo tổng hợp](15-BAO-CAO-TONG-HOP.md), không phải coverage của riêng 19 case độc lập. Coverage không bao gồm Rust/eBPF hoặc subprocess chưa instrument; không tự đặt ngưỡng nghiệm thu từ báo cáo tham khảo.

Các phần chưa hoàn tất gồm xác nhận hợp đồng severity/duplicate accounting, điều tra timeout CLI, gate native và kiểm thử tải/concurrency. Vì vậy, kết luận phù hợp là đã kiểm chứng được các luồng quan trọng trong môi trường nêu trên và ghi nhận sai lệch có thể truy vết; chưa đủ căn cứ tuyên bố hệ thống không còn lỗi hoặc sẵn sàng production.

## 6. Thứ tự trình bày ngắn

1. Giới thiệu kiến trúc agent → journal → API → database và nguyên tắc giữ nguyên source.
2. Nêu hai bộ case kế thừa/độc lập và cách lưu Run ID, expected, kết quả, log/JUnit.
3. Minh họa severity BVA/CFG và một PASS bảo toàn journal.
4. Trình bày cặp duplicate PASS/FAIL, expected/actual, retest và lý do finding còn mở.
5. Trình bày E2E outage/recovery và coverage, sau đó nêu các giới hạn còn lại.

Ảnh chụp hỗ trợ các nội dung trên được chuẩn bị theo [hướng dẫn ảnh](25-HUONG-DAN-ANH-BAO-CAO.md). Hiện các ảnh trong danh sách mới ở trạng thái cần chụp; không đặt ảnh minh họa giả làm ảnh thực thi.
