# Ghi chú thuyết trình AegisX

16 slide · 19.75 phút dự kiến, gồm phần demo chọn lọc.

Mạch trình bày: tổng quan → kế hoạch và RTM → thiết kế hộp đen/hộp trắng → kết quả thực thi → kiểm thử native trên Linux → QA-007 và QA-008: ghi nhận lỗi, sửa, retest → độ phủ nhánh → API, CLI/E2E, hiệu năng → kết luận → demo.

Ảnh lấy nguyên bản từ hồ sơ báo cáo AegisX. PowerPoint chỉ thu gọn vùng nhìn để đọc rõ; bấm ảnh trong chế độ trình chiếu để mở toàn ảnh. Ảnh Terminal là cửa sổ mở log/JUnit đã lưu; ảnh Postman là Runner; ảnh VS Code mở run.json; ảnh trình duyệt mở HTML k6. Đây là bằng chứng của lượt chốt, không phải lượt chạy mới trong lần sửa slide này.

Tài liệu dành cho một người thuyết trình, không chia người nói theo trang. Mỗi hình/bảng có chú thích đánh số, in nghiêng ngay phía dưới. Demo ở trang 16. Kết quả Python/Rust và coverage thuộc workspace đã sửa, chốt 23–24/12. Postman, E2E và k6 là bằng chứng candidate v2 ngày 16–17/12, chưa chạy lại sau đợt sửa mới.

Lưu ý khi demo: AX 00–04 và AX 05 hiện phục vụ candidate v2 đóng băng. AX 03/04 mở coverage cũ; dùng liên kết STRICT-GATE trên slide 16 để trình bày nhánh >90%. Bốn thao tác Postman qua AX 05 chỉ minh họa candidate v2. Không dùng các task cũ để khẳng định kết quả 2.463 ca của workspace mới.

## 01. Giới thiệu đề tài và nội dung

0.5 phút dự kiến

### Nội dung nói theo slide

Em trình bày báo cáo kiểm thử AegisX, một hệ thống giám sát hoạt động trên Linux. Bài báo cáo gồm sáu phần: tổng quan và phạm vi, kế hoạch cùng ma trận truy vết, thiết kế ca kiểm thử, thực thi, lỗi đã sửa, kết quả năm tầng, đánh giá chất lượng và demo. Đợt hoàn thiện đã chạy cả tám ca native, đạt 2.463 ca Python và 44 ca Rust PASS, đồng thời nâng độ phủ nhánh ba package Python lên trên 90%. Em sẽ trình bày cả bằng chứng lỗi trước sửa và kết quả sau sửa.

### Minh họa / thao tác

Giới thiệu đề tài và thành viên thực hiện. Bảng thành viên chỉ xác định nhóm thực hiện, không chia người thuyết trình. Đi qua lộ trình ở cuối trang để người nghe hình dung thứ tự.

### Câu chuyển

Trước hết, em giới thiệu hệ thống dùng để làm gì và phần nào được kiểm thử.

Nguồn: Báo cáo chương 1; kiem-thu/mon-hoc/THANH-VIEN.json

## 02. Tổng quan, phạm vi và môi trường

1 phút dự kiến

### Nội dung nói theo slide

AegisX ghi nhận tiến trình, lệnh và kết nối mạng trên Linux. Agent lưu sự kiện vào SQLite journal trước khi gửi API. API lưu dữ liệu vào PostgreSQL và phục vụ phân tích; người quản trị xem kết quả qua CLI. Dự án chưa có giao diện web. Phạm vi kiểm thử gồm agent, API, launcher và helper trên workspace đã sửa, tập trung vào nhận đúng dữ liệu, chống ghi trùng và giữ sự kiện khi gián đoạn. Môi trường tích hợp dùng PostgreSQL thật; tám ca native được chạy thật trong Fedora 44 trên KVM với người dùng thường. WSL là host vận hành VM, không phải guest Fedora.

### Minh họa / thao tác

Chỉ bốn khối theo thứ tự từ trái sang phải, rồi đọc phạm vi và môi trường ở hai cột. Kết quả mới có patch sản phẩm QA-007 và QA-008, được đối chiếu hash nguồn và sáu Run ID. Candidate v2 chỉ còn là phạm vi của bằng chứng Postman/E2E/k6 cũ. Một tiến trình được ghi nhận chưa chứng minh đó là mã độc; kiểm thử này không chứng nhận toàn bộ hiệu quả phát hiện.

### Câu chuyển

Từ kiến trúc và ba rủi ro này, em chuyển sang kế hoạch năm tầng cùng quy mô đã thực hiện.

Nguồn: README.md; kiem-thu/mon-hoc/BAN-GIAO.md

## 03. Kế hoạch kiểm thử và tiêu chí chấp nhận

1.25 phút dự kiến

### Nội dung nói theo slide

Kế hoạch đi qua năm tầng, từ logic riêng đến tích hợp, API, luồng đầu cuối và hiệu năng. Đợt hoàn thiện có 2.463 ca Python duy nhất: 1.856 ca gốc cộng 607 ca bổ sung. Bộ 657 Unit nằm trong hồi quy nên không cộng lần nữa. Helper Rust có 44 ca riêng. Tiêu chí chốt mới là chạy đủ, không FAIL hay ERROR; toàn bộ ca Rust PASS; và độ phủ nhánh trên 90% ở cả ba package Python. Ba dòng Postman, E2E và k6 giữ bằng chứng ngày 16–17/12, chưa được chạy lại sau đợt sửa.

### Minh họa / thao tác

Đọc bốn chỉ số, rồi chỉ mỗi tầng và tiêu chí tương ứng. Không cộng request, assertion hoặc Event vào số ca Python. 1.856 hồi quy gồm nhiều mức, không phải tất cả là Integration. 44 Rust và 44 UUID E2E là hai đại lượng khác nhau.

### Câu chuyển

Để chứng minh từng mục tiêu đã được kiểm tra, em liên kết yêu cầu, ca kiểm thử và bằng chứng trong ma trận truy vết.

Nguồn: kiem-thu\results\NATIVE-VM-EVIDENCE-20261223T200216.126615Z\results\STRICT-GATE-20261223T195307.630695Z\REPORT.md; kiem-thu\results\NATIVE-VM-EVIDENCE-20261223T200216.126615Z\results\STRICT-GATE-20261223T195307.630695Z\gate.json; kiem-thu/mon-hoc/course-summary.json (lịch sử 16–17/12)

## 04. Truy vết và quy trình kiểm thử

1 phút dự kiến

### Nội dung nói theo slide

Ma trận RTM gốc có 15 yêu cầu và 86 dòng ánh xạ. Em chọn ba ví dụ để thấy cách lần từ yêu cầu đến kết quả. Chống trùng UUID được nối tới hai ca và lỗi QA-007, rồi kiểm cả response lẫn số Event trong DB. Rủi ro mất sự kiện được kiểm bằng journal, ACK và các ca native. Yêu cầu coverage được đối chiếu bằng gate và coverage JSON của toàn bộ ba src. Quy trình phía dưới bắt đầu từ môi trường, chạy toàn bộ, giữ kết quả FAIL, sửa và retest, cuối cùng hồi quy và chốt bằng chứng.

### Minh họa / thao tác

15/86 là cấu trúc RTM gốc, không phải số yêu cầu mới phát sinh. Sáu Run ID mới nằm ở gate.json; không dùng 38 Run ID lịch sử của Excel làm số lượt PASS mới. Với QA-008, fixture native chuyển sang stop_draining nhưng giữ kiểm tra dữ liệu, định danh và thời gian; ghi rõ thay đổi này thay vì gọi test trước/sau hoàn toàn giống nhau.

### Câu chuyển

Từ các mục tiêu vừa truy vết, em trình bày hai cách thiết kế ca kiểm thử: hộp đen và hộp trắng.

Nguồn: slide-aegisx/kiem-tra/workbook-content.json; kiem-thu\results\NATIVE-VM-EVIDENCE-20261223T200216.126615Z\results\STRICT-GATE-20261223T195307.630695Z\cases.csv; kiem-thu\results\NATIVE-VM-EVIDENCE-20261223T200216.126615Z\results\STRICT-GATE-20261223T195307.630695Z\qa007-cycle.csv; kiem-thu\results\NATIVE-VM-EVIDENCE-20261223T200216.126615Z\results\STRICT-GATE-20261223T195307.630695Z\qa008-cycle.csv

## 05. Thiết kế hộp đen: phân vùng, biên và quyết định

1.25 phút dự kiến

### Nội dung nói theo slide

Với hộp đen, em bắt đầu từ lớp dữ liệu và rủi ro nghiệp vụ. Token hợp lệ phải được nhận; token sai hoặc thiếu phải bị từ chối. UUID mới và UUID đã lưu kiểm tra hai cách xử lý nhận mới và chống trùng. Giới hạn batch là 100 nên chọn 99, 100 và 101. Ảnh Postman bên phải cho thấy các ca này trong Runner. Với journal, quyết định quan trọng là lưu trước khi gửi: lưu thất bại thì không gửi, lỗi HTTP tạm thời thì giữ PENDING, API chấp nhận thì ACKED.

### Minh họa / thao tác

Đọc bảng dữ liệu bên trái, chỉ ba dòng BVA trong ảnh thật, rồi đọc ba quyết định ở bảng dưới. Giải thích 401/422 ở ca âm là expected, không phải test FAIL. Batch 101 phải dùng token/payload hợp lệ. Ảnh Postman là bằng chứng candidate v2 ngày 16/12, chưa chạy lại trên workspace mới; bấm ảnh để mở nguyên bản.

### Câu chuyển

Hộp đen kiểm tra hành vi từ bên ngoài. Phần tiếp theo kiểm tra các nhánh xử lý bên trong mã.

Nguồn: Báo cáo chương 3; kiem-thu/mon-hoc/GIAI-THICH-CHON-CASE.md; Postman Desktop 16/12/2026 · candidate v2

Ảnh trên trang: [Postman Runner: UUID mới/replay, BVA size 99/100/101; các assertion đạt](tai-nguyen/hinh-4-4.png) — vùng hiển thị [20, 478, 825, 895]; toàn ảnh và mã SHA-256 lưu trong `kiem-tra/evidence-images.json`.

## 06. Thiết kế hộp trắng và đường đi kiểm thử

1.25 phút dự kiến

### Nội dung nói theo slide

Trong phần hộp trắng, em chọn hàm severity_for_score để minh họa. CFG bên trái bắt đầu bằng kiểm tra đúng kiểu int, tiếp theo kiểm tra miền từ 0 đến 100 rồi so các ngưỡng. Bảng bên phải nối mỗi nhánh hoặc điểm biên với đầu vào và expected cụ thể. True phải báo lỗi, tương tự âm một và 101. Các cặp 9/10, 29/30, 59/60 và 79/80 kiểm tra hai phía của từng mốc. Mục tiêu là kiểm tra cả đường từ chối lẫn đường trả kết quả.

### Minh họa / thao tác

Chỉ hai hình thoi và các nhánh ValueError trước, rồi nối từng cặp dữ liệu bên phải với phần so ngưỡng. CFG là hình rút gọn từ mã, không phải ảnh chạy test hay số coverage riêng của hàm. Coverage toàn ba src được trình bày ở slide 11.

### Câu chuyển

Khi ca kiểm thử đã có đầu vào và expected rõ ràng, em chuyển sang thực thi và đối chiếu bằng chứng, bắt đầu từ toàn bộ hồi quy, các ca bổ sung và helper Rust.

Nguồn: apps/api/src/aegisx_api/detection/severity.py; Báo cáo mục 3.4

## 07. Thực thi toàn bộ và kết quả cuối

1.25 phút dự kiến

### Nội dung nói theo slide

Bảng này là kết quả mới của sáu lượt cuối: mỗi thành phần có một lượt bộ gốc và một lượt bổ sung. API đạt 1.319, agent 679 và launcher 465, cộng thành 2.463 ca Python PASS, không FAIL hay ERROR. 657 Unit đã nằm trong các bộ này. Helper Rust đạt 44 trên 44 PASS, gồm kiểm tra native ELF/shebang. Ảnh log cho thấy bộ gốc API có 1.148 PASS; các số còn lại đối chiếu từ JUnit và gate.

### Minh họa / thao tác

Chỉ phép cộng theo hàng và theo cột, rồi chỉ dòng 1148 passed trong ảnh. Đây là ảnh cửa sổ đọc log đã lưu, không phải chạy test mới khi sửa slide. 44 Rust tách riêng, không gộp thành số pytest. Tỷ lệ 100% mô tả bộ kiểm thử đã chạy trong môi trường ghi nhận.

### Câu chuyển

Tiếp theo, em trình bày các kiểm thử native trên Linux và bằng chứng kết quả PASS.

Nguồn: kiem-thu\results\NATIVE-VM-EVIDENCE-20261223T200216.126615Z\results\STRICT-GATE-20261223T195307.630695Z\gate.json; kiem-thu\results\NATIVE-VM-EVIDENCE-20261223T200216.126615Z\results\STRICT-GATE-20261223T195307.630695Z\cases.csv; kiem-thu\results\NATIVE-VM-EVIDENCE-20261223T200216.126615Z\results\RUST-NATIVE-20261223T200033.333669Z\results.json

Ảnh trên trang: [Terminal mở log gốc API: bộ hồi quy 1148 passed; Run ID và JUnit trong cùng hồ sơ](tai-nguyen/api.png) — vùng hiển thị [17, 129, 1227, 220]; toàn ảnh và mã SHA-256 lưu trong `kiem-tra/evidence-images.json`.

## 08. Kết quả kiểm thử native trên Linux

1.25 phút dự kiến

### Nội dung nói theo slide

Các ca native được thực hiện trên Fedora 44 chạy bằng KVM, với môi trường và quyền helper phù hợp. PostgreSQL chạy thật trong guest; kiểm thử dùng tài khoản thường UID 1000, helper được cấp đúng quyền cần thiết. Ảnh liệt kê đủ tám tên ca PASS. Năm ca agent kiểm journal, lifecycle, exec, PID reuse và loss; hai ca launcher kiểm vận hành CLI và systemd; một ca API đối chiếu báo cáo với PostgreSQL. Các ca này đã nằm trong 1.856 ca gốc ở trang trước.

### Minh họa / thao tác

Chỉ tám dòng PASS rồi nhóm chúng theo bảng 5/2/1. Chưa có máy vật lý thứ hai: đây là một VM Fedora trên host WSL. Native còn giúp phát hiện lỗi shutdown QA-008 ở phần tiếp theo. VM đã tắt sau khi thu bằng chứng; trình bày hồ sơ đã chạy trước, không chờ khởi động lại VM trong demo ngắn.

### Câu chuyển

Khi thực thi và đối chiếu expected, em ghi nhận lỗi sản phẩm. Em trình bày trước lỗi đếm trùng UUID của API.

Nguồn: kiem-thu\results\NATIVE-VM-EVIDENCE-20261223T200216.126615Z\results\STRICT-GATE-20261223T195307.630695Z\NATIVE-CLOSURE.json; kiem-thu\results\NATIVE-VM-EVIDENCE-20261223T200216.126615Z\VM-METADATA.json

Ảnh trên trang: [Terminal đọc NATIVE-CLOSURE.json: tám tên ca PASS; nền Fedora kernel 6.19, UID 1000; strict gate accepted=True](tai-nguyen/native.png) — vùng hiển thị [17, 128, 1227, 420]; toàn ảnh và mã SHA-256 lưu trong `kiem-tra/evidence-images.json`.

## 09. QA-007: từ lỗi đếm trùng đến retest PASS

1.5 phút dự kiến

### Nội dung nói theo slide

Với UUID A đã tồn tại, batch A,A chứa hai phần tử trùng nên response phải đếm hai. Trước sửa chỉ trả một; trường hợp A,A,B cũng thiếu một trùng. Lượt kiểm chứng ban đầu có 9 PASS và 2 FAIL. Nguyên nhân nằm ở cách đếm theo UUID riêng biệt thay vì từng phần tử đã thấy trong request. Em sửa bộ đếm, giữ nguyên expected, rồi chạy lại cùng bộ đạt 11 trên 11 PASS. Ảnh cho thấy duplicates từ một thành hai, trong khi DB vẫn giữ đúng một Event hoặc hai Event khi có B mới.

### Minh họa / thao tác

Chỉ expected, actual before, actual after và persisted_events cho từng ca trong ảnh. QA-007 là lỗi response; DB không từng nhân đôi Event. Hai Run ID trước/sau nằm trong ảnh và CSV; tên thư mục after vẫn chứa BEFORE do tên lịch sử, dùng timestamp và kết quả JUnit để phân biệt. Không sửa tên hoặc kết quả gốc.

### Câu chuyển

Lỗi thứ hai xảy ra ở agent khi dừng helper còn dữ liệu đang chờ, được phát hiện khi chạy native.

Nguồn: kiem-thu\results\NATIVE-VM-EVIDENCE-20261223T200216.126615Z\results\STRICT-GATE-20261223T195307.630695Z\qa007-cycle.csv; apps/api/src/aegisx_api/services/telemetry_ingestion.py

Ảnh trên trang: [Terminal đọc CSV/JUnit gốc QA-007: trước 9 PASS/2 FAIL, sau 11 PASS; duplicates 1→2 và số Event DB không đổi](tai-nguyen/qa007.png) — vùng hiển thị [17, 129, 1227, 477]; toàn ảnh và mã SHA-256 lưu trong `kiem-tra/evidence-images.json`.

## 10. QA-008: bảo toàn dữ liệu trong quá trình shutdown

1.5 phút dự kiến

### Nội dung nói theo slide

Trong ca native PID reuse, helper còn gói dữ liệu chờ khi agent bắt đầu shutdown. Đường dừng cũ giả định gói kế tiếp là SHUTDOWN_ACK nên báo lỗi protocol. Em bổ sung stop_draining với giới hạn số gói, kiểm tra session và sequence, đưa dữ liệu qua đường commit trước ACK rồi mới kết thúc khi nhận ACK shutdown thật. Năm ca regression mới bảo vệ hành vi dừng; hai ca ban đầu FAIL do thiếu phương thức, sau sửa PASS. Cuối cùng toàn bộ 679 ca agent PASS, gồm 452 gốc và 227 bổ sung.

### Minh họa / thao tác

Đọc ba dòng FAIL→PASS trong ảnh. Phải nói rõ fixture native đã đổi sang stop_draining, không gọi hai phiên bản test byte-identical. Các oracle về identity, dữ liệu, mất dữ liệu và thời gian vẫn giữ. Gói lỗi, sai thứ tự hoặc vượt giới hạn vẫn thất bại; không bỏ kiểm tra để ép xanh. Native PID-reuse PASS và năm regression mới đều được đối chiếu từ JUnit.

### Câu chuyển

Sau khi sửa và hồi quy, em kiểm tra thêm yêu cầu bắt buộc về độ phủ nhánh trên toàn bộ ba package Python.

Nguồn: kiem-thu\results\NATIVE-VM-EVIDENCE-20261223T200216.126615Z\results\STRICT-GATE-20261223T195307.630695Z\qa008-cycle.csv; components/agent/src/aegisx_agent/realtime/source.py; components/agent/src/aegisx_agent/realtime/coordinator.py

Ảnh trên trang: [Terminal đọc CSV/JUnit QA-008: HelperProtocolError và hai AttributeError trước sửa; sau PASS; full agent 452 và bổ sung 227 PASS](tai-nguyen/qa008.png) — vùng hiển thị [17, 129, 1227, 501]; toàn ảnh và mã SHA-256 lưu trong `kiem-tra/evidence-images.json`.

## 11. Độ phủ nhánh ba package đều trên 90 phần trăm

1.25 phút dự kiến

### Nội dung nói theo slide

Yêu cầu bắt buộc là nhánh trên 90%, không chỉ statement hay tổng hợp. Kết quả API là 90,63%, agent 90,64% và launcher 90,29%; giá trị thấp nhất vẫn vượt ngưỡng. Bảng cũng ghi số nhánh đã đi trên tổng để kiểm tra phép tính. Coverage gộp bộ gốc và bổ sung trên cùng nguồn, đo toàn bộ src, không thêm omit hoặc loại trừ để tăng số. Ảnh dưới là dòng Total của HTML coverage API cùng thời điểm đo. Cổng dùng coverage JSON chưa làm tròn; HTML hiển thị phần trăm nguyên.

### Minh họa / thao tác

Chỉ cột Nhánh và phép đếm, sau đó dòng Total trong ảnh. API có 1.398 nhánh, đã phủ 1.267, thiếu 131 theo JSON; 111 trên HTML là số partial branches, không phải tổng nhánh thiếu. Dùng đúng trường covered_branches/num_branches để đối chiếu. Ba phép đo chỉ instrument pytest parent; tiến trình con chạy thật nhưng không được tính thêm coverage. Chưa đo nhánh Rust. Mở HTML và JSON từ trang minh chứng nếu cần hỏi sâu.

### Câu chuyển

Ngoài các bộ tự động mới, hồ sơ còn có bằng chứng kiểm hợp đồng HTTP bằng Postman. Em phân biệt rõ các lượt lịch sử này.

Nguồn: kiem-thu\results\NATIVE-VM-EVIDENCE-20261223T200216.126615Z\results\STRICT-GATE-20261223T195307.630695Z\gate.json; kiem-thu\results\NATIVE-VM-EVIDENCE-20261223T200216.126615Z\results\STRICT-GATE-20261223T195307.630695Z\api\coverage.json; kiem-thu\results\NATIVE-VM-EVIDENCE-20261223T200216.126615Z\results\STRICT-GATE-20261223T195307.630695Z\agent\coverage.json; kiem-thu\results\NATIVE-VM-EVIDENCE-20261223T200216.126615Z\results\STRICT-GATE-20261223T195307.630695Z\launcher\coverage.json

Ảnh trên trang: [Ảnh Edge mở coverage HTML API gốc: Total 1398 branches, 111 partial, 131 missing theo JSON; HTML làm tròn 91%; gate dùng JSON chưa làm tròn](tai-nguyen/coverage-api.png) — vùng hiển thị [77, 784, 1490, 914]; toàn ảnh và mã SHA-256 lưu trong `kiem-tra/evidence-images.json`.

## 12. API: hợp đồng HTTP và giới hạn batch

1.25 phút dự kiến

### Nội dung nói theo slide

Đây là bằng chứng candidate v2 ngày 16/12, chưa chạy lại sau đợt sửa mới. Ở tầng API, bộ collection có 10 request và 19 trên 19 assertion PASS. Ảnh Postman cho thấy Passed 19, Failed 0 và Errors 0. Luồng chính là đăng ký để nhận token, gửi UUID mới rồi gửi lại cùng UUID: lần đầu accepted bằng một, lần sau duplicates bằng một. Bảng phía dưới dùng lại ba ca biên đã thiết kế: 99 và 100 được chấp nhận, 101 trả HTTP 422 với mã lỗi vượt giới hạn. Token sai trả 401 là expected của ca âm.

### Minh họa / thao tác

Chỉ hàng tổng kết Runner trong ảnh, đọc các bước 03/05/06 bên phải, rồi đối chiếu bảng BVA. Ảnh là candidate v2 ngày 16/12, không đại diện workspace sau QA-008; khi chạy demo mới đọc actual. Demo gửi 03 → 05 → 06 → 09. Phải dùng 06 để replay vì 05 tạo UUID mới mỗi lần. Token và payload của ca 101 phải hợp lệ để cô lập giới hạn batch.

### Câu chuyển

API đã được kiểm ở mức request/response. Tiếp theo em nối các thành phần để kiểm tra luồng khi API gián đoạn.

Nguồn: kiem-thu/mon-hoc/latest-postman-desktop.json; kiem-thu/mon-hoc/api/AegisX.postman_collection.json

Ảnh trên trang: [Postman Desktop Runner: Passed 19, Failed 0, Errors 0; Liveness PASS](tai-nguyen/hinh-4-3.png) — vùng hiển thị [16, 141, 1480, 653]; toàn ảnh và mã SHA-256 lưu trong `kiem-tra/evidence-images.json`.

## 13. CLI/E2E: ba pha gián đoạn và phục hồi

1.25 phút dự kiến

### Nội dung nói theo slide

Đây là bằng chứng candidate v2 ngày 17/12, chưa chạy lại sau đợt sửa mới. Luồng đầu cuối đi qua ba pha. Khi online, API nhận 26 sự kiện; khi gián đoạn, journal giữ tám sự kiện chờ; sau phục hồi, API nhận thêm 18 sự kiện, gồm phần chờ. Ảnh VS Code mở run.json cho thấy các kiểm tra giữ PENDING, ACK trong PostgreSQL và checksum đều true, cùng status PASS. Đối chiếu đầy đủ cho thấy 44 trên 44 UUID đã ACK có trong PostgreSQL. Tám sự kiện chờ đã nằm trong 18 phục hồi nên không cộng lặp.

### Minh họa / thao tác

Đi theo ba khối trạng thái, rồi chỉ outage_retained_pending, acked_events_present_in_postgres, local_checksums_valid và status PASS trong ảnh. Các số 26/8/18/44 là số Event, không phải số testcase. Ảnh là metadata của lượt chốt; AX 07 tự tạo server/DB riêng và gián đoạn khi chạy demo, không tắt AX 05.

### Câu chuyển

Sau khi kiểm chứng chức năng và dữ liệu qua gián đoạn, em chuyển sang đo hiệu năng dưới tải đã đặt.

Nguồn: kiem-thu/mon-hoc/latest-e2e.json; RUN-E2E-20261217T195757Z

Ảnh trên trang: [VS Code mở run.json của lượt chốt: retained_pending, ACK trong PostgreSQL, checksum true; status PASS](tai-nguyen/hinh-4-6.png) — vùng hiển thị [120, 430, 1070, 775]; toàn ảnh và mã SHA-256 lưu trong `kiem-tra/evidence-images.json`.

## 14. Hiệu năng: tải, số đo và giới hạn

1.25 phút dự kiến

### Nội dung nói theo slide

Đây là số đo candidate v2 ngày 17/12, chưa đo lại sau đợt sửa mới. Bài hiệu năng dùng k6 để đo API nhận sự kiện. Em chạy smoke một người dùng ảo trong mười giây trước load năm người dùng ảo trong ba mươi giây. Mỗi request gửi một Event, chờ 0,2 giây giữa các vòng. Ảnh báo cáo HTML cho thấy p95 là 199,5273 mili giây, thông lượng khoảng 15,04 request mỗi giây, HTTP lỗi bằng không và thresholds PASS. Có 461 request hoàn tất. Các ngưỡng p95 dưới 500 mili giây, HTTP lỗi và lỗi nghiệp vụ dưới 1% đều đạt. Bài tải ngắn chưa chứng minh công suất tối đa hoặc độ ổn định dài hạn.

### Minh họa / thao tác

Chỉ workload trên ảnh, bảng cấu hình bên phải và ba chỉ số phía dưới. Số native được làm tròn từ giá trị gốc trong ảnh/JSON. p95 không phải độ trễ lớn nhất. Các threshold là tiêu chí đã đặt cho bài tải, không suy thành SLO chính thức. Khi chạy mới dùng AX 08 → AX 09 và đọc actual.

### Câu chuyển

Từ năm tầng và các bằng chứng vừa đối chiếu, em tổng hợp chất lượng, các vấn đề đã xử lý và giới hạn còn lại.

Nguồn: kiem-thu/mon-hoc/latest-load.json; kiem-thu/mon-hoc/performance/ingestion.js

Ảnh trên trang: [Trình duyệt mở report.html: p95 199.5273 ms, ingest requests/s 15.0355, HTTP Error 0, Thresholds PASS](tai-nguyen/hinh-5-8.png) — vùng hiển thị [160, 156, 1030, 460]; toàn ảnh và mã SHA-256 lưu trong `kiem-tra/evidence-images.json`.

## 15. Đánh giá chất lượng và hướng phát triển

1 phút dự kiến

### Nội dung nói theo slide

Kết quả cuối đáp ứng hai mục tiêu chính: toàn bộ Python và Rust PASS; nhánh của ba package Python đều trên 90%. Hai lỗi sản phẩm QA-007 và QA-008 có bằng chứng trước sửa, cách sửa và retest. Các lỗi fixture hay runner được ghi riêng để không nhầm với lỗi sản phẩm. Hồ sơ giữ cả kết quả thất bại, JUnit, CSV, Run ID và hash nguồn. Phần còn lại là chạy lại Postman, E2E và k6 trên cùng bản mới, bổ sung tải dài hạn, máy vật lý thứ hai và đo coverage Rust.

### Minh họa / thao tác

TEST-04: UTC chỉ phục hồi ở engine SQLite fixture; TEST-05: chỉ chấp nhận /proc không còn khi child đã thoát lỗi; ENV-03: thu stdout qua pipe vì RLIMIT_FSIZE=0, giữ hardening. Không diễn giải các thay đổi này thành bỏ assertion hoặc hạ điều kiện nghiệm thu. Không suy 100% PASS thành hệ thống không còn mọi lỗi.

### Câu chuyển

Cuối cùng, em minh họa cách xem bằng chứng mới và thao tác API theo đúng trình tự.

Nguồn: bao-cao-theo-mau/BaoCao-KiemThu-AegisX-TheoMau.docx; kiem-thu\results\NATIVE-VM-EVIDENCE-20261223T200216.126615Z\results\STRICT-GATE-20261223T195307.630695Z\REPORT.md; kiem-thu\results\NATIVE-VM-EVIDENCE-20261223T200216.126615Z\results\STRICT-GATE-20261223T195307.630695Z\gate.json

## 16. Demo và trao đổi

2 phút dự kiến

### Nội dung nói theo slide

Đầu tiên em mở trang minh chứng mới để chỉ kết quả Python, Rust và tám ca native. Sau đó em mở hai chu kỳ lỗi, so expected với actual trước và sau sửa, rồi mở coverage mới để chỉ nhánh trên 90%. Phần thao tác API dùng Postman theo thứ tự đăng ký, gửi UUID mới, gửi lại và gửi batch vượt giới hạn. Em nói rõ server AX 05 hiện minh họa candidate v2, còn kết quả 2.463 ca thuộc workspace mới. Ca âm trả 401 hoặc 422 vẫn PASS khi đúng expected. Em xin cảm ơn và mời thầy, các bạn đặt câu hỏi.

### Minh họa / thao tác

Trước giờ: Docker Desktop bật PostgreSQL test; Terminal → Run Task → AX 00 rồi AX 05; đợi READY 127.0.0.1:8765, giữ server. Import collection/environment, chọn AegisX local synthetic test. Send 03 để lấy token, 05 nhận accepted=1, 06 replay duplicates=1, 09 batch101 trả422. Không bấm lại05 để replay vì nó tạo UUID mới. Chuẩn bị sẵn MINH-CHUNG.html, QA007/008, HTML coverage mới. AX00–05 dùng candidate đóng băng, AX03/04 là coverage cũ; không dùng làm bằng chứng nhánh >90%. VM đã tắt, không chạy toàn bộ suite trong demo 2 phút. Nếu cần chạy lại native theo nguồn đã sửa: đọc hướng dẫn chạy native trong trang minh chứng, chuẩn bị VM, stage helper và chạy đủ full/supplemental; lưu Run ID mới. Không sửa code, không khởi động test mới trong lần cập nhật slide này.

### Câu chuyển

Xin mời thầy và các bạn đặt câu hỏi.

Nguồn: slide-aegisx/MINH-CHUNG.html; kiem-thu/demo/HUONG-DAN-BAM-NUT.md; kiem-thu\results\NATIVE-VM-EVIDENCE-20261223T200216.126615Z\results\STRICT-GATE-20261223T195307.630695Z\REPORT.md
