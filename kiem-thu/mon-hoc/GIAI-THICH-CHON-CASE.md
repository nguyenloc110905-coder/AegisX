# Căn cứ chọn test case

Ngày rà soát: 17/12/2026. Đọc cùng Excel `TestCases`, `CurrentDesign`, `CaseRationale`, `RTM`, `CourseRTM`. Phần này giải thích thiết kế; không tạo kết quả thực thi mới và không cộng thêm case vào 2.171 case pytest đã thống kê.

Cập nhật sau cổng coverage: đã thêm và chạy PASS 21 case về ingestion resilience/response safety. Hiện có 336 case bổ sung/độc lập, 384 dòng giải thích thiết kế và 2.192 case pytest duy nhất. Các số 315/296/2.171 ở phần nền bên dưới là phạm vi trước khi thêm 21 case này; không cộng các dòng giải thích thành case thực thi.

## Thành viên

| Họ tên | MSSV | Vai trò |
|---|---|---|
| Nguyễn Lộc | 6451071043 | Nhóm trưởng |
| Nguyễn Vương Khang | 6451071032 | Thành viên |

Vai trò do người dùng xác nhận. Phân công phụ trách từ đợt chốt được ghi ở `THANH-VIEN.json` và sheet `Assignments`: Nguyễn Lộc phụ trách kế hoạch/RTM, Unit/Integration API, coverage và tổng hợp defect; Nguyễn Vương Khang phụ trách Postman/API, CLI/E2E, k6 và kiểm chứng checkout sạch/bằng chứng. Đây là phân công cho việc rà soát, bàn giao từ đợt này; không gán lại tác giả hoặc người thao tác run lịch sử.

## Quy tắc chọn và cách giải thích một case

Chọn case từ hợp đồng đầu vào/đầu ra, nguy cơ mất hoặc ghi trùng Event, trạng thái lưu bền, điều kiện xác thực, điều kiện cho phép kích hoạt tính năng và các nhánh lỗi. Bộ 1.856 case kế thừa giữ để hồi quy; 19 case độc lập kiểm lại các giả định quan trọng; 296 case mới bổ sung biên và đường lỗi còn thiếu. Không chọn chỉ vì một dòng chưa được coverage tô xanh.

Khi giải thích một Case ID, nêu lần lượt: yêu cầu → rủi ro → lớp dữ liệu/biên/trạng thái được chọn → expected và căn cứ → assertion/bằng chứng thực thi → giới hạn. Dữ liệu hợp lệ ở các điều kiện khác phải được giữ cố định để kết luận lỗi đến từ điều kiện đang kiểm. Một case PASS chỉ chứng minh các assertion của case đó trên phiên bản và môi trường đã ghi.

## Các nhóm cần nắm rõ

| Case / nhóm | Vì sao chọn | Lỗi có thể phát hiện và điều phải kiểm |
|---|---|---|
| `AX-API-001..004` | Chia UUID thành mới/đã có trong DB, xuất hiện một/nhiều lần trong request; kiểm cả batch trộn | Bắt sai đơn vị đếm duplicate khi UUID cũ lặp lại. Kiểm response, số Event trong DB và `accepted + duplicates = N`; HTTP 202 riêng lẻ chưa đủ. Quy ước đếm theo phần tử là hợp đồng candidate đã công bố, không tự coi là đặc tả sản phẩm gốc đã được xác nhận độc lập. |
| `AX-API-005..007` | Token thiếu, sai, bị sửa là ba lớp từ chối khác nhau | Phải HTTP 401 và DB không có Event mới. Payload giữ hợp lệ để lỗi schema không che lỗi xác thực. |
| `COURSE-API-07/08/09` | Limit thực tế 100: chọn 99, 100, 101 tương ứng ngay dưới/đúng/ngay trên biên | Bắt lỗi `<`/`<=`, giới hạn lệch một. 101 Event hợp lệ, UUID riêng, token hợp lệ phải 422 với `telemetry_batch_too_large`. Case độc lập limit=3 là cấu hình khác, không thay minh chứng limit=100. |
| `COURSE-API-10` | Batch rỗng là lớp riêng ở đầu miền | Kiểm đúng response thực tế được collection assertion chốt; không suy luận từ batch quá lớn. Xem input/expected tại sheet TestCases. |
| `SCN-06/14` | Các miền điểm severity và mốc chuyển miền cần đồng nhất giữa hàm thuần và DB | Bắt lệch ánh xạ policy và oracle integration cũ. Score 20 thuộc low; score 5 thuộc informational theo policy hiện hành. Không đổi expected chỉ để khớp actual. |
| `test_evidence_path_boundaries` | Đường dẫn sai kiểu, rỗng, tương đối, không canonical, có ký tự điều khiển; độ dài 4096/4097 | Bắt chấp nhận bằng chứng đường dẫn không hợp lệ và lệch giới hạn. Giữ cả trường hợp hợp lệ làm đối chứng để tránh hàm luôn trả False cũng PASS. |
| `test_tokenizer_preserves_literal_operator_boundary` | Dấu phân cách nằm trong quote/escape khác với toán tử thật; quote hỏng là lớp lỗi riêng | Bắt nhận nhầm literal thành lệnh hoặc suy diễn bằng chứng từ chuỗi hỏng. Chỉ phân tích chuỗi, không thực thi lệnh. |
| `test_malformed_process_evidence_never_becomes_authoritative` | PID/UID sai kiểu/ngoài miền, argv không đầy đủ/quá dài, timestamp lỗi | Bắt ép kiểu hoặc chấp nhận dữ liệu không đủ tin cậy. Ví dụ bool trong Python không được mặc nhiên xem như PID hợp lệ vì là subtype của int. |
| `AX-AG-001..003`, journal bổ sung | Replay sau đóng/mở SQLite ở PENDING/ACKED/QUARANTINED; quota, hash và rollback | Bắt đổi trạng thái hoặc payload khi replay, mất Event khi hết chỗ/ghi lỗi, bỏ qua hỏng dữ liệu. Đóng/mở DB không phải bằng chứng chịu được kill đột ngột hay mất điện. |
| `SCN-04/05/10`, journal readonly | Ép lỗi lưu, lỗi transaction, lỗi gửi tạm thời và từ chối vĩnh viễn | Kiểm nguyên tắc lưu trước gửi; lỗi lưu không được gửi; rollback giữ bằng chứng; từ chối vĩnh viễn chuyển quarantine thay vì mất Event. |
| Legacy delivery | Schema v0 đủ/thiếu, schema tương lai, JSON/identity hỏng, ghi readonly | Bắt fallback quá rộng và việc nhận telemetry mới trong chế độ chỉ drain. Không chỉ kiểm đường tương thích thành công. |
| Transport | Ring/heartbeat ngoài miền, sai loại socket, packet rỗng/quá cỡ, HELLO/ACK sai thứ tự | Bắt truncation, thiếu handshake, rò socket, trạng thái session sai. Unix socket roundtrip là thật; helper/native backend được giả lập, không chứng minh eBPF. |
| Installer / consent | Receipt sai version/path/hash, file symlink/quyền không an toàn, thiếu/thừa capability, lỗi giữa transaction | Bắt kích hoạt không có bằng chứng hợp lệ, dùng nhầm consent, mất bản helper/receipt cũ khi rollback. Các lệnh đặc quyền và metadata root được giả lập; không công bố đã cài native thật. |
| Launcher runtime | Thiếu uv/compose, HTTP readiness ngoài 2xx, môi trường sai, lỗi/interruption | Bắt báo thành công giả và dọn nhầm tài nguyên. Phải giữ mã lỗi, dừng đúng DB do lệnh tạo, giữ cấu hình không liên quan. |
| Scanner / CLI | Cùng evidence ở text/JSON; mẫu tĩnh và archive/metadata hỏng | Bắt mất hash/size/finding khi trình bày, bịa evidence hoặc parser không giới hạn. Mẫu không được thực thi; không có finding không phải chứng nhận file an toàn. |
| Ingestion resilience (9 case) | Correlation/promotion tùy chọn thành công, rỗng hoặc ném lỗi; kiểm replay trực tiếp ở service | SQLite thật kiểm Event/Detection vẫn commit, log không bịa candidate, duplicate theo phần tử và DB không tăng trùng. Dependency correlation/promotion giả, không kết luận engine thật được kiểm bởi nhóm này. |
| Response safety (12 case) | Chuỗi parent PID, vòng lặp, /proc không đọc được, tên có khoảng trắng, lỗi signal và audit log | Bắt báo freeze/thaw thành công giả, mất trạng thái frozen hay bỏ sót PID bảo vệ. Proc và signaller giả; không có tín hiệu thật tới host. |
| `COURSE-E2E-01` | Online → API ngừng → Event tồn journal → phục hồi → đối chiếu UUID DB | Bắt mất Event trong outage và sai chuyển trạng thái end-to-end. Run mới có 44 ACKED, run lịch sử có 45; đây là số Event trong một kịch bản và phụ thuộc hoạt động máy, không phải số test case. Oracle là bảo toàn UUID/checksum và ACK đã có trong DB. |
| `COURSE-PERF-01` | Sau chức năng, workload xác định 5 VU/30s, batch=1, think time 0,2s | Đo p95, request/s, HTTP và business error. Ngưỡng nhóm đề xuất trước khi chạy: p95<500ms, lỗi<1%; chưa phải SLO thầy ban hành hoặc công suất tối đa. |

## Bảng quyết định lưu và gửi

| Lưu journal | Kết quả gửi | Hành vi cần chứng minh |
|---|---|---|
| Thất bại | Không được gọi | Trả lỗi lưu; không mất bằng chứng cũ; không gửi Event chưa lưu bền |
| Thành công | Mạng lỗi/tạm thời | Giữ PENDING để retry |
| Thành công | API chấp nhận | ACKED theo kết quả xử lý; đối chiếu UUID ở E2E |
| Thành công | Từ chối vĩnh viễn | Giữ bằng chứng ở QUARANTINED theo policy |

Đây là bảng điều kiện thiết kế, không giả định mọi mã HTTP lỗi đều là vĩnh viễn. Mã cụ thể, transition và expected phải đọc từ case/source. Thứ tự auth và schema validation cũng không được suy luận khi đồng thời đưa cả token lẫn payload sai.

## Hộp trắng và nhánh chưa phủ

Đọc CFG theo điều kiện thật: đầu vào hợp lệ? lưu thành công? gửi thành công? có thể retry? Mỗi nhánh cần ít nhất một đầu vào dẫn tới nhánh và assertion kiểm kết quả/side effect. Fault injection chỉ thay dependency để đi vào nhánh khó tái hiện, không thay hàm đang được kiểm hoặc expected.

Coverage dòng hiện >90% ở API/agent/launcher; nhánh tương ứng 84,62% / 81,72% / 86,73%. Không tuyên bố branch >90%, MC/DC, đủ mọi tổ hợp hay đủ native. Khi được hỏi nhánh nào chưa phủ, mở HTML/JSON của cổng Unit/Integration `RUN-COURSE-COVERAGE-20261216T185259.739106Z`, chỉ file/dòng và hai đích nhánh cụ thể rồi giải thích rủi ro. Không dùng tổng số case thay câu trả lời này.

## Tra cứu trong Excel

`CaseRationale` có lý do, lớp dữ liệu, oracle và giới hạn cho từng dòng thiết kế ở `TestCases` và `CurrentDesign`; cùng ID có thể xuất hiện ở cả hai sheet do chúng mô tả cùng case. `Source sheet` phân biệt vị trí, không tạo Case ID mới. 1.856 case kế thừa được giữ trong inventory và truy vết, không tự gán mô tả mới như đã review thủ công từng case. Các giá trị parameter rút gọn trong tên pytest cần mở source để xem giá trị Python đầy đủ và assertion.
