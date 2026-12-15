# Kết quả bộ test độc lập: API ingestion và journal

Ngày thực hiện: 15/12/2026. Xem [thiết kế đã chốt trước khi chạy](21-THIET-KE-TEST-DOC-LAP.md), [19 phiếu thiết kế dạng CSV](20-CASE-DOC-LAP.csv) và [kết quả theo case](22-KET-QUA-19-CASE.csv).

## Phạm vi và kết quả

| Nhóm | Số case | PASS | FAIL | SKIP / ERROR |
|---|---:|---:|---:|---:|
| API qua ASGI và SQLite riêng | 11 | 9 | 2 | 0 / 0 |
| Agent journal SQLite thật | 8 | 8 | 0 | 0 / 0 |
| Tổng case mới | 19 | 17 | 2 | 0 / 0 |

Run đầu hoàn tất: `RUN-INDEPENDENT-20261215T062807.368647Z`. Hai case FAIL là `AX-API-002` và `AX-API-003`. Chúng là hai biến thể của **một finding QA-007**, không phải hai nguyên nhân lỗi độc lập.

Chạy lại nguyên bộ, giữ nguyên test, expected và catalog: `RUN-INDEPENDENT-20261215T062906.613274Z` tiếp tục **17 PASS, 2 FAIL**, cùng hai ID thất bại. SHA-256 catalog/test source của hai run khớp nhau; tổng cộng 38 lượt thực thi nhưng vẫn chỉ **19 case khác nhau**. Đây là tái hiện trên SQLite cùng môi trường, chưa chứng minh độc lập trên PostgreSQL hoặc host khác. [Metadata retest](bang-chung/RUN-INDEPENDENT-20261215T062906.613274Z/run.json), [API JUnit retest](bang-chung/RUN-INDEPENDENT-20261215T062906.613274Z/api-junit.xml), [log retest](bang-chung/RUN-INDEPENDENT-20261215T062906.613274Z/api-console.log).

Bằng chứng run đầu: [metadata](bang-chung/RUN-INDEPENDENT-20261215T062807.368647Z/run.json), [API JUnit](bang-chung/RUN-INDEPENDENT-20261215T062807.368647Z/api-junit.xml), [API log](bang-chung/RUN-INDEPENDENT-20261215T062807.368647Z/api-console.log), [agent JUnit](bang-chung/RUN-INDEPENDENT-20261215T062807.368647Z/agent-junit.xml), [agent log](bang-chung/RUN-INDEPENDENT-20261215T062807.368647Z/agent-console.log). Catalog, test source, runner và SHA-256 được giữ ngay trong thư mục bằng chứng.

Không gộp 19 case mới vào bảng kết quả 1.856 case kế thừa. Bộ kế thừa vẫn có 1.845 PASS, 3 FAIL, 8 SKIP theo lượt đầy đủ mới nhất từng thành phần; system E2E polling là một scenario riêng.

## QA-007 — Cách đếm duplicate thay đổi theo trạng thái đã lưu

Mục tiêu kiểm tra: API trả số liệu đủ cho từng phần tử trong batch hợp lệ, theo giả thuyết `accepted + duplicates = số phần tử gửi`. Giả thuyết này đã được ghi trong thiết kế trước khi chạy; tài liệu API chưa quy định rõ cách đếm UUID lặp trong cùng batch, nên finding đang ở trạng thái **OPEN_CONTRACT_REVIEW**, phân loại **RESPONSE_ACCOUNTING_CANDIDATE**.

| Case | Dữ liệu | Expected theo thiết kế | Actual | Số Event trong DB |
|---|---|---|---|---:|
| AX-API-001 — PASS đối chứng | DB rỗng; gửi `[A,A]` | accepted=1, duplicates=1 | accepted=1, duplicates=1 | 1 |
| AX-API-002 — FAIL | Đã lưu A; gửi `[A,A]` | accepted=0, duplicates=2 | accepted=0, duplicates=1 | 1 |
| AX-API-003 — FAIL | Đã lưu A; gửi `[A,A,B]` | accepted=1, duplicates=2 | accepted=1, duplicates=1 | 2 |
| AX-API-004 — PASS đối chứng | Đã lưu A; gửi `[A,B]` | accepted=1, duplicates=1 | accepted=1, duplicates=1 | 2 |

Mọi request kiểm tra trong bảng nhận HTTP 202. A/B là Event hợp lệ với UUID sinh riêng theo case; bản lặp A giữ nguyên payload. Hai FAIL đã chạy qua assertion kiểm tra số row trước khi dừng ở assertion response, nên có căn cứ nói **số Event lưu không bị nhân đôi trong các tình huống này**. Chưa có bằng chứng mất dữ liệu, vượt quyền hoặc sai Detection từ finding này.

Phân tích tĩnh hỗ trợ giải thích: [TelemetryIngestionService](../../apps/api/src/aegisx_api/services/telemetry_ingestion.py) khởi tạo `duplicates = len(existing_ids)` bằng tập UUID đã có; trong vòng lặp, chỉ tăng thêm duplicate nếu UUID chưa thuộc tập đã có từ trước. Vì vậy nhiều lần xuất hiện của A đã lưu chỉ được tính một lần. Với A chưa có, lần lặp thứ hai lại được tăng riêng. Đây là cách đếm không đồng nhất giữa hai trạng thái theo quy ước thử nghiệm.

Ảnh hưởng có thể có là báo cáo số lượng đầu vào không khớp response. Chưa chứng minh ảnh hưởng đến việc ACK hay mất Event ở agent. Mức độ đề xuất Low cho sai lệch số liệu response, cần xác nhận sau khi chốt hợp đồng.

Đề xuất xử lý, chưa thực hiện: chọn rõ duplicates là số phần tử bị bỏ qua hay số UUID phân biệt; đồng bộ tài liệu/response/test theo lựa chọn đó. Nếu chọn theo phần tử, mỗi envelope bị bỏ qua cần được đếm một lần. Sau khi được phép sửa sản phẩm, cần regression test cả UUID mới lặp, UUID cũ lặp, batch trộn và retry, rồi kiểm tra PostgreSQL thực. Hiện chưa sửa implementation hoặc expected.

## Các PASS có giá trị trình bày

- Token thiếu, sai hoặc bị sửa: đều 401, không lưu Event.
- Batch rỗng và vượt limit=3: đều 422, không ghi dữ liệu; đúng limit nhận đủ ba Event.
- Batch có một PID âm: từ chối toàn request, không lưu Event tốt đi kèm; retry riêng Event tốt được nhận như Event mới.
- Journal đóng/mở rồi replay: giữ nguyên sequence, payload, hash và trạng thái PENDING/ACKED/QUARANTINED.
- Chèn Event mới rồi gặp UUID xung đột trong cùng batch: rollback phần chèn mới, dữ liệu cũ còn nguyên.
- Đầy backlog gồm PENDING và QUARANTINED: từ chối Event thứ ba, giữ hai Event được bảo vệ.
- Ba kiểu corruption fixture: verify nhận diện đúng identity/size/hash sai. Đây là PASS của chức năng phát hiện, không phải FAIL của sản phẩm.

## Lỗi công cụ trước khi chạy

`RUN-INDEPENDENT-20261215T062732.819476Z` dừng ở bước sao lưu test source do `shutil.copytree` sao chép metadata file sang DrvFS gây `Operation not permitted`. Chưa thực thi test nào; không tính là 19 FAIL hay thêm lỗi sản phẩm. Finding `ENV-008` ghi nhận việc sửa runner để sao chép nội dung file, không chuyển quyền/metadata qua biên filesystem. Run sau hoàn tất, giữ nguyên test và expected. Hồ sơ setup được ghi nhận hồi cứu từ lỗi quan sát ở phiên làm việc, không có JUnit vì pytest chưa chạy.

## Giới hạn kết luận

Kết quả chỉ xác nhận các dữ liệu và điều kiện của đợt này. Không có coverage mới, PostgreSQL mới, TCP E2E, stress/concurrency, abrupt crash hoặc native/eBPF. Các loại kiểm thử đã chạy trước đó phải trích đúng run của chúng. Thời gian pytest là thời gian test, không phải SLA API. Hash mã gốc và snapshot được runner xác minh trước/sau.

Để trình bày ngắn với giảng viên, dùng cặp AX-API-001/002: cùng `[A,A]`, thay trạng thái DB, đối chiếu expected/actual rồi xem số row và log. Tiếp đó dùng AX-AG-004 hoặc AX-AG-005 làm ví dụ hệ thống bảo toàn evidence khi gặp lỗi. Kết luận có cả PASS, FAIL và phân tích nguyên nhân/giới hạn, thay vì chỉ ảnh tổng số test.
