# Thiết kế đợt kiểm thử độc lập

Thiết kế ngày 15/12/2026, xác định dữ liệu và expected trước khi chạy. Danh mục [20-CASE-DOC-LAP.csv](20-CASE-DOC-LAP.csv) có **19 case mới**, tách khỏi 1.856 case kế thừa. Test được viết trong `kiem-thu/tests-independent/`; không import test/fixture gốc và không thay implementation hoặc dependency gốc.

## Mục tiêu và cơ sở expected

| Nhóm | Case | Kỹ thuật và mục tiêu | Cơ sở |
|---|---|---|---|
| Đếm duplicate khi retry | AX-API-001..004 | EP, replay, invariant; phân biệt UUID mới/cũ và lặp trong batch | [API](../../docs/api.md) mô tả accepted/duplicates và idempotency. Quy ước đếm từng phần tử là giả thuyết hợp đồng cần xác nhận |
| Token | AX-API-005..007 | Negative; thiếu/sai/sửa token không ghi Event | Tài liệu yêu cầu device bearer token; thiết kế chốt 401 và DB không đổi |
| Giới hạn batch | AX-API-008..010 | BVA với limit=3: 0,3,4 phần tử | API yêu cầu batch không rỗng, bounded theo active limit, oversized trả 422 |
| Một Event sai trong batch | AX-API-011 | Request validation, kiểm tra không ghi dở; retry Event tốt | Typed batch; expectation nguyên khối được ghi rõ trong thiết kế |
| Replay qua đóng/mở DB | AX-AG-001..003 | State transition ở PENDING/ACKED/QUARANTINED | [Local-first delivery](../../docs/agent.md) giữ journal, UUID và delivery state |
| Batch xung đột UUID | AX-AG-004 | Chèn Event mới rồi gặp payload xung đột; kiểm tra rollback | Immutable UUID; kiểm tra tính nguyên khối ở API enqueue |
| Backlog đầy | AX-AG-005 | Limit=2, giữ cả PENDING và QUARANTINED khi thêm Event thứ ba | Không xóa evidence được bảo vệ để nhận batch mới |
| Corruption | AX-AG-006..008 | Sửa một trường hash/size/identity trong SQLite fixture; verify phải phát hiện | [local-verify](../../docs/aegisx-cli-manual.md) kiểm tra UUID, canonical size và SHA-256 |

RQ-14 và RQ-15 được bổ sung vào [sổ yêu cầu](02-YEU-CAU.csv). Các yêu cầu vẫn là hợp đồng kiểm thử suy ra từ tài liệu dự án; không coi là đặc tả nghiệp vụ do giảng viên hay khách hàng phê duyệt.

## Giả thuyết đếm duplicate cần xem xét

Đặt `N` là số phần tử trong request, kể cả UUID lặp. Thiết kế này đề xuất `accepted + duplicates = N` khi mọi Event hợp lệ và server trả 202.

- DB rỗng, `[A,A]`: kỳ vọng accepted=1, duplicates=1.
- Đã lưu A, gửi `[A,A]`: kỳ vọng accepted=0, duplicates=2.
- Đã lưu A, gửi `[A,A,B]`: kỳ vọng accepted=1, duplicates=2.
- Đã lưu A, gửi `[A,B]`: kỳ vọng accepted=1, duplicates=1.

Oracle là bảng dữ liệu trên, không gọi lại thuật toán implementation để tính expected. Hai case đầu tạo cặp đối chiếu cùng request ở trạng thái DB khác nhau. Nếu số đếm thiếu, phải phân biệt **sai/không nhất quán số liệu response** với **mất hoặc nhân đôi Event**. Test đọc số row trước assertion response để có bằng chứng độc lập về persistence.

Tài liệu chưa nói rõ duplicates được tính theo số phần tử hay số UUID phân biệt. FAIL theo giả thuyết này phải ghi nhãn candidate cần xác nhận contract; không tự gọi là lỗi sản phẩm đã chốt. Không đổi expected sau khi thấy kết quả chỉ để làm xanh hoặc đỏ.

## Môi trường và giới hạn

- Linux snapshot commit được ghi trong run.json; chạy bằng UID 1000 và interpreter của từng venv API/agent đã có sẵn.
- API: HTTPX ASGITransport và SQLite riêng cho từng case. Không có mạng TCP, PostgreSQL, migration PostgreSQL hay concurrency nhiều request trong đợt này.
- Agent: SQLite thật trên filesystem Linux, Event tổng hợp, clock cố định để lặp lại; SQL fault injection chỉ sửa database tạm của từng case.
- Đóng/mở journal là đóng kết nối bình thường, không phải kill tiến trình, mất điện hoặc filesystem crash.
- Verify phát hiện corruption được tiêm vào fixture là kết quả PASS. Checksum không chứng minh chống kẻ có quyền sửa DB và tính lại hash.
- Không đo coverage hay SLA trong đợt này; không chạy native/eBPF, không thực thi đường dẫn fixture hoặc hành vi mã độc.

## Chạy và lưu bằng chứng

Từ PowerShell, sử dụng Ubuntu và tài khoản đã chuẩn bị:

```powershell
wsl -d Ubuntu-24.04 -u aegisx-test -- python3 -B /mnt/d/IT/ITCLASS/KTPM/BTL/AegisX/kiem-thu/scripts/run_independent.py
```

Runner kiểm tra hash mã gốc/snapshot trước và sau; sao chép test mới vào vùng Linux `independent-runs/<Run ID>/tests` bên ngoài snapshot; chạy hai suite với cấu hình riêng. Test source, catalog và runner được lưu cùng JUnit/log/run.json/case-results.csv/artifact-hashes.json trong `results/<Run ID>/`, rồi sao lưu vào `ho-so/bang-chung/<Run ID>/`.

Mỗi JUnit case có property `case_id` nối với catalog. Chỉ nhận đợt đầy đủ khi đủ đúng 19 ID, không trùng/thiếu và không lỗi collection. Exit 0: mọi case PASS; exit 1: có FAIL/ERROR; exit 2: runner ghi nhận lỗi hạ tầng/collection hoặc không khớp catalog. Không gộp kết quả mới vào bảng 1.856 case. Nếu thay thiết kế sau này, lần chạy cũ vẫn giữ catalog và source ở thời điểm thực thi.

Kết quả thực tế sẽ được ghi riêng sau khi chạy; tài liệu thiết kế này không tự gán PASS/FAIL cho case chưa thực thi.
