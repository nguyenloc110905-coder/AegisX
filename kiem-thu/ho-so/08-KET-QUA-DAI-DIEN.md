# Kết quả kiểm thử đại diện đã thực hiện

Run ID: `RUN-REP-20261214T150859.149413Z`. Thời gian bắt đầu: 14/12/2026 15:08:59 UTC, tương ứng 22:08:59 UTC+7. Commit: `fc2c43f98ed027cc354e995fa9657bedc85e0652`.

## Kết quả

| Thành phần | Đã chạy | PASS | FAIL | SKIP | ERROR |
|---|---:|---:|---:|---:|---:|
| API | 45 | 45 | 0 | 0 | 0 |
| Agent | 4 | 4 | 0 | 0 | 0 |
| Launcher | 9 | 9 | 0 | 0 | 0 |
| Tổng case duy nhất trong run | **58** | **58** | **0** | **0** | **0** |

10 nhóm SCN-01..SCN-10 có kết quả PASS trong phạm vi test đã chọn. SCN-11 (PostgreSQL thật) và SCN-12 (native/hiệu năng) chưa chạy. Việc tìm được một test cho yêu cầu không tự chứng minh đã kiểm thử mọi tình huống của yêu cầu đó.

Trước run này đã chạy riêng 23 case severity và cũng PASS. Cả 23 case đó được chạy lại trong run 58 case; **không cộng 23 + 58 thành 81 case duy nhất**. Có 81 lượt thực thi qua hai lần, tương ứng 58 case duy nhất.

## Bằng chứng

- [Metadata và câu lệnh](bang-chung/RUN-REP-20261214T150859.149413Z/run.json).
- [JUnit API](bang-chung/RUN-REP-20261214T150859.149413Z/api-junit.xml), [log API](bang-chung/RUN-REP-20261214T150859.149413Z/api-console.log).
- [JUnit agent](bang-chung/RUN-REP-20261214T150859.149413Z/agent-junit.xml), [log agent](bang-chung/RUN-REP-20261214T150859.149413Z/agent-console.log).
- [JUnit launcher](bang-chung/RUN-REP-20261214T150859.149413Z/launcher-junit.xml), [log launcher](bang-chung/RUN-REP-20261214T150859.149413Z/launcher-console.log).
- [Kết quả từng case](10-KET-QUA-TUNG-CASE.csv), [sổ lần chạy](06-LAN-CHAY.csv), [tổng hợp kèm hash artifact](ket-qua-dai-dien.json).

## Cách giải thích khi báo cáo

1. **Severity:** chỉ ra ngưỡng 9/10 và 79/80, sau đó mở bảng hợp đồng, CFG và log test. Nói rõ sai kiểu hoặc ngoài miền phải bị từ chối.
2. **Idempotency:** cùng Event được gửi lại phải không sinh bản ghi trùng. Bằng chứng hiện là API trong tiến trình với SQLite, chưa phải cạnh tranh PostgreSQL thật.
3. **Mất mạng:** FakeClient lần đầu ném lỗi, journal giữ hàng chờ; lần sau phục hồi thì gửi lại. Không nói đã rút dây mạng hoặc thử lỗi đường truyền thật.
4. **Bảo toàn dữ liệu:** lưu local thất bại thì không gửi; lỗi transition SQLite phải rollback. Đây là nguyên tắc evidence-first của AegisX.
5. **CLI/consent:** monkeypatch làm test thất bại nếu lệnh đọc tạo runtime/lock; fake installer xác nhận lựa chọn trống/cancel/polling không cài helper.
6. **Đối chứng lành tính:** metadata tương tự nhưng thiếu hành vi mục tiêu không khớp rule tương ứng. Không thực thi các chuỗi command trong fixture; không suy ra false-positive rate ngoài thực tế.

Có thể trình bày theo chuỗi **yêu cầu → kỹ thuật thiết kế → dữ liệu/fixture → kỳ vọng → lệnh chạy → bằng chứng → giới hạn**, thay vì chỉ chụp màn hình dòng PASS.

## Phạm vi kết luận

Môi trường Ubuntu-24.04 WSL2, Python 3.12.3, snapshot riêng, dependency theo lock đã chuẩn bị; tài khoản thực thi là root. Các test chọn lọc có fake client/transport hoặc SQLite tạm, không kiểm chứng hành vi quyền của user thường. Đây là run minh họa có giới hạn, không dùng thay cho baseline toàn bộ hoặc nghiệm thu triển khai.

Chưa đo coverage trong run này. Chưa kiểm chứng PostgreSQL thật, helper kernel/eBPF, service dài hạn, end-to-end đầy đủ hoặc hiệu năng. Sổ lỗi hiện chưa có bản ghi vì run này không có test fail; điều đó không có nghĩa dự án không còn lỗi.

Đã xác minh SHA-256 của toàn bộ 495 tệp gốc trước và sau run: giữ nguyên. Không sửa source, test gốc hoặc dependency gốc.
