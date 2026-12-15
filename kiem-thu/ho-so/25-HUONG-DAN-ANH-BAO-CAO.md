# Chuẩn bị ảnh kết quả cho báo cáo

Đã có log/JUnit/metadata; **chưa chụp ảnh màn hình trong đợt này**. [26-DANH-SACH-ANH.csv](26-DANH-SACH-ANH.csv) là checklist, không phải bằng chứng ảnh đã tồn tại.

## Hai cách lấy ảnh hợp lệ

**Trích log đã lưu:** mở file console log bằng VS Code, chụp vùng cần trình bày. Ghi chú “trích log của lượt chạy <Run ID>”. Cách này không chạy lại test và không tạo kết quả mới. Ảnh phải giữ được tên file/Run ID hoặc chú thích liên kết rõ đến file đó.

**Chạy lại để chụp terminal:** mở terminal VS Code với Ubuntu/user kiểm thử rồi chạy runner. Runner hiện lưu output pytest vào log, terminal chỉ in kiểm tra hash và tổng kết. Vì vậy có thể chụp tổng kết terminal, sau đó mở log của **Run ID mới** để chụp từng case. Không gắn ảnh lượt mới vào Run ID cũ.

```powershell
# Trong terminal PowerShell của VS Code, từ thư mục dự án.
wsl -d Ubuntu-24.04 -u aegisx-test -- python3 -B /mnt/d/IT/ITCLASS/KTPM/BTL/AegisX/kiem-thu/scripts/run_independent.py
```

Exit code 1 có thể là kết quả test FAIL bình thường; đọc run.json và JUnit để phân biệt lỗi công cụ. Không chạy lại toàn bộ baseline/PostgreSQL chỉ để có ảnh nếu bằng chứng cũ đã đủ. Không cần cài lại môi trường để mở log.

## Danh sách ảnh tối thiểu

| ID | Nội dung | Nguồn đã có | Điều cần đọc được |
|---|---|---|---|
| IMG-01 | Môi trường của lượt chạy | run.json của bộ độc lập đầu | Run ID, UID, platform, source/commit; đây là metadata lượt chạy |
| IMG-02 | Tổng kết API và agent | Hai console log của bộ độc lập đầu | API 2 failed/9 passed; agent 8 passed; tổng hai suite là 17 PASS/2 FAIL |
| IMG-03 | PASS/FAIL duplicate đối chứng | API log của bộ độc lập đầu | AX-API-001 PASS; AX-API-002 FAIL; expected/actual 2 và 1 duplicates |
| IMG-04 | Journal bảo toàn khi lỗi | Agent log của bộ độc lập đầu; source test cạnh bên nếu cần | AX-AG-004 và AX-AG-005 PASS; phần source là thiết kế, không phải output assertion |
| IMG-05 | Chạy lại | API log của bộ độc lập retest | Cùng hai case FAIL; Run ID khác; expected không thay đổi |
| IMG-06 | Coverage | HTML API coverage của lượt PG | Phạm vi src, dòng/nhánh; chú thích rõ không phải coverage của 19 case mới |
| IMG-07 | E2E outage/recovery | run.json của lượt E2E và bảng trong tài liệu 13 | Các giai đoạn và kết quả; ảnh bảng tài liệu là tóm tắt, không gọi là output terminal |

IMG-02 có thể gồm hai ảnh con vì hai suite có log riêng. Nếu chỉ chụp API `2 failed, 9 passed` thì không chú thích đó là tổng toàn bộ 19 case. Trên IMG-06, giá trị tổng của HTML coverage.py có thể kết hợp statement và branch; bảng riêng line/branch trong báo cáo là phép tính từ JSON. Không đổi nhãn con số tổng thành line coverage.

## Mở log trong VS Code

Từ Explorer mở thư mục `kiem-thu/ho-so/bang-chung/`, chọn đúng Run ID. Với lượt đầu bộ độc lập:

- `RUN-INDEPENDENT-20261215T062807.368647Z/api-console.log`
- `RUN-INDEPENDENT-20261215T062807.368647Z/agent-console.log`

Dùng Ctrl+F tìm `AX-API-002`, `FAILURES` hoặc `short test summary`. Với agent tìm `AX-AG-004`. Retest dùng thư mục `RUN-INDEPENDENT-20261215T062906.613274Z`.

Nếu muốn hiển thị log trong PowerShell để chụp, đây là **đọc kết quả đã lưu**, không chạy lại pytest:

```powershell
Get-Content -Encoding UTF8 kiem-thu/ho-so/bang-chung/RUN-INDEPENDENT-20261215T062807.368647Z/api-console.log -Tail 55
Get-Content -Encoding UTF8 kiem-thu/ho-so/bang-chung/RUN-INDEPENDENT-20261215T062807.368647Z/agent-console.log -Tail 20
```

## Lưu và chú thích ảnh

Dùng Snipping Tool trên Windows hoặc công cụ chụp màn hình bạn đang dùng. Tạo thư mục `anh/` trong thư mục bằng chứng của đúng run rồi lưu PNG; tên dự kiến có trong checklist. Chỉ cập nhật `status=DA_CHUP` khi file thật đã tồn tại và đọc rõ. Nếu một ảnh dùng nhiều nguồn, ghi đường dẫn từng nguồn; không ghép thành một ảnh terminal giả.

Ví dụ chú thích IMG-03:

> Hình X. Trích log lượt RUN-INDEPENDENT-20261215T062807.368647Z. Case AX-API-002 thất bại theo quy ước đếm từng phần tử: kỳ vọng duplicates=2, thực tế duplicates=1; database vẫn có một Event. Finding QA-007 đang chờ xác nhận hợp đồng API.

Ví dụ chú thích IMG-04:

> Hình Y. Hai case journal AX-AG-004/005 PASS trong lượt RUN-INDEPENDENT-20261215T062807.368647Z, kiểm tra rollback batch xung đột và bảo toàn PENDING/QUARANTINED khi backlog đầy. Log thể hiện verdict; chi tiết kiểm tra nằm trong source test và JUnit cùng lượt.

Sau khi thêm ảnh hoặc hoàn thiện hồ sơ, tạo **manifest SHA-256 mới** bằng `seal_evidence.py create`, giữ manifest cũ cùng phiên bản hồ sơ cũ. Không sửa file log/JUnit để làm ảnh gọn hơn; chỉ chọn vùng chụp dễ đọc. Không đưa URL database, token hoặc credential trong `work/` vào ảnh.

## Việc còn lại trước khi nộp

- Chụp ảnh thật, cập nhật checklist và chèn ảnh vào Word với số hình/chú thích.
- Bổ sung thông tin cá nhân và định dạng theo yêu cầu giảng viên.
- Kiểm tra các bảng dùng đúng tổng từng phạm vi và không coi SKIP là PASS.
- Giữ trạng thái mở của QA-004/005/007 và OBS-006 nếu chưa có bằng chứng/hợp đồng mới.
- Nộp kèm danh mục case, kết quả và bằng chứng cần thiết; ảnh không thay thế toàn bộ hồ sơ thực thi.
