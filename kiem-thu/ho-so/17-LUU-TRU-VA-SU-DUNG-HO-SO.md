# Lưu test case, kết quả và bằng chứng để viết báo cáo

Cập nhật 15/12/2026. Mọi bổ sung nằm trong `kiem-thu/`; không sửa mã nguồn hoặc test gốc.

## Bắt đầu tra cứu ở đâu?

| Bạn cần tìm | Hồ sơ | Cách sử dụng |
|---|---|---|
| Toàn bộ 1.856 case kế thừa | [09-DANH-MUC-1856-CASE.csv](09-DANH-MUC-1856-CASE.csv) | Lọc `suite`, tìm `test_id` hoặc `nodeid`; đây là danh mục, không phải kết quả chạy |
| PASS/FAIL/SKIP của từng case | [16-KET-QUA-1856-CASE.csv](16-KET-QUA-1856-CASE.csv) | Lọc `full_run_result`; đọc `full_run_id`, thông báo và cột tái hiện riêng |
| Ba case FAIL để trình bày | [18-PHIEU-CASE-FAIL.md](18-PHIEU-CASE-FAIL.md), [19-CASE-FAIL.csv](19-CASE-FAIL.csv) | Có đầu vào, bước chạy, expected/actual, phân loại và đường dẫn bằng chứng |
| Yêu cầu nào được kiểm tra | [02-YEU-CAU.csv](02-YEU-CAU.csv), [03-RTM.csv](03-RTM.csv) | Nối yêu cầu → test → kết quả → finding; yêu cầu đang được suy ra từ dự án |
| Lịch sử chạy | [06-LAN-CHAY.csv](06-LAN-CHAY.csv) | Phân biệt chạy đầy đủ, chọn lọc, tái hiện và lỗi thiết lập |
| Sổ lỗi và trạng thái xử lý | [07-LOI.csv](07-LOI.csv), [14-PHAN-TICH-FAIL.md](14-PHAN-TICH-FAIL.md), [kết quả độc lập](23-KET-QUA-TEST-DOC-LAP.md) | Có tám finding, gồm cả môi trường/công cụ và candidate cần chốt hợp đồng; không đồng nghĩa tám lỗi sản phẩm |
| Log/JUnit/coverage gốc của lần chạy | [bang-chung/](bang-chung/) | Mở thư mục trùng Run ID; JUnit ghi từng verdict, log chứa assertion/traceback, metadata ghi điều kiện chạy |
| System E2E ngoài bộ pytest | [11-CASE-HE-THONG.csv](11-CASE-HE-THONG.csv), [13-E2E-POLLING.md](13-E2E-POLLING.md) | Một scenario riêng; không cộng số Event vào số test case |
| Nội dung tổng hợp để viết báo cáo | [15-BAO-CAO-TONG-HOP.md](15-BAO-CAO-TONG-HOP.md) | Số liệu, coverage, giới hạn và kết luận có căn cứ |
| Case mới do mình thiết kế | [20-CASE-DOC-LAP.csv](20-CASE-DOC-LAP.csv), [thiết kế](21-THIET-KE-TEST-DOC-LAP.md) | 19 case độc lập có dữ liệu, bước, expected và cơ sở oracle trước chạy |
| Kết quả case mới | [22-KET-QUA-19-CASE.csv](22-KET-QUA-19-CASE.csv), [phân tích](23-KET-QUA-TEST-DOC-LAP.md) | 17 PASS, 2 FAIL, tái hiện cùng kết quả; lưu riêng khỏi 1.856 case kế thừa |

Ví dụ: lọc `FAIL` trong tệp 16 → lấy `test_id` → tìm trong tệp 19 → mở log/JUnit theo Run ID → đối chiếu finding trong tệp 07. CSV dùng UTF-8 BOM, có thể mở bằng Excel; giữ CSV gốc, lưu bản Excel ghi chú riêng nếu cần.

## Có case FAIL không?

Có: tổng hợp lượt đầy đủ mới nhất của từng thành phần có **1.845 PASS, 3 FAIL, 8 SKIP trên 1.856 case**. Đây không phải một lượt chạy chung. Ba FAIL thuộc API PostgreSQL; lần tái hiện riêng cho kết quả hai FAIL và một PASS, được lưu riêng, không thay kết quả lịch sử.

Đợt test độc lập bổ sung có **17 PASS, 2 FAIL trên 19 case**, lặp lại cùng kết quả ở hai run. Hai FAIL mới thuộc một candidate về số đếm duplicate; đọc QA-007 trong tệp 23 để phân biệt giả thuyết hợp đồng response với lỗi mất dữ liệu đã xác nhận. Phiếu ba FAIL cũ vẫn ở tệp 18/19, không bị ghi đè bởi bộ test mới.

FAIL là một kết quả kiểm thử cần điều tra. Hai case severity hiện chỉ xác nhận mâu thuẫn kỳ vọng giữa các test và policy; chưa đủ căn cứ gọi là hai lỗi sản phẩm. Timeout CLI đã xuất hiện ở suite đầy đủ nhưng chưa tái hiện trong lần chạy riêng. Khi trình bày với giảng viên, cần phân biệt ba điều này.

Đầu vào không hợp lệ được hệ thống từ chối đúng yêu cầu là **negative test PASS**. Một thí nghiệm ngắt API rồi khôi phục đúng cũng là PASS. Không đổi nhãn những trường hợp đó thành FAIL để đáp ứng số lượng; nếu học phần cần lỗi sản phẩm đã xác nhận, bước tiếp theo là khảo sát rủi ro và bổ sung test độc lập theo đặc tả, rồi báo cáo kết quả thực tế.

## Hai vùng lưu trữ

- `results/<Run ID>/`: đầu ra làm việc của runner, Git bỏ qua; có HTML coverage để xem trên máy. Không dùng đây làm nơi lưu duy nhất để nộp bài.
- `ho-so/bang-chung/<Run ID>/`: bằng chứng đã chọn lưu lâu dài cùng hồ sơ. Hiện có log, JUnit, metadata và coverage JSON/XML theo từng run. Thư mục này không bị `.gitignore` loại trừ, nhưng **chưa có nghĩa đã commit hoặc sao lưu ra ngoài máy**.

`work/` chứa môi trường, bản sao và thông tin kết nối riêng; không đưa vào gói nộp bài. Code test thực thi vẫn nằm ở các đường dẫn gốc ghi trong `nodeid`; phiếu case mô tả cách kiểm tra và trỏ tới code, không sao chép một bản test mới để đếm thêm.

## Quy trình cho một lượt chạy tiếp theo

1. Xác minh source bằng `python -B kiem-thu/scripts/workspace.py verify` và chuẩn bị môi trường theo [runbook](12-CHAY-LAI-BASELINE.md).
2. Xác định requirement, test ID, điều kiện ban đầu, dữ liệu, bước và expected trước khi chạy. Test mới chỉ đặt trong `kiem-thu/`, chạy đối với snapshot.
3. Runner tạo Run ID mới trong `results/`; giữ JUnit, console log, metadata môi trường và exit code. Chụp ảnh màn hình nếu cần trình bày, nhưng ảnh không thay thế log/JUnit.
4. Với baseline/PG, dùng `python -B kiem-thu/scripts/summarize_baseline.py TEN_RUN_ID` để lưu bằng chứng và sổ chạy. Với E2E/tái hiện, giữ đúng định dạng của runner tương ứng; không đưa chúng vào bộ tổng hợp baseline.
   Bộ độc lập dùng `run_independent.py`: tự sao lưu từng run vào `ho-so/bang-chung/`, kèm source test/catalog tại thời điểm chạy. Không đưa `RUN-INDEPENDENT-*` vào `summarize_baseline.py`; các bảng RTM/sổ lần chạy/tệp 22 cần cập nhật sau khi kiểm tra bằng chứng của run mới.
5. Cập nhật RTM, finding và bảng kết quả tổng hợp theo phạm vi thực sự đã chạy. Không thay FAIL cũ bằng PASS của lượt mới; ghi thêm retest Run ID. Tệp 16 là ảnh tổng hợp hiện tại, không tự cập nhật sau mọi lệnh chạy.
6. Kiểm tra liên kết, số lượng và hash. Sao lưu `kiem-thu/ho-so/`, `kiem-thu/baseline/`, `kiem-thu/scripts/`, các hướng dẫn và `requirements-measurement.txt` sang nơi bạn quản lý. Để tái tạo snapshot cũng cần giữ repo/commit gốc được ghi trong manifest; gói hồ sơ đơn thuần không chứa toàn bộ dependency.

## Kiểm tra bằng chứng có bị sửa không

Từ gốc repo, trên Windows:

```powershell
python -B kiem-thu/scripts/seal_evidence.py create
```

Lệnh chỉ đọc hồ sơ và tạo tệp `baseline/evidence-manifest-<UTC>.json` mới, chứa đường dẫn, kích thước và SHA-256 của từng tệp trong `ho-so/`. Giữ manifest đó cùng bản sao lưu. Để kiểm tra sau này, thay tên mẫu bằng tên vừa được in ra:

```powershell
python -B kiem-thu/scripts/seal_evidence.py verify kiem-thu/baseline/evidence-manifest-TEN_THOI_DIEM.json
```

Mã thoát 0: các tệp được liệt kê còn khớp. Mã 1: thiếu tệp hoặc nội dung thay đổi. Tệp mới thêm sau khi lập manifest chưa thuộc phạm vi kiểm tra đó; sau một đợt cập nhật có chủ đích hãy tạo manifest mới, giữ bản cũ cùng bản hồ sơ cũ. Hash hỗ trợ phát hiện thay đổi so với bản đã giữ, không phải chữ ký số, chứng minh tác giả hay sao lưu tự động. Công cụ không chạy test hoặc biến kết quả kiểm tra hash thành PASS của sản phẩm.

## Chuẩn bị nội dung và ảnh cho báo cáo

Dùng [bản thảo tám ví dụ](24-NOI-DUNG-TRINH-BAY.md) làm phần thuyết minh; theo [hướng dẫn ảnh](25-HUONG-DAN-ANH-BAO-CAO.md) và cập nhật [checklist](26-DANH-SACH-ANH.csv) khi có file thật. Hiện checklist ghi CHUA_CHUP. Mỗi ảnh trích log phải ghi đúng nguồn/Run ID; chạy lại tạo Run ID mới.

## Bằng chứng CI/CD

[Rà soát PR CI #1](27-RA-SOAT-PR-CI.md) lưu riêng workflow, JUnit automation, static-check log và phản hồi GitHub. Đây là PR trên nhánh khác, không thay thế kết quả baseline main. Job GitHub hiện chưa khởi động do thông báo billing/spending limit; không ghi CI PASS dựa vào kết quả cục bộ.
