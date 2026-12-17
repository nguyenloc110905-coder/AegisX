# Hồ sơ kiểm thử phục vụ báo cáo

Mục tiêu theo trao đổi với người thực hiện: kiểm thử những gì có giá trị với AegisX và chọn test đặc trưng để trình bày. Không chạy theo số lượng case hoặc danh sách công cụ của dự án tham khảo.

**Bắt đầu từ [báo cáo tổng hợp mới nhất](15-BAO-CAO-TONG-HOP.md).** Có baseline, PostgreSQL thật, coverage, E2E polling và phân tích failure. Các tài liệu run minh họa cũ vẫn giữ nguyên để theo dõi lịch sử.

## Thứ tự đọc

1. [Giải thích báo cáo mẫu](00-DOC-BAO-CAO-MAU.md): quy trình, điểm nên học và điểm cần đối chiếu.
2. [Kế hoạch AegisX](01-KE-HOACH.md): phạm vi, đợt chạy, điều kiện và tiêu chí hoàn thành.
3. [Yêu cầu](02-YEU-CAU.csv) và [RTM](03-RTM.csv): truy từ mục tiêu kiểm thử tới node ID có sẵn.
4. [Kịch bản đại diện](04-KICH-BAN-DAI-DIEN.csv): 17 nhóm quản lý, gồm 12 nhóm ban đầu, system polling, hai nhóm phân tích failure và hai nhóm test độc lập; không đếm nhóm quản lý thành case thực thi.
5. [Ví dụ hộp trắng](05-HOP-TRANG.md): bảng EP/BVA, CFG và đường kiểm tra của severity.
6. [Lần chạy](06-LAN-CHAY.csv), [lỗi](07-LOI.csv), [kết quả minh họa](08-KET-QUA-DAI-DIEN.md).
7. [Danh mục đầy đủ](09-DANH-MUC-1856-CASE.csv): 1.856 case đã collect, có ID ổn định và node ID gốc.
8. [Kết quả đầy đủ theo case](16-KET-QUA-1856-CASE.csv), [hướng dẫn baseline](12-CHAY-LAI-BASELINE.md), [E2E thật](13-E2E-POLLING.md) và [phân tích FAIL](14-PHAN-TICH-FAIL.md).
9. [19 case độc lập](20-CASE-DOC-LAP.csv), [thiết kế trước chạy](21-THIET-KE-TEST-DOC-LAP.md), [kết quả từng case](22-KET-QUA-19-CASE.csv) và [phân tích kết quả mới](23-KET-QUA-TEST-DOC-LAP.md): 17 PASS, 2 FAIL, tái hiện hai lần; một candidate về duplicate accounting cần chốt hợp đồng.

CSV lưu UTF-8 BOM để mở bằng Excel. Danh mục đầy đủ chỉ xác nhận collection, không gán PASS cho các case chưa chạy. RTM chọn test đại diện, không phải tuyên bố mọi yêu cầu đã được bao phủ đầy đủ.

## Sáu điểm nên trình bày với giảng viên

| Ví dụ | Giá trị chứng minh | Kỹ thuật dễ trình bày |
|---|---|---|
| Severity tại ngưỡng 9/10, 29/30, 59/60, 79/80 | Đúng ranh giới và từ chối đầu vào sai | EP, BVA, CFG |
| Gửi Event trùng | Không nhân đôi bằng chứng | Idempotency, state |
| Mất mạng rồi phục hồi | Giữ hàng chờ và gửi lại | Chuyển trạng thái |
| Lưu journal/transaction thất bại | Không gửi dữ liệu chưa được lưu; rollback | Fault injection, tích hợp SQLite |
| CLI đọc và consent | Đọc không tạo runtime; không tự bật helper | Bảng quyết định, side effect |
| Metadata lành tính đối chứng | Không chỉ kiểm tra những đầu vào phải báo động | EP, negative, benign twin |

Các ví dụ ban đầu có fake client/transport hoặc dữ liệu tổng hợp ở những ranh giới được ghi trong kịch bản. Sau đó đã bổ sung integration PostgreSQL và system polling thật; cả hai vẫn không chứng minh native/eBPF hoặc nghiệm thu toàn bộ sản phẩm.

## Chạy lại ví dụ

Trong Ubuntu, từ gốc repo:

```bash
# Chỉ liệt kê selector, không chạy.
python3 -B kiem-thu/scripts/run_representatives.py

# Chạy 10 nhóm đã rà soát trên bản thực hành trong kiem-thu/work/linux-ready/source.
python3 -B kiem-thu/scripts/run_representatives.py --run

# Chỉ chạy nhóm severity.
python3 -B kiem-thu/scripts/run_representatives.py --scenarios SCN-06 --run
```

Cần có bản thực hành và `.venv` của từng thành phần đã chuẩn bị. Runner dùng interpreter trong bản sao, không cài dependency và không sửa mã gốc. Mỗi lần tạo thư mục bằng chứng mới trong `kiem-thu/results/`. Nếu dùng snapshot khác trong `kiem-thu/work`, truyền `--source` trỏ tới thư mục `source` đó. Dùng tài khoản Linux thường cho những run phụ thuộc quyền; ví dụ logic chọn lọc hiện chạy ở môi trường root và được ghi rõ trong kết quả.

Sau mỗi lần chạy mới cần tổng hợp JUnit vào sổ lần chạy/RTM và giữ kết quả cũ. Không sửa ô PASS thủ công để khớp một kết luận mong muốn.

Tra cứu phục vụ viết báo cáo: [nơi lưu case, kết quả và bằng chứng](17-LUU-TRU-VA-SU-DUNG-HO-SO.md); có phiếu chi tiết ba case FAIL và cách kiểm tra SHA-256 của hồ sơ.

Phần trình bày: [bản thảo chọn lọc tám ví dụ](24-NOI-DUNG-TRINH-BAY.md), [hướng dẫn chụp ảnh](25-HUONG-DAN-ANH-BAO-CAO.md) và [checklist ảnh chưa chụp](26-DANH-SACH-ANH.csv). Đây là nội dung biên soạn từ bằng chứng có sẵn, không phải lượt chạy mới.

CI/CD: [rà soát PR #1 và bằng chứng](27-RA-SOAT-PR-CI.md), [bản vá CI đề xuất](28-DE-XUAT-CI.patch). Startup bị chặn bởi thông báo billing/spending limit; kiểm tra cục bộ không đồng nghĩa GitHub pipeline đã PASS.
