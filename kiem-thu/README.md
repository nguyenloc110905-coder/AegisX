# Không gian kiểm thử AegisX

**Đợt chốt kỹ thuật 18/12/2026:** bắt đầu từ [bàn giao hiện tại](mon-hoc/BAN-GIAO.md), [kết quả và giới hạn](mon-hoc/KET-QUA-CHOT-KY-THUAT.md), [lệnh chạy lại theo tầng/checkout sạch](mon-hoc/CHAY-LAI-DOT-HOAN-THIEN.md) và [Excel](mon-hoc/AEGISX-TEST-MANAGEMENT.xlsx). Regression candidate **1.848 PASS/8 SKIP**, bộ bổ sung/độc lập **336 PASS**; tổng duy nhất **2.184 PASS/8 SKIP**. Coverage Unit/Integration statement và tổng hợp **>90% ở từng package** trước Postman Desktop **10 request/19 assertion PASS**, sau đó CLI/E2E và k6 smoke/load PASS. Nhánh riêng chưa >90%; native nằm ngoài phạm vi. Candidate dùng patch/manifest riêng, không phải source main nguyên trạng. PDF/slide/demo plan giữ nguyên theo yêu cầu; hồ sơ baseline cũ bên dưới là lịch sử.

Thư mục riêng phục vụ nghiên cứu và báo cáo kiểm thử phần mềm. Toàn bộ mã nguồn, test, cấu hình và tài liệu có sẵn được giữ nguyên. Chỉ bổ sung nội dung trong `kiem-thu/`.

## Bắt đầu

1. Đọc [danh mục kế thừa](KE-THUA.md) để hiểu dự án đã có gì.
2. Làm theo [hướng dẫn WSL2](WSL2.md) để mở Ubuntu và chuẩn bị môi trường.
3. Dùng `python3 kiem-thu/scripts/workspace.py verify` để đối chiếu mã gốc với baseline.
4. Tạo bản sao thực hành bằng lệnh `prepare` trong hướng dẫn. Mọi dependency, cache và kết quả chạy test nằm ở bản sao, tách khỏi mã gốc.
5. Khi bắt đầu chạy kiểm thử, ghi nhận theo [mẫu báo cáo](BAO-CAO.md).

## Hướng đi cho báo cáo học phần

Đọc [hồ sơ kiểm thử](ho-so/README.md) để xem phân tích báo cáo tham khảo, kế hoạch, ma trận yêu cầu–test, danh mục 1.856 case kế thừa và các ví dụ đặc trưng dành cho AegisX. Ưu tiên bằng chứng cho các hành vi quan trọng trước khi bổ sung test mới.

**Cập nhật 15/12/2026:** đã chạy baseline bằng user Linux thường, API với PostgreSQL 17, đo coverage dòng/nhánh và kiểm thử đầu cuối polling có phục hồi kết nối. [Báo cáo tổng hợp](ho-so/15-BAO-CAO-TONG-HOP.md) ghi **1.845 PASS, 3 FAIL, 8 SKIP** theo lượt đầy đủ gần nhất của từng thành phần, không đếm trùng giữa các run. System scenario polling thật PASS được ghi riêng ngoài 1.856 case pytest.

Xem [phân tích FAIL](ho-so/14-PHAN-TICH-FAIL.md) và [kết quả từng case](ho-so/16-KET-QUA-1856-CASE.csv). Chưa sửa source/test gốc để làm các case FAIL đạt.

**Bộ test độc lập mới:** [19 case thiết kế riêng](ho-so/20-CASE-DOC-LAP.csv), [kết quả từng case](ho-so/22-KET-QUA-19-CASE.csv) và [phân tích 17 PASS, 2 FAIL](ho-so/23-KET-QUA-TEST-DOC-LAP.md). Hai lần chạy giữ nguyên test cho cùng kết quả; hai FAIL liên quan một candidate về duplicate accounting, cần chốt hợp đồng API. Test thực thi đặt trong `tests-independent/`, chạy bằng `scripts/run_independent.py`; bằng chứng tự lưu vào `ho-so/bang-chung/<Run ID>/`.

## Nội dung

| Đường dẫn | Mục đích |
|---|---|
| `baseline/source-manifest.json` | Commit, trạng thái Git ban đầu, SHA-256 bản Windows, Git thô và bản sao Linux |
| `baseline/testing-inventory.csv` | Danh mục test, fixture, script, tài liệu và cấu hình kiểm thử được kế thừa |
| `scripts/workspace.py` | Kiểm tra mã gốc, tạo bản sao thực hành, chạy lại test launcher/API/agent và lưu bằng chứng |
| `work/` | Vùng thực hành phát sinh, được bỏ qua bởi Git |
| `results/` | Vùng kết quả nếu bạn muốn lưu thủ công, được bỏ qua bởi Git |

Baseline ghi riêng nội dung tệp Windows, nội dung Git và bản Linux, không tự cập nhật sau khi chạy test. Bản thực hành lấy từ đúng commit bằng `git archive`, rồi chuẩn hóa CRLF thành LF cho tệp UTF-8 chỉ trong bản sao; Git gốc cũng có shell script CRLF. Không chuyển đổi tệp gốc. Thư mục mới không nằm trong baseline của mã gốc. Inventory ban đầu đếm **tệp**; danh mục trong hồ sơ đếm pytest node ID sau tham số hóa.

Đã chuyển từ chuẩn bị sang xây dựng hồ sơ và chạy ví dụ đặc trưng kế thừa. Xem trạng thái thực tế trong hồ sơ, không suy ra PASS từ collection. Chưa sửa source/test gốc và chưa kết luận chất lượng toàn hệ thống. Kết quả cũ được giữ riêng theo từng lần chạy.

Tra cứu phục vụ viết báo cáo: [nơi lưu case, kết quả và bằng chứng](ho-so/17-LUU-TRU-VA-SU-DUNG-HO-SO.md); có phiếu chi tiết ba case FAIL và cách kiểm tra SHA-256 của hồ sơ.

Để viết báo cáo và chuẩn bị ảnh: [bản thảo trình bày](ho-so/24-NOI-DUNG-TRINH-BAY.md), [hướng dẫn ảnh](ho-so/25-HUONG-DAN-ANH-BAO-CAO.md), [checklist ảnh](ho-so/26-DANH-SACH-ANH.csv).
