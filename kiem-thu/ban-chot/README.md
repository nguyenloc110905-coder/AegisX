# Bằng chứng phục vụ bản chốt

Bản chốt không chạy lại test hoặc ghi đè kết quả cũ. Các file được đưa vào Git giữ nguyên byte; xem [frozen-files.json](frozen-files.json) để đối chiếu SHA-256.

## Mở ngay khi báo cáo

[Trang minh chứng](../../slide-aegisx/MINH-CHUNG.html) nối tới strict gate, coverage HTML/JSON, CSV từng ca và chu kỳ lỗi QA-007/QA-008. Repo giữ sẵn sáu `run.json`, JUnit và log của lượt Python cuối; JUnit trước/sau của các lỗi; kết quả Rust; báo cáo native; metadata và manifest gốc. Các đường dẫn vẫn giống đường dẫn trong Word/slide.

- Python: 1.319 API + 679 agent + 465 launcher = **2.463 ca PASS**. 657 Unit là tập con.
- Helper Rust: **44 ca PASS**, tách riêng khỏi số ca Python.
- Nhánh toàn src: API **90,63%**, agent **90,64%**, launcher **90,29%**. Phạm vi coverage là ba package Python.

## Gói đầy đủ, giữ nguyên lịch sử

Gói [NATIVE-VM-EVIDENCE-20261223T200216.126615Z.tar.gz](../results/NATIVE-VM-EVIDENCE-20261223T200216.126615Z.tar.gz) giữ toàn bộ export đã xác minh, gồm snapshot source, log trước/sau, metadata và kết quả gốc. SHA-256 của gói:

```text
caefb9e507b692696b3335ea3cee0ed9e29529baea004818e8c8abe6dd5d4851
```

Thư mục kết quả được Git mở sẵn theo phần cần trình bày, không nhân bản mọi HTML trung gian và toàn bộ snapshot source. Muốn kiểm toàn bộ manifest hoặc nghiên cứu lại lịch sử, giải nén gói vào một thư mục riêng; giữ nguyên cấu trúc `NATIVE-VM-EVIDENCE-...`. Không dùng script xuất/thu bằng chứng để ghi đè các thư mục kết quả hiện có.

Môi trường chạy lại được mô tả trong hồ sơ native ở `kiem-thu/mon-hoc/`. Database, VM, mật khẩu và khóa riêng trên máy không được đưa vào Git.
