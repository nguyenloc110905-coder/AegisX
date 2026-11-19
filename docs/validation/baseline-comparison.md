# Đối chiếu AegisX với công cụ sẵn có (auditd / Falco) — ngách #6

Mục đích: định vị AegisX so với công cụ giám sát Linux phổ biến, để trả lời câu
"sao không dùng cái có sẵn?" một cách trung thực. **Không** nhận AegisX là đột phá;
nó là bản tự xây để học, có điểm mạnh/yếu riêng.

## So sánh khái niệm

| Tiêu chí | **auditd** (có sẵn) | **Falco** | **AegisX** |
|---|---|---|---|
| Cơ chế | audit syscall của kernel | eBPF/kernel, luật | eBPF (danh tính) + snapshot `/proc` (argv) |
| Thấy argv đầy đủ | có (execve) | có | có (đường snapshot) |
| Luật hành vi cấp lệnh | tự viết (khó, thô) | YAML, phong phú | 28 luật tất định sẵn |
| Tương quan chuỗi | không | hạn chế | có (gộp theo dòng dõi → 1 sự cố) |
| Chấm điểm/severity theo thang | không | macro/priority | 0–100, một nguồn sự thật |
| Quét file tĩnh trước khi chạy | không | không | có (`aegisx scan`) |
| Phản hồi (popup người dùng) | không | cảnh báo/kênh | có (`--notify`) |
| Chặn tự động | không | không (chủ yếu) | **không** (cố ý hoãn) |
| Chống giả mạo | hạn chế | hạn chế | hạn chế (có luật phát hiện tắt giám sát) |
| Trưởng thành/triển khai thực tế | **cao** (chuẩn công nghiệp) | **cao** | **thấp** (đồ án học) |

**Đọc trung thực:** auditd/Falco **trưởng thành và đáng tin hơn nhiều** cho sản xuất.
Giá trị của AegisX là **minh bạch, đo đạc có kỷ luật, và tích hợp sẵn** (luật + điểm
+ tương quan + quét file + cảnh báo trong một bộ nhỏ, dễ đọc) — phù hợp để **học và
báo cáo**, không phải để thay thế công cụ sản xuất.

## Cách chạy đối chiếu thực nghiệm (cần root)

Chạy cùng một fixture an toàn (reverse shell loopback 0 byte) qua cả ba, rồi so cái
nào bắt được:

```bash
# 1) AegisX — đã có số đo:
apps/api/.venv/bin/python labs/detection-measure/measure.py --runs 50

# 2) auditd (cần root): bật luật ghi execve rồi chạy fixture, soi bằng ausearch
sudo auditctl -a always,exit -F arch=b64 -S execve -k aegisx_cmp
python3 labs/safe-behaviors/high_priority.py bash --seconds 3
sudo ausearch -k aegisx_cmp --start recent | grep -i 'bash\|/dev/tcp'
sudo auditctl -d always,exit -F arch=b64 -S execve -k aegisx_cmp

# 3) Falco (nếu cài): chạy fixture, xem Falco có luật nào khớp "shell + socket"
```

**Điểm so sánh để nêu:** auditd *ghi được* execve (bằng chứng thô) nhưng **không tự
kết luận** "đây là reverse shell" — người phải tự viết luật/truy vấn. AegisX cho ra
**nhãn + điểm + chuỗi tấn công** ngay. Đổi lại, auditd ở **tầng syscall của kernel**
nên không bị cửa sổ mù snapshot như đường argv của AegisX.

## Giới hạn của lần đối chiếu này

Trên máy phát triển hiện tại: Falco **chưa cài**, `auditctl`/`ausearch` cần **root**.
Bảng khái niệm ở trên là chính; phần thực nghiệm cần chạy trong VM có quyền root
(xem [real-malware-vm-playbook.md](real-malware-vm-playbook.md)).
