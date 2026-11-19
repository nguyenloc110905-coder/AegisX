# AegisX — Giới hạn & Phạm vi (bản trung thực cho báo cáo)

Tài liệu này nêu **rõ những gì AegisX làm được, chưa làm được, và những gì cố ý
không làm**. Mục đích là trung thực về giới hạn trước khi bị hỏi — một hệ an ninh
đáng tin là hệ **biết chính xác ranh giới của mình**, không phải hệ nhận vơ.

## 1. AegisX là gì / không là gì

- **Là:** một hệ **phát hiện hành vi + cảnh báo** trên Linux, một máy. Nó quan sát
  tiến trình/dòng lệnh, chấm điểm theo luật tất định, lập **cảnh báo** và **ca
  (Incident)** cho con người xử lý. Cộng thêm **quét file tĩnh** (`aegisx scan`)
  để soi file trước khi chạy.
- **Không là:** phần mềm diệt virus theo chữ ký, hệ chống ransomware mã hoá file,
  công cụ chống rootkit/fileless, hay sản phẩm tự động chặn/cách ly. Không khẳng
  định "chắc chắn là mã độc" — điểm là **mức độ cần soi**, không phải xác suất.

## 2. Kiến trúc & hai đường bằng chứng

- **eBPF (thời gian thực):** bắt `exec/fork/exit` ngay lúc tiến trình sinh ra, danh
  tính mạnh (chống tái dùng PID) nhưng **không có argv**.
- **Snapshot `/proc` (hậu kiểm ~giây):** có **argv** để chạy 28 luật hành vi, nhưng
  tiến trình quá ngắn có thể lọt giữa hai lần chụp.

Hai đường bổ trợ, không cái nào phủ hết một mình.

## 3. Những gì ĐÃ đo (có số, có khoảng tin cậy)

- **Recall reverse shell ≈ 93%** (186/200), KTC95 [88.6%, 95.8%].
- **False-positive = 0/700**, chặn trên KTC **0.5%** — gồm cả ca benign sát ranh giới.
- Tiến trình sống **20 ms** vẫn bắt 98%.
- Chi tiết: [docs/validation/2026-11-16-detection-measurement.md](validation/2026-11-16-detection-measurement.md).

**Ranh giới của con số:** recall chỉ đo cho **reverse shell** (bash/python). 20+ luật
còn lại kiểm bằng **test tất định** trên logic, **chưa đo bằng capture thật** — vì đo
chúng đòi hỏi chạy lệnh nguy hiểm thật, nên chưa làm.

## 4. Giới hạn đã biết (ngách thầy có thể xoáy)

| # | Giới hạn | Trạng thái |
|---|---|---|
| 1 | **Chưa test trên mã độc thật** — toàn bộ đo trên fixture an toàn tự tạo | ⛔ Chưa; cần VM cách ly + mẫu thật |
| 2 | **Không tương quan chuỗi** — engine bắn các cảnh báo rời, chưa gộp 8 bước của một vụ thành một sự cố | ⛔ Chưa |
| 3 | **Lớp mã độc chưa phủ** — ransomware mã hoá file (runtime), rootkit kernel, inject bộ nhớ/fileless | 🟡 `aegisx scan` phủ file độc/macro/polyglot; phần runtime file-IO thì chưa |
| 4 | **Dễ né** — luật tất định, ai biết mẫu thì lách | 🟡 Đã cứng hoá dạng né FD (`exec 5<>/dev/tcp`); obfuscation/biến thể khác vẫn lọt |
| 5 | **Steganography LSB** — payload rải trong bit điểm ảnh | ⛔ Không đọc được nếu không giải mã (steganalysis là lĩnh vực riêng); chỉ lộ được nội dung **đọc được** (comment/metadata/nối đuôi) |
| 6 | **Một host, một kernel** — chưa chứng minh tổng quát distro/kernel khác | ⛔ Chưa |
| 7 | **Chống giả mạo mức root** — root tắt được agent | 🟡 Không chống được, nhưng có luật phát hiện hành vi tắt agent/auditd/xóa log (`SECURITY_TOOL_TAMPER_V1`): tắt giám sát không "miễn phí" |
| — | **Chưa có mốc so sánh** (Falco/auditd) | ⛔ Chưa chạy đối chiếu |
| — | **FP đo trên tập nhỏ** — chưa phải tải sản xuất thật | 🟡 700 ca, có ca khó; chưa phải nghìn tiến trình đa dạng |

## 5. Quyết định thiết kế có chủ đích

- **Không tự chặn (auto-block).** Với ~5% bỏ lỡ và chặn-trên FP 0.5%, một cú chặn
  nhầm (giết tiến trình hợp lệ) thường tệ hơn một cảnh báo nhầm. Chặn phụ thuộc độ
  chính xác, nên hoãn có chủ đích.
- **Thụ động = khó bị vũ khí hoá.** AegisX không có quyền kill/chặn/chạy lệnh, nên
  kể cả bị chiếm cũng không có "nút nguy hiểm" để kẻ tấn công lạm dụng — khác EDR
  có quyền hủy diệt.
- **Phát hiện sớm cắt chuỗi.** Hành vi bắt được phần lớn là *dọn đường* (tải payload,
  mở C2, né tránh) — xảy ra **trước** khi đạt mục tiêu (mã hoá/trộm dữ liệu). "Thấy
  một hành vi" ≠ "tấn công thành công".

## 6. Hướng phát triển (ngoài phạm vi báo cáo này)

Chạy mẫu mã độc thật trong VM cách ly; tương quan chuỗi tấn công thành một sự cố;
cảm biến file-I/O cho ransomware; đối chiếu Falco/auditd; đo trên nhiều kernel/distro;
đường cong recall theo thời gian sống của tiến trình.
