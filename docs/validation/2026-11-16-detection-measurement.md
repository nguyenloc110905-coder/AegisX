# Đo sai số phát hiện — kết quả sơ bộ, 2026-11-16

Lần đo đầu tiên có con số recall/false-positive kèm khoảng tin cậy. Đây là
**sơ bộ (preliminary)**, không phải nghiệm thu cuối; dùng để trả lời câu thầy hỏi
"sai số cụ thể" một cách trung thực, và làm mốc cho lộ trình 2 tuần.

Harness: [labs/detection-measure/measure.py](../../labs/detection-measure/measure.py).
Phương pháp và giới hạn: [labs/detection-measure/README.md](../../labs/detection-measure/README.md).

## Hồ sơ lần đo

- Kernel host: `7.2.8-200.fc44.x86_64`, user thường, không sudo, không VM.
- Đường thu: **snapshot `/proc` + engine thật** (`create_default_engine`, 26 rule),
  bộ quét chỉ dựng thông tin cho tiến trình MỚI (quét gần liên tục, `--poll 0.005s`).
  Không phải eBPF; không có pipeline agent/journal/PostgreSQL.
- **100 run/kịch bản.** Oracle = báo cáo `connected` của fixture (độc lập detector).
- Không chạy mã độc thật; positive là fixture loopback gửi 0 byte; benign vô hại.
- Có thêm 3 kịch bản "tiến trình ngắn" (500/100/20 ms) để đo recall theo độ dài sống.

## Kết quả (N=100 mỗi kịch bản)

| Kịch bản | Loại | TP | FN | Tỉ lệ (thô) | Wilson 95% |
|---|---|---:|---:|---|---|
| revshell_bash | positive | 98 | 2 | recall 0.980 | [0.930, 0.994] |
| revshell_python | positive | 94 | 6 | recall 0.940 | [0.875, 0.972] |
| hist_disable_500ms | short-pos | 100 | 0 | recall 1.000 | [0.963, 1.000] |
| hist_disable_100ms | short-pos | 97 | 3 | recall 0.970 | [0.915, 0.990] |
| hist_disable_20ms | short-pos | 100 | 0 | recall 1.000 | [0.963, 1.000] |
| benign_bash_echo | benign | FP 0 | TN 100 | fp 0.000 | [0.000, 0.037] |
| benign_python_compute | benign | FP 0 | TN 100 | fp 0.000 | [0.000, 0.037] |
| benign_python_socket_noshell | benign | FP 0 | TN 100 | fp 0.000 | [0.000, 0.037] |
| **Tổng (reverse shell)** | | **192** | **8** | recall 0.960 | **[0.923, 0.980]** |
| **Tổng benign** | | FP 0 | 300 | fp 0.000 | **[0.000, 0.013]** |

## Đọc đúng con số

- **Recall ≈ 96%** cho reverse shell (chặn dưới 92.3%), **false-positive ≈ 0%**
  (chặn trên **1.3%** trên 300 ca âm). Đây là con số có ý nghĩa thống kê (n lớn).
- **Có bỏ lỡ thật: 8/200** — không phải 100%. Phần lớn miss ở fixture reverse shell
  (2 bash, 6 python), có thể do đua thời điểm lúc tiến trình con khởi tạo. Đây đúng
  là **giới hạn recall của đường snapshot**, báo trung thực chứ không làm tròn lên.
- **Bộ quét mới bắt tốt tiến trình ngắn:** ngay cả tiến trình sống **20 ms** vẫn
  recall 100% — chứng tỏ cải tiến "chỉ xét tiến trình mới" giảm bỏ lỡ hiệu quả.
- **0/300 báo nhầm không phải "0% chắc chắn"** — chặn trên CI là 1.3%; cần giữ cách
  đọc này. Đặc biệt `benign_python_socket_noshell` (có socket + subprocess nhưng
  không nối vào shell) **không bị báo** → rule phân biệt được "có socket" với
  "reverse shell", không báo theo từ khoá.

## Điều con số này CHƯA nói (giới hạn thật)

- **Vẫn còn ~4% bỏ lỡ** ở đường snapshot. Tiến trình bị `exec` thay thế tức thì
  (ví dụ bash tối ưu `exec`) hoặc đua thời điểm lúc khởi tạo vẫn có thể lọt; đây là
  giới hạn cố hữu, eBPF không bị (nhưng eBPF không có argv).
- Đã đo recall theo độ dài tiến trình tới 20 ms; **chưa** quét toàn dải (µs) hay
  khảo sát ảnh hưởng tải CPU cao lên bỏ lỡ.
- Chỉ 2 hành vi reverse shell thật + 1 hành vi ngắn + 3 song sinh; chưa phủ nhiều
  họ/biến thể (socat và các rule khác mới chỉ có test tất định, chưa đo capture).
- Mẫu lặp cùng host có phụ thuộc; Wilson CI là chỉ dẫn, không bảo chứng tổng quát cho
  distro/kernel khác hay mã độc thật.

## Bước tiếp theo (theo lộ trình 2 tuần)

1. Tăng lên 100 run/kịch bản; thêm song sinh sát hơn (installer-like, dev-server).
2. Quét `--poll`/độ dài tiến trình để ra **đường cong recall theo thời gian sống** —
   định lượng đúng nguồn bỏ lỡ.
3. Đóng băng cấu hình, chạy held-out seed mới, công bố theo từng kịch bản; không
   chỉnh rule để đậu.
