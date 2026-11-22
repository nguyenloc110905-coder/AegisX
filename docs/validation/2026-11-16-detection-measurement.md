# Đo sai số phát hiện — kết quả sơ bộ, 2026-11-16

Lần đo có con số recall/false-positive kèm khoảng tin cậy, trên nền benign đã được
làm khó hơn (có các ca "song sinh" sát ranh giới quyết định). Đây là **sơ bộ
(preliminary)**, không phải nghiệm thu cuối; dùng để trả lời câu thầy hỏi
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
- **7 kịch bản benign = 700 lần âm**, trong đó **4 ca "song sinh khó"** cách rule thật
  đúng một token (tải-nhưng-không-`| sh`, decode-nhưng-không-`| bash`, pipe-vào-`cat`,
  chuỗi `unset HISTFILE` để trong dấu nháy). FP=0 trên các ca này nghĩa là engine
  phân biệt theo **cấu trúc**, không phải bắt theo từ khoá.
- Có thêm 3 kịch bản "tiến trình ngắn" (500/100/20 ms) để đo recall theo độ dài sống.

## Kết quả (N=100 mỗi kịch bản)

| Kịch bản | Loại | TP | FN | Tỉ lệ (thô) | Wilson 95% |
|---|---|---:|---:|---|---|
| revshell_bash | positive | 92 | 8 | recall 0.920 | [0.850, 0.959] |
| revshell_python | positive | 94 | 6 | recall 0.940 | [0.875, 0.972] |
| hist_disable_500ms | short-pos | 100 | 0 | recall 1.000 | [0.963, 1.000] |
| hist_disable_100ms | short-pos | 100 | 0 | recall 1.000 | [0.963, 1.000] |
| hist_disable_20ms | short-pos | 98 | 2 | recall 0.980 | [0.930, 0.994] |
| benign_bash_echo | benign | FP 0 | TN 100 | fp 0.000 | [0.000, 0.037] |
| benign_python_compute | benign | FP 0 | TN 100 | fp 0.000 | [0.000, 0.037] |
| benign_python_socket_noshell | benign | FP 0 | TN 100 | fp 0.000 | [0.000, 0.037] |
| benign_download_to_file (khó) | benign | FP 0 | TN 100 | fp 0.000 | [0.000, 0.037] |
| benign_decode_no_shell (khó) | benign | FP 0 | TN 100 | fp 0.000 | [0.000, 0.037] |
| benign_pipe_to_cat (khó) | benign | FP 0 | TN 100 | fp 0.000 | [0.000, 0.037] |
| benign_hist_quoted (khó) | benign | FP 0 | TN 100 | fp 0.000 | [0.000, 0.037] |
| **Tổng (reverse shell)** | | **186** | **14** | recall 0.930 | **[0.886, 0.958]** |
| **Tổng benign** | | FP 0 | 700 | fp 0.000 | **[0.000, 0.005]** |

## Đọc đúng con số

- **Recall ≈ 93%** cho reverse shell (chặn dưới 88.6%), **false-positive ≈ 0%**
  (chặn trên **0.5%** trên 700 ca âm). Đây là con số có ý nghĩa thống kê (n lớn).
- **False-positive rất chắc:** 0/700 gồm **4 ca sát ranh giới**. Chặn trên CI tụt từ
  1.3% (lần trước, benign dễ) xuống **0.5%** nhờ tăng số lần âm và làm benign khó hơn.
  `curl … -o file` (tải nhưng không `| sh`), `base64 -d` không nối bash, pipe vào
  `cat`, và `'unset HISTFILE'` trong dấu nháy **đều không bị báo** → rule không bắt
  theo từ khoá.
- **Có bỏ lỡ thật: 14/200** (8 bash, 6 python) — không phải 100%. Đây đúng là
  **giới hạn recall của đường snapshot** lúc tiến trình con khởi tạo, báo trung thực.
- **Dao động giữa các lần chạy:** lần đo trước ra recall 0.960, lần này 0.930 — khác
  biệt do đua thời điểm bắt giữ, nằm trong khoảng tin cậy của nhau. Con số honest nên
  nói là "khoảng 93–96%, KTC ~[0.89, 0.98]", không phải một số tuyệt đối.
- **Bộ quét bắt tốt tiến trình ngắn:** tiến trình sống **20 ms** vẫn recall 98%.

## Điều con số này CHƯA nói (giới hạn thật)

- **Recall ~93% CHỈ đo cho reverse shell** (bash + python loopback). **18 rule còn lại**
  (socat, netcat, perl/php/ruby, download/decode pipe, các rule phá hoại, né tránh,
  bám trụ, leo thang…) được kiểm bằng **test tất định** trên logic phát hiện, **CHƯA
  đo bằng capture thật** — vì đo chúng đòi hỏi chạy lệnh nguy hiểm thật (ta không làm).
  Nói rõ ranh giới này để không nhận vơ là đã đo sai số cho toàn engine.
- **Vẫn còn ~4–7% bỏ lỡ** ở đường snapshot. Tiến trình bị `exec` thay thế tức thì hoặc
  đua thời điểm lúc khởi tạo vẫn có thể lọt; eBPF không bị (nhưng eBPF không có argv).
- Đã đo recall theo độ dài tiến trình tới 20 ms; **chưa** quét toàn dải (µs) hay khảo
  sát ảnh hưởng tải CPU cao lên bỏ lỡ.
- Mẫu lặp cùng một host có phụ thuộc; Wilson CI là chỉ dẫn, không bảo chứng tổng quát
  cho distro/kernel khác hay mã độc thật ngoài đời.

## Đường cong recall theo thời gian sống (2026-11-21)

Đã quét recall của `SHELL_HISTORY_DISABLE_V1` theo thời gian sống danh nghĩa của
tiến trình (`unset HISTFILE; sleep L; :`), poll=0,005s, **50 lần/điểm**
(`measure.py --curve`).

| Thời gian sống | TP/N | recall | Wilson 95% |
|---|---|---|---|
| 1 ms | 50/50 | 1,000 | [0,929; 1,000] |
| 2 ms | 50/50 | 1,000 | [0,929; 1,000] |
| 5 ms | 49/50 | 0,980 | [0,895; 0,996] |
| 10 ms | 50/50 | 1,000 | [0,929; 1,000] |
| 20 ms | 50/50 | 1,000 | [0,929; 1,000] |
| 50 ms → 500 ms | 50/50 | 1,000 | [0,929; 1,000] |

**Kết quả quan trọng (đính chính giả thuyết cũ):** recall gần như **100% ở mọi mức
thời gian sống, kể cả 1 ms**. Lý do: tiến trình `bash` có **chi phí khởi động cố
định (vài mili-giây)**, nên thời gian *quan sát được* bị chi phối bởi khởi động chứ
không bởi `sleep L`; ở poll 5 ms, tiến trình luôn bị bắt. Do đó **~4–7% bỏ lỡ ở
reverse shell KHÔNG phải do "tiến trình quá ngắn"**, mà do **đua thời điểm lúc `exec`**
— tiến trình con thay đổi/hoàn tất argv ngay khi khởi tạo, nên đôi khi ảnh chụp bắt
được trạng thái trung gian chưa khớp luật.

**Hệ quả cho việc nâng chính xác (điều kiện bật auto-chặn):** để giảm bỏ lỡ, hướng
đúng là **dùng sự kiện `exec` của eBPF làm kích hoạt để đọc `/proc` ngay lập tức**
(thay vì chờ nhịp chụp định kỳ), chứ không phải giảm `--poll`. Đây là việc hạ tầng,
chưa làm trong phạm vi này.

## Lần đo độc lập (held-out) và ước lượng gộp (2026-11-21)

Đóng băng cấu hình, chạy lại một lần đo **độc lập** (N=100/kịch bản) để kiểm tra con
số có tái lập không.

| | Lần 1 (16/11) | Lần 2 held-out (21/11) |
|---|---|---|
| Recall reverse shell | 186/200 = 0,930 [0,886; 0,958] | 190/200 = **0,950** [0,910; 0,973] |
| False-positive | 0/700 [0,000; 0,005] | 0/700 [0,000; 0,005] |

Hai khoảng tin cậy **chồng nhau**, nên hai lần đo **nhất quán thống kê** — con số ổn
định, không phải chọn lọc. **Gộp cả hai lần (400 thử positive, 1400 thử benign):**

- **Recall reverse shell = 0,940**, Wilson 95% **[0,912; 0,959]**.
- **False-positive = 0/1400**, chặn trên Wilson 95% **≈ 0,27%**.

Đây là con số tổng hợp đáng tin nhất để báo cáo: bắt ~94% reverse shell, báo nhầm
dưới ~0,3%.

## Lần đo lại 2026-11-22 + tương phản với bắt argv trong kernel

Chạy lại bộ đo detector (đường chụp `/proc` + engine, **N=100/kịch bản**, poll 0,005s)
để có số mới cho báo cáo. Số liệu thô:
[data/2026-11-22-detector-n100.json](data/2026-11-22-detector-n100.json).

| Nhóm | Kết quả |
|---|---|
| Reverse shell (bash+python) | recall **0,954** Wilson 95% **[0,914; 0,975]** (TP 185/194 hợp lệ) |
| False-positive (7 benign, có 4 ca khó) | **0/700**, chặn trên **≈ 0,5%** |
| Tiến trình NGẮN `unset HISTFILE` 500/100/20 ms | recall **0,83 / 0,74 / 0,82** |

**Điểm đắt nhất cho báo cáo — tương phản hai đường thu argv:**

| Thời gian sống | Đường chụp `/proc` (recall phát hiện) | Bắt argv **trong kernel** (tỉ lệ bắt argv) |
|---|---|---|
| ~µs–20 ms | **0,74–0,82** (bỏ lỡ 18–26%) | **1,000** (250/250) |
| 200–500 ms | ~0,83 | **1,000** (250/250) |

Đường cong recall theo thời gian sống lần này (N=60/mức, `measure.py --curve`; thô:
[data/2026-11-22-recall-vs-lifetime-n60.json](data/2026-11-22-recall-vs-lifetime-n60.json)):

| Sống | 1ms | 2ms | 5ms | 10ms | 20ms | 50ms | 100ms | 200ms | 500ms |
|---|---|---|---|---|---|---|---|---|---|
| recall | 0,98 | 0,97 | 0,90 | 1,00 | 1,00 | 1,00 | 1,00 | 0,97 | 0,82 |

Recall **dao động 0,82–1,00** không đơn điệu theo thời gian sống — khẳng định bỏ lỡ đến
từ **đua thời điểm `exec`**, không thuần do tiến trình ngắn; đây là nguồn dao động chính
của đường chụp.

Đường chụp định kỳ **bỏ lỡ 17–26% tiến trình ngắn** (cửa sổ mù lúc khởi tạo/đua `exec`),
trong khi **bắt argv trong kernel đạt 100% bất kể thời gian sống** vì argv đi kèm chính
sự kiện `exec` (xem [2026-11-22-kernel-argv-capture.md](2026-11-22-kernel-argv-capture.md)).
Đây chính là động lực kỹ thuật của tính năng kernel-argv. **Lưu ý ranh giới:** 100% là
tỉ lệ *bắt argv*, chưa phải recall *phát hiện* qua luật — luật còn phải được nối để đọc
`exec_observed.command_line` rồi mới đo lại recall phát hiện cho tiến trình ngắn.

## Bước tiếp theo (theo lộ trình)

1. ~~Đường cong recall theo thời gian sống~~ — **đã làm**.
2. ~~Chạy held-out, xác nhận tái lập~~ — **đã làm** (mục trên).
3. Thêm song sinh benign sát hơn nữa (installer thật, dev-server) để siết chặn trên FP.
4. Chạy mẫu mã độc thật trong VM cách ly để đo recall sát thực tế.
5. ~~Nối eBPF-exec → đọc `/proc` tức thì để đóng cửa sổ đua `exec`~~ — **đã nối dây và
   đo trên eBPF thật (2026-11-22); KHÔNG đạt kỳ vọng.** Độ trễ exec→đọc /proc trung vị
   **~275 ms** (đường helper→coordinator theo lô), nên **~91%** tiến trình ngắn đã thoát
   trước khi đọc kịp (tỉ lệ bắt ~9%). Exec-trigger chỉ bổ sung argv cho tiến trình sống
   trung bình (~0,3–30 s), **không đóng** được cửa sổ đua vài ms.
6. **Bắt argv TRONG KERNEL — đã đóng cửa sổ đua (2026-11-22).** Đọc argv ngay trong eBPF
   tại `sched_process_exec` từ `mm->arg_start..arg_end` và gửi kèm sự kiện exec. Nghiệm
   thu trên eBPF thật: **100%** `exec_observed` mang argv, bắt được cả `/bin/echo` và
   `bash -c ':'` cực ngắn. Chi tiết ở [exec-trigger-capture.md](../exec-trigger-capture.md).
   **Auto-chặn vẫn để tắt** cho tới khi đo lại recall/FP đầu-cuối với argv từ kernel.
