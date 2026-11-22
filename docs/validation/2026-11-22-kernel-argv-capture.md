# Đo tỉ lệ bắt argv trong kernel trên đường eBPF thật — 2026-11-22

Đo **tính năng mới**: bắt argv ngay trong chương trình eBPF tại `sched_process_exec`
(đọc `mm->arg_start..arg_end` của tiến trình mới), gửi kèm sự kiện exec. Câu hỏi đo:
**"một tiến trình exec thì AegisX có giữ được argv của nó không?"** — kể cả tiến trình
cực ngắn vốn lọt cửa sổ đua của đường chụp `/proc`.

Chi tiết cơ chế: [exec-trigger-capture.md](../exec-trigger-capture.md).
Số liệu thô: [data/2026-11-22-kernel-argv-capture.json](data/2026-11-22-kernel-argv-capture.json).

## Hồ sơ lần đo

- Host kernel `7.2.8-200.fc44.x86_64`, agent **Enhanced realtime healthy** (eBPF thật,
  nạp bằng root), backend PostgreSQL thật.
- **Phép đo end-to-end:** tiêm tiến trình benign mang một token ngẫu nhiên duy nhất
  trong argv → truy vấn `process.exec_observed` (source `process_ebpf`) trong
  PostgreSQL → đếm token nào quay về **kèm `command_line` khác rỗng**. Đây là tỉ lệ
  **giao hàng argv đầu-cuối** (gồm cả mọi mất mát pipeline nếu có).
- Không chạy mã độc thật; token chỉ là chuỗi ngẫu nhiên, lệnh vô hại.
- 4 loại tiến trình theo thời gian sống, **250 lần/loại** (5 batch × 50), tổng **1000**.
- Tiêm toàn bộ trước, rồi chờ một lần đủ lâu cho giao hàng (đo per-batch với cắt sớm
  sẽ **đếm thiếu** batch giao hàng trễ — đã kiểm chứng và loại bỏ cách đó).

## Kết quả (N=250/loại, pooled 1000)

| Loại tiến trình | Thời gian sống | Bắt/Tiêm | Tỉ lệ | Wilson 95% |
|---|---|---:|---|---|
| `echo` (`/bin/echo MARK`) | ~micro giây | 250/250 | 1,000 | [0,985; 1,000] |
| `bash -c ': MARK'` | ~micro giây | 250/250 | 1,000 | [0,985; 1,000] |
| `bash -c ': MARK; sleep 0.02'` | ~20 ms | 250/250 | 1,000 | [0,985; 1,000] |
| `bash -c ': MARK; sleep 0.2'` | ~200 ms | 250/250 | 1,000 | [0,985; 1,000] |
| **POOLED** | | **1000/1000** | **1,000** | **[0,996; 1,000]** |

## Đọc đúng con số

- **Tỉ lệ bắt argv = 100% (1000/1000)**, chặn dưới Wilson 95% **≈ 99,6%**. Đồng đều ở
  mọi thời gian sống, kể cả tiến trình **vài micro giây** (`/bin/echo`, `bash -c ':'`)
  — đúng loại mà đường chụp `/proc` + exec-trigger userspace **bỏ lỡ** (xem
  [đo độ trễ exec-trigger](2026-11-16-detection-measurement.md#) và
  [exec-trigger-capture.md](../exec-trigger-capture.md)).
- **Không phụ thuộc thời gian sống** vì argv được bắt *trong kernel ngay tại exec*, đi
  kèm sự kiện — không chờ đọc `/proc` sau đó. Đây là điểm khác biệt bản chất so với
  đường chụp định kỳ.

## Điều con số này CHƯA nói (ranh giới trung thực)

- Đây là **tỉ lệ BẮT/GIAO argv**, **không phải recall PHÁT HIỆN**. Luật phát hiện hiện
  vẫn tiêu thụ `process.command_line_observed` (đường chụp), **chưa** tiêu thụ
  `process.exec_observed.command_line` (argv kernel). Muốn biến 100% này thành recall
  phát hiện cao hơn cho tiến trình ngắn, phải **nối luật đọc argv từ sự kiện exec** rồi
  đo lại recall/FP — việc tiếp theo, chưa làm.
- Đo trên **một host/một kernel**; token lặp trong cùng phiên có phụ thuộc. Wilson CI là
  chỉ dẫn, không bảo chứng cho distro/kernel khác.
- **Auto-chặn vẫn để tắt** cho tới khi có recall/FP đầu-cuối với argv kernel.

## Phương pháp (tái lập)

Harness: `measure_kernel_argv.py` (tiêm benign + truy vấn PostgreSQL, token duy nhất,
Wilson CI). Tiêm 5 batch × 50 mỗi loại, chờ giao hàng một lần (≤240 s), đếm token có
`command_line` khác rỗng. Lệnh: `python measure_kernel_argv.py 5 50 <out.json>`.
