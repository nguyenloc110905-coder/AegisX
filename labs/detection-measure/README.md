# Đo sai số phát hiện — recall và false positive có khoảng tin cậy

Lab này trả lời câu "sai số cụ thể khi test là bao nhiêu" bằng cách **đo thật**,
không phỏng đoán. Nó chạy các hành vi mô phỏng an toàn qua **đúng engine phát hiện**
và đếm kết quả so với một **oracle độc lập**.

## Phương pháp

Mỗi lần chạy (run) là một tiến trình thật, vô hại, tự kết thúc:

- **Kịch bản dương (positive):** reverse shell loopback bằng bash/python, dùng
  fixture đã được duyệt `labs/safe-behaviors/high_priority.py` (chỉ nối `127.0.0.1`,
  **gửi 0 byte** vào shell). Oracle = báo cáo `connected` của chính fixture (nó thật
  sự đã thực hiện hành vi), **không** phải đầu ra của detector.
- **Kịch bản âm / "song sinh lành tính" (benign twin):** tiến trình giống nhưng
  **không** có mẫu độc — bash chỉ `echo`, python chỉ tính toán, hoặc python mở socket
  + chạy `true` **không nối vào shell**. Đây phải **không** bị báo.

Phân loại:

| | Phát hiện đúng rule | Không phát hiện |
|---|---|---|
| **Positive** (thật có hành vi) | TP | **FN** (bỏ lỡ — giới hạn recall) |
| **Benign** (không có hành vi) | **FP** (báo nhầm) | TN |

- **recall** = TP / (TP+FN) trên các run hợp lệ. Run mà fixture không `connected`
  được tính **invalid** (lỗi dàn dựng), không tính thành FN.
- **fp_rate** = FP / (FP+TN) trên benign.
- Mỗi tỉ lệ kèm **khoảng tin cậy Wilson 95%**. Điểm ước lượng là tỉ lệ thô; CI cho
  biết độ chắc. Quan trọng: **0/N không có nghĩa "0% chắc chắn"** — đọc chặn trên CI.

## Chạy

```bash
# từ gốc repo, dùng venv của API
apps/api/.venv/bin/python labs/detection-measure/measure.py --runs 25
apps/api/.venv/bin/python labs/detection-measure/measure.py --runs 100 --out results.json
```

- `--runs` số lần mỗi kịch bản (mặc định 20). Thầy muốn chốt số: **100/kịch bản**
  cho lần nghiệm thu chính (CI mới đủ hẹp).
- `--poll` nhịp quét `/proc` (mặc định 0.02s). Đổi `--poll` để đo ảnh hưởng của nhịp
  quét lên recall (xem Giới hạn).

## Giới hạn (phải nói với thầy)

1. **Chỉ đo đường snapshot/argv (`/proc`), không phải eBPF.** Đây là đường nuôi các
   rule dòng lệnh; eBPF không mang argv. Tiến trình sống ngắn hơn nhịp quét **có thể
   bị bỏ lỡ** — và chính FN này là **giới hạn recall thật** của đường snapshot. Nhịp
   agent thật (30s) còn dễ lỡ hơn nhiều so với `--poll 0.02`.
2. **Không phải mã độc thật.** Đây là mô phỏng hành vi an toàn; recall/FP ở đây không
   suy ra được cho mã độc ngoài thực tế hay distro/kernel khác.
3. **Mẫu lặp cùng máy có phụ thuộc.** Wilson CI giả định độc lập; chạy lặp trên cùng
   host nên CI là chỉ dẫn, không phải bảo chứng tổng quát.
4. **Số kịch bản còn ít.** Hiện 2 dương + 3 song sinh. Tăng đa dạng (thêm biến thể,
   thêm hành vi) là việc của 2 tuần tới.

## Lộ trình đo (2 tuần)

- Tuần 1: tăng `--runs` lên 100/kịch bản; thêm song sinh sát hơn (installer-like,
  dev-server); đo recall theo `--poll` để định lượng bỏ lỡ tiến trình ngắn.
- Tuần 2: cố định (freeze) commit/config, chạy **held-out** 100/kịch bản với seed
  mới, ghi artifact bất biến (kernel/FS/n), công bố recall/FP + CI theo từng kịch bản.
  Không chỉnh rule để "đậu"; fail thì báo đúng.
