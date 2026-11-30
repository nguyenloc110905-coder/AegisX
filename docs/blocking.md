# Năng lực CHẶN của AegisX — trạng thái & an toàn

AegisX có hai kiểu chặn, **đều đảo ngược/an toàn và đều TẮT auto theo mặc định**.
Root mở *khả năng* chặn; *có bật hay không* là quyết định riêng, buộc với độ chính xác.

## 1. Chặn TIẾN TRÌNH — đóng băng đảo ngược (`respond.py`)

`aegisx live --respond [--arm]`:

- **SIGSTOP** để đóng băng, **SIGCONT** để thả → một lần chặn nhầm là *gỡ được*, không
  giết chết tiến trình. Dry-run mặc định; chỉ chặn thật khi `--arm`.
- Chỉ nhắm score ≥ 90 (critical), chừa `PROTECTED_NAMES` (systemd/sshd/dbus/aegisx…),
  tự chừa dòng tiến trình của chính nó, ghi audit log.
- **Nghiệm thu (benign):** `before=S → freeze=T (stopped) → thaw=S` — đảo ngược được.
- **Mới:** nhờ nối argv kernel, nó thấy được cả tiến trình NGẮN (reverse shell vừa exec)
  để chặn — xem [validation/2026-11-27-kernel-argv-detection.md](validation/2026-11-27-kernel-argv-detection.md).

## 2. Chặn FILE on-access — từ chối mở file độc (`scan-watch --block`)

`sudo aegisx scan-watch <dir> --block`:

- Dùng **fanotify permission events** (`FAN_OPEN_PERM`): kernel hỏi trước khi mở file,
  AegisX quét rồi trả **ALLOW/DENY**. File quét ra nguy hiểm (score ≥ ngưỡng) → **DENY**
  (không mở được); còn lại cho qua.
- **Nghiệm thu (live, benign):** trong thư mục theo dõi, `safe-note.txt` **mở được**,
  còn `evil-wallpaper.png` (PNG nhúng reverse-shell) **bị chặn mở** (`EPERM`).
- **An toàn là trên hết:**
  - Mặc định **ALLOW**; chỉ **DENY** khi quét ra nguy hiểm, có cache verdict theo (dev,inode).
  - **Fail-open:** bất kỳ lỗi/quá hạn nào → ALLOW (không bao giờ kẹt người dùng).
  - Quét từ **fd sẵn có trong event** (không mở lại → tránh deadlock).
  - Mark **theo thư mục** (không phải cả mount) → bán kính ảnh hưởng gói trong các dir
    được chỉ định. Chặn cả-mount mạnh hơn nhưng nên thử trong VM trước.
- **Không phá file:** chỉ *từ chối mở* trong lúc watcher chạy; tắt watcher là mở lại bình thường.

## Vì sao auto-chặn vẫn TẮT mặc định

Chặn tự động (không cần người) cần **bằng chứng độ chính xác**. Hiện đã có:

- Reverse shell tiến trình ngắn: **recall 100% (80/80)**, **FP 0** / ~4274 exec benign.
- Luật quét file bắt theo **cấu trúc** → file benign không bị chặn (unit test + live).

Nhưng mới đo **lớp reverse shell**. Trước khi bật auto-arm cho sản phẩm nên: đo FP trên
**dải luật rộng hơn**, chạy đủ lâu trên nền thật, và **chốt ngưỡng arm**. Vì vậy cả hai
kiểu chặn để **opt-in** (`--arm`, `--block`), không tự bật. Đây là nguyên tắc nhất quán:
*một lần chặn nhầm tệ hơn một lần bỏ sót cảnh báo.*

## Ranh giới an toàn (luôn giữ)

- Không bao giờ auto-arm khi chưa chứng minh độ chính xác.
- Không chạy mã độc thật để đo (dùng fixture benign hình-dạng-độc: reverse shell tới
  cổng loopback đóng, ảnh nhúng chuỗi — không có shell, không phát tán).
- Mọi chặn đều đảo ngược (freeze) hoặc fail-open/không phá (file block).
