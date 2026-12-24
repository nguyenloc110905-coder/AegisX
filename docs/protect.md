# AegisX Protect — bảo vệ máy Linux tự động

## Dùng thế nào: chỉ bật hoặc tắt

```bash
aegisx on      # bật: chạy ngay và tự chạy lại mỗi lần đăng nhập (không cần sudo)
aegisx off     # tắt
```

Hoặc không cần terminal: mở menu ứng dụng, chọn **"AegisX — Bật/Tắt bảo vệ"** (mục này
được tạo khi bật lần đầu; mỗi lần bấm sẽ đổi trạng thái và hiện thông báo).

Muốn xem cảnh báo trông thế nào mà không cần mã độc thật: `aegisx try`. Lệnh này tạo
một file và một chương trình **giả**, vô hại, để bạn bấm thử các nút; xong tự dọn dẹp.

## Khi bật lên, AegisX làm gì

| Gặp gì | AegisX làm ngay | Rồi hỏi bạn |
|---|---|---|
| **File tải về có dấu hiệu lạ** (điểm ≥ 60) trong `~/Downloads`/`~/Tải xuống`/`~/Desktop` | **Tạm giữ** file (chuyển vào khu cách ly, không chạy hay mở được, chưa xoá) | **Giữ lại** (file trở về chỗ cũ, sau này không hỏi lại) hoặc **Xoá** (vào Thùng rác, vẫn lấy lại được) |
| **Chương trình nguy hiểm thật** (điểm ≥ 90, bằng chứng lúc chạy, ví dụ reverse shell) | **Tạm dừng** chương trình (SIGSTOP; chưa tắt) | **Thả ra** hoặc **Kết thúc** |
| **Chương trình có hành vi lạ** (điểm 60–89, hoặc chỉ là mã trong file của nó) | Chưa can thiệp | **Tạm dừng**, **Kết thúc**, hoặc bỏ qua |
| Dấu hiệu yếu (điểm < 60, ví dụ PDF có link) | Chỉ ghi nhật ký | Không làm phiền |

### Giữ lệnh lại trước khi nó chạy (exec gate)

Cài bằng `sudo bash scripts/install-exec-guard.sh`. Khi có dịch vụ này, lệnh từ 60 điểm **chưa được
khởi động**: kernel giữ nó trong `execve` (fanotify `FAN_OPEN_EXEC_PERM`, cơ chế của các phần mềm
diệt virus) và popup hỏi **Chặn** hay **Cho chạy**. Lệnh chưa chạy dòng nào nên bấm lúc nào cũng còn
kịp; chọn Chặn thì terminal báo `Operation not permitted`.

- Không ai trả lời: sau 2 phút lệnh dưới 90 điểm được chạy, lệnh từ 90 điểm bị từ chối (sau 1 giờ).
- "Cho chạy" áp dụng cho đúng lệnh đó, đúng nguồn, đúng file, trong 10 phút, và cho các chương trình
  do nó mở ra. `curl A | bash` được phép không có nghĩa là `curl B | bash` được phép.
- Dịch vụ chết, treo, hoặc Protect tắt: mọi lệnh chạy như chưa cài. Chỉ tài khoản thường
  (uid ≥ 1000) bị giữ. Tắt riêng: `sudo systemctl disable --now aegisx-exec-gate`.
- Vẫn chỉ biết sau khi chạy: chuỗi nhiều bước vô hại, và việc làm bên trong một chương trình đã chạy.
  Mã độc cùng tài khoản có thể tắt Protect; khi đó lệnh dưới 90 điểm đang giữ được chạy.

Bấm vào thông báo (hoặc nút **"Xem chi tiết"**) sẽ mở một cửa sổ (kdialog trên KDE, zenity
trên GNOME). Cửa sổ giải thích bằng tiếng Việt chương trình hoặc file đó **làm gì** và **vì
sao đáng lo**, kèm các nút quyết định. Với chương trình, cửa sổ hiện tên, pid, người dùng,
đường dẫn, dòng lệnh đầy đủ, chương trình nào đã mở nó, và bằng chứng. Với file, cửa sổ
hiện tên, thư mục, nội dung thật, SHA-256, và nội dung ẩn tìm thấy. Nếu bạn đóng cửa sổ mà
không chọn, trạng thái an toàn được giữ nguyên: file vẫn bị giữ, chương trình vẫn tạm dừng.
Lần đăng nhập sau, AegisX hỏi lại những quyết định còn dở.

Thư mục tạm (`/tmp`, `/var/tmp`, `/dev/shm`) cũng được quét, nhưng ở đó chỉ hành động khi
điểm ≥ 80, vì các chương trình bình thường ghi file tạm liên tục.

### Vì sao không làm đúng nguyên văn "hỏi rồi mới chặn"

- **Không thể "hỏi có tiếp tục tải không".** AegisX chạy không cần root nên chỉ thấy file
  *sau khi* trình duyệt đã tải xong. Cách tương đương và an toàn hơn là tạm giữ ngay rồi
  hỏi, để không ai lỡ mở file trong lúc chờ.
- **Không hỏi với mọi dấu hiệu lạ.** PDF nào có link cũng "lạ". Hỏi quá nhiều thì người
  dùng sẽ bấm "Giữ lại" theo phản xạ, và bảo vệ mất tác dụng. Ngưỡng hỏi là 60.
- **Chương trình nguy hiểm thật được dừng trước, hỏi sau.** Reverse shell hay chương
  trình xoá dữ liệu gây hại ngay trong lúc popup chờ. Tạm dừng thì đảo ngược được, nên
  nếu báo nhầm chỉ mất vài giây.

## Lệnh nâng cao (không bắt buộc)

| Lệnh | Việc làm |
|---|---|
| `aegisx protect-status` | trạng thái, bộ đếm, sự kiện gần đây |
| `aegisx alerts [--limit N] [--json]` | lịch sử cảnh báo và hành động |
| `aegisx scan-procs [--json] [--min-score N]` | quét toàn bộ phần mềm đang chạy một lần |
| `aegisx scan-downloads [DIR…] [--quarantine]` | quét thư mục tải xuống một lần |
| `aegisx quarantine list` / `restore ID` / `delete ID` | khu cách ly (`restore` cũng đánh dấu tin cậy hash của file) |
| `aegisx frozen` / `aegisx thaw PID [--kill]` | tiến trình đang tạm dừng; thả ra hoặc kết thúc |
| `aegisx trust FILE\|SHA256` | không bao giờ cảnh báo file này nữa |
| `aegisx protect` | chạy ở foreground (Ctrl+C để dừng) |
| `aegisx protect-config [--write]` | xem hoặc ghi file cấu hình mẫu |

Cấu hình nằm ở `~/.config/aegisx/protect.toml` (không bắt buộc). Mọi khoá đều tuỳ chọn,
giá trị sai sẽ quay về mặc định: gõ nhầm không bao giờ làm mất bảo vệ, và
`freeze_threshold` không thể đặt dưới 80. Đặt `mode = "monitor"` nếu muốn AegisX không bao
giờ tự tạm dừng, chỉ hỏi. Trạng thái nằm ở `~/.local/state/aegisx/`; khu cách ly nằm ở
`~/.local/share/aegisx/quarantine/`.

## Kiểm thử trên desktop thật

Popup thật, hộp thoại thật, dịch vụ thật, `~/Downloads` thật, và cả 4 quyết định được bấm
qua nút thông báo thật: xem
[validation/2026-12-24-protect-real-desktop.md](validation/2026-12-24-protect-real-desktop.md).
Lần kiểm thử này tìm và sửa 7 lỗi, trong đó có cảnh báo sai trên PDF bình thường (từ 38
file xuống 0 cảnh báo sai trên 716 file thật).

## Độ phủ tấn công và "chặn thật hay chỉ báo"

99 bài kiểm tra, gồm 12 đối chứng vô hại (`labs/redteam/corpus.py`): **99/99** đúng mức. Bộ đề do
chính nhóm viết, nên con số này chỉ chứng minh cái đã biết không hỏng lại. Khi 5 kiểu
reverse shell tấn công cùng lúc, 101/104 lượt bị chặn trước lệnh đầu tiên của kẻ tấn công;
bash và Perl do kernel từ chối (0 lọt). Riêng `nc -e` lúc máy đang chạy dồn dập hàng trăm lệnh
thì 19/50 lượt kịp chạy một lệnh trước khi bị dừng (lúc rảnh: 0/12). Các bước nhỏ vô hại khi đứng riêng (dò tài khoản,
`setsid`, PATH tạm, script trong pipe) được nối lại và hỏi một lần khi đủ 3 loại từ cùng một
gốc. Số liệu và những gì vẫn không thấy được: xem
[validation/2026-12-24-redteam-coverage.md](validation/2026-12-24-redteam-coverage.md).

## Bằng chứng chạy thật (tái lập được)

`bash labs/demo/protect_demo.sh` không cần root, tự dọn dẹp, và cô lập config/state vào
thư mục tạm. Kết quả đã lưu ở
[validation/data/2026-12-23-protect-demo.txt](validation/data/2026-12-23-protect-demo.txt):

- `evil-wallpaper.png` (PNG nối thêm dòng reverse shell, điểm 90) và `install.sh`
  (`curl … | sh`, điểm 75) → **bị tạm giữ**, chờ quyết định.
- `safe-note.txt` → không bị động vào.
- Tiến trình có hình dạng reverse shell (tới cổng loopback đóng) → **tự tạm dừng sau
  khoảng 1–2 s** (trạng thái `T`). `aegisx thaw` thả nó ra (trạng thái `S`), và
  `quarantine restore` trả file về chỗ cũ.

Trên máy phát triển thật (Fedora 44, 451 tiến trình), `aegisx scan-procs --min-score 30`
**không có cảnh báo sai** và chạy hết 3–9 s, tuỳ phần mềm đang chạy (file nặng nhất khi đo
là một bundle JS do node chạy, mất 5,8 s, nằm trong giới hạn quét). Kiểm thử tự động nằm ở
`apps/api/tests/protect/` (51 test), `apps/api/tests/operator/test_scan_false_positives.py`
(8 test) và `apps/api/tests/operator/test_scan_bounds.py` (3
test), gồm một test quét toàn bộ máy và khẳng định không có tiến trình nào đủ điểm để bị
đóng băng.

## Nguyên tắc an toàn (vì sao chặn được mà vẫn an toàn)

- **Mọi hành động đều đảo ngược được.** Đóng băng là SIGSTOP (không phải kill). Cách ly
  là di chuyển file, không xoá. Xoá vĩnh viễn chỉ xảy ra khi người dùng gõ
  `quarantine delete` và xác nhận.
- **Chỉ đóng băng theo bằng chứng runtime.** Một script chỉ *chứa* dòng nguy hiểm (như
  script demo, test hay công cụ bảo mật) được cảnh báo, nhưng không bị dừng khi chưa hỏi.
  Điều này rút ra từ một lỗi có thật: demo đã tự đóng băng chính nó.
- **Chỉ tự tạm dừng lớp critical (≥ 90).** Lớp reverse shell/critical đã đo được 0 FP
  trên khoảng 4274 exec benign (xem [blocking.md](blocking.md)). Mọi mức thấp hơn đều chỉ
  hỏi. Kết thúc chương trình hay xoá file chỉ xảy ra khi người dùng bấm nút đó.
- **Nội dung do kẻ tấn công kiểm soát được escape.** Dòng lệnh, tên file, chuỗi ẩn đều
  được escape HTML và ngắt dòng trước khi vào cửa sổ chi tiết.
- **Có danh sách tiến trình được chừa**: systemd, sshd, dbus, phiên desktop, chính AegisX
  và toàn bộ dòng tiến trình cha của nó.
- **Kiểm tra pid bị tái sử dụng**: `thaw` chỉ tác động lên đúng tiến trình đã bị đóng băng
  (so khớp thời điểm khởi động), và từ chối pid không do AegisX đóng băng.
- **Bỏ qua tín hiệu "container" với file thực thi đang chạy.** Python, Electron và
  PyInstaller nhúng ZIP một cách hợp lệ (đây là cảnh báo sai đã thấy và đã sửa).
- **Quét luôn có giới hạn thời gian.** `shlex` tốn O(n²) theo độ dài token. Trước đây bộ
  quét tokenize cả dòng, nên một dòng JS minify dài hàng MB khiến daemon kẹt 100% CPU hơn
  10 phút. Lỗi này cũng có thể làm treo `scan-watch --block`. Giờ chỉ đoạn cỡ câu lệnh
  (≤ 4096 ký tự) mới được tokenize, và mỗi file có ngân sách 20 000 câu lệnh ứng viên
  (tệ nhất khoảng 5 s). Lệnh giấu giữa dòng minify vẫn bị bắt. Nếu một bước vẫn chạy lâu,
  SIGTERM lần hai sẽ ngắt ngay.

## Giới hạn

- Không chạy bằng root nên chỉ đọc được file thực thi của tiến trình thuộc người dùng
  hiện tại (dòng lệnh của mọi tiến trình vẫn được kiểm tra), và chỉ đóng băng được tiến
  trình của chính người dùng. Muốn quét on-access toàn mount hoặc chặn mở file, dùng
  `sudo aegisx scan-watch-enable` / `scan-watch --block`.
- Khi có helper eBPF (`realtime-enable`), mọi lệnh được thấy ngay lúc chạy. Không có nó,
  Protect quét `/proc` mỗi giây: tiến trình sống cực ngắn có thể lọt, và không nối được chuỗi.
- Phát hiện dựa trên luật và đặc điểm, không phải chữ ký virus. "Không có cảnh báo"
  không phải giấy chứng nhận sạch.
