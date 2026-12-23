# AegisX Protect — kiểm thử trên desktop thật (2026-12-24)

Máy: Fedora 44, KDE Plasma (Wayland), một người dùng thường (không root). Dùng thông báo
thật, hộp thoại `kdialog` thật, dịch vụ systemd user thật, và `~/Downloads` thật. Mọi
"mối đe doạ" đều là fixture vô hại: reverse shell nhắm tới cổng đóng trên máy, ảnh có
dòng lệnh nối thêm vào cuối, không có gì được thực thi.

## Cách bấm nút như người dùng

Plasma có `org.kde.NotificationManager.InvokeAction(id, action)`, tác động giống hệt cú
click vào nút thông báo. Daemon ghi `asked_user` kèm id của thông báo vào nhật ký, nên
script test biết phải "bấm" thông báo nào. KWin chặn phím và chuột giả lập (XTEST/uinput
cần quyền), nên các nút *bên trong* hộp thoại được kiểm bằng ảnh chụp màn hình, còn
mã thoát 0/1/2 của `kdialog` được kiểm bằng test.

## Kết quả

| Kịch bản | Kết quả |
|---|---|
| Popup file lạ: tiêu đề, tên file, lời giải thích tiếng Việt, nút Xem chi tiết / Giữ lại / Xoá | ✓ (ảnh chụp) |
| Popup chương trình bị tạm dừng: nút Xem chi tiết / Thả ra / Kết thúc | ✓ (ảnh chụp) |
| Hộp thoại chi tiết file: tên, thư mục, nội dung thật, SHA-256, lý do + bằng chứng, nội dung ẩn, 3 nút | ✓ (ảnh chụp, rich text hiển thị đúng) |
| Hộp thoại chi tiết chương trình: pid, người dùng, dòng lệnh, chuỗi tiến trình cha, thư mục làm việc | ✓ (ảnh chụp) |
| Bấm **Xoá** → file vào Thùng rác (`.trashinfo` đúng chuẩn, KDE `trash:/` thấy được, quyền 0400) | ✓ |
| Bấm **Giữ lại** → file về chỗ cũ, hash được tin cậy, không hỏi lại | ✓ |
| Bấm **Thả ra** → tiến trình từ `T` về `S` | ✓ |
| Bấm **Kết thúc** → tiến trình bị tắt | ✓ |
| Đóng hộp thoại không chọn → vẫn tạm dừng / vẫn tạm giữ | ✓ |
| `aegisx on` → dịch vụ `active`, popup chạy được từ bên trong dịch vụ | ✓ |
| File thả vào `~/Downloads` thật (`.part` → đổi tên) → bị tạm giữ **sau 5 ms** | ✓ |
| Tiến trình reverse shell dưới dịch vụ thật → bị tạm dừng, rồi Kết thúc | ✓ |
| Menu "AegisX — Bật/Tắt bảo vệ" (chạy qua `kioclient exec`): bấm 1 lần tắt, bấm đúp ra tắt → bật | ✓ (sau khi sửa) |
| Khởi động lại dịch vụ khi còn câu hỏi dở → popup cũ được gỡ, câu hỏi được hỏi lại | ✓ (sau khi sửa) |
| Lúc rảnh: CPU khoảng 1% một nhân, RAM 76 MB, 0 lần restart | ✓ |

## Lỗi chỉ lộ ra khi chạy thật (đã sửa, đều có test hồi quy)

1. **Popup sót lại sau khi daemon dừng.** Plasma giữ thông báo dù `notify-send` đã chết.
   Đã sửa: dùng `notify-send -p` để biết id, và khi dừng thì gửi SIGINT để `notify-send`
   tự gỡ thông báo của nó.
2. **Hộp thoại chi tiết sót lại sau khi daemon dừng.** Đã sửa: theo dõi các hộp thoại
   đang mở và đóng chúng khi dừng.
3. **systemd giết cả nhóm tiến trình bằng SIGTERM**, nên `notify-send` chết mà không gỡ
   popup. Đã sửa: thêm `KillMode=mixed` vào unit.
4. **Race khi bấm đúp menu:** lần tắt xoá file unit trong lúc lần bật đang khởi động.
   Đã sửa: khoá `flock`, chờ systemd ổn định trước khi quyết định, và không xoá unit nữa.
5. **`aegisx on` không áp dụng bản mới khi dịch vụ đang chạy.** Đã sửa: `enable` rồi
   `restart`.
6. **`protect-status` báo "chưa từng chạy" trong lúc quét khởi động.** Đã sửa: hiện
   "◐ ĐANG KHỞI ĐỘNG".
7. **Cảnh báo sai trên tài liệu thật.** Trong 716 file thật ở `~/Downloads` và `~/Desktop`,
   38 file bị đánh ≥ 60, phần lớn là PDF bình thường (giáo trình, file lab, bản xuất
   Colab). Nguyên nhân: so khớp chuỗi con khiến tên font `/AAAAAB+Calibri` bị coi là
   `/AA`, cộng với byte ngẫu nhiên trong stream nén; ngoài ra `app.asar` có shebang,
   zip có `.exe`, và trang HTML lưu về có `<script>`. Sau khi sửa còn **16 file, đều là
   fixture có chủ đích**: thư mục `aegisx-demo`, các ảnh "DEMO ONLY", và một PDF có
   JavaScript thật tự chạy khi mở. Tức là **0 cảnh báo sai**. Xem
   `apps/api/tests/operator/test_scan_false_positives.py`.

## Lỗi của chính công cụ test (không phải sản phẩm)

- Với `PATH` rỗng, fixture không tìm thấy `sleep`, nên `try` giờ dùng `PATH` cố định cho
  fixture của nó.
- Thử giả lập phím bằng `xdotool` làm KDE mở hộp thoại xin quyền điều khiển bàn phím.
  Hộp thoại đã được đóng mà **không cấp quyền**.

## Bổ sung: reverse shell không phát hiện được theo dòng lệnh

Khi tạo file test reverse shell cho người dùng, lộ ra hai lỗ hổng:

- `bash -c 'while :; do bash -i >& /dev/tcp/…; done'` được **0 điểm**, vì khi tách lệnh
  theo `;` thì câu lệnh là `do bash -i …`, từ khoá `do` che mất lệnh thật. Đã sửa ở bộ
  tách lệnh dùng chung: bỏ từ khoá shell đứng đầu câu lệnh, và chấm điểm từng câu lệnh
  trong `-c`. Kết quả: vòng `while`/`for`/`if` đều đạt 75–90; vòng lặp vô hại vẫn 0.
- Reverse shell chạy **từ một script** có dòng lệnh chỉ là `bash -i`; redirect do shell
  cha xử lý nên không xuất hiện trong argv. Dấu hiệu mới `PROC_SHELL_STDIO_SOCKET` (95)
  là một shell có stdin và stdout đều là **socket TCP/UDP**, đối chiếu inode với
  `/proc/PID/net/tcp*`, nên Unix socket của IDE hay terminal không bị tính.

Chạy thật `bash ~/aegisx-thu/reverse-shell-local.sh` với một listener ở `127.0.0.1:4444`:
script bị cảnh báo (điểm 90, hỏi Tạm dừng/Kết thúc), và shell đã kết nối bị **tự tạm
dừng** (điểm 95). Cả hai được kết thúc bằng nút thật. Quét lại máy thật: 0 cảnh báo sai
ở cả tiến trình lẫn 716 file.

## Bổ sung: bám trụ (persistence) và cổng mở ra ngoài

Người dùng tự test, và phát hiện 2 chỗ AegisX chưa thấy:
`(crontab -l; echo "* * * * * /tmp/svchost") | crontab -` và `nc -lvnp 4444`.

- **Theo dõi bám trụ** (`protect/persistence.py`): crontab, `~/.config/autostart`,
  `~/.config/systemd/user`, `~/.bashrc`/`.profile`/`.zshrc`. Kiểm tra lúc khởi động và
  15 giây một lần. Mỗi lệnh được chấm bằng bộ luật, cộng hai dấu hiệu: chạy chương trình
  trong thư mục tạm (85) và dùng tên chương trình hệ thống Windows (60). Nút "Gỡ bỏ" xoá
  đúng dòng đó (crontab và shell rc đều được sao lưu trước), hoặc tạm giữ file
  autostart/unit; nút "Giữ lại" ghi nhớ để không hỏi lại.
- **`nc`/`ncat`/`socat` nghe trên địa chỉ không phải loopback** → `PROC_NETTOOL_LISTEN`
  (65, chỉ hỏi). Shell và công cụ mạng được kiểm tra lại trong 20 giây đầu đời, vì việc
  kết nối hay mở cổng có thể xảy ra sau lần kiểm tra đầu.

Trên máy thật: trong 29 mục bám trụ chỉ bắt đúng `* * * * * /tmp/svchost` (điểm 85),
0 cảnh báo sai. Dịch vụ thật báo được dòng crontab ngay khi khởi động, báo `nc -lvnp`
trong vòng 4 giây, và tự gỡ popup về `nc` sau khi `nc` thoát.

Điểm mù còn lại: `$(echo … | base64 -d)` gõ trong shell đang mở chạy lệnh đã giải mã
ngay trong shell đó; AegisX chỉ thấy các tiến trình con (`base64`, rồi lệnh thật). Nếu
lệnh thật nguy hiểm, nó vẫn bị bắt theo hành vi của chính nó.

## Bổ sung: lệnh chạy quá nhanh (eBPF exec stream)

Lượt test thứ ba của người dùng: AegisX chỉ báo `[kworker]` giả (sống 5 giây). Mọi lệnh
khác đều chạy xong trong vài mili giây, nằm giữa hai lần quét `/proc` cách nhau 1 giây.

- **Luồng exec eBPF** (`protect/execstream.py`): Protect giờ đọc helper eBPF đã cài
  (`/usr/libexec/aegisx/aegisx-ebpf-helper`, quyền `cap_bpf,cap_perfmon`, không cần root).
  Mỗi lần chạy chương trình đều đi qua bộ luật kèm argv lấy từ kernel. Không có helper
  thì quay về quét `/proc`.
- **Pipeline vào shell**: một `sh`/`bash` không có script và không có `-c`, được chạy
  trong vòng 3 giây cùng cha với `base64 -d`/`xxd -r`/`openssl -d` (70) hoặc
  `curl`/`wget` (75), chính là `… | base64 -d | sh` / `curl … | sh` nhìn từ bên ngoài.
- **Script chạy từ `/dev/shm`** (80), hoặc từ `/tmp` (55, chỉ ghi nhận).
- **Ngữ cảnh** (chỉ ghi nhận, không popup): `touch -t/-d/-r` (50), `find -perm -4000` (45).
- Lệnh đã chạy xong thì hiện popup *"Vừa có một lệnh đáng ngờ chạy trên máy"*, chỉ có
  nút xem chi tiết, vì không còn gì để dừng.

Chạy lại đúng các lệnh của người dùng trên dịch vụ thật: pipeline base64 → popup 70,
script trong `/dev/shm` → popup 85, `[kworker]` → popup 85, `find -perm` và `touch -t` →
ghi nhận. Không bị báo: `echo … > /dev/null`, `crontab -l | cat` (không cài gì), và
`bash -i >& /dev/tcp/…` tới cổng đóng (kết nối thất bại trước khi chạy được gì).
Soak 90 giây trên máy thật: 0 popup sai.
