# AegisX CLI Manual

This is the operator manual for the current Linux development bundle. It runs AegisX from a source
checkout; it is not yet a standalone signed endpoint package.

## Rule pack mới: điểm 0–100 và Incident cần xử lý

Phiên bản Behavior Detection v2 bổ sung14 rule, tổng20 rule mặc định. Điểm được
dùng để ưu tiên xử lý:1–39 ngữ cảnh,40–69 cần xem,70–89 ưu tiên cao,90–100 khẩn.
Điểm không tăng chỉ vì một hoạt động lặp nhiều lần. Tín hiệu mới đủ mạnh (>=80,
đúng nguồn/đủ dữ liệu/đúng tham chiếu) tự tạo Incident OPEN/UNDETERMINED, có lệnh
mở bằng chứng. Đây là hồ sơ cần xem, không tự đổi thành xác nhận mã độc hay chặn.

```bash
aegisx status
aegisx detections --rule BASH_SOCKET_SHELL_V1 --limit 5
aegisx detections --rule PYTHON_SOCKET_SHELL_V1 --limit 5
aegisx incidents --status OPEN --limit 5
aegisx show incident INCIDENT_UUID
```

Demo không phá máy, chạy bằng user thường trong checkout đã cập nhật:

```bash
python3 labs/safe-behaviors/high_priority.py bash --seconds 75
python3 labs/safe-behaviors/high_priority.py python --seconds 75
```

Mẫu Bash dự kiến Incident100, Python95. Chúng mở socket thật chỉ trên127.0.0.1;
đầu nhận không gửi byte/lệnh vào shell. Ctrl+C dọn nhóm tiến trình thử. Dùng PID
và thời điểm script in ra để đối chiếu Event của Incident. Không chạy các command
xóa/ghi đĩa thật để thử rule phá hoại. [Bảng14 rule, cách tính, điều kiện và giới
hạn](behavior-detection-v2.md). Rule command mới đọc snapshot nên lệnh quá ngắn
có thể bị bỏ sót; eBPF process lifecycle vẫn giữ realtime như trước.

Các phần dưới mô tả những lát cắt trước đó; câu “sáu rule” là bộ cũ, không phải
tổng registry hiện tại. Không cần cài thêm helper hay cấp quyền mới cho pack này.

## Đọc trạng thái và Detection bằng tiếng Việt

```bash
aegisx status
aegisx watch --interval 5 --count 2
aegisx detections --limit 10
aegisx show detection DETECTION_UUID
# Dữ liệu chính xác cho debug và script:
aegisx detections --limit 10 --json
aegisx show detection DETECTION_UUID --json
```

`status`/`watch` mặc định hiển thị trạng thái database, nguyên bản tóm tắt runtime
cục bộ và số thiết bị đã đăng ký/gửi gần đây/cũ hoặc chưa gửi. Incident có đủ
tham chiếu bằng chứng và Incident thiếu bằng chứng được đếm riêng; tín hiệu 24 giờ
tách số nhóm, số match có điểm và match thông tin. Số đếm lấy từ projection tổng,
không đếm lại danh sách tóm tắt bị giới hạn 20 mục. `watch` là lấy mẫu trạng thái,
không phải luồng Event liên tục. Runtime thiếu/cũ hoặc chưa rõ không được suy thành
đang thu thập khỏe; không có match/Incident không chứng minh máy an toàn hay đủ độ phủ.

### `aegisx live` — luồng phát hiện realtime (khác `watch`)

```bash
aegisx live                 # giám sát tiến trình thật qua /proc, báo ngay khi có
aegisx live --all           # hiện cả tiến trình lành tính (dim) để thấy dòng chảy
aegisx live --interval 0.1  # quét nhanh hơn, giảm bỏ lỡ tiến trình ngắn
aegisx live --demo          # chiếu mẫu phổ điểm qua engine, không đọc /proc
aegisx live --once          # quét một lần các tiến trình hiện tại rồi thoát
aegisx live --notify        # bung popup desktop + ghi log cảnh báo khi có nguy hiểm
aegisx live --notify-test   # gửi một thông báo mẫu rồi thoát (kiểm tra kênh)
```

`live` đọc `/proc` liên tục, biến **mỗi tiến trình mới** thành observation argv rồi
chạy qua **đúng engine detection**, in cảnh báo (tô màu theo severity, gắn cờ
`⚑ Incident` khi điểm ≥ 80) ngay lúc tiến trình xuất hiện. Nó **không thực thi gì
và không ghi vào journal/PostgreSQL** — đây là đường bằng chứng snapshot/argv, không
phải eBPF. Vì vậy tiến trình bắt đầu và kết thúc giữa hai nhịp quét có thể bị bỏ lỡ
(mô hình snapshot, không phải thu kernel không mất mát); nhịp snapshot của agent còn
chậm hơn (mặc định 30 giây). Khác với `watch` (chỉ in lại bản tóm tắt database định
kỳ), `live` là luồng Detection chạy ngay trên hoạt động thật của máy.

Thử an toàn ở terminal khác (vô hại, không sudo, tự kết thúc):

```bash
python3 labs/safe-behaviors/high_priority.py bash --seconds 8     # BASH_SOCKET_SHELL (critical)
python3 labs/safe-behaviors/high_priority.py python --seconds 8   # PYTHON_SOCKET_SHELL (critical)
```

#### Tương quan chuỗi tấn công (attack sequence)

`live` không chỉ bắn các cảnh báo rời. Nó **gộp các phát hiện cùng một dòng dõi
tiến trình** (reverse shell sinh ra các lệnh né tránh/cắm rễ/leo quyền phía sau)
trong một cửa sổ thời gian thành **một sự cố** — in dòng `⚑ ATTACK SEQUENCE` kèm
chuỗi giai đoạn (ví dụ `command & control → defense evasion → persistence`) và
điểm tổ hợp. Nó **chỉ nối tiến trình nào bản thân đã bị phát hiện** (con có cha
cũng bị cờ, hoặc ngược lại), **không gộp qua tổ tiên vô hại** như init, nên hoạt
động không liên quan vẫn tách riêng. Xem minh họa đầy đủ bằng `aegisx live --demo`.

#### Response: báo cho người dùng không cần mở terminal (`--notify`)

Người dùng thường **không ngồi nhìn log**. Với `--notify`, mỗi phát hiện **nguy hiểm**
(điểm ≥ ngưỡng, mặc định 60 = high/critical) sẽ:

1. **Bung một popup hệ thống** qua `notify-send` (kênh desktop chuẩn của GNOME/KDE…)
   — hiện ở góc màn hình kể cả khi không có cửa sổ terminal nào mở;
2. **Ghi một dòng JSON** vào `~/.local/state/aegisx/alerts.log` để có vết tra cứu sau.

```bash
aegisx live --notify                     # ngưỡng mặc định 60 (high + critical)
aegisx live --notify --notify-threshold 80   # chỉ báo mức critical/incident
aegisx live --notify-test                # thử kênh thông báo, không cần chạy gì
aegisx live --demo --notify              # test CẢ LOẠT rule + thông báo (an toàn)
```

`--demo --notify` đưa một chuỗi lệnh đại diện cho **mọi họ rule** (reverse shell
bash/nc/socat/python, download|sh, base64|bash, `dd` of=/dev/sda, `rm -rf /`,
`auditctl -e 0`, `setenforce 0`, `ufw disable`, `chmod u+s`, `useradd -o -u 0`,
ghi `authorized_keys`, miner, `chattr +i`, `unset HISTFILE`) qua **engine thật**
rồi bung thông báo — **không lệnh nào được thực thi**. Mỗi lần chạy cho 15 popup
(các rule ≥60); hai rule mức medium (`chattr` 50, `unset HISTFILE` 35) vẫn hiện ở
terminal nhưng **không** báo (dưới ngưỡng); ba lệnh benign song sinh im hoàn toàn.
Đây là cách kiểm tra nhanh cả phổ phát hiện + phản hồi mà không đụng tới hệ thống.

Cùng một tiến trình (pid + bộ rule) chỉ báo **một lần** (chống spam). Nếu máy không
có `notify-send`, nó **tự hạ về chỉ-ghi-log** thay vì lỗi. Đây là **response tư vấn**:
nó **không kill, không chặn, không đổi trạng thái hệ thống** — chỉ báo cho con người.
Việc chặn tự động được hoãn có chủ đích vì còn phụ thuộc độ chính xác (một cú kill
nhầm còn hại hơn một cảnh báo bị bỏ lỡ).

Chạy nền để quên đi (bật lúc đăng nhập, popup tự nổi khi có sự cố):

```bash
nohup aegisx live --notify --interval 0.05 >/dev/null 2>&1 &
# hoặc gói thành một systemd --user service để tự khởi động cùng phiên đăng nhập
```

#### Chặn an toàn: đóng băng tiến trình đảo-ngược-được (`--respond`)

Năng lực "chặn" đầu tiên của AegisX **cố ý thận trọng**: thay vì `SIGKILL` không thể
hoàn tác, một phát hiện điểm cao có thể **đóng băng tiến trình bằng `SIGSTOP`** —
**đảo ngược được** bằng `SIGCONT` — nên một hành động nhầm được gỡ bỏ chứ không gây
chết chóc.

```bash
aegisx live --respond               # DRY-RUN: chỉ in "sẽ đóng băng", KHÔNG chặn
aegisx live --respond --arm         # BẬT chặn thật: đóng băng khi score >= 90
aegisx live --respond --arm --respond-threshold 95   # chỉ chặn mức cao nhất
```

Ba lớp an toàn: (1) **mặc định dry-run** — không chặn gì nếu không có `--arm`, chỉ
báo cái nó *sẽ* chặn; (2) **danh sách bảo vệ** — không bao giờ đóng băng pid 1,
systemd, sshd, dbus, dòng dõi tiến trình của chính bộ giám sát (không tự khóa mình,
không tắt chính nó), và tiến trình nhân; (3) **nhật ký mọi quyết định** vào
`~/.local/state/aegisx/response.log`, và **tự thả toàn bộ** tiến trình đã đóng băng
khi thoát (Ctrl+C). Dùng khi cần: `aegisx thaw <pid>` chưa có, nhưng mọi freeze đều
được nhớ và thả tự động.

**Tự động chặn (không cần người xác nhận) vẫn để tắt** cho tới khi độ chính xác được
chứng minh đủ cao — module này cung cấp *cơ chế*, không phải một công tắc hủy luôn-bật.

`detections` và `show detection` giữ rule ID, severity, timestamp, device UUID và
in lệnh mở đúng Detection/Event nguồn. Mỗi rule mở đầu bằng câu tiếng Việt thông
thường, sau đó mới nêu điều kiện kỹ thuật và giới hạn. Bước tiếp theo là mở Event
nguồn và đối chiếu với hoạt động bạn dự kiến; `status` in sẵn lệnh mở danh sách
Detection. Giá trị **Điểm đóng góp** là điểm của match
đã lưu, không phải điểm rủi ro toàn máy hay xác suất mã độc. Sáu rule có diễn giải:

| Rule | Điều đã quan sát và giới hạn |
| --- | --- |
| `LISTENER_OPENED` | Điểm lắng nghe xuất hiện giữa snapshot; không xác nhận kết nối từ xa/tấn công. |
| `EFFECTIVE_UID_ZERO_TRANSITION` | EUID khác 0 đổi sang 0 trong cùng initial user namespace; sudo hợp lệ cũng tạo được. |
| `EXEC_TEMP_PATH` | Exec qua vùng tạm với real UID khác 0; chưa biết file thực sự/nội dung. |
| `EXEC_TEMP_PATH_UID0` | Exec qua vùng tạm với real UID 0; không chứng minh tăng quyền/effective UID. |
| `EXEC_FD_PATH` | Exec qua đường dẫn FD; không xác định file phía sau hay mã độc chạy trong RAM. |
| `EXEC_ZERO_LINK_FILE` | File regular cuối exec có 0 hard link ở ngữ cảnh kernel v2; chưa biết ý định xóa/script gốc/nội dung. |

Rule lạ chỉ có diễn giải chung, không được gán hành vi của rule khác. Raw `reason`
giữ nguyên trong `show detection UUID --json`; phần chữ không dịch reason thành
kết luận mới. Chuỗi trong phần hiển thị được escape ký tự điều khiển và rút gọn
sau tối đa 512 ký tự đã escape (có nhãn); UUID hợp lệ vẫn đầy đủ, copy được.
Phần hiển thị chỉ đọc projection đã có, không đọc thêm raw telemetry.

Đầu danh sách ghi `offset` và `has_more`; nếu còn trang, giữ nguyên bộ lọc/`--limit`
và dùng offset tiếp theo đã in. Danh sách rỗng chỉ nói truy vấn đã chọn không có
kết quả. Chi tiết Detection ghi `evidence_has_more` khi có danh sách Event bằng
chứng bị giới hạn 200 mục. Các lệnh khác giữ cách hiển thị hiện tại; mọi `--json`
giữ schema, dữ liệu, thứ tự và escaping cũ (watch vẫn NDJSON).

Đây chỉ là thay đổi cách đọc kết quả. Kiểm thử SQLite subprocess và renderer đã
chạy; chưa có acceptance PostgreSQL hoặc native capture mới cho thay đổi này.

### `aegisx scan` — bóc tách file tĩnh, biết nội dung TRƯỚC khi chạy

`live` phát hiện *sau* khi tiến trình chạy. `scan` làm một bước sớm hơn: đọc một
file **đang nằm yên** (ví dụ vừa tải về), **không thực thi gì**, và hỏi **chính
26 rule** xem file đó sẽ chạy lệnh gì nếu được khởi động.

```bash
aegisx scan tai-ve.sh                 # quét một file, in điểm + rule khớp
aegisx scan *.sh *.py --json          # nhiều file, kết quả máy đọc được
aegisx scan nghi-ngo.bin --notify     # bung popup + ghi log nếu file nguy hiểm
```

Nó kết hợp ba lớp, tất cả **chỉ đọc byte**:

1. **Chạy engine lên nội dung file.** Với script (sh/python/perl…) là trực tiếp;
   với ELF/nhị phân là quét các chuỗi nhúng. Nên `curl … | sh`, `/dev/tcp`,
   `setenforce 0`, địa chỉ `stratum+tcp`… bị bắt ngay trong file tĩnh, trước khi chạy.
2. **Tín hiệu tĩnh:** loại file (magic), SHA-256, **entropy (phát hiện đóng gói/nén
   UPX)**, chuỗi khả nghi.
3. **Nội dung ẩn / sai định dạng** — chống mã độc giấu trong file "lành", phủ
   nhiều định dạng:
   - **Ảnh** (PNG/JPEG/GIF): `FILE_TYPE_MISMATCH` (đuôi `.png` nhưng là script/ELF),
     `IMAGE_TRAILING_DATA` (dữ liệu nối sau điểm kết thúc — polyglot),
     `EMBEDDED_EXECUTABLE` (ELF/shebang/ZIP/PHP nhúng trong ảnh).
   - **SVG**: `SVG_EMBEDDED_SCRIPT`, `SVG_EVENT_HANDLER`, `SVG_ACTIVE_CONTENT`.
   - **HTML**: `HTML_SCRIPT`, `HTML_IFRAME`, `HTML_EVENT_HANDLER`,
     `HTML_OBFUSCATION` (eval/atob/document.write).
   - **PDF**: `PDF/Launch`, `PDF/JavaScript`, `PDF/OpenAction`, `/EmbeddedFile`, `/URI`.
   - **RTF**: `RTF_EMBEDDED_OBJECT` (`\objdata` — đối tượng OLE nhúng).
   - **ZIP / Office / OpenDocument / JAR / APK**: `OFFICE_MACRO` (VBA
     `vbaProject.bin`/macro Basic), `EMBEDDED_EXECUTABLE` (file `.exe/.js/.ps1…`
     bên trong), kèm **liệt kê nội dung archive** và lộ **comment của ZIP**.
   - **`.desktop` (Linux)**: tách `Exec=`/`TryExec=` và chạy qua engine — bắt một
     launcher giả khởi động reverse shell / `curl|sh`.

Ngoài ra nó **lộ nội dung đọc được giấu trong file** nơi một ảnh/nhị phân lẽ ra
không nên có chữ: **JPEG comment**, **PNG tEXt/zTXt**, dữ liệu nối sau điểm kết
thúc ảnh, và chuỗi ngôn ngữ tự nhiên nhúng trong nhị phân — "thấy text thì thả
text, thấy code thì thả code". Chỉ lộ nội dung **thật sự có trong byte** (không
phải steganography LSB — cái đó cần giải mã riêng). Ảnh sạch không bị nhiễu
metadata (ICC/JFIF… bị lọc).

Điểm và severity dùng **đúng thang 0–100** như phần runtime; `--notify` đẩy vào
cùng kênh cảnh báo của `live`. Mã thoát: 0 sạch, 2 medium, 3 high, 4 critical —
dùng được trong script/CI. **Không khớp rule nghĩa là không nhận ra hành vi nguy
hiểm, KHÔNG phải chứng nhận file sạch.**

## Đọc gọn các match chạy qua FD

```bash
aegisx fd-summary
aegisx fd-summary --json
aegisx fd-summary --scan-limit 1000 --limit 10
```

FD là đường dẫn tham chiếu tới file đang mở, không tự đồng nghĩa “mã độc chạy trong RAM”.
Lệnh này chỉ đọc dữ liệu đã lưu, không cần sudo, không tự khởi động stack hay sửa rule.
Mặc định xem 24 giờ gần nhất theo UTC; gom theo thiết bị, mức/điểm đã lưu, nhóm
real UID và dạng đường dẫn. `real_uid_zero` chỉ là real UID0 tại lần exec, không
chứng minh tăng quyền hay quyền effective UID. `unknown` nghĩa là thiếu/sai dữ liệu,
không phải “an toàn”. Nhóm không xác định file thực sự phía sau FD.

- `match_count`: số Detection đã đọc trong nhóm, không phải số vụ tấn công.
- `process_incarnations`: số phiên process trong nhóm, phân biệt boot/PID/start time.
  Một process có thể xuất hiện ở nhiều nhóm; không cộng các nhóm thành số process toàn máy.
- `unknown_process_identity_count`: số match không đủ danh tính process đáng tin.
- `scan_truncated=true`: vượt giới hạn quét; các số chỉ mô tả phần mới nhất đã đọc.
- `groups_truncated=true`: còn nhóm chưa hiển thị; tăng `--limit` tối đa200.

Giới hạn quét mặc định/tối đa20000 Detection, đọc từng lô500; xuất tối đa200nhóm.
Nếu vượt quét, chia khoảng thời gian, không hiểu báo cáo là tổng toàn bộ lịch sử:

```bash
aegisx fd-summary --since 2026-10-28T00:00:00Z --until 2026-10-28T01:00:00Z
```

Khoảng `[since,until)` gồm đầu, không gồm cuối; tối đa7ngày. Có thể thêm `--device UUID`.
Mỗi nhóm in sẵn `aegisx show detection UUID` và `aegisx show event UUID` để mở mẫu
bằng chứng. Đây chỉ là mẫu mới nhất, không thay thế toàn bộ nhóm. Event/Detection
gốc và điểm low/10 giữ nguyên; không có allowlist, xóa, giảm điểm hay block tự động.

Lệnh này giảm lượng dòng cần đọc, **chưa giảm tỷ lệ match nhầm**. Muốn kết luận
đáng nghi hơn cần bằng chứng về file thực sự/nguồn thực thi, không đoán theo tên FD.

## Theo dõi đổi quyền — nhánh thử nghiệm credential foundation

Phần này chưa tự được cài lên máy đang dùng. `credentials-check` chỉ kiểm tra sơ bộ;
`credentials-status` chỉ xác nhận consent khớp helper, **không** khẳng định đang thu
thập. `aegisx status`/`watch` đọc heartbeat mới để phân biệt lifecycle và credentials.

```bash
aegisx credentials-check
aegisx credentials-status
aegisx status
```

Chỉ sau khi đã review/tích hợp nhánh thử nghiệm và muốn cấp consent riêng:

```bash
aegisx stop
aegisx credentials-enable --yes
aegisx start
aegisx status
```

Lệnh enable chạy kiểm tra native bằng một tiến trình con tạo user namespace riêng,
không lấy root trên máy thật. Nếu kernel/chính sách từ chối, cài đặt thất bại và
khôi phục cấu hình/helper/consent cũ, không xin quyền rộng hơn. Python không chạy root.
Phải dừng dịch vụ trước; launcher lock từ chối thay đổi khi đang chạy. Không cần
nhập mật khẩu vào file, lệnh hay gửi qua chat; sudo dùng cơ chế hỏi mật khẩu thông thường.

```bash
aegisx events --event-type process.credentials_changed --limit 20 --json
aegisx detections --rule EFFECTIVE_UID_ZERO_TRANSITION --limit 20 --json
aegisx show event EVENT_UUID --json
# Tắt riêng credentials; giữ lifecycle và toàn bộ bằng chứng:
aegisx stop
aegisx credentials-disable --yes
aegisx start
```

`credential_change` hiển thị UID/GID trước/sau, namespace, TGID/TID và thời điểm.
EUID đổi từ người dùng thường sang0 chỉ là tín hiệu low/10: sudo hoặc công cụ hợp
lệ cũng có thể tạo nó. Không đồng nghĩa phát hiện khai thác, không tự tạo Incident,
không chặn tiến trình. Không tự chạy fixture đổi UID0 trên máy thật; validator chỉ
dành cho VM đã ghi nhận cho phép. Xem báo cáo acceptance để biết phạm vi đã test.

## Install once

Required on the machine:

- Linux, Git, and `uv`;
- Python 3.12 (downloaded by `uv` when needed);
- either Docker Engine with Docker Compose, or Podman with `podman-compose`.

From the repository root:

```bash
./scripts/install-aegisx
aegisx doctor
```

The installer places the `aegisx` command in the user environment through `uv tool install`. If the
shell cannot find it, add `$HOME/.local/bin` to `PATH`, restart the shell, then rerun `aegisx doctor`.

Mặc định installer hỏi trước khi bật giám sát chạy ngầm và khởi động cùng máy.
`--yes` xác nhận tự động, không thay thế quyền quản trị. Muốn chỉ cài CLI, dùng
`./scripts/install-aegisx --no-service` (không tắt một service đã có).
Python/API/agent luôn chạy bằng tài khoản thường. Để chạy trước khi đăng nhập,
installer kiểm tra `Linger=yes`; nếu bị từ chối quyền, chạy đúng lệnh
`sudo /usr/bin/loginctl enable-linger UID` được in ra rồi thử lại.
Không đưa mật khẩu vào lệnh/script. Home/checkout và container provider phải truy cập
được lúc boot; home mã hóa chỉ mở sau đăng nhập không đáp ứng điều kiện này.

## Choose process collection mode

AegisX always supports **Standard polling**. **Enhanced realtime** is optional and observes Linux
process fork/exec/exit closer to kernel time. It does not make network collection realtime and does
not block an attack.

Read-only checks need neither Compose/PostgreSQL nor administrator access:

```bash
aegisx realtime-check
aegisx realtime-status
```

`realtime-check` verifies OS/architecture/kernel BTF, the locally built helper, fixed safe paths,
and required capability tools. It does not grant permission. `realtime-status` verifies the exact
installed helper hash, versioned consent receipt, file owner/mode, approved capability set, and the
effective agent mode (`environment`, `.env`, or default).

To enable interactively:

```bash
aegisx stop
aegisx realtime-enable
aegisx start
```

The menu has no default. Choose `1` for Enhanced realtime, `2` to keep Standard polling without
changing the host, or `q` to cancel. Automation must state consent explicitly:

```bash
aegisx stop
aegisx realtime-enable --yes
aegisx start
```

Only this confirmed operation invokes `sudo`. It stages one fixed root-owned helper at
`/usr/libexec/aegisx/aegisx-ebpf-helper`, verifies its SHA-256 after the privileged copy, grants
exactly `CAP_BPF,CAP_PERFMON`, runs a bounded harmless attach/load proof, and activates it atomically.
It never grants `CAP_SYS_ADMIN`, modifies sudoers, elevates the Python agent, reads arbitrary files,
captures packets, or changes firewall rules. If verification fails, polling remains active; an
upgrade failure restores the previous helper and receipt.

Disable with explicit confirmation:

```bash
aegisx stop
aegisx realtime-disable
aegisx start
# or for automation
aegisx realtime-disable --yes
```

Disable stops only a process executing the exact installed helper inode, removes its capabilities,
binary and receipt, selects mode `off`, and resets only the non-evidence process baseline so the
next complete polling snapshot is baseline-only. It does **not** delete identity, token, SQLite
journal, PostgreSQL, Event, Detection, Candidate, or Incident data. Stop collection before
changing helper consent: a running worker holds the safety lock. Start again afterward.

Enhanced mode requires Linux kernel 5.8+, readable `/sys/kernel/btf/vmlinux`, little-endian
`x86_64` or `aarch64`, file-capability support, and a helper built for the machine. This source
bundle can build it when Rust, Clang, `bpftool`, and libbpf development packages are available. An
unsupported host should stay on Standard polling; broad privilege is not a supported workaround.

## Start headlessly and query from a second terminal

```bash
aegisx run
```

Lệnh trả về sau khi systemd nhận yêu cầu chạy ngầm, không có giao diện và không cần
giữ terminal mở. Dependencies được chuẩn bị khi cài, không tải/cài lại lúc boot.
Worker khởi động PostgreSQL, migration, API rồi agent sau readiness.

```bash
aegisx service-status       # trạng thái unit, KHÔNG chứng minh collector khỏe
aegisx status               # heartbeat/coverage và bằng chứng thực tế
aegisx logs --follow        # Ctrl+C chỉ thoát xem log
aegisx restart              # áp dụng thay đổi .env/realtime
aegisx stop                 # dừng service, không xóa dữ liệu
aegisx service-disable --yes # dừng và bỏ tự chạy; giữ unit/dữ liệu/linger
aegisx service-install --yes # chuẩn bị lại và bật service
aegisx service-uninstall --yes # bỏ unit; giữ dữ liệu/helper/linger
```

Linger được giữ lại khi gỡ vì dịch vụ khác của tài khoản có thể cần nó. Unit khác,
unit bị sửa hoặc drop-in không được duyệt sẽ bị từ chối, không ghi đè. Chỉ một
drop-in timeout Fedora đã kiểm tra chính xác hash được chấp nhận. Service thử lại
tối đa3 lần/300giây, cách10giây. Nếu báo `start-limit-hit`, sửa nguyên nhân qua log,
rồi chạy `systemctl --user reset-failed aegisx.service` và `aegisx start` (hoặc chờ
hết cửa sổ giới hạn). Không reset liên tục để che lỗi.
Không tự cập nhật dependencies, không tự chặn/kill hoạt động bị nghi ngờ.

Nếu máy có cả Docker và Podman, hai bên có thể chứa hai database khác nhau dù
cùng tên project. Ghi provider đang chứa dữ liệu thật vào `.env` để boot không
phụ thuộc biến của terminal, ví dụ `AEGISX_COMPOSE_COMMAND="podman compose"`.
Ưu tiên: override truyền vào > biến môi trường > `.env` > Docker/Podman fallback.
Provider đã chọn nhưng lỗi sẽ báo lỗi, không tự nhảy sang database khác. Cấu hình
trùng/rỗng/sai dấu nháy bị từ chối. Không reset token hoặc journal để xử lý HTTP401.

Chế độ chẩn đoán: `aegisx run --foreground` giữ log trên terminal; Ctrl+C dừng
API/agent do launcher tạo. Không chạy song song với service. Khi không có unit được
cài, `aegisx stop` giữ hành vi cũ là dừng PostgreSQL. Database chạy sẵn trước worker
được giữ nguyên khi worker dừng; database do worker bật sẽ được dừng, không xóa volume.
`--no-ui` chỉ còn là cờ tương thích, không thay thế `--foreground`.

Các lệnh đọc:

```bash
aegisx status
aegisx devices
aegisx detections --severity medium --limit 20
aegisx incidents --status OPEN
aegisx watch --interval 5
```

`status` cho biết số bằng chứng lưu, nhóm rule trong 24 giờ, Incident cần chú ý và
heartbeat agent cục bộ. `watch` in tóm tắt định kỳ, KHÔNG đổ từng Event ra màn hình;
Ctrl+C chỉ dừng watch, không dừng agent. Chờ tối thiểu2giây, mặc định5giây sau mỗi
truy vấn hoàn tất. Dùng `--count 3` nếu chỉ muốn3mẫu.

Lệnh đọc KHÔNG khởi động Docker/Podman, migration, sudo hoặc lấy khóa `run`. Cần
môi trường API đã chuẩn bị (`uv sync --project apps/api`) và PostgreSQL đang chạy.
DB không truy cập được là lỗi, không phải "không có phát hiện". Chạy `aegisx run`
để yêu cầu bật service đã cài, không dùng lệnh đọc để bật ngầm.

### Bộ lọc, phân trang và bằng chứng

```bash
aegisx events --event-type process.exec_observed --limit 50 --offset 0
aegisx detections --rule EXEC_TEMP_PATH --since 2026-10-23T00:00:00+07:00
aegisx candidates --limit 20
# Thay các giá trị bên dưới bằng UUID lấy từ kết quả thực tế:
aegisx show detection DETECTION_UUID
aegisx show event SOURCE_EVENT_UUID
aegisx show candidate CANDIDATE_UUID
aegisx show incident INCIDENT_UUID
```

`devices/events/detections/candidates/incidents` nhận `--limit` (1..200, mặc định50),
`--offset` (0..100000), `--device UUID`, `--since/--until` (ISO8601 có múi giờ,
bao gồm hai biên). Devices lọc ngày đăng ký; loại khác lọc timestamp Event/Detection,
bắt đầu Candidate hoặc bằng chứng cuối Incident. UUID lấy từ `devices`, không dùng tên máy.

`--severity` lọc chính xác: Event `normal/low/medium/high`, Detection/Incident
`informational/low/medium/high/critical`. Chỉ Detection có `--rule`, Event có
`--event-type`, Incident có `--status OPEN/INVESTIGATING/RESOLVED`; sai loại bị từ chối.
Các trang sắp timestamp giảm rồi UUID tăng. `has_more=true`: tăng offset bằng limit.
Đây không phải snapshot cố định; dữ liệu mới có thể dịch trang, nên dùng khoảng thời
gian cố định khi điều tra. Một trang không phải toàn bộ lịch sử. Timeout mỗi truy vấn15giây.

Detection có `source_event_id` và `evidence_event_ids`; Candidate/Incident có ID
liên kết trong `evidence`. Incident thêm `timeline` chuyển trạng thái. Không đổi trạng
thái qua CLI đợt này. `show device UUID` xem đăng ký/độ mới. Mỗi danh sách liên kết/
timeline tối đa200 và báo `has_more`; chưa phân trang phần liên kết vượt200 trong show.
Truy vấn trực tiếp ID không bị giới hạn bởi trang list. Không xuất device token/digest,
Event payload/metadata thô hoặc biến môi trường; ký tự điều khiển được escape.

### JSON và script

```bash
aegisx detections --limit 100 --json
aegisx status --json
aegisx watch --json --interval 5 --count 3
```

JSON có `version=1`. Watch xuất NDJSON: mỗi dòng một mẫu (`sampled=true`), không
đảm bảo giao mọi Event. Mã thoát:0thành công (kể cả list trống),1lỗi truy cập/môi
trường,2sai cú pháp,4ID không tồn tại,130bị ngắt. Lỗi JSON có `error`, không trả
traceback/URL chứa mật khẩu. Dùng `aegisx COMMAND --help` xem tùy chọn.

Đặt lệnh đọc trước, ví dụ `aegisx status --json`. Các cờ `--no-ui/--yes/--dry-run/--apply`
không dùng cho lệnh đọc; đặt trước `status/events/watch` sẽ bị từ chối, không chạy stack.

The status summary reads the local agent's runtime heartbeat, not the installation receipt.
It distinguishes Enhanced realtime healthy/starting/degraded, Standard polling, and polling
fallback. A missing or more-than-15-second-old heartbeat reports unavailable/stale. The reported
loss counter belongs to the current helper session; zero loss does not prove complete historical
coverage. Delivery status describes the last completed delivery attempt, and new Events can still
wait in the journal until the next batch. System and network telemetry continue polling.

For developer-only safe host validation while Enhanced monitoring is running:

```bash
uv run --project apps/api python scripts/validate-realtime-safely.py
```

This takes about 2 minutes, uses temporary fixtures and loopback sockets, and saves a private JSON
report in the agent state directory. It adds ordinary test telemetry. Nonzero exit means a required
capture/coverage check failed; it does not mean actual malware was found. Read the
[historical failed run](validation/2026-10-06-safe-host-validation.md) and the
[reconciliation repair and fresh verification](validation/2026-10-07-reconciliation-repair.md)
before interpreting it as a security benchmark.

Sau khi cập nhật code, chạy `aegisx service-install --yes` để chuẩn bị dependencies,
rồi `aegisx restart`. Nếu dùng foreground, thoát bằng Ctrl+C rồi chạy lại với `--foreground`.
Không cần bật quyền realtime lại nếu `aegisx realtime-status` vẫn báo receipt hợp lệ. Bản sửa
reconciliation đọc sự kiện trong khi quét tiến trình và đợi đủ một mốc dữ liệu hữu hạn; máy không
cần ngừng tạo sự kiện mới. Thiếu evidence thật vẫn được báo coverage gap. Realtime ở đây chỉ thu
thập lifecycle tiến trình; không có nghĩa AegisX đã phát hiện hoặc chặn mọi mã độc/leo thang quyền.

### Read the status overview before investigating

The device card reads `ENROLLED / RECENT / STALE`. `ENROLLED` means collection is enabled for the
stored device record; it does **not** mean the endpoint is online. `RECENT` means its last telemetry
arrived within the configured freshness threshold (90 seconds by default). Every enrolled record
that is older or has never reported is counted as `STALE`.

`Needs attention` lists only `OPEN`/`INVESTIGATING` Incidents that still have at least one linked
CorrelationCandidate, Detection, and Event. They are ordered by severity, risk score, latest
evidence, then UUID. An active workflow does not mean confirmed malware. Active Incident records
with incomplete evidence links are excluded and reported in the warning line instead of being
silently presented as trustworthy security cases. Read confidence and disposition as well as
severity. An empty list is not a guarantee that the endpoint is safe: polling and the current small
rule pack leave coverage gaps.

The Security Signals summary groups deterministic positive-score Detection matches by device,
rule, severity, and score over the trailing 24 hours. Ordinary process lifecycle Events remain raw
evidence and do not create default score-zero Detections, so process churn cannot fill this view.
Its trailing 24-hour interval includes both boundaries, from refresh time minus 24 hours through
refresh time. Match totals and first/last timestamps summarize existing evidence; aggregation does
not delete, merge, or rewrite the stored Events or Detections. Overview counts cover the matching
database rows even when a displayed table is capped.

Use `show incident UUID`, then `show detection UUID` and `show event UUID` for exact
linked evidence. Filter retained history by device UUID, rule and time rather than
names or row positions. Status summaries cap attention/groups at20; aggregate counts
remain database-wide. List pages expose `has_more`. Failed reads exit nonzero, never
present a previous invocation's output as fresh evidence.

The default rule reports only listener-opened transitions as low severity (score 5). A benign Python
development listener is not automatically malicious and the current low-confidence process/listener
Candidate has no production Incident-promotion policy. Standard process mode and all network
transitions poll every 30 seconds, so short-lived activity may be missed. Enhanced process mode uses
kernel fork/exec/exit evidence, but explicit coverage gaps are still possible. These queries are
read-only and performs no response or blocking.

## Data status and retention

There are now two separate storage layers:

- **endpoint journal**: the agent first writes each generated Event to private local SQLite;
- **server evidence**: the unchanged Event is then delivered to PostgreSQL for Detection,
  CorrelationCandidate, and Incident processing.

Writing locally happens before the network call. If local persistence fails, that Event is not sent
and the cycle reports degraded coverage. This prevents the server from appearing complete while the
endpoint copy is missing.

Inspect the endpoint journal without Docker, Podman, API, or PostgreSQL:

```bash
aegisx local-data-status
aegisx local-verify
aegisx local-prune --dry-run
```

`local-data-status` reports aggregate counts, event types, delivery states, logical payload bytes,
physical SQLite file bytes, and coverage-gap count. Delivery states mean:

- `PENDING`: safely stored locally but not yet acknowledged by the server;
- `ACKED`: the server accepted it or reported the same UUID as a duplicate;
- `QUARANTINED`: the server permanently rejected that individual Event, so automatic retry stopped
  but the local evidence remains.

`local-verify` parses each Event and checks its UUID, canonical size, and SHA-256 checksum. This finds
accidental corruption. It is **not a digital signature**: an attacker able to rewrite the database
can also recompute an unsigned checksum. A future server-anchored/signed checkpoint is required for
strong tamper evidence.

Journal writes now reuse a checked payload-size total instead of scanning the entire
history for every Event. This makes retained history less costly without weakening quota,
checksums or durable-before-ACK. Restart/prune/other-writer changes cause recalculation.
No new realtime permission is needed: prepare dependencies and restart the service after updating.
`local-data-status` and `local-verify` still read real stored data, not this transient cache.

Local policy version 2 keeps acknowledged data for at least 24 hours (`BULK` observations and
high-volume realtime process lifecycle), 7 days (`OPERATIONAL` system status), or 30 days
(`SECURITY` polling/network transitions and coverage gaps). `PENDING`,
`QUARANTINED`, and unknown/future event types are never automatically pruned. Review first, then use:

```bash
aegisx local-prune --apply --yes
```

The 256 MiB default is a logical payload quota, configurable with
`AEGISX_LOCAL_TELEMETRY_MAX_BYTES`. SQLite's physical file can be larger because of indexes, WAL,
and reusable pages. Under pressure AegisX removes only already-eligible acknowledged rows, oldest
low-priority data first. If safe pruning cannot make space, it rejects the whole new batch and records
a bounded coverage gap instead of silently deleting protected evidence.

For backup, stop the agent first and copy the complete agent state directory, or use SQLite's online
backup mechanism. Copying only `outbox.sqlite3` while the agent is writing can omit WAL data.

Server-side status and retention still use PostgreSQL:

Inspect aggregate storage first:

```bash
aegisx data-status
aegisx prune --dry-run
```

These commands are read-only. Output contains aggregate row counts and timestamps, not raw event
payloads, command lines, tokens, or metadata.

Retention policy version 2 uses the API-controlled `ingested_at` time and exact source where needed:

- process resource and network snapshot observations: 24 hours;
- system status: 7 days;
- realtime `process_ebpf` lifecycle: 24 hours unless protected as higher-order evidence;
- polling process/network transitions and coverage gaps: 30 days;
- unknown future event types: never automatically pruned.

Candidate- or Incident-linked Event/Detection evidence is protected. A dry-run is only a snapshot;
concurrent ingestion can change the later apply count.

Destructive command:

```bash
aegisx prune --apply --yes
```

Run it only after reviewing a fresh dry-run and taking any required backup. It deletes eligible
standalone Events and their standalone Detections in transactions of at most 1,000 Events. A failed
transaction rolls back as a unit; previously completed batches stay committed. It does not delete
Candidates, Incidents, agent identity, credentials, outbox, or quarantine. PostgreSQL may retain the
physical file size until normal vacuuming reuses freed pages.

Development-only full reset:

```bash
aegisx dev-reset --yes
```

This is more destructive than prune: it removes the local development PostgreSQL volume and all
server-side evidence. It is refused outside the development environment or without confirmation.
Agent state remains on disk. Do not use it as normal cleanup.

## Where data lives

- PostgreSQL evidence: named Compose volume `aegisx_postgres_data` (the runtime may prefix the
  project name according to the Compose provider).
- Agent state by default: `$HOME/.local/state/aegisx/`.
- Agent identity and credentials: private files in the agent state directory.
- Endpoint Event journal and delivery state: `outbox.sqlite3` in the same directory. Directory mode
  is `0700`; database and fallback coverage-gap file mode is `0600`.
- Process/network comparison baselines and launcher ownership state: the same private directory.
- Realtime consent receipt: `realtime-consent.json` in the same private directory; it contains no
  token and binds consent to the installed helper path and SHA-256.

Set `AEGISX_AGENT_STATE_DIR` to intentionally relocate agent state. Back up both the PostgreSQL
volume/database and the agent state directory for a complete development recovery point. Local
Events are an endpoint journal; PostgreSQL remains the authoritative central source for Detection,
CorrelationCandidate, and Incident records. Selective upload is not implemented: the agent still
sends the same stored Event stream.

## Troubleshooting

### No valid Compose provider

`podman` alone is insufficient. Install `podman-compose`, or install Docker with its Compose plugin.
Then verify:

```bash
podman compose version
aegisx doctor
```

To force a valid provider:

```bash
AEGISX_COMPOSE_COMMAND='podman compose' aegisx doctor
```

On rootless Podman, start its user socket if needed:

```bash
systemctl --user enable --now podman.socket
```

### PostgreSQL port is occupied

Create `.env` from `.env.example`, change both `POSTGRES_HOST_PORT` and the port inside
`DATABASE_URL` to the same free host port, then rerun `aegisx run`.

### PostgreSQL could not be started

Run `aegisx doctor`, then inspect the provider directly:

```bash
podman compose --env-file .env config
podman compose --env-file .env up -d --wait postgres
podman compose --env-file .env logs postgres
```

Use `.env.example` instead of `.env` in those commands when no local `.env` exists.

### Slow or interrupted first run

Rerun `aegisx run`; image and package downloads are cached and resume through their normal tools.
The launcher gives setup commands a bounded 15-minute budget and reports a bounded diagnostic on
failure.

## Current security boundary

### First execution signals

With Enhanced realtime healthy, the default backend also evaluates `EXEC_TEMP_PATH`
(low/10), `EXEC_TEMP_PATH_UID0` (medium/20), and `EXEC_FD_PATH` (low/10).
These mean a reported execution path matched a rule, not that malware or privilege
escalation was proved. Use `aegisx detections --rule EXEC_TEMP_PATH`, then
`aegisx show detection UUID` and `aegisx show event SOURCE_EVENT_UUID` for evidence.

For a harmless test, leave the background service running and run this from the checkout:

```bash
uv run --project apps/api python scripts/validate-execution-safely.py
```

No sudo or malware is needed. The script checks normal, temporary-path and FD-path
execution and prints a private report path. See [execution-behavior.md](execution-behavior.md)
for limitations; UID 0 is tested synthetically, never granted by this host test.

Standard process and all network/system telemetry poll and can miss short-lived activity. Enhanced
mode observes process leaders through eBPF but is still monitoring, not realtime prevention, and
reports any known loss/degraded interval as a coverage gap. Missing or ambiguous evidence suppresses
claims instead of inventing them. A Detection is a determihnistic rule match, not automatic malware
attribution. AegisX currently performs no automatic response, isolation, notification, AI analysis,
or web/desktop UI.

A Detection only says a deterministic rule matched evidence. It cannot directly block a process or
network connection. Decision/Policy must justify a future action, and a separate future Response
layer must execute it with approval and audit controls.

A future packaged endpoint release must bundle or install its runtime and service lifecycle and
verify signed artifacts. This development bundle still requires the source checkout and `uv`;
server commands additionally require a working Docker/Podman Compose provider, while `local-*`
commands do not.

## Detection v1: kiểm chứng từng phần trong VM

Lộ trình: [Detection v1](detection-v1-roadmap.md). Rule `EXEC_ZERO_LINK_FILE` trên
main nhận diện file thường cuối
cùng được kernel quan sát khi exec có số hard-link bằng0. Đây là tín hiệu thấp,
không phải kết luận mã độc hoặc lệnh chặn. Cần provenance v2 thực sự hoạt động;
chỉ có consent receipt chưa đủ chứng minh thu được dữ liệu.

Bài thử có đối chứng lành tính, cách xem Event/Detection và dọn dữ liệu nằm ở
[hướng dẫn VM](validation/2026-11-03-zero-link-exec.md). Không chạy mẫu nguy hiểm
trên máy thật. Cập nhật API và restart stack để nạp rule; không backfill/rescore dữ
liệu cũ. Native Ubuntu đã có đối chứng linked/zero-link; đây không phải chứng nhận
malware. Máy thiếu provenance v2 đang hoạt động không có coverage của rule này;
không bật thêm quyền/consent chỉ để làm kết quả đẹp hơn. Xem
[báo cáo tích hợp](validation/2026-11-06-zero-link-integration.md).

## Experimental exec-file context (feature checkout)

This feature adds bounded kernel inode/superblock context to existing exec
evidence. It does not hash/read the executed file's contents, establish malware
identity or enable blocking. With scripts, the final file can be the interpreter,
not the original script. Kernel device numbers are not portable userspace file
identity, particularly on Btrfs.

Update and verify the matching API first: an older API may accept an Event but
discard new fields. Confirm exact nested metadata read-back before treating the
whole pipeline as working. Native support checks do not prove API compatibility.

On this feature checkout, use the checkout's launcher (the globally installed
`aegisx` can still point to main):

```bash
uv run --project tools/launcher aegisx provenance-check
uv run --project tools/launcher aegisx provenance-status
```

These commands are read-only, do not start services, do not install anything and
do not ask for sudo. Check is preliminary. Status validates consent and the
installed helper hash/capabilities, not current collection or backend delivery.

For an explicitly authorized installation, stop AegisX first. A running launcher/
user service holds the same state lock and refuses installation. Build the
matching release helper before enabling; no broad privileges go to Python.

```bash
aegisx stop
make helper-build
uv run --project tools/launcher aegisx provenance-enable
# Type enable explicitly, then approve the narrow installer sudo operations.
# For deliberate noninteractive consent, use provenance-enable --yes.
uv run --project tools/launcher aegisx provenance-status
aegisx start
```

The native proof runs as the ordinary user, executes one harmless local ELF and
compares exact metadata with a pre-exec held-FD filesystem-aware oracle. Current
proof acceptance is bounded to tested ext4/Btrfs behavior. Missing support, proof
failure or unavailable OS authorization must fail closed without enabling capture.
No sudoers/security-policy workaround is part of the installer.

Consent is independent, default-off and bound to exact helper bytes. The new
root-owned receipt is
`/var/lib/aegisx/consent/<uid>/exec-provenance-consent.json`; changing user state
directories cannot redirect it. Enabling provenance does not renew credential
consent. A helper upgrade can make the other feature's old consent stale; its
status must be checked rather than silently assuming authorization.

To disable just this feature, stop AegisX and run:

```bash
uv run --project tools/launcher aegisx provenance-disable
# Type disable explicitly; --yes is the deliberate noninteractive alternative.
aegisx start
```

Lifecycle/credential settings, helper and stored evidence are preserved. Normal
failures restore prior configuration and receipts/helper as applicable. If rollback
also fails, the command explicitly requires manual recovery; do not restart and
assume the install succeeded. This remains an experimental checkout workflow,
not a signed standalone endpoint package or universal distro acceptance.

### Inspect one stored exec Event

```bash
uv run --project tools/launcher aegisx show event EVENT_UUID --json
uv run --project tools/launcher aegisx show event EVENT_UUID
```

Use a real Event UUID, for example the Event linked from an existing Detection.
The detail includes `exec_file_provenance` only when its stored typed object is
valid for a realtime exec Event. JSON preserves unsigned64 inode/magic exactly.
The adjacent `exec_file_provenance_note` explains kernel scope or legacy-v1
unspecified scope; it is display context, not an alteration of stored evidence.

Available means the collector read the fields, not that the executable is safe or
malicious. Unknown means a metadata read was not proven; unavailable means capture
was unsupported for that session. Both omit numeric placeholders. No object can
mean legacy/off or invalid historical metadata: absence must not be interpreted
as a clean bill of health. No arbitrary raw Event.data is dumped. Existing lists,
pagination, grouping, rules and scores are unchanged; inspect individual evidence
instead of treating every kernel observation as an alert.

### Installer verification status (2026-11-03)

The feature branch passed real CLI installation through password-authenticated
sudo on a disposable Fedora VM, including all4 independent consent combinations,
rollback and worker locking. Native capture/persistence was separately verified
on Fedora/Btrfs and Ubuntu/ext4. This does not mean your current installation was
updated or enabled, or that every Linux filesystem/distro is supported.

Use an ordinary user with existing administrator authorization. You may run
`sudo -v` first to authenticate before the consent command. Never run the Python
launcher or agent as root. The installer does not create administrator accounts,
change sudoers or install a background service as part of provenance enablement.
The temporary VM administrator was a separately approved test fixture and its
privileges/credentials were revoked afterward. See
[installer acceptance and limits](validation/2026-11-03-provenance-installer-acceptance.md).
