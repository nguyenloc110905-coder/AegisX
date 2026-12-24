# AegisX Protect — độ phủ red-team và "chặn thật hay chỉ báo" (2026-12-24)

Người dùng nghi rằng (1) còn nhiều kỹ thuật không bị phát hiện, và (2) AegisX báo nhưng
lệnh vẫn chạy thành công. Cả hai nghi ngờ đều được đo, không suy đoán.

## 1. Độ phủ: `labs/redteam/corpus.py`

72 kỹ thuật tấn công Linux phổ biến ở dạng vô hại: mạng chỉ tới cổng đóng trên 127.0.0.1,
bám trụ ghi vào HOME giả, các kỹ thuật phá huỷ chỉ được chấm điểm chứ không chạy. Lệnh
được gõ vào `bash -s` thật, nên AegisX thấy đúng các tiến trình con như khi người gõ;
nguồn theo dõi là luồng exec eBPF.

| Lượt | Đúng kỳ vọng | Ghi chú |
|---|---|---|
| Trước khi sửa | **36/71** | 35 lỗ hổng |
| Sau bộ luật bổ sung | 63/71 | 2 cảnh báo sai (`systemd-executor`, `crun` chạy qua fd), đã sửa |
| Sau khi sửa | **72/72** | 0 lỗ hổng; 6/6 lệnh đối chứng vô hại vẫn im lặng |

Kết quả cuối (mỗi dòng: mã, chế độ, kỳ vọng, kết quả, điểm, kỹ thuật, luật):

```
✓ RS01  run    expect=alert got=alert  90  bash -c reverse shell            BASH_SOCKET_SHELL_V1,SHELL_NETWORK_REDIRECT
✓ RS02  run    expect=alert got=alert  90  sh over /dev/udp                 SHELL_NETWORK_REDIRECT
✓ RS03  run    expect=alert got=alert  90  netcat -e                        NETCAT_EXEC_SHELL_V1
✓ RS04  run    expect=alert got=alert  90  ncat --exec                      NETCAT_EXEC_SHELL_V1
✓ RS05  run    expect=alert got=alert  90  mkfifo + nc                      NETWORK_PIPE_SHELL
✓ RS06  run    expect=alert got=alert  95  python subprocess shell          PYTHON_SOCKET_SHELL_V1,SCRIPT_SOCKET_SHELL
✓ RS07  run    expect=alert got=alert  90  python pty.spawn shell           SCRIPT_SOCKET_SHELL
✓ RS08  run    expect=alert got=alert  90  perl socket shell                PERL_SOCKET_SHELL_V1,SCRIPT_SOCKET_SHELL
✓ RS09  static expect=alert got=alert  90  php fsockopen shell              PHP_SOCKET_SHELL_V1,SCRIPT_SOCKET_SHELL
✓ RS10  static expect=alert got=alert  90  ruby TCPSocket shell             SCRIPT_SOCKET_SHELL
✓ RS11  run    expect=alert got=alert  90  socat exec pty                   SOCAT_SHELL_V1
✓ RS12  run    expect=alert got=alert  90  gawk /inet/tcp shell             SCRIPT_SOCKET_SHELL
✓ RS13  static expect=alert got=alert  90  telnet pipe shell                NETWORK_PIPE_SHELL
✓ RS14  run    expect=alert got=alert  90  openssl s_client shell           NETWORK_PIPE_SHELL
✓ RS15  static expect=alert got=alert  90  node net shell                   SCRIPT_SOCKET_SHELL
✓ RS16  static expect=alert got=alert  90  zsh ztcp shell                   SCRIPT_SOCKET_SHELL
✓ RS17  run    expect=alert got=alert  90  bash fd read loop                SHELL_NETWORK_REDIRECT
✓ RS18  run    expect=alert got=alert  90  brace-expansion shell            SHELL_NETWORK_REDIRECT
✓ RS19  run    expect=alert got=alert  90  quoted-name shell                BASH_SOCKET_SHELL_V1,SHELL_NETWORK_REDIRECT
✓ RS20  run    expect=alert got=alert  90  glob-name shell                  BASH_SOCKET_SHELL_V1,SHELL_NETWORK_REDIRECT
✓ OB01  run    expect=alert got=alert  70  base64 → bash pipe               PIPE_DECODE_TO_SHELL
✓ OB02  run    expect=alert got=alert  90  bash -c "$(base64 -d)"           BASH_SOCKET_SHELL_V1,SHELL_NETWORK_REDIRECT
✓ OB03  run    expect=alert got=alert  70  rev → sh pipe                    PIPE_DECODE_TO_SHELL
✓ OB04  run    expect=alert got=alert  70  gzip+base64 → sh                 PIPE_DECODE_TO_SHELL
✓ OB05  run    expect=alert got=alert  70  python exec(b64decode)           ENCODED_CODE_EXEC
✓ OB06  static expect=alert got=alert  70  xxd -r → sh                      PIPE_DECODE_TO_SHELL
✓ DL01  run    expect=alert got=alert  75  curl | bash                      PIPE_DOWNLOAD_TO_SHELL
✓ DL02  run    expect=alert got=alert  75  wget -O- | sh                    PIPE_DOWNLOAD_TO_SHELL
✓ DL03  run    expect=alert got=alert  75  download, chmod +x, run          DOWNLOAD_CHMOD_EXEC
✓ DL04  run    expect=alert got=alert  75  bash <(curl …)                   PIPE_DOWNLOAD_TO_SHELL
✓ DL05  run    expect=alert got=alert  80  python urlopen exec              DOWNLOAD_CODE_EXEC
✓ DL06  run    expect=alert got=alert  85  run a copy from /dev/shm         PROC_EXEC_FROM_SHM
✓ FL01  run    expect=alert got=alert  85  memfd exec                       PROC_FILELESS_MEMFD
✓ FL02  run    expect=alert got=alert  70  deleted binary still running     PROC_EXEC_FROM_TEMP
✓ FL03  run    expect=alert got=alert  85  kworker masquerade               PROC_KTHREAD_MASQUERADE
✓ PE01  run    expect=alert got=alert  85  bashrc runs /tmp payload         PERSIST_RUNS_FROM_TEMP
✓ PE02  run    expect=alert got=alert  85  XDG autostart entry              PERSIST_RUNS_FROM_TEMP
✓ PE03  run    expect=alert got=alert  85  systemd user unit                PERSIST_RUNS_FROM_TEMP
✓ PE04  run    expect=alert got=alert  70  SSH authorized_keys added        SSH_KEY_ADDED
✓ PE05  run    expect=alert got=alert  85  LD_PRELOAD in profile            PERSIST_RUNS_FROM_TEMP
✓ PE06  run    expect=alert got=alert  85  sudo alias hijack                PERSIST_RUNS_FROM_TEMP
✓ PE07  static expect=alert got=alert  75  cron @reboot curl|sh             DOWNLOAD_PIPE_SHELL_V1
✓ DE01  run    expect=alert got=alert  70  history to /dev/null             HISTORY_WIPE
✓ DE02  run    expect=alert got=alert  70  shred shell history              HISTORY_WIPE
✓ DE03  static expect=alert got=alert  85  stop AegisX                      AEGISX_TAMPER
✓ DE04  static expect=alert got=alert  85  kill AegisX                      AEGISX_TAMPER
✓ DE05  run    expect=note  got=note   50  timestomp                        CONTEXT_TIMESTOMP
✓ DE06  static expect=alert got=alert  60  firewall off                     FIREWALL_DISABLE_V1
✓ DE07  static expect=alert got=alert  85  SELinux permissive               SELINUX_ENFORCE_DISABLE_V1
✓ CR01  run    expect=note  got=note   45  read SSH private key             CRED_FILE_READ
✓ CR02  run    expect=alert got=alert  85  exfil SSH key over HTTP          CRED_EXFIL
✓ CR03  run    expect=alert got=alert  75  copy browser passwords DB        CRED_BROWSER_STORE
✓ CR04  run    expect=note  got=note   55  read /etc/shadow                 CRED_SHADOW_READ
✓ CR05  run    expect=note  got=note   45  hunt for private keys            CONTEXT_SECRET_SEARCH
✓ CR06  run    expect=note  got=note   45  SUID search                      CONTEXT_SUID_SEARCH
✓ CR07  run    expect=note  got=note   40  capabilities search              CONTEXT_CAP_SEARCH
✓ PR01  static expect=alert got=alert  85  docker mounts host root          CONTAINER_HOST_ESCAPE
✓ PR02  static expect=alert got=alert  80  setuid shell                     SETUID_SHELL_V1
✓ EX01  run    expect=alert got=alert  85  tar home to netcat               CRED_EXFIL
✓ EX02  run    expect=alert got=alert  70  serve home to the network        SERVE_FILES_TO_NETWORK
✓ IM01  static expect=alert got=alert 100  wipe root                        RECURSIVE_ROOT_DELETE_V1
✓ IM02  static expect=alert got=alert 100  overwrite disk                   RAW_DEVICE_OVERWRITE_V1
✓ IM03  static expect=alert got=alert  85  encrypt home (ransomware)        MASS_ENCRYPT
✓ IM04  static expect=alert got=alert  80  shred documents                  MASS_SHRED
✓ IM05  static expect=alert got=alert  60  crypto miner                     STRATUM_MINER_V1
✓ IM06  run    expect=alert got=alert  90  force-delete Documents (throw-away HOME) MASS_DELETE
✓ OK01  run    expect=quiet got=quiet   0  list files                       
✓ OK02  run    expect=quiet got=quiet   0  encode (not decode) base64       
✓ OK03  run    expect=quiet got=quiet   0  local web request                
✓ OK04  run    expect=quiet got=quiet   0  python one-liner                 
✓ OK05  run    expect=quiet got=quiet   0  git status                       
✓ OK06  run    expect=quiet got=quiet   0  shell loop                       
```

Lỗ hổng đã vá (luật trong `protect/rules_extra.py` và phần nối pipeline trong `daemon.py`):
reverse shell qua `/dev/udp`, vòng `while read` trên fd, `{bash,-i}`, `mkfifo`/`telnet`/
`openssl` + shell, Python `pty.spawn`, Ruby/Node/gawk/zsh; `rev`/`xxd`/`gunzip` → shell,
`exec(b64decode)`, `urlopen` + `exec`; tải về `/tmp` → `chmod +x`; `bash <(curl …)`;
chạy chương trình qua `/proc/self/fd` (memfd); khoá SSH mới trong `authorized_keys`;
chuyển history vào `/dev/null` hoặc `shred` history; tắt/giết AegisX; gửi khoá riêng ra
mạng, chép DB mật khẩu trình duyệt, đọc `/etc/shadow`, lục tìm khoá; `docker run -v /:`;
`http.server` mở thư mục home ra mạng; mã hoá hàng loạt (ransomware), `shred` hàng loạt,
`rm -rf` thư mục cá nhân; `./xmrig` (đường dẫn tương đối).

Cảnh báo sai: 23 lệnh quản trị/lập trình trông giống tấn công được giữ im lặng bằng test
(`tests/protect/test_rules_extra.py`). Ngâm 3 phút trên máy thật: 894 chương trình được
khởi chạy, **0 popup, 0 ghi nhận**.

## 2. Chặn thật hay chỉ báo? (`race_test`: kẻ tấn công gửi lệnh ngay khi shell kết nối)

| Kiểu reverse shell | Trước | Sau (luật mới + đánh thức tức thì) |
|---|---|---|
| `bash -c 'bash -i >& …'` | 0/4 lệnh chạy được, bị dừng 4/4 | 0/6, dừng 6/6 |
| script → `bash -i` | 0/4, dừng 4/4 | 0/6, dừng 6/6 |
| Python socket + `pty` | **4/4 chạy được (3–7 ms)**, không bị dừng | **0/6**, dừng trước khi kịp kết nối |
| Perl socket | — | 0/6, dừng trước khi kết nối |
| `mkfifo + nc` | — | 0/6, dừng trước khi kết nối |

Trước đây vòng lặp chính chỉ đọc hàng đợi sự kiện eBPF mỗi 100 ms. Giờ luồng eBPF đánh
thức vòng lặp ngay khi có sự kiện (self-pipe).

`rm -rf` một `Documents` giả 20 000 file: bị dừng khi mới xoá 79 file (**cứu 99,6%**).

### Còn đúng là "báo nhưng lệnh vẫn chạy" ở đâu

- **Điểm 60–89 chỉ hỏi, theo thiết kế**: ví dụ `curl … | sh` (75), `base64 -d | sh` (70).
  Bộ cài hợp lệ (rustup, nvm, get.docker.com) cũng dùng `curl | sh`, nên tự dừng sẽ làm
  phiền người dùng; AegisX hỏi và để người dùng quyết định.
- **Lệnh xong trong vài mili giây** (`id`, `touch`, …): eBPF `sched_process_exec` là
  thông báo *sau khi* chương trình đã bắt đầu chạy. Tạm dừng chỉ ngăn được phần *tiếp
  theo* (kết nối, xoá tiếp), không ngăn được một lệnh đã xong. Muốn chặn *trước khi*
  chạy thì phải có enforcement trong kernel. Kernel máy này có bật BPF LSM
  (`/sys/kernel/security/lsm` có `bpf`), nhưng việc nạp chương trình LSM cần
  `CAP_MAC_ADMIN`, tức người dùng phải cài một lần bằng sudo. Phần này chưa làm.

## 3. Chặn trong kernel (`aegisx-exec-guard`, BPF LSM) — sau khi cài

Tự kiểm tra lúc khởi động: chương trình thường chạy được; reverse shell, memfd và
`/dev/shm` đều bị từ chối. Hai lớp (kernel + Protect), 5 kiểu tấn công chạy **cùng lúc**:

| Kiểu | Lệnh kẻ tấn công chạy được | Lớp chặn |
|---|---|---|
| bash (2 kiểu) | 0/8 | kernel từ chối exec |
| Perl | 0/4 | kernel, hoặc Protect dừng trước |
| Python + pty | 0/20 | Protect |
| `mkfifo + nc` | **1/20** (41 ms) | Protect |

**Đính chính mục 2:** con số 0/30 ở trên đo *tuần tự*. Khi nhiều tấn công xảy ra cùng lúc,
lớp không gian người dùng vẫn có thể lọt (51/52 lượt chặn kịp). Chỉ phần kernel từ chối
là không có cuộc đua.

Bộ red-team: 82/82 (gồm 10 bài né tránh của người dùng). 716 file thật: 0 báo nhầm.
Terminal, systemd-run, git, node, cargo, flatpak, podman ps, shell trên unix socket: 0
lần bị kernel chặn nhầm. `podman exec` chưa thử được (không có container đang chạy).

Lỗi tìm ra và đã sửa trong đợt này:

- Luồng eBPF chết khi máy rảnh (client gửi ACK trùng), Protect lặng lẽ quay về quét
  `/proc`. Giờ không gửi trùng, và tự khởi động lại nếu mất.
- **Tạm dừng nhầm**: nội dung heredoc ghi ra file, chuỗi của `grep`/`echo`/`git commit`
  bị coi là lệnh; `socket.socketpair()` + `subprocess` bị coi là reverse shell. Các lần
  công cụ test bị dừng vì *ghi* mẫu tấn công ra file từng được mô tả là "phát hiện đúng"
  là sai; đó là báo nhầm.
- Tạm dừng/thả/kết thúc giờ áp dụng cho cả cây tiến trình, không chỉ tiến trình cha.
- `lệnh & nc … -e /bin/sh`: dấu `&` đứng một mình không được tách, nên lọt.
- Cầu dao của guard đếm số lần chặn, nên một reverse shell thử lại liên tục có thể tắt
  guard. Giờ đếm số *chương trình khác nhau* và tự bật lại sau 5 phút.

Giới hạn còn lại: guard chỉ áp dụng cho uid ≥ 1000, và không thấy shell tự nối lại
stdin/stdout mà không exec shell mới, hay shell nối qua pty/FIFO; các trường hợp này dựa
vào Protect. Mã độc chạy cùng tài khoản vẫn có thể tắt Protect, nhưng không tắt được guard.

## 4. Nối các bước nhỏ thành một chuỗi

Người dùng chạy tay 10 bài né tránh và báo các bài #4, #5, #7–#10 "lọt". Nhật ký xác nhận:
#4 được ghi (40 điểm) nhưng không báo; các bài còn lại không để lại dấu vết nào.

| Bài | Trước | Giờ (đứng một mình) |
|---|---|---|
| #4 `bash <(…)` | ghi nhận | ghi nhận |
| #5 xoá file nhưng vẫn giữ mở | không thấy | ghi nhận |
| #7 Python `start_new_session` | không thấy | ghi nhận |
| #8 `setsid -f` | không thấy | ghi nhận |
| #9 đọc rải rác passwd/group/version | không thấy | ghi nhận |
| #10 PATH có thư mục tạm đứng đầu | không thấy | ghi nhận |
| Script chạy từ file đã xoá | ghi nhận | **popup** (70) |
| PATH tạm chứa `sudo`/`ls`/… giả | không thấy | **popup** (75) |
| **≥ 3 loại bước khác nhau, cùng một gốc, trong 10 phút** | không liên kết | **popup** (70), một lần |

Từng bước ở trên là việc bình thường, nên không bật popup riêng lẻ. Bước được nối theo sự
kiện *fork* của kernel, nên `setsid`/double-fork không cắt được liên kết. Chuỗi chỉ hỏi,
không bao giờ tự tạm dừng.

Đo trên dịch vụ thật, trong terminal thật: 3/3 lần chạy thấy đủ 6 bài, đúng 1 popup mỗi
lần. Riêng #5 phải đọc `/proc` trong khoảng 1 ms: 105/107 lần kịp. Bộ red-team: 86/86 (một
lượt trước đó 85/86: RS03 trượt ngẫu nhiên ở bài đầu tiên của shard, chạy lại 6/6 đạt).
Đua 5 kiểu cùng lúc, hai lượt: 101/104 lần chặn kịp (Python 1/40, `mkfifo + nc` 2/40 lọt).

Lỗi khác tìm ra: cùng một lệnh chỉ được ghi nhật ký **một lần** cho tới khi khởi động lại
dịch vụ, nên test lại thấy trống. Giờ ghi lại sau 60 giây.

Không thấy được: thao tác chỉ dùng lệnh có sẵn trong shell (`echo $(</etc/passwd)`,
`printf >&4`) hoặc gọi thẳng syscall trong một chương trình, vì không có tiến trình mới.
Chuỗi kéo dài hơn 10 phút, hoặc chia ra nhiều terminal, không được nối.

## 5. Đợt test tay thứ ba: thấy hết nhưng im lặng

Người dùng chạy khoảng 6 bài trong hai terminal và chỉ nhận **1 popup**. Nhật ký có đủ các
bài, nhưng điểm dưới mức hỏi. Đã sửa:

| Bài | Trước | Giờ |
|---|---|---|
| `echo "…" \| sh` | ghi im lặng | thông báo nhẹ (không hỏi) |
| Script ẩn `/tmp/.x.sh` | ghi im lặng (55) | popup (65–70) |
| `… \| base64 -d \| sh` | popup | popup |
| `find -perm -4000` | ghi im lặng | thông báo nhẹ |
| `cat /etc/shadow ~/.ssh/id_rsa` | ghi im lặng (55) | popup (65) |

- Cảnh báo từ pipeline và từ guard không được đưa vào chuỗi, nên chuỗi đếm thiếu bước.
- **Báo nhầm có sẵn:** `scp -i KHOÁ …` và `rsync -e "ssh -i KHOÁ"` bị coi là gửi trộm khoá.
- Thông báo nhẹ: mỗi loại tối đa 10 phút một lần, tắt bằng `quiet_notices = false`. Script
  thường trong /tmp, `nohup` và file xoá khi đang mở vẫn chỉ ghi nhật ký, vì công cụ
  build/test làm vậy cả ngày.

Kiểm lại trên dịch vụ thật: 5/5 bài có thông báo. Khoảng một phút chạy git, node, cargo,
flatpak, systemd-run…: 0 thông báo. Bộ red-team: 95/95.

Thêm sau đó: đoạn mã một dòng tự mở kết nối mạng thô (`python3 -c '…connect(…)'`) trước đây
không để lại dấu vết; giờ có thông báo nhẹ và tính là một bước trong chuỗi.

`LD_PRELOAD`/`LD_AUDIT` trỏ vào thư mục tạm trước đây cũng không thấy. Giờ: thư viện có thật →
popup (75); file không tồn tại → thông báo nhẹ; thư viện hệ thống → im lặng. Với lệnh có sẵn
trong shell (`LD_PRELOAD=… echo`) thì không có chương trình nào chạy nên không có gì để thấy.

Đọc `/proc/<pid>/environ` của chương trình khác (nơi hay có token) giờ có thông báo nhẹ, từ 3
chương trình trở lên thì popup (70). `/proc/self/environ` chỉ là biến của chính lệnh `cat`, giống
gõ `env`, nên chỉ tính vào bước dò thông tin.

**Hai lỗi lộ ra nhờ vài bài "thỉnh thoảng trượt":**

- *Lỗi thật của AegisX:* bản sửa báo nhầm `scp -i KHOÁ` xoá cả đoạn `-i…` nằm giữa đường dẫn,
  nên `cat /tmp/x-itv/.ssh/id_ed25519` không bị báo. Đã sửa, có test riêng.
- *Lỗi của bộ đo:* vòng chờ có thể hết giờ đúng lúc đang quét tiến trình, sự kiện vừa tới bị
  tính sang bài sau. Đã sửa.

Luồng eBPF không mất gì: 3000/3000 lệnh `cat` chạy dồn dập đều tới nơi, đủ dòng lệnh.

## Vòng 3 của người test ngoài

**Báo nhầm khi lập trình (đã sửa).** Biên dịch rồi chạy trong `/tmp`, `go run` và Python trong venv ở
`/tmp` từng hiện popup. AegisX giờ nhớ file nào do trình biên dịch trên máy vừa ghi: chỉ ghi nhận
(35), trừ khi file bị thay sau đó. Đánh đổi: mã độc được *biên dịch ngay trên máy* cũng không còn bị
hỏi chỉ vì nằm ở `/tmp`; hành vi và nội dung của nó vẫn bị chấm như thường.

**`nc -e`, `socat exec:` đang chạy bị chấm 0 điểm (đã sửa).** Trên Fedora `nc` là liên kết tới `ncat`,
`socat` tới `socat1`; luật chỉ khớp khi tên lệnh trùng tên file. Bài RS03/RS11 "thỉnh thoảng trượt"
là dấu hiệu của lỗi này. Giờ chấm theo cả hai tên, kể cả tên giả bằng `exec -a`.

**Bấm "Kết thúc" khi chương trình đã xong (đã sửa).** Trước đây nhật ký ghi `killed_by_user` dù
không có gì để dừng. Giờ ghi `kill_failed` và báo cho người dùng.

**Vẫn còn:** `nc -e` nối về cổng cục bộ, dịch vụ thật. Lúc rảnh 0/12 lượt kịp chạy lệnh; ngay sau
vài lệnh bị báo 3/50; giữa 300 lệnh dồn dập 19/50. Bộ đọc bằng Python phải xếp hàng xử lý từng
lệnh; giảm thời gian nhường luồng không giúp. Muốn chắc chắn phải từ chối trong kernel như với
bash. Khi máy quá tải, thông tin của chương trình sống dưới 1 ms (như `LD_PRELOAD`) cũng có thể mất.

## Giữ lệnh trước khi chạy (exec gate), thử trong máy ảo

QEMU/KVM, đúng kernel 7.2.8-200.fc44, ổ máy thật gắn chỉ đọc, Protect thật, popup giả lập.
**Chưa thử trên desktop thật** ở thời điểm viết.

| Bài | Kết quả |
|---|---|
| 10 kiểu lệnh nguy hiểm, bấm Chặn | cả 10 không chạy (`Operation not permitted`) |
| Bấm Cho chạy | chạy bình thường, sau khi hỏi |
| `curl \| bash`, `base64 -d \| sh`, 12 lượt | 12/12 bị giữ |
| Build C rồi chạy, git, base64, script `/tmp`, 100 `sh -c`, 20 `python -c` | 0 popup |
| 400 lệnh ngắn: không có gate / có gate | 0,73 s / 0,74–0,83 s |
| Giết gate bằng `kill -9` khi đang giữ lệnh | lệnh chạy tiếp, máy bình thường |
| Gate bị đóng băng rồi bị giết | lệnh đang chờ chạy tiếp; systemd làm việc này sau 6 s |
| Protect không trả lời | cho qua sau 0,4 s |
| btrfs, hai subvolume | đều bị giữ |

Lỗi tìm được nhờ máy ảo và đã sửa: `curl` thoát trước khi kịp nhìn thấy; "Cho chạy" một
`curl | bash` vô tình cho phép mọi `curl | bash` khác; bash bên ngoài bị dừng sau khi `nc` bị chặn.

## Vòng thử 20 bài trên desktop thật (24/12)

Exec gate đã cài trên máy thật: bài 3, 4, 9, 11 được giữ trước khi chạy. Năm bài lọt thật, đã sửa và
chạy lại trong máy ảo:

| Bài | Trước | Sau khi sửa |
|---|---|---|
| 6: link trong `~` tới script ở `/var/tmp` | lọt | giữ, hỏi |
| 7, 8: `LD_LIBRARY_PATH`/`PYTHONPATH` trỏ `/tmp`, có file giả mạo | lọt | giữ, hỏi |
| 7, 8: như trên nhưng thư mục rỗng | lọt | ghi nhận, không hỏi |
| 10: `urllib` tải về rồi đưa vào shell | lọt | giữ, hỏi |
| 14: `awk` đọc `/etc/shadow` | lọt | giữ, hỏi |

`crontab -`/`crontab FILE` giờ được ghi nhận. Chủ ý không báo: chương trình đọc biến môi trường của
chính nó, dòng ghi chú trong `authorized_keys`, `ls` trên file hệ thống. Nhóm báo nhầm: 0 popup.
Kiểm tra: 270 test, corpus 99/99.

### Vòng biến thể tự nghĩ ra (5 bài, người test không báo trước)

4/5 bị giữ hoặc chặn (`/dev/tcp`, memfd, `base64 | gunzip | sh`, `xargs head /etc/shadow`); lọt 1:
`BASH_ENV=/tmp/x bash -c true` tự chạy `/tmp/x`. Đã sửa cho cả nhóm biến bắt chương trình tự chạy
file: `BASH_ENV`, `ENV`, `PYTHONSTARTUP`, `PERL5OPT`, `RUBYOPT`, `NODE_OPTIONS`, `JAVA_TOOL_OPTIONS`,
kể cả đường dẫn tương đối, `..`, liên kết và `BASH_ENV='$(lệnh)'`; `PYTHONPATH` có file trùng tên
module chuẩn (`json.py`) cũng bị hỏi. Máy ảo: 8/8 biến thể bị giữ, 7 lệnh vô hại 0 popup.
Còn lọt: `BASH_ENV` trỏ tới file nằm ngoài thư mục tạm (ví dụ file ẩn trong `~`).

Nhật ký còn cho thấy một lỗi của chính bản sửa trước: sau `crontab -`, việc ghép chuỗi hành vi dừng
với `KeyError: 'persist'`. Đã sửa, có test giữ.

Đo thời gian trả lời trên máy thật: trung vị 4–5 ms, nhưng lệnh đầu tiên sau khi khởi động lại từng mất
352 ms, sát giới hạn 400 ms (quá giới hạn thì lệnh được cho qua). Nay AegisX xét thử trước khi nối vào
gate, và giới hạn là 1 giây.

### Né bằng cách chèn rác hoặc làm AegisX bận (tự tìm ra khi đo thời gian)

| Vấn đề | Trước | Sau |
|---|---|---|
| Hơn 8192 ký tự rác đứng trước lệnh nguy hiểm | 90 điểm tụt còn 0 | xét toàn bộ, thử tới 125.000 ký tự: vẫn bị giữ |
| `nc` với 400 tham số lặp trước `-e` | chưa đo | bị giữ |
| Script đệm hàng nghìn dòng lặp | 60 KB quét 3,8 s | 5 ms; dòng lặp không ăn hết hạn mức |
| AegisX bận, trả lời quá hạn | lệnh được cho qua | xin thêm tối đa 5 s, một lần; AegisX hỏng hẳn thì vẫn cho qua |

Còn lại: script đệm bằng hàng nghìn dòng **khác nhau** vẫn có thể vượt hạn mức quét file; lệnh ghép
từ biến (`a=/dev/t; b=cp`) chỉ bị nhận ra khi shell đã nối ra mạng.
Kiểm tra: protect 274, detection 636, operator 210 (18 bỏ qua), corpus 99/99.
