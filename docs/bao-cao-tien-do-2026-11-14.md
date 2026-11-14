# AegisX — báo cáo tiến độ và kịch bản demo ngày 14/11/2026

Chuẩn bị và chạy kiểm chứng ngày 13/11. Đây là báo cáo **bản đang chạy**, không
phải tuyên bố đã hoàn thành toàn bộ mục tiêu phát hiện mã độc/chặn tấn công.

## 1. Nói với thầy trong 45 giây

> Em đang xây dựng AegisX, hệ thống giám sát và phát hiện hành vi trên Linux.
> Agent chạy nền, lấy hoạt động tiến trình từ kernel bằng eBPF; mạng hiện lấy
> snapshot. Dữ liệu được lưu và đánh giá bằng các rule có điều kiện rõ ràng.
> Mỗi kết quả phát hiện liên kết ngược tới sự kiện nguồn để kiểm tra được lý do.
> Hôm nay em demo hoạt động thật, không chèn sự kiện giả: thực thi thông thường,
> thực thi từ thư mục tạm và thực thi qua file descriptor. Các bài này chỉ chạy
> chương trình vô hại. Đây là phát hiện hành vi, chưa phải kết luận chương trình
> là mã độc. Phần phát hiện sửa hàng loạt file đang được phát triển và chưa bật
> trong bản chạy hằng ngày; hiện chưa có chặn tấn công.

Tên đề tài phù hợp với bản hiện tại: **Xây dựng hệ thống giám sát và phát hiện
hành vi bất thường trên Linux dựa trên eBPF và luật phát hiện**. Nếu tên đề tài
chính thức đã đăng ký rộng hơn, giữ nguyên tên đó và phân biệt mục tiêu cuối với
phạm vi đã triển khai; không tự đổi tên đăng ký.

## 2. Kiến trúc giải thích ngắn

```text
Hoạt động trên Linux
  ├─ Tiến trình: eBPF trong kernel
  └─ Mạng: so sánh snapshot đầy đủ
           ↓
Agent chạy nền → bộ đệm/bằng chứng cục bộ → API → PostgreSQL
                                               ↓
                                       Detection Engine
                                               ↓
                                rule khớp → Detection
                                               ↓
                              CLI mở kết quả + Event nguồn

Correlation / Incident: đã có nền tảng trong source, không ép các lab yếu
thành Incident và không trình bày là có kết luận mã độc tự động.
Response/chặn: chưa thực hiện trong bản đang chạy.
```

Stack chính: Rust + eBPF/CO-RE, Python agent, FastAPI, SQLAlchemy/Alembic,
PostgreSQL; CLI và systemd user service. Bộ chạy hiện vẫn là development bundle
có phụ thuộc vận hành, chưa phải bộ cài độc lập cho mọi máy/hệ điều hành.

## 3. Phạm vi tiến độ — không gộp source với tính năng đã bật

| Hạng mục | Trạng thái có thể báo cáo |
|---|---|
| Chạy nền và tra trạng thái | Đã chạy trên máy này; service active/enabled |
| Process realtime | Ngày 13/11: runtime báo healthy, lost=0 tại lần đọc |
| Event → Detection → bằng chứng | Đã kiểm chứng lại bằng lab thật ngày 13/11 |
| Rule | Registry hiện có 6 rule; không có nghĩa phát hiện 6 hay hàng trăm họ mã độc |
| Exec từ `/tmp`, exec qua FD | Đã khớp đúng Event mới trong lần chạy bên dưới |
| Đối chứng `/usr/bin/true` bình thường | Có exec Event, không Detection trong truy vấn kiểm tra hẹp |
| Listener | Đã khớp LISTENER_OPENED cho loopback port 58459/PID 21018 trong lần chạy 13/11; Event nguồn lưu thật |
| Credentials / đổi quyền | Source có nền tảng; runtime hiện báo unknown/legacy, không demo exploit |
| Zero-link execution | Có rule trong registry; máy hiện chưa có provenance consent, không đưa vào demo chính |
| Ghi file / tiền đề ransomware | Nhánh riêng, chưa merge/activate: successful-write và ext4 identity đã có proof VM trước đó; bộ chọn directory vừa qua 68 test helper |
| Lọc các lần ghi theo thư mục | Chưa triển khai xong; chọn directory không đồng nghĩa đã lọc được write |
| Phát hiện ransomware, phân loại họ mã độc, auto-block | Chưa hoàn thành; không demo hoặc ghi là đã hỗ trợ |

Sáu rule đăng ký: `LISTENER_OPENED`, `EFFECTIVE_UID_ZERO_TRANSITION`,
`EXEC_TEMP_PATH`, `EXEC_TEMP_PATH_UID0`, `EXEC_FD_PATH`, `EXEC_ZERO_LINK_FILE`.
Điều kiện thu thập của từng rule khác nhau; không được hiểu cả sáu đang có đủ
telemetry trên máy này.

## 4. Demo chính — khoảng 5–8 phút, user thường, không sudo

### Chuẩn bị trước khi vào lớp

Giữ nguồn và môi trường đang chạy ổn định; không nâng helper/kernel, merge nhánh,
prune database hoặc bật quyền mới ngay trước buổi báo cáo. Dùng chính máy đã
kiểm chứng; nếu đổi sang VM/máy khác phải kiểm tra lại cả pipeline.

```bash
cd ~/Documents/DuanCode/AegisX
aegisx service-status
aegisx status
```

Nếu service dừng, khởi động theo quy trình hiện tại bằng `aegisx run`, rồi kiểm
tra lại `aegisx status`. Chỉ tiếp tục khi runtime mới/healthy và DB reachable.
Lưu một ảnh terminal trạng thái, kết quả và UUID trước buổi báo cáo để dự phòng.

### Bài 1 — hoạt động bình thường, đối chứng

```bash
bash labs/safe-behaviors/01-normal.sh
```

Giải thích: chỉ exec `/usr/bin/true`, thoát ngay. Agent realtime vẫn có thể thấy
process rất ngắn. Không nên kết luận độc hại chỉ vì có process mới.
Ghi `target_pid`, `started_at` và boot ID được in; exit 0 của lab chưa chứng minh
collector đã thấy. Event thật được xem ở bước kiểm tra dưới đây.

### Bài 2 — chương trình chạy từ thư mục tạm

```bash
bash labs/safe-behaviors/02-temp-exec.sh
```

Giải thích: lab chép chương trình vô hại `true` vào thư mục `/tmp/aegisx-safe-*`
riêng, chạy rồi tự dọn. Rule kỳ vọng `EXEC_TEMP_PATH`, low/10. Mục đích minh họa
hành vi dùng vị trí tạm để thực thi, không phải giả vờ đây là mã độc thật.

### Bài 3 — thực thi qua file descriptor

```bash
bash labs/safe-behaviors/03-fd-linked.sh
```

Giải thích: mở file vô hại rồi thực thi thông qua `/proc/self/fd/N`; file còn
tên. Kỳ vọng `EXEC_FD_PATH`, low/10. Không gọi bài này là “phát hiện fileless
malware hoàn chỉnh” và không mong `EXEC_ZERO_LINK_FILE` khớp.

### Mở kết quả vừa chạy

Đợi dữ liệu được gửi lên; lần kiểm chứng 13/11 các Event exec vào database sau
khoảng 8 giây. Đây là một lần đo, không phải cam kết độ trễ. Tại buổi demo, thay
`MOC_UTC` bằng started_at của lab đầu tiên vừa chạy, giữ dấu nháy:

```bash
aegisx detections --rule EXEC_TEMP_PATH --since 'MOC_UTC' --limit 5
aegisx detections --rule EXEC_FD_PATH --since 'MOC_UTC' --limit 5
aegisx events --event-type process.exec_observed --since 'MOC_UTC' --limit 100 --json
aegisx show detection DETECTION_UUID
aegisx show event EVENT_UUID --json
```

`MOC_UTC`, `DETECTION_UUID`, `EVENT_UUID` là chỗ phải thay, không gõ nguyên mẫu.
Đối chiếu đúng device, PID **kèm boot/start time**, đường dẫn và thời điểm.
Process có thể exec Python rồi exec true trong cùng PID; chọn đúng Event của
thao tác mục tiêu. Nếu `has_more=true`, thu hẹp thời gian/device hoặc phân trang.

Không thấy kết quả thì kiểm tra runtime, đợi delivery và đối chiếu Event; không
nâng điểm/chèn dữ liệu để làm đẹp demo. Không có Event là thiếu bằng chứng thu
thập, khác với có Event đủ dữ liệu nhưng rule không khớp.

**Không dùng `watch -n 2 'aegisx events ... --limit 5'` làm màn hình demo.**
Nó chỉ thay thế 5 Event mới nhất; process do chính watch/CLI sinh ra có thể đẩy
Event lab khỏi màn hình. Dùng cửa sổ thời gian của lab và mở Detection/Event cụ
thể để giữ kết quả. Điều này không sửa engine hay chứng minh không mất Event.

### Lần người dùng tự chạy lúc 18:37 ngày 13/11 — đã đối chiếu lại

Query exec Event và Detection trong `[2026-11-13T11:37:22Z,2026-11-13T11:37:24Z)`
đều `has_more=false`. Cả ba PID/boot/start time được đối chiếu từ dữ liệu thật:

| Bài | PID | Event mục tiêu | Detection |
|---|---:|---|---|
| Normal | 26584 | `6d0bdd83-0dcb-52ee-9060-7a6a5971044e` | Không có Detection tham chiếu Event này trong truy vấn |
| Temp | 26590 | `a9c31a14-fa63-52c5-a0a0-5d91194d1512` | `67fa022d-88b0-479a-b7ae-0a134a8ca52f` / low 10 |
| FD linked | 26595 | `56ad0966-4e7d-532e-bc8a-96d7466a16e9` | `feef184d-bf59-41bf-9856-98408cc9b90f` / low 10 |

Ba Event mục tiêu được ingest lúc 11:37:26.685417 UTC; độ trễ Event→ingest của
lần này khoảng 3,5–3,7 giây. Đây là đo pipeline lưu trữ, không phải benchmark
độ trễ kernel, và không phải cam kết cho mọi lần chạy.

```bash
aegisx show detection 67fa022d-88b0-479a-b7ae-0a134a8ca52f
aegisx show detection feef184d-bf59-41bf-9856-98408cc9b90f
aegisx show event 6d0bdd83-0dcb-52ee-9060-7a6a5971044e --json
```

### Bài 4 — mạng, tùy thời gian

```bash
bash labs/safe-behaviors/05-loopback-listener.sh --seconds 70
```

Chỉ mở TCP listener trên `127.0.0.1`, port ngẫu nhiên; không nhận lệnh, không gọi
máy ngoài, tự đóng sau 70 giây. Có thể chạy ở terminal thứ hai trong lúc giải
thích các bài exec. Cần baseline/snapshot mạng đầy đủ; không gọi nó là realtime
eBPF mạng. Đối chiếu port in ở dòng `listening` với Event và rule:

```bash
aegisx detections --rule LISTENER_OPENED --since 'MOC_UTC' --limit 10
aegisx events --event-type network.listener_opened --since 'MOC_UTC' --limit 50 --json
```

Đây còn là đối chứng server hợp lệ: low/5 là khớp điều kiện listener, **không phải
xác nhận backdoor**. Không cần có Incident mới để bài này đạt.

## 5. Bằng chứng đã chạy ngày 13/11 — dùng dự phòng, không gọi là live ngày 14

Thời gian exec: **18:24:55–18:24:56 giờ Việt Nam**, tức 11:24:55–11:24:56 UTC.
Device `f20eb0f5-0e5a-4455-9925-f98069ae7aba`;
boot `e4fe5a61-d8b6-4668-a93e-50ec0cfd7c7e`.

| Bài | PID | Event mục tiêu | Detection |
|---|---:|---|---|
| Normal | 20706 | `7c89b443-a8e6-5df0-aff1-e539e980edae` | Không có trong truy vấn hẹp, không phân trang thiếu |
| Temp | 20709 | `5a821e40-fae8-5464-9c52-a74ecd7455ab` | `5c46773a-f8a5-4e7b-8c8d-bff57fbb33f2` / EXEC_TEMP_PATH |
| FD linked | 20711 | `8ca196de-b805-57b5-a59a-26b80806301c` | `9821498a-73eb-42cc-b424-3ba04e0b7ff5` / EXEC_FD_PATH |
| Listener loopback | 21018 | `e4ada4b5-3ddb-4f46-b8af-7b975113fd13` | `24203d59-bae4-4773-a209-a592a79bc429` / LISTENER_OPENED |

Truy vấn `detections` trong `[2026-11-13T11:24:55Z,2026-11-13T11:24:57Z)` trả
đúng 2 dòng trên, `has_more=false`. Event nguồn có `source=process_ebpf`, PID,
boot và start time khớp fixture. Các bài đều exit 0, thư mục tạm do lab tự dọn.

Listener bắt đầu 11:25:36 UTC, port 58459, kết thúc 11:26:46 UTC. Event
`network.listener_opened` timestamp 11:26:04.935136 UTC, ingest
11:26:34.326529 UTC; Detection low/5 cùng Event nguồn, truy vấn không thiếu trang.
Event mạng **không có boot/start time của process**, nên chỉ đối chiếu fixture
theo loopback endpoint, PID và cửa sổ thời gian; không coi đây là định danh process
incarnation đầy đủ hoặc bằng chứng C2/backdoor.

```bash
aegisx show detection 5c46773a-f8a5-4e7b-8c8d-bff57fbb33f2
aegisx show event 5a821e40-fae8-5464-9c52-a74ecd7455ab --json
aegisx show detection 9821498a-73eb-42cc-b424-3ba04e0b7ff5
aegisx show detection 24203d59-bae4-4773-a209-a592a79bc429
```

## 6. Câu hỏi dễ bị hỏi và trả lời đúng

- **“Bắt được mã độc nào?”** Hiện đã kiểm chứng những hành vi cụ thể trên,
  chưa có đánh giá đủ để tuyên bố nhận diện chính xác một danh sách họ mã độc.
- **“Sao chỉ 10 điểm?”** Đó là điểm đóng góp của một tín hiệu yếu, không phải
  10% khả năng là mã độc. Đánh giá nhiều hành vi/rủi ro đủ mạnh là phần chưa hoàn
  thiện; không đổi điểm để trình diễn. Chính lab hợp lệ cũng khớp nên tự block
  từ tín hiệu này sẽ không hợp lý.
- **“Có báo nhầm không?”** Có rủi ro nếu hiểu match thành verdict mã độc. Hôm nay
  mới có các đối chứng nhỏ, chưa có thống kê false-positive trên tập lớn.
- **“Có chặn được không?”** Bản đang chạy chưa chặn. Không có executor/auto-kill
  được chứng minh trong demo này.
- **“Realtime tới đâu?”** Thu process event bằng eBPF; CLI và ingestion có độ trễ,
  còn mạng so sánh snapshot. Không gọi toàn bộ hệ thống là tức thời không mất dữ liệu.
- **“23 thiết bị là đã triển khai 23 máy?”** Không. Đây là 23 bản ghi đăng ký trong
  database phát triển, có thể gồm đăng ký cũ/test. Lần kiểm tra hiện có 1 thiết bị
  gần đây; không dùng số enrolled làm số máy thực tế đã kiểm thử.
- **“Bước tiếp theo?”** Nối bằng chứng ghi file với thư mục chọn; đếm file khác
  nhau theo process trong cửa sổ thời gian; kiểm tra giả lập sửa hàng loạt file
  rác và đối chứng hợp lệ trước khi bật rule ransomware.

## 7. Không thay phạm vi báo cáo để chạy theo deadline

Không hứa “detect hầu hết mã độc”, không demo mã độc thật/exploit, không biến
các bài vô hại thành Incident critical để gây ấn tượng. Bản này đủ để báo cáo
một pipeline phát hiện hành vi có bằng chứng đang chạy; **chưa đủ để báo cáo đã
hoàn thành sản phẩm chống mã độc đa năng**. Không đưa % tổng thể nếu chưa có bộ
tiêu chí nghiệm thu và phạm vi cuối cùng được chốt.

## 8. Kiểm tra và thay đổi của lượt chuẩn bị này

- Đã chạy lại bộ kiểm tra an toàn lab: `python3 -m unittest discover -s
  labs/safe-behaviors -p 'test_*.py'`: **6 test qua**. Đây là kiểm tra fixture,
  khác với bằng chứng Detection thật ở mục 5.
- Chỉ tạo file báo cáo này; không sửa source, rule, điểm, cấu hình hoặc quyền.
  Không merge/push, không cài/bật provenance, không chạy mã độc hay exploit.
- Bộ lab tự dọn thư mục tạm; listener đã exit 0, port 58459 không còn lắng nghe
  trong lần kiểm tra sau đó.
- `git diff --check` ở checkout chính vẫn báo trailing whitespace có sẵn tại
  `docs/superpowers/specs/2026-09-28-realtime-process-telemetry-foundation-design.md`
  dòng 3–4. Không sửa các thay đổi đang dở của người dùng để làm sạch báo cáo.
- Các test API/agent/PostgreSQL toàn bộ không được chạy lại trong lượt chuẩn bị
  demo này; không lấy số test lịch sử làm kết quả kiểm thử mới.
