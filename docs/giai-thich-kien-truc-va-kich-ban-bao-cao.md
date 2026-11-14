# AegisX — giải thích kiến trúc và kịch bản báo cáo tiến độ

Chuẩn bị cho buổi báo cáo ngày **14/11/2026**. Đối chiếu source `main` tại `0737d95`, runtime và bằng chứng ngày 13/11/2026. Các script demo trong `scripts/` và `labs/` hiện có ở checkout cục bộ; không mặc định đã được commit/publish.

Tài liệu gồm hai phần: kiến thức để trả lời câu hỏi và kịch bản có thể nói trực tiếp với thầy. Giữ thuật ngữ kỹ thuật English; giải thích bằng tiếng Việt.

## 1. Định vị dự án bằng một đoạn nói

> “AegisX là hệ thống giám sát hành vi và lưu bằng chứng trên Linux. Agent quan sát process, network và system; chuẩn hóa thành Event, lưu journal cục bộ, sau đó gửi cho backend xử lý Detection và Correlation. Em đang hướng đến trải nghiệm cài và chạy trên máy người dùng. Bản hiện tại chạy cả agent, backend và database trên cùng máy. Phần process lifecycle đã có eBPF, còn network và system vẫn dùng polling. Đây là báo cáo tiến độ của một pipeline hoạt động thực tế; phần đánh giá hành vi nguy hiểm còn đang phát triển.”

Tên đúng là **Incident**, không phải *accident*. **Correlation** là bước liên kết bằng chứng; **CorrelationCandidate** là kết quả được lưu của bước đó.

## 2. Ba việc khác nhau thường bị gọi chung là “đổi kiến trúc”

| Việc thay đổi | Câu hỏi nó giải quyết | Trạng thái hiện tại |
| --- | --- | --- |
| Deployment | Thành phần nào chạy ở máy nào? | Agent, FastAPI, PostgreSQL cùng máy trong local bundle |
| Packaging/distribution | Người dùng tải và cài bằng cách nào? | Có installer/launcher và systemd user service; còn phụ thuộc checkout, Python environment và container |
| Telemetry collection | Lấy dữ liệu OS bằng cách nào? | Hybrid: eBPF process lifecycle + polling system/network |

Đưa backend về cùng máy **không tự động** chuyển polling thành eBPF. Dùng eBPF **không tự động** bỏ SQL. Có installer **không tự động** trở thành gói production độc lập.

## 3. Từ mô hình client–server đến local bundle

### 3.1. Vai trò logic ban đầu

```text
Protected Linux endpoint                       Backend host (có thể là máy khác)
  Agent → local buffering → HTTP ingestion → FastAPI → PostgreSQL
                                                    → Detection/Correlation
```

Đây là cách phân vai của hệ thống, không phải khẳng định mọi giai đoạn trước đã được triển khai nhiều máy. Repo và lịch sử không chứng minh một production fleet đã tồn tại.

Ưu điểm của triển khai server riêng: tập trung dữ liệu nhiều endpoint, quản trị tập trung, lưu bằng chứng ngoài endpoint. Đổi lại phải quản lý kết nối, server, TLS/credential, vận hành và phân phối agent. Đây là trade-off kiến trúc, không phải danh sách tính năng remote-management đã hoàn thiện trong AegisX.

### 3.2. Deployment thực tế đang demo

```text
Một máy Linux của người dùng
│
├─ Linux kernel
│   └─ eBPF process hooks → ring buffer
├─ Rust helper → Python agent
│                 ├─ polling system/network
│                 └─ SQLite journal → HTTP trên loopback → FastAPI
│                                                        ├─ Detection Engine
│                                                        ├─ Correlation Engine
│                                                        ├─ Incident foundation
│                                                        └─ PostgreSQL (container)
├─ aegisx CLI → truy vấn PostgreSQL để xem dữ liệu backend
├─ local monitor script → đọc SQLite journal để hiện Event mới
└─ launcher/systemd user service → quản lý vòng đời local stack
```

API mặc định của launcher: `127.0.0.1:8000`. PostgreSQL được Compose publish trên `127.0.0.1:5432` theo cấu hình mặc định. FastAPI và PostgreSQL vẫn tồn tại, chỉ được đặt cùng máy với agent. Không phải tất cả xử lý đã dồn vào agent hoặc chuyển sang SQLite.

### 3.3. Được gì khi làm local bundle?

- Người vận hành có thể cài, khởi động và demo cả luồng trên một máy; giảm thao tác dựng server riêng.
- Sau khi chuẩn bị đầy đủ dependency/image, hoạt động local không cần đường truyền đến một backend từ xa. Không đồng nghĩa lần cài đầu không cần tải dependency/image.
- Đường truyền agent → backend nằm trên loopback, giảm phụ thuộc chất lượng mạng bên ngoài cho deployment này.
- Dữ liệu local giúp chủ động kiểm thử và kiểm soát nơi lưu bằng chứng trong cấu hình đang dùng.
- Tạo nền để đóng gói trải nghiệm người dùng sau này.

### 3.4. Phải trả giá gì?

- Máy người dùng phải chạy thêm API, PostgreSQL, agent và helper: tốn RAM/CPU/disk và thêm phần cần bảo trì.
- Cả journal và backend database cùng máy: hỏng máy/mất ổ đĩa có thể ảnh hưởng cả hai; đây không phải hai bản sao độc lập ngoài endpoint.
- Người có đặc quyền đủ cao trên máy có thể can thiệp collector/dữ liệu; journal checksum không phải bảo đảm chống giả mạo từ root.
- Cập nhật, rollback, migrate database, compatibility và signed package vẫn cần hoàn thiện.
- Local-first deployment không cung cấp ngay fleet management cho nhiều máy.

**Câu nói chính xác:**

> “Em thay đổi hướng deployment để người dùng chạy cả stack locally, giữ các module tách biệt. Hướng phân phối là tải về và cài; bản hiện tại là development bundle có installer, chưa phải standalone production package.”

### 3.5. Các giai đoạn có bằng chứng trong Git

| Giai đoạn | Vấn đề được giải quyết | Dấu vết source/history |
| --- | --- | --- |
| Backend + agent + typed ingestion | Có đường nhận và lưu telemetry | `b565cf6`, `8a21517`, `a0045d8` |
| One-command launcher | Bớt phải tự chạy từng dịch vụ | `bfe6dcf`, `75a4a5e` |
| Durable local journal | Buffer gửi đi trở thành Event journal còn lưu sau ACK | `3a162e8`, `fc01f8e` |
| Enhanced realtime | Giảm phụ thuộc process polling, ghi coverage gaps | `558f304`, `919ae17`, `d4463c8` |
| CLI-first + background service | Không buộc giữ console cũ để stack chạy | `b878518`, `4d329ed`, `0b4144b`, `ec8364a` |
| Journal/reconciliation fixes | Sửa bottleneck/lỗi tiến triển của luồng realtime | `1512dcf`, `bc2c234`, `64f8810` |
| Thêm execution signal và readable feedback | Rule có lý do, liên kết Event; CLI dễ đọc hơn | `8b3463c`, `b98346c` |

Không phải mỗi giai đoạn đều là viết lại toàn bộ hệ thống. Nhiều thay đổi bổ sung một trách nhiệm còn thiếu.

## 4. Từng thành phần làm gì, tại sao cần, bỏ đi thì sao?

### 4.1. Device và process identity

**Device** là định danh máy được giám sát. Event gắn với Device để phân biệt hai máy có cùng PID, cùng đường dẫn hoặc hostname. Registration cấp bearer token; server lưu token digest, agent giữ credential cục bộ.

Nếu không có Device identity, dữ liệu các máy có thể bị trộn. Nếu bỏ xác thực ingestion, nguồn gửi không được ràng buộc vào credential thiết bị như hiện tại. Device registration không phải remote attestation: có token không chứng minh endpoint chưa bị compromise.

**Process identity** khác PID đơn lẻ. Linux tái sử dụng PID. Với realtime, AegisX dùng boot ID, TGID và process start boottime, gắn với Device. TGID là process ID thường nhìn thấy trong user space; TID phân biệt thread.

Nếu chỉ ghép theo PID, một socket hoặc hành vi của process mới có thể bị gán cho process cũ đã thoát. Network Event hiện không chứa đầy đủ boot/start identity, nên correlation phải thận trọng và không thể tự suy ra executable chắc chắn từ PID.

### 4.2. Collector

Collector đọc dữ kiện từ OS: process, socket hoặc thông tin hệ thống. Nó trả lời **“quan sát được gì?”**, không tự trả lời **“độc hại không?”**.

Tách collector khỏi detection giúp thay sensor, kiểm thử dữ liệu thiếu/lỗi và thêm rule mà không phải viết lại phần đọc kernel. Nếu bỏ collector thì rule không có dữ liệu; nếu trộn mọi thứ vào collector, logic thu thập và đánh giá rất khó kiểm chứng riêng.

### 4.3. Normalizer/schema

Normalizer chuyển dữ liệu từ sensor thành Event có định dạng thống nhất: UUID, timestamp, event type, source, payload và metadata. Schema kiểm tra kiểu dữ liệu và ràng buộc trước khi backend dùng.

eBPF trả binary record, polling trả object Python; normalizer giúp cả hai đi cùng pipeline. Thiếu lớp này, mỗi rule phải tự hiểu nhiều format và dễ hiểu sai timestamp, PID hoặc dữ liệu thiếu.

### 4.4. Event

Event là **một quan sát có cấu trúc**, ví dụ:

```text
event_type: process.exec_observed
source:     process_ebpf
pid:        49201
executable: /tmp/aegisx-safe-.../harmless-true
timestamp:  thời điểm được quan sát
```

Một Event có thể không khớp rule nào. Chạy `/usr/bin/true` vẫn cần Event dù không sinh Detection. Event giữ dữ kiện gốc để kiểm tra kết luận và phát triển rule sau này; hiện chưa có cơ chế tự động replay/backfill toàn bộ rule mới lên lịch sử.

Nếu chỉ lưu cảnh báo và bỏ Event, người điều tra khó biết rule đã dựa vào cái gì, dễ không phân biệt sensor sai với rule sai. “Không có Detection” cũng khác “không có Event do collector không nhìn thấy”.

### 4.5. SQLite journal / outbox

Journal là nơi agent commit Event **trước khi gửi**. Outbox là vai trò quản lý phần cần delivery trong journal; không phải thêm một Detection database trên máy khách.

| Delivery state | Nghĩa |
| --- | --- |
| `PENDING` | Đã lưu local, còn cần gửi/xác nhận |
| `ACKED` | Server đã chấp nhận hoặc nhận diện Event trùng hợp lệ |
| `QUARANTINED` | Delivery bị từ chối vĩnh viễn; giữ bằng chứng local theo policy |

Journal cho phép retry khi API tạm mất kết nối và tách tốc độ capture khỏi delivery. Nếu không có buffer bền vững, backend tắt hoặc agent crash có thể làm mất dữ liệu đang chờ trong RAM. Giữ ACKED giúp kiểm tra local evidence sau khi gửi.

SQLite là database nhúng, không cần chạy thêm daemon. Database có giới hạn retention/quota và không có bảo đảm lưu vô hạn khi backend offline. Checksum phát hiện một số corruption, không thay digital signature hoặc lưu bằng chứng ngoài máy.

**SQL là ngôn ngữ; SQLite và PostgreSQL là hai database engine. eBPF không thay thế chúng.**

### 4.6. API / ingestion

FastAPI nhận batch, xác thực token, validate schema, deduplicate UUID, lưu Event và chạy các tầng xử lý. Client không cần tự ghi SQL trực tiếp vào backend database.

Nếu bỏ API boundary mà cho agent ghi thẳng PostgreSQL, agent phải giữ DB credential và phụ thuộc trực tiếp schema/transaction; hợp đồng ingest khó quản lý hơn. API localhost vẫn có vai trò này dù không dùng server ngoài.

Retry có thể gửi lại cùng Event. UUID/deduplication giúp không biến một quan sát thành nhiều Event và nhiều lần tính điểm. Không gọi giao thức truyền là exactly-once: có retry; backend chống xử lý trùng theo identity.

Transaction bảo vệ sự nhất quán. Event/Detection được lưu trong transaction chính; Correlation và Incident dùng savepoint để lỗi tầng sau không cuốn mất bằng chứng hợp lệ. Đổi lại, hiện lỗi correlation chưa có hàng đợi replay riêng; không được nói Candidate luôn hoàn chỉnh sau mọi lỗi.

### 4.7. PostgreSQL

PostgreSQL lưu Device, Event, Detection, Candidate, Incident và quan hệ bằng chứng. Nó phục vụ truy vấn, index, foreign key và transaction cho backend.

Nếu bỏ database backend mà vẫn muốn điều tra lâu dài, phải thiết kế lại nơi lưu kết quả và hợp đồng query. Không phải về lý thuyết ứng dụng một máy bắt buộc có hai database; đây là thiết kế hiện tại giữ ranh giới agent và backend. Đổi sang SQLite-only là một thay đổi kiến trúc khác, chưa được thực hiện.

SQLite journal và PostgreSQL có phần Event trùng nhau vì trách nhiệm khác nhau: local durability/delivery và backend analysis/query. Chạy cùng máy không khiến bản local thành backup độc lập.

### 4.8. Detection và Rule

Rule kiểm tra predicate xác định trên dữ liệu đủ điều kiện. Detection là **kết quả rule match**, gồm rule ID, reason, severity, score contribution và Event evidence.

Ví dụ: Event exec từ `/tmp` với kernel identity hợp lệ và UID khác 0 → `EXEC_TEMP_PATH`, low, contribution 10. Chương trình hợp lệ cũng làm được điều này. Detection không đồng nghĩa malware verdict.

Nếu thiếu Detection, người vận hành phải tự đọc hàng triệu Event. Nếu tạo verdict nguy hiểm trực tiếp từ một dấu hiệu yếu, phần mềm hợp lệ dễ bị đánh giá sai.

**Sáu rule được đăng ký mặc định trên main:**

| Rule ID | Predicate/ý nghĩa chính | Severity / contribution |
| --- | --- | --- |
| `LISTENER_OPENED` | Listener xuất hiện giữa các snapshot hợp lệ | low / 5 |
| `EXEC_TEMP_PATH` | Exec qua temporary-area path, observed UID khác 0 | low / 10 |
| `EXEC_TEMP_PATH_UID0` | Exec qua temporary-area path, observed UID 0 | medium / 20 |
| `EXEC_FD_PATH` | Exec qua đường dẫn FD `/proc/.../fd` hoặc `/dev/fd` | low / 10 |
| `EFFECTIVE_UID_ZERO_TRANSITION` | EUID chuyển nonzero → 0 trong cùng initial user namespace, evidence hợp lệ | low / 10 |
| `EXEC_ZERO_LINK_FILE` | Final regular executable file có link count 0 và provenance v2 khả dụng | low / 10 |

Rule được đăng ký không chứng minh sensor tùy chọn đang bật. Lúc kiểm tra máy demo: realtime có consent; provenance chưa có consent receipt. Không kỳ vọng `EXEC_ZERO_LINK_FILE` tự hoạt động từ exec path đơn thuần. Credential capture cũng phải kiểm tra riêng, không suy ra từ lifecycle healthy.

Score 10 không phải “10% malware”. Severity là mức của tín hiệu; confidence là mức tin cậy của liên kết/đánh giá; risk score là heuristic ưu tiên. Chúng không phải cùng một đại lượng xác suất.

### 4.9. Correlation và CorrelationCandidate

Correlation liên kết Event/Detection theo strategy, Device, process identity và time window. CorrelationCandidate là nhóm kết quả còn cần đánh giá, có evidence references.

Strategy production hiện có là `PROCESS_LISTENER_ACTIVITY`:

1. Có `process.started` với process identity hợp lệ.
2. Có Detection `LISTENER_OPENED` và Event socket chứa PID.
3. Cùng Device/PID, thứ tự thời gian hợp lệ, nằm trong cửa sổ mặc định 300 giây.
4. Nếu tập bằng chứng có nhiều process identity khả dĩ, không tạo liên kết tùy tiện.
5. Candidate hiện có confidence low, score bằng listener Detection: 5.

Nó cho biết **“listener này có liên hệ với process mới quan sát”**, chưa cho biết backdoor, C2 hay payload. Vì socket evidence thiếu kernel process identity đầy đủ, không gọi đây là join kernel chắc chắn của mọi socket.

Thiếu Correlation thì các tín hiệu rời rạc khó kể thành câu chuyện. Tương quan tùy tiện lại có thể ghép hành vi của các process khác nhau hoặc cộng điểm của nhiều hoạt động hợp lệ thành cảnh báo giả.

### 4.10. Incident, workflow và disposition

Incident là hồ sơ điều tra được một promotion policy chấp nhận tạo/bổ sung. Nó giữ bằng chứng, risk, severity, confidence và trạng thái xử lý.

- Workflow model: `OPEN` → `INVESTIGATING` → `RESOLVED`.
- Disposition: `UNDETERMINED`, `BENIGN`, `FALSE_POSITIVE`, `CONFIRMED_THREAT`.
- Workflow nói xử lý tới đâu; disposition nói kết luận điều tra là gì.

Tách Incident khỏi Detection giúp không biến mỗi lần mở listener thành một vụ việc lớn. Nếu bỏ lớp hồ sơ, nhiều lần điều tra liên quan thiếu nơi tập hợp bằng chứng và lịch sử quyết định.

**Giới hạn hiện tại:** có schema/service/audit foundation nhưng registry promotion production rỗng. Candidate low/score 5 hiện cũng bị gate của Incident service loại. CLI chưa hỗ trợ đầy đủ thao tác investigate/resolve/disposition. Có model không đồng nghĩa workflow sản phẩm đã chạy trọn vẹn.

Vì vậy demo có Candidate nhưng không có Incident là kết quả phù hợp với policy hiện tại, không phải bằng chứng máy an toàn và không phải đã phát hiện một cuộc tấn công.

### 4.11. Decision / Response / AI

Decision/Policy ở sau Incident trả lời “nên đề xuất hành động gì, vì sao, ai được duyệt?”. Response là thực thi hành động lên đối tượng đã xác minh, có quyền hạn và audit.

Nếu gộp chúng với rule match, một tín hiệu yếu có thể dẫn tới kill/block sai. PID riêng lẻ không đủ làm target an toàn khi process có thể kết thúc và PID được tái sử dụng.

Main hiện không có response executor hoặc automatic blocking. Một Decision/Policy foundation có code ở nhánh riêng `feature/decision-policy-foundation`, chưa nằm trong main; cũng không phải executor. `IncidentDecision` trên main là quyết định promotion, không phải quyền thực thi response.

Không có AI phân loại trong pipeline đang demo. Các rule là deterministic; không trình bày dự án này như một mô hình ML đã được train hoặc có số đo precision/recall malware.

### 4.12. Launcher, service và monitor

Launcher chuẩn bị và khởi động dependency theo thứ tự; systemd user service giữ stack chạy nền. Nếu không có chúng, người dùng phải tự dựng container, chạy migration/API/agent và theo dõi từng process.

Service active không đủ chứng minh collector healthy: unit có thể chạy nhưng helper/capture lỗi. Cần xem `aegisx status` và runtime mới.

`scripts/watch-processes.py` là công cụ hiển thị journal chỉ đọc. Nó không attach eBPF mới, không quét `ps` để bịa Event, không chạy detection và không gửi dữ liệu giả. `aegisx events/detections/candidates` là đường xem backend; CLI hiện truy vấn PostgreSQL qua repository, không phải mọi read command đều gọi REST API.

### 4.13. Migration, retention và coverage

**Alembic migration** quản lý phiên bản schema PostgreSQL: thêm bảng, cột, index và constraint theo các bước có version. Nếu code nâng cấp mà schema không nâng theo, ingestion/query có thể lỗi hoặc hợp đồng dữ liệu không còn đúng. Migration không phải detector và cũng không thay backup.

**Retention/quota** giới hạn việc giữ dữ liệu để journal không tăng vô hạn. Nếu giữ mọi Event mãi, disk sẽ đầy và ảnh hưởng chính máy được bảo vệ. Đổi lại, lịch sử có thể hết hạn hoặc không còn đủ để truy vấn; giới hạn logical payload không đồng nghĩa file SQLite trên disk có đúng cùng kích thước. Server retention hiện có CLI thủ công, chưa phải scheduler tích hợp hoàn chỉnh.

**Coverage** nói sensor nhìn được tới đâu. Gap có thể do ring buffer loss, helper disconnect, permission hoặc reconciliation mismatch. Nếu thiếu coverage information, người vận hành dễ hiểu sai “không có Event” thành “không có hành vi”. Hiện có gap handling cho nhiều tình huống realtime/local-store, nhưng audit còn thấy giới hạn ở polling output budget; không tuyên bố mọi loại mất quan sát đều đã được báo đầy đủ.

**Registry** là nơi đăng ký rule/strategy/policy được dùng thực sự. Có class trong thư mục nhưng chưa đăng ký thì chưa chắc nó nằm trong production flow. Đây là lý do phải xem default rule registry và Incident policy registry, không chỉ đếm file source.

### 4.14. Các thư mục khi thầy hỏi cấu trúc source

| Thư mục | Trách nhiệm |
| --- | --- |
| `apps/agent/` | Python agent: collect, normalize, journal, retry/delivery, realtime coordinator |
| `components/ebpf-helper/` | C eBPF chạy ở kernel và Rust helper đọc record, giao tiếp với agent |
| `apps/api/` | FastAPI, models/schema, migration, ingestion, detection/correlation/Incident foundation và operator query |
| `tools/launcher/` | Lệnh `aegisx`, installer/service integration và quản lý local stack |
| `compose.yaml`, `infrastructure/` | PostgreSQL container và cấu hình hạ tầng local |
| `scripts/`, `labs/` | Kiểm tra, diagnostic monitor và fixture demo; không phải kernel collector thay thế |
| `docs/` | Thiết kế, hướng dẫn và evidence checkpoint; một số tài liệu cũ cần đọc theo ngày |
| `apps/web/` | Reserved directory; chưa có web application chạy được |
| `packages/shared/` | Reserved boundary/documentation; chưa có shared runtime package hoàn chỉnh |

## 5. Snapshot/polling có hạn chế gì, vì sao thêm eBPF?

### 5.1. Polling và snapshot là gì?

Snapshot là ảnh trạng thái tại thời điểm đọc. Polling là lặp lại việc đọc theo chu kỳ. Process/network collector so sánh snapshot để suy ra transition.

```text
t=0s:  snapshot A
t=2s:  process chạy
t=3s:  process thoát
t=30s: snapshot B

A và B đều không chứa process đó → polling có thể bỏ lỡ toàn bộ hoạt động.
```

Với socket, một kết nối mở và đóng giữa hai snapshot cũng có thể bị bỏ lỡ. Timestamp `listener_opened` của polling là lúc quan sát sự khác biệt, không phải thời điểm chính xác ứng dụng gọi `listen()`.

### 5.2. Vì sao không giảm chu kỳ xuống 1 ms?

Mỗi lần quét phải đọc và xử lý trạng thái OS. Quét quá dày tăng CPU/I/O, có thể vẫn không atomic và vẫn có race; một process còn ngắn hơn interval vẫn có thể biến mất giữa hai lượt. Đây là trade-off, không có benchmark trong dự án chứng minh polling 1 ms đạt tải hoặc độ phủ mong muốn.

Polling còn chịu quyền truy cập, process biến mất khi đọc, PID reuse và snapshot không đầy đủ. Nếu chưa có baseline, lần đọc đầu chỉ biết “đang tồn tại”, không chứng minh “vừa được tạo”. Trong source hiện tại còn giới hạn output process/network theo cycle; không thể tuyên bố mọi transition luôn có coverage gap khi bị bỏ lỡ.

### 5.3. eBPF bổ sung gì?

eBPF cho phép nạp chương trình giới hạn, được kernel verifier kiểm tra, vào các hook hỗ trợ. Trong AegisX, chương trình C/CO-RE quan sát lifecycle tracepoints và gửi record qua ring buffer cho Rust helper.

| Hook | Ý nghĩa |
| --- | --- |
| `sched_process_fork` | Quan sát việc tạo task; collector hiện lọc process leader, không báo mọi thread |
| `sched_process_exec` | Quan sát successful exec; exec thay chương trình trong process, không bắt buộc PID mới |
| `sched_process_exit` | Quan sát process leader exit |

Event được tạo theo hook nên không cần chờ snapshot tiếp theo để biết successful exec đã diễn ra. Điều này giúp bắt process thoát nhanh và có timestamp/identity gắn với sự kiện kernel.

`binary->filename` là reported exec filename trong hook, không phải chứng nhận file sạch, nội dung file hay toàn bộ script/interpreter chain. Optional provenance là một hợp đồng dữ liệu riêng.

### 5.4. eBPF không giải quyết tất cả

- Hook chỉ cung cấp những hành vi đã instrument; process lifecycle không chứng minh đọc file, mã hóa file hoặc đánh cắp credential.
- Ring buffer đầy có thể mất record; cần loss counters và coverage handling. `lost=0` ở một heartbeat không chứng minh lossless cho mọi thời điểm.
- Cần kernel/BTF/architecture/quyền phù hợp. Helper hiện dùng capability giới hạn; Python không cần chạy root cho quy trình bình thường.
- Event rate cao vẫn tốn tài nguyên; eBPF không làm SQLite, PostgreSQL, API hay rendering có chi phí bằng 0.
- Kernel có record không đồng nghĩa backend đã ingest hoặc Detection đã được tạo.
- Snapshot vẫn cần để lấy baseline ban đầu, reconcile với trạng thái hiện tại và xử lý fallback. Hybrid là chủ đích.

Không nói “eBPF luôn nhanh hơn mọi snapshot”, “100% không mất process”, “mọi dữ liệu đều qua eBPF”, hoặc “eBPF bảo vệ được máy đã bị root compromise”.

### 5.5. Vì sao ba màn hình có thể có độ trễ khác nhau?

```text
T0: ứng dụng exec / mở socket
T1: sensor quan sát → Event timestamp
T2: journal commit
T3: monitor đọc và in Event
T4: backend nhận và lưu Event/Detection
```

- Exec eBPF: T1 bám sự kiện exec; timestamp boottime được agent chiếu sang UTC qua clock anchor.
- Network polling: T0→T1 có thể chờ gần một cycle hoặc bị bỏ lỡ nếu hoạt động quá ngắn.
- `VIEW ms` trên monitor: T3−T1, gồm journal và nhịp đọc màn hình; không phải thời gian riêng eBPF chạy.
- Event→journal trong script đối chiếu: T2−T1.
- Delivery worker hiện dùng interval mặc định 30s giữa các lượt thành công; T4 có thể muộn dù journal đã có Event.
- Với polling, VIEW nhỏ không có nghĩa biết socket ngay khi mở: đồng hồ VIEW bắt đầu từ lúc sensor quan sát, không phải từ syscall mở socket.

eBPF/event-driven được dùng để giảm blind spot và capture latency ở lớp process, không phải tuyên bố hệ thống hard realtime có deadline bảo đảm.

## 6. Code nên mở cho thầy xem

Mở file trong editor hoặc dùng lệnh read-only từ root repo.

### 6.1. eBPF hook thực sự

```bash
nl -ba components/ebpf-helper/bpf/process_lifecycle.bpf.c | sed -n '107,136p'
```

> “Đây là các hook fork, exec và exit. Khi kernel phát sự kiện, chương trình eBPF gọi submit_record.”

```c
SEC("tp_btf/sched_process_exec")
int BPF_PROG(
    aegisx_process_exec,
    struct task_struct *task,
    pid_t old_pid,
    struct linux_binprm *binary)
{
    const char *filename = BPF_CORE_READ(binary, filename);

    (void)old_pid;
    return submit_record(task, AEGISX_PROCESS_EXEC, filename, 0);
}
```

### 6.2. Identity, ring buffer và loss accounting

```bash
nl -ba components/ebpf-helper/bpf/process_lifecycle.bpf.c | sed -n '38,104p'
```

Chỉ `bpf_ringbuf_reserve`, `lost_records`, `event_boottime_ns`, `process_start_boottime_ns`, `parent_tgid`, `bpf_ringbuf_submit`. Nói “Nếu reserve không được thì tăng loss counter”; không nói reserve luôn thành công.

### 6.3. Rust và Python nối với nhau thế nào?

```bash
nl -ba components/ebpf-helper/src/bpf.rs | sed -n '278,343p'
nl -ba apps/agent/src/aegisx_agent/realtime/normalization.py | sed -n '100,124p'
nl -ba apps/agent/src/aegisx_agent/realtime/coordinator.py | sed -n '441,453p'
```

Rust load/attach program, đọc ring-buffer record. Helper gửi theo protocol cho agent; agent normalizes và gọi `enqueue_batch` để commit journal. Việc Rust chờ ring-buffer readiness là event I/O, khác với quét snapshot process list theo chu kỳ.

### 6.4. Rule và correlation thực sự

```bash
nl -ba apps/api/src/aegisx_api/detection/rules/execution.py | sed -n '71,85p'
nl -ba apps/api/src/aegisx_api/correlation/strategies/process_listener_activity.py | sed -n '115,145p'
nl -ba apps/api/src/aegisx_api/services/incident.py | sed -n '32,40p'
```

Lần lượt giải thích predicate temp exec, liên kết process/listener, và gate chưa nâng Candidate low thành Incident. Chỉ cần 2–3 đoạn khi báo cáo, không đọc toàn bộ source.

## 7. Kịch bản nói từ đầu đến cuối — khoảng 10–12 phút

### Bước 0 — chuẩn bị trước giờ báo cáo

Mở đúng máy/checkout đã thử, tăng terminal đủ rộng để bảng không wrap. Không cài lại helper/đổi kernel/merge nhánh ngay trước buổi báo cáo.

```bash
cd /home/nguyenloc/Documents/DuanCode/AegisX
aegisx service-status
aegisx realtime-status
aegisx status
```

Kiểm tra service active, DB reachable, runtime Enhanced realtime healthy và timestamp mới. `realtime-status` chủ yếu xác nhận cài đặt/consent; cần đọc runtime health ở `status`. Nếu service đã dừng, `aegisx run` là đường khởi động hiện có; kiểm tra lại health sau khi chạy.

### Bước 1 — mục tiêu và kiến trúc: 1–2 phút

Nói đoạn ở mục 1, rồi chỉ sơ đồ local deployment ở mục 3.

> “Em giữ phân lớp agent, backend và database để thu thập, đánh giá và lưu kết quả có trách nhiệm rõ ràng. Thay đổi deployment giúp chạy cả stack trên máy người dùng; không có nghĩa backend hoặc PostgreSQL đã bị bỏ.”

### Bước 2 — giải thích Event tới Incident: 1 phút

> “Event là quan sát; Detection là rule match trên quan sát đó; CorrelationCandidate là nhóm bằng chứng có liên quan; Incident là hồ sơ điều tra được policy chấp nhận. Hiện phần Event, Detection và một correlation strategy đã hoạt động. Incident mới là foundation và chưa có production promotion policy.”

### Bước 3 — demo thu thập đồng thời: 2 phút

**Terminal 1 — mở trước:**

```bash
python3 scripts/watch-processes.py
```

Không giữ `--exe sleep` hoặc `--port 8080` từ lần trước: chúng sẽ lọc mất các fixture khác. Bảng gồm `EVENT`, `SOURCE`, `VIEW ms`, `EXECUTABLE`, `IP`, `DESCRIPTION`.

**Terminal 2 — chạy và giữ terminal này cho các query sau:**

```bash
DEMO_SINCE=$(date -u +%Y-%m-%dT%H:%M:%SZ)
printf 'Demo since UTC: %s\n' "$DEMO_SINCE"
python3 scripts/demo-concurrent.py
DEMO_UNTIL=$(date -u +%Y-%m-%dT%H:%M:%SZ)
```

Script tạo gần đồng thời 7 target process: sleep, Python timer, normal true, temp true, FD true và hai Python listener trên loopback port ngẫu nhiên. Các listener sống 70 giây; script chờ dọn xong trước khi trả prompt. Trong lúc chờ, trình bày code eBPF ở bước 4.

> “Cột LAUNCH bên phải là PID của fixture. Bên trái là Event mà agent đã thu. Em đối chiếu PID, executable và timestamp. Với eBPF em còn đối chiếu boot ID. Chương trình true thoát ngay vẫn có exec Event. Hai socket listener sẽ xuất hiện sau cycle polling.”

Phân biệt process tạo ra để khởi chạy fixture với target PID mà script in: cùng một PID có thể có exec Python ban đầu rồi exec true; chọn Event của thao tác mục tiêu. Thấy nhiều dòng exec cùng PID không tự động là lỗi.

Script có các dòng `MATCH` và tổng `RESULT`. Chỉ gọi đủ khi dòng kết quả của lần live thực sự đủ. Không được suy ra kết quả từ fixture exit 0. Script đối chiếu journal; chưa kiểm chứng Detection bằng script này.

**Số đo dự phòng đã chạy 13/11 lúc khoảng 19:19 giờ Việt Nam:**

| Target | PID | Event nguồn chính |
| --- | --- | --- |
| sleep | 49188 | `29b00e97-ca36-5060-85ab-2152a5f95c15` |
| Python timer | 49189 | `5ce15050-fb5c-5cc1-a56c-d1e050c0c8be` |
| normal true | 49197 | `41d34fc4-fe5b-5186-9d79-85959e6e4d51` |
| temp true | 49201 | `781704d9-31d7-5581-ab6e-d0cb2b5637b3` |
| FD true | 49199 | `86f9b661-5278-56da-afb3-ab7442f30cbf` |
| listener A, port 42245 | 49200 | exec `7b6769b0-ad93-5b40-990d-ba5dc34ad310`; socket `aeed6086-dbe1-4ce7-92be-cb38eea6ded7` |
| listener B, port 41151 | 49198 | exec `4ab4032e-c77e-52a1-a11f-742331c7ed24`; socket `b0ce3be6-e0ee-4544-9471-67774b9f0850` |

Kết quả lần đó: 7/7 exec và 2/2 listener. Exec Event→journal 10,4–128,7 ms; Event→reader 110,6–162,4 ms. Listener được reader thấy sau khoảng 25,68s kể từ lúc bắt đầu batch. Cả 9 Event sau đó có ACKED. Đây là số đo lịch sử một lần, không phải kết quả live ngày 14 và không phải SLA/benchmark tổng quát.

### Bước 4 — demo code eBPF trong lúc chờ network: 1 phút

Mở đoạn hook exec ở mục 6.1, rồi identity/ring buffer ở 6.2.

> “Polling nhìn trạng thái ở từng thời điểm nên có thể bỏ qua process ngắn. Hook này tạo record khi successful exec xảy ra. Ring buffer đưa record sang user space; helper và agent lưu lại. Collector hiện theo process leader. Mạng đang polling nên em không dùng số delay của process để quảng bá cả hệ thống là tức thời.”

### Bước 5 — từ Event tới Detection thật: 1–2 phút

Sau khi script trả prompt ở Terminal 2, dùng đúng biến vừa lưu trong terminal đó:

```bash
aegisx detections --rule EXEC_TEMP_PATH --since "$DEMO_SINCE" --until "$DEMO_UNTIL" --limit 20
aegisx detections --rule EXEC_FD_PATH --since "$DEMO_SINCE" --until "$DEMO_UNTIL" --limit 20
aegisx detections --rule LISTENER_OPENED --since "$DEMO_SINCE" --until "$DEMO_UNTIL" --limit 20
```

Backend còn có delivery delay. Nếu mới có local Event mà chưa có Detection, đợi một lượt delivery rồi query lại; không gọi là rule miss ngay. Nếu `has_more=true`, phân trang/thu hẹp device/time; không dùng 20 dòng đầu làm chứng minh đầy đủ.

Chọn Detection đúng target PID qua Event nguồn, copy UUID thật rồi chạy:

```bash
# Thay DETECTION_UUID và EVENT_UUID bằng UUID vừa được in; không gõ nguyên placeholder.
aegisx show detection DETECTION_UUID --json
aegisx show event EVENT_UUID --json
```

> “Monitor là dữ liệu local, còn đây là Detection backend đã lưu. Rule temp path trả reason và tham chiếu đúng Event. Mức low/10 vì thực thi từ thư mục tạm là dấu hiệu ngữ cảnh, phần mềm hợp lệ cũng có thể làm. Số 10 không phải 10% malware.”

Nếu thầy hỏi normal true: “Có exec Event nhưng không khớp các execution rule đang bật cho hành vi đó; không phải cứ có Event là sinh cảnh báo.” Không chứng minh bằng việc chỉ nhìn danh sách Detection mới nhất.

### Bước 6 — CorrelationCandidate: 1 phút, tùy thời gian

```bash
aegisx candidates --since "$DEMO_SINCE" --until "$DEMO_UNTIL" --limit 20 --json
```

Chọn Candidate có evidence của listener fixture. Copy UUID rồi:

```bash
aegisx show candidate CANDIDATE_UUID --json
```

> “Candidate liên kết process start với listener Detection trong time window. Em mở được các Event và Detection làm bằng chứng. Confidence hiện low; mở server hợp lệ cũng tạo chuỗi này nên chưa nâng thành Incident nguy hiểm.”

Nếu lần live thiếu Candidate, ghi nhận đúng: kiểm tra process-start Event, PID/time window và capture gaps. Không thay score hoặc tạo policy chỉ để ép demo có Incident.

### Bước 7 — trạng thái hoàn thành và việc tiếp theo: 30–60 giây

> “Đã chạy được cả luồng capture → journal → ingest → Detection → một correlation strategy → truy ngược bằng chứng. Phần còn lại là chất lượng tín hiệu, mở rộng telemetry hành vi file, kiểm thử benign controls và hoàn thiện correlation/promotion. Hiện không có auto-block; chưa có dữ liệu đánh giá để tuyên bố phát hiện hầu hết malware.”

Nếu bị hỏi “xong bao nhiêu %”: nêu capability đã nghiệm thu và phần thiếu, không tự tạo tỷ lệ tổng thể từ số test hoặc số dòng code.

## 8. Lệnh dự phòng với bằng chứng thật ngày 13/11

Nếu demo live gặp lỗi, nói rõ mở lại kết quả lần chạy trước. Các UUID này đã query lại thành công khi chuẩn bị tài liệu, nhưng database local vẫn có thể thay đổi do maintenance sau này.

```bash
# Temp-path Detection và Event đúng PID 49201
aegisx show detection 02f8666e-58be-4b80-95e9-601af1ee0e1b --json
aegisx show event 781704d9-31d7-5581-ab6e-d0cb2b5637b3 --json

# FD-path Detection và Event đúng PID 49199
aegisx show detection fad93714-c26f-430b-abd8-5c8804a0381c --json
aegisx show event 86f9b661-5278-56da-afb3-ab7442f30cbf --json

# Candidate process/listener, có evidence references
aegisx show candidate 2a68b619-f0b3-4748-af8b-1a992534af90 --json

# Listener A: Event nguồn và Detection
aegisx show event aeed6086-dbe1-4ce7-92be-cb38eea6ded7 --json
aegisx show detection ffbb1de8-26f8-42b7-8021-d573230735de --json
```

Các Event này là lịch sử, không chứng minh port còn mở. Sau lượt demo, process thử đã exit và hai listener đã đóng.

## 9. Câu hỏi dễ bị thầy hỏi

**“Em biết process làm gì không?”** Biết những hành vi sensor đã ghi: successful exec, lifecycle và socket observation. Không suy ra mọi hành vi từ executable name. `/usr/bin/sleep` do fixture chạy với mục đích chờ, nhưng Event exec hiện không chứng minh nội dung toàn bộ chương trình.

**“Mở port là malware à?”** Không. HTTP server, IDE, database đều có thể mở listener. Detection giữ dấu hiệu; cần thêm ngữ cảnh/hành vi để đánh giá.

**“0.0.0.0 nghĩa gì?”** IPv4 wildcard bind trên các interface IPv4 local. Không chứng minh truy cập được từ Internet: còn firewall, routing, NAT và network policy. Loopback `127.0.0.1` chỉ phục vụ local trong network namespace tương ứng. Demo chuẩn dùng loopback.

**“Dữ liệu đã ở SQLite, sao phải PostgreSQL?”** SQLite bảo vệ capture/delivery cục bộ; PostgreSQL phục vụ backend analysis/query. Có overlap Event vì giữ boundary. SQLite-only có thể là thiết kế khác nhưng dự án chưa chuyển sang nó.

**“Local hết rồi còn cần API?”** Cần hợp đồng ingest, validation, authentication và transaction boundary. Backend service có thể đặt local mà vẫn là server về vai trò.

**“Không có Internet có dùng được không?”** Sau khi môi trường/dependency/container image đã sẵn sàng, local stack dùng loopback và không cần backend xa cho luồng này. Journal vẫn buffer khi API lỗi trong giới hạn policy. Đây không phải kiểm chứng mọi tình huống offline hoặc tuyên bố installer không cần mạng.

**“Một file tải xuống cài mọi Linux được chưa?”** Chưa. Có installer, launcher và service; còn phụ thuộc source/dependency/container, kernel/BTF/capability và support matrix. Signed standalone package/update lifecycle chưa hoàn thiện.

**“eBPF có theo mọi syscall không?”** Không. Chỉ các hook đã implement/enable. Lifecycle hooks hiện không phải file-write hoặc network eBPF sensor.

**“eBPF có thay kernel không?”** Không cần sửa source kernel hoặc viết module kernel riêng cho những hook này. Program vẫn phải được kernel cho phép load/verify, attach và chạy trong giới hạn hỗ trợ.

**“Polling còn cần làm gì?”** Baseline và reconciliation process; system/network còn dùng snapshot. Sensor event-driven và snapshot bổ sung nhau.

**“Sao thấy exec sau 100ms mà Detection lâu?”** Capture/journal/display khác delivery/backend. Worker delivery mặc định nghỉ 30s giữa các lượt; demo không chứng minh alert latency dưới 1s.

**“Sao 0 Incident?”** Registry promotion hiện rỗng và Candidate low/5 chưa qua gate. Thiếu Incident không phải máy an toàn; đây là phần chưa hoàn thiện của sản phẩm.

**“Nhiều nghìn match có phải phát hiện nhiều tấn công?”** Không. Nhiều match có thể là một hành vi hợp lệ lặp lại. False-positive/noise reduction và meaningful correlation là công việc còn lại.

**“23 Device nghĩa là chạy trên 23 máy?”** Không. Có thể gồm registration cũ/test. Trong kiểm tra hiện tại chỉ có một Device recent; không dùng số bản ghi làm số endpoint đã nghiệm thu.

**“Checksum/ACKED chứng minh không ai sửa dữ liệu?”** Không. ACKED là delivery state; checksum không cung cấp independent tamper-proof evidence. Local admin/root compromise nằm ngoài bảo đảm đó.

**“Rule có phải AI không?”** Không. Predicate deterministic, reason/evidence kiểm tra được; chưa có ML malware classifier đang hoạt động trong pipeline này.

## 10. Nguồn đối chiếu trong repo

| Nội dung | Source chính |
| --- | --- |
| Local stack, source-dependent packaging | `README.md`; `tools/launcher/src/aegisx_launcher/runtime.py`; `project.py`; `compose.yaml` |
| Background service | `tools/launcher/src/aegisx_launcher/service.py`; `service_worker.py` |
| Process eBPF hooks/ring | `components/ebpf-helper/bpf/process_lifecycle.bpf.c` |
| Userspace loading/reading | `components/ebpf-helper/src/bpf.rs`; `src/main.rs` |
| Normalize/reconcile/journal | `apps/agent/src/aegisx_agent/realtime/normalization.py`; `coordinator.py`; `local_store.py` |
| Polling and cycle interval | `apps/agent/src/aegisx_agent/collectors/`; `config.py`; `service.py` |
| Ingestion/dedup/savepoints | `apps/api/src/aegisx_api/services/telemetry_ingestion.py` |
| Six rules | `apps/api/src/aegisx_api/detection/defaults.py`; `detection/rules/` |
| Correlation strategy/window | `apps/api/src/aegisx_api/correlation/strategies/process_listener_activity.py`; `config.py` |
| Incident gate/empty registry/model | `apps/api/src/aegisx_api/services/incident.py`; `incident/policies.py`; `models/incident.py` |
| Unified monitor + verifier fixture | `scripts/watch-processes.py`; `scripts/demo-concurrent.py`; `labs/safe-behaviors/` |

Các source reference mô tả checkout đã kiểm tra, không thay cho native acceptance trên mọi máy. Nội dung báo cáo phải tách rõ: khả năng code có, sensor đang enable, kết quả live và kết quả lịch sử.

## 11. Kiểm tra khi soạn bản này

- Đã query lại temp/FD/listener Detection, Event và Candidate được ghi ở mục dự phòng; evidence IDs/PID khớp lượt demo 13/11.
- Code block Bash đã qua syntax check `bash -n` (kiểm tra cú pháp, không thực thi mọi lệnh mẫu).
- Monitor: 5 test qua. Bộ safe lab: lượt đầu có một timeout ở test interrupt listener; chạy riêng test đó rồi chạy lại toàn bộ, cả 6 test qua. Chưa xác định nguyên nhân timeout; không gọi đó là lỗi đã sửa. Demo chính dùng fixture tự kết thúc, không dựa vào test interrupt để chứng minh capture/detection.
- Lượt chuẩn bị tài liệu không chạy lại full API/PostgreSQL integration suite và không nâng cấp/cài lại service/helper.
