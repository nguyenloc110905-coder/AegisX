# Sơ đồ chức năng và cách hoạt động của AegisX

Tài liệu này mô tả **những gì source code hiện tại thực sự làm**. Nó không coi backlog hoặc ý
tưởng tương lai là chức năng đã có.

## 1. Chú thích trạng thái

- **Đã có**: đã có code và test.
- **Giới hạn**: đã chạy được nhưng còn giới hạn kỹ thuật được ghi rõ.
- **Đang hoàn thiện**: có trên nhánh phát triển hiện tại nhưng chưa chốt review/merge cuối.
- **Chưa có**: chưa được phép hiểu là AegisX đã hỗ trợ.

## 2. Bức tranh toàn hệ thống

```mermaid
flowchart LR
    U[Người vận hành] --> CLI[Lệnh aegisx]

    CLI -->|aegisx run| L[Launcher]
    CLI -->|doctor / stop| OPS[Kiểm tra và quản lý môi trường]
    CLI -->|local-data-status / local-verify / local-prune| LM[Bảo trì dữ liệu máy khách]
    CLI -->|data-status / prune| SM[Bảo trì dữ liệu PostgreSQL]

    L --> C[Docker Compose hoặc Podman Compose]
    C --> PG[(PostgreSQL)]
    L --> API[FastAPI]
    L --> AG[Linux Agent]
    L --> TUI[Terminal Operator Console]

    AG --> OS[Linux: process, socket, system]
    AG <-->|protocol có sequence + ACK| EH[eBPF process helper]
    EH --> K[Kernel fork / exec / exit]
    AG --> LJ[(SQLite journal trên máy khách)]
    LJ -->|batch HTTPS/HTTP + device token| API

    API --> EV[Event]
    EV --> DE[Detection Engine]
    DE --> DT[Detection]
    DT --> CE[Correlation Engine]
    CE --> CC[CorrelationCandidate]
    CC --> IP[Incident Promotion Policy]
    IP --> IN[Incident]

    EV --> PG
    DT --> PG
    CC --> PG
    IN --> PG

    PG -->|chỉ đọc, truy vấn có giới hạn| TUI
    TUI --> U

    IN -.-> DP[Decision / Policy]
    DP -.-> RE[Response / Block]

    classDef future stroke-dasharray: 5 5,color:#777;
    class DP,RE future;
```

Đường nét liền là phần đã có. `Decision / Policy` và `Response / Block` dùng nét đứt vì **chưa
được triển khai**.

Hai chữ `Policy` trong sơ đồ có vai trò khác nhau:

- **Incident Promotion Policy** hỏi: “Candidate này đã đủ điều kiện tạo hoặc bổ sung Incident
  chưa?”. Nền móng đã có, nhưng registry production hiện rỗng.
- **Decision / Policy** ở sau Incident sẽ hỏi: “Với Incident này, hành động nào được đề xuất và có
  cần người duyệt không?”. Tầng này chưa có.

## 3. Luồng khởi động bằng một lệnh

```text
aegisx run
   |
   +-- tìm thư mục source AegisX và file .env/.env.example
   +-- chọn Docker Compose hoặc Podman Compose hợp lệ
   +-- khởi động PostgreSQL, giữ nguyên volume cũ
   +-- đồng bộ môi trường Python bằng uv
   +-- chạy Alembic migration tới head
   +-- khởi động FastAPI và chờ /health/ready
   +-- khởi động Linux Agent trên máy thật
   `-- chạy logs; terminal thứ hai dùng status/detections/show/watch (không TUI)
```

`aegisx run --no-ui` chạy API và Agent ở chế độ log, không mở bảng điều khiển. Đây vẫn là gói phát
triển từ source; chưa phải file cài đặt độc lập có chữ ký số cho người dùng cuối.

### Đăng ký thiết bị lần đầu

```mermaid
sequenceDiagram
    participant A as Agent
    participant API as FastAPI
    participant DB as PostgreSQL
    participant FS as Private local state

    A->>A: Tạo hoặc đọc external device UUID
    A->>API: POST /api/v1/devices/register + thông tin Linux
    API->>API: Tạo opaque bearer token một lần
    API->>DB: Lưu Device + SHA-256 token digest
    API-->>A: Trả Device và token gốc
    A->>FS: Lưu credential mode 0600
```

Server không lưu token gốc. Những lần gửi telemetry sau dùng token local để xác thực; server băm
token nhận được rồi so với digest trong PostgreSQL.

## 4. Agent thu thập dữ liệu như thế nào

```mermaid
flowchart TD
    TIMER[Chu kỳ mặc định khoảng 30 giây] --> SYS[SystemCollector]
    TIMER --> PROC[ProcessCollector - Standard/fallback]
    TIMER --> NET[NetworkCollector]
    KERNEL[Kernel tracepoints - Enhanced] --> HELPER[Rust eBPF helper]
    HELPER --> RTP[process.started / exec_observed / exited]

    SYS --> S1[system.status]

    PROC --> PBASE[So sánh hai snapshot hoàn chỉnh]
    PBASE --> PS[process.started]
    PBASE --> PE[process.exited]
    PROC -. tùy chọn .-> PR[process.resource_usage]

    NET --> NBASE[So sánh hai snapshot hoàn chỉnh]
    NBASE --> LO[network.listener_opened / closed]
    NBASE --> CO[network.connection_opened / closed]
    NET -. tùy chọn .-> OBS[listener/connection_observed]

    S1 --> N[Chuẩn hóa UUID, timestamp, schema version]
    PS --> N
    PE --> N
    PR --> N
    LO --> N
    CO --> N
    OBS --> N
    RTP --> N

    N --> WRITE[Phải ghi SQLite journal trước]
    WRITE -->|thành công| SEND[Xếp batch để gửi server]
    WRITE -->|thất bại| GAP[Ghi nhận coverage gap; không gửi Event đó]
```

Ý nghĩa quan trọng:

- `process.started` không có nghĩa là tiến trình độc hại. Nó chỉ chứng minh một process incarnation
  `(device_id, pid, started_at)` mới xuất hiện giữa hai snapshot hoàn chỉnh.
- `process.exited` chỉ được phát khi process incarnation có trong baseline trước nhưng không còn
  trong snapshot hoàn chỉnh sau. PID tái sử dụng không bị coi nhầm là cùng một process.
- `network.*_opened` và `network.*_closed` là **chuyển trạng thái quan sát được giữa hai snapshot**,
  không phải timestamp chính xác từ kernel.
- Nếu snapshot thiếu/không đáng tin, Agent hoãn so sánh thay vì tự bịa ra opened, closed hoặc exited.
- Standard process và toàn bộ network/system vẫn polling nên có thể bỏ lỡ hoạt động ngắn.
- Enhanced process dùng eBPF theo dõi process leader gần thời gian kernel, nhưng loss/disconnect/
  permission/reconciliation mismatch vẫn được ghi coverage gap; nó không phải cơ chế ngăn chặn.
- Identity realtime là `(boot_id, tgid, process_start_boottime_ns)`, không dùng PID một mình.

## 5. Dữ liệu trên máy khách

```text
$HOME/.local/state/aegisx/              (mặc định, có thể đổi bằng biến môi trường)
   |
   +-- device identity
   +-- API credential
   +-- process/network baselines
   +-- launcher ownership state
   `-- outbox.sqlite3
          |
          +-- PENDING      : đã lưu, chưa được server xác nhận
          +-- ACKED        : server đã nhận hoặc báo trùng UUID
          `-- QUARANTINED  : server từ chối vĩnh viễn; vẫn giữ bằng chứng cục bộ
```

Agent luôn **ghi local trước, gửi sau**. SQLite journal giúp giữ dữ liệu khi mất mạng và cho phép gửi
lại đúng thứ tự. Checksum phát hiện hỏng dữ liệu ngẫu nhiên nhưng chưa chống được kẻ tấn công có
quyền sửa cả database và checksum.

## 6. API nhận và xử lý Event

```mermaid
sequenceDiagram
    participant A as Agent
    participant API as FastAPI
    participant DB as PostgreSQL
    participant D as Detection Engine
    participant C as Correlation Engine
    participant I as Incident Service

    A->>API: Batch Event + bearer device token
    API->>API: Xác thực device, validate schema, giới hạn batch
    API->>DB: Kiểm tra UUID đã tồn tại
    alt Event trùng UUID
        API-->>A: duplicates + 1, không đánh giá lại
    else Event mới
        API->>DB: Thêm Event
        API->>D: Đánh giá rule liên quan
        D-->>DB: 0..n Detection
        API->>DB: Flush Event + Detection
        API->>C: Chạy trong savepoint riêng
        C-->>DB: 0..n CorrelationCandidate
        API->>I: Thử promotion trong savepoint riêng
        I-->>DB: 0..n Incident thay đổi
        API->>DB: Commit transaction chính
        API-->>A: accepted + 1
    end
```

Biên an toàn giao dịch:

- Event và Detection là bằng chứng có thẩm quyền.
- Correlation lỗi chỉ rollback savepoint correlation, không được làm mất Event/Detection hợp lệ.
- Incident promotion lỗi chỉ rollback phần Incident, không được làm mất Event/Detection/Candidate
  đã hợp lệ.
- Nếu transaction chính của Event/Detection thất bại thì ingestion thất bại; hệ thống không được
  tuyên bố rằng bằng chứng đã được lưu.

## 7. Ý nghĩa bốn tầng bằng chứng

```text
Event
  = máy quan sát được điều gì
  Ví dụ: một listener xuất hiện giữa hai snapshot hoàn chỉnh.

Detection
  = một rule xác định khớp với Event nào
  Ví dụ: LISTENER_OPENED, low, +5 điểm.

CorrelationCandidate
  = nhiều bằng chứng có quan hệ kỹ thuật với nhau
  Ví dụ: process vừa bắt đầu và listener cùng PID xuất hiện trong cửa sổ 300 giây.

Incident
  = hồ sơ điều tra được policy đủ mạnh cho phép tạo hoặc bổ sung bằng chứng
  Nó có workflow, risk, severity, confidence, disposition và lịch sử trạng thái.
```

Không tầng nào tự động biến một quan sát thành kết luận “malware”. Risk score là điểm heuristic để
ưu tiên điều tra, không phải phần trăm xác suất máy bị nhiễm.

## 8. Detection Engine hiện có

```mermaid
flowchart LR
    E[Event hợp lệ] --> R[Rule Registry]
    R -->|network.listener_opened| RL[LISTENER_OPENED]
    RL --> D2[Detection: low, score 5]
```

Rule hiện tại:

| Rule | Bằng chứng | Kết luận được phép | Không được kết luận |
|---|---|---|---|
| `LISTENER_OPENED` | `network.listener_opened` | Listener chuyển từ vắng mặt sang hiện diện | Backdoor/port độc hại |

`process.started`, `process.exec_observed`, `process.exited` và coverage gap vẫn là Event để điều
tra/correlation, nhưng không tạo Detection mặc định. Class `PROCESS_STARTED` còn test độc lập nhưng
đã được bỏ khỏi production registry để process churn không làm ngập màn hình.

`HIGH_RESOURCE_USAGE` và các pack ransomware, brute force, port scan, persistence, DNS, Wi-Fi chưa
có vì telemetry hoặc semantics chưa đủ để kết luận đáng tin.

## 9. Correlation hiện có

```mermaid
flowchart TD
    PS[process.started Event] --> K{Cùng device + PID?}
    LO[LISTENER_OPENED Detection] --> K
    K -->|Không| NO[Không tạo Candidate]
    K -->|Có| T{Process trước listener và lệch <= 300 giây?}
    T -->|Không| NO
    T -->|Có| ID{Chỉ còn đúng 1 process identity hợp lệ?}
    ID -->|Mơ hồ / nhiều identity| NO
    ID -->|Đúng 1| CC[PROCESS_LISTENER_ACTIVITY Candidate]
    CC --> OUT[low confidence, score 5, tối đa 1 Candidate mỗi process incarnation]
```

Snapshot `network.listener_observed` lặp lại không được dùng để tạo Candidate. Candidate hiện tại cố
ý yếu và không phải Incident hay kết luận tấn công. Hệ thống chỉ giữ tối đa một Candidate cho mỗi
process incarnation; listener xuất hiện thêm của cùng incarnation không được nối vào Candidate cũ.
Thiết kế này chống lặp và tăng điểm giả, nhưng hiện làm mất chi tiết timeline từng listener.

## 10. Incident Foundation và mô hình trạng thái

Database dành sẵn mô hình trạng thái dưới đây. Hiện hệ thống chỉ tự tạo bản ghi `OPEN` khi một
promotion policy hợp lệ khớp; **chưa có service, API hoặc lệnh CLI cho operator thực hiện các mũi tên
còn lại**.

```mermaid
stateDiagram-v2
    [*] --> OPEN: policy hợp lệ tạo Incident
    OPEN --> INVESTIGATING: schema cho phép, chưa có command
    INVESTIGATING --> OPEN: schema cho phép, chưa có command
    OPEN --> RESOLVED: schema cho phép, chưa có command
    INVESTIGATING --> RESOLVED: schema cho phép, chưa có command
```

Disposition bảo mật tách khỏi trạng thái workflow:

```text
UNDETERMINED
   +-- BENIGN
   +-- FALSE_POSITIVE
   `-- CONFIRMED_THREAT
```

Các giá trị disposition đã có constraint và audit model trong database, nhưng hiện cũng chưa có
giao diện/API để operator gán chúng.

Một Incident có thể liên kết nhiều Candidate, Detection và Event. Risk là tổng điểm của các
Detection duy nhất, chặn tối đa 100. Severity chỉ là mức ưu tiên vận hành suy ra từ risk. Confidence
là độ mạnh của bằng chứng, không phải xác suất. `CONFIRMED_THREAT` là quyết định của operator, không
phải attribution tự động.

Foundation và database đã có, nhưng registry sản phẩm hiện không có policy đủ mạnh để tự động nâng
`PROCESS_LISTENER_ACTIVITY` low-confidence thành Incident. Ba Incident đang có trong database đều
là dữ liệu test/development, không phải bằng chứng máy đã bị tấn công; hai bản ghi synthetic thậm chí
không có evidence link. Candidate listener hiện tại không tự sinh Incident mới.

## 11. PostgreSQL lưu gì

```mermaid
erDiagram
    DEVICE ||--o{ EVENT : owns
    DEVICE ||--o{ DETECTION : owns
    EVENT ||--o{ DETECTION : source_evidence
    DEVICE ||--o{ CORRELATION_CANDIDATE : owns
    CORRELATION_CANDIDATE }o--o{ DETECTION : links
    CORRELATION_CANDIDATE }o--o{ EVENT : links
    DEVICE ||--o{ INCIDENT : owns
    INCIDENT o|--o{ CORRELATION_CANDIDATE : evidence
    INCIDENT }o--o{ DETECTION : evidence
    INCIDENT }o--o{ EVENT : evidence
    INCIDENT ||--o{ INCIDENT_STATUS_TRANSITION : audit_history
```

PostgreSQL là nguồn trung tâm cho Event phía server, Detection, CorrelationCandidate và Incident.
SQLite trên endpoint chỉ giữ bản Event cục bộ cùng trạng thái giao hàng; nó không phải một
Detection/Correlation/Incident database thứ hai.

## 12. Terminal Operator Console

```text
Overview [1]
   +-- ENROLLED / RECENT / STALE: trạng thái đăng ký và độ mới telemetry
   +-- Needs attention: Incident OPEN / INVESTIGATING có đủ Candidate + Detection + Event
   +-- Cảnh báo Incident active thiếu liên kết bằng chứng
   `-- Security signals 24 giờ: Detection score > 0, nhóm theo device + rule + severity + score

Devices [2]     danh sách endpoint và độ mới telemetry
Events [3]      bằng chứng kỹ thuật đã redact, không hiện raw payload
Detections [4]  rule match, severity, score, reason, source Event
Candidates [5]  quan hệ bằng chứng do Correlation tạo
Incidents [6]   hồ sơ workflow bảo mật
```

Thao tác:

- Chọn Incident rồi Enter: tải đúng Candidate, Detection và Event liên kết.
- Chọn nhóm Detection rồi Enter: tải Detection đúng device/rule và nhóm severity/score đã chọn.
- Chọn Detection rồi Enter: mở source Event tương ứng.
- `c`: bỏ filter; `r`: refresh; `q`: thoát.
- Mọi truy vấn drill-down có giới hạn tối đa 200 dòng và projection loại bỏ raw payload, command
  line, metadata, token.
- Console chỉ đọc. Nó không kill process, block network, sửa Incident hay xóa bằng chứng.

Operator Triage có source-Event traceability, scope riêng từng bảng và query có thể hủy. Process
lifecycle raw Event không bị đổi thành alert; chỉ Detection điểm dương mới vào Security signals.

## 13. Retention và kiểm tra dữ liệu

```mermaid
flowchart LR
    LDB[(SQLite endpoint)] --> LS[local-data-status]
    LDB --> LV[local-verify]
    LDB --> LP[local-prune]

    PDB[(PostgreSQL server)] --> DS[data-status]
    PDB --> SP[prune]

    LP -->|chỉ ACKED đã hết hạn; giữ PENDING/QUARANTINED/unknown| LDB
    SP -->|giữ bằng chứng gắn Candidate/Incident| PDB
```

Thời gian giữ mặc định policy version 2:

| Loại | Local endpoint | Server |
|---|---:|---:|
| Snapshot + realtime process khối lượng lớn | 24 giờ | 24 giờ |
| `system.status` | 7 ngày | 7 ngày |
| Polling process/network transition + coverage gap | 30 ngày | 30 ngày |

`--dry-run` chỉ báo trước. Xóa thật yêu cầu `--apply --yes`. Unknown event type không tự động bị
xóa. Evidence đã gắn Candidate/Incident được bảo vệ ở server.

## 14. Những chức năng chưa có

```text
Chưa có network eBPF hoặc packet capture; realtime hiện chỉ dành cho process lifecycle
Chưa có file/service/persistence/auth-log/DNS/Wi-Fi/LAN collector
Chưa có ransomware/brute-force/port-scan detection pack
Chưa có Decision/Policy để đề xuất hoặc yêu cầu duyệt hành động
Chưa có Response execution để kill process, block IP/port hoặc isolate endpoint
Chưa có notification
Chưa có web/desktop UI
AI Investigator đã bị bỏ khỏi roadmap và không có implementation
Chưa có TLS/credential lifecycle để production deployment
Chưa có installer độc lập, systemd service và signed release artifact
```

## 15. Cách hiểu ngắn gọn

```text
AegisX hiện tại = thu thập bằng chứng có kiểm soát
                + lưu local trước khi gửi
                + validate và chống trùng
                + một rule Detection mặc định, ít nhiễu
                + realtime process eBPF có consent và coverage gap
                + một correlation cơ bản
                + nền móng Incident
                + console terminal chỉ đọc
                + retention an toàn

AegisX hiện tại != antivirus realtime
                != hệ thống tự kết luận malware
                != hệ thống tự động block tấn công
                != sản phẩm cài một file trên mọi máy Linux
```
