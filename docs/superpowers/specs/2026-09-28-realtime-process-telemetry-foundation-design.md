# AegisX Realtime Process Telemetry Foundation Design

Date: 2026-09-28  
Status: ready for written-spec review  
Target milestone: Realtime Process Telemetry Foundation

## 1. Mục tiêu

AegisX hiện suy ra vòng đời process bằng hai snapshot `psutil` cách nhau mặc định 30 giây. Cách đó
trung thực khi hai snapshot hoàn chỉnh, nhưng không thể thấy process sống và kết thúc giữa hai lần
quét. Milestone này bổ sung nguồn bằng chứng event-driven từ Linux kernel để thu process lifecycle
gần thời gian thực mà không biến raw telemetry thành một dòng chữ chạy vô nghĩa trên console.

Kết quả cần đạt:

- bắt process fork, exec và exit, kể cả process sống vài mili-giây;
- định danh một process incarnation bằng kernel evidence, không dùng PID đơn lẻ;
- ghi Event vào local SQLite journal trước khi gửi mạng;
- phát hiện và lưu coverage gap khi helper, ring buffer, storage hoặc clock gặp lỗi;
- dùng polling hiện tại để reconciliation/fallback mà không tạo transition giả hoặc duplicate;
- giữ Python agent không đặc quyền và cô lập quyền kernel trong một helper nhỏ;
- hỏi và giải thích trước khi cài helper/cấp capability trên máy người dùng;
- kiểm soát dung lượng bằng retention, quota, aggregation và bounded reads;
- chuẩn bị evidence đủ chắc cho Detection/Decision/Response tương lai nhưng không block trong
  milestone này.

## 2. Phạm vi và thứ tự ưu tiên

### Bắt buộc trong milestone

1. eBPF CO-RE process collector cho fork/exec/exit.
2. Native helper tách privilege khỏi Python agent.
3. Versioned, bounded local helper protocol.
4. Canonical kernel process identity và deterministic Event UUID.
5. Realtime/polling coordinator, deduplication và truthful fallback.
6. Ring-buffer loss, helper failure và coverage-gap persistence/synchronization.
7. Append-before-send qua local telemetry journal.
8. Raw realtime retention policy và removal của score-zero `PROCESS_STARTED` khỏi default Detection
   registry cho dữ liệu mới.
9. Read-only realtime check/status commands và explicit permission-consent flow.
10. Unit, PostgreSQL, privileged-host, failure, load và resource tests.

### Hoãn sang milestone khác

- network eBPF hoặc packet inspection;
- new attack-detection packs và anomaly/ML scoring;
- production Incident promotion policy;
- Decision/Policy 6B, kill, block, quarantine hoặc endpoint isolation;
- web UI, notifications và default live-tail;
- systemd service hoàn chỉnh, signed public release, auto-update và full cross-distro installer;
- local Detection/selective sync và server-requested evidence pinning;
- Kafka, Redis, ClickHouse hoặc database sharding.

## 3. Nguyên tắc bằng chứng

- **Capture realtime không đồng nghĩa hiển thị realtime.** Kernel Events được giữ như evidence; UI
  chỉ ưu tiên aggregate, positive-score Detection và Incident.
- **Không silent sampling lifecycle evidence.** Khi không giữ kịp, AegisX ghi lost count và coverage
  gap thay vì ngụ ý coverage đầy đủ.
- **Không field nào được đoán.** Trường kernel/helper không chứng minh được phải `null` hoặc Event bị
  từ chối nếu trường đó thuộc canonical identity.
- **Không dùng PID đơn lẻ.** PID có thể tái sử dụng trong cùng một boot.
- **Không gọi exec là start.** Fork, exec và exit là ba loại evidence khác nhau.
- **Không nâng toàn agent lên root.** Helper không được truy cập API token, database, Incident,
  policy hay Response.
- **Coverage là input an ninh.** Future automatic Response phải fail closed khi identity hoặc
  coverage liên quan không đủ.

## 4. Kiến trúc

```text
Linux kernel tp_btf tracepoints
        |
        v
CO-RE BPF programs
        | BPF ring buffer + loss counters
        v
aegisx-ebpf-helper (native, observation only)
        | private inherited socketpair, framed protocol
        v
RealtimeProcessSource
        |
        v
ProcessTelemetryCoordinator <---- ProcessCollector polling snapshots
        |                         reconciliation/fallback only
        v
NormalizedEvent
        |
        v
LocalTelemetryStore transaction (append + PENDING)
        |
        v
API -> PostgreSQL Event -> Detection -> CorrelationCandidate -> Incident
```

### Component boundaries

- **BPF program:** đọc bounded kernel fields, lọc process leader, reserve/submit ring records và tăng
  per-session loss counter. Không chứa rule, network client hoặc filesystem access.
- **Native helper:** load/attach BPF, đọc ring buffer, phát protocol frames, heartbeat/health và bỏ
  capability sau khi attach. Không có API credential và không mở TCP/UDP port.
- **RealtimeProcessSource:** Python strict parser/adapter cho protocol; không tự quyết định event
  semantics.
- **ProcessTelemetryCoordinator:** nguồn duy nhất quyết định lifecycle Event nào được phát, dedup
  realtime/polling và quản lý state machine/fallback.
- **LocalTelemetryStore:** authority cho Event đã được agent chấp nhận trước network delivery;
  persist coverage gaps và retry report Event.
- **Server:** validate schema, persist promoted identity fields, chạy Detection/Correlation/Incident
  theo transaction boundaries hiện có.

## 5. Native helper và build

### Công nghệ

- kernel-side BPF viết bằng restricted C và CO-RE relocations;
- user-space helper viết Rust, sử dụng maintained libbpf bindings;
- BPF object được embed trong release helper;
- Rust, Clang, bpftool và kernel headers chỉ là build/CI dependencies, không là runtime dependency
  trên endpoint;
- release tạo artifact riêng cho `x86_64` và `aarch64`.

Rust được chọn cho privileged user-space loader để giảm memory-safety risk. libbpf/CO-RE được chọn
thay vì BCC runtime compilation vì máy đích không được yêu cầu compiler hoặc kernel headers.

### Kernel baseline

Realtime mode yêu cầu đồng thời:

- Linux kernel từ 5.8;
- readable `/sys/kernel/btf/vmlinux`;
- `BPF_MAP_TYPE_RINGBUF`;
- required typed BTF tracepoints và task fields;
- successful verifier/load/attach probe;
- supported little-endian `x86_64` hoặc `aarch64` artifact.

Không thỏa một điều kiện thì `auto` fallback polling. AegisX không giả lập realtime bằng polling có
interval thấp hơn và không gọi máy đó realtime-protected.

### Hooks

Helper feature-probe rồi attach typed BTF tracepoints:

- `sched_process_fork`;
- `sched_process_exec`;
- `sched_process_exit`.

Records chỉ áp dụng cho process leaders; thread events bị loại. Helper đọc TGID/PID, parent TGID,
UID, `comm`, task start boottime, event boottime và bounded executable filename khi exec. Nó không
đọc arbitrary userspace memory và không thu command-line arguments trong milestone này.

Nếu required task-start field hoặc process-leader distinction không thể được CO-RE resolve, probe
thất bại. Helper không hạ cấp sang identity chỉ có PID.

### Ring buffer

- một shared MPSC BPF ring buffer giữ cross-CPU lifecycle ordering;
- fixed-size record, bounded strings và reserve/submit API;
- failed reservation tăng monotonic loss counter trong BPF map;
- default ring size là 8 MiB, configurable từ 1 MiB đến 64 MiB và phải là power of two;
- ring occupancy chỉ dùng cho operational diagnostics; loss counter mới là evidence của loss;
- helper heartbeat mỗi 5 giây chứa total produced, consumed và lost trong session.

## 6. Helper protocol

Agent tạo private `AF_UNIX SOCK_SEQPACKET` socketpair trước khi spawn helper và chỉ truyền một file
descriptor xác định. Không tạo filesystem socket và không listen network.

Mỗi packet có:

```text
magic:       4 bytes = "AGXR"
version:     u16 = 1
message:     u16 enum
payload_len: u32
payload:     bounded canonical JSON
```

`payload_len` tối đa 16 KiB. Packet sai magic, length, UTF-8, JSON schema hoặc version làm session
`DEGRADED`; agent đóng helper, ghi coverage gap và fallback. Không cố resynchronize byte stream.

Message types v1:

- `HELLO`: helper version, protocol version, boot ID, helper session UUID, supported hooks;
- `PROCESS_FORK`, `PROCESS_EXEC`, `PROCESS_EXIT`: kernel evidence record;
- `HEALTH`: last sequence, produced/consumed/lost, ring size, heartbeat boottime;
- `FATAL`: bounded enum category và numeric errno, không có verifier dump/raw telemetry;
- `SHUTDOWN_ACK`.

Agent-to-helper control messages:

- `ACK`: highest contiguous helper sequence durably committed to SQLite;
- `SHUTDOWN_REQUEST`: graceful stop request.

Helper giữ tối đa 10.000 unacknowledged records trong bounded memory. Khi đạt giới hạn, nó ngừng
consume ring buffer cho tới khi nhận ACK; kernel-side reservation failure tiếp tục tăng loss counter.
ACK không có nghĩa server đã nhận, chỉ có nghĩa local journal đã commit.

Mọi record sau `HELLO` có session UUID, boot ID và strictly increasing `u64 sequence`. Sequence lặp,
đi lùi hoặc overflow kết thúc session. Helper stderr chỉ ghi bounded operational log; stdout không
được dùng làm data protocol.

## 7. Canonical process identity và time

Canonical identity cho kernel evidence:

```text
ProcessIdentity = (boot_id, tgid, process_start_boottime_ns)
```

- `boot_id`: UUID đọc từ kernel boot identity;
- `tgid`: positive process identifier;
- `process_start_boottime_ns`: kernel task start clock compatible với `CLOCK_BOOTTIME`;
- threads không có lifecycle identity riêng trong milestone này.

Agent lấy một clock anchor `(CLOCK_BOOTTIME, UTC)` khi session bắt đầu và định kỳ kiểm tra lại:

```text
event_utc = anchor_utc + (event_boottime_ns - anchor_boottime_ns)
```

Identity luôn dùng raw boot/time integers, không dùng converted UTC. Nếu wall clock thay đổi vượt 2
giây so với anchor projection, agent mở `CLOCK_DISCONTINUITY` coverage gap, refresh anchor và tiếp
tục; clock adjustment không tạo identity mới.

Deterministic Event UUID:

```text
UUIDv5(
  AEGISX_KERNEL_EVENT_NAMESPACE,
  external_device_id | boot_id | kind | tgid |
  process_start_boottime_ns | event_boottime_ns
)
```

Local retry giữ cùng UUID. Coordinator vẫn dedup theo lifecycle state; UUIDv5 là lớp idempotency thứ
hai, không phải chữ ký hoặc proof of authenticity.

## 8. Event semantics

### `process.started`

Realtime source phát khi `sched_process_fork` chứng minh một process leader mới. Payload hiện có được
mở rộng bằng optional promoted identity fields:

- `boot_id`;
- `process_start_time_ns`;
- `kernel_event_time_ns`;
- `uid`.

`pid`, `ppid`, `name`, `started_at` vẫn required. `executable`, `user` có thể `null` và
`command_line` rỗng. Polling source tiếp tục gửi legacy-compatible payload không có kernel fields.

### `process.exec_observed`

Event type mới, chỉ phát khi kernel chứng minh exec cho một canonical process identity. Payload:

- canonical identity fields;
- `ppid`, `uid`, `comm`;
- bounded non-empty `executable` từ exec tracepoint;
- `executed_at` derived UTC;
- không command line trong milestone này.

Một identity có thể có nhiều exec Events; exec không tạo thêm `process.started`.

### `process.exited`

Realtime payload mở rộng existing type bằng canonical identity, `kernel_event_time_ns`, optional
`exit_code` và optional `signal`. Chỉ process leader exit được phát. Polling legacy Event vẫn hợp lệ
với `pid + started_at` khi realtime không available.

### `telemetry.coverage_gap`

Operational/security evidence mới:

- `gap_id` UUID;
- `component`: `realtime_process`, `local_store` hoặc `clock`;
- bounded category enum;
- `started_at`, `ended_at` timezone-aware;
- optional helper session/boot ID;
- non-negative `dropped_event_count` hoặc `null` nếu không biết;
- `recovery_mode`: `realtime`, `polling` hoặc `unavailable`;
- bounded machine-readable reason, không raw exception/payload/secret.

Coverage gap không có default Detection và không phải attack evidence. Nó là visibility evidence mà
future Decision/Response phải kiểm tra.

Initial categories:

- `RING_BUFFER_LOSS`;
- `HELPER_DISCONNECTED`;
- `HELPER_PROTOCOL_ERROR`;
- `REALTIME_UNSUPPORTED`;
- `REALTIME_PERMISSION_DENIED`;
- `REALTIME_START_FAILURE`;
- `CLOCK_DISCONTINUITY`;
- existing storage/migration categories.

## 9. Database persistence

Alembic revision `0007_realtime_process_identity` adds nullable promoted Event columns:

- `process_boot_id UUID`;
- `process_start_time_ns BIGINT`;
- `kernel_event_time_ns BIGINT`.

Constraints require nanosecond values non-negative. Index:

```text
(device_id, process_boot_id, process_id, process_start_time_ns, timestamp)
(source, event_type, ingested_at)
```

Legacy rows remain null and unchanged. There is no backfill because polling snapshots cannot
retroactively prove kernel identity. `process.exec_observed` and `telemetry.coverage_gap` data remain
fully stored in Event JSON while common identity fields are promoted for bounded query/correlation.

Schema version remains envelope version 1 because envelope structure is unchanged; new event types
and optional payload fields are additive within the synchronized agent/API release. Older API builds
reject unknown types rather than silently accept them.

## 10. Realtime/polling coordination

Coordinator states:

```text
DISABLED
STARTING
REALTIME_HEALTHY
REALTIME_DEGRADED
POLLING_BASELINE
POLLING_FALLBACK
STOPPING
```

### Startup

1. Start helper and require valid `HELLO` plus first `HEALTH` within 10 seconds.
2. Bắt đầu validate và journal realtime records ngay theo sequence; không đợi polling scan.
3. Take a complete polling snapshot concurrently for reconciliation.
4. Merge snapshot state without emitting snapshot-derived starts/exits.
5. Require contiguous locally ACKed helper sequence and healthy loss counter.
6. Enter `REALTIME_HEALTHY`.

Nếu snapshot/reconciliation không hoàn tất trong bounded timeout, helper records đã journal vẫn là
valid evidence nhưng session không được gọi healthy; coordinator mở gap và vào fallback. Không có
startup memory buffer thứ hai ngoài helper unacknowledged queue đã bounded.

### Healthy operation

- helper is authoritative for lifecycle transitions;
- polling runs at existing interval for reconciliation but does not emit lifecycle transitions;
- a process present in a complete snapshot without a known realtime start is recorded as an internal
  mismatch and opens a bounded coverage gap; it is not called a proved realtime start;
- stale lifecycle state is removed only after a complete snapshot or proved exit.

### Degradation and fallback

Any protocol error, missed two consecutive heartbeats, helper exit, loss-counter increase, boot ID
change or local ingest failure opens/updates a coverage gap.

Fallback sequence:

1. stop accepting records from failed session;
2. persist gap locally or sidecar if SQLite unavailable;
3. take first complete polling snapshot as baseline only;
4. only a later complete snapshot may emit polling-derived start/exit;
5. restart helper with exponential backoff from 5 to 300 seconds;
6. on successful helper handshake, repeat startup reconciliation before declaring healthy;
7. close gap only after a healthy heartbeat and complete reconciliation.

`required` mode does not silently continue collection after startup failure: agent returns non-zero
and leaves a local/log diagnostic. A runtime failure in required mode records the gap, stops normal
collection and exits after bounded cleanup.

## 11. Configuration

```text
AEGISX_REALTIME_MODE=auto|off|required        # default off until explicit enable consent
AEGISX_EBPF_HELPER_PATH=<absolute path>       # packaged default, override for development
AEGISX_EBPF_RING_BYTES=8388608                # 1 MiB..64 MiB, power of two
AEGISX_EBPF_HEARTBEAT_SECONDS=5               # 1..30
AEGISX_EBPF_START_TIMEOUT_SECONDS=10          # 2..60
AEGISX_REALTIME_RESTART_MAX_SECONDS=300       # 30..3600
```

Default thực tế là `off` cho installation chưa có consent receipt. `realtime-enable` ghi receipt và
chọn `auto`; environment có thể explicit chọn `required`. Agent không tự prompt/elevate trong một
background run.

Relative helper paths, symlinks in privileged install target, world-writable helper/parent paths và
non-regular binaries bị từ chối. Environment không thể truyền arbitrary helper arguments.

## 12. Permission consent và installation security

Download, checksum/signature verification và compatibility probe chạy không đặc quyền. Trước mọi
system mutation, installer hiển thị chính xác:

- helper sẽ quan sát fork/exec/exit;
- capability dự kiến;
- Python agent vẫn unprivileged;
- milestone không đọc arbitrary files, sửa firewall, kill/block hoặc bật remote control;
- lựa chọn `Enhanced realtime`, `Standard polling only`, hoặc cancel.

Không có default selection trong interactive prompt. Non-interactive enable yêu cầu explicit
`--yes`; flag chỉ xác nhận message cùng version, không bỏ compatibility/safety checks.

Commands:

```text
aegisx realtime-check
aegisx realtime-status
aegisx realtime-enable [--yes]
aegisx realtime-disable [--yes]
```

### Enable

Sau consent, installer mới elevate để:

- verify lại source artifact hash dưới privileged context;
- install helper vào fixed root-owned, non-world-writable path;
- set owner/mode và only required file capabilities;
- run load/attach self-test;
- persist a versioned, non-secret consent/install receipt;
- drop elevation trước khi start normal agent.

Không dùng `curl | sudo`, không thêm broad sudoers entry, không truyền API token/state path vào
privileged helper và không tự thay SELinux/AppArmor policy.

Trên supported modern kernels, probe targets `CAP_BPF` và `CAP_PERFMON`. Nếu platform yêu cầu
`CAP_SYS_ADMIN`, default enable từ chối và khuyên polling; broad capability không được tự động cấp.

### Disable/uninstall

Disable dừng helper, gỡ file capabilities/install receipt, verify removal và chuyển về polling qua
baseline-only handoff. Nó không xóa journal, Event, identity, credential hoặc PostgreSQL data.
Uninstall phải dùng cùng ownership/path checks và không để orphan privileged binary.

Milestone này xây commands và development packaging flow. Signed public package/systemd lifecycle
vẫn là milestone distribution riêng.

## 13. Local journal và coverage reporting

SQLite schema nâng từ v2 lên v3. Existing `coverage_gaps` thêm:

- `reported_event_id TEXT NULL UNIQUE`;
- `reported_at TEXT NULL`.

Gap side table là durable local truth. Khi store hoạt động, `CoverageReporter` đóng gap và atomically
enqueue đúng một `telemetry.coverage_gap` Event; ACK server update normal delivery state. Nếu enqueue
fail, gap chưa report và được retry. Sidecar fallback hiện có được mở rộng category enum nhưng giữ
bounded, payload-free, atomic-replace behavior.

Realtime records được journal theo helper sequence, trong bounded batches. Append batch + PENDING là
một SQLite transaction. Local write fail thì batch không được gửi server và mở storage gap; helper
session không được gọi healthy trong khoảng đó.

## 14. Volume, retention và operator experience

### Capture, retain, analyze, display là bốn lớp riêng

- kernel capture giữ distinct lifecycle evidence;
- local/server retention xóa unreferenced raw evidence theo policy;
- Detection chỉ tồn tại khi rule đưa ra assessment có ý nghĩa;
- console hiển thị bounded snapshot/aggregate, không auto-scroll raw realtime feed.

### Local policy v2

Event classification trở thành `event_type + source` aware:

- realtime raw `process.started`, `process.exec_observed`, `process.exited`: `BULK`, minimum 24 giờ;
- polling process transitions: giữ existing `SECURITY`, 30 ngày;
- `telemetry.coverage_gap`: `SECURITY`, 30 ngày;
- other existing mappings không đổi.

Chỉ ACKED raw Events hết retention mới được pressure prune. PENDING, QUARANTINED, UNCLASSIFIED và
gap chưa report không bị silent eviction. Nếu quota vẫn thiếu, reject whole append batch và report
coverage gap theo behavior hiện có.

### Server retention policy v2

- unreferenced realtime raw process Events: 24 giờ;
- polling process transitions: 30 ngày;
- coverage gaps: 30 ngày;
- Candidate/Incident-linked evidence tiếp tục protected;
- unknown future event type không auto-delete.

Server evaluates Detection before later retention. Selective sync/local Detection chưa có nên
realtime raw Events vẫn sync server trong milestone này; retention và batching là bounded bridge,
không phải final fleet-scale design.

### Detection noise correction

`ProcessStartedRule` class và historical rows vẫn readable, nhưng rule bị bỏ khỏi default registry.
New ordinary process starts/execs/exits không tạo score-zero Detection. `process.exec_observed` không
có default Detection rule. Event nói “đã xảy ra gì”; Detection chỉ được persist khi một rule đưa ra
security assessment thực sự.

`PROCESS_LISTENER_ACTIVITY` không được âm thầm làm hỏng vì thay đổi này. Strategy được chỉnh thành:

- trigger bởi persisted `LISTENER_OPENED` Detection;
- load eligible authoritative `process.started` Events trực tiếp theo same device, PID, timestamp
  ordering và configured inclusive correlation window;
- áp dụng ambiguity/process-identity rules hiện có;
- Candidate liên kết listener Detection cùng process/listener Events;
- aggregate score vẫn 5, confidence vẫn low và deterministic key/one-Candidate-per-process-
  incarnation không đổi.

Như vậy Event process là supporting fact, còn listener Detection là security assessment. Existing
historical `PROCESS_STARTED` Detections/Candidates không rewrite hoặc delete. PostgreSQL integration
phải chứng minh correlation mới tiếp tục hoạt động mà không tạo score-zero Detection.

### Operator display

- Overview tiếp tục ưu tiên evidence-backed Incidents và positive-score security signals;
- Event/Detection tables là bounded snapshots chỉ đổi khi operator refresh/drill down;
- không default live-tail;
- `aegisx realtime-status` báo mode, support/probe, helper/session health, last heartbeat/sequence,
  total produced/lost, recent rate, polling fallback và open coverage gaps;
- raw timeline drill-down/aggregated process-rate UI là milestone operator-scaling tiếp theo.

## 15. Transaction và crash semantics

- ring-buffer record chưa journal không phải durable evidence;
- helper crash có thể mất in-memory records, vì vậy gap bắt đầu từ last confirmed health/sequence,
  không từ thời điểm process exit;
- agent chỉ acknowledge internal helper batch sau SQLite commit;
- helper queue/socket backpressure cuối cùng có thể gây ring loss; loss luôn observable;
- server accepted/duplicate đều ACK local Event;
- network/API/5xx giữ PENDING;
- invalid single Event bị quarantine theo current isolation behavior;
- Detection failure follows existing outer Event evidence contract;
- Correlation/Incident failures remain savepoint-isolated;
- no correlation/incident/policy failure may roll back valid Event persistence;
- reboot changes boot ID, closes old session gap at last known point và requires new startup
  reconciliation;
- cancellation waits for in-flight SQLite operation, asks helper shutdown, then force-kills only
  after bounded timeout;
- logs never contain command line, token, raw frame, verifier dump or Event payload.

## 16. Security boundaries

- helper observation-only; no response syscall path;
- no network sockets, API client, database access or secrets;
- fixed protocol and frame bounds;
- root-owned immutable install location and verified hash;
- exact capability probe/grant, no automatic `CAP_SYS_ADMIN`;
- capability drop after BPF load/attach, no regain;
- `no_new_privs`, restrictive rlimits and inherited-FD allowlist before event loop;
- child process environment allowlist, absolute executable path and no shell invocation;
- malformed helper output degrades coverage; it cannot be trusted merely because binary launched;
- future Response Executor must be a different process, package and policy boundary.

## 17. Required tests

### Pure/unit tests without privilege

- protocol hello/event/health/fatal encode/decode golden vectors shared between Rust and Python;
- bad magic/version/length/UTF-8/schema, truncated and oversized packet rejection;
- fork -> exec -> exit ordering and multiple execs on one identity;
- thread filtering contract and non-positive identifiers;
- PID reuse across same boot and PID reuse across boot ID change;
- deterministic UUID exact vectors;
- sequence duplicate/backward/overflow;
- clock conversion and forward/backward discontinuity;
- immediate startup journaling, reconciliation timeout and helper unacknowledged-queue pressure;
- realtime/polling dedup, mismatch and handoff baseline;
- helper disconnect, missed heartbeat, loss increase and bounded restart backoff;
- `off`, `auto`, `required` semantics;
- local append failure prevents delivery;
- coverage gap open/coalesce/close/report exactly once and sidecar recovery;
- local schema v2 -> v3 migration rollback/integrity;
- local/server retention source-aware boundary and protected evidence;
- default registry creates no `PROCESS_STARTED` score-zero Detection;
- process/listener correlation creates one Candidate from process Event plus listener Detection
  without a `PROCESS_STARTED` Detection;
- permission commands refuse missing consent, unsafe path/owner/mode/hash, unsupported capability,
  `CAP_SYS_ADMIN` requirement and failed post-install probe;
- disable removes capability/helper receipt but preserves evidence/state.

### BPF/helper build tests

- reproducible release build for x86_64 and aarch64;
- BPF verifier/load in supported kernel CI VM;
- required CO-RE fields/hook probe and truthful unsupported result;
- Rust lint/test, dependency audit and binary symbol/artifact inspection;
- helper has no listening network socket and receives only allowed inherited FD/environment;
- capability drop verified after attach.

### Privileged safe-host integration

- Fedora supported-host probe first, then Ubuntu/Debian matrix before broad release claim;
- a controlled short-lived process produces matching start/exec/exit identity;
- process shorter than polling interval is captured;
- thread creation does not create process lifecycle Event;
- harmless bounded fork/exec stress measures produced/consumed/lost, CPU and RSS;
- forced helper kill opens gap, establishes polling baseline, restarts and closes gap;
- constrained ring pressure increments loss and never reports complete coverage;
- suspend/resume and clock adjustment behavior where CI host supports it;
- agent and API processes remain unprivileged.

### API/PostgreSQL/end-to-end

- schema validation for new event types, bounds and malformed identities;
- Alembic upgrade/downgrade/upgrade and single-head verification;
- promoted identity round-trip/index query on real PostgreSQL;
- real kernel Event -> helper -> journal -> API -> PostgreSQL exact UUID/payload flow;
- resend returns duplicate and local delivery becomes ACKED;
- coverage gap persists without Detection;
- raw retention deletes only expired/unprotected Events;
- Candidate/Incident evidence protection remains unchanged;
- console remains bounded/static under large Event counts;
- full API, agent, launcher, helper, Ruff, strict mypy, Rust checks, Compose validation and Git
  whitespace/status checks.

Host tests must create only harmless local processes owned by the test user. No exploit payload,
credential attempt, persistence, external target, firewall mutation, kill/block or endpoint isolation
is authorized by this spec.

## 18. Operational acceptance criteria

Foundation is ready only when all are true:

1. Supported Fedora host captures a process shorter than polling interval with one canonical
   start/exec/exit timeline and no duplicate polling transitions.
2. Unsupported/unprivileged host clearly reports polling fallback and coverage status.
3. Forced loss/crash produces a durable, eventually server-synced coverage gap.
4. Local storage failure never sends the affected Event upstream.
5. Ordinary process lifecycle creates Events but zero default Detections.
6. High event volume does not auto-scroll UI, exceed configured unreported memory bounds or silently
   sample evidence.
7. Helper alone has required privilege; Python agent/API/console do not run as root.
8. Enable asks explicit consent and never auto-grants `CAP_SYS_ADMIN`.
9. Disable removes privileged installation state without deleting evidence.
10. Complete verification passes on isolated PostgreSQL and safe privileged host.

## 19. Known limitations

- CO-RE still depends on target kernel BTF/features; it is not universal Linux support.
- A full local disk can prevent both Event and sidecar gap persistence; bounded stderr/system log is
  the final fallback and cannot claim durability.
- Helper/agent crash can leave an interval with unknown exact dropped count; gap remains truthful by
  using `null` count.
- Executable filename is kernel evidence but command-line arguments are intentionally absent.
- Container/cgroup/namespace identity and attribution are not modeled in this milestone.
- Realtime process evidence alone is insufficient to decide malware or authorize Response.
- Central sync of all raw process Events is bounded by short retention but not final large-fleet
  selective-sync architecture.
- Public signed packaging, systemd sandboxing across distros and auto-update remain separate.

## 20. Expected repository changes

- new native helper workspace under `components/ebpf-helper/`;
- BPF C programs, shared protocol schema/golden vectors and Rust loader;
- agent realtime protocol/source/coordinator modules and focused tests;
- agent config, runner/service, event normalization, local schema/policy/types/store changes;
- API process/coverage schemas, Event promotion/service changes and Alembic `0007`;
- default Detection registry and regression tests;
- correlation strategy/service Event-evidence adaptation and PostgreSQL regression tests;
- maintenance retention policy/report/service changes;
- launcher realtime check/status/enable/disable commands and consent/safety tests;
- PostgreSQL, privileged helper, end-to-end and load tests;
- `.env.example`, CLI manual, event model, agent, implementation map, system map and progress docs.

No Decision/Response, network eBPF, new attack rule pack, AI, web UI or notification module is
created by this milestone.
