# VM thật, RAM thấp: kết quả kiểm chứng ngày 2026-11-04

## Kết luận trước

Đã cài và chạy native agent/helper trong VM Ubuntu, gửi dữ liệu thật qua HTTP vào
API/PostgreSQL lab, đọc lại bằng SQL và CLI. Các rule và chuỗi hành vi được nêu bên
dưới đã có bằng chứng thực tế. **Không phải chứng nhận phát hiện mã độc nói chung.**
Không chạy mã độc thật, khai thác lỗ hổng thật, ransomware hoặc tấn công máy ngoài.

**Có một lỗi vận hành chưa sửa:** reconciliation có thể timeout trong cấu hình
lab heartbeat1giây/CPU bị giới hạn; chế độ `required` thoát thay vì tiếp tục báo
healthy. Journal còn nguyên trong lần kiểm tra. Heartbeat mặc định5giây pass bài
burst riêng, nhưng điều đó KHÔNG chứng minh lỗi1giây đã được sửa hoặc mọi tải đều ổn.

Không sửa source sản phẩm, migration hay semantics Incident. Không merge/push
candidate vào main, không nâng helper đang dùng trên máy thật của người dùng.

## Bản chạy và môi trường

- Source candidate `test/detection-v1-vm`,2084024; main vẫn7e1d6b8.
- Hai candidate: zero-link d7f4be8, exec/credential sequence5895ec6.
- Guest: Ubuntu Server24.04.5, Linux6.8.0-147-generic, KVM, ext4, kernel BTF có.
- Machine ID: `1740693dab334ff094e54c9e98c0a8b3`.
- Helper SHA256: `6205c2343e511caaa582ad8eb588df518dca1aa7604d3754856f3b6bf2bf6cc6`.
- Python3.12.3, ordinary user UID1000. Chỉ native helper có CAP_BPF/CAP_PERFMON;
  helper drop quyền sau attach; proof cài đặt kiểm tra boundary này.
- Guest1vCPU/768MiB; host cgroup VM MemoryMax1GiB, không swap, CPUQuota75%.
- Agent lab MemoryMax192MiB/CPUQuota40%; API riêng MemoryMax220MiB/CPUQuota50%;
  PostgreSQL17 riêng160MiB/shared_buffers16MiB/max_connections12.
- Host chỉ có khoảng7.1GiB usable RAM; không đặt cả database/build stack trong VM.
  VM peak đã đo khoảng801MiB; API peak khoảng80MiB; một lần agent peak khoảng57MiB.
  Đây là mẫu đo, không phải upper bound của mọi workload.
- Không dùng ISO Desktop trong Downloads. Overlay mới dựa trên ảnh cloud Server
  có sẵn, SHA256 khớp manifest lưu cục bộ; không sửa ảnh gốc/guest lab cũ.

Guest không bridge, không shared folder, restricted QEMU user networking. SSH chỉ
forward127.0.0.1:58224; SSH reverse tunnel chỉ tới API lab127.0.0.1:58039. PostgreSQL
lab chỉ publish127.0.0.1:55441. Không dùng API8000/PG5432 hoặc token máy hằng ngày.
Một physical VM được đăng ký thành3device profiles riêng cho các harness/daemon;
không được diễn giải là đã kiểm chứng3máy hay3distro.

## Các bài đã chạy và đọc lại

| Bài | Bằng chứng/kết quả thực tế |
|---|---|
| Cài realtime/credentials/provenance qua CLI | cả3consent enable/status pass; hash/capabilities match |
| 12native exec cases | validator hiện có:1pytest pass/12subcases; healthy AGXR3, metadata so với oracle held-FD |
| ELF thường, thoát nhanh | Event exec có, không execution-context Detection cho Event được chọn |
| exec lặp trong cùng process | shell rồi true được ghi đúng số Event, không nhầm thành process incarnation mới |
| FD còn link / FD đã unlink | FD low10; zero-link low10 chỉ trên Event có kernel link_count0 |
| execveat qua FD | cả linked/unlinked có Event; zero-link đúng metadata, không dựa tên file |
| shebang/interpreter/symlink/hardlink | file context khớp final executable/interpreter, không bịa identity script gốc |
| exec thất bại ENOENT | không phát sinh thêm successful-exec Event cho lần thất bại |
| File tạm user thường, qua daemon | EXEC_TEMP_PATH low10 |
| Cùng file vô hại, guest root chạy | EXEC_TEMP_PATH_UID0 medium20, không cộng thêm rule temp-user |
| memfd chứa bản sao true vô hại | FD low10 + zero-link low10; không Incident, không block |
| Native fixture drop/regain EUID | leader0→1000→0 được ghi; regain tạo low10; không phải khai thác leo thang quyền |
| Worker thread drop/regain | giữ task identity; không ghép worker vào Candidate leader |
| Child bỏ saved UID rồi setuid0 bị từ chối | có successful drop, không bịa successful gain; không tuyên bố có telemetry denied-syscall |
| Namespace user riêng, không map UID | transition thật có, không diễn giải thành gain quyền host |
| FDexec→leader EUIDzero | đúng1Candidate `EXEC_CONTEXT_THEN_EUID_ZERO`, low confidence/20,2Events+2Detections |
| Listener/connection loopback | opened/closed có; listener đúng1opened+1closed qua nhiều snapshot; low5 |
| Listener hợp lệ | có thể có PROCESS_LISTENER_ACTIVITY low5; không tự thành Incident/malware |
| Native source burst30true | đủ start/exec/exit của30PID, healthy/lost0 trong bài hữu hạn |
| Daemon mặc định heartbeat5s burst30true | đủ90Events được chọn trong PG, không suspicious Detection cho90Events;40mẫu heartbeat healthy |
| Journal reopen/replay | Events mở lại bằng UUID/payload đúng; identical local/HTTP replay không nhân đôi |
| Ngắt đường hầm thật→restart→nối lại |5fixture exec UUID còn PENDING, sau restart thành ACKED đúng1row local và1row/UUID trong PG |
| Boot VM mới | boot ID đổi; user service enabled+linger tự chạy trước khi SSH tunnel có; deferred rồi delivered |
| Cold start/stop wrapper | dựng lại lab từ trạng thái tắt; kiểm tra health riêng, không coi request-start là readiness |

Mọi readback Event được so với **payload đã qua API schema**. Timestamp UTC được
chuẩn hóa từ`+00:00` sang`Z`; không tuyên bố giữ nguyên từng byte wire timestamp.
Nested kernel context và evidence Event IDs được đối chiếu. Không inject HTTP
Event giả để thay cho native capture trong các kết quả ở bảng này.

## Ví dụ bằng chứng có thể tra cứu

- Candidate: `b25fd5af-b8c5-401e-a13d-e47b984c21a4`.
- Hai Event của Candidate: `b2f834e9-ab9f-556a-b491-28b2af7dac49` và
  `72d0f74b-d77c-5d1e-a395-18299d4a3572`; worker không có trong hai link này.
- Temp user Event: `3fc308d7-cba0-5c84-925d-35021e072afe`.
- Temp UID0 Event: `971df42c-c3f4-574c-9703-e8ddb5f4b6cf`.
- Memfd Event: `e7491a71-a735-52ab-8529-ce5e31e80ad1`.
- Listener opened/closed: `577f131b-a919-4a5a-883a-19c6e167e755` /
  `9bedee22-66c3-4c6a-b971-03e8b66622d3`.

Score là heuristic nội bộ, không phải xác suất malware. Các fixture là hợp lệ có
chủ ý: sự kiện đáng chú ý không đồng nghĩa hành động trái phép. Không được dùng
các tín hiệu đơn lẻ này để tự động block.

## Lỗi và các lần kiểm tra không pass

1. **Sản phẩm/operational gate:**14:54:01UTC, reconciliation snapshot đã xong,
   required_produced836/produced836/consumed708, timeout; kế tiếp shutdown báo
   HelperProtocolError, `required` exit1. Source đặt deadline heartbeat×4:
   cấu hình1s chỉ có4s. Log chứng minh timeout; chưa cô lập được toàn bộ nguyên
   nhân backlog và không kết luận chỉ cần tăng timeout là sửa đúng. Host/guest
   memory limits không ghi nhận OOM ở lần kiểm tra. Cần regression/reproduction
   riêng trước phát hành, đặc biệt với chậm fsync/CPU thấp và cửa sổ ACK128.
2. **Deployment metadata:**archive giải nén với umask0002 tạo proof664/775;
   installer từ chối đúng. Chỉ bỏ group/world-write trên bản sao lab rồi cài lại.
3. **Harness, không phải source fix:**script custom ban đầu gọi model_dump trên
   dataclass HealthMessage; đòi unshare-Ur dù UID mapping bị OS từ chối; gom mọi
   credential change như EUID change; so timestamp wire text thay vì schema data;
   giả định hai temp rules cùng match UID0; giả định listener hợp lệ không bao giờ
   có Candidate. Các assertion đã sửa theo code/semantics thật, không đổi rule.
4. **Orchestration harness:**lần offline đầu bị ngắt quá sớm bởi bước restart;
   lần burst đầu đọc heartbeat cũ ngay khi startup; vòng chờ SSH cold boot retry
   quá nhanh; pg_restore-list đầu không truyền stdin vào container. Các lần đó
   không được tính pass. Đã chạy lại đúng thứ tự/đúng transport, đối chiếu kết quả.
5. `status` của CLI đọc heartbeat **local**, không phải heartbeat của device bất kỳ
   trong DB. Lab wrapper cố ý trỏ tới state local không tồn tại để không trộn
   coverage máy hằng ngày với DB VM. Xem coverage VM bằng SSH. Chưa có quản trị
   remote fleet/coverage đầy đủ, không copy runtime PID VM sang host để giả healthy.

## Tốc độ, backup và mức đảm bảo

Native sequence harness nhận103lifecycle samples: median537.18ms, sample-p95
962.98ms, max1009.37ms từ kernel timestamp tới harness receive. Không phải latency
phát cảnh báo end-to-end, benchmark production hay cam kết throughput. Bài daemon
dùng delivery5s; network vẫn polling5s trong lab, default sản phẩm30s. Hoạt động
ngắn hơn khoảng snapshot có thể không được thấy.

Agent state được backup sau dừng agent; PostgreSQL dùng pg_dump custom format.
Backup có token/dữ liệu nhạy cảm, giữ private ngoài Git. File dump đã được thử
restore vào database lab khác, không ghi đè evidence database. Đây không thay cho
diễn tập disaster recovery đầy đủ, encryption/rotation hay restore helper consent.
Readback database restore xác nhận236Event UUID mẫu và Candidate native còn đủ.

Artifacts local private:
`/home/nguyenloc/.local/state/aegisx-lab/lowmem-20261104/artifacts/`:
provenance-native.json, sequence-native.json, native-backend-verification.json,
service-fixtures.json, service-backend-verification.json, offline-before-restart.json,
offline-after-restart.json, default-service-burst.json, agent-journal.log và backup.
Các script fixture/SQL assertion cũng được giữ trong artifacts để tái kiểm tra;
report chứa UUID và assertions, không chứa token trả về từ registration.

## Regression/verification cuối đợt

Chạy trên source candidate không sửa production code; VM đã tắt để giảm RAM.
PostgreSQL regression dùng database **aegisx_lowmem_regression** riêng, không dùng
evidence database **aegisx_lab** và không dùng database hằng ngày.

- API/PostgreSQL:597passed,1private-native-report skip,99.17s.
- Agent:407passed,5native-opt-in skips,1.74s. Native provenance pytest được chạy
  riêng trong guest và pass; custom native scripts không được cộng giả vào count407.
- Launcher:255passed,1native installer-matrix skip,1.80s. Positive CLI installation
  trong VM đã chạy; toàn bộ rollback/consent native matrix không được xem là đã chạy.
- Ruff check/format: API113,agent71,launcher32files; strict mypy66/31/14sourcefiles pass.
- Alembic lab current/heads:0008_realtime_check_names. Migration từ DB regression
  trống đã chạy; PostgreSQL restore vào DB khác thành công.
- Foundation script, Podman Compose config, bash syntax lab wrappers, Git whitespace pass.
- Native backend assertions và daemon fixture assertions được chạy lại trên DB thật,
  vẫn pass sau các lần restart/boot. Kernel helper daily giữ nguyên hash
  `31e139de08cd8c83a51d21066ca069c112ead8688bc198f4086b89cf86c3f2d2`/capabilities.

Lần full API đầu596pass/1fail/1skip: test config alias bị môi trường lệnh chạy
đặt DATABASE_URL ưu tiên hơn AEGISX_DATABASE_URL mà test mong đợi. Chạy lại với
`env -u DATABASE_URL -u AEGISX_DATABASE_URL AEGISX_TEST_POSTGRES_URL=... pytest -q`
pass597; không sửa source hoặc assertion. Lần prepare regression đầu gọi createdb
trước PG ready nên chưa có DB; đã kiểm tra pg_isready, tạo đúng DB rồi migrate.
Đây là lỗi chuẩn bị runner, không được lẫn với lỗi reconciliation thật ở trên.

## Chưa kiểm chứng hoặc chưa có

- Không có kết quả phát hiện họ malware thật, exploit privilege escalation,
  ransomware, brute-force, scan, DNS/Wi-Fi, persistence native end-to-end mới.
- Không có stress dài hạn, chứng minh sustained throughput, full native loss/fault
  matrix hay PID-reuse mới cho candidate kết hợp này. Không lấy proof cũ thay proof mới.
- Không có broad distro/kernel certification hoặc ARM/Windows/macOS run mới.
- Chưa có package cài độc lập thiếu mọi prerequisite, signed release/update pipeline,
  complete remote RBAC/control plane hay installer monolithic trong VM768MiB.
- Không có Response/block/kill/isolation, AI, UI hoặc notification được thêm.

Ưu tiên tiếp theo: cô lập và sửa lỗi reconciliation dưới áp lực trước khi mở rộng
rule pack; sau đó tiếp tục acceptance Persistence theo roadmap đã chốt. Các bài
pass hiện tại không đủ để gắn nhãn production-ready hoặc phát hiện hầu hết malware.

Hướng dẫn cài, dùng, backup và cập nhật: [runbook](../aegisx-vm-operations.md).
