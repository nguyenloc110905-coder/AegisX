TÓM TẮT 10 DÒNG
1. Đây là thiết kế, không phải detector đã triển khai; baseline main: 0737d952031d9514334f0116b165b0941a495cd2.
2. Chỉ xét write → chmod +x → exec → active TCP established → unlink cùng binary trong vùng tạm.
3. Query 24h cố định thấy 10.851 EXEC_FD_PATH; 10.745 thuộc hai đường dẫn có bằng chứng liên quan runtime, không đồng nghĩa đã chứng minh tất cả là benign (§1).
4. Đề xuất giữ FD-path làm context, không tự sinh Incident và không cộng điểm lặp với temp-exec (§1.4).
5. File-write nhánh phụ chỉ là backend dormant, đã có báo cáo basic synchronous writes trên một VM; chưa thành Event trong main (§2).
6. Còn thiếu successful chmod/unlink, TCP event-driven, file identity xuyên suốt và coverage end-to-end (§2).
7. Máy hiện tại dùng tmpfs/Btrfs; file identity ext4 của prototype không thể mặc nhiên áp dụng (§2.3).
8. Risk và confidence được thiết kế riêng; mọi trọng số, ngưỡng và cửa sổ đều chưa hiệu chỉnh (§3).
9. Simulator, bốn benign twin, blind test và Atomic được mô tả để đo sau; chưa có TP/FN/FP/TN (§4).
10. Chỉ tạo hai tài liệu trên design/dropper-vertical-slice, không commit hay bật sensor; kế hoạch phiên sau nằm ở §6.

# Phạm vi, nhãn và bằng chứng

Ngày khảo sát: 2026-11-13. Nhánh thiết kế được tạo từ main bằng `git switch -c design/dropper-vertical-slice main`; HEAD hai nhánh vẫn cùng hash trên. Không fetch; thông tin nhánh là refs local, không khẳng định tình trạng remote mới nhất.

Nhãn không thay thế cho nhau:

| Nhãn | Nghĩa trong báo cáo |
|---|---|
| [CODE CÓ] | Đã đọc được implementation ở đường dẫn/commit dẫn kèm. |
| [ĐÃ COMMIT] | Có trong commit chỉ rõ; không hàm ý đã vào main hoặc đã cài. |
| [ĐANG BẬT/CHẠY THẬT] | Chỉ dùng khi có query/runtime evidence, giới hạn tại thời điểm quan sát. |
| [ĐÃ TEST] | Ghi rõ test nào, máy/kernel nào; báo cáo cũ không phải lần chạy lại hôm nay. |

Toàn bộ phần ghi **ĐỀ XUẤT**: [CODE CÓ] chưa; [ĐÃ COMMIT] chưa; [ĐANG BẬT/CHẠY THẬT] chưa; [ĐÃ TEST] chưa, trừ khi có ngoại lệ được dẫn riêng. Không cài sensor, chạy simulator hay đo detector trong phiên này. Các lệnh ở §6 là hợp đồng nghiệm thu tương lai, chưa tồn tại đầy đủ hôm nay.

## 1. EXEC_FD_PATH: điều tra trước khi chọn chuỗi

### 1.1 Phương pháp và phạm vi query

[CODE CÓ][ĐÃ COMMIT] `apps/api/src/aegisx_api/detection/rules/execution.py:103–116`: predicate kiểm tra đường dẫn FD trên exec có identity hợp lệ, score 10, low; không kiểm chứng nội dung/đích của FD. Event và Detection có các cột cần query tại `apps/api/src/aegisx_api/models/event.py:34–78`, `models/detection.py:21–34`.

[ĐANG BẬT/CHẠY THẬT] PostgreSQL đã query qua SQLAlchemy và cấu hình hiện hữu, không in URL/token. Kết quả dưới là một transaction `REPEATABLE READ, READ ONLY`, event-time từ **2026-11-12 13:19:04.092830 UTC** đến **2026-11-13 13:19:04.092830 UTC**, nửa kín `[from,to)`. Không gọi con số khoảng 10.865 trong yêu cầu là kết quả query này. Ingestion muộn có thể làm query khác thời điểm cho số khác dù cùng event-time.

SQL tái lập trên snapshot mới (có thể thay đổi do ingest/retention):

```sql
BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;
WITH fd AS (
  SELECT e.* FROM detections d JOIN events e ON e.id=d.source_event_id
  WHERE d.rule_id='EXEC_FD_PATH'
    AND e.timestamp >= TIMESTAMPTZ '2026-11-12 13:19:04.092830+00'
    AND e.timestamp <  TIMESTAMPTZ '2026-11-13 13:19:04.092830+00'
)
SELECT executable,parent_process_id,count(*) n FROM fd
GROUP BY executable,parent_process_id
ORDER BY n DESC,parent_process_id,executable LIMIT 20;
ROLLBACK;
```

### 1.2 Kết quả thật

Tổng theo executable (FD nằm ngay trong executable):

| Executable | comm quan sát | Match |
|---|---|---:|
| /proc/self/fd/9 | 9 | 5.423 |
| /dev/fd/3 | crun | 5.322 |
| /proc/self/fd/16 | 16 | 93 |
| /proc/self/fd/3 | 3 | 13 |
| Tổng | | 10.851 |

Top 20 nhóm executable + PPID; nhóm này chưa tách boot, không được hiểu PPID là identity lịch sử chắc chắn:

| # | Executable | PPID | Match |
|---:|---|---:|---:|
| 1 | /proc/self/fd/9 | 1056 | 1543 |
| 2 | /proc/self/fd/9 | 1059 | 1492 |
| 3 | /proc/self/fd/9 | 1057 | 1447 |
| 4 | /proc/self/fd/9 | 1061 | 940 |
| 5 | /proc/self/fd/16 | 1 | 93 |
| 6 | /dev/fd/3 | 5297 | 2 |
| 7 | /dev/fd/3 | 5330 | 2 |
| 8 | /dev/fd/3 | 5536 | 2 |
| 9 | /dev/fd/3 | 5737 | 2 |
| 10 | /dev/fd/3 | 7041 | 2 |
| 11 | /dev/fd/3 | 7412 | 2 |
| 12 | /dev/fd/3 | 8086 | 2 |
| 13 | /dev/fd/3 | 8259 | 2 |
| 14 | /dev/fd/3 | 8297 | 2 |
| 15 | /dev/fd/3 | 8847 | 2 |
| 16 | /dev/fd/3 | 8963 | 2 |
| 17 | /dev/fd/3 | 12096 | 2 |
| 18 | /dev/fd/3 | 12128 | 2 |
| 19 | /dev/fd/3 | 12944 | 2 |
| 20 | /dev/fd/3 | 15536 | 2 |

Query tie-break PPID tạo thứ tự trên; không phải xếp hạng độ nguy hiểm.

### 1.3 Attribution: biết gì và không biết gì

[ĐANG BẬT/CHẠY THẬT] Lấy 100 FD9 Event mới nhất trong cửa sổ, tìm exec tiếp theo trong 2s với **cùng device + boot + PID + process_start_time_ns**: 100/100 tiếp theo là `/usr/bin/podman`. Ví dụ boot `e4fe5a61-d8b6-4668-a93e-50ec0cfd7c7e`, PID 73936, start 8652076527397: FD9 lúc 13:18:40.871470 UTC → podman lúc 13:18:40.890217. FD9 Event `07c9cca6-f088-53f0-921a-f2fd59700b15`, Detection `e84a9f4c-f309-45ec-84c2-917d8c517605`.

Một chain khác cùng identity PID 73953, start 8652130821008: `/usr/bin/crun` lúc 13:18:40.926091 → `/dev/fd/3` lúc 13:18:40.927890; Event FD `63896443-aa48-5db7-8913-99b1c713bef1`, Detection `9a9e7f1d-cd3f-423f-8769-ad947c13ca50`. Đây là attribution theo process incarnation, mạnh hơn đoán từ comm.

[ĐANG BẬT/CHẠY THẬT] `podman ps` thấy container `775a18a96004`, `aegisx-postgres-1`. `podman inspect --format '{{json .Config.Healthcheck}}' 775a18a96004` trả healthcheck `pg_isready -U $POSTGRES_USER -d $POSTGRES_DB`, interval 5.000.000.000ns. `systemctl --user list-timers --all` và `systemctl --user cat` service tương ứng xác nhận chạy `/usr/bin/podman healthcheck run 775a18a960045de4d16ef6a18512934b77262f19d35c4109ef2645936af1376e`. Cấu hình repo cũng có healthcheck 5s (`compose.yaml:16–18`). AegisX/container kiểm tra sức khỏe là một nguồn định kỳ có thật.

**Giới hạn attribution:** 10.745/10.851 = 99,02% thuộc hai đường dẫn trên, không phải 99,02% đã được chứng minh benign. Mẫu 100 không đại diện đảm bảo toàn bộ 24h. Không có đủ Event parent incarnation cho các PPID top để gắn từng record với timer lịch sử; tra `/proc` hiện tại có PID biến mất hoặc tái sử dụng, không dùng nó lấp chỗ trống. Chưa chứng minh shell, toàn bộ công cụ AI, hoặc một nguồn duy nhất tạo tất cả match. Không suy ra syscall chính xác `fexecve` chỉ từ chuỗi đường dẫn.

### 1.4 Kết luận và đề xuất chưa sửa

Rule có giá trị mô tả cách exec, **chưa có bằng chứng giá trị phân biệt mã độc**. Tần suất runtime áp đảo làm việc coi mỗi match là alert nguy hiểm không hợp lý; chưa có ground truth để tính specificity/FP rate.

ĐỀ XUẤT: giữ Event/Detection làm context truy vết, không tự promotion; không cộng riêng FD-path + temp-path của cùng exec vào chuỗi. Chuỗi phải dựa vào cùng file identity và trình tự thành công, không dựa số lần FD. Không bắt buộc FD-path vì dropper có thể exec bằng đường dẫn thường.

Không allowlist mù `/dev/fd/3`, comm=crun, tên podman hay PPID: tên đổi được, runtime cũng có thể bị lạm dụng. Nếu sau đo cần annotation runtime hợp lệ, yêu cầu immutable executable identity/provenance + cấu hình tác vụ được duyệt, có reason/version/expiry và giữ evidence. Chưa có dữ liệu đó thì chỉ ghi `runtime-associated`, không suppress hay kết luận sạch. Predicate FD không thể tự bổ sung provenance còn thiếu. Những đề xuất này không được cài trong phiên này.

## 2. Telemetry gap: từ primitive đến evidence

### 2.1 Bảng dependency

Main trong bảng là commit baseline ở đầu tài liệu; nhánh F = `design/ransomware-file-evidence` tại `62d1ec491d1daa71f6a88dcd4a2498e7ce04c5ec`.

| Bước | Evidence/hook cần — ĐỀ XUẤT khi chưa có | Main | Nhánh phụ | Trên máy này |
|---|---|---|---|---|
| W: ghi binary vào vùng tạm | `fexit/vfs_write`, returned_bytes > 0, file identity, actor identity, path/scope đã chứng minh | Không có typed file-write Event; `schemas/event.py` | F: basic synchronous write, chưa transport | Không bật; chưa attach thử hôm nay |
| M: chuyển không-exec → executable | Entry/exit `notify_change`, old/new mode, ATTR_MODE, return=0, cùng file | Không có sensor chmod trong main | F không có | Không bật; có tên/prototype BTF, chưa verifier/attach |
| E: exec chính binary F | lifecycle exec + actual executed-file identity tương thích W/M/U | Có lifecycle, provenance tùy consent | F có ext4 key nhưng exec main chưa cùng key | Lifecycle tạo Event thật; provenance consent hiện không có |
| N: active TCP established | `tcp_v4_connect`/`tcp_v6_connect` + state transition, owner lúc initiate, socket token | `psutil.net_connections` polling | F không có | Chưa có event-driven connect |
| U: unlink cùng F sau N | Entry/exit `vfs_unlink`, inode trước unlink, return=0, identity | Không có sensor unlink | F không có | Không bật; có BTF, chưa attach |

Bằng chứng main: `components/ebpf-helper/src/main.rs:9–26` và `:431–517`; `apps/api/src/aegisx_api/schemas/event.py:74–108,272`; `apps/agent/src/aegisx_agent/collectors/network.py:27–79`. Bằng chứng F: `components/ebpf-helper/src/file_writes.rs:1,14–39,74–90` tại worktree `.worktrees/ransomware-evidence-design`; danh sách diff §2.5 không có chmod/unlink/network sensor. “Không có” ở đây giới hạn các ref/path đã khảo sát, không khẳng định mọi git object chưa tham chiếu.

### 2.2 File-write prototype thực sự làm gì

[CODE CÓ][ĐÃ COMMIT] F `bpf/file_writes.bpf.c:33–118`: fexit/vfs_write, bỏ returned<=0, scope **một TGID + leader_start_ns**, ghi thời gian monotonic, số byte thực trả về, TGID/TID + leader/task start, inode/dev/fs magic/UUID/generation/type. Đây không phải stream open/rename/unlink/chmod; writev/mmap/io_uring không được phủ bởi hook này. Không lấy requested bytes làm successful bytes. `file_writes.h:4` cap 1.024 admission, `src/file_writes.rs:165–210` bounded collection/counters.

Raw record không chứa boot ID; lớp `src/file_identity.rs:7–20,41–74` bổ sung boot/session vào `Ext4FileKey`. Để làm Event, phải buộc boot/session của collector vào từng record và giữ nguyên TGID/start xuyên helper→journal→API. PPID đơn không đủ làm lineage. Có `selected`, `produced`, `ring_lost`, `read_errors`, `limit_suppressed` (`bpf/file_writes.bpf.c:18–24`), nhưng chưa có coverage-gap Event end-to-end; zero ring_lost không có nghĩa không bỏ event vì còn cap/scope/read failure.

[ĐÃ TEST — báo cáo lịch sử, không chạy lại] F `docs/validation/2026-11-12-file-write-native-feasibility.md:19,38–55,123–132`: một VM Ubuntu 24.04.5, kernel 6.8.0-147-generic, ext4. Basic case có hai write [4,8] bytes; selected=3 gồm stdout pipe. Pressure có selected=1.101, produced=1.024, suppressed=77 (gồm pipe; 76 regular writes vượt budget), ring/read errors=0. Failed write/writev/mmap/rename/truncate không tạo record vfs_write tương ứng: **đó là giới hạn coverage**, không phải bằng chứng detector hiểu chúng. Thread/PID reuse/short-write/error injection/parallel/full-ring/OS khác chưa được chứng minh. Báo cáo nói không thay Event/rule/API/installer.

`src/file_scope.rs` (215 dòng) pin directory fd bằng openat2/statx. **Không** chứng minh một write record thuộc directory đó. `docs/validation/2026-11-13-directory-anchor.md:43–74` ghi không BPF attach ở bước directory anchor và bpf_d_path không được phép tại vfs_write trên kernel VM; Btrfs directory selection không phải Btrfs file identity.

### 2.3 Identity, scope và kernel: điểm chặn thật

ĐỀ XUẤT contract:

```text
P = (device_id, boot_id, TGID, leader_start_time_ns)
F = (boot_id, collector_session_id, filesystem_driver,
     dev_major, dev_minor, filesystem_uuid, inode, inode_generation)
chain = W(P0,F) → M(P0,F) → E(P1,F) → N(P1,socket) → U(P0 hoặc P1,F)
```

F hiện chỉ có adapter ext4 với UUID/generation khác zero; không fallback path hoặc inode đơn khi thiếu trường. Exec provenance v2 main (`bpf/process_exec_provenance.bpf.c:33–78`) thiếu UUID/generation nên **không join trực tiếp** được với F. Cần tăng version/schema cho exec identity; vẫn hỗ trợ đọc v1/v2 nhưng không nâng ngầm chúng thành strong evidence.

P1=P0 hoặc descendant tối đa hai fork edges được ghi đủ **parent P + child P** trước exec. Main fork chỉ có PPID, không đủ parent start (`apps/agent/src/aegisx_agent/realtime/normalization.py:86–124`). Phải bổ sung parent incarnation ở kernel/transport; không nối bằng tên shell/common ancestor/PPID đã tái sử dụng. Sibling process do shell gọi lần lượt chưa mặc nhiên thuộc chain này. Interpreter thực thi `/usr/bin/python` thay F là binary khác: MVP không chứng minh script chain, ghi unsupported/miss thay vì bịa identity.

[ĐANG BẬT/CHẠY THẬT] Preflight read-only ngày khảo sát: `uname -r` → `7.2.8-200.fc44.x86_64`; BTF `/sys/kernel/btf/vmlinux` đọc được. `findmnt -no TARGET,FSTYPE -T ...` → `/tmp tmpfs`, `/dev/shm tmpfs`, `/var/tmp` trên `/ btrfs`. Helper hiện có `cap_perfmon,cap_bpf=ep`; lifecycle consent có, exec provenance và credentials consent không có. Không thay capability/consent hôm nay.

BTF raw có `notify_change` (id60481), `vfs_unlink` (68393), `vfs_write` (53324), `tcp_v4_connect`/v6 (proto39864), `tcp_set_state` (40160), `security_file_open` (45829). Ví dụ prototype trên host: `notify_change(idmap,dentry,attr,delegated_inode)`, `vfs_unlink(idmap,dir,dentry,delegated_inode)`, `vfs_write(file,buf,count,pos)`, connect `(sk,uaddr,addr_len)`. Config đọc được BPF/BPF_SYSCALL/BPF_JIT/DEBUG_INFO_BTF/FTRACE/FUNCTION_TRACER/BPF_EVENTS=y. Tracefs socket format không đọc được trong kiểm tra; chưa xác nhận tracepoint attach.

**Dừng xác nhận native tại đây:** tên trong BTF/capability không chứng minh verifier/load/attach thành công trên 7.2.8. Chưa có native probe được cấp scope/consent cho các sensor mới. Không dùng báo cáo VM6.8 để bảo đảm host7.2; chưa được phép tuyên bố hỗ trợ tmpfs/Btrfs. Khuyến nghị người dùng chọn VM ext4 dùng `/tmp` trước; `/dev/shm` và host ba roots chỉ nghiệm thu sau khi có adapter/proof tương ứng. Nếu yêu cầu cả ba roots ngay, phải làm thêm identity profile; không được âm thầm gọi ext4-only là xong yêu cầu.

Nguồn kernel đã đọc là **Linux v6.8**, không phải source chứng minh host7.2: [bpf_trace.c — allowlist bpf_d_path](https://raw.githubusercontent.com/torvalds/linux/v6.8/kernel/trace/bpf_trace.c), [attr.c — notify_change](https://raw.githubusercontent.com/torvalds/linux/v6.8/fs/attr.c), [namei.c — vfs_unlink](https://raw.githubusercontent.com/torvalds/linux/v6.8/fs/namei.c), [tcp_ipv4.c — tcp_v4_connect](https://raw.githubusercontent.com/torvalds/linux/v6.8/net/ipv4/tcp_ipv4.c). Access 2026-11-13; native compatibility vẫn là gate chưa qua.

### 2.4 Thiết kế sensor tối thiểu — chưa cài

1. **Write + scope:** giữ positive synchronous-write semantics, thay cap lifetime một process bằng bounded tracked-process set/TTL và admission counters. Chuẩn bị path tại hook có helper được phép, candidate `security_file_permission` theo allowlist v6.8; join với đúng invocation vfs_write bằng task incarnation + file pointer + operation cookie/bounded nesting nội bộ. Chỉ emit successful write sau exit. Pointer không xuất khỏi kernel. Không có proof exact pairing/path membership thì field scope=`unknown`, không high confidence. Capture scope tại operation, có mount namespace ID/root anchor policy; prefix text đơn hoặc pin directory fd đơn không đủ. Đây là feasibility chưa kiểm chứng, không đường tắt đã có sẵn.
2. **Mode:** fentry/fexit notify_change, old mode trước thay đổi, requested ATTR_MODE, final new mode, ret=0. Stage M chỉ khi `(old_mode & 0111)==0 && (new_mode & 0111)!=0`. Failed chmod hoặc mode đã executable không đạt stage. Kiểm tra locking/read lifetime trên từng kernel.
3. **Exec/lineage:** cùng F cho actual executed file; P không đổi qua exec; fork bổ sung parent start. Unsupported FS/missing fields phải tường minh, không join path.
4. **Unlink:** entry vfs_unlink chụp F trước dentry/inode mất, matched exit ret=0 mới xác nhận stage. Security pre-hook chỉ permission, không chứng minh unlink đã thành công. Không suy ra “link cuối”, “file bị xóa hẳn”, hay ý định xóa dấu vết từ một unlink.
5. **TCP:** connect entry gắn socket với P đang initiate; v4/v6, monotonic timestamp, netns, family, protocol, tuple, socket generation token. Return=0 chỉ là initiation, **chưa established**. Join state ESTABLISHED với owner đã lưu, không lấy current PID trong softirq làm owner. Không nhầm accept/listen với active connect; socket reuse/exit/failure/EINPROGRESS/map eviction/TTL đều cần test và counter. Dùng tcp_set_state hoặc sock state tracepoint sau native gate. Loopback là active outbound **của process**, không phải Internet/C2; `destination_class=loopback` hiển thị đúng.
6. **Transport:** versioned typed Events dự kiến `file.write_observed`, `file.mode_changed`, `file.unlinked`, `network.tcp_connect_established`; exec mở rộng identity có version riêng. Mỗi Event có P/F khi áp dụng, monotonic time, collector_session, sequence, schema/policy version; không thu nội dung file/traffic/argv.

Coverage tối thiểu: attempted/selected/produced/failed-read/ring-lost/admission-suppressed/map-evicted/transport-dropped/journal-committed/API-accepted; đối chiếu tại sealed checkpoint, không trừ các counter đọc lệch thời điểm rồi kết luận lossless. Bổ sung component file/network vào coverage schema (hiện enum chỉ realtime_process/realtime_credentials/local_store/clock: `schemas/event.py:272`). Heartbeat hoặc stream barrier phải xác nhận mọi sequence tới U đã durable/delivered; gap/heartbeat mất/unsupported scope làm chuỗi unknown. “Counters=0” một mình không phải positive proof đủ coverage.

New file operations/outbound metadata/enhanced exec cần opt-in consent riêng và helper digest mới theo cơ chế hiện hữu. CAP_BPF+CAP_PERFMON là candidate least privilege, chưa chứng minh đủ cho mọi hook/kernel. Không tự thêm CAP_SYS_ADMIN/NET_ADMIN, không tự đổi root chạy thường trực, không tái dùng consent lifecycle để mở rộng thu thập.

**Polling fallback:** `network.py:43–79` chỉ thấy socket có mặt tại snapshot, transition budget default200, có trường hợp lưu current state sau hết budget mà không phát gap. Config default interval30s (`apps/agent/src/aegisx_agent/config.py:36`), service collect/delivery theo interval (`service.py:97–115`). Mô hình lý tưởng phase đều, d<30s: P(thấy)≈d/30; 100ms≈0,33%, 1s≈3,33%. Đây là phép tính điều kiện, **không phải miss-rate đã đo**; permission/race/budget còn ảnh hưởng. Polling không chứng minh active direction/establishment timestamp/P đầy đủ, chỉ dùng context, không dùng để nâng Incident của chuỗi này.

**argv:** không bắt buộc cho predicate MVP vì cần kết quả operation + identity, không phân tích chuỗi shell. Normalization main không đưa argv exec vào Event (`normalization.py:103–124`, API `schemas/event.py:74–81`); không giả định đã có. Bỏ argv giảm thu thập bí mật và tránh viết rule dựa tên lệnh. Không giải quyết interpreter coverage bằng cách đoán argv.

### 2.5 Tái sử dụng bao nhiêu, còn phải viết gì

Lệnh đã chạy: `git merge-base main design/ransomware-file-evidence` → `0faecaee7dfc209a384350c566f3e43756771faf`; `git diff --stat <base> design/ransomware-file-evidence` → 26 files, +2874/-0. `--numstat` cho breakdown sau. Đây là dòng delta đã đo, không ước lượng tổng effort.

| Phần F | File | Dòng thêm | Quyết định |
|---|---:|---:|---|
| file_writes.bpf.c/.h + build.rs + src/lib.rs + src/file_writes.rs + tests/file_writes.rs | 6 | 705 | TÍCH HỢP SỚM có chọn lọc, phải sửa scope/budget/coverage trước khi bật |
| src/file_identity.rs + tests/file_identity.rs | 2 | 243 | Tái sử dụng ext4 contract, đồng bộ exec và session |
| src/file_scope.rs + tests/file_scope.rs | 2 | 377 | Reuse directory pinning; không gọi nó là membership filter |
| examples/file_writes_native.rs | 1 | 472 | Chỉ native lab probe, không daemon production |
| labs/file-operation-oracle/{README.md,oracle.py,test_oracle.py} | 3 | 242 | Tham khảo oracle, chưa có cả chuỗi dropper |

10 file backend+identity+scope = 1325 dòng. Không cherry-pick toàn bộ 26 file/tài liệu ransomware. Main cần sửa tích hợp chứ không merge tự động. Chmod, unlink, TCP không có patch để lấy từ F: số dòng reuse=0, không ghi bằng 0 effort.

Ước lượng **planning, chưa đo diff/không cam kết thời gian**: mode sensor 3–5 file/200–450 dòng mới; unlink 3–5/200–450; TCP ownership/state 4–7/400–800; exec identity+lineage 5–9/250–600; transport/typed schemas/coverage/consent 10–18/500–1100; correlator/policy/durable retry/tests 8–14/600–1200. Các phạm vi chồng file, không cộng cơ học. Thứ tự: oracle → native scope/identity gate → write → mode → exec/lineage → unlink → TCP → end-to-end contract/coverage → correlation → promotion → đo; mỗi sensor phải có probe nhỏ trước khi nối pipeline.

## 3. Hai tầng điểm và Incident — ĐỀ XUẤT

### 3.1 Không cộng nhiều weak signal thành sự chắc chắn

[CODE CÓ][ĐÃ COMMIT] Strategy hiện tại gán confidence low (`correlation/strategies/process_listener_activity.py:129–145`); IncidentService chặn low hoặc score<30 (`services/incident.py:32–40`); registry global khởi tạo rỗng (`incident/policies.py:31–58`). Những Candidate TEST_STRATEGY khác là test, xem [branch-status](branch-status.md), không chứng minh detector này đã promotion thật.

Tầng weak: FD/temp/port chỉ context, không đăng ký promotion. Tầng strong: duy nhất `TMP_DROPPER_CHAIN_V1` Detection từ một chuỗi đủ evidence, strategy `TMP_DROPPER_SEQUENCE_V1`. Candidate chứa một strong Detection và tất cả source Event của chuỗi; không attach FD/temp Detection vào danh sách đóng góp điểm của Candidate này. Stable correlation key gồm device/session/F/P1/exec-event/policy-version; replay không tạo thêm score hoặc Incident. Một execution khác là episode khác, không nhập bằng common ancestor.

Đây cần stateful correlator theo Event, không chỉ một rule thuần single Event. Ingestion hiện chỉ gọi correlate khi `new_detections` khác rỗng (`services/telemetry_ingestion.py:78–110`); phải thêm đường evaluate được đánh thức bởi bất kỳ stage Event/barrier liên quan, xử lý reorder/late arrival và query có bounds/index. Dùng durable pending-evaluation PostgreSQL + idempotent retry sau lỗi/crash, không thêm Kafka/Redis. Existing savepoint catch không phải retry guarantee. Bounded worker/reconciler và cursor/watermark là một phần acceptance, không để CLI chạy một lần rồi gọi là realtime.

### 3.2 Risk: giả thuyết ưu tiên điều tra, không xác suất malware

Đề xuất ban đầu cho chain đủ stage:

```text
R = min(59, 6*S + 5*min(K,3) + I + L)
S = số stage khác nhau W/M/E/N/U có evidence, không đếm số event lặp
K = số tactic-reference khác nhau theo mapping version-pinned, không suy ra ý định
I = 10 nếu toàn bộ P/F và lineage có proof; thiếu thì 0 và fail promotion gate
L = 0 cho temporary roots mặc định; 5 chỉ khi asset được người dùng gắn critical rõ ràng
```

Mapping tham khảo truy cập 2026-11-13: [T1222.002](https://attack.mitre.org/techniques/T1222/002/) (chmod, page v2.0, tactic **Defense Impairment**) và [T1070.004](https://attack.mitre.org/techniques/T1070/004/) (unlink/file deletion, page v2.0, tactic **Stealth**). Freeze mapping và lưu digest khi cài, không âm thầm đổi điểm nếu taxonomy thay đổi. Đây là liên hệ primitive với kỹ thuật, không chứng minh thao tác hợp lệ mang ý định đối kháng. Không gọi TCP bất kỳ là C2 hay exec bất kỳ là shell technique.

Full chain mặc định S=5, K=2, I=10, L=0 → R=50, **medium** theo mapping hiện có (`services/incident.py:216–225`, medium30–59). Asset critical →55. Cap59 để không phát high/critical trước validation. Chuỗi thiếu stage không tạo strong Detection; debug/incomplete Candidate nếu lưu thì cap29, không promotion. Chưa áp dụng công thức vào DB hiện có.

Tất cả 6/5/10/5/59/50 và K mapping là **giả định chưa hiệu chỉnh**, không số liệu học được. Phiên đo: ablation bỏ từng stage/identity để đo FP/FN; phân tầng workload/tactic mapping; asset critical chỉ ảnh hưởng ưu tiên triage, hiệu chỉnh bằng rubric đánh giá tác động của người dùng, không suy từ đường dẫn. Sweep ngưỡng trên calibration set, freeze policy/digest trước held-out và blind. Không chỉnh để loại marker benign hoặc fit riêng simulator. Nếu dữ liệu không tách được installer, điều chỉnh điểm không tự tạo thông tin mới.

### 3.3 Confidence là chất lượng bằng chứng

Đề xuất quality index độc lập risk:

```text
C = max(0, 1 - .35*P_missing - .35*F_missing
             - .15*coverage_gap - .10*order_ambiguous - .05*scope_unknown)
high: C>=.95; medium: .70<=C<.95; low: C<.70
```

Các biến là 0/1, chỉ xét span W..U và sensor/actor có liên quan. Đây **không phải xác suất**, các trọng số cũng chưa hiệu chỉnh; fault injection missing fields/drop/delay/reorder/namespace change phải kiểm tra chúng. Unknown scope vẫn fail hard gate dù C=.95. Không gán high chỉ vì có năm Event. Lưu quality reasons, input Event IDs, coverage checkpoint, numeric C và policy version vào evidence versioned; model hiện chỉ có enum confidence (`models/correlation.py:73–100`), cần contract/migration rõ cho quality metadata, không nhét bí mật vào reason.

Risk nói ưu tiên điều tra, confidence nói chuỗi quan sát chắc đến đâu, disposition nói kết luận sau điều tra. High confidence có thể là **chắc chắn quan sát một installer hợp lệ**, không tương đương high maliciousness.

### 3.4 Policy promotion đầu tiên: điều kiện AND

Chỉ đăng ký `TMP_DROPPER_SEQUENCE_V1` khi opt-in policy được duyệt. Tất cả điều kiện sau phải đúng:

1. W successful bytes>0, regular file, vùng tạm được support/consent; M thực sự thêm execute bit từ nonexec; E actual executable cùng F.
2. `tW < tM < tE < tN < tU`, monotonic cùng boot/session, `tU-tW <= 120s`. Nếu timestamps bằng nhau và không có operation-order proof thì ambiguous, không promotion. 120s là initial hypothesis, calibrate jitter/boundary/dwell distributions.
3. N active TCP **ESTABLISHED**, owner là P1 sau E; U successful unlink cùng F bởi P0/P1. P1=P0 hoặc descendant <=2 proven edges; không nối PID/name/path fallback.
4. Đủ P/F ở mọi stage, namespace/scope supported, consent còn hiệu lực, không identity ambiguity, no relevant gap, sealed delivered checkpoint bao phủ U. Không suy gap-free từ heartbeat cũ.
5. C>=.95, enum high **và** tất cả hard gates trên pass; R>=50, policy version/digest cố định. Confidence/risk ngưỡng là giả định, không thay thế hard gates.
6. Dedup/replay/retry an toàn; key một execution episode. Candidate/Detection/Incident association được commit atomic hoặc durable retry bảo đảm phục hồi, không để exception bị nuốt rồi mất promotion.

Incident mới: OPEN, disposition UNDETERMINED, summary “Observed temporary-file execution chain; review required”. Không auto-block/kill/quarantine. Vì IncidentService hiện cộng score mọi linked Detection (`services/incident.py:152,164`), slice chỉ liên kết strong Detection một lần và test replay/multiple Candidates không tăng risk ngoài công thức; grouping phải theo chain, không gom cả device. Chỉ thêm registry entry không đủ nếu không sửa aggregation contract này.

Standalone FD/temp/listener, failed chmod/connect/unlink, thiếu stage, unsupported FS/interpreter, coverage gap: **không Incident** theo policy này. Có thể hiện incomplete evidence + reason, không đổi thành “không có tấn công”. Sau gap bổ sung, chỉ reevaluate nếu barrier chứng minh span thật sự complete, không xóa lịch sử gap giả tạo.

### 3.5 Cách nói điểm với người dùng trước và sau khi đo

| Mức/nhãn | Nghĩa hiện tại | Y trên Z lần |
|---|---|---|
| weak/context | Có primitive; không đủ chain, không verdict | Y=chưa đo, Z=chưa đo |
| medium R50–59, high evidence quality | Đề xuất đã quan sát đủ chuỗi trong profile hỗ trợ; cần điều tra intent | Y=chưa đo, Z=chưa đo |
| high/critical | Không phát hành cho slice v1 | Chưa đo, chưa có cơ sở |

Sau đo phải nói rõ “Y/Z simulator runs phát đủ chain trên kernel/FS X, recall CI..., FP a/b trên từng benign twin”, không nói R50 nghĩa là 50% mã độc. Công thức hay tests synthetic không phải số đo malware ngoài thực tế.

## 4. Simulator và giao thức đo — CHỈ THIẾT KẾ

### 4.1 Nguồn hành vi và giới hạn ngoại suy

Catalog `docs/research/2026-11-09-linux-malware-behavior-catalog.md:16,25–33` có perfctl. [Phân tích gốc Aqua](https://www.aquasec.com/blog/perfctl-a-stealthy-malware-targeting-millions-of-linux-servers/) mô tả thực thi/copy tại /tmp, tự xóa binary và networking liên quan Tor. Nguồn hỗ trợ các primitive đó, **không được coi là xác minh nguyên xi năm stage đúng thứ tự ở mọi sample**. Chuỗi năm bước là engineering hypothesis; không detector họ perfctl/miner/botnet, không thử malware thật. Hai trang ATT&CK §3.2 chỉ xác nhận các kỹ thuật tương ứng primitive.

### 4.2 Oracle độc lập và thao tác an toàn

Đề xuất `labs/dropper/controller.py`, `payload.c`, `test_controller.py`, `measure.py`, `test_measure.py`; chưa tạo. Bắt đầu với VM disposable được duyệt, root path explicit, sandbox `mkdtemp` mode0700 do user sở hữu, no symlink escape và không đụng thư mục có sẵn. Mỗi run có run_id, randomized basename và manifest file/process được phép thao tác. Không sử dụng tên “malware” làm detector predicate.

Payload C vô hại cần tự viết vì `/usr/bin/true` không tự connect/unlink. Controller ghi binary vào sandbox mode0600, full write/close, chmod0700, fork/exec trực tiếp; child kết nối **chỉ** 127.0.0.1 hoặc ::1 tới server do controller tự bind port0, gửi fixed harmless bytes, nhận ACK, unlink đúng executable F, thoát. Không shell command từ mạng, mining, persistence, exploit, Internet hoặc arbitrary destination. Controller ghi oracle timestamps/return codes, P/F, server accept/ACK, child exit. Sensor không đọc nội dung marker.

Marker/run_id nằm ở oracle sidecar và payload handshake phục vụ đối chiếu, **không phải input của detector**; detector không được đọc label/run_id/expected-result/path prefix chuyên test hay hash payload để quyết định. Matching hậu kiểm bằng P/F/time/source Event IDs; run_id nối oracle→kết quả, không lén lọc lúc detection.

Timeout đề xuất mỗi run180s, correlation120s; trường hợp biên dùng profile timeout riêng có bounds. SIGINT/SIGTERM/finally: đóng socket, terminate đúng process group riêng, chờ có hạn, kill chỉ child còn lại được xác minh bằng pidfd/start identity, reap hết, xóa đúng file/dir trong manifest. Double-fork cần launcher subreaper/session isolation; không pkill tên, không rm-rf thư mục cha rộng. SIGKILL/mất điện không thể bảo đảm trap chạy: dùng VM overlay bỏ được, manifest cho lần cleanup sau; không tuyên bố cleanup tuyệt đối.

### 4.3 Bốn benign twin bắt buộc

| Twin | Workload hợp lệ trong sandbox | Dự kiến phân biệt / giới hạn |
|---|---|---|
| Compile rồi chạy trong /tmp | Compile tiny C, chmod nếu cần, exec, cleanup; không sửa toolchain/system | Thiếu N trước U thường không đủ chain. Nếu binary build hợp lệ cũng connect rồi self-unlink thì **không phân biệt được bằng 5 stage này**. |
| Installer/package-like extraction | Giải nén archive tự tạo vào sandbox, chạy harmless setup, loopback check, cleanup | Cố ý có biến thể **đủ cả năm stage**. Identical evidence phải cho cùng kết quả; alert là FP theo benign intent. Không loại bằng tên installer, signer giả hoặc marker. Không chạy apt/dnf thật. |
| Dev server | Server bind/listen rồi client gọi loopback; ghi log/generated file | LISTEN không phải N active connect; executable đang chạy không phải F mới W/M/E/U. Nếu có full-chain bootstrap hợp lệ, vẫn có ambiguity. |
| Backup/tar | Tạo/backup 100 dummy files vào sandbox, xóa bản tạm | Có bulk write/unlink nhưng thiếu executable same-F/mode/exec/connect. Không thêm ransomware detector hay tác động data thật. |

Mỗi twin có baseline thiếu stage và biến thể sát predicate; đặc biệt không bỏ installer full-chain khỏi mẫu để làm đẹp FP. Nếu FP gate không qua thì policy vẫn mặc định tắt ngoài lab hoặc thu hẹp tuyên bố “behavior investigation”; không có mẹo đổi score nào phân biệt hai trace giống nhau khi thiếu evidence tin cậy bổ sung. Trust/provenance bổ sung chỉ là quyết định sau đo, không mở rộng rule ở phiên này.

### 4.4 Biến thể và expected result đăng ký trước

| Biến thể | Kỳ vọng/giới hạn |
|---|---|
| /tmp, /dev/shm, /var/tmp | Chỉ TP nếu profile FS thực sự hỗ trợ; unsupported phải đếm coverage miss, không âm thầm bỏ mẫu |
| Đổi tên/path ngẫu nhiên | Không đổi kết quả khi cùng scope và identity |
| Jitter 0–10s mỗi gap | Full chain trong120s vẫn match; seed lưu oracle |
| Double-fork <=2 edges | Match chỉ sau lineage proof; thiếu parent start là coverage miss, không đoán PID |
| W..U=120s−1ms, =120s, +1ms | Hai đầu pass, +1ms không match cửa sổ; timing thực tế lấy oracle và kernel, không lấy sleep requested |
| Interpreter/script | MVP chưa link script F với interpreter exec: expected unsupported/FN toàn-scope, không tính là positive “đã hỗ trợ” |
| Short TCP 50ms/100ms/1s | Event-driven vẫn phải thấy establishment/owner; polling chỉ comparator, không oracle |
| Connect refused, failed chmod/unlink, chmod trước W, U trước N | Không strong Incident; report failed/missing/out-of-order |
| PID/inode reuse, rename/hardlink, mount namespace đổi, drop/reorder/duplicate | Không nối nhầm; unsupported/gap phải explicit; fault injection chạy riêng profile VM |

### 4.5 Số lần, labels, artifacts, CI và gate

Quy trình đề xuất: calibration30 runs/kịch bản để chẩn đoán, sau đó freeze commit/config/policy+mapping digest. Held-out **100 runs mỗi positive scenario được support và 100 mỗi benign twin/biến thể chính**, seed mới. Blind tối thiểu100 runs/kịch bản ưu tiên do người/phiên khác viết từ mô tả, không xem predicate; giữ riêng kết quả blind, không trộn với calibration. Nhiều matrix không được gộp thành một con số đẹp; công khai exact kernel/FS/scenario n. Đây là budget cần người dùng duyệt, không hứa chạy hết trong một buổi.

Ground truth ghi trước run: harmless **positive behavior simulation** hoặc benign intent; đó không phải nhãn malware thật. TP=positive đủ chain có đúng Incident trong deadline; FN=positive không đúng Incident, sai identity hoặc timeout; FP=benign có Incident; TN=benign không Incident. Sai chain attribution tính fail và báo riêng, không tính TP nhờ Incident khác tình cờ. Một Incident cho một run; duplicates là lỗi riêng. Unsupported/dropped runs phải có số lượng và tính **FN ở all-requested-scope recall**, đồng thời tách supported-profile recall. Oracle failed/setup không có chain thực thì invalid, báo n/rate, không lén loại detector failure thành invalid. Thiếu telemetry không thể thành TN “máy sạch”.

Đo capture completeness mỗi stage, relevant gap rate, Event→journal, journal→API và **U→Incident commit** bằng đồng hồ phù hợp; cross-process dùng cùng monotonic clock/clock-calibration, không trừ UTC lệch. Báo p50/p95/max, CPU/RSS/drop counters dưới tải; timeout và invalid vẫn công khai. Default delivery30s hiện tại là nút latency: cần bounded wake-up/flush cho Event của slice và test backpressure, không hứa alert<5s chỉ nhờ hook nhanh.

Artifact đề xuất ngoài source tree: `~/.local/state/aegisx-lab/dropper/<UTC-date>/<run_id>/` gồm oracle.json, events.json (metadata tối thiểu), result.json và manifest.json: full commit SHA + dirty-diff digest, kernel/BTF digest, distro/FS/mount options, sensor ABI/helper digest, consent/policy/config digests, timestamps, seed, expected label, actual P/F, evidence/Incident IDs, counters/latencies, outcome/invalid reason. Không token/credentials/raw argv/traffic content. Không ghi artifact trong phiên thiết kế này.

Wilson95%, z=1.96, cho mỗi tỷ lệ p=x/n:

```text
center=(p+z²/(2n))/(1+z²/n)
half=z/(1+z²/n)*sqrt(p*(1-p)/n+z²/(4*n²))
CI=[center-half,center+half]
```

Nguồn công thức: [NIST — confidence limits for binomial proportion](https://www.itl.nist.gov/div898/handbook/prc/section2/prc241.htm), truy cập2026-11-13. n=0 thì CI undefined. 100/100 positive → lower≈96,30%; 0/100 FP → upper≈3,70%; 0/60 FP vẫn upper≈6,02%, không được báo “FP=0 chắc chắn”. Runs lặp cùng VM có phụ thuộc, CI không bảo đảm tổng quát các distro/real malware; báo giới hạn đó.

Gate phát hành **đề xuất, chưa đạt**: từng supported positive scenario Wilson lower recall>=95%; từng benign twin upper FP<=5%; invalid<=1%; không identity false join/duplicate Incident trong acceptance; U→Incident p95<=5s với pipeline profile đã bật đầy đủ, mọi timeout tính FN. 100 positive phải đạt100/100 để vượt lower95%; calibration không dùng làm acceptance. Installer full-chain có thể khiến FP gate thất bại một cách có thể dự đoán; khi đó không enable production mặc định. Các ngưỡng hiệu năng/coverage là mục tiêu thỏa thuận, không phải benchmark hiện có.

### 4.6 Kiểm chứng độc lập/Atomic

Blind author nhận mô tả primitive, safety bounds và output oracle schema, không nhận simulator code/rule/path marker; dùng binary mới/seed mới, đánh giá bằng phiên đã freeze. Nếu sửa sau thấy blind failures thì tạo version mới và cần blind set khác.

Atomic Red Team upstream đã đọc: [T1222.002.yaml](https://raw.githubusercontent.com/redcanaryco/atomic-red-team/master/atomics/T1222.002/T1222.002.yaml), Linux numeric chmod test GUID `34ca1464-de9d-40c6-8c77-690adf36a135`; [T1070.004.yaml](https://raw.githubusercontent.com/redcanaryco/atomic-red-team/master/atomics/T1070.004/T1070.004.yaml), Linux single-file deletion GUID `562d737f-2fc6-4b09-8c2a-7f8ff0828480`. Truy cập2026-11-13, **chưa pin commit SHA, chưa chạy**. Trước chạy phải pin SHA/content hash và review commands/cleanup. Test deletion có cleanup xóa recursive parent: không chạy nguyên trạng trên host; chỉ VM scratch riêng hoặc thay cleanup bằng owned manifest và ghi “adapted Atomic”, không gọi là upstream unmodified. Atomic primitive không phải kiểm chứng full-chain hay độc lập intent classification.

## 6. Kế hoạch cài đặt phiên sau — CHƯA ĐƯỢC PHÊ DUYỆT THỰC THI

Đổi thứ tự đưa oracle lên trước sensor: không có ground truth thì khó phân biệt sensor miss với workload không thực hiện stage. Không merge nhánh lớn để “có nhiều tính năng”. Mỗi dòng dưới là một checkpoint/phạm vi một phiên nhỏ; nếu native gate fail thì kết thúc phiên bằng artifact lỗi, không chạy tiếp bằng giả định. Không cam kết số giờ. Những test/probe/CLI tên mới dưới đây là **interface phải tạo trong phiên tương ứng**, không phải lệnh đã có/chạy pass hôm nay.

Các lệnh chạy từ repo root, trừ API dùng `cd apps/api`. API `.venv/bin/python` là environment hiện có; agent dùng `uv run --project apps/agent`. Test DB phải là DB disposable riêng, không URL hiện tại; guard hiện tại chỉ chặn tên aegisx (`apps/api/tests/conftest.py:7–21`), chưa đủ chứng minh target disposable.

### P0 — Oracle tối thiểu, chưa sensor

- [ ] Files: `labs/dropper/{controller.py,payload.c,test_controller.py}`; không apps/components.
- [ ] Hợp đồng CLI: `python3 labs/dropper/controller.py --scenario positive --root /tmp --runs 1 --timeout 180 --oracle-only`; chỉ VM được chọn và ghi artifact ngoài repo.
- [ ] Nghiệm thu: `python3 -m unittest discover -s labs/dropper -p 'test_controller.py'`; cùng command chạy1, Ctrl+C, connect fail, timeout và assert cleanup/owned-file manifest.
- [ ] Qua: oracle xác nhận đủ5 successful operations, P/F/time, no Internet; không qua khi /usr/bin/true giả làm fullchain hoặc còn process mồ côi. Rủi ro: cleanup double-fork/SIGKILL; VM disposable, không hứa trap cho SIGKILL.

### P1 — Native feasibility, identity/scope gate

- [ ] Files chọn lọc từ F: `file_identity.rs`, `file_scope.rs` và tests; thêm `examples/dropper_probe.rs`/native schema nhỏ, không daemon main.
- [ ] Lệnh: `cargo test --manifest-path components/ebpf-helper/Cargo.toml --test file_identity --test file_scope`; VM-only `cargo run --manifest-path components/ebpf-helper/Cargo.toml --example dropper_probe -- --preflight --root /tmp` (cần cấp quyền cụ thể sau duyệt, không auto-escalation).
- [ ] Qua: attach/load actual hooks/path helper và exact object pairing trên kernel/FS chọn, full F cùng actual exec object trong probe, reject unsupported roots, không sửa consent host. Không qua: chỉ có BTF symbol hoặc ext4 key thiếu generation. Rủi ro: bpf_d_path/verifier/FS compatibility; fail thì báo log và dừng tích hợp.

### P2 — Successful synchronous writes + bounded scope

- [ ] Files:6 core files705 dòng §2.5 có chỉnh sửa; thêm write-probe test và counter/barrier contract vào module này, chưa bật default.
- [ ] Lệnh: `cargo test --manifest-path components/ebpf-helper/Cargo.toml --test file_writes`; `cargo run --manifest-path components/ebpf-helper/Cargo.toml --example dropper_probe -- --stage write --root /tmp` trong VM.
- [ ] Qua: oracle successful bytes khớp, failed writes không Event, process outside scope không thu, pressure/suppression sinh gap, no silent1024 lifetime cap. Rủi ro: mmap/writev/io_uring ngoài coverage phải khai báo, không mở rộng session sang sensor khác.

### P3 — Successful chmod stage

- [ ] Files mới `bpf/file_modes.bpf.c`, `src/file_modes.rs`, `tests/file_modes.rs`; build/lib/probe updates liên quan.
- [ ] Lệnh: `cargo test --manifest-path components/ebpf-helper/Cargo.toml --test file_modes`; probe `--stage chmod --root /tmp`.
- [ ] Qua: true transition nonexec→exec/ret0 đúngF, nochange/failure/otherF không match; bounded entry/exit maps có eviction counter. Rủi ro: attributes/locking/kernel ABI; native fail không dùng syscall attempt thay thành success.

### P4 — Exec F và lineage đủ identity

- [ ] Files: `bpf/process_exec_provenance.bpf.c`, lifecycle BPF/header, `src/provenance.rs`, normalization + versioned schemas/tests tương ứng; chỉ metadata cần cho slice.
- [ ] Lệnh: `cargo test --manifest-path components/ebpf-helper/Cargo.toml`; `uv run --project apps/agent pytest apps/agent/tests/realtime -q`; native probe `--stage exec --root /tmp`.
- [ ] Qua: W/M/E cùngF, exact parent/child P cho0/1/2 fork edges, PID/inode reuse không nối, old ABI không nâng semantics. Rủi ro: ABI compatibility/new provenance consent; không bật trên host bằng consent cũ.

### P5 — Successful unlink stage

- [ ] Files mới `bpf/file_unlinks.bpf.c`, `src/file_unlinks.rs`, `tests/file_unlinks.rs`, build/lib/probe.
- [ ] Lệnh: `cargo test --manifest-path components/ebpf-helper/Cargo.toml --test file_unlinks`; probe `--stage unlink --root /tmp`.
- [ ] Qua: captureF trước unlink, return0 đúng operation, failed unlink không stage, hardlink/rename race không join nhầm. Rủi ro: lifetime/mount/entry-exit pairing; không thu network trong phiên này.

### P6 — TCP owner + establishment

- [ ] Files mới `bpf/tcp_connect.bpf.c`, `src/tcp_connect.rs`, `tests/tcp_connect.rs`, build/lib/probe.
- [ ] Lệnh: `cargo test --manifest-path components/ebpf-helper/Cargo.toml --test tcp_connect`; probe `--stage tcp --loopback-only`.
- [ ] Qua: IPv4/IPv6 active ownerP + establish, short50ms, refused/EINPROGRESS, socket reuse/softirq attribution và map pressure tests; listener/accept không bị gọi activeconnect. Rủi ro: namespace/generation/state-hook availability; chưa qua thì no strong N.

### P7a — Helper→journal contracts, consent và coverage

- [ ] Files: helper `main.rs/protocol.rs/security.rs/session.rs`, agent realtime protocol/normalization/coverage/consent modules và tests liên quan. Không sửa UI/response.
- [ ] Lệnh: helper `cargo test` như trên; `uv run --project apps/agent pytest apps/agent/tests/realtime apps/agent/tests/test_coverage.py -q`; native probe `--pipeline journal --root /tmp` (thêm interface ở phiên này).
- [ ] Qua: explicit opt-in/digest pin, version validation, durable journal beforeACK, per-stream sequence/barrier+gap; restart/backpressure/lost-ACK không mất hoặc duplicate logical Event. Rủi ro: capability/consent regression; default off.

### P7b — Journal→API Event contracts và latency

- [ ] Files: agent delivery/service scoped wake-up; API schemas/event.py, normalization/storage/schema migration nếu cần, typed validation tests. Không thêm rule khác.
- [ ] Lệnh: `cd apps/api` rồi `.venv/bin/python -m pytest tests -q` chỉ với dedicated test environment; probe tương lai `--pipeline api --root /tmp`; test backpressure không chặn lifecycle hiện có.
- [ ] Qua: five stage Events+watermarks tới DB với identity nguyên vẹn, unknown/drop reasons giữ nguyên; latency đo được, không hứa5s nếu30sflush còn nguyên. Rủi ro: schema/loss on retry; migration chỉ DB test trước, không production tự động.

### P8 — Stateful chain correlator, chưa promotion

- [ ] Files: API module `correlation/strategies/tmp_dropper_sequence.py`, chain evaluator/durable pending queue migration, ingestion trigger và tests scoped. Không đăng ký production policy.
- [ ] Lệnh tương lai tại apps/api: `.venv/bin/python -m pytest tests/correlation/test_tmp_dropper_sequence.py tests/integration/test_postgres_tmp_dropper.py -q` với `AEGISX_TEST_POSTGRES_URL` trỏ DB disposable do người dùng chọn.
- [ ] Qua: five-stage ordered/exactidentity, boundary120s, late/out-of-order/duplicate/crash-retry, gap/unsupported/interpreter failclosed; sameexecution một strongDetection, chưaIncident. Rủi ro: query fanout/index và state growth; TTL/bounds phải có test.

### P9 — Risk/quality/promotion và durable retry

- [ ] Files: new single policy `incident/tmp_dropper_policy.py`, chain quality metadata/schema migration, incident service chain-specific aggregation, retry worker/tests; registry chỉ opt-in strategy này.
- [ ] Lệnh tại apps/api: `.venv/bin/python -m pytest tests/incident/test_tmp_dropper_policy.py tests/integration/test_postgres_tmp_dropper.py -q`; rollback/crash/replay cases bắt buộc trên DB test.
- [ ] Qua: gate §3.4, R formula khớp Incident, no duplicate inflation, exception eventually retry, standalone weak không Incident; UNDETERMINED, no response. Rủi ro: registry accidentally promotes TEST_STRATEGY hoặc aggregates weak; phải negative-test và test existing policies không đổi.

### P10a — Benign/variants và measurement harness

- [ ] Files: chỉ `labs/dropper/{twins.py,measure.py,test_measure.py}` và scenario definitions; không tune detector bằng labels.
- [ ] Lệnh: `python3 -m unittest discover -s labs/dropper -p 'test_*.py'`; `python3 labs/dropper/controller.py --scenario installer --root /tmp --runs 1 --timeout 180`; `python3 labs/dropper/measure.py --phase calibration --runs 30 --profile vm-ext4` (interface thiết kế).
- [ ] Qua: TP/FN/FP/TN/invalid accounting đúngrun, CI n=0 handling, installer fulltrace không excluded; Ctrl+C không để workload ngoài sandbox. Rủi ro: oracle leakage/false invalid; review detector inputs.

### P10b — Held-out/blind/native acceptance từng profile

- [ ] Không mở rộng source detector để “đậu”; mỗi session đo một scenario/profile đã freeze, lưu artifact immutable.
- [ ] Lệnh tương lai: `python3 labs/dropper/measure.py --phase heldout --runs 100 --profile vm-ext4 --scenario positive`; tương tự4twins; `--phase blind` dùng independent implementation. Atomic chỉ sau pin/review và VM scope cụ thể.
- [ ] Qua: công khai per-scenario gate §4.5 hoặc kết luận fail; không chuyển fail thành “xong”. Rủi ro: installer ambiguity/không đủ diversity; nếu fail giữ policy off, quay lại quyết định scope, không lấn persistence/ransomware.

### P11 — Hiển thị qua CLI hiện có, không UI mới

- [ ] Files dự kiến `tools/launcher/src/aegisx_launcher/cli.py` và read-only formatting/tests; dùng Event/Detection/Candidate/Incident của slice, không tạo detection từ màn hình.
- [ ] Lệnh hợp đồng tương lai: `aegisx dropper-events --follow --since now`; terminal khác `python3 labs/dropper/controller.py --scenario positive --root /tmp --runs 1 --timeout 180` trên VM được duyệt.
- [ ] Qua: hiển thị5stage, P/F, endpoints/direction, confidence/risk/gap và Evidence/IncidentID; READY chỉ sau subscription+watermark; ghi rõ local-capture vs API-committed latency và unsupported states. Rủi ro: terminal đẹp che capture miss; đối chiếu oracle/DB bắt buộc. Không packaging/UI/response.

## Để sau — không triển khai trong slice

Các họ/rule khác, persistence ~19k dòng, ransomware, response/autoblock, UI, Internet traffic sandboxing, argv/content collection, interpreter-aware script identity và FS adapter chưa được native-prove. Không lấy các nhánh đó làm điều kiện “phải merge hết” cho demo này. Branch decisions ở [branch-status.md](branch-status.md).

## ĐIỀU CHƯA BIẾT / CHƯA KIỂM CHỨNG

- Chưa có detector fullchain, số TP/FN/FP/TN, benchmark latency hoặc calibrated risk/confidence; tất cả Y/Z chưa đo.
- Chưa native load/attach sensor mới trên host7.2.8; path-hook pairing, object lifetime, tmpfs/Btrfs identity và capability tối thiểu chưa xác nhận. Không có VM/consent scope mới được duyệt cho phiên này.
- Chưa attribution hết10.851 FD matches; association runtime không phải blanket benign verdict.
- Chưa phân biệt được installer có trace giống hệt simulator bằng evidence đã chọn; production FP gate có thể không qua.
- Chưa pin upstream Atomic SHA, chưa chạy Atomic/blind/simulator; syscall/runtime concurrency matrices chưa đo. Nguồn kernel6.8 không bảo đảm7.2.8.

## CÂU HỎI TÔI CẦN NGƯỜI DÙNG QUYẾT ĐỊNH

1. Phiên native đầu dùng VM ext4 `/tmp`, hay bắt buộc hỗ trợ cả ba roots tmpfs/Btrfs trên host ngay? **Khuyến nghị:** VM ext4 trước, ghi rõ `/dev/shm`/host support chưa đạt; không gọi đó là hỗ trợ đủ ba roots.
2. Có duyệt phiên sau thiết kế/cấp opt-in riêng cho file operations, outbound metadata và enhanced exec trong VM không? **Khuyến nghị:** consent mới, default off, chỉ CAP_BPF/PERFMON candidate sau probe; không mở quyền host tự động.
3. Actor scope ban đầu là cùng process/proven descendant tối đa hai fork edges, không arbitrary sibling/interpreter? **Khuyến nghị:** nhận bounded lineage này, các trường hợp khác báo unsupported/miss rõ.
4. Có chấp nhận Incident chỉ là behavior cần điều tra, và giữ policy off nếu benign installer làm fail FP gate? **Khuyến nghị:** UNDETERMINED/manual review, không gọi confirmed malware hay loại benign khỏi phép đo.
5. Có duyệt budget calibration30 + held-out100 mỗi scenario và blind100/profile, làm tuần tự từng profile? **Khuyến nghị:** duyệt số lần này; chưa đủ mẫu thì báo preliminary/CI, không tuyên bố đạt acceptance.
